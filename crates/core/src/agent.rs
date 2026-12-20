//! The agent's connection to the gateway and the calls it serves.
//!
//! One outbound WebSocket, reopened after any drop. For each request stream:
//! check the origin, make one HTTPS call, stream the answer back. One request,
//! one call: no retry, no redirect, nothing rewritten (`protocol/provider-call`).
//! Nothing about a request is written anywhere; logs carry host, method,
//! status, byte counts and duration only (`requirement/agent-stores-no-credential`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

use crate::frames::{ErrorBody, Frame, Kind, RequestHead, ResponseHead, CHUNK};
use crate::hosts::{HostPolicy, PublicOnlyResolver};

const PING_EVERY: Duration = Duration::from_secs(5);
/// How often a live socket is given a fresh connect token. A token lives two
/// minutes (`adr/0051` E3), so one missed refresh still leaves the socket valid.
const TOKEN_EVERY: Duration = Duration::from_secs(45);
/// The gateway's close code for a tunnel that was revoked. Reconnecting cannot help.
const CLOSE_REVOKED: u16 = 4003;
const BACKOFF_START: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Frames queued toward the gateway before a response pump waits. Bounds memory per socket.
const OUTBOUND_QUEUE: usize = 64;
/// Request-body frames queued toward one provider call before the reader waits.
const BODY_QUEUE: usize = 16;

/// Headers that describe one hop and must not be copied onto the next.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
];

/// Where a connect token comes from. Called before every connection attempt
/// and again every `TOKEN_EVERY` while connected, because a token is
/// short-lived and a socket is only valid while its token is (`adr/0051` E3).
/// `None`: this gateway takes no token (a development stand-in).
pub type TokenSource = Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, Result<Option<Grant>>> + Send + Sync>;

/// One connect token, and the gateway it is for.
#[derive(Clone, Debug)]
pub struct Grant {
    pub token: String,
    /// `wss://…/v1/connect/{tunnel}` at the gateway the control plane named with
    /// this token. A new socket goes there, so moving the gateway to another host
    /// needs no re-enrolment (socket0-tunnel#5). `None`: use `AgentConfig::gateway_url`.
    pub gateway_url: Option<String>,
}

#[derive(Clone)]
pub struct AgentConfig {
    /// `wss://…/connect/{tunnel}`: where to connect when a grant names no gateway.
    pub gateway_url: String,
    pub token: TokenSource,
    pub policy: HostPolicy,
}

/// Counters a status display can read. No request contents.
#[derive(Debug, Default)]
pub struct Stats {
    pub connects: AtomicU64,
    pub calls: AtomicU64,
    pub refused: AtomicU64,
}

/// Serve calls until `shutdown` resolves. Reconnects with backoff after any drop.
pub async fn run(config: AgentConfig, stats: Arc<Stats>, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
    let client = provider_client(&config.policy)?;
    tokio::pin!(shutdown);
    let mut backoff = BACKOFF_START;
    loop {
        let started = Instant::now();
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            outcome = session(&config, &client, &stats) => {
                match outcome {
                    Ok(Ended::Revoked) => bail!("this tunnel was revoked; run `socket0-tunnel logout`, then `login` to enrol again"),
                    Ok(Ended::Closed) => info!("gateway closed the connection"),
                    Err(error) => warn!(error = format!("{error:#}"), "connection lost"),
                }
            }
        }
        // A connection that lasted resets the backoff; one that failed at once doubles it.
        backoff = if started.elapsed() > Duration::from_secs(10) {
            BACKOFF_START
        } else {
            (backoff * 2).min(BACKOFF_MAX)
        };
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(backoff) => {}
        }
    }
}

fn provider_client(policy: &HostPolicy) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicOnlyResolver {
            allow_all: policy.development_origin.is_some(),
        }))
        .no_proxy()
        .build()
        .context("building the provider HTTP client")
}

/// How a session ended without an error.
enum Ended {
    Closed,
    /// The gateway said the tunnel is revoked.
    Revoked,
}

async fn session(config: &AgentConfig, client: &reqwest::Client, stats: &Arc<Stats>) -> Result<Ended> {
    let first = (config.token)().await.context("getting a connect token")?;
    let refreshes = first.is_some();
    let url = first
        .as_ref()
        .and_then(|grant| grant.gateway_url.clone())
        .unwrap_or_else(|| config.gateway_url.clone());
    let mut request = url.as_str().into_client_request().context("gateway URL")?;
    if let Some(grant) = first {
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", grant.token)).context("connect token")?,
        );
    }
    request.headers_mut().insert(
        "user-agent",
        HeaderValue::from_static(concat!("socket0-tunnel/", env!("CARGO_PKG_VERSION"))),
    );

    let (socket, _) = tokio_tungstenite::connect_async(request)
        .await
        .context("connecting to the gateway")?;
    stats.connects.fetch_add(1, Ordering::Relaxed);
    info!("connected to the gateway");
    let (mut sink, mut source) = socket.split();

    // One writer task owns the sink; everything else sends through this bounded queue.
    let (outbound, mut queued) = mpsc::channel::<Message>(OUTBOUND_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(message) = queued.recv().await {
            if sink.send(message).await.is_err() {
                break;
            }
        }
    });

    let mut bodies: HashMap<u32, mpsc::Sender<std::io::Result<Bytes>>> = HashMap::new();
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut refresh = tokio::time::interval_at(tokio::time::Instant::now() + TOKEN_EVERY, TOKEN_EVERY);
    let outcome = loop {
        tokio::select! {
            _ = ping.tick() => {
                if outbound.send(Message::text("ping")).await.is_err() {
                    break Ok(Ended::Closed);
                }
            }
            _ = refresh.tick(), if refreshes => {
                // A failed refresh is not fatal yet: the current token may outlive the fault.
                // If it does not, the gateway closes the socket and the agent reconnects.
                match (config.token)().await {
                    Ok(Some(grant)) => {
                        // A refresh keeps this socket; a new gateway takes effect at the next connect.
                        if outbound.send(Message::text(format!("token:{}", grant.token))).await.is_err() {
                            break Ok(Ended::Closed);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => warn!(error = format!("{error:#}"), "could not refresh the connect token"),
                }
            }
            message = source.next() => {
                let message = match message {
                    None => break Ok(Ended::Closed),
                    Some(Err(error)) => break Err(anyhow::Error::new(error).context("reading from the gateway")),
                    Some(Ok(message)) => message,
                };
                let data = match message {
                    Message::Binary(data) => data,
                    Message::Close(Some(close)) if u16::from(close.code) == CLOSE_REVOKED => break Ok(Ended::Revoked),
                    Message::Close(close) => {
                        if let Some(close) = close {
                            info!(code = u16::from(close.code), reason = %close.reason, "gateway is closing");
                        }
                        break Ok(Ended::Closed);
                    }
                    _ => continue,
                };
                let Some(frame) = Frame::decode(data) else { continue };
                match frame.kind {
                    Kind::RequestHead => {
                        let Ok(head) = serde_json::from_slice::<RequestHead>(&frame.payload) else {
                            send_error(&outbound, frame.stream, "request_head_malformed").await;
                            continue;
                        };
                        let body = head.has_body.then(|| {
                            let (sender, receiver) = mpsc::channel(BODY_QUEUE);
                            bodies.insert(frame.stream, sender);
                            receiver
                        });
                        tokio::spawn(serve(client.clone(), config.policy.clone(), outbound.clone(), stats.clone(), frame.stream, head, body));
                    }
                    Kind::RequestBody => {
                        // Waiting here is the backpressure toward the gateway. It also holds
                        // other streams' frames behind this one; per-stream windows are not built.
                        if let Some(sender) = bodies.get(&frame.stream) {
                            if sender.send(Ok(frame.payload)).await.is_err() {
                                bodies.remove(&frame.stream);
                            }
                        }
                    }
                    Kind::RequestEnd => {
                        bodies.remove(&frame.stream);
                    }
                    _ => {}
                }
            }
        }
    };

    // The socket is gone: every provider call still reading a request body sees an error, not a clean end.
    for (_, sender) in bodies.drain() {
        let _ = sender.try_send(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "gateway disconnected",
        )));
    }
    drop(outbound);
    writer.abort();
    outcome
}

async fn send_error(outbound: &mpsc::Sender<Message>, stream: u32, reason: &str) {
    if let Ok(frame) = Frame::json(Kind::Error, stream, &ErrorBody { reason: reason.to_owned() }) {
        let _ = outbound.send(Message::binary(frame.encode())).await;
    }
}

/// One relayed call: check, call, stream back.
async fn serve(
    client: reqwest::Client,
    policy: HostPolicy,
    outbound: mpsc::Sender<Message>,
    stats: Arc<Stats>,
    stream: u32,
    head: RequestHead,
    body: Option<mpsc::Receiver<std::io::Result<Bytes>>>,
) {
    let origin = match policy.check(&head.origin) {
        Ok(origin) => origin,
        Err(refusal) => {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            warn!(code = refusal.code(), "refused a call");
            send_error(&outbound, stream, refusal.code()).await;
            return;
        }
    };
    if !head.path.starts_with('/') {
        send_error(&outbound, stream, "path_malformed").await;
        return;
    }
    let Ok(method) = reqwest::Method::from_bytes(head.method.as_bytes()) else {
        send_error(&outbound, stream, "method_malformed").await;
        return;
    };
    let host = origin.host_str().unwrap_or_default().to_owned();
    // The path is appended to the origin as text, never resolved against it, so it cannot change the host.
    let url = format!("{}{}", origin.as_str().trim_end_matches('/'), head.path);

    let mut request = client.request(method.clone(), url);
    for (name, value) in &head.headers {
        if !HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str()) {
            request = request.header(name, value);
        }
    }
    if let Some(receiver) = body {
        request = request.body(reqwest::Body::wrap_stream(ReceiverStream::new(receiver)));
    }

    stats.calls.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            let reason = if error.is_connect() {
                "provider_unreachable"
            } else if error.is_timeout() {
                "provider_timeout"
            } else {
                "provider_call_failed"
            };
            warn!(%host, %method, reason, "provider call failed");
            send_error(&outbound, stream, reason).await;
            return;
        }
    };
    let status = response.status().as_u16();
    let answer = ResponseHead {
        status,
        headers: response
            .headers()
            .iter()
            .filter(|(name, _)| !HOP_BY_HOP.contains(&name.as_str()) && name.as_str() != "content-length")
            .filter_map(|(name, value)| Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned())))
            .collect(),
        provider_ms: started.elapsed().as_secs_f64() * 1000.0,
    };
    let Ok(frame) = Frame::json(Kind::ResponseHead, stream, &answer) else {
        return;
    };
    if outbound.send(Message::binary(frame.encode())).await.is_err() {
        return;
    }

    let mut sent: u64 = 0;
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let mut chunk = match chunk {
            Ok(chunk) => chunk,
            Err(_) => {
                warn!(%host, %method, status, "provider body broke off");
                send_error(&outbound, stream, "provider_body_failed").await;
                return;
            }
        };
        sent += chunk.len() as u64;
        while !chunk.is_empty() {
            let piece = chunk.split_to(chunk.len().min(CHUNK));
            if outbound
                .send(Message::binary(Frame::new(Kind::ResponseBody, stream, piece).encode()))
                .await
                .is_err()
            {
                return;
            }
        }
    }
    let _ = outbound
        .send(Message::binary(Frame::empty(Kind::ResponseEnd, stream).encode()))
        .await;
    debug!(%host, %method, status, bytes = sent, ms = started.elapsed().as_millis() as u64, "call served");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    /// A one-shot gateway: accepts one WebSocket, reports its path and
    /// authorization header, then closes it.
    async fn gateway() -> (String, tokio::sync::oneshot::Receiver<(String, Option<String>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, saw) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut seen = Some(seen);
            let socket = tokio_tungstenite::accept_hdr_async(stream, |request: &Request, response: Response| {
                let auth = request
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let _ = seen.take().unwrap().send((request.uri().path().to_owned(), auth));
                Ok(response)
            })
            .await
            .unwrap();
            drop(socket);
        });
        (format!("ws://{address}"), saw)
    }

    fn config(fallback: &str, grant: Option<Grant>) -> AgentConfig {
        AgentConfig {
            gateway_url: fallback.to_owned(),
            token: Arc::new(move || {
                let grant = grant.clone();
                Box::pin(async move { Ok(grant) })
            }),
            policy: HostPolicy {
                allow: vec![],
                development_origin: None,
            },
        }
    }

    #[tokio::test]
    async fn connects_to_the_gateway_the_grant_names_not_the_saved_one() {
        let (live, saw) = gateway().await;
        // Nothing listens on port 1: if the agent used the saved address, it would fail to connect.
        let cfg = config(
            "ws://127.0.0.1:1/v1/connect/aaaa-old",
            Some(Grant {
                token: "t0k3n".into(),
                gateway_url: Some(format!("{live}/v1/connect/aaaa-new")),
            }),
        );
        let client = provider_client(&cfg.policy).unwrap();
        let _ = session(&cfg, &client, &Arc::new(Stats::default())).await;
        // Bounded: if the agent dialled the saved address, nothing ever connects here.
        let (path, auth) = tokio::time::timeout(Duration::from_secs(5), saw)
            .await
            .expect("the named gateway was never dialled")
            .unwrap();
        assert_eq!(path, "/v1/connect/aaaa-new");
        assert_eq!(auth.as_deref(), Some("Bearer t0k3n"));
    }

    #[tokio::test]
    async fn falls_back_to_the_saved_gateway_when_the_grant_names_none() {
        let (live, saw) = gateway().await;
        let cfg = config(
            &format!("{live}/v1/connect/aaaa-saved"),
            Some(Grant {
                token: "t".into(),
                gateway_url: None,
            }),
        );
        let client = provider_client(&cfg.policy).unwrap();
        let _ = session(&cfg, &client, &Arc::new(Stats::default())).await;
        let (path, _) = tokio::time::timeout(Duration::from_secs(5), saw)
            .await
            .expect("the saved gateway was never dialled")
            .unwrap();
        assert_eq!(path, "/v1/connect/aaaa-saved");
    }
}
