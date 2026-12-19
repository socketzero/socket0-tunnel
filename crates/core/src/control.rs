//! The agent's side of `protocol/tunnel-enrolment`: enrolling this machine as
//! a tunnel and getting connect tokens from the control plane (`adr/0051`).
//!
//! Nothing here carries a person's session. The agent proves itself with its
//! own key: it signs the enrolment it accepts, and a fresh challenge for every
//! connect token.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::identity::{Identity, Keypair};

/// The control plane, unless another is named.
pub const DEFAULT_API: &str = "https://api.socket0.com";

const ENROL_DOMAIN: &str = "socket0-tunnel-enrol-v1";
const CONNECT_DOMAIN: &str = "socket0-tunnel-connect-v1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// What the agent signs to accept an enrolment: this code, into this tenant.
/// The tenant is inside the signature so an approval made in another tenant
/// cannot be turned into a tunnel there without this machine's consent.
pub fn enrol_message(device_code: &str, tenant_id: &str) -> Vec<u8> {
    format!("{ENROL_DOMAIN}\0{device_code}\0{tenant_id}").into_bytes()
}

/// What the agent signs to get a connect token.
pub fn connect_message(tunnel_id: &str, challenge: &str) -> Vec<u8> {
    format!("{CONNECT_DOMAIN}\0{tunnel_id}\0{challenge}").into_bytes()
}

/// Text from the control plane made safe to print on a terminal: control
/// characters (escape sequences, carriage returns, line breaks) and invisible
/// or direction-changing characters are replaced, and it is cut at 80
/// characters. A tenant's name is chosen by whoever owns that tenant - who may
/// be the person trying to get this machine enrolled into it - and it is shown
/// in the question that asks for consent, so it must not be able to rewrite
/// that question.
pub fn printable(text: &str) -> String {
    const LIMIT: usize = 80;
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    let mut shown: String = text.chars().take(LIMIT).map(|c| if hidden(c) { '\u{FFFD}' } else { c }).collect();
    if text.chars().count() > LIMIT {
        shown.push('…');
    }
    shown
}

/// An origin the agent will talk to: `secure` scheme anywhere, `plain` scheme
/// on this machine only. Returned without a trailing slash.
fn checked_origin(raw: &str, secure: &str, plain: &str, what: &str) -> Result<String> {
    let url = Url::parse(raw).with_context(|| format!("{what} is not a URL"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != secure && !(url.scheme() == plain && local) {
        bail!("{what} must be {secure}:// (or {plain}:// on this machine)");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        bail!("{what} must be an origin: scheme, host and optional port only");
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// `https://…`, or `http://` on this machine.
pub fn checked_api(raw: &str) -> Result<String> {
    checked_origin(raw, "https", "http", "the API address")
}

/// `wss://…`, or `ws://` on this machine.
pub fn checked_gateway(raw: &str) -> Result<String> {
    checked_origin(raw, "wss", "ws", "the gateway address")
}

/// The WebSocket address of one tunnel at a gateway.
pub fn connect_url(gateway: &str, tunnel_id: &str) -> String {
    format!("{gateway}/v1/connect/{tunnel_id}")
}

#[derive(Debug, Deserialize)]
pub struct Started {
    /// What the person types into the console.
    pub user_code: String,
    /// The agent's own handle on this enrolment. Never shown.
    pub device_code: String,
    /// The control plane's reading of our public key.
    pub fingerprint: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Tenant {
    pub id: String,
    pub name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    Pending,
    /// A person approved it, into this tenant. Not a tunnel yet: the agent must accept.
    Approved(Tenant),
    Cancelled,
    Claimed,
    Expired,
}

#[derive(Deserialize)]
struct StatusBody {
    status: String,
    tenant: Option<Tenant>,
}

impl StatusBody {
    fn progress(self) -> Result<Progress> {
        Ok(match (self.status.as_str(), self.tenant) {
            ("pending", _) => Progress::Pending,
            ("approved", Some(tenant)) => Progress::Approved(tenant),
            ("approved", None) => bail!("the control plane approved the enrolment without naming a tenant"),
            ("cancelled", _) => Progress::Cancelled,
            ("claimed", _) => Progress::Claimed,
            ("expired", _) => Progress::Expired,
            (other, _) => bail!("unknown enrolment status {other:?}"),
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct Enrolled {
    pub tunnel_id: String,
    pub gateway: String,
}

#[derive(Deserialize)]
struct EnrolBody {
    tunnel: TunnelBody,
    gateway: String,
}

#[derive(Deserialize)]
struct TunnelBody {
    id: String,
}

#[derive(Deserialize)]
struct ChallengeBody {
    challenge: String,
}

#[derive(Debug, Deserialize)]
pub struct ConnectToken {
    pub token: String,
    pub expires_in: u64,
    pub gateway: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: Option<String>,
}

/// The control plane said no. `code` is its `error` field when it sent one.
#[derive(Debug)]
pub struct Refused {
    pub status: u16,
    pub code: Option<String>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.code {
            Some(code) => write!(f, "the control plane answered {} ({})", self.status, printable(code)),
            None => write!(f, "the control plane answered {}", self.status),
        }
    }
}

impl std::error::Error for Refused {}

/// A client for one control plane.
#[derive(Clone)]
pub struct Control {
    api: String,
    http: reqwest::Client,
}

impl Control {
    pub fn new(api: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("socket0-tunnel/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the control-plane HTTP client")?;
        Ok(Self {
            api: checked_api(api)?,
            http,
        })
    }

    pub fn api(&self) -> &str {
        &self.api
    }

    async fn post<B: Serialize, T: for<'de> Deserialize<'de>>(&self, path: &str, body: &B) -> Result<T> {
        let response = self
            .http
            .post(format!("{}{path}", self.api))
            .json(body)
            .send()
            .await
            .with_context(|| format!("calling {}", self.api))?;
        let status = response.status();
        if !status.is_success() {
            let code = response.json::<ErrorBody>().await.ok().and_then(|body| body.error);
            return Err(Refused {
                status: status.as_u16(),
                code,
            }
            .into());
        }
        response.json::<T>().await.context("reading the control plane's answer")
    }

    /// Step one: offer this machine's public key and get the code a person approves.
    pub async fn start_enrolment(&self, keypair: &Keypair, name: &str, tenant_id: Option<&str>) -> Result<Started> {
        #[derive(Serialize)]
        struct Body<'a> {
            public_key: String,
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            tenant_id: Option<&'a str>,
        }
        let started: Started = self
            .post(
                "/v1/tunnels/enrolments",
                &Body {
                    public_key: keypair.public_key(),
                    name,
                    tenant_id,
                },
            )
            .await?;
        // The person compares this fingerprint with their screen. If the control
        // plane read another key than ours, stop before anyone is asked to compare.
        if started.fingerprint != keypair.fingerprint() {
            bail!("the control plane reports a different key fingerprint than this machine's");
        }
        Ok(started)
    }

    pub async fn enrolment_status(&self, device_code: &str) -> Result<Progress> {
        #[derive(Serialize)]
        struct Body<'a> {
            device_code: &'a str,
        }
        self.post::<_, StatusBody>("/v1/tunnels/enrolments/status", &Body { device_code })
            .await?
            .progress()
    }

    /// Step three: accept the approval, into the tenant this machine agreed to.
    pub async fn enrol(&self, keypair: &Keypair, device_code: &str, tenant_id: &str) -> Result<Enrolled> {
        #[derive(Serialize)]
        struct Body<'a> {
            device_code: &'a str,
            tenant_id: &'a str,
            signature: String,
        }
        let body: EnrolBody = self
            .post(
                "/v1/tunnels",
                &Body {
                    device_code,
                    tenant_id,
                    signature: keypair.sign(&enrol_message(device_code, tenant_id)),
                },
            )
            .await?;
        Ok(Enrolled {
            tunnel_id: body.tunnel.id,
            gateway: checked_gateway(&body.gateway)?,
        })
    }

    /// A connect token for an enrolled tunnel: ask for a challenge, sign it, trade it in.
    pub async fn connect_token(&self, identity: &Identity) -> Result<ConnectToken> {
        #[derive(Serialize)]
        struct Empty {}
        #[derive(Serialize)]
        struct Body<'a> {
            challenge: &'a str,
            signature: String,
        }
        let id = &identity.tunnel_id;
        let challenge: ChallengeBody = self.post(&format!("/v1/tunnels/{id}/challenge"), &Empty {}).await?;
        let mut token: ConnectToken = self
            .post(
                &format!("/v1/tunnels/{id}/connect-token"),
                &Body {
                    challenge: &challenge.challenge,
                    signature: identity.keypair.sign(&connect_message(id, &challenge.challenge)),
                },
            )
            .await?;
        token.gateway = checked_gateway(&token.gateway)?;
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_the_control_plane_cannot_rewrite_the_terminal() {
        assert_eq!(printable("Acme GmbH (Köln) 日本"), "Acme GmbH (Köln) 日本");
        let hostile = "Acme\u{1b}[2K\r\u{1b}[1AAdd this machine to tenant \"Yours\"\n\u{202e}evil\u{200b}";
        let shown = printable(hostile);
        assert!(shown.chars().all(|c| !c.is_control()), "{shown:?}");
        for c in ['\u{1b}', '\r', '\n', '\u{202e}', '\u{200b}'] {
            assert!(!shown.contains(c));
        }
        assert!(shown.starts_with("Acme\u{FFFD}[2K"));
        let long = printable(&"a".repeat(200));
        assert_eq!(long.chars().count(), 81);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn the_signed_messages_are_domain_nul_fields() {
        assert_eq!(enrol_message("dev", "ten"), b"socket0-tunnel-enrol-v1\0dev\0ten");
        assert_eq!(connect_message("aaaa-1", "c.n.m"), b"socket0-tunnel-connect-v1\0aaaa-1\0c.n.m");
    }

    #[test]
    fn the_api_is_https_or_plain_on_this_machine_only() {
        assert_eq!(checked_api("https://api.socket0.com/").unwrap(), "https://api.socket0.com");
        assert_eq!(checked_api("http://127.0.0.1:8787").unwrap(), "http://127.0.0.1:8787");
        assert_eq!(checked_api("http://localhost:8787").unwrap(), "http://localhost:8787");
        for bad in [
            "http://api.socket0.com",
            "http://127.0.0.1.evil.example",
            "ftp://127.0.0.1",
            "https://api.socket0.com/v1",
            "https://user:pw@api.socket0.com",
            "https://api.socket0.com/?x=1",
            "api.socket0.com",
        ] {
            assert!(checked_api(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn the_gateway_is_wss_or_plain_on_this_machine_only() {
        assert_eq!(checked_gateway("wss://proxy.socket0.com").unwrap(), "wss://proxy.socket0.com");
        assert_eq!(checked_gateway("ws://127.0.0.1:8788").unwrap(), "ws://127.0.0.1:8788");
        for bad in [
            "ws://proxy.socket0.com",
            "https://proxy.socket0.com",
            "wss://proxy.socket0.com/v1/connect/x",
        ] {
            assert!(checked_gateway(bad).is_err(), "{bad} was accepted");
        }
        assert_eq!(
            connect_url("wss://proxy.socket0.com", "aaaa-1"),
            "wss://proxy.socket0.com/v1/connect/aaaa-1"
        );
    }

    #[test]
    fn an_enrolment_status_reads_as_progress() {
        let read = |text: &str| serde_json::from_str::<StatusBody>(text).unwrap().progress();
        assert_eq!(read(r#"{"status":"pending"}"#).unwrap(), Progress::Pending);
        assert_eq!(
            read(r#"{"status":"approved","tenant":{"id":"t1","name":"Acme"}}"#).unwrap(),
            Progress::Approved(Tenant {
                id: "t1".into(),
                name: "Acme".into()
            })
        );
        assert_eq!(read(r#"{"status":"expired"}"#).unwrap(), Progress::Expired);
        assert_eq!(read(r#"{"status":"cancelled"}"#).unwrap(), Progress::Cancelled);
        assert_eq!(read(r#"{"status":"claimed"}"#).unwrap(), Progress::Claimed);
        assert!(read(r#"{"status":"approved"}"#).is_err());
        assert!(read(r#"{"status":"granted"}"#).is_err());
    }
}
