//! `socket0-tunnel`: the tunnel agent's command line (`product/tunnel/component/cli`).

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use socket0_tunnel_core::agent::{self, AgentConfig, Grant, Stats, TokenSource};
use socket0_tunnel_core::control::{self, printable, Control, Progress, Refused, DEFAULT_API};
use socket0_tunnel_core::hosts::HostPolicy;
use socket0_tunnel_core::identity::{self, Identity, Keypair};

#[derive(Parser)]
#[command(
    name = "socket0-tunnel",
    version,
    about = "Route a Socket0 connection's calls through this machine"
)]
struct Cli {
    /// Where this machine's identity is kept. Default: ~/.config/socket0-tunnel/identity.json
    #[arg(long, global = true, env = "SOCKET0_TUNNEL_IDENTITY_FILE")]
    identity: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enrol this machine as a tunnel. A person approves it in the Socket0 console.
    Login(LoginArgs),
    /// Connect to Socket0 and serve calls until stopped.
    Run(RunArgs),
    /// Show this machine's tunnel and whether Socket0 still accepts it.
    Status,
    /// Forget this machine's identity. The tunnel itself is revoked in the console.
    Logout,
}

#[derive(clap::Args)]
struct LoginArgs {
    /// What this tunnel is called in the console.
    #[arg(long)]
    name: String,

    /// The tenant this machine may be added to. Without it you are asked to
    /// confirm the tenant the approval names.
    #[arg(long)]
    tenant: Option<String>,

    /// The Socket0 control plane.
    #[arg(long, env = "SOCKET0_API", default_value = DEFAULT_API)]
    api: String,
}

#[derive(clap::Args)]
struct RunArgs {
    /// Only call these provider hosts. Repeatable. Without it, any public host.
    #[arg(long = "allow-host", env = "SOCKET0_TUNNEL_ALLOW_HOSTS", value_delimiter = ',')]
    allow_hosts: Vec<String>,

    /// A gateway that takes no connect token, `ws://…/connect/{tunnel}`, in
    /// place of the enrolled one. Debug builds only.
    #[cfg(debug_assertions)]
    #[arg(long, env = "SOCKET0_TUNNEL_GATEWAY", hide = true)]
    gateway: Option<String>,

    /// One exact origin exempt from the HTTPS and public-address checks, for a
    /// stand-in provider on this machine. Debug builds only.
    #[cfg(debug_assertions)]
    #[arg(long, env = "SOCKET0_TUNNEL_DEV_ORIGIN", hide = true)]
    development_origin: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let path = match cli.identity {
        Some(path) => path,
        None => identity::default_path()?,
    };
    match cli.command {
        Command::Login(args) => login(args, path).await,
        Command::Run(args) => run(args, path).await,
        Command::Status => status(path).await,
        Command::Logout => logout(path),
    }
}

const NOT_ENROLLED: &str = "this machine is not enrolled; run `socket0-tunnel login --name <name>` first";

async fn login(args: LoginArgs, path: PathBuf) -> Result<()> {
    if let Some(existing) = Identity::load(&path)? {
        bail!(
            "this machine is already enrolled as tunnel {} ({}); run `socket0-tunnel logout` first",
            existing.name,
            existing.tunnel_id
        );
    }
    let control = Control::new(&args.api)?;
    let keypair = Keypair::generate()?;
    let started = control
        .start_enrolment(&keypair, &args.name, args.tenant.as_deref())
        .await
        .context("starting the enrolment")?;

    println!("To add this machine as a tunnel, open the Socket0 console, go to Tunnels,");
    println!("choose Add a tunnel and enter this code:");
    println!();
    println!("    {}", printable(&started.user_code));
    println!();
    println!("Approve it only if the console shows this key fingerprint:");
    println!();
    println!("    {}", keypair.fingerprint());
    println!();
    println!("Waiting for the approval ({} minutes)...", started.expires_in / 60);

    let deadline = Instant::now() + Duration::from_secs(started.expires_in);
    let every = Duration::from_secs(started.interval.clamp(1, 30));
    let tenant = loop {
        tokio::time::sleep(every).await;
        if Instant::now() > deadline {
            bail!("the code expired before it was approved; run `socket0-tunnel login` again");
        }
        match control.enrolment_status(&started.device_code).await {
            Ok(Progress::Pending) => {}
            Ok(Progress::Approved(tenant)) => break tenant,
            Ok(Progress::Cancelled) => bail!("the enrolment was cancelled in the console"),
            Ok(Progress::Claimed) => bail!("the enrolment was already used"),
            Ok(Progress::Expired) => bail!("the code expired before it was approved; run `socket0-tunnel login` again"),
            // One failed poll is not the end of the enrolment: the code is still good.
            Err(error) if error.downcast_ref::<Refused>().is_none() => {
                tracing::warn!(error = format!("{error:#}"), "could not reach the control plane; trying again");
            }
            Err(error) => return Err(error.context("checking the enrolment")),
        }
    };

    // The approval names a tenant. This machine must agree to it: someone who
    // learnt the code could have approved it into a tenant of their own.
    // Its name and id come from the control plane and the name from whoever
    // owns that tenant, so both are shown through `printable`. The id is the
    // one to check: names are not unique.
    let (tenant_name, tenant_shown) = (printable(&tenant.name), printable(&tenant.id));
    match &args.tenant {
        Some(expected) if *expected == tenant.id => {}
        Some(expected) => bail!("the code was approved for tenant {tenant_name} ({tenant_shown}), not {expected}; nothing was enrolled"),
        None => {
            println!();
            println!("The code was approved for this tenant:");
            println!();
            println!("    id    {tenant_shown}");
            println!("    name  {tenant_name}");
            println!();
            println!("Check the id against the console. To skip this question, pass --tenant <id>.");
            if !confirmed("Add this machine to that tenant? [y/N] ")? {
                bail!("not confirmed; nothing was enrolled");
            }
        }
    }

    let enrolled = control
        .enrol(&keypair, &started.device_code, &tenant.id)
        .await
        .map_err(explained)
        .context("enrolling")?;
    let identity = Identity {
        keypair,
        tunnel_id: enrolled.tunnel_id,
        tenant_id: tenant.id,
        name: args.name,
        api: control.api().to_owned(),
        gateway: enrolled.gateway,
    };
    identity.save(&path)?;
    println!();
    println!("Enrolled as tunnel {} ({}).", identity.name, identity.tunnel_id);
    println!("Identity saved to {}.", path.display());
    println!("Start it with: socket0-tunnel run");
    Ok(())
}

/// Ask a yes/no question on the terminal. Anything but `y` or `yes` is no.
fn confirmed(question: &str) -> Result<bool> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).context("reading the answer")?;
    Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Say what a control-plane refusal means for the person at the terminal.
fn explained(error: anyhow::Error) -> anyhow::Error {
    let meaning = match error.downcast_ref::<Refused>().and_then(|refused| refused.code.as_deref()) {
        Some("tunnels_not_entitled") => "this tenant's plan does not include tunnels",
        Some("too_many_tunnels") => "this tenant already has the most tunnels it may have",
        Some("enrolment_refused") => "the enrolment is no longer valid; run `socket0-tunnel login` again",
        Some("tunnels_unavailable") => "tunnels are not available on this control plane right now",
        _ => return error,
    };
    error.context(meaning)
}

async fn run(args: RunArgs, path: PathBuf) -> Result<()> {
    #[cfg(debug_assertions)]
    let (development_origin, gateway_override) = (args.development_origin, args.gateway);
    #[cfg(not(debug_assertions))]
    let (development_origin, gateway_override): (Option<String>, Option<String>) = (None, None);

    let (gateway_url, token): (String, TokenSource) = match gateway_override {
        Some(gateway) => (gateway, Arc::new(|| Box::pin(async { Ok(None) }))),
        None => {
            let identity = Arc::new(Identity::load(&path)?.context(NOT_ENROLLED)?);
            let control = Control::new(&identity.api)?;
            let gateway_url = control::connect_url(&control::checked_gateway(&identity.gateway)?, &identity.tunnel_id);
            tracing::info!(tunnel = %identity.tunnel_id, name = %identity.name, "starting");
            let source: TokenSource = Arc::new(move || {
                let (control, identity) = (control.clone(), identity.clone());
                Box::pin(async move {
                    let granted = control.connect_token(&identity).await.map_err(explained)?;
                    Ok(Some(Grant {
                        gateway_url: Some(control::connect_url(&granted.gateway, &identity.tunnel_id)),
                        token: granted.token,
                    }))
                })
            });
            (gateway_url, source)
        }
    };

    let config = AgentConfig {
        gateway_url,
        token,
        policy: HostPolicy {
            allow: args.allow_hosts,
            development_origin,
        },
    };
    let stats = Arc::new(Stats::default());
    agent::run(config, stats, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

async fn status(path: PathBuf) -> Result<()> {
    let identity = Identity::load(&path)?.context(NOT_ENROLLED)?;
    println!("Tunnel       {} ({})", identity.name, identity.tunnel_id);
    println!("Tenant       {}", printable(&identity.tenant_id));
    println!("Fingerprint  {}", identity.keypair.fingerprint());
    println!("Socket0      {}", identity.api);
    // The one thing the control plane will tell an agent: whether it still gets a connect token,
    // and for which gateway. The address saved at enrolment is only the fallback.
    match Control::new(&identity.api)?.connect_token(&identity).await {
        Ok(granted) => {
            println!("Gateway      {}", granted.gateway);
            println!("Accepted     yes: Socket0 issued a connect token");
        }
        Err(error) => match error.downcast_ref::<Refused>() {
            Some(refused) if refused.status == 401 => {
                println!("Gateway      {} (saved at enrolment)", identity.gateway);
                println!("Accepted     no: Socket0 does not know this tunnel, or it was revoked")
            }
            Some(refused) if refused.status == 402 => println!("Accepted     no: the tenant's plan does not include tunnels"),
            Some(refused) => println!("Accepted     unknown: {refused}"),
            None => println!("Accepted     unknown: could not reach Socket0 ({error:#})"),
        },
    }
    Ok(())
}

fn logout(path: PathBuf) -> Result<()> {
    match Identity::load(&path)? {
        None => println!("This machine is not enrolled."),
        Some(identity) => {
            if std::env::var_os(identity::IDENTITY_ENV).is_some() {
                bail!(
                    "the identity comes from {}; remove it from the environment instead",
                    identity::IDENTITY_ENV
                );
            }
            Identity::delete(&path)?;
            println!("Forgot tunnel {} ({}).", identity.name, identity.tunnel_id);
            println!("It can no longer connect from this machine. To remove it from Socket0, revoke it in the console.");
        }
    }
    Ok(())
}
