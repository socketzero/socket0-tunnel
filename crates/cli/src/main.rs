//! `socket0-tunnel`: the tunnel agent's command line (`product/tunnel/component/cli`).

use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use socket0_tunnel_core::agent::{self, AgentConfig, Stats, TokenSource};
use socket0_tunnel_core::hosts::HostPolicy;

#[derive(Parser)]
#[command(
    name = "socket0-tunnel",
    version,
    about = "Route a Socket0 connection's calls through this machine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Connect to Socket0 and serve calls until stopped.
    Run(RunArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// The gateway to connect to, `wss://…/connect/{tunnel}`.
    #[arg(long, env = "SOCKET0_TUNNEL_GATEWAY")]
    gateway: String,

    /// Only call these provider hosts. Repeatable. Without it, any public host.
    #[arg(long = "allow-host", env = "SOCKET0_TUNNEL_ALLOW_HOSTS", value_delimiter = ',')]
    allow_hosts: Vec<String>,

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
    match Cli::parse().command {
        Command::Run(args) => run(args).await,
    }
}

async fn run(args: RunArgs) -> Result<()> {
    #[cfg(debug_assertions)]
    let development_origin = args.development_origin;
    #[cfg(not(debug_assertions))]
    let development_origin = None;

    // No enrolment yet: the gateway is reached without a connect token.
    let token: TokenSource = Arc::new(|| Box::pin(async { Ok(None) }));
    let config = AgentConfig {
        gateway_url: args.gateway,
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
