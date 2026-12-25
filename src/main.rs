use clap::Parser;
use rustmin_vpn::cli::{run, Cli, Commands};
use rustmin_vpn::info;
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).init();

    if matches!(cli.command, Commands::Start { .. }) {
        info!("starting Rustmin VPN v{}", rustmin_vpn::VERSION);
    }
    run(cli).await?;

    Ok(())
}
