use crate::wireguard::config::WireGuardConfig;
// ...existing code...
use anyhow::Result;

#[derive(clap::Subcommand)]
pub enum WireguardCommands {
    /// Test WireGuard VPN config from file path
    Test {
        /// Path to WireGuard config .conf.txt file
        #[arg(long)]
        path: String,
    },
    /// Connect to WireGuard VPN using config file path
    Connect {
        /// Path to WireGuard config .conf.txt file
        #[arg(long)]
        path: String,
        /// Interface name (default: wg0)
        #[arg(long, default_value = "wg0")]
        interface: String,
    },
    /// Show WireGuard VPN connection status
    Status {
        /// Interface name (default: wg0)
        #[arg(long, default_value = "wg0")]
        interface: String,
    },
    /// Disconnect from WireGuard VPN
    Disconnect {
        /// Interface name (default: wg0)
        #[arg(long, default_value = "wg0")]
        interface: String,
    },
}

pub async fn handle_wireguard_command(command: WireguardCommands) -> Result<()> {
    match command {
        WireguardCommands::Test { path } => {
            let config = WireGuardConfig::from_file(&path)?;
            println!("✅ WireGuard config loaded from file: {:#?}", config);
        }
        WireguardCommands::Connect { path, interface } => {
            let config = WireGuardConfig::from_file(&path)?;
            let status = crate::wireguard::connector::WireGuardConnector::connect(&config, &interface, &path).await?;
            println!("{}", status);
        }
        WireguardCommands::Status { interface } => {
            let status = crate::wireguard::connector::WireGuardConnector::status(&interface).await?;
            println!("{}", status);
        }
        WireguardCommands::Disconnect { interface } => {
            let status = crate::wireguard::connector::WireGuardConnector::disconnect(&interface).await?;
            println!("{}", status);
        }
    }
    Ok(())
}
