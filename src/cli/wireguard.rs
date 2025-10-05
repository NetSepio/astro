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
        #[arg(long)]
        interface: Option<String>,
    },
    /// Show WireGuard VPN connection status
    Status {
        /// Interface name (default: wg0)
        #[arg(long)]
        interface: Option<String>,
    },
    /// Disconnect from WireGuard VPN
    Disconnect {
        /// Interface name (default: wg0)
        #[arg(long)]
        interface: Option<String>,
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
            let default_interface = crate::config::AppConfig::from_env().ok().map(|c| c.wg_interface_name).unwrap_or_else(|| "wg0".to_string());
            let iface = interface.unwrap_or(default_interface);
            let status = crate::wireguard::connector::WireGuardConnector::connect(&config, &iface, &path).await?;
            println!("{}", status);
        }
        WireguardCommands::Status { interface } => {
            let default_interface = crate::config::AppConfig::from_env().ok().map(|c| c.wg_interface_name).unwrap_or_else(|| "wg0".to_string());
            let iface = interface.unwrap_or(default_interface);
            let status = crate::wireguard::connector::WireGuardConnector::status(&iface).await?;
            println!("{}", status);
        }
        WireguardCommands::Disconnect { interface } => {
            let default_interface = crate::config::AppConfig::from_env().ok().map(|c| c.wg_interface_name).unwrap_or_else(|| "wg0".to_string());
            let iface = interface.unwrap_or(default_interface);
            let status = crate::wireguard::connector::WireGuardConnector::disconnect(&iface).await?;
            println!("{}", status);
        }
    }
    Ok(())
}
