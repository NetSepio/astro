use anyhow::{Result, Context};
use std::env;

/// Centralized application configuration loaded from environment/.env
#[derive(Debug, Clone)]
pub struct AppConfig {
    // WireGuard
    pub wg_conf_dir: String,
    pub wg_clients_dir: String,
    pub wg_interface_name: String,
    pub wg_endpoint_port: u16,
    pub wg_ipv4_subnet: String,
    pub wg_ipv6_subnet: String,
    pub wg_dns: String,

    // General
    pub paseto_expiration_hours: u64,
    pub load_config_file: bool,
    pub gateway_wallet: Option<String>,
    pub gateway_peerid: Option<String>,
}

impl AppConfig {
    pub fn from_env() -> Result<Self> {
        // Load .env if present
        dotenv::dotenv().ok();

        let wg_conf_dir = env::var("WG_CONF_DIR").unwrap_or_else(|_| "/etc/wireguard".to_string());
        let wg_clients_dir = env::var("WG_CLIENTS_DIR").unwrap_or_else(|_| format!("{}/clients", wg_conf_dir));
        let wg_interface_name = env::var("WG_INTERFACE_NAME").unwrap_or_else(|_| "wg0.conf".to_string());
        let wg_endpoint_port = env::var("WG_ENDPOINT_PORT").unwrap_or_else(|_| "51820".to_string()).parse::<u16>().context("Failed to parse WG_ENDPOINT_PORT")?;
        let wg_ipv4_subnet = env::var("WG_IPv4_SUBNET").unwrap_or_else(|_| "10.0.0.1/16".to_string());
        let wg_ipv6_subnet = env::var("WG_IPv6_SUBNET").unwrap_or_else(|_| "fd9f:0000::10:0:0:1/64".to_string());
        let wg_dns = env::var("WG_DNS").unwrap_or_else(|_| "1.1.1.1".to_string());

        let paseto_expiration_hours = env::var("PASETO_EXPIRATION_IN_HOURS").unwrap_or_else(|_| "168".to_string()).parse::<u64>().context("Failed to parse PASETO_EXPIRATION_IN_HOURS")?;
        let load_config_file = env::var("LOAD_CONFIG_FILE").unwrap_or_else(|_| "false".to_string()).to_lowercase() == "true";
        let gateway_wallet = env::var("GATEWAY_WALLET").ok();
        let gateway_peerid = env::var("GATEWAY_PEERID").ok();

        Ok(Self {
            wg_conf_dir,
            wg_clients_dir,
            wg_interface_name,
            wg_endpoint_port,
            wg_ipv4_subnet,
            wg_ipv6_subnet,
            wg_dns,
            paseto_expiration_hours,
            load_config_file,
            gateway_wallet,
            gateway_peerid,
        })
    }
}
