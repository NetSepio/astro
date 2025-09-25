use anyhow::{Result, Context};
use std::env;
use tracing::warn;

/// Configuration for P2P networking
#[derive(Debug, Clone)]
pub struct P2pConfig {
    /// Node name for identification
    pub node_name: String,
    /// Host IP address
    pub host_ip: String,
    /// LibP2P port
    pub libp2p_port: u16,
    /// Mnemonic for deterministic peer ID generation
    pub mnemonic: String,
    /// Gateway peer ID for bootstrapping
    pub gateway_peer_id: Option<String>,
}

impl P2pConfig {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        // Load .env file if it exists
        dotenv::dotenv().ok();

        let node_name = env::var("NODE_NAME")
            .unwrap_or_else(|_| {
                warn!("NODE_NAME not set, using default");
                "astro-node".to_string()
            });

        let host_ip = env::var("HOST_IP")
            .unwrap_or_else(|_| {
                warn!("HOST_IP not set, using default");
                "127.0.0.1".to_string()
            });

        let libp2p_port = env::var("LIBP2P_PORT")
            .unwrap_or_else(|_| "9002".to_string())
            .parse::<u16>()
            .context("Failed to parse LIBP2P_PORT")?;

        let mnemonic = env::var("MNEMONIC")
            .unwrap_or_else(|_| {
                warn!("MNEMONIC not set, using default mnemonic");
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string()
            });

        let gateway_peer_id = env::var("GATEWAY_PEERID").ok();

        Ok(Self {
            node_name,
            host_ip,
            libp2p_port,
            mnemonic,
            gateway_peer_id,
        })
    }



    /// Get the listen address for libp2p
    pub fn listen_addr(&self) -> String {
        format!("/ip4/0.0.0.0/tcp/{}", self.libp2p_port)
    }

    /// Get the external address for advertising
    pub fn external_addr(&self, peer_id: &str) -> String {
        format!("/ip4/{}/tcp/{}/p2p/{}", self.host_ip, self.libp2p_port, peer_id)
    }
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            node_name: "astro-node".to_string(),
            host_ip: "127.0.0.1".to_string(),
            libp2p_port: 9002,
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
            gateway_peer_id: None,
        }
    }
}