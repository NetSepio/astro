//! WireGuard configuration logic
//! Handles parsing and validation of WireGuard config from JSON

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WireGuardPeer {
    pub public_key: String,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub preshared_key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub listen_port: Option<u16>,
    pub address: Option<String>,
    pub peers: Vec<WireGuardPeer>,
}


impl WireGuardConfig {   
    /// Load WireGuard config from a .conf file (INI format)
    #[allow(dead_code)]
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        use std::fs;
        use anyhow::Context;

        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read WireGuard config file: {}", path))?;

        let mut private_key = String::new();
        let mut listen_port = None;
    let mut peers = Vec::new();
    let mut peer: Option<WireGuardPeer> = None;
    let mut address = None;

        for line in content.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') { continue; }
            match line {
                l if l.starts_with("[Interface]") => {
                    if let Some(p) = peer.take() { peers.push(p); }
                },
                l if l.starts_with("[Peer]") => {
                    if let Some(p) = peer.take() { peers.push(p); }
                    peer = Some(WireGuardPeer {
                        public_key: String::new(),
                        endpoint: String::new(),
                        allowed_ips: Vec::new(),
                        preshared_key: None,
                    });
                },
                _ => {
                    if let Some((key, value)) = line.split_once('=') {
                        let key = key.trim(); let value = value.trim();
                        match key {
                            "PrivateKey" => private_key = value.to_string(),
                            "ListenPort" => listen_port = value.parse().ok(),
                            "Address" => address = Some(value.to_string()),
                            "PublicKey" => if let Some(ref mut p) = peer { p.public_key = value.to_string(); },
                            "Endpoint" => if let Some(ref mut p) = peer { p.endpoint = value.to_string(); },
                            "AllowedIPs" => if let Some(ref mut p) = peer { p.allowed_ips = value.split(',').map(|s| s.trim().to_string()).collect(); },
                            "PresharedKey" => if let Some(ref mut p) = peer { p.preshared_key = Some(value.to_string()); },
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some(p) = peer { peers.push(p); }
        if private_key.is_empty() {
            return Err(anyhow::anyhow!("Missing PrivateKey in WireGuard config file"));
        }
    Ok(WireGuardConfig { private_key, listen_port, address, peers })
    }
}
