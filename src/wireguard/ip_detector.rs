//! IP detection utilities for getting current IP address and location information

use serde::{Deserialize, Serialize};
use anyhow::Result;

#[derive(Debug, Serialize, Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub hostname: Option<String>,
}

pub struct IpDetector;

impl IpDetector {
    /// Get current IP information from ipinfo.io
    pub async fn get_current_ip_info() -> Result<IpInfo> {
        let client = reqwest::Client::new();
        let response = client
            .get("https://ipinfo.io/json")
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(anyhow::anyhow!("Failed to get IP info: HTTP {}", response.status()));
        }

        let ip_info: IpInfo = response.json().await?;
        Ok(ip_info)
    }

    /// Format IP info for display
    pub fn format_ip_info(ip_info: &IpInfo) -> String {
        let mut parts = vec![ip_info.ip.clone()];

        if let Some(city) = &ip_info.city {
            parts.push(city.clone());
        }

        if let Some(region) = &ip_info.region {
            parts.push(region.clone());
        }

        if let Some(country) = &ip_info.country {
            parts.push(country.clone());
        }

        parts.join(", ")
    }
}
