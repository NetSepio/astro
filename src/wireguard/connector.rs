//! WireGuard VPN connection logic using wireguard-rs
use crate::wireguard::config::WireGuardConfig;
use crate::wireguard::ip_detector::IpDetector;
use anyhow::Result;

pub struct WireGuardConnector;

impl WireGuardConnector {
    /// Prepare config file for wg-quick by ensuring it's accessible when running as root
    fn prepare_config_for_wg_quick(config_path: &str, interface_name: &str) -> Result<String> {
        use std::fs;
        use std::path::Path;
        use crate::config::AppConfig;

        let config_path_obj = Path::new(config_path);

        // Check if the config file exists
        if !config_path_obj.exists() {
            return Err(anyhow::anyhow!("Config file does not exist: {}", config_path));
        }

        // If the config is already in the configured WG_CONF_DIR, use it directly
        let app_cfg = AppConfig::from_env().ok();
        let wg_dir = app_cfg.as_ref().map(|c| c.wg_conf_dir.clone()).unwrap_or_else(|| "/etc/wireguard".to_string());

        if config_path.starts_with(&wg_dir) {
            return Ok(config_path.to_string());
        }

        // Create configured WG_CONF_DIR directory if it doesn't exist
        let etc_wg_dir = Path::new(&wg_dir);
        if !etc_wg_dir.exists() {
            fs::create_dir_all(etc_wg_dir)?;
        }

    // Copy config to WG_CONF_DIR with interface name
    // If the provided interface_name already contains .conf, keep it; else append .conf
    let iface_file = if interface_name.ends_with(".conf") { interface_name.to_string() } else { format!("{}.conf", interface_name) };
    let target_path = format!("{}/{}", wg_dir, iface_file);
        fs::copy(config_path, &target_path)?;

        // Set proper permissions (600, owned by root)
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(&target_path)?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&target_path, permissions)?;

        println!("[WireGuardConnector] Config file prepared at: {}", target_path);
        Ok(target_path)
    }

    pub async fn connect(_config: &WireGuardConfig, interface_name: &str, config_path: &str) -> Result<String> {
        // Get IP info before connection
        println!("🔍 Detecting current IP and location...");
        let original_ip_info = match IpDetector::get_current_ip_info().await {
            Ok(ip_info) => {
                println!("📍 Current IP: {}", IpDetector::format_ip_info(&ip_info));
                Some(ip_info)
            }
            Err(e) => {
                println!("⚠️  Could not detect current IP: {}", e);
                None
            }
        };

        // For more reliable VPN setup, use wg-quick which handles routing automatically
        println!("[WireGuardConnector] Setting up VPN using wg-quick for reliable routing...");

        // Prepare config file for wg-quick (copy to /etc/wireguard/ if needed)
        let prepared_config_path = match Self::prepare_config_for_wg_quick(config_path, interface_name) {
            Ok(path) => path,
            Err(e) => {
                eprintln!("[WireGuardConnector] Failed to prepare config file: {}", e);
                return Err(anyhow::anyhow!("Failed to prepare config file: {}", e));
            }
        };

        // First, ensure any existing interface is down
        // Strip .conf suffix for wg-quick (it expects just the interface name)
        let wg_interface = if interface_name.ends_with(".conf") {
            &interface_name[..interface_name.len() - 5]
        } else {
            interface_name
        };
        let _ = std::process::Command::new("sudo")
            .arg("wg-quick")
            .arg("down")
            .arg(wg_interface)
            .status();

        // Use wg-quick with the prepared config file
        let wg_quick_result = std::process::Command::new("sudo")
            .arg("wg-quick")
            .arg("up")
            .arg(&prepared_config_path)
            .output();

        match wg_quick_result {
            Ok(output) if output.status.success() => {
                println!("[WireGuardConnector] VPN interface {} brought up successfully with wg-quick", interface_name);
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                eprintln!("[WireGuardConnector] wg-quick failed: {}", stderr);
                return Err(anyhow::anyhow!("Failed to bring up VPN interface: {}", stderr));
            }
            Err(e) => {
                eprintln!("[WireGuardConnector] Failed to run wg-quick: {}", e);
                return Err(anyhow::anyhow!("Failed to run wg-quick: {}", e));
            }
        }

        // Wait for VPN to establish
        println!("[WireGuardConnector] Waiting for VPN connection to establish...");
        tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;

        // Verify interface is up
        let wg_check = std::process::Command::new("wg")
            .arg("show")
            .arg(interface_name)
            .output();

        match wg_check {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if stdout.contains("peer:") {
                    println!("[WireGuardConnector] Interface {} is up and connected to peer", interface_name);
                } else {
                    println!("⚠️  Interface {} is up but no peers found", interface_name);
                }
            }
            _ => {
                println!("⚠️  Could not verify interface {} status", interface_name);
            }
        }

        // Retry IP detection to verify VPN is working
        let mut attempts = 0;
        const MAX_ATTEMPTS: u8 = 5;
        let mut vpn_ip_info = None;
        let mut ip_changed = false;

        while attempts < MAX_ATTEMPTS {
            attempts += 1;
            println!("🔍 Detecting IP after VPN connection (attempt {} of {})...", attempts, MAX_ATTEMPTS);

            match IpDetector::get_current_ip_info().await {
                Ok(current_ip_info) => {
                    let current_ip_display = IpDetector::format_ip_info(&current_ip_info);
                    println!("📍 Detected IP: {}", current_ip_display);

                    // Check if IP has changed from original
                    if let Some(ref original) = original_ip_info {
                        if current_ip_info.ip != original.ip {
                            println!("✅ IP has changed! VPN connection is working.");
                            ip_changed = true;
                            vpn_ip_info = Some(current_ip_info);
                            break;
                        } else {
                            println!("⚠️  IP has not changed yet. Waiting longer...");
                        }
                    } else {
                        // If we couldn't get original IP, assume current is VPN IP
                        vpn_ip_info = Some(current_ip_info);
                        break;
                    }
                }
                Err(e) => {
                    println!("⚠️  Could not detect IP (attempt {}): {}", attempts, e);
                }
            }

            if attempts < MAX_ATTEMPTS {
                let wait_time = 3;
                println!("⏳ Waiting {} seconds before next attempt...", wait_time);
                tokio::time::sleep(tokio::time::Duration::from_secs(wait_time)).await;
            }
        }

        // Final result
        if let Some(ip_info) = vpn_ip_info {
            if ip_changed {
                println!("🎉 VPN connection successful!");
                println!("📍 VPN IP: {}", IpDetector::format_ip_info(&ip_info));
            } else {
                println!("⚠️  VPN interface created but IP detection inconclusive.");
                println!("📍 Current IP: {}", IpDetector::format_ip_info(&ip_info));
                println!("💡 The VPN may be connected but routing might need manual verification");
            }
        } else {
            println!("❌ Failed to detect IP after {} attempts.", MAX_ATTEMPTS);
            println!("💡 Check your VPN configuration and network connectivity");
        }

        Ok(format!("Connected to VPN on interface {}", interface_name))
    }

    /// Disconnect from WireGuard VPN
    pub async fn disconnect(interface_name: &str) -> Result<String> {
        println!("🔌 Disconnecting from WireGuard VPN on interface {}...", interface_name);

        // Strip .conf suffix for wg-quick (it expects just the interface name)
        let wg_interface = if interface_name.ends_with(".conf") {
            &interface_name[..interface_name.len() - 5]
        } else {
            interface_name
        };

        // Use wg-quick to bring down the interface
        let wg_quick_result = std::process::Command::new("sudo")
            .arg("wg-quick")
            .arg("down")
            .arg(wg_interface)
            .output();

        match wg_quick_result {
            Ok(output) if output.status.success() => {
                println!("✅ VPN interface {} brought down successfully", interface_name);

                // Get IP info after disconnection to show restored IP
                println!("🔍 Detecting IP after VPN disconnection...");
                match IpDetector::get_current_ip_info().await {
                    Ok(ip_info) => {
                        println!("📍 Restored IP: {}", IpDetector::format_ip_info(&ip_info));
                    }
                    Err(e) => {
                        println!("⚠️  Could not detect current IP: {}", e);
                    }
                }

                Ok(format!("Disconnected from VPN on interface {}", interface_name))
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("is not a WireGuard interface") {
                    println!("ℹ️  Interface {} is not currently connected", interface_name);
                    Ok(format!("Interface {} was not connected", interface_name))
                } else {
                    eprintln!("❌ Failed to bring down VPN interface: {}", stderr);
                    Err(anyhow::anyhow!("Failed to bring down VPN interface: {}", stderr))
                }
            }
            Err(e) => {
                eprintln!("❌ Failed to run wg-quick down: {}", e);
                Err(anyhow::anyhow!("Failed to run wg-quick down: {}", e))
            }
        }
    }

    pub async fn status(interface_name: &str) -> Result<String> {
        use std::process::Command;
        let output = Command::new("wg")
            .arg("show")
            .arg(interface_name)
            .output();
        let mut status_msg;

        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if stdout.contains(interface_name) || !stdout.is_empty() {
                    status_msg = format!("Interface {} is up and connected", interface_name);
                } else {
                    status_msg = format!("Interface {}", interface_name);
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("No such device") || stderr.contains("Operation not permitted") {
                    status_msg = format!("Interface {}", interface_name);
                } else {
                    return Err(anyhow::anyhow!("Failed to query interface status: {}", stderr));
                }
            }
            Err(err) => {
                return Err(anyhow::anyhow!("Failed to run wg show: {}", err));
            }
        }

        // Get current IP information
        println!("🔍 Detecting current IP and location...");
        match IpDetector::get_current_ip_info().await {
            Ok(ip_info) => {
                let ip_display = IpDetector::format_ip_info(&ip_info);
                status_msg = format!("{}\n📍 Current IP: {}", status_msg, ip_display);
            }
            Err(e) => {
                status_msg = format!("{}\n⚠️  Could not detect current IP: {}", status_msg, e);
            }
        }

        Ok(status_msg)
    }
}
