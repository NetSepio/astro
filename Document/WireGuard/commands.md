# WireGuard Commands Reference

This document provides comprehensive reference for all WireGuard VPN commands in Astro, including syntax, options, examples, and use cases.

## Command Overview

```bash
astro wireguard <SUBCOMMAND> [OPTIONS]
```

### Available Subcommands
- [`test`](#test) - Test and validate WireGuard configuration file
- [`connect`](#connect) - Connect to WireGuard VPN using configuration file
- [`status`](#status) - Show WireGuard VPN connection status
- [`disconnect`](#disconnect) - Disconnect from WireGuard VPN

---

## Commands Detail

### `test`

**Description**: Validates and tests a WireGuard configuration file without establishing a connection.

#### Syntax
```bash
astro wireguard test --path <CONFIG_FILE_PATH>
```

#### Options
| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `--path <PATH>` | String | Yes | Path to WireGuard configuration .conf file |

#### Examples

**Basic Configuration Test**
```bash
# Test a WireGuard configuration file
astro wireguard test --path /etc/wireguard/wg0.conf
```
```
Output:
✅ WireGuard config loaded from file: WireGuardConfig {
    private_key: "cEI7...[truncated]...WIe4=",
    listen_port: Some(51820),
    address: Some("10.0.0.1/24"),
    peers: [
        WireGuardPeer {
            public_key: "K2HF...[truncated]...DYc=",
            endpoint: "vpn.example.com:51820",
            allowed_ips: ["0.0.0.0/0"],
            preshared_key: None
        }
    ]
}
Configuration is valid! ✅
```

**Test Invalid Configuration**
```bash
# Test an invalid configuration file
astro wireguard test --path /path/to/invalid.conf
```
```
Output:
❌ Failed to load WireGuard config: Missing PrivateKey in WireGuard config file
```

**Test Configuration with Multiple Peers**
```bash
# Test configuration with multiple peers
astro wireguard test --path /etc/wireguard/multi-peer.conf
```
```
Output:
✅ WireGuard config loaded from file: WireGuardConfig {
    private_key: "cEI7...[truncated]...WIe4=",
    listen_port: Some(51820),
    address: Some("10.0.0.1/24"),
    peers: [
        WireGuardPeer {
            public_key: "K2HF...[truncated]...DYc=",
            endpoint: "peer1.example.com:51820",
            allowed_ips: ["10.0.0.2/32", "192.168.1.0/24"],
            preshared_key: Some("psk1...")
        },
        WireGuardPeer {
            public_key: "L3MG...[truncated]...EZd=",
            endpoint: "peer2.example.com:51821",
            allowed_ips: ["10.0.0.3/32", "192.168.2.0/24"],
            preshared_key: None
        }
    ]
}
Configuration is valid! ✅
Found 2 peer configurations
```

---

### `connect`

**Description**: Establishes a WireGuard VPN connection using a configuration file.

#### Syntax
```bash
astro wireguard connect --path <CONFIG_FILE_PATH> [--interface <INTERFACE_NAME>]
```

#### Options
| Option | Type | Required | Description | Default |
|--------|------|----------|-------------|---------|
| `--path <PATH>` | String | Yes | Path to WireGuard configuration .conf file | None |
| `--interface <NAME>` | String | No | Interface name for the VPN connection | `wg0` |

#### Examples

**Basic VPN Connection**
```bash
# Connect using default interface (wg0)
astro wireguard connect --path /etc/wireguard/client.conf
```
```
Output:
🔍 Detecting current IP and location...
📍 Current IP: 203.0.113.45 (United States, New York)

[WireGuardConnector] Setting up VPN using wg-quick for reliable routing...
[WireGuardConnector] Config file prepared at: /etc/wireguard/wg0.conf
[WireGuardConnector] VPN interface client.conf brought up successfully with wg-quick
[WireGuardConnector] Waiting for VPN connection to establish...
[WireGuardConnector] Interface client.conf is up and connected to peer

🔍 Detecting IP after VPN connection (attempt 1 of 5)...
📍 Detected IP: 185.232.123.45 (Netherlands, Amsterdam)
✅ IP has changed! VPN connection is working.
🎉 VPN connection successful!
📍 VPN IP: 185.232.123.45 (Netherlands, Amsterdam)

Connected to VPN on interface wg0
```

**Custom Interface Connection**
```bash
# Connect using custom interface name
astro wireguard connect --path /etc/wireguard/server.conf --interface wg-server
```

**Corporate VPN Connection**
```bash
# Connect to corporate VPN
astro wireguard connect \
  --path /home/user/vpn/corporate.conf \
  --interface corp-vpn
```

**Site-to-Site VPN Connection**
```bash
# Establish site-to-site tunnel
astro wireguard connect \
  --path /etc/wireguard/site-to-site.conf \
  --interface site2site
```
```
Output:
🔍 Detecting current IP and location...
📍 Current IP: 192.168.1.100 (Private Network)

[WireGuardConnector] Setting up VPN using wg-quick for reliable routing...
[WireGuardConnector] Config file prepared at: /etc/wireguard/site2site.conf
[WireGuardConnector] VPN interface site-to-site.conf brought up successfully with wg-quick
[WireGuardConnector] Interface site-to-site.conf is up and connected to peer

🔍 Detecting IP after VPN connection (attempt 1 of 5)...
📍 Detected IP: 10.0.0.1 (VPN Network)
✅ VPN connection established successfully!
📍 Site-to-site tunnel active: 10.0.0.1

Connected to VPN on interface site2site
```

---

### `status`

**Description**: Displays the current status of a WireGuard VPN connection.

#### Syntax
```bash
astro wireguard status [--interface <INTERFACE_NAME>]
```

#### Options
| Option | Type | Required | Description | Default |
|--------|------|----------|-------------|---------|
| `--interface <NAME>` | String | No | Interface name to check status | `wg0` |

#### Examples

**Check Default Interface Status**
```bash
# Check status of default interface
astro wireguard status
```
```
Output:
interface: wg0
  public key: K2HFl8mKNv8jJcE7+B2wXYZ1DYc=
  private key: (hidden)
  listening port: 51820

peer: L3MGt9xKpV5YQ2aR8dN2fHg3EZd=
  endpoint: vpn.example.com:51820
  allowed ips: 0.0.0.0/0, ::/0
  latest handshake: 1 minute, 23 seconds ago
  transfer: 15.32 MiB received, 8.71 MiB sent
  persistent keepalive: every 25 seconds

🟢 VPN Status: Connected and Active
📊 Data Transfer: ↓15.32 MiB ↑8.71 MiB
🔄 Last Handshake: 1 minute, 23 seconds ago
```

**Check Custom Interface Status**
```bash
# Check status of specific interface
astro wireguard status --interface wg-corp
```

**Disconnected Interface Status**
```bash
# Check status when not connected
astro wireguard status --interface wg1
```
```
Output:
❌ Interface wg1 is not active
💡 Use 'astro wireguard connect' to establish a VPN connection

Interface wg1
```

**Multiple Peers Status**
```bash
# Check status with multiple peers
astro wireguard status --interface mesh-vpn
```
```
Output:
interface: mesh-vpn
  public key: K2HFl8mKNv8jJcE7+B2wXYZ1DYc=
  private key: (hidden)
  listening port: 51820

peer: L3MGt9xKpV5YQ2aR8dN2fHg3EZd=
  endpoint: peer1.example.com:51820
  allowed ips: 10.0.0.2/32, 192.168.1.0/24
  latest handshake: 45 seconds ago
  transfer: 2.15 MiB received, 1.83 MiB sent
  persistent keepalive: every 25 seconds

peer: M4NHu0yLqW6ZR3bS9eO3gIh4FZe=
  endpoint: peer2.example.com:51821
  allowed ips: 10.0.0.3/32, 192.168.2.0/24
  latest handshake: 2 minutes, 10 seconds ago
  transfer: 892.34 KiB received, 1.12 MiB sent
  persistent keepalive: every 25 seconds

🟢 VPN Status: Multi-peer mesh active
📊 Total Transfer: ↓3.04 MiB ↑2.95 MiB
🔄 Active Peers: 2/2 connected
```

---

### `disconnect`

**Description**: Disconnects from a WireGuard VPN and brings down the interface.

#### Syntax
```bash
astro wireguard disconnect [--interface <INTERFACE_NAME>]
```

#### Options
| Option | Type | Required | Description | Default |
|--------|------|----------|-------------|---------|
| `--interface <NAME>` | String | No | Interface name to disconnect | `wg0` |

#### Examples

**Disconnect Default Interface**
```bash
# Disconnect from default VPN interface
astro wireguard disconnect
```
```
Output:
🔍 Detecting current IP before disconnection...
📍 Current VPN IP: 185.232.123.45 (Netherlands, Amsterdam)

[WireGuardConnector] Bringing down VPN interface wg0...
[WireGuardConnector] VPN interface wg0 brought down successfully

🔍 Detecting IP after VPN disconnection...
📍 Restored IP: 203.0.113.45 (United States, New York)
✅ VPN disconnected successfully!
📍 Connection restored to original network

Disconnected from VPN interface wg0
```

**Disconnect Custom Interface**
```bash
# Disconnect from specific interface
astro wireguard disconnect --interface corp-vpn
```

**Disconnect from Site-to-Site VPN**
```bash
# Disconnect site-to-site tunnel
astro wireguard disconnect --interface site2site
```
```
Output:
[WireGuardConnector] Bringing down VPN interface site2site...
[WireGuardConnector] VPN interface site2site brought down successfully
✅ Site-to-site tunnel disconnected successfully!

Disconnected from VPN interface site2site
```

**Disconnect Already Disconnected Interface**
```bash
# Try to disconnect interface that's already down
astro wireguard disconnect --interface wg-test
```
```
Output:
⚠️  Interface wg-test is not currently active
✅ No active VPN connection to disconnect

Disconnected from VPN interface wg-test
```

---

## REST API Equivalent Commands

### Test Configuration via API
```bash
curl -X POST http://localhost:8080/api/v1/wireguard/test \
  -H "Content-Type: application/json" \
  -d '{
    "path": "/etc/wireguard/client.conf"
  }'
```

### Connect via API
```bash
curl -X POST http://localhost:8080/api/v1/wireguard/connect \
  -H "Content-Type: application/json" \
  -d '{
    "path": "/etc/wireguard/client.conf",
    "interface": "wg0"
  }'
```

### Check Status via API
```bash
curl -X POST http://localhost:8080/api/v1/wireguard/status \
  -H "Content-Type: application/json" \
  -d '{
    "interface": "wg0"
  }'
```

## Environment Variables

### Configuration
```bash
# Default WireGuard interface name
export WG_INTERFACE_NAME="wg0"

# WireGuard configuration directory
export WG_CONF_DIR="/etc/wireguard"

# Enable debug logging
export RUST_LOG="debug"
```

## Common Usage Patterns

### 1. **Daily VPN Usage**
```bash
# Morning: Connect to work VPN
astro wireguard connect --path ~/vpn/work.conf --interface work

# Check connection throughout the day
astro wireguard status --interface work

# Evening: Disconnect
astro wireguard disconnect --interface work
```

### 2. **Testing Multiple Configurations**
```bash
# Test all configurations before deployment
for config in /etc/wireguard/*.conf; do
    echo "Testing $config..."
    astro wireguard test --path "$config"
done
```

### 3. **Automated Connection Script**
```bash
#!/bin/bash
# auto-connect.sh
CONFIG_PATH="/etc/wireguard/client.conf"
INTERFACE="auto-vpn"

# Test configuration first
if astro wireguard test --path "$CONFIG_PATH"; then
    echo "Configuration valid, connecting..."
    astro wireguard connect --path "$CONFIG_PATH" --interface "$INTERFACE"
else
    echo "Configuration invalid, aborting connection"
    exit 1
fi
```

### 4. **Connection Health Monitoring**
```bash
#!/bin/bash
# monitor-vpn.sh
INTERFACE="wg0"

while true; do
    if astro wireguard status --interface "$INTERFACE" | grep -q "Connected and Active"; then
        echo "$(date): VPN connection healthy"
    else
        echo "$(date): VPN connection issue detected"
        # Attempt reconnection
        astro wireguard disconnect --interface "$INTERFACE"
        sleep 5
        astro wireguard connect --path "/etc/wireguard/client.conf" --interface "$INTERFACE"
    fi
    sleep 60
done
```

## Troubleshooting Commands

### Check System WireGuard Tools
```bash
# Verify WireGuard is installed
which wg wg-quick

# Check kernel module
lsmod | grep wireguard

# Check systemd service status
systemctl status wg-quick@wg0
```

### Network Diagnostics
```bash
# Check routing after connection
ip route show table all

# Verify DNS resolution through VPN
nslookup google.com

# Test connectivity to VPN endpoint
ping -c 4 vpn.example.com

# Check firewall rules
iptables -L -n -v
```

### Configuration Validation
```bash
# Manual config validation with wg-quick
wg-quick up /etc/wireguard/test.conf --dry-run

# Check configuration syntax
wg show wg0 dump

# Validate keys
echo "$PRIVATE_KEY" | wg genkey | wg pubkey
```

---

*This command reference provides comprehensive coverage of all WireGuard VPN functionality in Astro. For conceptual information and deployment scenarios, refer to the overview.md and use-cases.md documentation.*