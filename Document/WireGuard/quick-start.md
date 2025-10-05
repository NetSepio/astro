# WireGuard VPN Quick Start Guide

This guide will help you get up and running with WireGuard VPN in Astro quickly. Follow these steps to establish your first secure VPN connection.

## Prerequisites

Before you begin, ensure you have:
- Astro installed and configured
- Root/sudo access for VPN operations  
- WireGuard tools installed (`wg` and `wg-quick`)
- A valid WireGuard configuration file

## Installation Check

First, verify that WireGuard is properly installed on your system:

```bash
# Check if WireGuard tools are available
which wg wg-quick

# Check if WireGuard kernel module is loaded
lsmod | grep wireguard

# If not loaded, load the module
sudo modprobe wireguard
```

## Quick Setup (5 Minutes)

### Step 1: Get Your Configuration File

You need a WireGuard configuration file (`.conf` format). Here's a sample structure:

```ini
[Interface]
PrivateKey = YOUR_PRIVATE_KEY_HERE
Address = 10.0.0.2/24
DNS = 8.8.8.8, 8.8.4.4

[Peer]
PublicKey = SERVER_PUBLIC_KEY_HERE
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

Save this as `/etc/wireguard/client.conf` (or your preferred location).

### Step 2: Test Your Configuration

Before connecting, always test your configuration:

```bash
# Test configuration file
astro wireguard test --path /etc/wireguard/client.conf
```

Expected output:
```
✅ WireGuard config loaded from file: WireGuardConfig {
    private_key: "cEI7...[truncated]...WIe4=",
    listen_port: None,
    address: Some("10.0.0.2/24"),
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

### Step 3: Connect to VPN

```bash
# Connect using default interface (wg0)
astro wireguard connect --path /etc/wireguard/client.conf
```

Expected output:
```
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

### Step 4: Verify Connection

```bash
# Check VPN status
astro wireguard status
```

Expected output:
```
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

### Step 5: Test Internet Connectivity

```bash
# Test if internet works through VPN
curl -s https://ipinfo.io/json | jq '.ip, .city, .country'

# Test DNS resolution
nslookup google.com

# Test website access
curl -I https://www.google.com
```

## Common Quick Scenarios

### Scenario 1: Personal VPN for Privacy

**Use Case**: Hide your IP address and encrypt your internet traffic.

```bash
# 1. Get a configuration from your VPN provider
# 2. Test it
astro wireguard test --path ~/Downloads/privacy-vpn.conf

# 3. Connect
astro wireguard connect --path ~/Downloads/privacy-vpn.conf --interface privacy

# 4. Verify your IP changed
curl https://ipinfo.io/ip
```

### Scenario 2: Corporate Remote Access

**Use Case**: Access company resources securely from home.

```bash
# 1. Use company-provided configuration
astro wireguard test --path ~/company/corporate-vpn.conf

# 2. Connect to corporate network
astro wireguard connect --path ~/company/corporate-vpn.conf --interface work

# 3. Access internal resources
ping 192.168.1.10  # company server
curl http://intranet.company.com
```

### Scenario 3: Site-to-Site Connection

**Use Case**: Connect your home lab to a remote server.

```bash
# 1. Configure both ends with appropriate configs
astro wireguard connect --path /etc/wireguard/site-to-site.conf --interface s2s

# 2. Test connectivity to remote network
ping 10.0.1.1  # remote gateway
ping 10.0.1.100  # remote server

# 3. Set up services to use the tunnel
# Services can now communicate securely through the tunnel
```

## Environment Configuration

Set up environment variables for easier management:

```bash
# Add to your ~/.bashrc or ~/.zshrc
export WG_INTERFACE_NAME="wg0"
export WG_CONF_DIR="/etc/wireguard"

# Create configuration directory
sudo mkdir -p /etc/wireguard
sudo chmod 700 /etc/wireguard
```

## One-Line Quick Connect

For frequently used connections, create quick connect scripts:

```bash
# Create quick connect script
cat > ~/bin/vpn-connect << 'EOF'
#!/bin/bash
CONFIG_PATH="${1:-/etc/wireguard/client.conf}"
INTERFACE="${2:-wg0}"

echo "🚀 Quick VPN Connect"
astro wireguard test --path "$CONFIG_PATH" && \
astro wireguard connect --path "$CONFIG_PATH" --interface "$INTERFACE"
EOF

chmod +x ~/bin/vpn-connect

# Usage
~/bin/vpn-connect                                    # Use defaults
~/bin/vpn-connect ~/vpn/work.conf work              # Specify config and interface
```

## Disconnect and Cleanup

```bash
# Disconnect from VPN
astro wireguard disconnect

# Or disconnect specific interface
astro wireguard disconnect --interface work
```

Expected output:
```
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

## Quick Troubleshooting

### Connection Issues

```bash
# Check if WireGuard is running
sudo systemctl status wg-quick@wg0

# Check interface exists
ip link show wg0

# Check routing
ip route show table all | grep wg0

# Check firewall
sudo iptables -L -n -v | grep wg
```

### Configuration Issues

```bash
# Validate configuration manually
sudo wg-quick up /etc/wireguard/client.conf --dry-run

# Check key format
echo "YOUR_PRIVATE_KEY" | wg genkey | wg pubkey

# Test endpoint connectivity
nc -u -v vpn.example.com 51820
```

### Network Issues

```bash
# Test DNS
nslookup google.com 8.8.8.8

# Check for IP leaks
curl https://ipleak.net/json/

# Test different protocols
curl -4 https://ipinfo.io/ip  # IPv4
curl -6 https://ipinfo.io/ip  # IPv6
```

## Configuration Examples

### Basic Client Configuration
```ini
[Interface]
PrivateKey = cEI7bVVgAr1OcfXZOKh+K8QlfMBWIe4=
Address = 10.0.0.2/24

[Peer]
PublicKey = K2HFl8mKNv8jJcE7+B2wXYZ1DYc=
Endpoint = vpn.provider.com:51820
AllowedIPs = 0.0.0.0/0
```

### Split Tunnel Configuration
```ini
[Interface]
PrivateKey = cEI7bVVgAr1OcfXZOKh+K8QlfMBWIe4=
Address = 10.0.0.2/32
Table = off

[Peer]
PublicKey = K2HFl8mKNv8jJcE7+B2wXYZ1DYc=
Endpoint = corporate.vpn.com:51820
AllowedIPs = 192.168.0.0/16, 10.0.0.0/8
```

### Multi-Peer Configuration
```ini
[Interface]
PrivateKey = cEI7bVVgAr1OcfXZOKh+K8QlfMBWIe4=
Address = 10.0.0.2/24

[Peer]
# Primary server
PublicKey = K2HFl8mKNv8jJcE7+B2wXYZ1DYc=
Endpoint = primary.vpn.com:51820
AllowedIPs = 10.0.0.0/24

[Peer]  
# Backup server
PublicKey = L3MGt9xKpV5YQ2aR8dN2fHg3EZd=
Endpoint = backup.vpn.com:51820
AllowedIPs = 10.0.1.0/24
```

## Automation Scripts

### Daily Work VPN
```bash
#!/bin/bash
# work-vpn.sh - Daily work VPN routine

echo "💼 Starting work VPN connection..."

# Morning: Connect to work
astro wireguard connect --path ~/work/corporate.conf --interface work

# Set up work environment
export WORK_VPN_ACTIVE=1
echo "✅ Work VPN active - you can now access corporate resources"

# Optionally start work applications
# slack &
# outlook &
```

### Travel VPN
```bash
#!/bin/bash  
# travel-vpn.sh - Secure connection for travel

LOCATION=$(curl -s ipinfo.io/city 2>/dev/null || echo "Unknown")
echo "📍 Connecting secure VPN from: $LOCATION"

# Use full tunnel for security on untrusted networks
astro wireguard connect --path ~/personal/secure.conf --interface travel

echo "🛡️ Secure VPN active - all traffic encrypted"

# Test for IP leaks
echo "🔍 Checking for IP leaks..."
curl -s https://ipleak.net/json/ | jq '.ip, .country_name'
```

## Next Steps

Now that you have a working VPN connection:

1. **Read the [Overview](./overview.md)** for deeper understanding
2. **Explore [Use Cases](./use-cases.md)** for advanced scenarios  
3. **Check [Commands Reference](./commands.md)** for complete syntax
4. **Set up monitoring and automation** for production use

## Quick Reference Card

```bash
# Essential commands
astro wireguard test --path CONFIG_FILE          # Test config
astro wireguard connect --path CONFIG_FILE      # Connect
astro wireguard status                          # Check status  
astro wireguard disconnect                      # Disconnect

# With custom interface
astro wireguard connect --path CONFIG --interface NAME
astro wireguard status --interface NAME
astro wireguard disconnect --interface NAME

# Environment variables
export WG_INTERFACE_NAME="wg0"
export WG_CONF_DIR="/etc/wireguard"
```

---

*You're now ready to use WireGuard VPN with Astro! For advanced configurations and deployment scenarios, explore the other documentation files in this directory.*