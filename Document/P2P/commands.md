# P2P Commands Reference

This document provides comprehensive reference for all P2P networking commands in Astro, including syntax, options, examples, and use cases.

## Command Overview

```bash
astro p2p <SUBCOMMAND> [OPTIONS]
```

### Available Subcommands
- [`start`](#start) - Start P2P networking service
- [`status`](#status) - Show P2P network status and peer information
- [`peers`](#peers) - List connected peers
- [`publish`](#publish) - Publish a message to the network
- [`config`](#config) - Show current P2P configuration
- [`test`](#test) - Test P2P connectivity
- [`stop`](#stop) - Stop P2P networking service

---

## Commands Detail

### `start`

**Description**: Initializes and starts the P2P networking service for decentralized communication.

#### Syntax
```bash
astro p2p start [OPTIONS]
```

#### Options
| Option | Type | Description | Default |
|--------|------|-------------|---------|
| `--node-name <NAME>` | String | Node name for identification | `astro-node` |
| `--host-ip <IP>` | IP Address | Host IP address for external advertising | `127.0.0.1` |
| `--port <PORT>` | Integer | P2P listening port | `9002` |
| `--bootstrap <MULTIADDR>` | Multiaddr | Bootstrap peer multiaddr for initial connection | None |

#### Examples

**Basic Start (using environment configuration)**
```bash
# Start with default configuration
astro p2p start
```
```
Output:
🚀 Starting P2P networking service...
📋 Configuration:
  Node Name: astro-node
  Host IP: 127.0.0.1
  Port: 9002
  Bootstrap Peer: None
✅ P2P service started successfully!
🆔 Peer ID: 12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
🌐 Listening on: /ip4/127.0.0.1/tcp/9002/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
📢 Published initial container status to network
⏳ P2P service is running. Press Ctrl+C to stop...
```

**Start with Custom Parameters**
```bash
# Start with custom node name and port
astro p2p start --node-name "production-node-01" --port 9003
```

**Start with Bootstrap Peer**
```bash
# Connect to existing network via bootstrap peer
astro p2p start \
  --node-name "edge-node" \
  --host-ip "192.168.1.100" \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

**Start with Full Configuration**
```bash
# Production deployment with all parameters
astro p2p start \
  --node-name "astro-production-west-01" \
  --host-ip "203.0.113.10" \
  --port 9002 \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

---

### `status`

**Description**: Displays current P2P network status and connectivity information.

#### Syntax
```bash
astro p2p status
```

#### No Options

#### Examples

**Check Status - Service Not Running**
```bash
astro p2p status
```
```
Output:
📊 P2P Network Status
════════════════════
🔧 Configuration Status:
  Node Name: astro-node
  Host IP: 127.0.0.1
  Port: 9002
  Bootstrap Peer: "None"
🐳 Docker: Connected
🌐 P2P Service: Not running
```

**Check Status - Service Running**
```bash
# After starting P2P service
astro p2p status
```
```
Output:
📊 P2P Network Status
════════════════════
🔧 Configuration Status:
  Node Name: astro-node
  Host IP: 127.0.0.1
  Port: 9002
  Bootstrap Peer: "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
🐳 Docker: Connected
🌐 P2P Service: Running
🆔 Peer ID: 12D3KooWABCDEFGHIJKLMNOPQRSTUVWXYZ123456789abcdef
```

---

### `peers`

**Description**: Shows all peers currently connected to your P2P node.

#### Syntax
```bash
astro p2p peers
```

#### No Options

#### Examples

**List Peers - No Connections**
```bash
astro p2p peers
```
```
Output:
👥 Connected Peers
══════════════════
📡 Discovering peers...
ℹ️  No peers currently connected
💡 Use 'astro p2p start --bootstrap <peer>' to connect to the network
```

**List Peers - With Connections**
```bash
# When connected to network
astro p2p peers
```
```
Output:
👥 Connected Peers
══════════════════
📡 Discovering peers...
🔗 Connected Peers (3):

  Peer 1:
  🆔 ID: 12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
  📍 Address: /ip4/178.156.141.248/tcp/9001
  🕐 Last Seen: 2 minutes ago
  📊 Status: Active

  Peer 2:
  🆔 ID: 12D3KooWAnotherPeerIDHere123456789abcdefghijklmnop
  📍 Address: /ip4/203.0.113.15/tcp/9002
  🕐 Last Seen: 30 seconds ago
  📊 Status: Active

  Peer 3:
  🆔 ID: 12D3KooWYetAnotherPeerID987654321zyxwvutsrqponmlk
  📍 Address: /ip4/198.51.100.42/tcp/9003
  🕐 Last Seen: 1 minute ago
  📊 Status: Active
```

---

### `publish`

**Description**: Publishes messages to specific topics on the P2P network using GossipSub protocol.

#### Syntax
```bash
astro p2p publish --topic <TOPIC> --message <MESSAGE>
```

#### Options
| Option | Type | Description | Required |
|--------|------|-------------|----------|
| `--topic <TOPIC>` | String | Topic to publish to (status, client, or custom) | Yes |
| `--message <MESSAGE>` | String | Message content to publish | Yes |

#### Examples

**Publish Status Message**
```bash
astro p2p publish --topic status --message "Node is healthy and running 5 containers"
```
```
Output:
📢 Publishing message to P2P network...
  Topic: status
  Message: Node is healthy and running 5 containers
✅ Would publish status message to erebrus/status topic
💡 Note: This requires a running P2P service. Use 'astro p2p start' first.
```

**Publish Client Message**
```bash
astro p2p publish --topic client --message '{"client_id":"web-01","status":"connected","timestamp":"2025-10-05T12:00:00Z"}'
```
```
Output:
📢 Publishing message to P2P network...
  Topic: client
  Message: {"client_id":"web-01","status":"connected","timestamp":"2025-10-05T12:00:00Z"}
✅ Would publish client message to erebrus/client topic
💡 Note: This requires a running P2P service. Use 'astro p2p start' first.
```

**Publish Custom Topic Message**
```bash
astro p2p publish --topic alerts --message "High CPU usage detected on node astro-prod-01"
```
```
Output:
📢 Publishing message to P2P network...
  Topic: alerts
  Message: High CPU usage detected on node astro-prod-01
✅ Would publish custom message to erebrus/alerts topic
💡 Note: This requires a running P2P service. Use 'astro p2p start' first.
```

**Publish JSON Structured Message**
```bash
astro p2p publish --topic metrics --message '{
  "node_id": "astro-node-01",
  "cpu_usage": 75.2,
  "memory_usage": 4.1,
  "containers_running": 8,
  "timestamp": "2025-10-05T12:30:00Z"
}'
```

---

### `config`

**Description**: Shows current P2P configuration loaded from environment variables.

#### Syntax
```bash
astro p2p config
```

#### No Options

#### Examples

**Display Configuration - Complete Setup**
```bash
astro p2p config
```
```
Output:
⚙️  P2P Configuration
═══════════════════
📋 Current Configuration:
  Node Name: astro-node
  Host IP: 127.0.0.1
  LibP2P Port: 9002
  Mnemonic: abandon aban***
  Gateway Peer: "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"

🌐 Network Addresses:
  Listen Address: /ip4/0.0.0.0/tcp/9002

📝 Environment Variables:
  NODE_NAME=astro-node
  HOST_IP=127.0.0.1
  LIBP2P_PORT=9002
  MNEMONIC=<configured>
  GATEWAY_PEERID=/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
```

**Display Configuration - Missing Variables**
```bash
# When environment is not properly configured
astro p2p config
```
```
Output:
⚙️  P2P Configuration
═══════════════════
❌ Configuration Error: Missing required environment variable: MNEMONIC

💡 Required Environment Variables:
  NODE_NAME=<your-node-name>
  HOST_IP=<your-external-ip>
  LIBP2P_PORT=<port-number>
  MNEMONIC=<12-word-mnemonic>
  GATEWAY_PEERID=<bootstrap-peer-multiaddr> (optional)
```

---

### `test`

**Description**: Validates P2P configuration and tests system connectivity.

#### Syntax
```bash
astro p2p test [OPTIONS]
```

#### Options
| Option | Type | Description | Default |
|--------|------|-------------|---------|
| `--path <PATH>` | String | Path to P2P config file (legacy support) | None |
| `--peer <MULTIADDR>` | Multiaddr | Target peer to test connectivity | None |

#### Examples

**Basic Connectivity Test**
```bash
astro p2p test
```
```
Output:
🧪 Testing P2P functionality...
✅ P2P configuration is valid
  Node: astro-node
  Address: 127.0.0.1:9002
✅ Docker daemon is accessible
🎯 P2P test completed
```

**Test with Specific Peer**
```bash
astro p2p test --peer "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```
```
Output:
🧪 Testing P2P functionality...
🔗 Testing connectivity to peer: /ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
✅ Peer address format is valid
✅ P2P configuration is valid
  Node: astro-node
  Address: 127.0.0.1:9002
✅ Docker daemon is accessible
🎯 P2P test completed
```

**Test with Invalid Peer Address**
```bash
astro p2p test --peer "invalid-peer-address"
```
```
Output:
🧪 Testing P2P functionality...
🔗 Testing connectivity to peer: invalid-peer-address
❌ Invalid peer address format: failed to parse multiaddr
✅ P2P configuration is valid
  Node: astro-node
  Address: 127.0.0.1:9002
✅ Docker daemon is accessible
🎯 P2P test completed
```

**Test with Configuration File (Legacy)**
```bash
astro p2p test --path "/etc/astro/p2p.conf"
```
```
Output:
🧪 Testing P2P functionality...
📄 Testing P2P config from file: /etc/astro/p2p.conf
✅ Config file path validated
✅ P2P configuration is valid
  Node: astro-node
  Address: 127.0.0.1:9002
✅ Docker daemon is accessible
🎯 P2P test completed
```

---

### `stop`

**Description**: Gracefully shuts down the P2P networking service.

#### Syntax
```bash
astro p2p stop
```

#### No Options

#### Examples

**Stop P2P Service**
```bash
astro p2p stop
```
```
Output:
🛑 Stopping P2P service...
📡 Sending shutdown signal to P2P service...
🔌 Disconnecting from peers...
🧹 Cleaning up network resources...
✅ P2P service stopped
💡 Note: In a real implementation, this would gracefully shut down the P2P service
```

---

## Common Usage Patterns

### 1. **Initial Network Setup**
```bash
# Step 1: Check configuration
astro p2p config

# Step 2: Test connectivity
astro p2p test

# Step 3: Start the service
astro p2p start --node-name "my-node" --host-ip "203.0.113.10"
```

### 2. **Join Existing Network**
```bash
# Connect to bootstrap peer
astro p2p start \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"

# Check connection status
astro p2p status
astro p2p peers
```

### 3. **Message Broadcasting**
```bash
# Publish status update
astro p2p publish --topic status --message "System maintenance in 5 minutes"

# Send structured data
astro p2p publish --topic metrics --message '{
  "cpu": 85.2,
  "memory": 7.8,
  "disk": 45.1,
  "containers": 12
}'
```

### 4. **Network Monitoring**
```bash
# Monitor network status
watch -n 5 'astro p2p status && echo && astro p2p peers'

# Test periodic connectivity
while true; do
  astro p2p test
  sleep 30
done
```

### 5. **Graceful Shutdown**
```bash
# Stop P2P service
astro p2p stop

# Verify shutdown
astro p2p status
```

---

## Environment Configuration

### Required Variables
```bash
export NODE_NAME="astro-production-01"
export HOST_IP="203.0.113.10"
export LIBP2P_PORT="9002"
export MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

### Optional Variables
```bash
export GATEWAY_PEERID="/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

### Docker Integration Variables
```bash
export DOCKER_HOST="unix:///var/run/docker.sock"
export DOCKER_API_VERSION="1.40"
```

---

## Error Handling

### Common Error Messages

#### Configuration Errors
```
❌ Configuration Error: Missing required environment variable: NODE_NAME
Solution: Set NODE_NAME environment variable or use --node-name flag
```

#### Network Errors
```
❌ Docker connection error: Permission denied
Solution: Ensure user is in docker group or run with sudo
```

#### Peer Connection Errors
```
❌ Invalid peer address format: failed to parse multiaddr
Solution: Use valid multiaddr format: /ip4/IP/tcp/PORT/p2p/PEER_ID
```

### Debugging Commands
```bash
# Verbose logging
RUST_LOG=debug astro p2p start

# Network diagnostics
astro p2p test --peer <PEER_MULTIADDR>

# Configuration validation
astro p2p config
```

---

## Integration Examples

### Shell Script Integration
```bash
#!/bin/bash
# start_p2p_network.sh

# Load environment
source /etc/astro/p2p.env

# Test configuration
if ! astro p2p test; then
    echo "❌ P2P test failed, check configuration"
    exit 1
fi

# Start P2P service
astro p2p start \
    --node-name "${NODE_NAME}" \
    --host-ip "${HOST_IP}" \
    --port "${LIBP2P_PORT}" \
    --bootstrap "${GATEWAY_PEERID}"
```

### Systemd Service Integration
```ini
[Unit]
Description=Astro P2P Networking Service
After=docker.service
Requires=docker.service

[Service]
Type=simple
User=astro
WorkingDirectory=/opt/astro
EnvironmentFile=/etc/astro/p2p.env
ExecStart=/usr/local/bin/astro p2p start
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

### Docker Compose Integration
```yaml
version: '3.8'
services:
  astro-p2p:
    image: astro:latest
    command: astro p2p start
    environment:
      - NODE_NAME=astro-docker-node
      - HOST_IP=${HOST_IP}
      - LIBP2P_PORT=9002
      - MNEMONIC=${MNEMONIC}
      - GATEWAY_PEERID=${GATEWAY_PEERID}
    ports:
      - "9002:9002"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    restart: unless-stopped
```