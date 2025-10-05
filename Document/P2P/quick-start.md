# Astro P2P Quick Start Guide

## 🚀 Complete P2P Setup and Usage

This guide provides step-by-step commands to get your Astro P2P networking up and running quickly.

---

## 📋 Prerequisites

**Step:** Prerequisites  
**Command:** `cd /var/NetSepio/astro/astro-rs && ls -la target/release/astro && docker ps`  
**Description:** Navigate to project directory, verify astro binary exists, and check Docker is running  
**Snippet:**
```bash
cd /var/NetSepio/astro/astro-rs
ls -la target/release/astro
docker ps
```

---

## Step: 1
**Command:** `./target/release/astro p2p config`  
**Description:** Check current P2P configuration loaded from environment variables  
**Snippet:**
```bash
./target/release/astro p2p config
```

---

## Step: 2  
**Command:** `./target/release/astro p2p test`  
**Description:** Test P2P configuration validity and Docker daemon connectivity  
**Snippet:**
```bash
./target/release/astro p2p test
```

---

## Step: 3
**Command:** `./target/release/astro p2p status`  
**Description:** Check P2P service status (should show "Not running" initially)  
**Snippet:**
```bash
./target/release/astro p2p status
```

---

## Step: 4
**Command:** `nohup ./target/release/astro p2p start --node-name "my-node" --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf" > p2p.log 2>&1 &`  
**Description:** Start P2P service in background with bootstrap peer connection  
**Snippet:**
```bash
nohup ./target/release/astro p2p start \
  --node-name "my-node" \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf" \
  > p2p.log 2>&1 &
```

---

## Step: 5
**Command:** `ps aux | grep "astro p2p start" | grep -v grep`  
**Description:** Verify P2P service is running in background  
**Snippet:**
```bash
ps aux | grep "astro p2p start" | grep -v grep
```

---

## Step: 6
**Command:** `tail -10 p2p.log`  
**Description:** Check P2P service startup log to confirm successful initialization  
**Snippet:**
```bash
tail -10 p2p.log
```

---

## Step: 7
**Command:** `./target/release/astro p2p publish --topic status --message "Node is healthy"`  
**Description:** Publish status message to P2P network erebrus/status topic  
**Snippet:**
```bash
./target/release/astro p2p publish --topic status --message "Node is healthy and operational"
```

---

## Step: 8
**Command:** `./target/release/astro p2p publish --topic metrics --message '{"cpu": 45, "memory": 2.1}'`  
**Description:** Publish JSON metrics data to P2P network erebrus/metrics topic  
**Snippet:**
```bash
./target/release/astro p2p publish --topic metrics --message '{"cpu": 45, "memory": 2.1, "containers": 3}'
```

---

## Step: 9
**Command:** `./target/release/astro p2p publish --topic alerts --message "System alert"`  
**Description:** Publish alert message to P2P network erebrus/alerts topic  
**Snippet:**
```bash
./target/release/astro p2p publish --topic alerts --message "High CPU usage detected on node"
```

---

## Step: 10
**Command:** `./target/release/astro p2p peers`  
**Description:** List all connected peers in the P2P network  
**Snippet:**
```bash
./target/release/astro p2p peers
```

---

## Step: 11
**Command:** `./target/release/astro p2p test --peer "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"`  
**Description:** Test connectivity to specific bootstrap peer and validate peer address format  
**Snippet:**
```bash
./target/release/astro p2p test \
  --peer "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

---

## Step: 12
**Command:** `nc -zv 178.156.141.248 9001`  
**Description:** Test network connectivity to bootstrap peer using netcat  
**Snippet:**
```bash
nc -zv 178.156.141.248 9001
```

---

## Step: 13
**Command:** `./target/release/astro p2p stop`  
**Description:** Gracefully stop P2P service (shows what would happen)  
**Snippet:**
```bash
./target/release/astro p2p stop
```

---

## Step: 14
**Command:** `pkill -f "astro p2p start"`  
**Description:** Force kill running P2P background service  
**Snippet:**
```bash
pkill -f "astro p2p start"
```

---

## 🔄 Complete Workflow Example

**Step:** Complete Workflow  
**Command:** Combined workflow script  
**Description:** End-to-end P2P service setup, testing, and management  
**Snippet:**
```bash
# Navigate and test
cd /var/NetSepio/astro/astro-rs
./target/release/astro p2p test

# Start service
nohup ./target/release/astro p2p start \
  --node-name "my-node" \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf" \
  > p2p.log 2>&1 &

# Publish messages
./target/release/astro p2p publish --topic status --message "Node operational"
./target/release/astro p2p publish --topic metrics --message '{"cpu": 25, "memory": 1.8}'

# Monitor and stop
./target/release/astro p2p peers
tail -10 p2p.log
pkill -f "astro p2p start"
```

---

## 🔧 Environment Configuration

### Required Environment Variables (.env file)
```bash
NODE_NAME=astro-node
HOST_IP=127.0.0.1
LIBP2P_PORT=9002
MNEMONIC=abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
GATEWAY_PEERID=/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf
```

### Custom Configuration Override
```bash
# Override configuration with CLI parameters
./target/release/astro p2p start \
  --node-name "custom-node-name" \
  --host-ip "192.168.1.100" \
  --port 9003 \
  --bootstrap "/ip4/your-bootstrap-peer/tcp/9001/p2p/PEER_ID"
```

---

## 🚨 Troubleshooting

### Check if Port is Available
```bash
# Check if port 9002 is available
netstat -tuln | grep 9002
lsof -i :9002
```

### Kill Any Existing P2P Process
```bash
# Force kill any running astro processes
pkill -9 -f "astro p2p"
```

### Test Network Connectivity
```bash
# Test connection to bootstrap peer
telnet 178.156.141.248 9001
# Or use nc
nc -zv 178.156.141.248 9001
```

### Verify Docker Access
```bash
# Test Docker daemon connection
docker version
docker info
```

### Debug Mode
```bash
# Run with verbose logging
RUST_LOG=debug ./target/release/astro p2p start \
  --node-name "debug-node" \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

---

## 📊 Message Topics Reference

| Topic | Purpose | Example Message |
|-------|---------|----------------|
| `status` | Node health updates | `"Node is healthy"` |
| `metrics` | System metrics | `'{"cpu": 45, "memory": 2.1}'` |
| `alerts` | System alerts | `"High CPU usage detected"` |
| `client` | Client communications | `'{"client_id": "web-01", "status": "connected"}'` |
| `system` | System notifications | `"Maintenance window starting"` |
| `discovery` | Peer discovery | `"New node joined network"` |
| `custom-topic` | User-defined | `"Any custom message"` |

---

## 🔗 Quick Reference Commands

**Step:** Quick Reference  
**Command:** Essential P2P commands  
**Description:** Copy-paste commands for common P2P operations  
**Snippet:**
```bash
# Navigate to project
cd /var/NetSepio/astro/astro-rs

# Test setup
./target/release/astro p2p test

# Start service (background)
nohup ./target/release/astro p2p start --node-name "my-node" \
  --bootstrap "/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf" \
  > p2p.log 2>&1 &

# Publish messages
./target/release/astro p2p publish --topic status --message "Hello P2P Network"
./target/release/astro p2p publish --topic metrics --message '{"cpu": 45, "memory": 2.1}'

# Monitor network
./target/release/astro p2p peers
./target/release/astro p2p status

# Stop service
pkill -f "astro p2p start"
```

---

## 📝 Notes

- **Service State**: The P2P service must be running to publish messages to the network
- **Background vs Foreground**: Use background mode for production, foreground for development/testing
- **Port Conflicts**: Ensure port 9002 (or your configured port) is available
- **Network Access**: Ensure firewall allows connections on the P2P port
- **Bootstrap Peer**: The gateway peer helps join the existing P2P network
- **Message Format**: Messages can be plain text or JSON format
- **Topic Naming**: Topics are automatically prefixed with "erebrus/" namespace

---

*This guide provides everything needed to start using Astro P2P networking. Copy and paste the commands directly into your terminal.*