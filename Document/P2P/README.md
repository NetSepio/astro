# P2P Documentation Index

This directory contains comprehensive documentation for the Astro P2P networking system.

## 📚 Documentation Structure

### Core Documentation
- **[overview.md](./overview.md)** - Complete P2P system overview, architecture, and technical implementation details
- **[commands.md](./commands.md)** - Comprehensive reference for all P2P commands with examples and syntax
- **[use-cases.md](./use-cases.md)** - Real-world use cases, deployment scenarios, and practical examples

## 🚀 Quick Start

### 1. Understanding P2P
Start with the [overview.md](./overview.md) to understand:
- P2P architecture and components
- Network topology and security model
- Technical implementation details
- Integration with Docker

### 2. Learning Commands
Reference [commands.md](./commands.md) for:
- Complete command syntax and options
- Practical examples with output
- Common usage patterns
- Error handling and debugging

### 3. Real-World Applications
Explore [use-cases.md](./use-cases.md) for:
- 8 comprehensive deployment scenarios
- Implementation scripts and configurations
- Best practices and patterns
- Production deployment examples

## 📖 Quick Reference

### Essential Commands
```bash
# Start P2P service
astro p2p start --node-name "my-node" --host-ip "192.168.1.100"

# Check network status
astro p2p status

# List connected peers
astro p2p peers

# Publish message
astro p2p publish --topic status --message "Node is healthy"

# Test connectivity
astro p2p test

# Show configuration
astro p2p config

# Stop service
astro p2p stop
```

### Environment Setup
```bash
export NODE_NAME="astro-node"
export HOST_IP="192.168.1.100"
export LIBP2P_PORT="9002"
export MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
export GATEWAY_PEERID="/ip4/178.156.141.248/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

## 🎯 Use Case Examples

| Scenario | Description | Key Features |
|----------|-------------|--------------|
| **Edge Computing** | Distributed edge nodes coordination | Decentralized management, real-time updates |
| **Container Orchestration** | Custom container scheduling | Resource coordination, health monitoring |
| **Distributed Monitoring** | Multi-node metrics collection | Automated alerting, threshold management |
| **Multi-Region Deployment** | Geographic distribution | Automatic failover, load balancing |
| **Development Environment** | Developer collaboration | Service sharing, resource coordination |
| **IoT Device Management** | IoT device coordination | Device discovery, remote configuration |
| **Hybrid Cloud** | On-premises + cloud integration | Workload distribution, cost optimization |
| **Disaster Recovery** | Automated DR and failover | Real-time replication, automated recovery |

## 🔧 Technical Specifications

### Network Stack
- **Transport**: LibP2P with TCP/IP
- **Security**: Noise protocol encryption
- **Discovery**: Kademlia DHT
- **Messaging**: GossipSub pub/sub
- **Identity**: Ed25519 keypairs

### Performance Characteristics
- **Peer Capacity**: 100+ concurrent peers
- **Message Throughput**: ~1000 messages/second
- **Latency**: <100ms local network
- **Resource Usage**: ~50MB base memory

### Supported Topics
- `erebrus/status` - Node health and container status
- `erebrus/client` - Client communications
- `erebrus/discovery` - Peer discovery
- `erebrus/system` - System notifications
- `erebrus/<custom>` - User-defined topics

## 🛠️ Development and Deployment

### Local Development
```bash
# Clone and build
git clone <repository>
cd astro-rs
cargo build --release

# Configure environment
cp .env.example .env
# Edit .env with your settings

# Start P2P service
./target/release/astro p2p start
```

### Production Deployment
```bash
# Systemd service
sudo systemctl enable astro-p2p
sudo systemctl start astro-p2p

# Docker deployment
docker run -d \
  --name astro-p2p \
  -p 9002:9002 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e NODE_NAME="production-node" \
  -e HOST_IP="203.0.113.10" \
  astro:latest p2p start
```

### Monitoring and Observability
```bash
# Health checks
astro p2p status
astro p2p test

# Peer monitoring
astro p2p peers

# Log monitoring
journalctl -u astro-p2p -f

# Metrics collection
astro p2p publish --topic metrics --message "$(collect_metrics.sh)"
```

## 🔍 Troubleshooting

### Common Issues
- **Peer Discovery Failures**: Check firewall and NAT configuration
- **Connection Problems**: Verify multiaddress format and network connectivity
- **Message Delivery**: Confirm topic subscriptions and peer connectivity

### Diagnostic Commands
```bash
# Test configuration
astro p2p config
astro p2p test

# Network diagnostics
astro p2p test --peer "/ip4/IP/tcp/PORT/p2p/PEER_ID"

# Verbose logging
RUST_LOG=debug astro p2p start
```

## 📞 Support and Community

### Documentation Updates
This documentation is actively maintained. For updates or corrections:
1. Review the source code in `/src/p2p/` and `/src/cli/ptop.rs`
2. Test changes with the provided examples
3. Update documentation accordingly

### Best Practices
- Always test P2P configuration before production deployment
- Monitor peer connectivity and network health
- Use appropriate topic naming conventions
- Implement proper error handling and retry logic
- Secure your mnemonic and peer identity

### Performance Optimization
- Tune message batch sizes for your use case
- Monitor network bandwidth usage
- Implement message deduplication where needed
- Use appropriate peer discovery intervals
- Consider geographic distribution of bootstrap peers

---

*For specific implementation details, refer to the individual documentation files in this directory.*