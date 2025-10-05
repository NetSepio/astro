# WireGuard VPN Documentation Index

This directory contains comprehensive documentation for the Astro WireGuard VPN networking system.

## 📚 Documentation Structure

### Core Documentation
- **[overview.md](./overview.md)** - Complete WireGuard VPN system overview, architecture, and technical implementation details
- **[commands.md](./commands.md)** - Comprehensive reference for all WireGuard commands with examples and syntax
- **[use-cases.md](./use-cases.md)** - Real-world use cases, deployment scenarios, and practical examples
- **[quick-start.md](./quick-start.md)** - Quick start guide for getting up and running with WireGuard VPN

## 🚀 Quick Start

### 1. Understanding WireGuard VPN
Start with the [overview.md](./overview.md) to understand:
- WireGuard VPN architecture and components
- Security model and cryptographic foundations
- Configuration file format and structure
- Integration with Astro networking system

### 2. Learning Commands
Reference [commands.md](./commands.md) for:
- Complete command syntax and options
- Practical examples with output
- Common usage patterns
- Troubleshooting and debugging

### 3. Real-World Applications
Explore [use-cases.md](./use-cases.md) for:
- 8 comprehensive deployment scenarios
- Configuration examples and scripts
- Best practices and security patterns
- Production deployment examples

### 4. Getting Started Quickly
Follow [quick-start.md](./quick-start.md) for:
- Immediate setup instructions
- Basic configuration examples
- Common connection patterns
- Essential troubleshooting

## 📖 Quick Reference

### Essential Commands
```bash
# Test WireGuard configuration file
astro wireguard test --path /path/to/config.conf

# Connect to VPN using configuration file
astro wireguard connect --path /path/to/config.conf --interface wg0

# Check VPN connection status
astro wireguard status --interface wg0

# Disconnect from VPN
astro wireguard disconnect --interface wg0
```

### Common Configuration
```bash
# Environment variables
export WG_INTERFACE_NAME="wg0"
export WG_CONF_DIR="/etc/wireguard"
```

## 🔧 REST API Endpoints

The WireGuard system also provides REST API endpoints for programmatic access:

```bash
# Test configuration via API
curl -X POST http://localhost:8080/api/v1/wireguard/test \
  -H "Content-Type: application/json" \
  -d '{"path": "/path/to/config.conf"}'

# Connect to VPN via API
curl -X POST http://localhost:8080/api/v1/wireguard/connect \
  -H "Content-Type: application/json" \
  -d '{"path": "/path/to/config.conf", "interface": "wg0"}'

# Check status via API
curl -X POST http://localhost:8080/api/v1/wireguard/status \
  -H "Content-Type: application/json" \
  -d '{"interface": "wg0"}'
```

## 🛡️ Security Features

- **State-of-the-art cryptography**: ChaCha20 for encryption, Poly1305 for authentication
- **Perfect Forward Secrecy**: New session keys for each connection
- **Identity hiding**: Minimal metadata leakage
- **DoS protection**: Built-in protection against denial-of-service attacks
- **Minimal attack surface**: Lean codebase with simple protocol design

## 🌐 Network Integration

WireGuard in Astro integrates seamlessly with:
- **P2P networking**: Secure overlay networks over VPN connections
- **Container management**: VPN-protected container communication
- **Docker integration**: Containerized VPN endpoints
- **Multi-platform support**: Linux, Windows, macOS, mobile platforms

## 📋 Configuration Management

- **Flexible configuration**: Support for standard WireGuard .conf files
- **Environment-based setup**: Configurable paths and interface names
- **Automatic routing**: Intelligent route management with wg-quick
- **IP detection**: Automatic verification of VPN connection establishment
- **Multi-interface support**: Support for multiple simultaneous VPN connections

## 🔍 Monitoring and Diagnostics

- **Real-time status**: Live connection and peer status monitoring
- **IP detection**: Before/after connection IP verification
- **Network diagnostics**: Comprehensive connection testing
- **Logging integration**: Detailed logging for troubleshooting
- **Performance metrics**: Connection quality and throughput monitoring

## 📚 Additional Resources

### Configuration Examples
- Point-to-point VPN connections
- Site-to-site VPN tunnels
- Road warrior (mobile) configurations
- Multi-hop VPN chains

### Best Practices
- Key management and rotation
- Network security considerations
- Performance optimization
- Troubleshooting common issues

### Advanced Topics
- Custom routing configurations
- Integration with existing infrastructure
- Automated deployment scripts
- Monitoring and alerting setup

---

*For detailed information on each topic, please refer to the individual documentation files listed above.*