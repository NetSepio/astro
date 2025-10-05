# WireGuard VPN in Astro

## Overview

The Astro WireGuard VPN module provides secure, fast, and modern VPN connectivity using the state-of-the-art WireGuard protocol. This system enables secure tunneling, private networking, and encrypted communication channels for distributed systems and remote access scenarios.

## Architecture

### Core Components

#### 1. WireGuard Protocol Foundation
- **Modern Cryptography**: ChaCha20 for encryption, Poly1305 for authentication, BLAKE2s for hashing
- **Curve25519**: Elliptic curve Diffie-Hellman key exchange
- **HKDF**: HMAC-based key derivation function for perfect forward secrecy
- **Minimal Protocol**: Simple, auditable protocol design with ~4,000 lines of code
- **UDP Transport**: Fast, connectionless transport with built-in roaming support

#### 2. Configuration Management
- **INI Format Parsing**: Standard WireGuard .conf file format support
- **Flexible Structure**: Interface and peer configuration sections
- **Cryptographic Keys**: Private/public key pair management
- **Network Settings**: IP addresses, subnets, and routing configuration
- **Endpoint Management**: Dynamic endpoint resolution and failover

#### 3. Connection Management
```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   Local Node    │     │  WireGuard VPN  │     │  Remote Node    │
│                 │     │    Tunnel       │     │                 │
│  Interface:     │◄───►│                 │◄───►│  Interface:     │
│  wg0            │     │  Encrypted      │     │  wg1            │
│  10.0.0.1/24    │     │  UDP Traffic    │     │  10.0.0.2/24    │
└─────────────────┘     └─────────────────┘     └─────────────────┘
        │                         │                         │
        └─────────────────────────┼─────────────────────────┘
                                  │
                          ┌───────▼───────┐
                          │   Internet    │
                          │  Routing &    │
                          │   Firewall    │
                          └───────────────┘
```

## Key Features

### 1. **Modern Cryptographic Security**
- ChaCha20-Poly1305 authenticated encryption
- Curve25519 elliptic curve cryptography
- Perfect forward secrecy for all sessions
- Identity hiding and minimal metadata leakage
- Built-in protection against known cryptographic attacks

### 2. **High Performance**
- Kernel-space implementation for maximum speed
- Zero-copy packet processing
- Minimal CPU overhead
- Low latency communication
- Efficient bandwidth utilization

### 3. **Simple Configuration**
- Human-readable configuration files
- Minimal configuration parameters
- Automatic key generation
- Self-configuring routing tables
- Easy peer management

### 4. **Network Flexibility**
- Point-to-point connections
- Site-to-site VPN tunnels
- Road warrior (mobile) configurations
- Multi-hop routing support
- NAT traversal and roaming

## Configuration Structure

### Interface Section
The `[Interface]` section defines the local WireGuard interface configuration:

```ini
[Interface]
# Local private key (base64 encoded)
PrivateKey = <base64-private-key>

# Local IP address and subnet
Address = 10.0.0.1/24

# UDP port to listen on (optional)
ListenPort = 51820

# DNS servers (optional)
DNS = 1.1.1.1, 1.0.0.1

# Custom routing table (optional)
Table = off

# Firewall mark (optional)
FwMark = 0x1000
```

### Peer Section
Each `[Peer]` section defines a remote peer configuration:

```ini
[Peer]
# Remote peer's public key
PublicKey = <base64-public-key>

# Allowed IP addresses that can be routed through this peer
AllowedIPs = 10.0.0.2/32, 192.168.1.0/24

# Remote endpoint (IP:port)
Endpoint = vpn.example.com:51820

# Preshared key for additional security (optional)
PresharedKey = <base64-preshared-key>

# Keep-alive interval in seconds (optional)
PersistentKeepalive = 25
```

## Security Model

### 1. **Cryptographic Foundation**
- **ChaCha20**: Stream cipher for bulk encryption
- **Poly1305**: Message authentication code
- **BLAKE2s**: Cryptographic hash function
- **Curve25519**: Key exchange protocol
- **HKDF**: Key derivation for perfect forward secrecy

### 2. **Protocol Security**
- Noise protocol framework implementation
- Mutual authentication between peers
- Replay attack protection
- Forward secrecy for all communications
- DoS protection mechanisms

### 3. **Network Security**
```
Packet Flow Security:
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  Plaintext   │───►│  Encryption  │───►│  UDP Packet  │
│   Packet     │    │ ChaCha20+    │    │  (Internet)  │
│              │    │  Poly1305    │    │              │
└──────────────┘    └──────────────┘    └──────────────┘
        │                   │                   │
        ▼                   ▼                   ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│   Source     │    │  Encrypted   │    │ Destination  │
│ Application  │    │   Tunnel     │    │ Application  │
└──────────────┘    └──────────────┘    └──────────────┘
```

### 4. **Key Management**
- Automatic key rotation and rekeying
- Secure key storage and handling
- Public key distribution mechanisms
- Key validation and verification
- Emergency key revocation procedures

## Integration with Astro

### 1. **CLI Integration**
The WireGuard module integrates seamlessly with the Astro CLI:
- Configuration file validation
- Connection management
- Status monitoring
- Interface control

### 2. **REST API Integration**
RESTful endpoints for programmatic control:
- `/api/v1/wireguard/test` - Configuration validation
- `/api/v1/wireguard/connect` - VPN connection establishment
- `/api/v1/wireguard/status` - Connection status monitoring
- `/api/v1/wireguard/disconnect` - VPN disconnection

### 3. **P2P Network Integration**
WireGuard VPN can be combined with P2P networking for:
- Secure overlay networks
- Private communication channels
- Encrypted peer discovery
- Protected container orchestration

### 4. **Container Integration**
Integration with containerized environments:
- Docker network isolation
- Container-to-container VPN
- Secure service mesh communication
- Multi-host container networking

## Network Topologies

### 1. **Point-to-Point**
Direct connection between two endpoints:
```
┌─────────────┐                    ┌─────────────┐
│   Node A    │◄──── Internet ────►│   Node B    │
│ 10.0.0.1/32 │                    │ 10.0.0.2/32 │
└─────────────┘                    └─────────────┘
```

### 2. **Hub-and-Spoke**
Central hub with multiple remote clients:
```
              ┌─────────────┐
              │ Hub Server  │
              │ 10.0.0.1/24 │
              └──────┬──────┘
                     │
         ┌───────────┼───────────┐
         │           │           │
┌────────▼───┐  ┌────▼────┐  ┌───▼────┐
│  Client A  │  │Client B │  │Client C│
│10.0.0.2/32 │  │10.0.0.3 │  │10.0.0.4│
└────────────┘  └─────────┘  └────────┘
```

### 3. **Site-to-Site**
Connecting entire networks:
```
┌─────────────────┐                ┌─────────────────┐
│   Site A LAN    │                │   Site B LAN    │
│  192.168.1.0/24 │                │  192.168.2.0/24 │
└────────┬────────┘                └────────┬────────┘
         │                                  │
┌────────▼────────┐                ┌───────▼─────────┐
│ WireGuard GW A  │◄──── VPN ────►│ WireGuard GW B  │
│   10.0.0.1/30   │                │   10.0.0.2/30   │
└─────────────────┘                └─────────────────┘
```

### 4. **Mesh Network**
Full mesh connectivity:
```
     ┌─────────────┐
   ┌─│   Node A    │─┐
   │ │ 10.0.0.1/32 │ │
   │ └─────────────┘ │
   │                 │
┌──▼──────────┐     ┌▼─────────────┐
│   Node D    │────►│   Node B     │
│ 10.0.0.4/32 │     │ 10.0.0.2/32  │
└──┬──────────┘     └┬─────────────┘
   │                 │
   │ ┌─────────────┐ │
   └─│   Node C    │─┘
     │ 10.0.0.3/32 │
     └─────────────┘
```

## Performance Characteristics

### 1. **Throughput**
- Near line-rate performance on modern hardware
- Minimal CPU overhead for encryption
- Efficient packet processing pipeline
- Zero-copy operations where possible

### 2. **Latency**
- Low latency overhead (~1-5ms additional)
- Efficient kernel-space implementation
- Minimal protocol handshake overhead
- Fast connection establishment

### 3. **Scalability**
- Efficient handling of thousands of peers
- Linear scaling with peer count
- Minimal memory footprint per connection
- Efficient routing table management

## Troubleshooting

### Common Issues

#### 1. **Connection Failures**
```bash
# Check interface status
wg show wg0

# Verify routing
ip route show table all

# Test connectivity
ping <peer-ip>

# Check firewall
iptables -L -n
```

#### 2. **Key Management**
```bash
# Generate new keypair
wg genkey | tee private.key | wg pubkey > public.key

# Show current configuration
wg showconf wg0

# Validate configuration
wg-quick up wg0 --dry-run
```

#### 3. **Network Configuration**
```bash
# Check interface configuration
ip addr show wg0

# Verify DNS resolution
nslookup <endpoint>

# Test UDP connectivity
nc -u <endpoint> <port>
```

## Advanced Features

### 1. **Dynamic Peer Management**
- Runtime peer addition/removal
- Automatic peer discovery
- Dynamic endpoint updates
- Peer health monitoring

### 2. **Custom Routing**
- Policy-based routing
- Multiple routing tables
- Custom route metrics
- Traffic shaping integration

### 3. **High Availability**
- Automatic failover
- Load balancing
- Connection redundancy
- Health monitoring

### 4. **Monitoring and Metrics**
- Real-time statistics
- Traffic analysis
- Performance metrics
- Security event logging

---

*This overview provides the foundation for understanding WireGuard VPN in Astro. For specific implementation details, command usage, and deployment examples, please refer to the other documentation files in this directory.*