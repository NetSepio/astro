# Astro - Docker Management Tool

A Rust-based Docker management tool providing both CLI and REST API interfaces with shared core logic.

## Features

- **Dual Interface**: CLI commands + REST API using the same core logic
- **Complete Docker Operations**: Containers, images, and system management
- **Async Performance**: Built on Tokio for high-performance operations
- **Extensible Architecture**: Easy to add new commands and endpoints

## Quick Start

```bash
# Build
cargo build --release

# CLI Usage
./target/release/astro containers list
./target/release/astro system info

# Start REST API
./target/release/astro rest --port 8080
```

## Prerequisites

- Rust 1.70+
- Docker Engine running
- Docker daemon access (add user to `docker` group)

## CLI Commands

### Containers
```bash
astro containers list [--all]                    # List containers
astro containers create <name> --image <image>   # Create container
astro containers start <id>                      # Start container
astro containers stop <id>                       # Stop container
astro containers restart <id>                    # Restart container
astro containers remove <id> [--force]           # Remove container
```

**Advanced Options:**
```bash
# With port mapping, environment variables, and volumes
astro containers create my_app --image nginx \
  --port 8080:80 \
  --env "ENV=prod" \
  --volume "/host/path:/container/path"
```

### Images
```bash
astro images list                    # List images
astro images pull <name> [--tag]     # Pull image
astro images remove <id> [--force]   # Remove image
```

### System
```bash
astro system info                    # Docker system information
```

### REST API Server
```bash
astro rest [--port <number>]         # Start API server (default: 8080)
```

## REST API

### Start Server
```bash
astro rest --port 8080
```

### Endpoints

**Containers:**
- `GET /containers` - List containers
- `POST /containers` - Create container
- `POST /containers/start/:id` - Start container  
- `POST /containers/stop/:id` - Stop container
- `POST /containers/restart/:id` - Restart container
- `DELETE /containers/:id` - Remove container

**Images:**
- `GET /images` - List images
- `POST /images/pull` - Pull image
- `DELETE /images/:id` - Remove image

**System:**
- `GET /system/info` - System information
- `GET /health` - Health check

### API Examples

**Create Container:**
```bash
curl -X POST http://localhost:8080/containers \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my_nginx",
    "image": "nginx:alpine",
    "ports": ["8080:80"],
    "environment": ["ENV=prod"]
  }'
```

**Pull Image:**
```bash
curl -X POST http://localhost:8080/images/pull \
  -H "Content-Type: application/json" \
  -d '{"name": "ubuntu", "tag": "20.04"}'
```

**Health Check:**
```bash
curl http://localhost:8080/health
```

## Architecture

```
astro-rs/
├── src/
│   ├── main.rs     # Entry point and CLI parsing
│   ├── cli.rs      # CLI command implementations  
│   ├── rest.rs     # REST API routes and handlers
│   └── core.rs     # Core Docker operations (shared logic)
├── examples/       # Usage examples and test scripts
└── README.md       # Documentation
```

**Design Principles:**
- **Shared Core Logic**: Both CLI and REST API use the same `DockerCore` implementation
- **Async First**: All operations are async for better performance  
- **Type Safety**: Leverages Rust's type system for reliability
- **Extensibility**: Easy to add new commands and endpoints

## Dependencies

- `tokio` - Async runtime
- `clap` - CLI framework  
- `axum` - REST API framework
- `bollard` - Docker client
- `anyhow` - Error handling
- `serde` - JSON serialization

## Troubleshooting

**Permission Denied:**
```bash
sudo usermod -aG docker $USER
newgrp docker
```

**Docker Not Running:**
```bash
sudo systemctl start docker
sudo systemctl enable docker
```

## License

MIT License - See [LICENSE](LICENSE) file for details.
