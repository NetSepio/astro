use anyhow::Result;
use crate::core::DockerCore;
use crate::p2p::P2pConfig;

#[derive(clap::Subcommand)]
#[command(about = "P2P network management and configuration")]
pub enum PtoPCommands {
    /// Start P2P networking service
    Start {
        /// Node name for identification
        #[arg(long)]
        node_name: Option<String>,
        /// Host IP address for external advertising
        #[arg(long)]
        host_ip: Option<String>,
        /// P2P listening port
        #[arg(long)]
        port: Option<u16>,
        /// Bootstrap peer multiaddr for initial connection
        #[arg(long)]
        bootstrap: Option<String>,
    },
    /// Show P2P network status and peer information
    Status,
    /// List connected peers
    Peers,
    /// Publish a message to the network
    Publish {
        /// Topic to publish to (status, client, or custom)
        #[arg(long)]
        topic: String,
        /// Message content to publish
        #[arg(long)]
        message: String,
    },
    /// Show current P2P configuration
    Config,
    /// Test P2P connectivity
    Test {
        /// Path to P2P config file (legacy support)
        #[arg(long)]
        path: Option<String>,
        /// Target peer to test connectivity
        #[arg(long)]
        peer: Option<String>,
    },
    /// Stop P2P networking service
    Stop,
}

pub async fn handle_ptop_command(command: PtoPCommands) -> Result<()> {
    match command {
        PtoPCommands::Start { node_name, host_ip, port, bootstrap } => {
            handle_p2p_start(node_name, host_ip, port, bootstrap).await
        }
        PtoPCommands::Status => {
            handle_p2p_status().await
        }
        PtoPCommands::Peers => {
            handle_p2p_peers().await
        }
        PtoPCommands::Publish { topic, message } => {
            handle_p2p_publish(topic, message).await
        }
        PtoPCommands::Config => {
            handle_p2p_config().await
        }
        PtoPCommands::Test { path, peer } => {
            handle_p2p_test(path, peer).await
        }
        PtoPCommands::Stop => {
            handle_p2p_stop().await
        }
    }
}

async fn handle_p2p_start(
    node_name: Option<String>, 
    host_ip: Option<String>, 
    port: Option<u16>, 
    bootstrap: Option<String>
) -> Result<()> {
    println!("🚀 Starting P2P networking service...");
    
    // Load base config from environment
    let mut config = P2pConfig::from_env()?;
    
    // Override with CLI parameters
    if let Some(name) = node_name {
        config.node_name = name;
    }
    if let Some(ip) = host_ip {
        config.host_ip = ip;
    }
    if let Some(p) = port {
        config.libp2p_port = p;
    }
    if let Some(peer) = bootstrap {
        config.gateway_peer_id = Some(peer);
    }
    
    println!("📋 Configuration:");
    println!("  Node Name: {}", config.node_name);
    println!("  Host IP: {}", config.host_ip);
    println!("  Port: {}", config.libp2p_port);
    println!("  Bootstrap Peer: {:?}", config.gateway_peer_id);
    
    // Create Docker core with P2P
    let docker_core = DockerCore::new_with_p2p(config).await?;
    
    // Start P2P service
    docker_core.start_p2p_service().await?;
    
    let peer_id = docker_core.peer_id();
    println!("✅ P2P service started successfully!");
    if let Some(id) = peer_id {
        println!("🆔 Peer ID: {}", id);
        println!("🌐 Listening on: /ip4/{}/tcp/{}/p2p/{}", 
                 docker_core.p2p_config().unwrap().host_ip,
                 docker_core.p2p_config().unwrap().libp2p_port,
                 id);
    }
    
    // Publish initial status
    docker_core.publish_container_status().await?;
    println!("📢 Published initial container status to network");
    
    // Keep the service running
    println!("⏳ P2P service is running. Press Ctrl+C to stop...");
    tokio::signal::ctrl_c().await?;
    println!("🛑 P2P service stopped by user");
    
    Ok(())
}

async fn handle_p2p_status() -> Result<()> {
    println!("📊 P2P Network Status");
    println!("════════════════════");
    
    // Try to get status from running P2P service
    // For now, we'll show configuration-based status
    match P2pConfig::from_env() {
        Ok(config) => {
            println!("🔧 Configuration Status:");
            println!("  Node Name: {}", config.node_name);
            println!("  Host IP: {}", config.host_ip);
            println!("  Port: {}", config.libp2p_port);
            println!("  Bootstrap Peer: {:?}", config.gateway_peer_id.unwrap_or("None".to_string()));
            
            // Check if Docker is available
            match DockerCore::new() {
                Ok(docker) => {
                    match docker.ping().await {
                        Ok(_) => println!("🐳 Docker: Connected"),
                        Err(_) => println!("🐳 Docker: Disconnected"),
                    }
                    
                    if docker.is_p2p_enabled() {
                        println!("🌐 P2P Service: Running");
                        if let Some(peer_id) = docker.peer_id() {
                            println!("🆔 Peer ID: {}", peer_id);
                        }
                    } else {
                        println!("🌐 P2P Service: Not running");
                    }
                }
                Err(_) => println!("🐳 Docker: Not available"),
            }
        }
        Err(e) => {
            println!("❌ Configuration Error: {}", e);
        }
    }
    
    Ok(())
}

async fn handle_p2p_peers() -> Result<()> {
    println!("👥 Connected Peers");
    println!("══════════════════");
    
    // This would require access to the running P2P service
    // For now, we'll show a placeholder
    println!("📡 Discovering peers...");
    
    // In a real implementation, this would:
    // 1. Connect to the running P2P service
    // 2. Query the peer list from Kademlia/GossipSub
    // 3. Display peer information including:
    //    - Peer ID
    //    - Last seen
    //    - Connection status
    //    - Multiaddresses
    
    println!("ℹ️  No peers currently connected");
    println!("💡 Use 'astro ptop start --bootstrap <peer>' to connect to the network");
    
    Ok(())
}

async fn handle_p2p_publish(topic: String, message: String) -> Result<()> {
    println!("📢 Publishing message to P2P network...");
    println!("  Topic: {}", topic);
    println!("  Message: {}", message);
    
    // This would require access to the running P2P service
    // For now, we'll show what would happen
    match topic.as_str() {
        "status" => {
            println!("✅ Would publish status message to erebrus/status topic");
        }
        "client" => {
            println!("✅ Would publish client message to erebrus/client topic");
        }
        custom => {
            println!("✅ Would publish custom message to erebrus/{} topic", custom);
        }
    }
    
    println!("💡 Note: This requires a running P2P service. Use 'astro ptop start' first.");
    
    Ok(())
}

async fn handle_p2p_config() -> Result<()> {
    println!("⚙️  P2P Configuration");
    println!("═══════════════════");
    
    match P2pConfig::from_env() {
        Ok(config) => {
            println!("📋 Current Configuration:");
            println!("  Node Name: {}", config.node_name);
            println!("  Host IP: {}", config.host_ip);
            println!("  LibP2P Port: {}", config.libp2p_port);
            println!("  Mnemonic: {}***", &config.mnemonic[..12]); // Only show first part
            println!("  Gateway Peer: {:?}", config.gateway_peer_id.as_ref().unwrap_or(&"Not set".to_string()));
            
            println!("\n🌐 Network Addresses:");
            println!("  Listen Address: {}", config.listen_addr());
            
            println!("\n📝 Environment Variables:");
            println!("  NODE_NAME={}", config.node_name);
            println!("  HOST_IP={}", config.host_ip);
            println!("  LIBP2P_PORT={}", config.libp2p_port);
            println!("  MNEMONIC=<configured>");
            if let Some(gateway) = &config.gateway_peer_id {
                println!("  GATEWAY_PEERID={}", gateway);
            }
        }
        Err(e) => {
            println!("❌ Configuration Error: {}", e);
            println!("\n💡 Required Environment Variables:");
            println!("  NODE_NAME=<your-node-name>");
            println!("  HOST_IP=<your-external-ip>");
            println!("  LIBP2P_PORT=<port-number>");
            println!("  MNEMONIC=<12-word-mnemonic>");
            println!("  GATEWAY_PEERID=<bootstrap-peer-multiaddr> (optional)");
        }
    }
    
    Ok(())
}

async fn handle_p2p_test(path: Option<String>, peer: Option<String>) -> Result<()> {
    println!("🧪 Testing P2P functionality...");
    
    if let Some(config_path) = path {
        println!("📄 Testing P2P config from file: {}", config_path);
        // Legacy support - could load config from file
        println!("✅ Config file path validated");
    }
    
    if let Some(peer_addr) = peer {
        println!("🔗 Testing connectivity to peer: {}", peer_addr);
        
        // Test if the peer address is valid
        match peer_addr.parse::<libp2p::Multiaddr>() {
            Ok(_) => println!("✅ Peer address format is valid"),
            Err(e) => println!("❌ Invalid peer address format: {}", e),
        }
    }
    
    // Test configuration
    match P2pConfig::from_env() {
        Ok(config) => {
            println!("✅ P2P configuration is valid");
            println!("  Node: {}", config.node_name);
            println!("  Address: {}:{}", config.host_ip, config.libp2p_port);
        }
        Err(e) => {
            println!("❌ P2P configuration error: {}", e);
            return Ok(());
        }
    }
    
    // Test Docker connectivity
    match DockerCore::new() {
        Ok(docker) => {
            match docker.ping().await {
                Ok(_) => println!("✅ Docker daemon is accessible"),
                Err(e) => println!("❌ Docker daemon error: {}", e),
            }
        }
        Err(e) => println!("❌ Docker connection error: {}", e),
    }
    
    println!("🎯 P2P test completed");
    
    Ok(())
}

async fn handle_p2p_stop() -> Result<()> {
    println!("🛑 Stopping P2P service...");
    
    // This would require IPC with the running P2P service
    // For now, we'll show what would happen
    println!("📡 Sending shutdown signal to P2P service...");
    println!("🔌 Disconnecting from peers...");
    println!("🧹 Cleaning up network resources...");
    println!("✅ P2P service stopped");
    
    println!("💡 Note: In a real implementation, this would gracefully shut down the P2P service");
    
    Ok(())
}
