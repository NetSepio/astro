pub mod host;
pub mod discovery;
pub mod pubsub;
pub mod config;

use anyhow::Result;
use libp2p::{PeerId, futures::StreamExt};
use std::time::Duration;
use tracing::{info, error};

pub use host::*;
pub use discovery::*;
pub use pubsub::*;
pub use config::*;

/// Discovery interval for finding other peers via DHT
pub const DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);

/// Service tag used in DHT advertisements for peer discovery
pub const DISCOVERY_SERVICE_TAG: &str = "erebrus";

/// P2P service that manages libp2p networking
pub struct P2pService {
    pub config: P2pConfig,
    pub host: Option<P2pHost>,
    pub discovery: Discovery,
    pub pubsub: PubSubService,
    pub start_timestamp: i64,
}

impl P2pService {
    /// Create a new P2P service with configuration
    pub fn new(config: P2pConfig) -> Self {
        let start_timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        Self {
            config,
            host: None,
            discovery: Discovery::new(),
            pubsub: PubSubService::new(),
            start_timestamp,
        }
    }

    /// Initialize the P2P service
    pub async fn init(&mut self) -> Result<()> {
        info!("Initializing P2P service with config: {:?}", self.config);

        // Create libp2p host
        let mut host = P2pHost::new(self.config.clone()).await?;
        let peer_id = *host.swarm.local_peer_id();
        
        info!("P2P Host created with peer ID: {}", peer_id);
        
        // Start discovery and pubsub
        self.discovery.start(&mut host.swarm, &self.config).await?;
        self.pubsub.start(&mut host.swarm, &self.config, self.start_timestamp).await?;

        self.host = Some(host);

        Ok(())
    }

    /// Get the peer ID of this node
    pub fn peer_id(&self) -> Option<PeerId> {
        self.host.as_ref().map(|h| *h.swarm.local_peer_id())
    }

    /// Run the P2P service event loop
    pub async fn run(&mut self) -> Result<()> {
        if let Some(ref mut host) = self.host {
            loop {
                match host.swarm.select_next_some().await {
                    libp2p::swarm::SwarmEvent::Behaviour(event) => {
                        // Handle the event directly in host
                        host.handle_behaviour_event(event).await?;
                    }
                    libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } => {
                        info!("Listening on {:?}", address);
                    }
                    libp2p::swarm::SwarmEvent::ConnectionEstablished {
                        peer_id, endpoint, ..
                    } => {
                        info!("Connection established with {:?} via {:?}", peer_id, endpoint);
                    }
                    libp2p::swarm::SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                        info!("Connection with {:?} closed: {:?}", peer_id, cause);
                    }
                    _ => {}
                }
            }
        } else {
            error!("P2P service not initialized");
        }
        Ok(())
    }



    /// Publish a status message
    pub async fn publish_status(&mut self, status: &str) -> Result<()> {
        if let Some(ref mut host) = self.host {
            self.pubsub.publish_status(&mut host.swarm, status).await?;
        }
        Ok(())
    }


}