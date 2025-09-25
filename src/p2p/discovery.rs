use anyhow::{Result, Context};
use libp2p::{
    Multiaddr, PeerId,
    swarm::Swarm,
    kad::RecordKey,
};
use std::str::FromStr;
use tokio::time::interval;
use tracing::{info, debug, warn};

use crate::p2p::{
    config::P2pConfig,
    host::P2pBehaviour,
    DISCOVERY_INTERVAL,
    DISCOVERY_SERVICE_TAG,
};

/// Discovery service for finding and connecting to peers
pub struct Discovery {
    bootstrap_peers: Vec<Multiaddr>,
}

impl Discovery {
    /// Create a new discovery service
    pub fn new() -> Self {
        Self {
            bootstrap_peers: Vec::new(),
        }
    }

    /// Start the discovery process
    pub async fn start(
        &mut self,
        swarm: &mut Swarm<P2pBehaviour>,
        config: &P2pConfig,
    ) -> Result<()> {
        // Parse bootstrap peers if provided
        if let Some(gateway_peer_id) = &config.gateway_peer_id {
            match self.parse_bootstrap_peer(gateway_peer_id) {
                Ok(multiaddr) => {
                    self.bootstrap_peers.push(multiaddr.clone());
                    info!("Added bootstrap peer: {}", multiaddr);
                }
                Err(e) => {
                    warn!("Failed to parse gateway peer ID: {}", e);
                }
            }
        }

        // Connect to bootstrap peers
        self.connect_to_bootstrap_peers(swarm).await?;

        // Start periodic discovery
        self.start_periodic_discovery(swarm).await;

        // Advertise ourselves
        self.advertise_service(swarm).await?;

        Ok(())
    }

    /// Parse a bootstrap peer string into a Multiaddr
    fn parse_bootstrap_peer(&self, peer_str: &str) -> Result<Multiaddr> {
        let addr = Multiaddr::from_str(peer_str)
            .context("Failed to parse multiaddr")?;
        Ok(addr)
    }

    /// Connect to all configured bootstrap peers
    async fn connect_to_bootstrap_peers(&self, swarm: &mut Swarm<P2pBehaviour>) -> Result<()> {
        for addr in &self.bootstrap_peers {
            match self.extract_peer_info(addr) {
                Ok((peer_id, multiaddr)) => {
                    info!("Attempting to connect to bootstrap peer: {} at {}", peer_id, multiaddr);
                    
                    // Add the peer to Kademlia
                    swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, multiaddr.clone());

                    // Dial the peer
                    match swarm.dial(addr.clone()) {
                        Ok(_) => {
                            info!("Dialing bootstrap peer: {}", peer_id);
                        }
                        Err(e) => {
                            warn!("Failed to dial bootstrap peer {}: {}", peer_id, e);
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed to extract peer info from {}: {}", addr, e);
                }
            }
        }

        Ok(())
    }

    /// Extract peer ID and multiaddr from a full multiaddr
    fn extract_peer_info(&self, addr: &Multiaddr) -> Result<(PeerId, Multiaddr)> {
        let mut base_addr = Multiaddr::empty();
        let mut peer_id_opt = None;

        for protocol in addr.iter() {
            match protocol {
                libp2p::multiaddr::Protocol::P2p(peer_id) => {
                    peer_id_opt = Some(peer_id);
                }
                _ => {
                    base_addr.push(protocol);
                }
            }
        }

        let peer_id = peer_id_opt.context("No peer ID found in multiaddr")?;
        Ok((peer_id, base_addr))
    }

    /// Start periodic peer discovery
    async fn start_periodic_discovery(&self, _swarm: &mut Swarm<P2pBehaviour>) {
        let mut interval = interval(DISCOVERY_INTERVAL);
        
        // Start the discovery loop in the background
        tokio::spawn(async move {
            loop {
                interval.tick().await;
                debug!("Starting periodic peer discovery");
                // The actual discovery will be handled by the Kademlia behaviour
            }
        });
    }

    /// Advertise our service on the DHT
    async fn advertise_service(&self, swarm: &mut Swarm<P2pBehaviour>) -> Result<()> {
        // Bootstrap the Kademlia DHT
        if let Err(e) = swarm.behaviour_mut().kademlia.bootstrap() {
            warn!("Failed to bootstrap Kademlia DHT: {}", e);
        } else {
            info!("Bootstrapped Kademlia DHT");
        }

        // Start providing our service tag
        let service_key = RecordKey::new(&DISCOVERY_SERVICE_TAG);
        swarm
            .behaviour_mut()
            .kademlia
            .start_providing(service_key)
            .context("Failed to start providing service")?;

        info!("Started advertising service: {}", DISCOVERY_SERVICE_TAG);
        Ok(())
    }


}

impl Default for Discovery {
    fn default() -> Self {
        Self::new()
    }
}