use anyhow::{Result, Context};
use bip32::{ExtendedPrivateKey, secp256k1::SecretKey};
use bip39::Mnemonic as Bip39Mnemonic;
use libp2p::{
    identity::{Keypair, ed25519},

    swarm::{Swarm, NetworkBehaviour}, SwarmBuilder,
    tcp, noise, yamux,
    PeerId,
    gossipsub::{self, MessageAuthenticity, ValidationMode, ConfigBuilder, MessageId},
    kad::{self, store::MemoryStore, Mode},
    mdns,

};
use sha2::{Digest, Sha256};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::Duration;
use tracing::{info, debug};

use crate::p2p::config::P2pConfig;

/// Network behavior combining Gossipsub, Kademlia, and mDNS
#[derive(NetworkBehaviour)]
pub struct P2pBehaviour {
    pub gossipsub: gossipsub::Behaviour,
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub mdns: mdns::tokio::Behaviour,
}

/// P2P Host for managing libp2p networking  
pub struct P2pHost {
    pub swarm: Swarm<P2pBehaviour>,
}

impl P2pHost {
    /// Create a new P2P host with the given configuration
    pub async fn new(config: P2pConfig) -> Result<Self> {
        let keypair = generate_ed25519_keypair(&config.mnemonic)?;
        let peer_id = PeerId::from(keypair.public());
        
        info!("Local peer id: {}", peer_id);

        // Create network behaviours
        let gossipsub = create_gossipsub_behaviour(&keypair)?;
        let kademlia = create_kademlia_behaviour(peer_id);
        let mdns = mdns::tokio::Behaviour::new(
            mdns::Config::default(),
            peer_id,
        )?;

        let behaviour = P2pBehaviour {
            gossipsub,
            kademlia,
            mdns,
        };

        // Build swarm
        let swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_behaviour(|_key| behaviour)?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        Ok(Self { swarm })
    }

    /// Start listening on the configured port




    async fn handle_gossipsub_event(&mut self, event: gossipsub::Event) -> Result<()> {
        match event {
            gossipsub::Event::Message {
                propagation_source: peer_id,
                message_id: _,
                message,
            } => {
                info!(
                    "Got message: {} from {:?}",
                    String::from_utf8_lossy(&message.data),
                    peer_id
                );
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_kademlia_event(&mut self, _event: kad::Event) -> Result<()> {
        // Handle Kademlia events as needed
        Ok(())
    }

    async fn handle_mdns_event(&mut self, event: mdns::Event) -> Result<()> {
        match event {
            mdns::Event::Discovered(list) => {
                for (peer_id, multiaddr) in list {
                    debug!("mDNS discovered a new peer: {}", peer_id);
                    self.swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                    self.swarm.behaviour_mut().kademlia.add_address(&peer_id, multiaddr);
                }
            }
            mdns::Event::Expired(list) => {
                for (peer_id, _multiaddr) in list {
                    debug!("mDNS discover peer has expired: {}", peer_id);
                    self.swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                }
            }
        }
        Ok(())
    }



    /// Handle behaviour event
    pub async fn handle_behaviour_event(&mut self, event: P2pBehaviourEvent) -> Result<()> {
        match event {
            P2pBehaviourEvent::Gossipsub(event) => {
                self.handle_gossipsub_event(event).await?;
            }
            P2pBehaviourEvent::Kademlia(event) => {
                self.handle_kademlia_event(event).await?;
            }
            P2pBehaviourEvent::Mdns(event) => {
                self.handle_mdns_event(event).await?;
            }
        }
        Ok(())
    }


}

/// Generate Ed25519 keypair from mnemonic (deterministic)
fn generate_ed25519_keypair(mnemonic_str: &str) -> Result<Keypair> {
    let mnemonic = Bip39Mnemonic::parse(mnemonic_str)?;
    let seed = mnemonic.to_seed("");

    // Create extended private key
    let xpriv: ExtendedPrivateKey<SecretKey> = ExtendedPrivateKey::new(&seed)
        .context("Failed to create extended private key")?;

    // Derive child key for P2P (using a standard derivation path)
    let child_xpriv = xpriv
        .derive_child(bip32::ChildNumber::new(0, false)?)
        .context("Failed to derive child key")?;

    // Hash the private key bytes to get 32-byte key for Ed25519
    let mut hasher = Sha256::new();
    hasher.update(&child_xpriv.private_key().to_bytes());
    let hash = hasher.finalize();

    // Create Ed25519 keypair from the hash
    let keypair = ed25519::Keypair::from(ed25519::SecretKey::try_from_bytes(hash)?);
    
    Ok(Keypair::from(keypair))
}

/// Create configured Gossipsub behaviour
fn create_gossipsub_behaviour(keypair: &Keypair) -> Result<gossipsub::Behaviour> {
    let gossipsub_config = ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(10))
        .validation_mode(ValidationMode::Strict)
        .message_id_fn(|message: &gossipsub::Message| {
            let mut hasher = DefaultHasher::new();
            message.data.hash(&mut hasher);
            message.topic.hash(&mut hasher);
            MessageId::from(hasher.finish().to_string())
        })
        .build()
        .context("Failed to build Gossipsub config")?;

    gossipsub::Behaviour::new(
        MessageAuthenticity::Signed(keypair.clone()),
        gossipsub_config,
    ).map_err(|e| anyhow::anyhow!("Failed to create gossipsub behaviour: {}", e))
}

/// Create configured Kademlia behaviour
fn create_kademlia_behaviour(peer_id: PeerId) -> kad::Behaviour<MemoryStore> {
    let mut kademlia = kad::Behaviour::new(
        peer_id,
        MemoryStore::new(peer_id),
    );
    kademlia.set_mode(Some(Mode::Server));
    kademlia
}