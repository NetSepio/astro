use anyhow::{Result, Context};
use libp2p::gossipsub::{IdentTopic as Topic, TopicHash};
use libp2p::swarm::Swarm;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::time::{sleep, Duration};
use tracing::{info, warn, error, debug};

use crate::p2p::{
    config::P2pConfig,
    host::P2pBehaviour,
    DISCOVERY_SERVICE_TAG,
};

/// Node status information
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct NodeStatus {
    pub remote_addr: String,
    pub peer_id: String,
    pub start_timestamp: i64,
    pub name: String,
    pub status: String,
}

/// Client information structure (you may need to adapt this based on your client structure)
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ClientInfo {
    pub id: String,
    pub name: String,
    pub status: String,
    // Add other fields as needed based on your Go implementation
}

/// Simple status message
#[derive(Debug, Serialize, Deserialize)]
pub struct StatusMessage {
    pub status: String,
}

/// PubSub service for handling topic-based messaging
pub struct PubSubService {
    /// Status topic for node status updates
    pub status_topic: Option<Topic>,
    /// Client topic for client information
    pub client_topic: Option<Topic>,
    /// Map of subscribed topics
    pub subscribed_topics: HashMap<TopicHash, Topic>,
}

impl PubSubService {
    /// Create a new PubSub service
    pub fn new() -> Self {
        Self {
            status_topic: None,
            client_topic: None,
            subscribed_topics: HashMap::new(),
        }
    }

    /// Start the PubSub service
    pub async fn start(
        &mut self,
        swarm: &mut Swarm<P2pBehaviour>,
        config: &P2pConfig,
        start_timestamp: i64,
    ) -> Result<()> {
        // Create and subscribe to status topic
        let status_topic_string = format!("{}/status", DISCOVERY_SERVICE_TAG);
        let status_topic = Topic::new(status_topic_string);
        
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&status_topic)
            .context("Failed to subscribe to status topic")?;

        info!("Subscribed to status topic: {}", status_topic);
        let status_topic_hash = status_topic.hash();
        self.subscribed_topics.insert(status_topic_hash, status_topic.clone());
        self.status_topic = Some(status_topic.clone());

        // Create and subscribe to client topic
        let client_topic_string = format!("{}/client", DISCOVERY_SERVICE_TAG);
        let client_topic = Topic::new(client_topic_string);
        
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&client_topic)
            .context("Failed to subscribe to client topic")?;

        info!("Subscribed to client topic: {}", client_topic);
        let client_topic_hash = client_topic.hash();
        self.subscribed_topics.insert(client_topic_hash, client_topic.clone());
        self.client_topic = Some(client_topic.clone());

        // Start periodic publishing
        self.start_periodic_publishing(swarm, config, start_timestamp).await;

        Ok(())
    }

    /// Start periodic publishing of status and client information
    async fn start_periodic_publishing(
        &self,
        swarm: &mut Swarm<P2pBehaviour>,
        config: &P2pConfig,
        start_timestamp: i64,
    ) {
        let peer_id = *swarm.local_peer_id();
        let status_topic = self.status_topic.clone();
        let client_topic = self.client_topic.clone();
        let node_name = config.node_name.clone();
        let remote_addr = config.external_addr(&peer_id.to_string());

        // Status publishing task
        if let Some(_topic) = status_topic {
            tokio::spawn(async move {
                // Wait 5 seconds before first publish
                sleep(Duration::from_secs(5)).await;
                
                loop {
                    let node_status = NodeStatus {
                        remote_addr: remote_addr.clone(),
                        peer_id: peer_id.to_string(),
                        start_timestamp,
                        name: node_name.clone(),
                        status: "active".to_string(),
                    };

                    if let Ok(_msg_bytes) = serde_json::to_vec(&node_status) {
                        debug!("Publishing node status: {:?}", node_status);
                        // Note: In a real implementation, you'd need to access the swarm here
                        // This is a simplified version - you might need to use channels or other mechanisms
                        info!("Would publish status message");
                    } else {
                        error!("Failed to serialize node status");
                    }

                    // Wait 30 seconds before next publish
                    sleep(Duration::from_secs(30)).await;
                }
            });
        }

        // Client publishing task
        if let Some(_topic) = client_topic {
            tokio::spawn(async move {
                // Wait 5 seconds before first publish
                sleep(Duration::from_secs(5)).await;
                
                loop {
                    // Here you would read actual client data
                    let clients = vec![
                        ClientInfo {
                            id: "client1".to_string(),
                            name: "Test Client".to_string(),
                            status: "connected".to_string(),
                        }
                    ];

                    if let Ok(_msg_bytes) = serde_json::to_vec(&clients) {
                        debug!("Publishing client info: {:?}", clients);
                        info!("Would publish client message");
                    } else {
                        error!("Failed to serialize client info");
                    }

                    // Wait 60 seconds before next publish
                    sleep(Duration::from_secs(60)).await;
                }
            });
        }
    }

    /// Publish a message to a specific topic
    pub async fn publish_message(
        &self,
        swarm: &mut Swarm<P2pBehaviour>,
        topic: &Topic,
        message: &[u8],
    ) -> Result<()> {
        swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), message)
            .context("Failed to publish message")?;

        debug!("Published message to topic: {}", topic);
        Ok(())
    }

    /// Publish status message
    pub async fn publish_status(
        &self,
        swarm: &mut Swarm<P2pBehaviour>,
        status: &str,
    ) -> Result<()> {
        if let Some(ref topic) = self.status_topic {
            let status_msg = StatusMessage {
                status: status.to_string(),
            };
            let msg_bytes = serde_json::to_vec(&status_msg)
                .context("Failed to serialize status message")?;
            
            self.publish_message(swarm, topic, &msg_bytes).await?;
            info!("Published status: {}", status);
        } else {
            warn!("Status topic not initialized");
        }
        Ok(())
    }


}

impl Default for PubSubService {
    fn default() -> Self {
        Self::new()
    }
}