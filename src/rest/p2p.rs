use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use crate::rest::AppState;
use crate::p2p::P2pConfig;

/// P2P network status response
#[derive(Serialize, Deserialize)]
pub struct P2pStatusResponse {
    pub enabled: bool,
    pub peer_id: Option<String>,
    pub node_name: String,
    pub host_ip: String,
    pub port: u16,
    pub connected_peers: u32,
    pub uptime_seconds: u64,
    pub bootstrap_peer: Option<String>,
}

/// Peer information response
#[derive(Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: String,
    pub addresses: Vec<String>,
    pub connection_status: String,
    pub last_seen: Option<u64>,
    pub protocols: Vec<String>,
}

/// List of connected peers
#[derive(Serialize, Deserialize)]
pub struct PeersResponse {
    pub peers: Vec<PeerInfo>,
    pub total_count: u32,
}

/// Message publishing request
#[derive(Serialize, Deserialize)]
pub struct PublishMessageRequest {
    pub topic: String,
    pub message: String,
    pub message_type: Option<String>, // "status", "client", or "custom"
}

/// Message publishing response
#[derive(Serialize, Deserialize)]
pub struct PublishMessageResponse {
    pub success: bool,
    pub message_id: Option<String>,
    pub topic: String,
    pub timestamp: u64,
}

/// P2P configuration response
#[derive(Serialize, Deserialize)]
pub struct P2pConfigResponse {
    pub node_name: String,
    pub host_ip: String,
    pub port: u16,
    pub listen_address: String,
    pub external_address: Option<String>,
    pub bootstrap_peer: Option<String>,
    pub mnemonic_configured: bool,
}

/// P2P service start request
#[derive(Serialize, Deserialize)]
pub struct StartP2pRequest {
    pub node_name: Option<String>,
    pub host_ip: Option<String>,
    pub port: Option<u16>,
    pub bootstrap_peer: Option<String>,
}

/// Generic P2P operation response
#[derive(Serialize, Deserialize)]
pub struct P2pOperationResponse {
    pub success: bool,
    pub message: String,
    pub timestamp: u64,
}

/// Query parameters for peer listing
#[derive(Deserialize)]
pub struct PeersQuery {
    // Currently unused but kept for API compatibility
}

/// Get P2P network status
pub async fn p2p_status(State(docker): State<AppState>) -> Result<Json<P2pStatusResponse>, StatusCode> {
    let config = P2pConfig::from_env().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    
    let peer_id = docker.peer_id().map(|id| id.to_string());
    let enabled = docker.is_p2p_enabled();
    
    let status = P2pStatusResponse {
        enabled,
        peer_id,
        node_name: config.node_name.clone(),
        host_ip: config.host_ip.clone(),
        port: config.libp2p_port,
        connected_peers: 0, // Would need to query actual peer count
        uptime_seconds: 0,  // Would need to track uptime
        bootstrap_peer: config.gateway_peer_id.clone(),
    };
    
    Ok(Json(status))
}

/// Get list of connected peers
pub async fn p2p_peers(
    Query(_params): Query<PeersQuery>,
    State(docker): State<AppState>,
) -> Result<Json<PeersResponse>, StatusCode> {
    if !docker.is_p2p_enabled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    
    // In a real implementation, this would query the P2P service for peer information
    let peers = vec![
        // Example peer data
        PeerInfo {
            peer_id: "12D3KooWExample1".to_string(),
            addresses: vec![
                "/ip4/192.168.1.100/tcp/9002".to_string(),
                "/ip6/::1/tcp/9002".to_string(),
            ],
            connection_status: "connected".to_string(),
            last_seen: Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()),
            protocols: vec!["gossipsub".to_string(), "kad".to_string()],
        }
    ];
    
    let response = PeersResponse {
        total_count: peers.len() as u32,
        peers,
    };
    
    Ok(Json(response))
}

/// Publish a message to the P2P network
pub async fn p2p_publish(
    State(docker): State<AppState>,
    Json(request): Json<PublishMessageRequest>,
) -> Result<Json<PublishMessageResponse>, StatusCode> {
    if !docker.is_p2p_enabled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // In a real implementation, this would publish to the actual P2P network
    match request.topic.as_str() {
        "status" => {
            // Publish status message
            let response = PublishMessageResponse {
                success: true,
                message_id: Some(format!("msg_{}", timestamp)),
                topic: request.topic,
                timestamp,
            };
            Ok(Json(response))
        }
        "client" => {
            // Publish client message
            let response = PublishMessageResponse {
                success: true,
                message_id: Some(format!("msg_{}", timestamp)),
                topic: request.topic,
                timestamp,
            };
            Ok(Json(response))
        }
        _ => {
            // Custom topic
            let response = PublishMessageResponse {
                success: true,
                message_id: Some(format!("msg_{}", timestamp)),
                topic: request.topic,
                timestamp,
            };
            Ok(Json(response))
        }
    }
}

/// Get P2P configuration
pub async fn p2p_config(State(_docker): State<AppState>) -> Result<Json<P2pConfigResponse>, StatusCode> {
    let config = P2pConfig::from_env().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    
    let response = P2pConfigResponse {
        node_name: config.node_name.clone(),
        host_ip: config.host_ip.clone(),
        port: config.libp2p_port,
        listen_address: config.listen_addr(),
        external_address: Some(config.external_addr("PEER_ID")), // Would use actual peer ID
        bootstrap_peer: config.gateway_peer_id.clone(),
        mnemonic_configured: !config.mnemonic.is_empty(),
    };
    
    Ok(Json(response))
}

/// Start P2P service
pub async fn p2p_start(
    State(_docker): State<AppState>,
    Json(_request): Json<StartP2pRequest>,
) -> Result<Json<P2pOperationResponse>, StatusCode> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // In a real implementation, this would start the P2P service
    let response = P2pOperationResponse {
        success: true,
        message: "P2P service start request received. Use CLI for full control.".to_string(),
        timestamp,
    };
    
    Ok(Json(response))
}

/// Stop P2P service
pub async fn p2p_stop(State(docker): State<AppState>) -> Result<Json<P2pOperationResponse>, StatusCode> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    if !docker.is_p2p_enabled() {
        let response = P2pOperationResponse {
            success: false,
            message: "P2P service is not running".to_string(),
            timestamp,
        };
        return Ok(Json(response));
    }
    
    // In a real implementation, this would stop the P2P service
    let response = P2pOperationResponse {
        success: true,
        message: "P2P service stop request received".to_string(),
        timestamp,
    };
    
    Ok(Json(response))
}

/// Get P2P network metrics
pub async fn p2p_metrics(State(docker): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    if !docker.is_p2p_enabled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    
    let metrics = serde_json::json!({
        "network": {
            "connected_peers": 0,
            "total_connections": 0,
            "bytes_sent": 0,
            "bytes_received": 0,
            "messages_sent": 0,
            "messages_received": 0
        },
        "topics": {
            "subscribed_topics": ["erebrus/status", "erebrus/client"],
            "published_messages": 0,
            "received_messages": 0
        },
        "discovery": {
            "dht_peers": 0,
            "mdns_peers": 0,
            "bootstrap_connections": 0
        },
        "uptime_seconds": 0
    });
    
    Ok(Json(metrics))
}

/// Test P2P connectivity to a specific peer
pub async fn p2p_test_peer(
    Path(peer_id): Path<String>,
    State(docker): State<AppState>,
) -> Result<Json<P2pOperationResponse>, StatusCode> {
    if !docker.is_p2p_enabled() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // In a real implementation, this would test connectivity to the peer
    let response = P2pOperationResponse {
        success: true,
        message: format!("Connectivity test initiated for peer: {}", peer_id),
        timestamp,
    };
    
    Ok(Json(response))
}