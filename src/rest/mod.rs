use std::sync::Arc;

pub type AppState = Arc<crate::core::DockerCore>;

#[derive(serde::Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }
}

#[derive(serde::Serialize)]
pub struct ErrorResponse {
    pub success: bool,
    pub error: String,
}

#[derive(serde::Serialize)]
pub struct ContainerOperationResponse {
    pub container_id: String,
    pub message: String,
}

#[derive(serde::Serialize)]
pub struct ImageOperationResponse {
    pub message: String,
}

// Re-export REST modules
pub mod containers;
pub mod images;
pub mod system;
pub mod health;
pub mod server;
pub mod wireguard;
pub mod p2p;
