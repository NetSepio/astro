use axum::{http::StatusCode, Json};
use serde::Deserialize;

use crate::rest::{ErrorResponse, ApiResponse};
use crate::wireguard::config::WireGuardConfig;
use crate::wireguard::connector::WireGuardConnector;
use crate::config::AppConfig;

#[derive(Deserialize)]
pub struct WireGuardConnectRequest {
    pub path: String,
    pub interface: Option<String>,
}


pub async fn wg_test(
    Json(req): Json<WireGuardConnectRequest>,
) -> Result<Json<ApiResponse<WireGuardConfig>>, (StatusCode, Json<ErrorResponse>)> {
    match WireGuardConfig::from_file(&req.path) {
        Ok(config) => Ok(Json(ApiResponse::success(config))),
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                success: false,
                error: format!("Failed to load WireGuard config: {}", e),
            }),
        )),
    }
}

pub async fn wg_connect(
    Json(req): Json<WireGuardConnectRequest>,
) -> Result<Json<ApiResponse<String>>, (StatusCode, Json<ErrorResponse>)> {
    match WireGuardConfig::from_file(&req.path) {
        Ok(config) => {
            // Use configured default interface name if available
            let app_cfg = AppConfig::from_env().ok();
            let default_interface = app_cfg.as_ref().map(|c| c.wg_interface_name.clone()).unwrap_or_else(|| "wg0".to_string());
            let interface = req.interface.clone().unwrap_or_else(|| default_interface);
            match WireGuardConnector::connect(&config, &interface, &req.path).await {
                Ok(status) => Ok(Json(ApiResponse::success(status))),
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        success: false,
                        error: format!("Failed to connect WireGuard VPN: {}", e),
                    }),
                )),
            }
        }
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                success: false,
                error: format!("Failed to load WireGuard config: {}", e),
            }),
        )),
    }
}


// ...existing imports...

#[derive(Deserialize)]
pub struct WireGuardStatusRequest {
    pub interface: String,
}

pub async fn wg_status(
    Json(req): Json<WireGuardStatusRequest>,
) -> Result<Json<ApiResponse<String>>, (StatusCode, Json<ErrorResponse>)> {
    match WireGuardConnector::status(&req.interface).await {
        Ok(status) => Ok(Json(ApiResponse::success(status))),
        Err(_) => Ok(Json(ApiResponse::success(format!("Interface {}", req.interface)))),
    }
}
