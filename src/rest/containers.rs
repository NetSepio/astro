use axum::{extract::{Path, State}, http::StatusCode, Json};
use serde::Deserialize;

use crate::core::{ContainerInfo, CreateContainerRequest};
use crate::rest::{ApiResponse, AppState, ContainerOperationResponse, ErrorResponse};

fn parse_rest_port_mappings(
    port_strings: Vec<String>,
) -> Result<Option<std::collections::HashMap<String, Option<Vec<bollard::service::PortBinding>>>>, anyhow::Error> {
    if port_strings.is_empty() {
        return Ok(None);
    }
    let mut port_map = std::collections::HashMap::new();
    for port_mapping in port_strings {
        let parts: Vec<&str> = port_mapping.split(':').collect();
        if parts.len() != 2 {
            return Err(anyhow::anyhow!(
                "Invalid port mapping format '{}'. Expected format: 'host:container'",
                port_mapping
            ));
        }
        let host_port = parts[0].parse::<u16>()
            .map_err(|_| anyhow::anyhow!("Invalid host port '{}' in mapping '{}'", parts[0], port_mapping))?;
        let container_port = parts[1].parse::<u16>()
            .map_err(|_| anyhow::anyhow!("Invalid container port '{}' in mapping '{}'", parts[1], port_mapping))?;
        port_map.insert(
            format!("{}/tcp", container_port),
            Some(vec![bollard::service::PortBinding {
                host_ip: Some("0.0.0.0".to_string()),
                host_port: Some(host_port.to_string()),
            }]),
        );
    }
    Ok(Some(port_map))
}

#[derive(Deserialize)]
pub struct RestCreateContainerRequest {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub environment: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub native_args: Vec<String>,
}

pub async fn list_containers(State(docker): State<AppState>) -> Result<Json<ApiResponse<Vec<ContainerInfo>>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.list_containers(true).await {
        Ok(containers) => Ok(Json(ApiResponse::success(containers))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: format!("Failed to list containers: {}", e),
            }),
        )),
    }
}

pub async fn create_container(
    State(docker): State<AppState>,
    Json(req): Json<RestCreateContainerRequest>,
) -> Result<Json<ApiResponse<ContainerOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    if req.name.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                success: false,
                error: "Container name cannot be empty".to_string(),
            }),
        ));
    }
    if req.image.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                success: false,
                error: "Image name cannot be empty".to_string(),
            }),
        ));
    }
    let ports = match parse_rest_port_mappings(req.ports) {
        Ok(ports) => ports,
        Err(e) => return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                success: false,
                error: format!("Invalid port mapping: {}", e),
            }),
        )),
    };
    let volumes = if req.volumes.is_empty() { None } else { Some(req.volumes) };
    let environment = if req.environment.is_empty() { None } else { Some(req.environment) };

    let result = if !req.native_args.is_empty() {
        // Use native Docker arguments
        docker.create_container_native(req.native_args).await
    } else {
        // Use structured request
        let create_req = CreateContainerRequest {
            name: req.name.clone(),
            image: req.image.clone(),
            environment,
            ports,
            volumes,
        };
        docker.create_container(create_req).await
    };

    match result {
        Ok(container_id) => Ok(Json(ApiResponse::success(ContainerOperationResponse {
            container_id: container_id.clone(),
            message: format!("Container '{}' created successfully with ID: {}", req.name, container_id),
        }))),
        Err(e) => {
            let error_msg = format!("Failed to create container '{}': {}", req.name, e);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    success: false,
                    error: error_msg,
                }),
            ))
        }
    }
}

pub async fn start_container(
    State(docker): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ContainerOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.start_container(&id).await {
        Ok(()) => Ok(Json(ApiResponse::success(ContainerOperationResponse {
            container_id: id.clone(),
            message: format!("Container '{}' started", id),
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}

pub async fn stop_container(
    State(docker): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ContainerOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.stop_container(&id).await {
        Ok(()) => Ok(Json(ApiResponse::success(ContainerOperationResponse {
            container_id: id.clone(),
            message: format!("Container '{}' stopped", id),
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}

pub async fn restart_container(
    State(docker): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ContainerOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.restart_container(&id).await {
        Ok(()) => Ok(Json(ApiResponse::success(ContainerOperationResponse {
            container_id: id.clone(),
            message: format!("Container '{}' restarted", id),
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}

pub async fn remove_container(
    State(docker): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ContainerOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.remove_container(&id, false).await {
        Ok(()) => Ok(Json(ApiResponse::success(ContainerOperationResponse {
            container_id: id.clone(),
            message: format!("Container '{}' removed", id),
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}
