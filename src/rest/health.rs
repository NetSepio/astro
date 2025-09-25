use axum::{Json, http::StatusCode, extract::State};
use crate::rest::{AppState, ErrorResponse, ApiResponse};

pub async fn health_check(State(docker): State<AppState>) -> Result<Json<ApiResponse<String>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.ping().await {
        Ok(()) => Ok(Json(ApiResponse::success("Docker daemon is healthy and responding".to_string()))),
        Err(e) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                success: false,
                error: format!("Docker daemon is not available: {}", e),
            }),
        )),
    }
}
