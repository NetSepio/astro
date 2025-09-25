use axum::{Json, http::StatusCode, extract::State};
use crate::rest::{ApiResponse, AppState, ErrorResponse};

pub async fn system_info(State(docker): State<AppState>) -> Result<Json<ApiResponse<crate::core::SystemInfo>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.get_system_info().await {
        Ok(info) => Ok(Json(ApiResponse::success(info))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}
