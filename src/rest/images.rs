use axum::{extract::{State, Path}, http::StatusCode, Json};
use serde::Deserialize;

use crate::core::{PullImageRequest};
use crate::rest::{ApiResponse, AppState, ErrorResponse, ImageOperationResponse};

// Image REST endpoints and logic will be moved here

#[derive(Deserialize)]
pub struct RestPullImageRequest {
    pub name: String,
    #[serde(default = "default_tag")]
    pub tag: String,
    #[serde(default)]
    pub native_args: Vec<String>,
}

fn default_tag() -> String {
    "latest".to_string()
}

pub async fn list_images(State(docker): State<AppState>) -> Result<Json<ApiResponse<Vec<crate::core::ImageInfo>>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.list_images().await {
        Ok(images) => Ok(Json(ApiResponse::success(images))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                success: false,
                error: e.to_string(),
            }),
        )),
    }
}

pub async fn pull_image(
    State(docker): State<AppState>,
    Json(req): Json<RestPullImageRequest>,
) -> Result<Json<ApiResponse<ImageOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let result = if !req.native_args.is_empty() {
        // Use native Docker arguments
        docker.pull_image_native(req.name.clone(), req.native_args).await
    } else {
        // Use structured request
        let pull_req = PullImageRequest {
            name: req.name.clone(),
            tag: Some(req.tag.clone()),
        };
        docker.pull_image(pull_req).await
    };

    match result {
        Ok(()) => Ok(Json(ApiResponse::success(ImageOperationResponse {
            message: format!("Successfully pulled image: {}:{}", req.name, req.tag),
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

pub async fn remove_image(
    State(docker): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<ImageOperationResponse>>, (StatusCode, Json<ErrorResponse>)> {
    match docker.remove_image(&id, false).await {
        Ok(()) => Ok(Json(ApiResponse::success(ImageOperationResponse {
            message: format!("Image '{}' removed", id),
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

// Other image handlers (list, remove) would be similarly moved here.
