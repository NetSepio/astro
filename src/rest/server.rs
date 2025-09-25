use axum::{routing::{get, post}, Router};
use std::sync::Arc;
use tower::ServiceBuilder;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use crate::core::DockerCore;
use crate::rest::{containers, images, system, health, wireguard, p2p, AppState};

pub async fn start_server(port: u16) -> anyhow::Result<()> {
    let docker_core = Arc::new(DockerCore::new()?);
    docker_core.ping().await.map_err(|e| anyhow::anyhow!("Docker daemon not accessible: {}", e))?;
    let app = create_router(docker_core);
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await.map_err(|e| anyhow::anyhow!("Failed to bind to port {}: {}", port, e))?;
    print_startup_info(port);
    axum::serve(listener, app).await.map_err(|e| anyhow::anyhow!("Server error: {}", e))?;
    Ok(())
}

fn create_router(docker_core: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health_check))
        .route("/containers", get(containers::list_containers))
        .route("/containers", post(containers::create_container))
        .route("/containers/start/:id", post(containers::start_container))
        .route("/containers/stop/:id", post(containers::stop_container))
        .route("/containers/restart/:id", post(containers::restart_container))
        .route("/containers/:id", axum::routing::delete(containers::remove_container))
        .route("/images", get(images::list_images))
        .route("/images/pull", post(images::pull_image))
        .route("/images/:id", axum::routing::delete(images::remove_image))
        .route("/system/info", get(system::system_info))
        .route("/wireguard/test", post(wireguard::wg_test))
        .route("/wireguard/connect", post(wireguard::wg_connect))
        .route("/wireguard/status", post(wireguard::wg_status))
        // P2P networking endpoints
        .route("/p2p/status", get(p2p::p2p_status))
        .route("/p2p/peers", get(p2p::p2p_peers))
        .route("/p2p/publish", post(p2p::p2p_publish))
        .route("/p2p/config", get(p2p::p2p_config))
        .route("/p2p/start", post(p2p::p2p_start))
        .route("/p2p/stop", post(p2p::p2p_stop))
        .route("/p2p/metrics", get(p2p::p2p_metrics))
        .route("/p2p/test/:peer_id", post(p2p::p2p_test_peer))
        .layer(
            ServiceBuilder::new()
                .layer(TraceLayer::new_for_http())
                .layer(CorsLayer::permissive()),
        )
        .with_state(docker_core)
}

fn print_startup_info(port: u16) {
    println!("🚀 Astro REST API server listening on http://0.0.0.0:{}", port);
    println!("📖 API Documentation:");
    println!("  📦 Containers:");
    println!("    GET    /containers              - List containers");
    println!("    POST   /containers              - Create container");
    println!("    POST   /containers/start/:id    - Start container");
    println!("    POST   /containers/stop/:id     - Stop container");
    println!("    POST   /containers/restart/:id  - Restart container");
    println!("    DELETE /containers/:id          - Remove container");
    println!("  🖼️  Images:");
    println!("    GET    /images                  - List images");
    println!("    POST   /images/pull             - Pull image");
    println!("    DELETE /images/:id              - Remove image");
    println!("  🐳 System:");
    println!("    GET    /system/info             - System information");
    println!("  💚 Health:");
    println!("    GET    /health                  - Health check");
    println!("  🔒 WireGuard:");
    println!("    POST   /wireguard/test    - Test WireGuard config (.conf.txt path)");
    println!("    POST   /wireguard/connect - Connect WireGuard VPN (.conf.txt path)");
    println!("  🌐 P2P Networking:");
    println!("    GET    /p2p/status              - P2P network status");
    println!("    GET    /p2p/peers               - List connected peers");
    println!("    POST   /p2p/publish             - Publish message to network");
    println!("    GET    /p2p/config              - P2P configuration");
    println!("    POST   /p2p/start               - Start P2P service");
    println!("    POST   /p2p/stop                - Stop P2P service");
    println!("    GET    /p2p/metrics             - P2P network metrics");
    println!("    POST   /p2p/test/:peer_id       - Test peer connectivity");
    println!();
}
