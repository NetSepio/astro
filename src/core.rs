//! Core Docker operations module providing unified Docker management functionality.
//! 
//! This module contains the shared logic used by both CLI and REST API interfaces,
//! ensuring consistency and avoiding code duplication across the application.

use anyhow::{Context, Result};
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, RemoveContainerOptions,
    StartContainerOptions, StopContainerOptions,
};
use bollard::image::{CreateImageOptions, ListImagesOptions, RemoveImageOptions};
use bollard::Docker;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::default::Default;
use tracing::{info, error};

use crate::p2p::{P2pService, P2pConfig};

/// Core Docker client wrapper providing high-level Docker operations.
/// 
/// This struct encapsulates the Docker client and provides a unified interface
/// for container, image, and system operations used by both CLI and REST API.
#[derive(Clone)]
pub struct DockerCore {
    /// The underlying Docker client from the bollard crate
    client: Docker,
    /// Optional P2P service for distributed communication
    p2p_service: Option<std::sync::Arc<tokio::sync::Mutex<P2pService>>>,
}

/// Container information structure for API responses.
/// 
/// Contains essential metadata about Docker containers with standardized field names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    /// Unique container identifier
    pub id: String,
    /// Human-readable container name
    pub name: String,
    /// Source Docker image
    pub image: String,
    /// Current container state (running, exited, etc.)
    pub state: String,
    /// Detailed status information
    pub status: String,
    /// Unix timestamp of container creation
    pub created: i64,
}

/// Image information structure for API responses.
/// 
/// Contains essential metadata about Docker images with size and creation information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInfo {
    /// Unique image identifier (SHA256 hash)
    pub id: String,
    /// Repository tags associated with the image
    pub repo_tags: Vec<String>,
    /// Image size in bytes
    pub size: i64,
    /// Unix timestamp of image creation
    pub created: i64,
}

/// System information structure for Docker daemon status.
/// 
/// Provides comprehensive system-level information about the Docker environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    /// Number of currently running containers
    pub containers_running: Option<i64>,
    /// Number of paused containers
    pub containers_paused: Option<i64>,
    /// Number of stopped containers
    pub containers_stopped: Option<i64>,
    /// Total number of images
    pub images: Option<i64>,
    /// Docker server version
    pub server_version: Option<String>,
    /// System architecture
    pub architecture: Option<String>,
    /// Operating system information
    pub operating_system: Option<String>,
    /// Docker root directory path
    pub docker_root_dir: Option<String>,
}

/// Container creation parameters with optional configurations.
/// 
/// Defines all possible options for creating a new Docker container,
/// including networking, environment, and storage configurations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateContainerRequest {
    /// Container name (must be unique)
    pub name: String,
    /// Source Docker image with optional tag
    pub image: String,
    /// Environment variables as key=value pairs
    pub environment: Option<Vec<String>>,
    /// Port mappings from host to container
    pub ports: Option<HashMap<String, Option<Vec<bollard::service::PortBinding>>>>,
    /// Volume mounts from host to container
    pub volumes: Option<Vec<String>>,
}

/// Image pull request parameters.
/// 
/// Specifies the image name and optional tag for pulling from a registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullImageRequest {
    /// Image name (repository)
    pub name: String,
    /// Image tag (defaults to "latest" if not specified)
    pub tag: Option<String>,
}

impl DockerCore {
    /// Creates a new Docker core instance with default socket connection.
    /// 
    /// Attempts to connect to the Docker daemon using the system's default socket.
    /// Returns an error if the Docker daemon is not accessible or running.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if:
    /// - Docker daemon is not running
    /// - Insufficient permissions to access Docker socket
    /// - Docker socket is not available
    pub fn new() -> Result<Self> {
        let client = Docker::connect_with_socket_defaults()
            .context("Failed to connect to Docker daemon. Ensure Docker is running and accessible")?;
        
        Ok(Self { 
            client,
            p2p_service: None,
        })
    }

    /// Creates a new Docker core instance with P2P networking enabled.
    /// 
    /// This method initializes both Docker connectivity and P2P networking
    /// for distributed node communication and status sharing.
    /// 
    /// # Arguments
    /// 
    /// * `p2p_config` - Configuration for P2P networking including node name, ports, etc.
    /// 
    /// # Returns
    /// 
    /// Returns a `DockerCore` instance with P2P capabilities enabled.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if:
    /// - Docker daemon connection fails
    /// - P2P service initialization fails
    /// - Network configuration is invalid
    pub async fn new_with_p2p(p2p_config: P2pConfig) -> Result<Self> {
        let client = Docker::connect_with_socket_defaults()
            .context("Failed to connect to Docker daemon. Ensure Docker is running and accessible")?;
        
        // Initialize P2P service
        let mut p2p_service = P2pService::new(p2p_config);
        p2p_service.init().await
            .context("Failed to initialize P2P service")?;
        
        info!("P2P service initialized with peer ID: {:?}", p2p_service.peer_id());
        
        Ok(Self { 
            client,
            p2p_service: Some(std::sync::Arc::new(tokio::sync::Mutex::new(p2p_service))),
        })
    }

    /// Start the P2P service event loop (should be run in background task)
    pub async fn start_p2p_service(&self) -> Result<()> {
        if let Some(ref p2p_service) = self.p2p_service {
            let p2p_clone = p2p_service.clone();
            tokio::spawn(async move {
                let mut service = p2p_clone.lock().await;
                if let Err(e) = service.run().await {
                    error!("P2P service error: {}", e);
                }
            });
        }
        Ok(())
    }

    /// Publish container status to P2P network
    pub async fn publish_container_status(&self) -> Result<()> {
        if let Some(ref p2p_service) = self.p2p_service {
            let containers = self.list_containers(true).await?;
            let status = format!("Containers: {} running", 
                containers.iter().filter(|c| c.state == "running").count());
            
            let mut service = p2p_service.lock().await;
            service.publish_status(&status).await
                .context("Failed to publish container status")?;
            
            info!("Published container status to P2P network");
        }
        Ok(())
    }

    /// Check if P2P service is enabled
    pub fn is_p2p_enabled(&self) -> bool {
        self.p2p_service.is_some()
    }

    /// Get the peer ID if P2P is enabled
    pub fn peer_id(&self) -> Option<libp2p::PeerId> {
        // This would need to be implemented properly
        None // Placeholder
    }

    /// Get P2P configuration if available
    pub fn p2p_config(&self) -> Option<P2pConfig> {
        // This would need to be stored when P2P is initialized
        None // Placeholder
    }

    /// Lists all containers with optional filtering.
    /// 
    /// # Arguments
    /// 
    /// * `all` - If `true`, includes stopped containers; if `false`, only running containers
    /// 
    /// # Returns
    /// 
    /// Returns a vector of `ContainerInfo` structs containing container metadata.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the Docker API call fails or if there are communication issues.
    pub async fn list_containers(&self, all: bool) -> Result<Vec<ContainerInfo>> {
        let options = Some(ListContainersOptions::<String> {
            all,
            ..Default::default()
        });

        let containers = self
            .client
            .list_containers(options)
            .await
            .context("Failed to list containers from Docker daemon")?;

        // Transform Docker API response to our standardized format
        let container_infos = containers
            .into_iter()
            .map(|container| ContainerInfo {
                id: container.id.unwrap_or_default(),
                name: container
                    .names
                    .and_then(|names| names.first().cloned())
                    .unwrap_or_default()
                    .trim_start_matches('/')
                    .to_string(),
                image: container.image.unwrap_or_default(),
                state: container.state.unwrap_or_default(),
                status: container.status.unwrap_or_default(),
                created: container.created.unwrap_or_default(),
            })
            .collect();

        Ok(container_infos)
    }

    /// Creates a new container with the specified configuration.
    /// 
    /// # Arguments
    /// 
    /// * `request` - Container configuration including name, image, ports, environment, and volumes
    /// 
    /// # Returns
    /// 
    /// Returns the newly created container's ID on success.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if:
    /// - Container name already exists
    /// - Specified image is not available locally or in registry
    /// - Invalid port mapping or volume configuration
    /// - Docker daemon communication fails
    pub async fn create_container(&self, request: CreateContainerRequest) -> Result<String> {
        let options = Some(CreateContainerOptions {
            name: request.name.clone(),
            platform: None,
        });

        // Build container configuration with proper error handling
        let config = Config {
            image: Some(request.image.clone()),
            env: request.environment,
            exposed_ports: request.ports.as_ref().map(|ports| {
                ports
                    .keys()
                    .map(|port| (port.clone(), HashMap::new()))
                    .collect()
            }),
            host_config: Some(bollard::models::HostConfig {
                port_bindings: request.ports,
                binds: request.volumes,
                ..Default::default()
            }),
            ..Default::default()
        };

        let response = self
            .client
            .create_container(options, config)
            .await
            .with_context(|| format!("Failed to create container '{}'", request.name))?;

        Ok(response.id)
    }

    /// Creates a container using native Docker run arguments.
    ///
    /// This method allows passing arbitrary Docker run arguments for advanced container creation.
    ///
    /// # Arguments
    ///
    /// * `args` - Vector of strings representing Docker run arguments
    ///
    /// # Returns
    ///
    /// Returns the container ID on success.
    ///
    /// # Errors
    ///
    /// Returns `Err` if Docker command fails or arguments are invalid.
    pub async fn create_container_native(&self, args: Vec<String>) -> Result<String> {
        use std::process::Command;

        let mut cmd = Command::new("docker");
        cmd.arg("run").args(&args);

        let output = cmd.output().with_context(|| "Failed to execute docker run command")?;

        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let container_id = stdout.trim().to_string();
            Ok(container_id)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow::anyhow!("Docker run failed: {}", stderr))
        }
    }

    /// Starts a container by ID or name.
    /// 
    /// # Arguments
    /// 
    /// * `id` - Container ID or name to start
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the container doesn't exist or is already running.
    pub async fn start_container(&self, id: &str) -> Result<()> {
        self.client
            .start_container(id, None::<StartContainerOptions<String>>)
            .await
            .with_context(|| format!("Failed to start container '{}'", id))?;

        Ok(())
    }

    /// Stops a container by ID or name with a timeout.
    /// 
    /// # Arguments
    /// 
    /// * `id` - Container ID or name to stop
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the container doesn't exist or is already stopped.
    pub async fn stop_container(&self, id: &str) -> Result<()> {
        let options = Some(StopContainerOptions { t: 10 });

        self.client
            .stop_container(id, options)
            .await
            .with_context(|| format!("Failed to stop container '{}'", id))?;

        Ok(())
    }

    /// Restarts a container by stopping and starting it.
    /// 
    /// # Arguments
    /// 
    /// * `id` - Container ID or name to restart
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if stop or start operations fail.
    pub async fn restart_container(&self, id: &str) -> Result<()> {
        // Stop the container first
        self.stop_container(id).await
            .with_context(|| format!("Failed to stop container '{}' during restart", id))?;
        
        // Brief pause to ensure clean shutdown
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
        
        // Start the container
        self.start_container(id).await
            .with_context(|| format!("Failed to start container '{}' during restart", id))?;

        Ok(())
    }

    /// Removes a container by ID or name.
    /// 
    /// # Arguments
    /// 
    /// * `id` - Container ID or name to remove
    /// * `force` - If `true`, forcefully removes running containers
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the container doesn't exist or cannot be removed.
    pub async fn remove_container(&self, id: &str, force: bool) -> Result<()> {
        let options = Some(RemoveContainerOptions {
            force,
            ..Default::default()
        });

        self.client
            .remove_container(id, options)
            .await
            .with_context(|| format!("Failed to remove container '{}'", id))?;

        Ok(())
    }

    /// Lists all Docker images.
    /// 
    /// # Returns
    /// 
    /// Returns a vector of `ImageInfo` structs containing image metadata.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the Docker API call fails.
    pub async fn list_images(&self) -> Result<Vec<ImageInfo>> {
        let options = Some(ListImagesOptions::<String> {
            all: false,
            ..Default::default()
        });

        let images = self
            .client
            .list_images(options)
            .await
            .context("Failed to list images from Docker daemon")?;

        // Transform Docker API response to our standardized format
        let image_infos = images
            .into_iter()
            .map(|image| ImageInfo {
                id: image.id,
                repo_tags: image.repo_tags,
                size: image.size,
                created: image.created,
            })
            .collect();

        Ok(image_infos)
    }

    /// Pulls an image from a Docker registry.
    /// 
    /// # Arguments
    /// 
    /// * `request` - Image pull request containing name and optional tag
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if:
    /// - Image is not found in the registry
    /// - Network connection issues
    /// - Authentication failures for private registries
    pub async fn pull_image(&self, request: PullImageRequest) -> Result<()> {
        let tag = request.tag.as_deref().unwrap_or("latest");
        let image_name = format!("{}:{}", request.name, tag);

        let options = Some(CreateImageOptions {
            from_image: image_name.clone(),
            ..Default::default()
        });

        let mut stream = self.client.create_image(options, None, None);

        // Consume the stream to ensure the pull completes
        use tokio_stream::StreamExt;
        while let Some(result) = stream.next().await {
            result.with_context(|| format!("Failed to pull image '{}'", image_name))?;
        }

        Ok(())
    }

    /// Pulls an image using native Docker pull arguments.
    ///
    /// This method allows passing arbitrary Docker pull arguments for advanced image pulling.
    ///
    /// # Arguments
    ///
    /// * `args` - Vector of strings representing Docker pull arguments
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` on success.
    ///
    /// # Errors
    ///
    /// Returns `Err` if Docker command fails or arguments are invalid.
    pub async fn pull_image_native(&self, image_name: String, args: Vec<String>) -> Result<()> {
        use std::process::Command;

        let mut cmd = Command::new("docker");
        cmd.arg("image").arg("pull");

        // Add native args first
        cmd.args(&args);

        // Add image name last
        cmd.arg(image_name);

        let output = cmd.output().with_context(|| "Failed to execute docker image pull command")?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow::anyhow!("Docker image pull failed: {}", stderr))
        }
    }

    /// Removes an image by ID or name.
    /// 
    /// # Arguments
    /// 
    /// * `id` - Image ID or name to remove
    /// * `force` - If `true`, forcefully removes images with dependent containers
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the image doesn't exist or has dependent containers (without force).
    pub async fn remove_image(&self, id: &str, force: bool) -> Result<()> {
        let options = Some(RemoveImageOptions {
            force,
            ..Default::default()
        });

        self.client
            .remove_image(id, options, None)
            .await
            .with_context(|| format!("Failed to remove image '{}'", id))?;

        Ok(())
    }

    /// Retrieves Docker system information.
    /// 
    /// # Returns
    /// 
    /// Returns `SystemInfo` containing Docker daemon and system details.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the Docker daemon is not accessible.
    pub async fn get_system_info(&self) -> Result<SystemInfo> {
        let info = self
            .client
            .info()
            .await
            .context("Failed to retrieve system information from Docker daemon")?;

        Ok(SystemInfo {
            containers_running: info.containers_running,
            containers_paused: info.containers_paused,
            containers_stopped: info.containers_stopped,
            images: info.images,
            server_version: info.server_version,
            architecture: info.architecture,
            operating_system: info.operating_system,
            docker_root_dir: info.docker_root_dir,
        })
    }

    /// Checks if the Docker daemon is accessible and responsive.
    /// 
    /// # Returns
    /// 
    /// Returns `Ok(())` if the Docker daemon responds to ping.
    /// 
    /// # Errors
    /// 
    /// Returns `Err` if the Docker daemon is not accessible or responsive.
    pub async fn ping(&self) -> Result<()> {
        self.client
            .ping()
            .await
            .context("Docker daemon is not responding to ping requests")?;
        Ok(())
    }
}

/// Default implementation for DockerCore.
/// 
/// Creates a new instance using the default Docker socket connection.
/// Panics if Docker daemon is not accessible - use `DockerCore::new()` for error handling.
impl Default for DockerCore {
    fn default() -> Self {
        Self::new().expect("Failed to create Docker client - ensure Docker daemon is running")
    }
}
