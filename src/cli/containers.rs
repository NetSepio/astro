// Container CLI commands and logic will be moved here

use crate::core::{CreateContainerRequest};
use anyhow::Result;
use std::collections::HashMap;

fn parse_port_mappings(
    port_strings: Vec<String>,
) -> Result<Option<HashMap<String, Option<Vec<bollard::service::PortBinding>>>>> {
    use anyhow::Context;
    if port_strings.is_empty() {
        return Ok(None);
    }
    let mut port_map = HashMap::new();
    for port_mapping in port_strings {
        let parts: Vec<&str> = port_mapping.split(':').collect();
        if parts.len() != 2 {
            return Err(anyhow::anyhow!(
                "Invalid port mapping format '{}'. Expected format: 'host:container'",
                port_mapping
            ));
        }
        let host_port = parts[0].parse::<u16>()
            .with_context(|| format!("Invalid host port '{}' in mapping '{}'", parts[0], port_mapping))?;
        let container_port = parts[1].parse::<u16>()
            .with_context(|| format!("Invalid container port '{}' in mapping '{}'", parts[1], port_mapping))?;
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
// ...existing code...

#[derive(clap::Subcommand)]
#[command(about = "Container lifecycle management")]
pub enum ContainerCommands {
    List {
        #[arg(short, long)]
        all: bool,
    },
    Create {
        name: String,
        #[arg(short, long)]
        image: String,
        #[arg(short, long, value_name = "KEY=VALUE")]
        env: Vec<String>,
        #[arg(short, long, value_name = "HOST:CONTAINER")]
        port: Vec<String>,
        #[arg(short, long, value_name = "HOST:CONTAINER")]
        volume: Vec<String>,
    },
    Start { id: String },
    Stop { id: String },
    Restart { id: String },
    Remove { id: String, #[arg(short, long)] force: bool },
    /// Forward native docker container arguments
    Native {
        #[arg(value_name = "ARGS", num_args = 1.., allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub async fn handle_container_command(docker: &crate::core::DockerCore, command: ContainerCommands) -> Result<()> {
    match command {
        ContainerCommands::List { all } => {
            let containers = docker.list_containers(all).await?;
            if containers.is_empty() {
                println!("📭 No containers found");
                return Ok(());
            }
            println!("{:<12} {:<20} {:<30} {:<15} {:<20}", "CONTAINER ID", "NAME", "IMAGE", "STATE", "STATUS");
            println!("{}", "─".repeat(97));
            for container in containers {
                let short_id = if container.id.len() > 12 { &container.id[..12] } else { &container.id };
                let short_name = if container.name.len() > 20 { format!("{}...", &container.name[..17]) } else { container.name.clone() };
                let short_image = if container.image.len() > 30 { format!("{}...", &container.image[..27]) } else { container.image.clone() };
                println!("{:<12} {:<20} {:<30} {:<15} {:<20}", short_id, short_name, short_image, container.state, container.status);
            }
        }
        ContainerCommands::Create { name, image, env, port, volume } => {
            let environment = if env.is_empty() { None } else { Some(env) };
            let ports = parse_port_mappings(port)?;
            let volumes = if volume.is_empty() { None } else { Some(volume) };
            let request = CreateContainerRequest { name: name.clone(), image: image.clone(), environment, ports, volumes };
            let container_id = docker.create_container(request).await?;
            println!("✅ Container '{}' created successfully", name);
            println!("   Container ID: {}", container_id);
            println!("   Image: {}", image);
        }
        ContainerCommands::Start { id } => {
            docker.start_container(&id).await?;
            println!("▶️ Container '{}' started successfully", id);
        }
        ContainerCommands::Stop { id } => {
            docker.stop_container(&id).await?;
            println!("⏹️ Container '{}' stopped successfully", id);
        }
        ContainerCommands::Restart { id } => {
            docker.restart_container(&id).await?;
            println!("🔄 Container '{}' restarted successfully", id);
        }
        ContainerCommands::Remove { id, force } => {
            docker.remove_container(&id, force).await?;
            if force {
                println!("🗑️ Container '{}' forcefully removed", id);
            } else {
                println!("🗑️ Container '{}' removed successfully", id);
            }
        }
        ContainerCommands::Native { args } => {
            use std::process::Command;
            if args.is_empty() {
                eprintln!("No docker arguments provided.");
                return Ok(());
            }
            println!("[astro] Running: docker {}", args.join(" "));
            let output = Command::new("docker")
                .args(&args)
                .output();
            match output {
                Ok(out) => {
                    println!("[astro] Docker stdout: {}", String::from_utf8_lossy(&out.stdout));
                    println!("[astro] Docker stderr: {}", String::from_utf8_lossy(&out.stderr));
                    if !out.status.success() {
                        eprintln!("Docker exited with status: {}", out.status);
                    }
                },
                Err(e) => eprintln!("Failed to run docker: {}", e),
            }
        }
    }
    Ok(())
}
