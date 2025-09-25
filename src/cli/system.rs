use crate::core::DockerCore;
use anyhow::Result;

#[derive(clap::Subcommand)]
pub enum SystemCommands {
    Info,
}

pub async fn handle_system_command(docker: &DockerCore, command: SystemCommands) -> Result<()> {
    match command {
        SystemCommands::Info => {
            let info = docker.get_system_info().await?;
            println!("🐳 Docker System Information");
            println!("{}", "═".repeat(50));
            println!("📊 Server Version: {}", info.server_version.unwrap_or_else(|| "Unknown".to_string()));
            println!("🏗️  Architecture: {}", info.architecture.unwrap_or_else(|| "Unknown".to_string()));
            println!("💻 Operating System: {}", info.operating_system.unwrap_or_else(|| "Unknown".to_string()));
            println!("📁 Docker Root Dir: {}", info.docker_root_dir.unwrap_or_else(|| "Unknown".to_string()));
            println!();
            println!("📦 Containers Summary:");
            println!("   ▶️  Running: {}", info.containers_running.unwrap_or(0));
            println!("   ⏸️  Paused: {}", info.containers_paused.unwrap_or(0));
            println!("   ⏹️  Stopped: {}", info.containers_stopped.unwrap_or(0));
            println!();
            println!("🖼️  Images: {}", info.images.unwrap_or(0));
        }
    }
    Ok(())
}
