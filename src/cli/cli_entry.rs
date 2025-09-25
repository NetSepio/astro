use crate::cli::{
    wireguard::{WireguardCommands, handle_wireguard_command},
    containers::{ContainerCommands, handle_container_command},
    images::{ImageCommands, handle_image_command},
    system::{SystemCommands, handle_system_command},
    rest::{RestArgs, start_rest_server},
    ptop::{PtoPCommands, handle_ptop_command},
};
use crate::core::DockerCore;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "astro")]
#[command(about = "Astro provides unified Docker management")]
#[command(version = "0.1.0")]
#[command(author = "Astro Team")]
#[command(long_about = "Astro provides unified Docker management")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Container management operations
    Containers {
        #[command(subcommand)]
        command: ContainerCommands,
    },
    /// Image management operations
    Images {
        #[command(subcommand)]
        command: ImageCommands,
    },
    /// System information and management
    System {
        #[command(subcommand)]
        command: SystemCommands,
    },
    /// Start REST API server
    Rest(RestArgs),
    /// WireGuard VPN management
    Wireguard {
        #[command(subcommand)]
        command: WireguardCommands,
    },
    /// Peer-to-Peer networking management
    #[command(name = "p2p")]
    PtoP {
        #[command(subcommand)]
        command: PtoPCommands,
    },
}

pub struct CliHandler {
    docker: DockerCore,
}

impl CliHandler {
    /// Create a new CLI handler with standard Docker connectivity
    pub fn new() -> Result<Self> {
        let docker = DockerCore::new()?;
        Ok(Self { docker })
    }



    pub async fn execute(&self, cli: Cli) -> Result<()> {
        match cli.command {
            Commands::Containers { command } => handle_container_command(&self.docker, command).await,
            Commands::Images { command } => handle_image_command(&self.docker, command).await,
            Commands::System { command } => handle_system_command(&self.docker, command).await,
            Commands::Rest(args) => start_rest_server(args).await,
            Commands::Wireguard { command } => handle_wireguard_command(command).await,
            Commands::PtoP { command } => handle_ptop_command(command).await,
        }
    }
}
