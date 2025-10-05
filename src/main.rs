// Astro - Docker Management Tool
// A comprehensive Docker management tool providing both CLI and REST API interfaces.
// Built with Rust for performance, safety, and reliability.

mod cli;
mod core;
mod config;
mod rest;
mod wireguard;
mod p2p;

use clap::Parser;
use cli::{Cli, CliHandler};

/// Main entry point for the Astro application.
/// 
/// Initializes the CLI parser, creates a handler, and executes the requested command.
/// Supports both interactive CLI operations and REST API server startup.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Parse command-line arguments with comprehensive help and validation
    let cli = Cli::parse();
    
    // Create CLI handler with Docker connection validation
    let handler = CliHandler::new()
        .map_err(|e| anyhow::anyhow!("Failed to initialize Astro: {}", e))?;
    
    // Execute the requested command
    handler.execute(cli).await?;
    
    Ok(())
}
