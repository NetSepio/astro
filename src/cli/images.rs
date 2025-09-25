// Function to handle image commands
// ...existing code...
use crate::core::{PullImageRequest};
use anyhow::Result;

fn format_timestamp(timestamp: i64) -> String {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let system_time = UNIX_EPOCH + Duration::from_secs(timestamp as u64);
    let datetime = system_time.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let diff = now - datetime;
    if diff < 60 {
        format!("{}s ago", diff)
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86400)
    }
}
// ...existing code...

#[derive(clap::Subcommand)]
pub enum ImageCommands {
    List,
    Pull { name: String, #[arg(short, long, default_value = "latest")] tag: String },
    Remove { id: String, #[arg(short, long)] force: bool },
    /// Forward native docker image arguments
    Native {
        #[arg(value_name = "ARGS")]
        args: Vec<String>,
    },
}

pub async fn handle_image_command(docker: &crate::core::DockerCore, command: ImageCommands) -> Result<()> {
    match command {
    ImageCommands::List => {
            let images = docker.list_images().await?;
            if images.is_empty() {
                println!("📭 No images found");
                return Ok(());
            }
            println!("{:<20} {:<50} {:<15} {:<15}", "IMAGE ID", "REPOSITORY:TAG", "SIZE", "CREATED");
            println!("{}", "─".repeat(100));
            for image in images {
                let short_id = if image.id.len() > 20 { &image.id[7..19] } else { &image.id };
                let repo_tag = if image.repo_tags.is_empty() { "<none>:<none>".to_string() } else {
                    let first_tag = &image.repo_tags[0];
                    if first_tag.len() > 50 { format!("{}...", &first_tag[..47]) } else { first_tag.clone() }
                };
                let size_mb = if image.size > 1_000_000 {
                    format!("{:.1}MB", image.size as f64 / 1_000_000.0)
                } else if image.size > 1_000 {
                    format!("{:.1}KB", image.size as f64 / 1_000.0)
                } else {
                    format!("{}B", image.size)
                };
                println!("{:<20} {:<50} {:<15} {:<15}", short_id, repo_tag, size_mb, format_timestamp(image.created));
            }
        }
    ImageCommands::Pull { name, tag } => {
            println!("📥 Pulling image: {}:{}", name, tag);
            let request = PullImageRequest { name: name.clone(), tag: Some(tag.clone()) };
            docker.pull_image(request).await?;
            println!("✅ Successfully pulled image: {}:{}", name, tag);
        }
    ImageCommands::Remove { id, force } => {
        docker.remove_image(&id, force).await?;
        if force {
            println!("🗑️ Image '{}' forcefully removed", id);
        } else {
            println!("🗑️ Image '{}' removed successfully", id);
        }
    }
    ImageCommands::Native { args } => {
        use std::process::Command;
        if args.is_empty() {
            eprintln!("No docker arguments provided.");
            return Ok(());
        }
        let status = Command::new("docker")
            .arg("image")
            .args(args)
            .status();
        match status {
            Ok(s) if s.success() => {},
            Ok(s) => eprintln!("Docker exited with status: {}", s),
            Err(e) => eprintln!("Failed to run docker: {}", e),
        }
    }
    }
    Ok(())
}
