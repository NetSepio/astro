use anyhow::Result;

#[derive(clap::Args)]
pub struct RestArgs {
    #[arg(short, long, default_value = "8080", value_name = "PORT")]
    pub port: u16,
}

pub async fn start_rest_server(args: RestArgs) -> Result<()> {
    println!("🚀 Starting REST API server on port {}", args.port);
    crate::rest::server::start_server(args.port).await
}