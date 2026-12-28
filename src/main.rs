use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    mcp_stdio_supervisor::run_cli().await
}
