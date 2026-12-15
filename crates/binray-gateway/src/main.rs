use std::sync::Arc;

use binray_gateway::{
    build_router, AppState, GatewayConfig, RsbDaemonClient, RsbEmbeddedRunner, SandboxRunner,
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let log_level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| v.trim().parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt().with_max_level(log_level).init();

    let config = GatewayConfig::from_env();
    if let Err(err) = config.validate() {
        tracing::error!("invalid gateway configuration: {err}");
        std::process::exit(1);
    }
    let bind_addr = config.bind_addr.clone();
    let runner: Arc<dyn SandboxRunner> = if config.runner_mode == "daemon" {
        tracing::info!(
            "using rsb daemon runner at {}",
            config.rsb_socket_path.display()
        );
        Arc::new(RsbDaemonClient::new(config.rsb_socket_path.clone()))
    } else {
        tracing::info!("using embedded rsb-core sandbox runner");
        Arc::new(RsbEmbeddedRunner::with_cow_base_dir(
            config.cow_base_dir.clone(),
        ))
    };
    let state = Arc::new(AppState::new(config, runner));

    let listener = TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind gateway TCP listener");
    tracing::info!("binray-gateway listening on http://{bind_addr}");

    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("gateway server exited unexpectedly");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received, draining active requests");
}
