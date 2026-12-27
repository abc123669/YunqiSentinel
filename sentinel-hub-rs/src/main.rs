use std::env;
use std::process;
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use yunqisentinel_hub::config::{HubConfig, HUB_VERSION};
use yunqisentinel_hub::server::SentinelHubServer;
use yunqisentinel_hub::service::HubGovernanceService;
use yunqisentinel_hub::sse::SseEventBroker;

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match HubConfig::from_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Configuration error: {e}");
            print_usage();
            process::exit(2);
        }
    };

    if opts.show_help {
        print_usage();
        return;
    }

    let config = opts.config.expect("config present when !show_help");

    // Compact Tokio runtime tuned for 1GB small VPS (default 2 workers, 1 MiB stacks).
    let workers = env::var("YS_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| (1..=32).contains(&n))
        .unwrap_or(2);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(4)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
        .expect("Failed building Tokio runtime");

    let exit_code = rt.block_on(async move {
        if opts.init_only {
            match HubGovernanceService::new(config.clone(), Arc::new(SseEventBroker::default()))
                .await
            {
                Ok(svc) => {
                    info!(
                        "Initialized YunqiSentinel Federation Hub at {} (hubKeyId={})",
                        config.data_dir.display(),
                        svc.hub_key_id()
                    );
                    svc.close().await;
                    0
                }
                Err(e) => {
                    error!("Fatal error initializing YunqiSentinel Federation Hub: {e}");
                    1
                }
            }
        } else {
            let server = match SentinelHubServer::start(config).await {
                Ok(s) => s,
                Err(e) => {
                    error!("Fatal error starting YunqiSentinel Federation Hub: {e}");
                    return 1;
                }
            };
            println!(
                "YunqiSentinel Federation Hub ready -> {} (WebUI: http://localhost:{}/)",
                server.service().config().public_url,
                server.port()
            );

            wait_for_shutdown_signal().await;
            info!("Shutting down YunqiSentinel Federation Hub...");
            server.stop().await;
            0
        }
    });

    if exit_code != 0 {
        process::exit(exit_code);
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("Failed installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn print_usage() {
    println!(
        "YunqiSentinel Federation Hub (Rust) v{HUB_VERSION}\n\
         Usage: yunqisentinel-hub [options]\n\n\
         Options:\n\
           --init                 Initialize hub.properties, Ed25519 keypair, DB & bootstrap tokens, then exit\n\
           --data-dir <path>      Data directory (default: ./hub-data)\n\
           --host <addr>          Bind address (default: 0.0.0.0)\n\
           --port <N>             HTTP listen port (default: 18080)\n\
           --hub-name <name>      Human-readable Federation Hub name\n\
           --public-url <url>     Public Hub base URL for /ys join commands\n\
           --no-ip-refresh        Disable background open-feed IPDB downloads (seed/cache only)\n\
           -h, --help             Print this help message"
    );
}
