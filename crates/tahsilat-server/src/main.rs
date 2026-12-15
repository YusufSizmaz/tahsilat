use tahsilat_server::config::Config;
use tahsilat_server::{router, AppState};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "tahsilat-server: self-hosted payments for iyzico, PayTR and bank virtual POS

USAGE:
    tahsilat-server [--config <file>]    run with a config file (default: $TAHSILAT_CONFIG or ./tahsilat.toml)
    tahsilat-server --demo               run a demo shop with the mock provider, no config needed

ENV:
    TAHSILAT_CONFIG       config file path
    TAHSILAT_PUBLIC_URL   public URL in demo mode (default http://localhost:8080)
    TAHSILAT_LISTEN       overrides `listen`
    RUST_LOG              log filter (default info)";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("tahsilat-server {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let config_path = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| std::env::var("TAHSILAT_CONFIG").ok());
    let demo = args.iter().any(|a| a == "--demo");

    let mut config = if demo {
        Config::demo(std::env::var("TAHSILAT_PUBLIC_URL").unwrap_or_else(|_| "http://localhost:8080".into()))
    } else {
        let path = config_path.unwrap_or_else(|| "tahsilat.toml".into());
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("cannot read {path}: {e}\n\n{USAGE}")));
        Config::from_toml(&text).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
    };
    if let Ok(listen) = std::env::var("TAHSILAT_LISTEN") {
        config.listen = listen;
    }

    let listen = config.listen.clone();
    let public_url = config.public_url.clone();
    let providers: Vec<String> = config.providers.keys().cloned().collect();
    let state = AppState::new(config).unwrap_or_else(|e| fail(&e));
    let app = router(state);

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| fail(&format!("cannot listen on {listen}: {e}")));
    tracing::info!(%listen, %public_url, ?providers, demo, "tahsilat-server is up");
    if demo {
        tracing::info!("demo shop: {public_url}/");
    }
    axum::serve(listener, app).with_graceful_shutdown(shutdown()).await.unwrap_or_else(|e| fail(&e.to_string()));
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}
