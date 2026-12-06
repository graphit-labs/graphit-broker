use broker_server::{
    ServerError, bootstrap_local_administrator, default_config_path, load_config, serve,
};
use std::{
    io::{IsTerminal, Read},
    process::ExitCode,
    time::Duration,
};
use zeroize::Zeroizing;

mod cli;
use cli::{Cli, Operation};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::parse_cli() {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    let operation = cli.operation();
    match run(cli, &operation).await {
        Ok(code) => code,
        Err(error) => {
            cli::report_error(&error, &operation);
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, operation: &Operation) -> Result<ExitCode, ServerError> {
    if let Operation::Healthcheck { url } = operation {
        let url = reqwest::Url::parse(url).map_err(|_| ServerError::Configuration)?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(ServerError::Configuration);
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ServerError::Listener)?;
        let result = client
            .get(url)
            .send()
            .await
            .map_err(|_| ServerError::Listener)?;
        if !result.status().is_success() {
            return Err(ServerError::Listener);
        }
        return Ok(cli::success("Broker is healthy."));
    }
    let path = match cli.config {
        Some(path) => path,
        None => default_config_path()?,
    };
    let config = load_config(&path).await?;
    if let Operation::CheckConfig = operation {
        config.shutdown_models().await?;
        return Ok(cli::success("Configuration is valid."));
    }
    if let Operation::BootstrapAdmin = operation {
        let password = initial_administrator_password()?;
        bootstrap_local_administrator(config, &password).await?;
        return Ok(cli::success("Local administrator created."));
    }
    install_logging();
    eprintln!("Starting Graphit Broker. Press Ctrl+C to stop.");
    // Install signal handlers before opening the database or admitting HTTP.
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|_| ServerError::Signal)?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|_| ServerError::Signal)?;
        serve(config, async move {
            tokio::select! {_ = terminate.recv()=>{},_ = interrupt.recv()=>{}};
            Ok(())
        })
        .await
        .map(|()| {
            eprintln!("Broker stopped.");
            ExitCode::SUCCESS
        })
    }
    #[cfg(not(unix))]
    {
        serve(config, async {
            tokio::signal::ctrl_c()
                .await
                .map_err(|_| ServerError::Signal)
        })
        .await
        .map(|()| {
            eprintln!("Broker stopped.");
            ExitCode::SUCCESS
        })
    }
}

/// Diagnostic events go to stderr when `GRAPHIT_BROKER_LOG` names a filter, such as `debug`
/// or `warn,broker_presence::embeddings=debug`; otherwise nothing is logged.
fn install_logging() {
    use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};
    let Some(filter) = std::env::var("GRAPHIT_BROKER_LOG")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return;
    };
    let Ok(targets) = filter.parse::<Targets>() else {
        eprintln!("GRAPHIT_BROKER_LOG is not a valid filter; logging stays off.");
        return;
    };
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(targets)
        .try_init();
}

fn initial_administrator_password() -> Result<Zeroizing<String>, ServerError> {
    let input = std::io::stdin();
    if input.is_terminal() {
        return Err(ServerError::AdministratorInput);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .lock()
        .take((broker_security::LOCAL_PASSWORD_MAX_BYTES + 3) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ServerError::AdministratorInput)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let password = std::str::from_utf8(&bytes).map_err(|_| ServerError::AdministratorInput)?;
    broker_control::validate_initial_administrator_password(password)
        .map_err(|_| ServerError::AdministratorInput)?;
    Ok(Zeroizing::new(password.to_owned()))
}
