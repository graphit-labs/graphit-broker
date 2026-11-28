//! Terminal presentation only; configuration and HTTP contracts stay in the library.
use broker_server::ServerError;
use clap::{CommandFactory, Parser, Subcommand};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(name = "graphit-broker", version, about = "Run and manage Graphit Broker", color = clap::ColorChoice::Never, term_width = 88,
    after_help = "Examples:\n  graphit-broker check-config --config config.yaml\n  graphit-broker serve --config config.yaml\n  graphit-broker healthcheck --url http://127.0.0.1:8080/healthz\n\nWithout a command, starts the server. Use --json for finite command results.")]
pub struct Cli {
    /// Read configuration from this file [default: Graphit global broker/config.yaml].
    #[arg(
        short = 'c',
        long,
        global = true,
        env = "GRAPHIT_BROKER_CONFIG",
        hide_env_values = true,
        value_name = "FILE",
        help_heading = "Global options"
    )]
    pub config: Option<PathBuf>,
    /// Write a machine-readable result (check-config, bootstrap-admin, healthcheck).
    #[arg(long, global = true, help_heading = "Global options")]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server and wait for a shutdown signal.
    Serve,
    /// Validate configuration without starting the server or opening its database.
    CheckConfig,
    /// Create the first LOCAL administrator from protected stdin.
    #[command(
        after_help = "Redirect a protected file or pipe into stdin. Never put the password in an argument\nor environment variable. Input must end at EOF; one trailing LF or CRLF is removed.\nThe LOCAL user catalog must be empty. See docs/getting-started.md."
    )]
    BootstrapAdmin {
        /// Read the password from non-terminal stdin (required).
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    /// Check an HTTP endpoint without loading configuration (5-second timeout).
    Healthcheck {
        /// HTTP(S) health endpoint; redirects and credentials are rejected.
        #[arg(long, required = true, value_name = "URL")]
        url: String,
    },
}

pub enum Operation {
    Serve,
    CheckConfig { json: bool },
    BootstrapAdmin { json: bool },
    Healthcheck { url: String, json: bool },
}
impl Operation {
    pub fn json(&self) -> bool {
        match self {
            Self::Serve => false,
            Self::CheckConfig { json }
            | Self::BootstrapAdmin { json }
            | Self::Healthcheck { json, .. } => *json,
        }
    }
}
impl Cli {
    pub fn parse_cli() -> Result<Self, ExitCode> {
        let args: Vec<_> = std::env::args_os().collect();
        let json = args.iter().any(|arg| arg == "--json");
        let cli = match Self::try_parse_from(args) {
            Ok(cli) => cli,
            Err(error)
                if matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
            {
                return match error.print() {
                    Ok(()) => Err(ExitCode::SUCCESS),
                    Err(_) => Err(ExitCode::FAILURE),
                };
            }
            Err(error) => {
                // Clap can echo rejected argv values. They may contain credentials.
                let message = match error.kind() {
                    clap::error::ErrorKind::MissingRequiredArgument => {
                        error.get(clap::error::ContextKind::InvalidArg).map_or_else(
                            || "The command requires a valid argument and value.".to_owned(),
                            |argument| format!("Missing required argument: {argument}."),
                        )
                    }
                    clap::error::ErrorKind::InvalidValue => {
                        "The command requires a valid argument and value.".into()
                    }
                    clap::error::ErrorKind::ArgumentConflict => {
                        "The selected options cannot be combined.".into()
                    }
                    _ => "Unknown command, option, or unexpected argument.".into(),
                };
                usage_error(json, &message);
                return Err(ExitCode::from(2));
            }
        };
        if cli.json && matches!(cli.operation(), Operation::Serve) {
            usage_error(
                true,
                "--json requires check-config, bootstrap-admin, or healthcheck.",
            );
            return Err(ExitCode::from(2));
        }
        Ok(cli)
    }
    pub fn operation(&self) -> Operation {
        let json = self.json;
        match &self.command {
            Some(Command::Serve) => Operation::Serve,
            Some(Command::CheckConfig) => Operation::CheckConfig { json },
            Some(Command::BootstrapAdmin { .. }) => Operation::BootstrapAdmin { json },
            Some(Command::Healthcheck { url }) => Operation::Healthcheck {
                url: url.clone(),
                json,
            },
            None => Operation::Serve,
        }
    }
}
fn usage_error(json: bool, message: &str) {
    let next = "Run graphit-broker --help or graphit-broker <command> --help.";
    if json {
        eprintln!(
            "{}",
            serde_json::json!({"error":{"code":"usage", "message":message, "next":next}})
        );
    } else {
        eprintln!(
            "Error: {message}\n\n{}\n\nNext: {next}",
            Cli::command().render_usage()
        );
    }
}
pub fn success(json: bool, operation: &str, message: &str) -> ExitCode {
    let mut output = io::stdout().lock();
    let result = if json {
        writeln!(
            output,
            "{}",
            serde_json::json!({"operation": operation, "status":"ok", "message":message})
        )
    } else {
        writeln!(output, "{message}")
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        let message = "Operation completed, but its result could not be written to stdout.";
        let next = "Check the output destination. Inspect the completed operation before retrying.";
        if json {
            eprintln!(
                "{}",
                serde_json::json!({"error":{"code":"output","message":message,"next":next}})
            );
        } else {
            eprintln!("Error: {message}\nNext: {next}");
        }
        ExitCode::FAILURE
    }
}
pub fn report_error(error: &ServerError, operation: &Operation) {
    let json = operation.json();
    let (mut code, mut next) = match error {
        ServerError::Configuration | ServerError::ConfigurationIo => (
            "configuration",
            "Check the configuration file, permissions, and referenced environment variables; run check-config --help.",
        ),
        ServerError::Key => (
            "signing_key",
            "Check the signing key file and its permissions.",
        ),
        ServerError::Certificate => (
            "certificate",
            "Check the PostgreSQL CA file and its permissions.",
        ),
        ServerError::AdministratorInput => (
            "administrator_input",
            "Supply a valid password through protected, non-terminal stdin ending at EOF; run bootstrap-admin --help.",
        ),
        ServerError::AdministratorExists => (
            "administrator_exists",
            "Sign in with an existing administrator; bootstrap requires an empty LOCAL user catalog.",
        ),
        ServerError::AdministratorOutcomeUncertain => (
            "administrator_outcome_uncertain",
            "Inspect the LOCAL user catalog before retrying. Do not replay automatically.",
        ),
        ServerError::AdministratorShutdown => (
            "administrator_shutdown",
            "The administrator was created. Inspect resource shutdown; do not repeat bootstrap.",
        ),
        ServerError::AdministratorConfiguration => (
            "administrator_configuration",
            "Enable LOCAL login and administrative cookie transport in the configuration.",
        ),
        ServerError::Administrator => (
            "administrator",
            "Inspect database availability and the LOCAL user catalog before retrying.",
        ),
        ServerError::Database | ServerError::SqliteDatabase(_) => (
            "database",
            "Check database availability, credentials, permissions, and configured TLS.",
        ),
        ServerError::Storage | ServerError::StorageIo { .. } => (
            "storage",
            "Check storage permissions, configuration, and whether another process owns the volume.",
        ),
        ServerError::Bind => (
            "bind",
            "Check the listener address, permissions, and whether the port is already in use.",
        ),
        ServerError::Listener => (
            "listener",
            "Check the endpoint, network, TLS, and service status.",
        ),
        ServerError::Startup => (
            "startup",
            "Inspect service dependencies and the configured startup deadline.",
        ),
        ServerError::Signal => (
            "signal",
            "Check whether the host can install shutdown signal handlers.",
        ),
        ServerError::Shutdown => (
            "shutdown",
            "Inspect active resources and the configured shutdown deadline before restarting.",
        ),
    };
    let message = match (operation, error) {
        (Operation::Healthcheck { .. }, ServerError::Configuration) => {
            code = "healthcheck_url";
            next = "Use an HTTP(S) URL without credentials or a fragment; run healthcheck --help.";
            "invalid healthcheck URL".into()
        }
        (Operation::Healthcheck { .. }, ServerError::Listener) => {
            "healthcheck request failed".into()
        }
        _ => error.to_string(),
    };
    if json {
        eprintln!(
            "{}",
            serde_json::json!({"error":{"code":code,"message":message,"next":next}})
        );
    } else {
        eprintln!("Error: {message}.\nNext: {next}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_and_conflicts_are_valid_for_every_command() {
        Cli::command().debug_assert();
        for name in ["serve", "check-config", "bootstrap-admin", "healthcheck"] {
            let mut root = Cli::command();
            root.build();
            let help = root
                .find_subcommand_mut(name)
                .unwrap()
                .render_long_help()
                .to_string();
            assert!(help.contains("--config <FILE>"), "{help}");
            assert!(help.contains("--json"), "{help}");
            assert!(!help.contains('\u{1b}'));
        }
        assert!(Cli::try_parse_from(["b", "bootstrap-admin"]).is_err());
    }
}
