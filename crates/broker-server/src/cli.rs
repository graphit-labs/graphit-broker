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
    after_help = "Examples:\n  graphit-broker check-config --config config.yaml\n  graphit-broker serve --config config.yaml\n  graphit-broker healthcheck --url http://127.0.0.1:8080/healthz\n\nWithout a command, starts the server.")]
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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server and wait for a shutdown signal.
    Serve,
    /// Validate configuration without starting the server or opening its database.
    CheckConfig,
    /// Create the first LOCAL administrator, reading the password from stdin.
    #[command(
        after_help = "Redirect a protected file or pipe into stdin. Never put the password in an argument\nor environment variable. Input must end at EOF; one trailing LF or CRLF is removed.\nThe LOCAL user catalog must be empty. See docs/getting-started.md."
    )]
    BootstrapAdmin {
        /// Accepted for compatibility; the password is always read from stdin.
        #[arg(long, hide = true)]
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
    CheckConfig,
    BootstrapAdmin,
    Healthcheck { url: String },
}
impl Cli {
    pub fn parse_cli() -> Result<Self, ExitCode> {
        match Self::try_parse() {
            Ok(cli) => Ok(cli),
            Err(error)
                if matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
            {
                Err(match error.print() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::FAILURE,
                })
            }
            Err(error) => {
                // Clap can echo rejected argv values. They may contain credentials.
                let message = match error.kind() {
                    clap::error::ErrorKind::MissingRequiredArgument => {
                        error.get(clap::error::ContextKind::InvalidArg).map_or_else(
                            || "the command requires a valid argument and value".to_owned(),
                            |argument| format!("missing required argument: {argument}"),
                        )
                    }
                    clap::error::ErrorKind::InvalidValue => {
                        "the command requires a valid argument and value".into()
                    }
                    clap::error::ErrorKind::ArgumentConflict => {
                        "the selected options cannot be combined".into()
                    }
                    _ => "unknown command, option, or unexpected argument".into(),
                };
                eprintln!("Error: {message}.\n\n{}", Cli::command().render_usage());
                Err(ExitCode::from(2))
            }
        }
    }
    pub fn operation(&self) -> Operation {
        match &self.command {
            Some(Command::Serve) | None => Operation::Serve,
            Some(Command::CheckConfig) => Operation::CheckConfig,
            Some(Command::BootstrapAdmin { .. }) => Operation::BootstrapAdmin,
            Some(Command::Healthcheck { url }) => Operation::Healthcheck { url: url.clone() },
        }
    }
}
pub fn success(message: &str) -> ExitCode {
    if writeln!(io::stdout().lock(), "{message}").is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("Error: the operation completed, but its result could not be written to stdout.");
        ExitCode::FAILURE
    }
}
pub fn report_error(error: &ServerError, operation: &Operation) {
    let message = match (operation, error) {
        (Operation::Healthcheck { .. }, ServerError::Configuration) => {
            "invalid healthcheck URL".into()
        }
        (Operation::Healthcheck { .. }, ServerError::Listener) => {
            "healthcheck request failed".into()
        }
        _ => error.to_string(),
    };
    eprintln!("Error: {message}.");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_is_valid_for_every_command() {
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
            assert!(!help.contains('\u{1b}'));
        }
        assert!(Cli::try_parse_from(["b", "bootstrap-admin"]).is_ok());
        assert!(Cli::try_parse_from(["b", "bootstrap-admin", "--password-stdin"]).is_ok());
    }
}
