#[cfg(test)]
use clap::CommandFactory;
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(name = "xtask", version, about = "Build, package, and validate Graphit Broker", color = clap::ColorChoice::Never, term_width = 88,
    after_help = "Examples:\n  cargo run --locked -p xtask -- build --debug\n  cargo run --locked -p xtask -- package --output .build/package\n  cargo run --locked -p xtask -- hook pre-commit")]
struct Cli {
    /// Write the final result as JSON; build and check logs stay on stderr.
    #[arg(long, global = true, help_heading = "Global options")]
    json: bool,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Build and publish the native executable.
    Build {
        /// Use the development profile instead of release.
        #[arg(long)]
        debug: bool,
        /// Executable destination [default: graphit-broker, or graphit-broker.exe on Windows].
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Produce a native installer archive and checksum.
    Package {
        /// Build with the development profile instead of release.
        #[arg(long, conflicts_with = "binary")]
        debug: bool,
        /// Package this previously qualified native executable.
        #[arg(long, value_name = "FILE")]
        binary: Option<PathBuf>,
        /// Cargo artifact messages for the selected executable.
        #[arg(long, value_name = "FILE", requires = "binary")]
        cargo_artifacts: Option<PathBuf>,
        /// New directory for the package pair; must not exist.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
    /// Run the checks selected for a Git hook; does not commit or push.
    Hook {
        #[arg(value_enum, value_name = "EVENT")]
        event: HookEvent,
    },
    /// Run qualification against real external dependencies (see docs/testing.md).
    Qualify,
}
#[derive(Clone, Copy, ValueEnum)]
enum HookEvent {
    PreCommit,
    PrePush,
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let json = args.iter().any(|arg| arg == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            return if error.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(error) => {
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
            let next = "Run xtask --help or xtask <command> --help.";
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({"error":{"code":"usage","message":message,"next":next}})
                );
            } else {
                eprintln!("Error: {message}\nNext: {next}");
            }
            return ExitCode::from(2);
        }
    };
    let next = match &cli.command {
        Command::Build { .. } => {
            "Inspect build diagnostics and the executable destination before rebuilding."
        }
        Command::Package { .. } => {
            "Check packaging prerequisites and inputs. Choose a new --output directory for a new package."
        }
        Command::Hook { .. } | Command::Qualify => {
            "Fix the failed check reported above and rerun the same command."
        }
    };
    let result = run(cli.command);
    match result {
        Ok((operation, message, output)) => {
            let mut stdout = io::stdout().lock();
            let result = if cli.json {
                writeln!(
                    stdout,
                    "{}",
                    serde_json::json!({"operation":operation,"status":"ok","message":message,"output":output})
                )
            } else {
                writeln!(stdout, "{message}")
            };
            if result.is_ok() {
                ExitCode::SUCCESS
            } else {
                let message = "Operation completed, but its result could not be written to stdout.";
                let next = "Check the output destination and inspect the completed operation before retrying.";
                if cli.json {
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
        Err(error) => {
            if cli.json {
                eprintln!(
                    "{}",
                    serde_json::json!({"error":{"code":"operation","message":error.to_string(),"next":next}})
                );
            } else {
                eprintln!("Error: {}\nNext: {next}", terminal_text(&error.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}
fn run(command: Command) -> io::Result<(&'static str, String, Option<PathBuf>)> {
    match command {
        Command::Build { debug, output } => {
            let output = output.unwrap_or_else(|| {
                if cfg!(windows) {
                    "graphit-broker.exe"
                } else {
                    "graphit-broker"
                }
                .into()
            });
            xtask::build::build(debug, &output)?;
            Ok((
                "build",
                format!(
                    "Built executable.\n  Output: {}",
                    terminal_text(&output.to_string_lossy())
                ),
                Some(output),
            ))
        }
        Command::Package {
            debug,
            binary,
            cargo_artifacts,
            output,
        } => {
            xtask::package::package(
                debug,
                &output,
                binary.as_deref(),
                cargo_artifacts.as_deref(),
            )?;
            Ok((
                "package",
                format!(
                    "Created installer package.\n  Output: {}",
                    terminal_text(&output.to_string_lossy())
                ),
                Some(output),
            ))
        }
        Command::Hook { event } => {
            let event = match event {
                HookEvent::PreCommit => xtask::Event::PreCommit,
                HookEvent::PrePush => xtask::Event::PrePush,
            };
            let paths = if event == xtask::Event::PreCommit {
                xtask::staged_paths()?
            } else {
                Vec::new()
            };
            run_checks(xtask::checks(event, &paths))?;
            Ok(("hook", "All selected checks passed.".into(), None))
        }
        Command::Qualify => {
            run_checks(xtask::qualification_checks())?;
            Ok(("qualify", "All qualification checks passed.".into(), None))
        }
    }
}
fn terminal_text(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                c.escape_debug().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}
fn run_checks(checks: Vec<xtask::Check>) -> io::Result<()> {
    for check in checks {
        let status = xtask::execute(check)?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "check failed: {} ({status})",
                check.program
            )));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_and_argument_relationships() {
        Cli::command().debug_assert();
        for name in ["build", "package", "hook", "qualify"] {
            let mut root = Cli::command();
            root.build();
            let help = root
                .find_subcommand_mut(name)
                .unwrap()
                .render_long_help()
                .to_string();
            assert!(help.contains("--json"));
            assert!(!help.contains('\u{1b}'));
        }
        for args in [
            vec!["x", "build", "--debug", "--debug"],
            vec![
                "x", "package", "--output", "new", "--debug", "--binary", "bin",
            ],
            vec![
                "x",
                "package",
                "--output",
                "new",
                "--cargo-artifacts",
                "file",
            ],
            vec!["x", "package"],
            vec!["x", "hook", "invalid"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }
}
