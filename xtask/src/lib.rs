pub mod build;
pub mod package;

use std::{
    io,
    process::{Command, ExitStatus},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    PreCommit,
    PrePush,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Check {
    pub program: &'static str,
    pub args: &'static [&'static str],
}

const fn cargo(args: &'static [&'static str]) -> Check {
    Check {
        program: "cargo",
        args,
    }
}

const FMT: Check = cargo(&["fmt", "--all", "--check"]);
const CLIPPY: Check = cargo(&[
    "clippy",
    "--locked",
    "--offline",
    "--workspace",
    "--all-targets",
    "--keep-going",
    "--",
    "-D",
    "warnings",
]);
const DOC: Check = cargo(&["test", "--locked", "--offline", "--workspace", "--doc"]);
const TEST: Check = cargo(&[
    "test",
    "--locked",
    "--offline",
    "--workspace",
    "--all-targets",
    "--no-fail-fast",
]);
/// Every ignored contract that needs real PostgreSQL, MySQL, MinIO, OIDC peers or
/// packaging. `.config/nextest.toml` selects them and runs them one at a time.
const CONTRACTS: Check = cargo(&[
    "nextest",
    "run",
    "--locked",
    "--offline",
    "--workspace",
    "--profile",
    "qualify",
    "--run-ignored",
    "only",
]);
const HUB_STORAGE_FIXTURE_BUILD: Check = cargo(&[
    "build",
    "--locked",
    "--offline",
    "-p",
    "broker-presence",
    "--example",
    "hub_storage_fixture",
]);
const AUDIT: Check = cargo(&["audit", "--file", "Cargo.lock", "--json"]);
const BUILD: Check = cargo(&[
    "run", "--locked", "--quiet", "-p", "xtask", "--", "build", "--debug",
]);
/// Runs after the package step in `execute`, which supplies the container input.
const DOCKER: Check = cargo(&[
    "test",
    "--locked",
    "--offline",
    "-p",
    "broker-server",
    "--test",
    "container",
    "--",
    "--ignored",
    "--exact",
    "broker_native_container_contract",
    "--test-threads=1",
]);
const DIFF: Check = Check {
    program: "git",
    args: &["diff", "--cached", "--check"],
};
const SHELL: Check = Check {
    program: "sh",
    args: &["-n", "docker-entrypoint.sh"],
};
const INSTALLER_SYNTAX: Check = Check {
    program: "sh",
    args: &["-n", "install.sh"],
};
const TEST_TOOLS_SYNTAX: Check = Check {
    program: "sh",
    args: &["-n", "scripts/prepare-s3-test-tools.sh"],
};
const UI: Check = Check {
    program: "node",
    args: &["scripts/check-admin-ui.cjs"],
};

/// Real-service contracts first, then the release-shaped steps that depend on them.
pub fn qualification_checks() -> Vec<Check> {
    vec![CONTRACTS, HUB_STORAGE_FIXTURE_BUILD, AUDIT, BUILD, DOCKER]
}

/// Classify raw NUL-separated Git paths without lossy UTF-8 conversion.
pub fn checks(event: Event, staged: &[u8]) -> Vec<Check> {
    if event == Event::PrePush {
        return vec![FMT, CLIPPY, DOC, TEST];
    }
    let mut selected = vec![DIFF, FMT];
    let mut shell = false;
    let mut ui = false;
    let mut installer = false;
    let mut tools = false;
    for path in staged
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        shell |= path == b"docker-entrypoint.sh"
            || path == b"Dockerfile"
            || path.starts_with(b"docker-compose")
            || path.starts_with(b"compose.")
            || path.starts_with(b"scripts/");
        installer |= path == b"install.sh";
        tools |= path == b"scripts/prepare-s3-test-tools.sh";
        ui |= path.starts_with(b"crates/broker-presence/assets/admin/")
            || path == b"scripts/check-admin-ui.cjs"
            || path == b"scripts/test-admin-instructions.cjs";
    }
    if shell {
        selected.push(SHELL);
    }
    if installer {
        selected.push(INSTALLER_SYNTAX);
    }
    if tools {
        selected.push(TEST_TOOLS_SYNTAX);
    }
    if ui {
        selected.push(UI);
    }
    selected
}

pub fn staged_paths() -> io::Result<Vec<u8>> {
    let output = Command::new("git")
        .args(["diff", "--cached", "--name-only", "-z"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("cannot inspect staged paths"));
    }
    Ok(output.stdout)
}

pub fn execute(check: Check) -> io::Result<ExitStatus> {
    eprintln!("Checking: {} {}", check.program, check.args.join(" "));
    let package = if check == DOCKER
        && std::env::var_os("GRAPHIT_BROKER_CONTAINER_IMAGE").is_none()
        && std::env::var_os("GRAPHIT_BROKER_CONTAINER_PACKAGE").is_none()
    {
        let temporary = tempfile::tempdir()?;
        package::package(
            false,
            &temporary.path().join("package"),
            Some(std::path::Path::new("graphit-broker")),
            None,
        )?;
        Some(temporary)
    } else {
        None
    };
    let mut command = Command::new(check.program);
    command.args(check.args);
    if check.program == "cargo" {
        // Cargo supplies the child package's identity. Forwarding xtask's identity
        // changes rerun-if-env-changed fingerprints of native dependency builds.
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(|name| {
                name.starts_with("CARGO_PKG_")
                    || matches!(name, "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH")
            }) {
                command.env_remove(name);
            }
        }
    }
    if let Some(package) = &package {
        command.env(
            "GRAPHIT_BROKER_CONTAINER_PACKAGE",
            package
                .path()
                .join("package/graphit-broker-linux-amd64.tar.gz"),
        );
    }
    command
        .stdout(std::process::Stdio::from(std::io::stderr()))
        .status()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hooks_select_static_checks_by_path_and_push_runs_the_workspace() {
        assert_eq!(checks(Event::PreCommit, b"Makefile\0"), vec![DIFF, FMT]);
        assert_eq!(
            checks(
                Event::PreCommit,
                b"crates/broker-presence/assets/admin/index.html\0"
            ),
            vec![DIFF, FMT, UI]
        );
        assert_eq!(
            checks(Event::PreCommit, b"docker-entrypoint.sh\0install.sh\0"),
            vec![DIFF, FMT, SHELL, INSTALLER_SYNTAX]
        );
        assert_eq!(
            checks(Event::PreCommit, b"scripts/prepare-s3-test-tools.sh\0"),
            vec![DIFF, FMT, SHELL, TEST_TOOLS_SYNTAX]
        );
        assert_eq!(
            checks(Event::PrePush, b"Cargo.toml\0"),
            vec![FMT, CLIPPY, DOC, TEST]
        );
    }
    #[test]
    fn qualification_runs_contracts_before_the_release_shaped_steps() {
        assert_eq!(
            qualification_checks(),
            vec![CONTRACTS, HUB_STORAGE_FIXTURE_BUILD, AUDIT, BUILD, DOCKER]
        );
    }
    #[test]
    fn the_contract_profile_names_only_existing_test_targets() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let config = std::fs::read_to_string(root.join(".config/nextest.toml")).unwrap();
        assert!(config.contains("[profile.qualify]"));
        for name in config
            .split("binary(")
            .skip(1)
            .filter_map(|rest| rest.split_once(')'))
            .map(|(name, _)| name)
            .filter(|name| !name.starts_with('/'))
        {
            let found = std::fs::read_dir(root.join("crates"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .chain([root.join("xtask")])
                .any(|krate| krate.join("tests").join(format!("{name}.rs")).is_file());
            assert!(found, "{name} is not a test target");
        }
    }
}
