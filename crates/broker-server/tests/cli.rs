//! Exercise the installed executable boundary, including streams and exit codes.
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_graphit-broker"))
        .env_remove("GRAPHIT_BROKER_CONFIG")
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn help_version_and_usage_are_offline_and_do_not_echo_secrets() {
    for name in [
        None,
        Some("serve"),
        Some("check-config"),
        Some("bootstrap-admin"),
        Some("healthcheck"),
    ] {
        let args: Vec<_> = name.into_iter().chain(["--help"]).collect();
        let out = run(&args);
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(
            help.contains("--json") && help.contains("--config <FILE>"),
            "{help}"
        );
        assert!(!help.contains('\u{1b}'));
    }
    let out = run(&["--version"]);
    assert_eq!(
        out.stdout,
        format!("graphit-broker {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
    assert!(out.stderr.is_empty());
    for args in [
        vec!["--password=secret-should-not-print"],
        vec![
            "bootstrap-admin",
            "--password-stdin",
            "secret-should-not-print",
        ],
        vec!["--json", "healthcheck"],
        vec!["--json", "serve"],
        vec!["--check-config"],
        vec!["--bootstrap-admin-stdin"],
        vec!["--healthcheck", "http://localhost/healthz"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty());
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(!error.contains("secret-should-not-print"));
        if args.contains(&"--json") {
            let error: Value = serde_json::from_str(&error).unwrap();
            assert_eq!(error["error"]["code"], "usage");
        } else {
            assert!(error.starts_with("Error:"));
            assert!(error.contains("Next:"));
        }
    }
}
#[test]
fn missing_config_reports_text_or_json_without_echoing_contents() {
    for args in [vec!["check-config"], vec!["check-config", "--json"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_graphit-broker"))
            .env("GRAPHIT_BROKER_CONFIG", "missing-secret-config-file")
            .args(args.clone())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(!error.contains("missing-secret-config-file"));
        if args.contains(&"--json") {
            assert_eq!(
                serde_json::from_str::<Value>(&error).unwrap()["error"]["code"],
                "configuration"
            );
        } else {
            assert!(error.starts_with("Error: configuration file unavailable."));
        }
    }
}
fn health(args: &[&str], status: &str) -> Output {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/healthz", socket.local_addr().unwrap());
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let peer = thread::spawn(move || {
        let (mut stream, _) = socket.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0; 2048];
        assert!(stream.read(&mut buf).unwrap() > 0);
        stream.write_all(response.as_bytes()).unwrap();
    });
    let out = Command::new(env!("CARGO_BIN_EXE_graphit-broker"))
        .env("GRAPHIT_BROKER_CONFIG", "does-not-exist.yaml")
        .args(args)
        .arg(&url)
        .output()
        .unwrap();
    peer.join().unwrap();
    out
}
#[test]
fn healthcheck_ignores_config_and_preserves_http_status_contract() {
    let out = health(&["healthcheck", "--url"], "204 No Content");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"Broker is healthy.\n");
    assert!(out.stderr.is_empty());
    let out = health(&["--json", "healthcheck", "--url"], "200 OK");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["operation"],
        "healthcheck"
    );
    assert!(out.stderr.is_empty());
    for status in ["302 Found", "503 Service Unavailable"] {
        let out = health(&["healthcheck", "--json", "--url"], status);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap()["error"]["code"],
            "listener"
        );
    }
    for url in [
        "file:///secret",
        "http://user:password@localhost/",
        "http://localhost/#secret",
    ] {
        let out = run(&["healthcheck", "--url", url]);
        assert_eq!(out.status.code(), Some(1));
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(!error.contains(url));
    }
}
