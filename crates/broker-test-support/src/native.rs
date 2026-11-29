//! Start and stop the real `graphit-broker` executable.
//! Callers pass `env!("CARGO_BIN_EXE_graphit-broker")` (or a packaged binary).
use std::{
    net::SocketAddr,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::process::{Child, Command};

pub fn command(binary: impl AsRef<Path>) -> Command {
    let mut command = Command::new(binary.as_ref());
    command.kill_on_drop(true);
    command
}
/// Spawn with `--config` and wait until `/healthz` answers 2xx.
pub async fn start(binary: impl AsRef<Path>, config: &Path, address: SocketAddr) -> Child {
    let mut child = command(binary)
        .arg("--config")
        .arg(config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    loop {
        if tokio::time::timeout_at(
            end.into(),
            client.get(format!("http://{address}/healthz")).send(),
        )
        .await
        .expect("native Broker readiness request deadline")
        .is_ok_and(|r| r.status().is_success())
        {
            return child;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "native Broker exited before readiness"
        );
        assert!(Instant::now() < end, "native Broker did not become ready");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// SIGTERM (kill on other platforms), then check the exit status where it is meaningful.
pub async fn stop(mut child: Child, success: bool) {
    #[cfg(unix)]
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().unwrap().to_string()])
            .status()
            .await
            .unwrap()
            .success()
    );
    #[cfg(not(unix))]
    child.kill().await.unwrap();
    let exit = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("native Broker shutdown deadline")
        .unwrap();
    #[cfg(unix)]
    assert_eq!(exit.success(), success, "native Broker exit: {exit}");
    #[cfg(not(unix))]
    let _ = (exit, success);
}
