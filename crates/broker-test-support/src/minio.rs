use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

/// Where the owned MinIO runs: a child process from PATH, or a container of the local image
/// named by `BROKER_TEST_MINIO_IMAGE` (with `minio` and `mc` on its PATH) on the host network.
enum Runner {
    Process(Child),
    Container(String),
}
pub struct Minio {
    runner: Runner,
    folder: TempDir,
    root_key: Zeroizing<String>,
    root_secret: Zeroizing<String>,
    pub caller_key: Zeroizing<String>,
    pub caller_secret: Zeroizing<String>,
    pub endpoint: String,
    pub bucket: String,
}
fn random(prefix: &str) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 24]);
    getrandom::fill(bytes.as_mut()).expect("fixture randomness unavailable");
    Zeroizing::new(format!(
        "{prefix}{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
impl Minio {
    /// Confirm the owned child has exited and was reaped before acknowledging IPC shutdown.
    pub fn shutdown(&mut self) -> std::io::Result<()> {
        let child = match &mut self.runner {
            Runner::Container(name) => {
                let status = docker(&["rm", "-f", name.as_str()]).status()?;
                return if status.success() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(
                        "owned MinIO container removal failed",
                    ))
                };
            }
            Runner::Process(child) => child,
        };
        if child.try_wait()?.is_none()
            && let Err(error) = child.kill()
            && child.try_wait()?.is_none()
        {
            return Err(error);
        }
        child.wait().map(|_| ())
    }
    fn alive(&mut self) -> bool {
        match &mut self.runner {
            Runner::Process(child) => child.try_wait().unwrap().is_none(),
            Runner::Container(name) => {
                docker(&["inspect", "-f", "{{.State.Running}}", name.as_str()])
                    .stdout(Stdio::piped())
                    .output()
                    .is_ok_and(|out| out.stdout.starts_with(b"true"))
            }
        }
    }
    pub async fn start() -> Self {
        let folder = tempfile::Builder::new()
            .prefix("owned-broker-sts-")
            .tempdir()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let endpoint = format!("http://127.0.0.1:{port}");
        let root_key = random("root");
        let root_secret = random("root-secret");
        let caller_key = random("caller");
        let caller_secret = random("caller-secret");
        let bucket = format!("graphit-sts-{}", &caller_key[6..18]);
        let data = folder.path().join("data");
        let address = format!("127.0.0.1:{port}");
        let server = [
            "server",
            data.to_str().unwrap(),
            "--address",
            &address,
            "--console-address",
            "127.0.0.1:0",
            "--quiet",
        ];
        let runner = match std::env::var("BROKER_TEST_MINIO_IMAGE") {
            Ok(image) => {
                let name = format!("gt-broker-minio-{}", &caller_key[6..18]);
                let path = folder.path().to_str().unwrap();
                let status = docker(&[
                    "run",
                    "-d",
                    "--name",
                    &name,
                    "--network",
                    "host",
                    "--user",
                    &user(),
                ])
                .args([
                    "-v",
                    &format!("{path}:{path}"),
                    "-e",
                    &format!("HOME={path}"),
                ])
                .args([
                    "-e",
                    "MINIO_ROOT_USER",
                    "-e",
                    "MINIO_ROOT_PASSWORD",
                    "-e",
                    "MINIO_BROWSER=off",
                ])
                .args([image.as_str(), "minio"])
                .args(server)
                .env("MINIO_ROOT_USER", root_key.as_str())
                .env("MINIO_ROOT_PASSWORD", root_secret.as_str())
                .status()
                .expect("start MinIO test container (docker must be on PATH)");
                assert!(status.success(), "owned MinIO container did not start");
                Runner::Container(name)
            }
            Err(_) => Runner::Process(
                Command::new("minio")
                    .args(server)
                    .env("MINIO_ROOT_USER", root_key.as_str())
                    .env("MINIO_ROOT_PASSWORD", root_secret.as_str())
                    .env("MINIO_BROWSER", "off")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("start MinIO test tool (minio must be on PATH)"),
            ),
        };
        let mut fixture = Self {
            runner,
            folder,
            root_key,
            root_secret,
            caller_key,
            caller_secret,
            endpoint,
            bucket,
        };
        let ready = Instant::now() + Duration::from_secs(60);
        loop {
            assert!(fixture.alive(), "owned MinIO exited before ready");
            if fixture.run(&["ready", "fixture"]) {
                break;
            }
            assert!(Instant::now() < ready, "owned MinIO readiness deadline");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        fixture.admin(&["mb", &format!("fixture/{}", fixture.bucket)]);
        let policy = serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":[format!("arn:aws:s3:::{}",fixture.bucket),format!("arn:aws:s3:::{}/*",fixture.bucket)]}]});
        fixture.policy("fixture-parent", &policy);
        let (key, secret) = (fixture.caller_key.clone(), fixture.caller_secret.clone());
        fixture.user(&key, &secret, "fixture-parent");
        fixture
    }
    fn mc(&self, args: &[&str]) -> Command {
        let host = self.endpoint.replacen(
            "http://",
            &format!(
                "http://{}:{}@",
                self.root_key.as_str(),
                self.root_secret.as_str()
            ),
            1,
        );
        let mut command = match &self.runner {
            Runner::Process(_) => Command::new("mc"),
            Runner::Container(name) => {
                let mut command = docker(&["exec", "--user", &user(), "-e", "MC_HOST_fixture"]);
                command.args([name.as_str(), "mc"]);
                command
            }
        };
        command
            .arg("--config-dir")
            .arg(self.folder.path().join("mc-config"))
            .arg("--quiet")
            .args(args)
            .env("MC_HOST_fixture", host)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }
    /// Creates (or replaces) the named policy from its JSON document.
    pub fn policy(&self, name: &str, document: &serde_json::Value) {
        let path = self.folder.path().join(format!("policy-{name}.json"));
        std::fs::write(&path, document.to_string()).unwrap();
        self.admin(&[
            "admin",
            "policy",
            "create",
            "fixture",
            name,
            path.to_str().unwrap(),
        ]);
    }
    /// Adds a user with the named policy attached.
    pub fn user(&self, key: &str, secret: &str, policy: &str) {
        self.admin(&["admin", "user", "add", "fixture", key, secret]);
        self.admin(&[
            "admin", "policy", "attach", "fixture", policy, "--user", key,
        ]);
    }
    fn run(&self, args: &[&str]) -> bool {
        let mut child = self
            .mc(args)
            .spawn()
            .expect("start MinIO test client (mc must be on PATH)");
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status.success();
            }
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    pub fn admin(&self, args: &[&str]) {
        assert!(self.run(args), "owned MinIO administration failed");
    }
    pub fn seed(&self, key: &str, bytes: &[u8]) {
        let path = self.folder.path().join("seed");
        std::fs::write(&path, bytes).unwrap();
        self.admin(&[
            "cp",
            path.to_str().unwrap(),
            &format!("fixture/{}/{key}", self.bucket),
        ]);
    }
    pub fn exists(&self, key: &str) -> bool {
        self.run(&["stat", &format!("fixture/{}/{key}", self.bucket)])
    }
    pub fn pause(&mut self) {
        self.signal("-STOP", "pause");
    }
    pub fn resume(&mut self) {
        self.signal("-CONT", "unpause");
    }
    fn signal(&mut self, signal: &str, verb: &str) {
        assert!(self.alive());
        let status = match &self.runner {
            Runner::Process(child) => Command::new("kill")
                .args([signal, &child.id().to_string()])
                .status(),
            Runner::Container(name) => docker(&[verb, name.as_str()]).status(),
        };
        assert!(status.unwrap().success());
    }
}
fn docker(args: &[&str]) -> Command {
    let mut command = Command::new("docker");
    command
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}
/// This user's uid:gid, so container files in the fixture folder stay removable.
fn user() -> String {
    let id = |flag| {
        let out = Command::new("id")
            .arg(flag)
            .output()
            .expect("id is on PATH");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    format!("{}:{}", id("-u"), id("-g"))
}
impl Drop for Minio {
    fn drop(&mut self) {
        if self.shutdown().is_ok() {
            return;
        }
        if let Runner::Process(child) = &mut self.runner {
            if child.try_wait().ok().flatten().is_none() {
                let _ = Command::new("kill")
                    .args(["-CONT", &child.id().to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = child.kill();
            }
            let _ = child.wait(); // Reap the owned process before TempDir cleanup.
        }
    }
}

/// Hub catalog fixtures: a route that reads this bucket under [`CATALOG_PREFIX`] as
/// [`CATALOG_ROLE`], and the policies that model an IAM role in MinIO.
pub const CATALOG_PREFIX: &str = "tenant";
pub const CATALOG_ROLE: &str = "arn:aws:iam::123456789012:role/graphit-catalog";
impl Minio {
    /// The policy of a role that reads `bucket`. MinIO grants it only to sessions assumed with
    /// AssumeRole (`aws:principaltype`), never to the user's own key: like an IAM role that the
    /// Broker's identity may only assume.
    pub fn role_reads(bucket: &str) -> serde_json::Value {
        serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow",
            "Action":["s3:ListBucket","s3:GetObject"],
            "Resource":[format!("arn:aws:s3:::{bucket}"),format!("arn:aws:s3:::{bucket}/*")],
            "Condition":{"StringEquals":{"aws:principaltype":["AssumedRole"]}}}]})
    }
    /// Stores an active project's Hub metadata and one artifact.
    pub fn seed_project(&self, id: &str, name: &str) {
        let project = format!("{CATALOG_PREFIX}/v1/projects/{id}");
        let metadata = serde_json::json!({"v":1,"project":{"id":id,"name":name,"status":"active"}});
        self.seed(
            &format!("{project}/hub/metadata/project.json"),
            metadata.to_string().as_bytes(),
        );
        self.seed(&format!("{project}/artifacts/skill/1.0.0.tgz"), b"artifact");
    }
    /// A catalog reader for route `primary` with this base identity; `sts` overrides the
    /// STS endpoint (MinIO's own by default).
    pub fn catalog(
        &self,
        key: &str,
        secret: &str,
        sts: Option<&str>,
    ) -> std::sync::Arc<broker_storage::HubCatalogReader> {
        use broker_storage::*;
        let route = AwsStorageRoute::new(AwsStorageRouteConfig {
            name: "primary".into(),
            region: "us-east-1".into(),
            bucket: self.bucket.clone(),
            base_prefix: CATALOG_PREFIX.into(),
            conditional_delete: false,
            s3_endpoint: Some(self.endpoint.clone()),
            sts_endpoint: sts.map(str::to_owned),
            role_arn: CATALOG_ROLE.into(),
            session_name: "graphit-broker".into(),
            session_duration: Duration::from_secs(900),
            credential_source: AwsCredentialSource::StaticPair(
                PrivateStaticCredentials::new(
                    Zeroizing::new(key.into()),
                    Zeroizing::new(secret.into()),
                )
                .unwrap(),
            ),
            endpoint_transport: AwsEndpointTransport::LoopbackHttp,
        })
        .unwrap();
        let issuer = AwsStorageIssuer::new(vec![route], Duration::from_secs(10)).unwrap();
        std::sync::Arc::new(HubCatalogReader::new(
            std::sync::Arc::new(StorageCredentialsService::new(vec![issuer]).unwrap()),
            std::num::NonZeroUsize::new(65536).unwrap(),
        ))
    }
}
