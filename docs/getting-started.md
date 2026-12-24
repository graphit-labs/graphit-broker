# Getting started

This guide installs the Broker, gives it a database, a signing key and a pepper, creates
the first administrator and checks that it is healthy.

## Install

### Release binary

The installers download a release archive for Linux amd64, macOS arm64 or Windows amd64,
verify its SHA-256 sidecar, and install the executable with its bundled runtime libraries.

```sh
curl -fsSLO https://raw.githubusercontent.com/graphit-labs/graphit-broker/main/install.sh
sh install.sh                          # latest release into ~/.local/bin
sh install.sh --version v0.10.0 --install-dir /opt/graphit/bin
```

```powershell
./install.ps1                          # latest release into %LOCALAPPDATA%\Programs\graphit-broker
./install.ps1 -Version v0.10.0 -InstallDir C:\graphit\bin
```

Both installers also accept a local archive (`--archive FILE` / `-Archive FILE`) that has its
`.sha256` file next to it. Keep the executable and its `graphit-runtime/` directory together
if you move them.

### From source

You need Rust 1.98, a C/C++ toolchain, CMake and libclang (the local model engine is built
from source). Then:

```sh
cargo fetch --locked
cargo run --locked -p xtask -- build            # writes ./graphit-broker
make install PREFIX=$HOME/.local/bin            # build, package and install
```

On Windows, enable Git long paths (`git config --global core.longpaths true`) before
fetching. Release packages for Linux and Windows add the Vulkan GPU backend (Cargo feature
`vulkan`); see [CONTRIBUTING](../CONTRIBUTING.md).

### Docker

Releases publish the image `ghcr.io/graphit-labs/graphit-broker`, tagged by version and
`latest`. The image holds the release package on Debian 13 (`debian:trixie-slim`, pinned by
digest); nothing is compiled inside it. To build it from a checkout:

```sh
make docker-build                               # package, then build graphit-broker:dev
```

The package's executable needs glibc 2.41 or older at build time, so on a newer distribution
build it in an Ubuntu 24.04 or Debian 13 container (the release builds on Ubuntu 24.04), then
`xtask package --binary … --output installer-package` and `docker build .`.

The image runs as `graphit:graphit` (UID/GID 10001) and listens on 8080. Its working
directory, `/home/graphit/.graphit/broker`, is the one volume: it holds `config.yaml`, the
signing key and, with SQLite, the database. Make it writable by UID 10001.

```sh
# config.yaml and signing.pk8 (see below) in /srv/graphit-broker, owned by 10001
sudo chown -R 10001:10001 /srv/graphit-broker && sudo chmod 0700 /srv/graphit-broker
broker() { docker run --env BROKER_PEPPER \
  --mount type=bind,src=/srv/graphit-broker,dst=/home/graphit/.graphit/broker "$@"; }
broker --rm ghcr.io/graphit-labs/graphit-broker:latest check-config
broker --rm -i ghcr.io/graphit-labs/graphit-broker:latest bootstrap-admin < first-admin-password
broker -d --name graphit-broker --restart unless-stopped -p 127.0.0.1:8080:8080 \
  ghcr.io/graphit-labs/graphit-broker:latest
```

Inside the container keep `server.address: 0.0.0.0:8080` (the default) and set
`server.public_url` to the HTTPS address of the reverse proxy in front of it. The image sets
`GRAPHIT_BROKER_CONFIG` to the config path and has a `HEALTHCHECK` that probes `/healthz`
(change `GRAPHIT_BROKER_HEALTHCHECK_URL` if you change the port). The entrypoint checks the
volume and config, then execs the Broker as PID 1, so `docker stop` triggers a normal
shutdown. `help`, `--version` and `healthcheck` run without a config.

Graphit Code's repository has a Docker Compose example that runs the Broker, a Graphit Code
server and MinIO behind Caddy for TLS:
[docker/server](https://github.com/graphit-labs/graphit-code/tree/main/docker/server).

Startup hooks: mount scripts read-only at `/docker-entrypoint.d/init.d/` (run before the
config checks) or `/docker-entrypoint.d/pre-start.d/` (run right before the Broker). They run
in file-name order as UID 10001; `.sh` files run with `/bin/sh`, other files must be
executable. A failing hook stops startup. Hooks run on every container start, so make them
repeatable.

The image runs local models on the CPU unless the container can reach a Vulkan driver. It
carries the Vulkan loader but no driver:

- NVIDIA: install the NVIDIA Container Toolkit and start the container with
  `--gpus all -e NVIDIA_DRIVER_CAPABILITIES=compute,utility,graphics`; the toolkit mounts the
  host driver, including its Vulkan driver, into the container.
- AMD and Intel (Mesa): build an image on top of the release that adds the Mesa Vulkan
  drivers, and pass the GPU with `--device /dev/dri`:

  ```dockerfile
  FROM ghcr.io/graphit-labs/graphit-broker:latest
  USER root
  RUN apt-get update && apt-get install -y --no-install-recommends mesa-vulkan-drivers \
      && rm -rf /var/lib/apt/lists/*
  USER graphit:graphit
  ```

Then set `upstream.device: auto` (or `vulkan`). The administration console's status page and
the startup log show the backend a loaded model runs on.

## Prepare keys and secrets

The Broker signs its tokens with an Ed25519 key in PKCS#8 DER form, and derives every
stored credential digest from a pepper of at least 32 bytes.

```sh
openssl genpkey -algorithm ed25519 -outform DER -out signing.pk8
chmod 600 signing.pk8
export BROKER_PEPPER="$(openssl rand -base64 48)"
```

Keep the pepper in your secret manager. Changing it later invalidates every local
password, session, token and service credential.

## Write the configuration

Start from one of these and adjust it with the [configuration guide](configuration.md):

- [`examples/health-only.yaml`](../examples/health-only.yaml): SQLite, no storage or AI
  services. Good for a first run.
- [`config.example.yaml`](../config.example.yaml): PostgreSQL with TLS.
- [`examples/local-models.yaml`](../examples/local-models.yaml): local GGUF embeddings and
  rerank.

The Broker reads `--config FILE`, else `GRAPHIT_BROKER_CONFIG`, else
`~/.graphit/broker/config.yaml` (the `~/.graphit` part moves with `GRAPHIT_GLOBAL_DIR`).

```sh
graphit-broker check-config --config config.yaml
```

`check-config` validates the file, reads the key and CA files and builds every configured
route, but opens no database, socket or volume. Startup can still fail on things it cannot
check, such as an unreachable database.

## Local models (optional)

The Broker can run embeddings and rerank locally with GGUF models:

| Service | `upstream.protocol` | Model |
|---|---|---|
| Embeddings | `gguf-embeddinggemma2` | EmbeddingGemma 2 |
| Rerank | `gguf-bge-reranker-v2-m3` | BAAI bge-reranker-v2-m3, F16 |

The models run inside the Broker process on llama.cpp. The Broker does not download them.
Provision a bundle directory with the GGUF weights and a typed manifest that declares the
model ID, revision, artifact digests and recipe, then point `upstream.directory`,
`upstream.manifest_file` and `upstream.model` at it. Startup validates the manifest; weights
are verified and loaded on the first uncached request and unloaded after
`idle_timeout_seconds` (default 300) without inference. See
[local models](configuration.md#local-models) for how they run.

`upstream.device` is `cpu` by default. `auto` uses a supported GPU when one is available
and falls back to CPU; `vulkan` (Linux and Windows) and `metal` (macOS) require that backend.
The Linux and Windows packages load the Vulkan backend only when the host has a Vulkan
loader and driver (installed with the GPU driver); without them the Broker starts normally
and runs models on the CPU, with the CPU code chosen for the processor at startup. `threads` defaults to half
the logical CPUs. Changing device or threads does not change the cache identity, so you can
move a model between CPU and GPU without re-embedding.

## Create the first administrator

Local sign-in and the administration cookie session must be enabled first
(`auth.local.login.enabled: true` and `administration.cookie.enabled: true`). Then pipe a
temporary password into `bootstrap-admin`:

```sh
graphit-broker bootstrap-admin --config config.yaml < /run/secrets/first-admin-password
```

- The password comes from stdin only (never an argument or environment variable), must be
  15 to 4096 bytes of UTF-8 with at least 15 characters, and one trailing newline is removed.
- The command creates the local user `admin` (subject `admin`) with the `admin` role, and
  refuses to run if any local user already exists.
- It does not start the server or create a session.

Start the server and sign in at `https://YOUR-BROKER/admin/`. You must replace the temporary
password, then enroll TOTP (unless `auth.local.mfa.required: false`) and keep the ten
recovery codes.

The administrator can manage the Broker but has no project access yet. Give access in
**Access** (see [authorization](authorization.md)).

## Run and check health

```sh
graphit-broker --config config.yaml             # same as `graphit-broker serve`
graphit-broker healthcheck --url http://127.0.0.1:8080/healthz
graphit-broker --version
```

`/healthz` (liveness) returns 200 whenever the process answers; `/readyz` (readiness) returns 200
while the Broker accepts work and its database answers, and 503 once shutdown begins or when the
database does not answer within 2 s (see [monitoring](operations.md#monitoring)). `healthcheck` exits non-zero unless it gets a 2xx; it
follows no redirects, times out after five seconds and does not read the configuration.

CLI results go to stdout and errors go to stderr as one `Error:` line. Exit codes are 0 for
success, 2 for usage errors and 1 for failures.

SIGTERM and SIGINT stop accepting work, drain requests within `server.shutdown_timeout`, and
close the database.

### systemd user service

```ini
[Unit]
Description=Graphit Broker

[Service]
Type=simple
ExecStart=%h/.local/bin/graphit-broker --config %h/.graphit/broker/config.yaml
Restart=on-failure

[Install]
WantedBy=default.target
```

Save it as `~/.config/systemd/user/graphit-broker.service`, then run
`systemctl --user daemon-reload && systemctl --user enable --now graphit-broker`.
