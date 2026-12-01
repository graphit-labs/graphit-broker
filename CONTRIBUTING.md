# Contributing

## Prerequisites

- Rust 1.98 (`rustup toolchain install 1.98.0 --component rustfmt --component clippy`).
- A C/C++ compiler, CMake 3.28+, libclang and `pkg-config`/OpenSSL headers on Linux. The local
  model engine (llama.cpp through `llama-cpp-sys-2`) is compiled from source.
- Node 22 for the administration console in `ui/`; Python 3 for the installer tests.
- On Windows, `git config --global core.longpaths true` before fetching.

Every dependency comes from crates.io at the version in `Cargo.lock`, except the llama.cpp
bindings (`llama-cpp-2`, `llama-cpp-sys-2`), which are pinned to a `utilityai/llama-cpp-rs` Git
revision whose llama.cpp knows the EmbeddingGemma 2 architecture. Nothing else needs to be
checked out.

```sh
cargo fetch --locked
```

## Build

```sh
cargo run --locked -p xtask -- build              # release build, writes ./graphit-broker
cargo run --locked -p xtask -- build --debug --output .build/graphit-broker
```

`make build` does the same. With the CUDA backend (needs the CUDA toolkit; set `CUDA_PATH`):

```sh
cargo build --release --locked -p broker-server --features cuda --bin graphit-broker \
  --message-format=json-render-diagnostics > .build/artifacts.jsonl
cargo run --release --locked -p xtask -- package --binary target/release/graphit-broker \
  --cargo-artifacts .build/artifacts.jsonl --output .build/cuda-package
```

### Packages

`xtask package` writes an installer archive and its `.sha256` into a new directory. The
archive holds the executable, its non-system runtime libraries under `graphit-runtime/` and
license notices:

```sh
cargo run --release --locked -p xtask -- package --output .build/installer-package
cargo run --release --locked -p xtask -- package --binary ./graphit-broker --output .build/pkg
```

`make install` builds, packages and installs into `PREFIX` (default `/usr/local/bin`, or
`%LOCALAPPDATA%/Programs/graphit-broker` on Windows). `make docker-build` builds the
`graphit-broker:dev` image from the same package.

## Test and lint

| Command | What it runs |
|---|---|
| `make fmt` | `cargo fmt --all` |
| `make vet` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `make test` | `cargo test --workspace --all-targets` (offline) |
| `make check` | The pre-push gate: format check, Clippy, doc tests and workspace tests |
| `make ui` | Builds the administration console (`ui/`) into the embedded page `crates/broker-presence/assets/admin/index.html` |
| `make ui-check` | The console's lint, type checks and tests, and that the committed page matches a fresh build |
| `python3 scripts/test-install.py` | Unix installer against local archives |
| `make qualify` | Tests that need real services (below) |

The ordinary suite needs no network, Docker, database server or model download. Tests start
the real `graphit-broker` binary on loopback with temporary SQLite databases where they need a
server.

Tests marked `#[ignore]` need external services: PostgreSQL with TLS in Docker, S3 test tools
(`GOBIN=DIR sh scripts/prepare-s3-test-tools.sh`, needs Go), Docker for the container test,
and GGUF model bundles (`GRAPHIT_TEST_GEMMA_BUNDLE`, `GRAPHIT_TEST_RERANK_BUNDLE`) for the
local model tests. `make qualify` (`xtask qualify`) runs them through
[cargo-nextest](https://nexte.st) (`cargo install --locked cargo-nextest`), one at a time,
with the `qualify` profile in `.config/nextest.toml` choosing which ones; it then builds the
Hub storage fixture, runs `cargo audit`, builds the binary and runs the container test.
`make docker-check` runs only the container test.
The PostgreSQL cases of the SQL backend matrix (`backend_test!`) are not in `qualify`; run them
with `cargo nextest run --workspace --profile docker --run-ignored only -E 'test(/::postgres$/)'`.

Shared fixtures (PostgreSQL and MinIO processes, the in-process server, native binary
helpers) live in the dev-only `crates/broker-test-support` crate. Test configuration fixtures
live in `crates/broker-server/tests/fixtures/`.

## Git hooks

Hooks are declared under `githooks` in `.graphit/project.json` and installed by
`graphit git sync`:

- **pre-commit:** actionlint and `xtask hook pre-commit` (whitespace, formatting, and shell or
  console checks for the staged paths; console changes run `npm --prefix ui run check`).
- **pre-push:** format check, Clippy, the CLI and startup tests, xtask tests and the installer
  tests.

## CI and releases

- **Native CI** (`.github/workflows/ci.yml`) runs `xtask hook pre-push` on Linux, macOS and
  Windows, and the console's lint, type checks, tests and build, failing when the committed
  page differs from the fresh build.
- **Native qualification** (`qualification.yml`) runs `xtask qualify`, builds the Linux
  (with CUDA), macOS and Windows packages and tests the installed packages. Run it manually
  with `gh workflow run qualification.yml -f platform=linux-amd64` (or `darwin-arm64`,
  `windows-amd64`, `all`).
- **Release** (`release.yml`) runs on a `vX.Y.Z` tag. It requires qualification for the tagged
  commit, uploads the three platform archives and their checksums to the GitHub Release, and
  publishes the container image. It never overwrites existing release assets.

## Security review of dependencies

`cargo audit` runs in qualification. `.cargo/audit.toml` lists one accepted advisory,
RUSTSEC-2023-0071 (`rsa`, pulled in by `openidconnect`): the Broker only verifies RSA
signatures with public keys and signs its own tokens with Ed25519. Re-check that exception
whenever authentication or crypto dependencies change (`cargo tree --locked -i rsa`).

Tokio is pinned to exactly 1.53.3 for RUSTSEC-2026-0386; keep it compatible with the Graphit
Code revision when updating either project.
