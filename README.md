<p align="center">
  <img src="docs/assets/logo.svg" width="72" height="72" alt="Graphit Broker">
</p>

<h1 align="center">Graphit Broker</h1>

<p align="center"><strong>The identity, authorization, AI, and storage gateway for Graphit.</strong></p>

<p align="center">
  <a href="https://github.com/graphit-labs/graphit-broker/releases/latest"><img src="https://img.shields.io/github/v/release/graphit-labs/graphit-broker?style=flat-square&color=b9fb63&labelColor=101311" alt="Latest release"></a>
  <a href="https://github.com/graphit-labs/graphit-broker/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/graphit-labs/graphit-broker/release.yml?style=flat-square&labelColor=101311" alt="Build status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/graphit-labs/graphit-broker?style=flat-square&labelColor=101311" alt="MIT license"></a>
  <a href="https://github.com/sponsors/lainosantos"><img src="https://img.shields.io/badge/Sponsor-Graphit-db61a2?style=flat-square&logo=github-sponsors&labelColor=101311" alt="Sponsor Graphit"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/getting-started.md">Install</a> ·
  <a href="docs/configuration.md">Configure</a> ·
  <a href="docs/api.md">HTTP API</a> ·
  <a href="docs/operations.md">Operations</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/graphit-labs/graphit-code">Graphit Code</a>
</p>

Graphit Broker is the server that a team runs next to [Graphit Code](https://github.com/graphit-labs/graphit-code).
It answers three questions for every Graphit client:

- **Who is this?** The Broker is an OpenID Provider. People sign in with a local password
  (with TOTP), or through your organization's identity provider. Automation uses service
  credentials. Graphit Code receives Broker-signed tokens and never sees passwords or
  upstream IdP secrets.
- **What may they do?** Resource grants stored in SQL decide which people, teams and
  services can see projects, read or write project storage, and use AI services. Nothing is
  allowed until a grant says so. Administration roles are a separate layer.
- **Where is the data?** The Broker hands out short-lived, project-scoped S3 credentials
  through STS, and proxies embeddings and rerank requests to a provider or a local GGUF model,
  so API keys and permanent storage credentials stay on the server.

It also serves a web console at `/admin/` for users, roles, project access, agent
instructions and the Hub artifacts every project must keep, and a realtime channel that
Graphit installations use to share live project state.

The Broker is built and released on its own: it shares no code with Graphit Code, and the
two meet only over the [HTTP API](docs/api.md). Local GGUF models run in-process on
llama.cpp, so no separate model server is needed.

## Quick start

1. Install a release binary (Linux, macOS, Windows) or build the Docker image. See
   [getting started](docs/getting-started.md).
2. Generate an Ed25519 signing key and a pepper, then write `config.yaml`. The
   [configuration guide](docs/configuration.md) walks through a complete file.
   [`examples/health-only.yaml`](examples/health-only.yaml) is the smallest working file
   (SQLite, no services).
3. Check and start it:

   ```sh
   graphit-broker check-config --config config.yaml
   graphit-broker --config config.yaml
   graphit-broker healthcheck --url http://127.0.0.1:8080/healthz
   ```

4. Create the first administrator from a protected password file, then sign in at `/admin/`:

   ```sh
   graphit-broker bootstrap-admin --config config.yaml < first-admin-password.txt
   ```

5. In **Project access**, give people access to projects. A new database denies everything.

## Documentation

| Guide | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Install, Docker, local models, first administrator, health checks |
| [Configuration](docs/configuration.md) | Annotated `config.yaml` and every key with its default |
| [Authentication](docs/authentication.md) | Sign-in methods, OAuth/OIDC endpoints, MFA, device flow, upstream IdPs |
| [Authorization](docs/authorization.md) | Roles, resource grants, storage credentials, AI and presence access |
| [Administration](docs/administration.md) | The `/admin/` console, agent instructions, required Hub artifacts and the administration API |
| [Repository indexing](docs/indexing.md) | Registering Git repositories, webhooks, indexing workers and the job API |
| [Service mesh](docs/mesh.md) | The dependency map between Hub projects: documents, resolution rules, visibility |
| [HTTP API](docs/api.md) | Every endpoint, with request and response shapes |
| [Operations](docs/operations.md) | Databases, deployment hardening, backups, monitoring, troubleshooting |
| [Architecture](docs/architecture.md) | Crates, request flow and storage backends |
| [Contributing](CONTRIBUTING.md) | Building, testing, linting and the `xtask` runner |

## License

[MIT](LICENSE)
