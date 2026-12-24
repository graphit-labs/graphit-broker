# Architecture

The Broker is one Rust executable, `graphit-broker`, built from a self-contained Cargo
workspace. It depends on crates.io crates and the upstream `llama-cpp-rs` bindings, pinned by Git
revision; [Graphit Code](https://github.com/graphit-labs/graphit-code)
talks to it over HTTP and keeps its own copy of the wire types.

## Crates

```text
broker-server ── config, CLI, runtime composition
   └─ broker-presence ── HTTP routers, console assets, OAuth pages
         ├─ broker-storage ── STS credential issuance, Hub catalog
         ├─ broker-control ── SQL stores, identity, OAuth state, policy
         │     ├─ broker-security ── password hashing, MFA, credential digests
         │     ├─ broker-store ── SQL schema definitions
         │     └─ broker-now-wire ── realtime snapshot format
         └─ broker-models ── embedding and rerank providers, local GGUF models
```

| Crate | Responsibility |
|---|---|
| `broker-server` | Parses and validates `config.yaml`, builds every enabled route, owns startup, readiness and shutdown, implements the CLI (`serve`, `check-config`, `bootstrap-admin`, `healthcheck`) and the discovery documents |
| `broker-presence` | Axum routers for every HTTP endpoint: OAuth/OIDC, admin API and console, storage credentials, Hub catalog, project access, embeddings, rerank, inventory, realtime and usage reports. `broker_presence::app(control, config)` assembles them into the one router the server mounts. Holds the console HTML and the OAuth page templates |
| `broker-control` | Database access for PostgreSQL, MySQL 8/MariaDB and SQLite: users, sessions, roles, grants, OAuth codes and tokens, device codes, registrations, usage counts. Also token signing and verification, upstream OIDC verification and the resource-policy evaluator |
| `broker-storage` | Turns an admitted storage request into STS credentials with an inline session policy; reads Hub project metadata for the catalog |
| `broker-security` | Argon2id password hashing with the pepper, encryption of TOTP secrets, repository secrets and people's AI credentials (API keys, subscription tokens, login files), keyed digests for tokens and codes |
| `broker-store` | The SQL schema as data, for all three dialects, and the schema version check |
| `broker-now-wire` | Strict codec for realtime snapshots |
| `broker-models` | Embedding and rerank providers: OpenAI-compatible, Cohere, Voyage, Google, Jina and Graphit HTTP APIs over `reqwest`, and in-process GGUF models on `llama-cpp-2` |
| `broker-test-support` | Dev-only fixtures shared by the test suites: PostgreSQL, MinIO and STS stand-ins, the in-process server and native binary helpers |
| `xtask` | Developer runner: `build`, `package`, `hook`, `qualify` (contracts via cargo-nextest) |

## Request flow

Every authorized request follows the same path:

1. **Route.** `broker-server` mounted the route at startup only if its config section is
   enabled; otherwise it is 404.
2. **Authenticate.** The router verifies the bearer token or cookie: a Broker JWT against the
   signing key, an upstream JWT against that IdP's cached JWKS, or a local opaque credential
   by looking up its keyed digest in SQL. Failure is 401; there is no fallback to anonymous.
3. **Authorize.** The router reads the caller's current identity and the current grants (or
   roles, for admin actions) from SQL in the same request and evaluates them. Nothing is
   cached between requests, so a revoked grant applies to the next request.
4. **Act.** Issue STS credentials, call the embeddings or rerank provider, write the SQL change,
   or publish to the realtime hub.
5. **Re-check where it matters.** Rerank re-reads authorization after the model answers and
   before returning or caching. Admin writes check the CSRF token.

Every step runs under the request's timeout and size caps from configuration.

```text
client ──HTTPS──> broker-presence router
                    │ authenticate (JWT / JWKS / SQL digest)
                    │ authorize    (SQL identity + grants or roles)
                    ├──> STS / S3            (storage credentials)
                    ├──> AI provider or GGUF  (embeddings, rerank)
                    ├──> SQL                  (admin writes, OAuth state)
                    └──> realtime hub         (presence)
```

## Storage backends

- **SQL** holds all mutable state. `database.backend` selects PostgreSQL, MySQL 8/MariaDB or
  SQLite. `Control::open` opens it and runs the numbered migrations; every feature is written
  once as SQL with `$N` placeholders that `broker-control` rewrites per dialect.
- **Object storage** is S3 or an S3-compatible service and is never proxied. The Broker only
  issues short-lived STS credentials scoped to the caller's grants; clients talk to S3 directly.
- **Memory** holds the rerank response cache, upstream JWKS caches, the realtime hub and the
  password-hashing queue. All are rebuilt after a restart.
- **Files**: `config.yaml`, the signing key, CA files, local model bundles, the
  agent-instruction overrides file and the required-artifacts file.
