# Testing boundaries

The ordinary Broker suite is self-contained after locked dependency preparation.
It does not require Docker, PostgreSQL/MySQL services, a model download, a vendor
account, an installed Broker, or a Graphit Code application checkout or executable.
Cargo still builds the shared Rust libraries pinned in `Cargo.lock`.

```sh
cargo fetch --locked
cargo test --locked --offline --workspace --all-targets --no-fail-fast
node scripts/check-admin-ui.cjs
```

Native CI restores locked Cargo sources separately from compiled artifacts.
Compiled cache keys bind the OS, architecture, Rust host/toolchain, runner image,
compiler/SDK and installed native library versions, build options, manifests,
lockfile and workflow. Only the final source revision component is dropped for a
compatible restore. Cargo still fetches the locked inputs, checks fingerprints,
and rebuilds changed sources. The cache includes Rust libraries, build-script
outputs (including native C/C++ outputs) and the actual Broker/xtask executables;
it excludes incremental state and test executables. No separate vcpkg or native
SDK cache is used by the ordinary workflow because it does not produce them.
Cargo may rebuild executable wrappers after restore; a cache hit does not
guarantee that every target is fresh.
Windows selects the x64 Visual Studio 2022 environment before probing `cl /Bv`;
the MSVC toolset, Windows SDK and UCRT versions must be nonempty to form a key.

The workflow prepares Clippy and test builds offline, then explicitly saves
compiled outputs before running the unchanged `xtask hook pre-push` gate. A
later test failure therefore does not discard reusable preparation. Cache hits
never skip formatting, Clippy, doctests or the parallel ordinary suite. SQL,
S3/STS, CUDA and installed-package qualifications remain separate. Cache misses
follow the same locked preparation and offline validation path. Measure source
preparation, compilation, cache transfer and test execution separately; a warm
local probe does not establish an end-to-end hosted-runner speedup.

When the `xtask` check executor launches Cargo, it removes its inherited `CARGO_PKG_*`,
`CARGO_MANIFEST_DIR` and `CARGO_MANIFEST_PATH` package identity from that child
command. Cargo supplies the identity of each package it builds. Forwarding the
launcher's identity can invalidate native dependencies that track those values
with `rerun-if-env-changed`, even when sources and compiler flags are unchanged.
Caller configuration, including target/cache paths and encoded Rust flags,
remains inherited. Direct CI preparation and checks launched by `cargo run`
therefore use the same package-identity inputs.

The Ubuntu 24.04 ordinary job reuses available C/C++/Make tools and CMake
3.28.3 or newer, preserving the former Ubuntu package floor. It checks the
native `libclang1-18` runtime, Clang 18 resource headers, OpenSSL development
package and `pkg-config` installation before asking APT for missing requirements.
Bindgen's retained `clang-sys` runtime supports the version-suffixed Clang C ABI
without Clang C API headers or a linker symlink. APT update/install runs only for a
nonempty missing-package list; tool/version/package checks still fail the step
when preparation does not supply a requirement. ABI keys retain the actual
CMake version even when CMake comes from the runner tool installation.

Keep the default test runner parallel. SQLite databases, signing material, model
HTTP peers, filesystem payloads, installation roots and subprocess environments
belong to each fixture. A deliberately short request budget belongs only to the
blocked/deadline scenario; successful recovery uses the ordinary request budget.
Drive submitted operations with their first poll before cancelling them or
closing the store. Continue polling pending work together with shutdown so the
native owner can be released. Sleeps are not admission barriers.

Readiness probes may poll, but each HTTP attempt is bounded by the fixture's
original startup deadline. SQL infrastructure qualifications also bound their
Docker command processes and reap them on timeout. Their standard IO uses
private temporary files, so large SQL input and simultaneous stdout/stderr do
not deadlock full pipes. Container cleanup ownership is captured before create,
including a client timeout or lost startup acknowledgement.

## Reviewed suite boundaries

| Area | Ordinary coverage | Explicit additional qualification |
| --- | --- | --- |
| `broker-control` | Private SQLite, identity/ACL, local password/MFA, flows, caches, authorization and cancellation | PostgreSQL/MySQL TLS, live SQL admission and extended protocol journeys |
| `broker-presence` | Loopback HTTP/WebSocket peers, private SQLite, service contracts and instruction draft/publish/CAS/reopen/authentication | Live SQL, S3/STS credentials and model-backed journeys |
| `broker-server` | Real workspace executable, configuration, disabled/HTTP model services, assets and device login | Installed/relocated binaries, extended LOCAL MFA/browser and SQL/container journeys |
| `broker-storage` | Native filesystem/configuration and isolated SDK endpoint model tests | Authenticated SQL plus real S3/STS and filesystem gateway journeys |
| `broker-security` | Actual local HMAC, AEAD, Argon2, credential framing and TOTP/recovery checks | No external account required |
| `broker-store` | Schema constraints and bounded child-process lifecycle | PostgreSQL/MySQL images with native schema and mutation assertions |
| `broker-now-wire` | Closed serialization and identity/protocol contracts | Covered by explicit composed realtime journeys |
| `xtask` | Check selection, failure propagation and small local Cargo fixture workspaces | Native build/package/install and infrastructure orchestration |
| Administration UI | Syntax, instruction editor state and session isolation, project grant filtering | Interactive visual/keyboard checks against an authenticated Broker |
| Workflows/installers | Local workflow lint; Unix installer fixtures with checksums and private destinations | Native Windows/macOS installation and distribution tests |

The device authorization tests start the actual Broker on loopback against a
private SQLite database and use the pinned `NativeOAuth` Rust SDK. They exercise
server-issued codes/tokens, consent, MFA and rejection paths without invoking the
Graphit Code CLI or building that application's workspace. A separate Code login
consumer qualification is not substituted for this Broker server boundary.

## Administration UI

`node scripts/check-admin-ui.cjs` checks the entire shipped inline JavaScript and
runs the Node-native administration UI tests. The instruction-controller tests use
local DOM objects and simulated API responses to verify draft and publication actions,
unsaved edits across selection changes, canceled and failed refreshes, revision
conflicts, read-only access and response ordering across sessions. The HTTP tests
in `crates/broker-presence/tests/sqlite_admin_session_http.rs` cover
authentication before JSON consumption, CSRF, current role removal, activation
validation, concurrent revision conflicts, persisted reopen and corrupt-file rejection.

The Project access test exercises the shipped rule renderer. It checks that a
full project ID shows exact and all-project scopes, that partial searches still
match text, and that friendly labels and raw capability and operation codes
match without changing rule selection indices.

The `Native CI` administration job and the staged-path UI hook use that same
entry point. `scripts/test-admin-instructions.cjs` changes also select the UI
hook. For mobile changes, exercise the six console areas and authentication
at 320, 390 and 768 px with realistic long identifiers. Check the menu by
keyboard, including Escape, focus after selection and resizing while open.
Inspect action reachability in the stacked tables, then verify the desktop
layout. A browser fixture can simulate sessions and authentication stages
without using a real account.

### Administration and authentication audit

Run `node scripts/test-admin-browser.cjs` with Node 22 and Chrome or Chromium.
Use `CHROME_BIN` to select the executable and `BROKER_UI_WIDTH` to select
320, 390, 768, or 1200 px. The fixture serves the shipped admin page on
loopback with synthetic identities, API responses, and clipboard results.
It exercises the browser controllers and native confirmation dialogs.

| Surface and entry | Browser evidence | HTTP or executable evidence |
| --- | --- | --- |
| Admin navigation and session, `/admin/` | Six areas at all four widths. Menu open/close, Escape, Tab and Shift+Tab, resize, focus after selection, theme and read-only visibility were checked with the layout fixture. The journey runner checks signing out and signing in as a different operator with an editor open. | `sqlite_admin_session_http`, `sqlite_admin_read_http`, and `sqlite_admin_local_bearer_http` exercise current authorization, cookie precedence, session/logout and API denial. |
| Admin sign-in, local and organization | Provider link, required fields, password change and mismatch, MFA enrollment, invalid code feedback for a pending retry, restart, recovery-code continuation and sign-out. | `sqlite_admin_local_http` and `sqlite_admin_upstream_login` exercise the native local and upstream contracts with private fixtures. |
| Projects and Configuration | Empty search, matching project, detail, copy and refresh. YAML search, section focus, copy success and clipboard rejection, refresh. | `sqlite_admin_read_http` covers action-specific reads, caller-scoped project lists and redacted configuration. |
| Agent instructions | New draft, publish, edit, conflict with text retained, cancel Refresh, publish again, deactivate and delete. Node controller tests add request ordering, read-only access, session isolation and failed Refresh. | `sqlite_admin_session_http` covers CSRF, role changes, revision conflicts, validation, sync and persisted reopen. |
| Project access | Create, edit, remove and cancel; conflict, cancel review, failed review with draft intact, successful review, and retry with the new ETag. Node covers complete and partial ID search, wildcard/empty scope, labels and raw permission codes. | `sqlite_admin_grants_http` covers current authority, CSRF, CAS and a committed write followed by acknowledgement failure. |
| Local users and service credentials | Search and profile, edit, input validation, create service with a failed list refresh, reset MFA and delete with cancel/confirm. Credential inventory, one-time token after a failed inventory refresh, copy, dismiss and revoke with cancel/confirm. | `sqlite_admin_users_http` covers identity and credential routes, issued credential use and failure boundaries. |
| Admin roles | Definition inspection, edit, reset and refresh with selections preserved, existing-name validation, new role, permission search, delete, assignment handoff, external identity validation, grant and revoke with cancel/confirm, and read loss after committed revocation. | `sqlite_admin_rbac_write_http` covers real role/assignment writes, authorization and self-demotion. |
| Standalone OAuth browser and Device | Layout fixture checked password, password change, MFA, enrollment, expired request, device entry, consent, both recovery continuation variants and form-post fallback at all four widths. | `sqlite_oidc_browser_http`, `sqlite_oidc_federated_http`, `sqlite_oidc_token_http`, `sqlite_oidc_registration_http`, `sqlite_oidc_lifecycle_http`, and `sqlite_device_http` cover protocol states and API-only endpoints. Executable `oauth_device` covers the native loopback journey. |
| CLI, assets and installation | Browser checks apply to the served UI. The command-line interface is exercised by executable fixtures. | `cli`, `startup`, `server_assets`, and `local_admin_bootstrap` exercise help, version, text/JSON output, invalid inputs, loopback health checks, configuration, static assets and private SQLite bootstrap. `scripts/test-install.py` exercises the Unix installer with local archives. |

The SQLite audit runs all 14 listed Presence HTTP suites with
`-- --include-ignored` and covers 39 cases. These fixtures use local peers and
private stores. The simulated browser matrix covers representative actions and
state transitions. Platform clipboard permissions, a real browser session at
an external identity provider, vendor CAPTCHA widgets, Safari/VoiceOver,
production data and real PostgreSQL/MySQL deployments require separate
qualification. The local role-name check uses the loaded catalog. Concurrent
role creation still follows the server's existing PUT contract.

## Explicit external and distribution checks

Keep tests marked with a documented `#[ignore]` reason available through
`make qualify` and `.github/workflows/qualification.yml`. They retain real SQL,
S3/STS, HTTP, packaging, model and GPU coverage. Their prerequisites must be
prepared deliberately; absence is not a passing result. The ordinary CI uses
`cargo fetch --locked` followed by offline checks on Linux, macOS and Windows;
release packaging is handled separately by `release.yml`.

For local installer fixtures, run `python3 scripts/test-install.py`. The
PowerShell/native relocated-installation tests must run on their corresponding
platforms. Reuse passing native CI evidence only for unchanged code and record
the exact source revision for any new run. A local dirty checkout is not covered
by an earlier remote result.

## CLI regression gates

The configured Git pre-push hook runs the CLI executable regressions, affected
server/bootstrap/startup suites, all xtask targets, and Unix installer fixtures
in addition to the existing formatting and workspace Clippy gates. The xtask
target suite includes the existing library gate.
The pre-commit runner retains staged whitespace/format checks and shell syntax
checks for entrypoint or installer changes. Neither hook initiates a push.

`broker-server/tests/cli.rs` exercises every help path, exact version output,
usage errors without credential echo, text/JSON results and a real loopback HTTP
healthcheck without configuration. `server_assets` checks both configuration
formats through the real CLI. `local_admin_bootstrap` retains password bounds,
first-login behavior, zeroization and existing-user rejection while covering the
canonical JSON bootstrap and legacy text operation. External SQL and installed
container qualifications retain their explicit ignored prerequisites.
