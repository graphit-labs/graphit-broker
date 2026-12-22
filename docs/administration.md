# Administration

The console at `/admin/` manages everything that lives in the database: local users, service
credentials, roles, resource grants, agent instructions and required Hub artifacts. It also
shows platform health.
Deployment settings live in `config.yaml` and are read-only here.

Enable it with an `administration` section and a cookie transport (see
[configuration](configuration.md#administration)). Sign in with a local account or an
upstream IdP (see [authentication](authentication.md#console-sign-in)). The console shows only
the areas your [roles](authorization.md#roles) allow, and the server checks every action again.
A member with only the built-in `user` role sees **My projects**.

The console is available in English and Brazilian Portuguese, follows the system light or dark
theme (both can be changed from the top bar), and works from phone width up. **Ctrl+K**
(**Cmd+K** on macOS) opens a command palette to jump to an area, a project or a person. The
page is one self-contained file served by the Broker; it loads no fonts or scripts from other
sites, except the CAPTCHA provider's widget when local sign-in requires one.

## Sign-in

Choose an identity provider, or enter a local username and password. Local sign-in then asks
for what the account still needs: a new password (after a temporary one), the authenticator
code, or, the first time, authenticator set-up (scan the QR code or type the key) followed by
ten recovery codes to save. A CAPTCHA appears when the Broker asks for one. Failures are shown
next to the field they concern; a failed identity-provider sign-in shows a reference to give
your administrator.

## Areas

### My projects

The projects your grants cover, by name, with what you can do there in plain words (find and
download from the Hub, upload or publish, read or write tasks, memory, answers, docs and code,
see or share who is working now, use AI search). The connect card holds the two Graphit CLI commands
(`graphit provider add …` and `graphit login …`) with copy buttons. If your access covers all
projects, the page says so.

### Access

Who can do what, grouped by project name, with grants that cover every project listed first.
Filter by person, team, project or grant name.

**Give access** builds a grant in three steps:

1. **Who**: a person or service, a team, or another audience (an organization, an identity
   `issuer|subject`, everyone signed in, or everyone).
2. **Where**: projects picked by name, or all projects.
3. **What**: a preset, plus an **AI search** switch.

| Preset | Gives |
|---|---|
| **Read** | Hub discovery and downloads, reading tasks, memory, answers, docs and code, seeing who is working |
| **Contribute** | Read, plus uploads, writing tasks, memory, answers, docs and code, and sharing your own activity |
| **Maintain** | Contribute, plus publishing to the Hub and deleting published artifacts |

**Advanced** shows the raw capabilities, storage operations, storage prefixes and route (see
[authorization](authorization.md#choices-in-the-console)). A grant that matches no preset is
shown as **Custom**; **Upgrade** proposes the nearest preset and lists every capability and
storage operation it adds or removes before saving.

**What can they do?** (beside the list, or a button on narrow screens) answers what a person,
team or audience can do on a project, and which grants give each right. The Broker evaluates it
with the same rules it uses for real requests. **Remove** first lists who would lose what:
people who keep a right through another grant, their own or a team's, are not listed.

A refused save names the field at fault and why, for example a storage route the Broker does
not configure.

### People & services

Local people and services, with search and filters (people, services, turned off, MFA not set
up, password change pending). On wide screens the list and the selected account sit side by
side; on narrow screens the account opens on its own page.

- **Add a person**: name, username and a temporary password (15 characters or more). The
  person changes it and sets up an authenticator at first sign-in.
- **Add a service**: name and username. Services sign in with tokens only.
- **Edit**: name, email, organization and teams. The username and subject never change.
- **Turn off** or **Turn on**, **Reset password** (a new temporary one), **Reset MFA** and
  **Delete**. Each asks for confirmation and states the effect: turning off, resetting or
  deleting signs the account out everywhere and revokes its tokens. The last enabled
  administrator cannot be turned off or deleted.
- **Tokens** (services): issue a token with an expiry and optional scopes, copy it (it is shown
  once), and revoke tokens. Scopes are labels for the client; access still comes from grants.
- **Teams**: every team named on an account, with its members; add or remove members.

### Admins

Who administers the Broker: each role assignment, with local accounts shown by name. **Add an
admin** picks a local account or takes an external identity as `issuer|subject`. Removing an
assignment asks first; the Broker refuses to remove the last administrator. Roles from an
upstream role claim win over assignments made here. **Custom roles**, in a side panel, define
roles from the list of admin actions; the built-in `admin` and `user` roles are read-only.

### Repositories

Git repositories the Broker keeps indexed (`repositories.read`; changes need
`repositories.write`). See [repository indexing](indexing.md).

- **Register** an SSH URL, choosing the provider (GitHub, GitLab, Bitbucket Cloud or Data
  Center, Gitea / Forgejo, or generic). With a provider API token the Broker creates the
  webhook itself; otherwise copy the webhook URL and secret into the Git host: the secret is
  shown only once. The repository shows its webhook as *active*, *failed* (with a retry) or
  *manual*.
- **API tokens** holds one default provider token per Git host (write-only), with the minimal
  permission each provider needs; a repository can use its own token instead.
- **Workers** lists the connected Graphit Code workers: health, version, SSH key fingerprints
  (authorize those keys on the Git host), the hosts each can reach, the jobs each holds, and the
  queue's counters. With no worker, jobs wait in the queue.
- Open a repository to **confirm the project** a worker found in the default branch's
  `.graphit/project.json`, then follow its **branches** (head, published snapshot as
  `main@<sha12>`, status) and **jobs** (with error codes such as `git_auth_failed` or
  `host_key_unknown`).
- **Edit** the name, branch filters, the branch cap or the API URL, or disable the repository.
- **Scan now**, **Reindex** a branch, **Apply retention** to a branch, **Retry** a failed job,
  **Rotate** the webhook secret (the old one keeps working for a grace window) or **Delete** the
  repository. Deleting stops indexing, removes the repository's managed grant and its managed
  webhook; published snapshots stay in the Hub.

The grant each confirmed repository gets (`indexing-<repository>`) appears in **Access** but
cannot be edited there.

### Platform status

Health of the database (with its engine and response time), storage (each route and the
default), the embeddings and rerank models, and realtime presence; the Broker version and
uptime; counts of projects, people, services, administrators, grants, Hub artifacts and live
Graphit instances; and the newest changes to grants, accounts and admin roles. The Broker keeps
no audit log, so recent changes come from record timestamps. The effective `config.yaml`, with
secrets replaced by `[configured-secret]`, is available below as a fallback. Project and
artifact counts need storage; artifacts are counted up to 10,000. They come from the Hub
catalog, which the Broker reads through each route's role; when it cannot, the storage card
says why (access denied, credentials, timeout, network) and at which step (assuming the role or
reading the bucket), and the counts show as unavailable. See
[storage permissions](authorization.md#storage-permissions).

### Usage

What the Graphit installations whose provider is this Broker report: each installation (personal
or a shared server, its Graphit version and system, when it last reported), the projects with
Graphit installed and the versions each installation serves, events per day by category, people
and the most counted events, over the last 7, 30 or 90 days. Graphit with the local provider sends
nothing. Counts never carry tool arguments, prompts or content.

The settings at the top decide what is recorded, and installations read them before every report:

| Setting | Meaning |
|---|---|
| Event categories | **Installations** (version, system, daemon start and stop), **Projects and indexing** (the project versions each installation serves, `graphit init` registrations, indexing runs), **MCP tool calls** (per tool, with the outcome), **Web UI and Live search** (web UI calls per route, Live search turns per agent, Answer refinements). A category left out is neither sent nor stored |
| Record who did it | Off (default): counts are anonymous. On: each count names the person signed in to this Broker (their name and subject; a key derived from issuer and subject joins the counts) |
| Keep counts for | 1 to 3650 days (default 365); older counts are deleted |

Turning a category or people off applies to new reports; what was already stored stays until the
retention removes it. The settings are stored in `server.usage_settings_file` (default
`usage-settings.json` next to the config), written atomically like the agent instructions;
replicas must share it the same way. Without the file every category is kept, anonymously, for
365 days. Viewing the page needs `configuration.read`; changing the settings needs the `admin`
role. The counts live in the Broker's database (`usage_*` tables, created by migration 9 in Graphit
Broker 0.9.0).

### Agent instructions

Broker-wide Markdown overrides for the instruction templates Graphit agents sync. Name an
override with the path of the template it replaces, relative to `templates/agent-instructions/`
in Graphit Code (the editor suggests common ones, such as `skills/ast/entry.md`). The override
can include the original with `defaults/<path>`.

- **Save draft** keeps an inactive override.
- **Activate** makes it available to clients; saving an active override publishes the change.
- **Deactivate** turns it back into a draft; clients drop it on their next sync.
- **Delete** removes it after confirmation.

Graphit installations connected to the Broker fetch active overrides when they sync. Project
rules, personal rules and explicitly selected Hub artifacts still take priority. Every
authenticated client can read active overrides, so keep secrets and confidential content out
of them.

Overrides are stored in `server.instruction_overrides_file` (default
`agent-instructions.json` next to the config). Replicas must share the file on a volume that
supports atomic rename. Viewing needs `configuration.read`; editing needs the `admin` role.

### Required artifacts

A Broker-wide list of Hub artifacts that every Graphit Code client connected to the Broker
must have in each of its projects. On every `graphit init` and `graphit sync`, clients install
each enabled entry that is missing, update it to the version the entry names, and refuse to
remove it from the project while it is required. Disabled entries are kept in the list but
ignored by clients, so an artifact can be paused without losing its row. Clients receive the
entries in the order of the table; use the arrows to reorder rows.

Each row names one artifact:

| Column | Meaning |
|---|---|
| Producer | The ULID of the Hub project that publishes the artifact |
| Type | `skill`, `command`, `workflow`, `agent`, `rule`, `mcp`, `ast`, `knowledge`, `language`, `power` or `hook`. A `power` installs a set of other artifacts together, and its members stay installed with it. A `hook` is a git hook that clients install under `.graphit/hooks/`; its ID ends in `<name>.<event>.sh` (a shell script, for example `lint.pre-commit.sh`) or `<name>.<event>.md` (instructions the client's default agent checks each change against, for example `secrets.pre-commit.md`) |
| Artifact ID | The artifact's Hub name: `/`-separated parts, each a valid Hub name (no `\ < > : " \| ? *`, control characters, surrounding spaces, trailing dot or reserved names such as `CON`) |
| Version | `latest`; a release line `MAJOR` or `MAJOR.MINOR` (the newest stable release in it); or, with **Exact** on, one concrete version such as `2.1.3`. `latest` is never exact |
| Exact | The version is a concrete version, not a release line |
| Enabled | Clients apply the row; turn it off to keep the row without requiring the artifact |

A producer, type and ID may appear only once. The list holds at most 256 entries and 512 KiB.
Clients still need Hub read access to the producer project (see
[authorization](authorization.md#resource-grants)) to download a required artifact.

The list is stored in `server.required_artifacts_file` (default `required-artifacts.json` next
to the config), written atomically like the agent instructions; replicas must share it the same
way. Viewing needs `configuration.read`; editing needs the `admin` role. Every authenticated
client can read the enabled entries.

## Administration API

The console uses this API; scripts can call it too. Authenticate with the console cookie (and
`X-CSRF-Token` on writes) or with a bearer token (see
[authentication](authentication.md#console-sign-in)); `agent-instructions`,
`required-artifacts` and `usage/settings` take the cookie only. All paths are under `/admin/api/v1/`.

| Method and path | Action needed | Purpose |
|---|---|---|
| `GET session` | `session.read` | Current identity, roles and CSRF token |
| `GET login-options` | none | Sign-in methods offered |
| `GET projects` | `projects.read` | Projects the caller's grants cover, with Hub names |
| `GET mesh?version=default\|all&kind=K&at=T` | `projects.read` | The service mesh graph (`graphit.mesh.graph/v2`); with `grants.read` every system, otherwise systems without the caller's own `mesh:read` are anonymous. `404 capability_disabled` without storage |
| `GET mesh/projects/{project_id}?version=V&at=T\|revision=N` | `projects.read` | One system version (`graphit.mesh.system/v2`) the caller may read |
| `GET mesh/projects/{project_id}/history`, `GET mesh/projects/{project_id}/compare`, `GET mesh/search?q=TEXT` | `projects.read` | The mesh's [history](api.md#service-mesh) of the systems the caller may read |
| `GET config` | `configuration.read` | Redacted configuration |
| `GET status` | `configuration.read` | Health, version, uptime, counts and recent changes; a failing `storage` carries `error` and `stage` ([storage permissions](authorization.md#storage-permissions)) |
| `GET grants` | `grants.read` | All grants, plus `projects`: every Hub project and every project a grant names, with names |
| `POST grants` | `grants.write` | Create a grant |
| `PUT grants/{id}`, `DELETE grants/{id}` | `grants.write` | Replace or delete a grant |
| `GET grants/{id}/impact` | `grants.read` | Who loses which capabilities, per project, if the grant is removed |
| `GET access?principal=P&project=ID` | `grants.read` | What `P` may do on project `ID`, and the grants that give each capability |
| `GET roles` | `roles.read` | Role definitions |
| `PUT roles/{name}`, `DELETE roles/{name}` | `roles.write` | Define or delete a custom role: `{"permissions":["users.read"]}` |
| `GET role-assignments` | `roles.read` | Assignments |
| `POST role-assignments`, `DELETE role-assignments` | `roles.write` | `{"subject":"local\|alice","role":"auditor"}` |
| `GET local-users` | `users.read` | Local users |
| `POST local-users` | `users.write` | Create a user |
| `PUT local-users/{username}`, `DELETE local-users/{username}` | `users.write` | Replace or delete a user |
| `POST local-users/{username}/mfa/reset` | `users.write` | Reset MFA |
| `GET local-users/{username}/credentials` | `users.read` | List service credentials |
| `POST local-users/{username}/credentials` | `users.write` | Issue one: `{"scopes":[...],"expires_in":SECONDS}` |
| `DELETE local-users/{username}/credentials/{id}` | `users.write` | Revoke one |
| `GET agent-instructions`, `PUT agent-instructions` | `configuration.read`, `admin` | Read or replace the override collection |
| `GET required-artifacts`, `PUT required-artifacts` | `configuration.read`, `admin` | Read or replace the required Hub artifact list |
| `GET usage?days=N` | `configuration.read` | The usage dashboard over the last N days (1 to 366, default 30): totals, events per day and category, installations, projects, people and the most counted events |
| `GET usage/settings`, `PUT usage/settings` | `configuration.read`, `admin` | Read or replace `{"categories":[…],"people":false,"retention_days":365}` |
| `GET repositories`, `POST repositories` | `repositories.read`, `repositories.write` | List or register repositories: `{"name","url","provider?","branches?":{"include","exclude","max"},"api_url?","api_token?","options?":{"submodules","partial_clone"}}` (`url` is SSH or HTTPS); `provider` is `github`, `gitlab`, `bitbucket_cloud`, `bitbucket_dc`, `gitea` (Gitea and Forgejo) or `generic`. Registering answers the webhook `{"url","secret","signature_header","signing_token?"}` once, creates the webhook through the provider API when a token applies, and queues a probe |
| `GET repositories/{id}`, `PUT repositories/{id}`, `DELETE repositories/{id}` | `repositories.read`, `repositories.write` | Repository (with its `webhook` state: `active`, `failed` or `manual`, its `options` and `deleting_since`), its branches and newest jobs; edit `{"name?","branches?","enabled?","api_url?","options?"}` (changed filters queue a scan; turning `submodules` on or off rebuilds every indexed branch); delete it with its jobs, managed grant and managed hook: `{"state":"deleted","webhook":{"state":"deleted\|manual\|delete_failed","error"}}`. `?retire=true` first retires every branch: `202 {"state":"retiring",…}`, the repository shows `deleting` and goes once the payloads are purged |
| `POST repositories/{id}/webhook` | `repositories.write` | Create (or retry) the webhook through the provider API: `{"webhook"}` |
| `PUT repositories/{id}/api-token`, `DELETE repositories/{id}/api-token` | `repositories.write` | Set `{"token"}` or clear the repository's own provider API token |
| `GET indexing/api-tokens`, `PUT indexing/api-tokens/{host}`, `DELETE indexing/api-tokens/{host}` | `repositories.read`, `repositories.write` | Default provider API tokens per allowed host: list (never the token), set `{"token","api_url?"}`, remove |
| `POST repositories/{id}/probe` | `repositories.write` | Probe the default branch again |
| `PUT repositories/{id}/project` | `repositories.write` | Confirm and pin the project `{"id","name"}`; creates the bot's managed grant and queues a scan |
| `POST repositories/{id}/webhook-secret` | `repositories.write` | Rotate the secret; the new one is returned once, the old one keeps verifying for `webhook.rotation_grace`, and a managed hook is recreated with the new one |
| `POST repositories/{id}/branches/{hash}/prune` | `repositories.write` | Queue retention for one branch |
| `GET repositories/{id}/branches` | `repositories.read` | Branch heads, snapshots and statuses |
| `POST repositories/{id}/scan`, `POST repositories/{id}/branches/{hash}/reindex` | `repositories.write` | Re-run; reindex takes `{"force":true}` to rebuild a published commit |
| `GET indexing/jobs?repository=ID&limit=N`, `GET indexing/jobs/{id}` | `repositories.read` | Job history; one job with its log tail |
| `POST indexing/jobs/{id}/cancel`, `POST indexing/jobs/{id}/retry` | `repositories.write` | Cancel a queued or running job; queue a finished one again |
| `GET indexing/workers` | `repositories.read` | Workers (heartbeat, online, version, SSH key fingerprints, reachable `hosts`, held `jobs`) and the `queue` counters (`queued`, `leased`, `failed_24h`, `max_queued_jobs`) |

A user document:

```json
{
  "username": "alice",
  "subject": "alice",
  "kind": "human",
  "password": "a temporary passphrase of 15+ chars",
  "name": "Alice",
  "email": "alice@example.com",
  "organization": "example",
  "teams": ["platform"],
  "roles": [],
  "enabled": true,
  "password_change_required": false
}
```

`kind` is `human` or `service`; services take no password. Responses never contain password
hashes or credentials, except the token in the response that issues a service credential.

The last grant write wins; each write answers with the resulting grants document.

Errors are `{"error":{"code","message"}}`. A refused write also names the input `field` and a
`reason`, for example `{"code":"invalid_grant","field":"s3_route","reason":"unknown_route",…}`
or `{"code":"assignment_failed","field":"subject","reason":"last_admin",…}`.

`access` takes `principal` as `user:USERNAME`, `team:NAME`, `organization:NAME`,
`subject:ISSUER|SUBJECT`, `authenticated` or `anonymous`. Without `project` it answers for a
project no grant names. Each capability (`hub`, `s3:read` … `s3:delete`, `task:read` …
`ast:write`, `presence:read`, `presence:publish`, `embeddings`, `rerank`) comes with `allowed`
and the ids of the grants that give it on their own. A `user:` that is not a local account is
evaluated by username only (`"known": false`).

`grants/{id}/impact` lists each local account and the grant's own audience that would lose a
capability: `{"affected":[{"principal":"user:bob","label":"Bob","lost":[{"project":{"id","name"},"capabilities":[…]}]}],"unaffected":N}`.
`"project": null` stands for every project no grant names and for AI, which is not tied to a
project.

```sh
curl -i https://broker.example.com/admin/api/v1/grants -H "Authorization: Bearer $TOKEN"

curl -X POST https://broker.example.com/admin/api/v1/grants \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"id":"platform-read","name":"Platform read","access":"team","principal":"platform",
           "capabilities":["hub","s3"],"projects":["01ARZ3NDEKTSV4RRFFQ69G5FAV"],
           "s3_operations":["read"]}'
```

Agent instruction documents look like
`{"templates":{"skills/ast/entry.md":{"enabled":true,"markdown":"..."}}}`. A `PUT` replaces the
whole collection, and the last write wins. The collection is limited to 512 KiB.

Required-artifact documents keep the console's order:

```json
{"artifacts":[{"producer":"01ARZ3NDEKTSV4RRFFQ69G5FAV","artifact_type":"skill","id":"code-review",
               "version":"latest","exact":false,"enabled":true}]}
```

A `PUT` replaces the whole list, and the last write wins. Every member is required and unknown
members are refused. An invalid entry is refused with `400 invalid_required_artifact` and a
message that names the entry (counted from 1) and the rule it breaks, for example
`artifact 2: producer must be a project ULID`; more than 256 entries is
`too_many_required_artifacts`.

## Recovery

Keep at least two administrators and encrypted database backups. If every administrator is
lost, restore a backup; `bootstrap-admin` only works on a database with no local users.
