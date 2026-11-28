# Administration

The console at `/admin/` manages everything that lives in the database: local users, service
credentials, roles, resource grants and agent instructions. Deployment settings live in
`config.yaml` and are read-only here.

Enable it with an `administration` section and a cookie transport (see
[configuration](configuration.md#administration)). Sign in with a local account or an
upstream IdP (see [authentication](authentication.md#console-sign-in)). The console shows only
the sections your [roles](authorization.md#roles) allow; the server checks every action again.

## Console sections

### Projects

Lists the projects your grants give you, with the Graphit CLI commands to connect them. If
your access covers all projects, the page says so and points you to Graphit Hub to find
them.

### Project access

The resource grants. Search by audience, project ID or capability (by label, such as
**Use AI tools**, or by code, such as `rerank`). Entering a full project ID shows the rules
that name it and the rules that cover all projects. **Details** shows a rule exactly.

With `grants.write` you can **Give access**, **Change** and **Remove access**. The choices
are described in [authorization](authorization.md#choices-in-the-console). The console
generates a rule ID for new rules. If someone else changed the rules while you were editing,
saving fails; copy what you want to keep, choose **Review current rules** and apply your
change again.

### Local users

A directory of people and services with People, Services, Disabled and MFA-pending filters.

- **Add a person**: name, username and a temporary password (15 characters or more). The
  person must change it at first sign-in and enroll TOTP.
- **Add a service**: name and username. Services have no password or MFA and use service
  credentials instead.
- **Edit account**: change username, name, email, organization, teams, roles or enabled
  state. The subject never changes. An empty password keeps the current one.
- **Reset MFA**: removes the user's TOTP and recovery codes and signs them out everywhere;
  they enroll again at next sign-in.
- **Service credentials**: create a credential (scopes and expiry), copy the token, which is
  shown only once, list credentials and revoke them. Credential scopes are labels for the
  client; access still comes from grants.

Changing a password, username, attributes or enabled state, or deleting a user, invalidates
that user's sessions, tokens and service credentials.

### Admin roles

**Who has roles** gives or removes roles. Pick a local person or service, or enter an
external identity as `issuer|subject`. **Define roles** shows the built-in roles (read-only)
and lets you create custom roles from the action list. Roles from an upstream role claim win
over assignments made here.

### Configuration

The effective `config.yaml`, with secrets replaced by `[configured-secret]`. Search, jump to a
section and copy. To change it, edit the file and restart.

### Agent instructions

Broker-wide Markdown overrides for Graphit agent instructions. Name an override with the
path of the template it replaces, relative to `templates/agent-instructions/` in Graphit Code
(for example `skills/ast/entry.md`). The override can include the original with
`defaults/<path>`.

- **Save draft** keeps an inactive override.
- **Activate** makes it available to clients; **Publish changes** updates an active one.
- **Deactivate** turns it back into a draft; clients drop it on their next sync.

Graphit installations connected to the Broker fetch active overrides when they sync. Project
rules, personal rules and explicitly selected Hub artifacts still take priority. Every
authenticated client can read active overrides, so keep secrets and confidential content out
of them.

Overrides are stored in `server.instruction_overrides_file` (default
`agent-instructions.json` next to the config). Replicas must share the file on a volume that
supports atomic rename. Viewing needs `configuration.read`; editing needs the `admin` role.

## Administration API

The console uses this API; scripts can call it too. Authenticate with the console cookie (and
`X-CSRF-Token` on writes) or with a bearer token (see
[authentication](authentication.md#console-sign-in)). All paths are under
`/admin/api/v1/`.

| Method and path | Action needed | Purpose |
|---|---|---|
| `GET session` | `session.read` | Current identity, roles and CSRF token |
| `GET login-options` | none | Sign-in methods offered |
| `GET projects` | `projects.read` | Projects the caller's grants cover |
| `GET config` | `configuration.read` | Redacted configuration |
| `GET grants` | `grants.read` | All grants, with an `ETag` |
| `POST grants` | `grants.write` | Create a grant (`If-Match` optional) |
| `PUT grants/{id}`, `DELETE grants/{id}` | `grants.write` | Replace or delete a grant (`If-Match` optional) |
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
| `GET principals` | `grants.read` | Identity hints for the grant editor |
| `GET agent-instructions`, `PUT agent-instructions` | `configuration.read`, `admin` | Read or replace the override collection |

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

Without `If-Match` the last grant write wins. To guard against concurrent edits, read
`GET grants`, send its `ETag` in `If-Match`, and expect `409 Conflict` if the rules changed in
between.

```sh
curl -i https://broker.example.com/admin/api/v1/grants -H "Authorization: Bearer $TOKEN"

curl -X POST https://broker.example.com/admin/api/v1/grants \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'If-Match: "7"' \
  --data '{"id":"platform-read","name":"Platform read","access":"team","principal":"platform",
           "capabilities":["hub","s3"],"projects":["01ARZ3NDEKTSV4RRFFQ69G5FAV"],
           "s3_operations":["read"]}'
```

Agent instruction documents look like
`{"revision":3,"templates":{"skills/ast/entry.md":{"enabled":true,"markdown":"..."}}}`. A `PUT`
must carry the `revision` it read and fails with 409 if the file changed. The collection is
limited to 512 KiB.

## Recovery

Keep at least two administrators and encrypted database backups. If every administrator is
lost, restore a backup; `bootstrap-admin` only works on a database with no local users.
