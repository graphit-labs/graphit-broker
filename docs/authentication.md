# Authentication

The Broker is an OpenID Provider. Graphit Code and other clients sign people in through it
with the standard Authorization Code flow with PKCE, and receive Broker-signed tokens. Behind
that single front door the Broker can authenticate a person in two ways:

- **Local users**: username, password and TOTP, stored in the Broker's database.
- **Upstream identity providers**: your company IdP (any OpenID Connect issuer), configured
  under `auth.oidc`.

```text
Graphit Code ── Authorization Code + PKCE ──> Broker (/oauth/authorize)
                                               ├─ local password, password change, TOTP
                                               └─ upstream IdP sign-in ──> company IdP
Graphit Code <── Broker ID, access and refresh tokens ─┘
```

Clients only ever see the Broker as issuer. Upstream tokens, client secrets and passwords
never leave the Broker.

## Tokens the Broker accepts

| Credential | Issued by | Used for |
|---|---|---|
| Broker access token (EdDSA JWT) | `/oauth/token` | Every API |
| Upstream access token | Your IdP, trusted in `auth.oidc[]` | Embeddings, rerank and the admin API |
| Local access token or service credential (`gb_sc_...`) | Broker, opaque | Storage credentials, Hub catalog, embeddings, rerank, identity, presence and inventory, the admin API (with `administration.local_bearer`); service credentials also [people's AI keys](api.md#peoples-ai-keys), next to the person's token |
| Console cookie | `/admin/` sign-in | The admin console and admin API |

Requests without an `Authorization` header are anonymous. An invalid bearer token is always
rejected with 401; it is never treated as anonymous.

Every identity has a canonical key `issuer|subject`, for example `local|admin` or
`https://login.example.com|00u123`. Usernames are display and grant attributes and may change
without changing the identity.

## Endpoints

These are mounted when `oidc.enabled: true`:

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | OpenID Provider metadata; its `graphit` member holds the Graphit client settings: client ID, audience, redirect path, MCP resources, services |
| `GET /.well-known/oauth-authorization-server` | The same document as OAuth authorization server metadata (RFC 8414) |
| `GET /v1/oidc/keys` | JWKS (always mounted) |
| `GET, POST /oauth/authorize` | Start sign-in (`response_type=code`, PKCE `S256`) |
| `GET, POST /oauth/login` | Sign-in page and its local password, password change and TOTP steps |
| `POST /oauth/token` | `authorization_code`, `refresh_token` and device grants |
| `POST /oauth/revoke` | Revoke an access or refresh token |
| `POST /oauth/introspect` | Token introspection (Bearer-authenticated) |
| `GET, POST /oauth/userinfo` | Profile of the token's subject |
| `GET, POST /oauth/end-session` | Sign out with an ID token hint |
| `POST /oauth/register` | Dynamic client registration, if `oidc.dynamic_registration` |
| `POST /oauth/device/authorize`, `GET, POST /oauth/device` | Device flow, when local sign-in is enabled |
| `GET /oauth/oidc/callback` | Return address for upstream IdP sign-in |

Supported scopes are `openid`, `profile`, `email` and `offline_access`. `offline_access` adds
a refresh token.

### Clients

The public client is `oidc.cli_client_id`. Its redirect URI must be an `http://127.0.0.1` or
`http://[::1]` loopback address with an explicit port and the path `oidc.cli_redirect_path`.
PKCE `S256`, `state` and `nonce` are required. With `oidc.dynamic_registration: true`, other
public clients can register themselves (RFC 7591). Only `none` client authentication is
supported. Registered clients need PKCE `S256`, `state` and a `resource` from
`oidc.accepted_resources`; `nonce` is optional for them, and a request without `scope` gets
`openid`.

### Web MCP clients

Claude custom connectors, ChatGPT connectors and other remote MCP clients sign people in to a
Graphit Code server through the Broker:

1. The client calls the MCP URL (for example `https://graphit.example.com/mcp`) and gets `401`
   with `WWW-Authenticate: Bearer resource_metadata=…`.
2. The protected resource metadata names this Broker as the authorization server; the client
   reads `/.well-known/oauth-authorization-server` (or the OpenID document).
3. It registers itself at `POST /oauth/register`, then runs the authorization code flow with
   PKCE and `resource=<MCP URL>`. The person signs in on the Broker's page.
4. The access token carries the MCP URL in `aud`; Graphit Code accepts it on `/mcp` (which tools
   it serves to such callers is in Graphit Code's remote sharing guide).

For this the Broker needs a public HTTPS `server.public_url`, the MCP URL in
`oidc.accepted_resources`, and `oidc.dynamic_registration: true`. Claude registers
`https://claude.ai/api/mcp/auth_callback`; ChatGPT registers the callback its connector
settings show. Registration is open to anyone
who can reach the Broker: a registered client still needs a person to sign in, and gets only
that person's access. Leave it `false` when no web client connects.

Browser clients on other origins need their origin in `oidc.allowed_origins` (CORS).

### Tokens

- **Access tokens** are EdDSA JWTs signed with `auth.pkcs8_file`, audience `auth.audience`,
  lifetime `oidc.access_ttl` (10 minutes by default). A token requested for a resource in
  `oidc.accepted_resources` also carries that resource in `aud`. Other services can verify
  them offline with the JWKS.
- **ID tokens** are EdDSA JWTs with a stable `sub` derived from the canonical identity, so a
  username change does not change `sub`.
- **Refresh tokens** are opaque and rotate on every use. Reusing an old refresh token revokes
  the whole token family. A family lasts at most `oidc.refresh_ttl` (30 days).

Revoking a token takes effect at once at Broker endpoints. A service that verifies access
tokens offline keeps accepting an already issued token until it expires, so keep
`access_ttl` short. Authorization is always read from the database on each request, so
removing a grant takes effect immediately whatever the token.

## Local users

Enable local sign-in with:

```yaml
auth:
  local:
    login:
      enabled: true
```

- **Passwords** need at least 15 characters (at most 4096 bytes) and have no composition
  rules. They are pre-hashed with HMAC-SHA-256 under `auth.pepper` and stored as Argon2id.
  Passwords set by an administrator, including the bootstrap password, are temporary: the
  user must change them at the next sign-in.
- **Rate limits.** After `rate_limit.max_failures` failures (5) within `window` (1 minute) a
  username is locked for `lockout` (5 minutes). Unknown usernames go through the same path.
  At most `max_concurrent` (2) password hashes run at once per process; extra attempts wait in
  a queue of `max_concurrent * saturation_multiplier` (8) and are refused beyond that.
- **CAPTCHA** (optional). With `auth.local.captcha` enabled, the sign-in form asks for a
  Cloudflare Turnstile or Google reCAPTCHA v2 proof once concurrent sign-ins reach
  `max_concurrent * trigger_multiplier`. With `trigger_multiplier: 0` it is always shown.
  Company IdP sign-in is not affected.
- **MFA.** Human users must enroll TOTP (any authenticator app) on first sign-in unless
  `auth.local.mfa.required: false`. Enrollment shows a QR code and ten one-time recovery
  codes. An administrator can reset a user's MFA, which also signs the user out everywhere.
- **Service identities** have no password and no MFA. They authenticate with service
  credentials issued in the console (see [administration](administration.md#people--services)).

Changing a user's password, username, attributes or enabled state, or deleting the user,
invalidates that user's sessions and local tokens.

Passwords are only accepted on the sign-in pages. They are never accepted as an API bearer
token.

## Device flow

For a terminal without a browser (a headless CLI):

1. The client calls `POST /oauth/device/authorize` with its client ID and gets a
   `device_code`, a short `user_code` and `verification_uri` (`/oauth/device`).
2. The person opens `/oauth/device` in any browser, enters the code, signs in with a local
   account and approves the request.
3. The client polls `POST /oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` no faster than
   `oidc.device_poll_interval` and receives an access token.

Device codes expire after `oidc.device_code_ttl` (10 minutes). The device flow issues an
access token only: no ID token, no refresh token, and only an empty scope. It needs
`oidc.enabled` and local sign-in.

## Upstream identity providers

Each entry in `auth.oidc` trusts one issuer (see the
[configuration reference](configuration.md#authoidc)). It does two things:

1. **Bearer tokens.** An access token from that issuer is accepted by the embeddings, rerank
   and admin APIs after checking signature, issuer, audience, expiry, `required_scopes` and
   `predicates`.
   `access_policy` decides how an access token is told apart from an ID token: by audience
   (`resource_audience`) or by a signed `typ` or claim marker (`signed_marker`).
2. **Browser sign-in.** Each `browser_clients` entry adds a button, labeled by
   `display_name`, to the Broker's sign-in pages. Register
   `https://YOUR-BROKER/oauth/oidc/callback` as the redirect URI at the IdP. The Broker runs
   Authorization Code with PKCE, `state`, a browser-binding cookie and (unless
   `require_nonce: false`) a nonce, then maps the claims from the ID token, a JWT access
   token or the userinfo endpoint (`claims_source`).

If exactly one upstream browser client exists and local sign-in is off, the sign-in page
redirects straight to it.

Claim selectors are plain keys (`email`) or RFC 9535 JSONPath (`$.groups[*].name`). `subject`,
`username` and `scope` are required; `name`, `email`, `organization`, `teams` and `roles` are
optional. An upstream username never maps to a local account.

## Console sign-in

The console at `/admin/` uses the same sign-in methods:

- `POST /admin/auth/local` and `/admin/auth/local/continue` for local password, password
  change, MFA enrollment, TOTP and recovery codes;
- `GET /admin/auth/login?provider=ID` for an upstream IdP;
- `POST /admin/auth/logout` to sign out.

A successful sign-in sets an `HttpOnly`, `SameSite=Lax` session cookie (`Secure` unless
`administration.cookie_secure: false`), valid for `administration.session_ttl` (8 hours).
Requests that change state with the cookie must send the session's `X-CSRF-Token` header.
API clients can instead send a Broker or upstream access token, or, with
`administration.local_bearer`, a local access token or service credential. A cookie, when
present, wins over a bearer header.
