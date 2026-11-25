const assert = require("node:assert/strict");
const http = require("node:http");
const { spawn, spawnSync } = require("node:child_process");
const { once } = require("node:events");
const { readFileSync, mkdtempSync } = require("node:fs");
const { rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");

// Run each journey with a fresh browser profile and independent synthetic server state.
const scenarios = [
  "isolation",
  "credential",
  "roles",
  "grant",
  "signin",
  "identities",
  "assignments",
  "read-edit",
];
const scenario = process.argv[2];
const viewport = Number(process.env.BROKER_UI_WIDTH || 390);
assert.ok(
  [320, 390, 768, 1200].includes(viewport),
  "unsupported fixture viewport",
);
if (!scenario) {
  for (const name of scenarios) {
    const run = spawnSync(process.execPath, [__filename, name], {
      stdio: "inherit",
    });
    if (run.error) throw run.error;
    if (run.status !== 0) process.exit(run.status || 1);
  }
  process.exit(0);
}
assert.ok(scenarios.includes(scenario), "unknown journey");
const profile = mkdtempSync(join(tmpdir(), "broker-chrome-fixture-"));
const html = readFileSync(
  join(__dirname, "../crates/broker-presence/assets/admin/index.html"),
);
let signedIn = true;
let who = "fixture-one",
  credentialFailure = false,
  grantConflict = false,
  credentialPosts = 0;
const auditWrites = [];
let grantReadFailure = false,
  grantRevision = 1,
  stagedLogin = false,
  lostRoles = false,
  failRoleRead = false;
let instructions = {
  revision: 2,
  templates: {
    "a.md": { enabled: true, markdown: "saved A" },
    "b.md": { enabled: false, markdown: "saved B" },
  },
};
let credentialRevoked = false,
  instructionConflict = false;
let failNextUsersRead = false;
let people = [
  {
    username: "service-fixture",
    name: "Service fixture",
    subject: "service-fixture",
    kind: "service",
    enabled: true,
  },
  {
    username: "person-fixture",
    name: "Person fixture",
    subject: "person-fixture",
    kind: "human",
    enabled: true,
    mfa_enabled: true,
  },
];
let definitions = [
  { name: "admin", permissions: ["users.read"] },
  { name: "auditor", permissions: ["users.read"] },
];
let assignments = [{ subject: "external|fixture", role: "auditor" }];
const existing = {
  id: "g1",
  name: "Example access",
  access: "authenticated",
  capabilities: ["hub"],
};
const server = http.createServer(async (req, res) => {
  const url = req.url,
    method = req.method;
  const json = (body, status = 200, headers = {}) => {
    res.writeHead(status, { "Content-Type": "application/json", ...headers });
    res.end(JSON.stringify(body));
  };
  if (url.startsWith("/admin/?") || url === "/admin/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
    return;
  }
  let input;
  if (method !== "GET") {
    let data = "";
    for await (const chunk of req) data += chunk;
    input = data ? JSON.parse(data) : null;
    auditWrites.push({
      method,
      url,
      body: input,
      csrf: req.headers["x-csrf-token"],
      etag: req.headers["if-match"],
    });
  }
  switch (url) {
    case "/admin/auth/logout":
      signedIn = false;
      return json({});
    case "/admin/auth/local":
      if (stagedLogin)
        return json({
          status: "password-change",
          challenge_token: "fixture-password-change",
        });
      signedIn = true;
      who = "fixture-two";
      return json({ status: "authenticated" });
    case "/admin/auth/local/continue":
      if (input.new_password || input.code === "000000")
        return json({
          status: "mfa-enrollment",
          challenge_token: "fixture-mfa",
          secret: "SYNTHETIC",
          qr_code_data_url:
            "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==",
        });
      if (input.code !== "123456")
        return json({ error: { message: "Invalid verification code" } }, 401);
      signedIn = true;
      who = "fixture-two";
      return json({
        status: "authenticated",
        recovery_codes: ["ABCD-0000", "ABCD-0001"],
      });
    case "/admin/api/v1/login-options":
      return json({
        local: true,
        oidc_providers: [{ id: "fixture", name: "Organization" }],
      });
    case "/admin/api/v1/session":
      return signedIn
        ? json({
            username: who,
            roles: ["admin"],
            permissions: [
              "projects.read",
              "configuration.read",
              "grants.read",
              "grants.write",
              "users.read",
              "users.write",
              ...(!lostRoles ? ["roles.read", "roles.write"] : []),
            ],
            csrf_token: "fixture-csrf",
          })
        : json({}, 401);
    case "/admin/api/v1/projects":
      return json({
        authorization_revision: 1,
        projects: [{ id: "01ARZ3NDEKTSV4RRFFQ69G5FAV", capabilities: ["hub"] }],
        provider_command: "graphit provider connect fixture",
      });
    case "/admin/api/v1/config":
      return json({
        yaml: "server:\\n  fixture: true\\nauth:\\n  issuer: fixture\\n".replaceAll(
          "\\n",
          "\n",
        ),
      });
    case "/admin/api/v1/agent-instructions":
      if (method === "PUT") {
        if (instructionConflict)
          return json({ error: { message: "Revision conflict" } }, 409);
        instructions = {
          revision: input.revision + 1,
          templates: input.templates,
        };
      }
      return json(instructions);
    case "/admin/api/v1/grants":
      if (method === "POST") {
        if (grantConflict) {
          grantConflict = false;
          return json({ error: { message: "Revision conflict" } }, 412);
        }
        return json({});
      }
      if (grantReadFailure)
        return json({ error: { message: "Rules unavailable" } }, 503);
      return json({ revision: grantRevision, rules: [existing] }, 200, {
        ETag: '"fixture-revision-' + grantRevision + '"',
      });
    case "/admin/api/v1/grants/g1":
      if (grantConflict) {
        grantConflict = false;
        return json({ error: { message: "Revision conflict" } }, 412);
      }
      return json({});
    case "/admin/api/v1/local-users":
      if (method === "POST") {
        people.push({ ...input });
        failNextUsersRead = true;
      } else if (failNextUsersRead) {
        failNextUsersRead = false;
        return json({ error: { message: "Identity list unavailable" } }, 503);
      }
      return json({ users: people });
    case "/admin/api/v1/local-users/person-fixture/mfa/reset":
      people.find((u) => u.username === "person-fixture").mfa_enabled = false;
      return json({});
    case "/admin/api/v1/local-users/person-fixture":
      if (method === "DELETE")
        people = people.filter((u) => u.username !== "person-fixture");
      else
        people[people.findIndex((u) => u.username === "person-fixture")] = {
          ...input,
        };
      return json({});
    case "/admin/api/v1/local-users/service-fixture/credentials":
      if (method === "POST") {
        credentialPosts++;
        return json({ token: "one-time-synthetic-fixture-token" });
      }
      return credentialFailure && credentialPosts
        ? json({ error: { message: "Inventory unavailable" } }, 503)
        : json({
            credentials: [
              {
                id: "fixture-credential",
                scopes: ["read"],
                expires_at: "2099-01-01",
                revoked_at: credentialRevoked ? "2099-01-02" : null,
              },
            ],
          });
    case "/admin/api/v1/local-users/service-fixture/credentials/fixture-credential":
      credentialRevoked = true;
      return json({});
    case "/admin/api/v1/roles":
      if (lostRoles)
        return json({ error: { message: "Role read denied" } }, 403);
      return json({
        roles: definitions,
        actions: ["users.read", "projects.read", "configuration.read"],
      });
    case "/admin/api/v1/role-assignments":
      if (method === "POST") assignments.push(input);
      if (method === "DELETE") {
        assignments = assignments.filter(
          (a) => a.subject !== input.subject || a.role !== input.role,
        );
        if (failRoleRead) lostRoles = true;
      }
      return json({ assignments });
    case "/admin/api/v1/roles/audit-fixture":
      definitions = definitions.filter((r) => r.name !== "audit-fixture");
      if (method === "PUT")
        definitions.push({
          name: "audit-fixture",
          permissions: input.permissions,
        });
      return json({});
    default:
      return json({}, 404);
  }
});
async function until(fn) {
  const end = Date.now() + 7000;
  while (Date.now() < end) {
    const value = await fn();
    if (value) return value;
    await sleep(50);
  }
  throw new Error("timed out waiting for browser state");
}
async function run() {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const browser = spawn(
    process.env.CHROME_BIN || "google-chrome",
    [
      "--headless=new",
      "--disable-dev-shm-usage",
      "--disable-background-networking",
      "--no-first-run",
      "--remote-debugging-port=0",
      "--window-size=1200,950",
      "--user-data-dir=" + profile,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  let ws, browserError;
  browser.on("error", (error) => {
    browserError = error;
  });
  try {
    const port = await until(() => {
      if (browserError) throw browserError;
      try {
        return readFileSync(profile + "/DevToolsActivePort", "utf8").split(
          "\n",
        )[0];
      } catch {
        return null;
      }
    });
    const pages = await (
      await fetch("http://127.0.0.1:" + port + "/json/list")
    ).json();
    ws = new WebSocket(
      pages.find((page) => page.type === "page").webSocketDebuggerUrl,
    );
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });
    let id = 0,
      nextDialog;
    const pending = new Map();
    ws.addEventListener("message", ({ data }) => {
      const msg = JSON.parse(data);
      if (msg.id) {
        const [resolve, reject] = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method === "Page.javascriptDialogOpening") {
        assert.ok(nextDialog, "unexpected dialog: " + msg.params.message);
        nextDialog(msg.params);
      }
    });
    const call = (method, params) =>
      new Promise((resolve, reject) => {
        pending.set(++id, [resolve, reject]);
        ws.send(JSON.stringify({ id, method, params }));
      });
    const evaluate = async (expression) => {
      const res = await call("Runtime.evaluate", {
        expression,
        returnByValue: true,
      });
      if (res.exceptionDetails)
        throw new Error(res.exceptionDetails.exception?.description);
      return res.result.value;
    };
    const select = (selector) =>
      "document.querySelector(" + JSON.stringify(selector) + ")";
    const click = (selector) => evaluate(select(selector) + ".click()");
    const val = (selector) => evaluate(select(selector) + ".value");
    const label = (selector) =>
      evaluate(select(selector) + ".textContent.trim()");
    const type = async (selector, value) => {
      await evaluate(
        select(selector) + ".focus(); " + select(selector) + ".select()",
      );
      await call("Input.insertText", { text: value });
    };
    await call("Page.enable");
    await call("Emulation.setDeviceMetricsOverride", {
      width: viewport,
      height: 780,
      deviceScaleFactor: 1,
      mobile: viewport <= 768,
    });
    await call("Page.navigate", {
      url: "http://127.0.0.1:" + server.address().port + "/admin/",
    });
    await until(() =>
      evaluate(
        "document.querySelector('#identity')?.textContent === 'fixture-one'",
      ),
    );
    async function openNavigation() {
      if (viewport <= 768) await click("#mobile-menu");
    }
    async function tab(name) {
      await openNavigation();
      await click('[data-tab="' + name + '"]');
      assert.ok(
        await evaluate(
          "document.documentElement.scrollWidth <= innerWidth + 1",
        ),
      );
    }
    async function waitText(selector, text) {
      await until(async () => (await label(selector)).includes(text));
    }
    async function confirmAction(selector, accept) {
      const opened = new Promise((resolve) => {
        nextDialog = resolve;
      });
      const clicked = click(selector);
      const dialog = await Promise.race([opened, sleep(2000).then(() => null)]);
      assert.ok(dialog, "expected confirmation for " + selector);
      await call("Page.handleJavaScriptDialog", { accept });
      await clicked;
      nextDialog = undefined;
    }
    if (scenario === "isolation") {
      await tab("users");
      await click("#new-user");
      await type("#user-name", "First session draft");
      await type("#user-password", "synthetic-fixture-password");
      await openNavigation();
      await click("#logout");
      await until(() =>
        evaluate(
          "!document.querySelector('#signed-out').classList.contains('hidden')",
        ),
      );
      await type("#local-username", "fixture-two");
      await type("#local-password", "synthetic-login-password");
      await click("#local-login");
      await waitText("#identity", "fixture-two");
      await tab("users");
      assert.equal(
        await evaluate(
          "document.querySelector('#identity-editor').classList.contains('hidden')",
        ),
        true,
        "old editor visible after sign-in",
      );
      assert.equal(await val("#user-password"), "");
      assert.equal(await val("#user-name"), "");
    }
    if (scenario === "credential") {
      await tab("users");
      await click('[data-inspect-user="service-fixture"]');
      await click('[data-service-credentials="service-fixture"]');
      await until(() =>
        evaluate("!!document.querySelector('[data-revoke-credential]')"),
      );
      credentialFailure = true;
      await click("#new-credential");
      await until(
        async () =>
          (await label("#credential-token")) ===
          "one-time-synthetic-fixture-token",
      );
      assert.ok(
        await evaluate(
          "document.querySelector('#credential-token').getClientRects().length",
        ),
        "token hidden after successful creation followed by 503",
      );
      assert.equal(credentialPosts, 1);
      await waitText("#status", "list could not be refreshed");
      await click("#new-credential");
      assert.equal(credentialPosts, 1);
      await evaluate(
        "navigator.clipboard.writeText = async (text) => { window.lastCopied = text; }",
      );
      await click("#copy-credential");
      await waitText("#status", "Credential copied");
      assert.equal(
        await evaluate("window.lastCopied"),
        "one-time-synthetic-fixture-token",
      );
      await click("#dismiss-credential");
      assert.equal(await label("#credential-token"), "");
      credentialFailure = false;
      await confirmAction("[data-revoke-credential]", false);
      assert.equal(credentialRevoked, false);
      await confirmAction("[data-revoke-credential]", true);
      await waitText("#credentials", "revoked");
    }
    if (scenario === "roles") {
      await tab("roles");
      await click('[data-role-view="definitions"]');
      await click('[data-inspect-role="auditor"]');
      assert.equal(
        await evaluate("document.activeElement.id"),
        "role-detail-title",
      );
      await click('[data-edit-role="auditor"]');
      const permission = 'input[value="projects.read"]';
      await click(permission);
      await click("#reload-roles");
      await sleep(100);
      assert.equal(
        await evaluate(select(permission) + ".checked"),
        true,
        "Refresh dropped checked permission",
      );
      await click("#clear-role");
      assert.equal(
        await val("#role-name"),
        "auditor",
        "Reset draft left edit mode",
      );
      assert.equal(await evaluate(select(permission) + ".checked"), false);
      assert.match(await label("#permission-count"), /^1 of/);
      await click("#close-role");
      await click("#new-role");
      await type("#role-name", "auditor");
      await click(permission);
      await click("#save-role");
      await sleep(100);
      assert.equal(
        auditWrites.length,
        0,
        "a duplicate new role replaced an existing role",
      );
    }
    if (scenario === "grant") {
      await tab("access");
      await click('[data-inspect-grant="0"]');
      assert.equal(
        await evaluate("document.activeElement.id"),
        "grant-detail-title",
      );
      await click("#close-grant-inspector");
      assert.equal(
        await evaluate("document.activeElement.dataset.inspectGrant"),
        "0",
      );
      await click('[data-edit-grant="0"]');
      grantConflict = true;
      await click("#apply-rule");
      await waitText("#grant-error", "Access changed elsewhere");
      assert.equal(await val("#rule-name"), "Example access");
      assert.ok(
        await evaluate(
          "document.querySelector('#review-grants').getClientRects().length",
        ),
        "no way to review fresh grants from the conflict state",
      );
      assert.equal(await evaluate(select("#apply-rule") + ".disabled"), true);
      await confirmAction("#review-grants", false);
      assert.equal(await val("#rule-name"), "Example access");
      grantReadFailure = true;
      await confirmAction("#review-grants", true);
      await waitText("#grant-error", "Rules unavailable");
      assert.equal(await val("#rule-name"), "Example access");
      grantReadFailure = false;
      grantRevision = 2;
      await confirmAction("#review-grants", true);
      await until(() =>
        evaluate(
          "!!document.querySelector('#grant-directory').getClientRects().length",
        ),
      );
      await click('[data-edit-grant="0"]');
      await click("#apply-rule");
      await waitText("#status", "Access updated");
      assert.equal(auditWrites.at(-1).etag, '"fixture-revision-2"');
      await click("#new-rule");
      await click("#apply-rule");
      await waitText("#status", "Access granted");
      await confirmAction("[data-remove-grant]", false);
      assert.equal(auditWrites.filter((w) => w.method === "DELETE").length, 0);
      await confirmAction("[data-remove-grant]", true);
      await waitText("#status", "Access removed");
    }
    if (scenario === "signin") {
      await openNavigation();
      await click("#logout");
      await until(() =>
        evaluate(
          "!!document.querySelector('#local-username').getClientRects().length",
        ),
      );
      assert.match(
        await evaluate(
          select("#oidc-provider-buttons a") + ".getAttribute('href')",
        ),
        /provider=fixture/,
      );
      await click("#local-login");
      await waitText("#status", "Enter your local username");
      stagedLogin = true;
      await type("#local-username", "fixture-two");
      async function reachMfa() {
        await type("#local-password", "synthetic-login-password");
        await click("#local-login");
        await until(() =>
          evaluate("document.activeElement.id==='local-new-password'"),
        );
        await type("#local-new-password", "synthetic-new-password");
        await click("#local-change-password");
        await waitText("#status", "confirmation does not match");
        await type("#local-confirm-password", "synthetic-new-password");
        await click("#local-change-password");
        await until(() =>
          evaluate("document.activeElement.id==='local-mfa-code'"),
        );
      }
      await reachMfa();
      await type("#local-mfa-code", "000000");
      await click("#local-verify-mfa");
      await waitText("#status", "Invalid verification code");
      assert.equal(
        await evaluate("document.activeElement.id"),
        "local-mfa-code",
      );
      await click("#local-restart");
      assert.equal(
        await evaluate("document.activeElement.id"),
        "local-username",
      );
      assert.equal(await label("#local-mfa-secret"), "");
      await reachMfa();
      await type("#local-mfa-code", "123456");
      await click("#local-verify-mfa");
      await waitText("#local-recovery-codes", "ABCD-0000");
      assert.equal(
        await evaluate("document.activeElement.id"),
        "local-recovery-continue",
      );
      await click("#local-recovery-continue");
      await waitText("#identity", "fixture-two");
      assert.equal(await label("#local-recovery-codes"), "");
    }
    if (scenario === "identities") {
      await tab("users");
      await type("#user-search", "person-fixture");
      await waitText("#user-count", "1 of 2");
      await click("[data-inspect-user]");
      await waitText("#profile-title", "Person fixture");
      assert.equal(
        await evaluate("document.activeElement.id"),
        "profile-title",
      );
      await click("#close-profile");
      assert.equal(
        await evaluate("document.activeElement.dataset.inspectUser"),
        "person-fixture",
      );
      await click("[data-inspect-user]");
      await confirmAction("[data-reset-mfa]", false);
      assert.equal(auditWrites.length, 0);
      await confirmAction("[data-reset-mfa]", true);
      await waitText("#status", "MFA reset");
      await click("[data-edit-user]");
      await type("#user-name", "Edited person");
      await click("#save-user");
      await waitText("#status", "updated");
      assert.equal(auditWrites.at(-1).method, "PUT");
      await click("#new-user");
      await click("#save-user");
      await waitText("#status", "Username and stable subject");
      await evaluate(
        select("#user-kind") +
          ".value='service'; " +
          select("#user-kind") +
          ".dispatchEvent(new Event('change'))",
      );
      await type("#user-username", "new-service");
      await type("#user-name", "New fixture service");
      await click("#save-user");
      await waitText(
        "#status",
        "Local identity created. The list could not be refreshed",
      );
      assert.equal(
        await evaluate(
          select("#identity-editor") + ".classList.contains('hidden')",
        ),
        true,
      );
      assert.equal(auditWrites.at(-1).body.kind, "service");
      await click("#reload-users");
      await waitText("#status", "Local users reloaded");
      await click('[data-inspect-user="person-fixture"]');
      await confirmAction("[data-delete-user]", false);
      assert.ok(people.some((u) => u.username === "person-fixture"));
      await confirmAction("[data-delete-user]", true);
      await waitText("#status", "deleted");
      assert.equal(
        people.some((u) => u.username === "person-fixture"),
        false,
      );
    }
    if (scenario === "assignments") {
      await tab("roles");
      await click('[data-role-view="definitions"]');
      await click("#new-role");
      await type("#role-name", "audit-fixture");
      await type("#permission-search", "projects.read");
      await click('input[value="projects.read"]');
      await click("#save-role");
      await waitText("#status", "Custom role saved");
      await click('[data-inspect-role="audit-fixture"]');
      await click("#assign-inspected-role");
      assert.equal(await val("#assignment-role"), "audit-fixture");
      await click('input[name="assignment-kind"][value="external"]');
      await type("#assignment-subject", "invalid");
      await click("#assign-role");
      await waitText("#status", "exact external identity");
      await type("#assignment-subject", "external|new-fixture");
      await click("#assign-role");
      await waitText("#status", "role given");
      const remove = '[data-revoke-subject="external|new-fixture"]';
      await confirmAction(remove, false);
      assert.ok(assignments.some((a) => a.subject === "external|new-fixture"));
      await confirmAction(remove, true);
      await waitText("#status", "role removed");
      await click('input[name="assignment-kind"][value="local"]');
      await evaluate(
        select("#assignment-local") + ".value='local|person-fixture'",
      );
      await evaluate(select("#assignment-role") + ".value='audit-fixture'");
      await click("#assign-role");
      await waitText("#status", "role given");
      assert.equal(auditWrites.at(-1).body.subject, "local|person-fixture");
      await click('[data-role-view="definitions"]');
      await click('[data-inspect-role="audit-fixture"]');
      await confirmAction("[data-delete-role]", true);
      await waitText("#status", "Role and its assignments deleted");
      await click('[data-role-view="assignments"]');
      failRoleRead = true;
      await confirmAction('[data-revoke-subject="external|fixture"]', true);
      await waitText("#status", "Administration role removed.");
      assert.equal(
        await evaluate(
          select('[data-tab="roles"]') + ".classList.contains('hidden')",
        ),
        true,
      );
    }
    if (scenario === "read-edit") {
      await tab("projects");
      await type("#project-search", "missing");
      await waitText("#projects", "No listed project");
      await type("#project-search", "01AR");
      await click("#projects button");
      await waitText("#project-detail", "Capabilities granted");
      await evaluate(
        "navigator.clipboard.writeText = async (text) => { window.lastCopied = text; }",
      );
      await click("#copy-provider");
      await waitText("#status", "Provider command copied");
      assert.equal(
        await evaluate("window.lastCopied"),
        "graphit provider connect fixture",
      );
      await click("#reload-projects");
      await tab("configuration");
      await type("#config-search", "fixture");
      await waitText("#config-matches", "2 matches");
      await click("#config-sections button");
      assert.equal(await evaluate("document.activeElement.id"), "config-yaml");
      await click("#copy-config");
      await waitText("#status", "Redacted configuration copied");
      assert.match(await evaluate("window.lastCopied"), /server:/);
      await evaluate(
        "navigator.clipboard.writeText = async () => { throw new Error('fixture denied'); }",
      );
      await click("#copy-config");
      await waitText("#status", "copy it manually");
      await click("#reload-config");
      await waitText("#status", "Configuration reloaded");
      await tab("instructions");
      await until(() =>
        evaluate("!!document.querySelector('#instruction-list button')"),
      );
      await click("#new-instruction");
      await type("#instruction-name", "audit.md");
      await type("#instruction-markdown", "test content");
      await click("#save-instruction");
      await waitText("#instruction-feedback", "Draft saved");
      await click("#activate-instruction");
      await waitText("#instruction-feedback", "Override published");
      await type("#instruction-markdown", "edited");
      instructionConflict = true;
      await click("#activate-instruction");
      await waitText("#instruction-feedback", "Copy any unsaved edits");
      assert.equal(await val("#instruction-markdown"), "edited");
      await confirmAction("#reload-instructions", false);
      assert.equal(await val("#instruction-markdown"), "edited");
      instructionConflict = false;
      await click("#activate-instruction");
      await waitText("#instruction-feedback", "Override published");
      await click("#deactivate-instruction");
      await waitText("#instruction-feedback", "Override deactivated");
      await click("#delete-instruction");
      await waitText("#instruction-feedback", "Draft deleted");
      assert.equal(instructions.templates["audit.md"], undefined);
    }
    assert.ok(
      auditWrites
        .filter((w) => w.url.startsWith("/admin/api/"))
        .every((w) => w.csrf === "fixture-csrf"),
    );

    console.log("Broker audit passed:", viewport, scenario);
  } finally {
    ws?.close();
    if (
      browser.pid &&
      browser.exitCode === null &&
      browser.signalCode === null
    ) {
      const stopped = once(browser, "exit");
      browser.kill();
      await stopped;
    }
    server.closeAllConnections();
    server.close();
    await rm(profile, { recursive: true, force: true, maxRetries: 10 });
  }
}
run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
