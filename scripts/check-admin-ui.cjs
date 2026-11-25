const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const { test } = require("node:test");

const file = path.join(__dirname, "..", "crates", "broker-presence", "assets", "admin", "index.html");
const html = fs.readFileSync(file, "utf8");
const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g)]
  .map((match) => match[1].trim())
  .filter(Boolean);

if (scripts.length !== 1) {
  throw new Error(`Expected one inline administration script, found ${scripts.length}`);
}

new vm.Script(scripts[0], { filename: "crates/broker-presence/assets/admin/index.html" });
console.log("Administration UI JavaScript syntax is valid.");

// The same local entry point used by hooks and CI also exercises asynchronous
// editor state against the actual shipped controller, without browser downloads.
require("./test-admin-instructions.cjs");

test("Project access finds specific and all-project rules by ID, and matches permission codes", () => {
  const project = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
  const otherProject = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
  const rules = [
    { name: "Exact project", access: "team", principal: "engineering", projects: [project], capabilities: ["hub"] },
    { name: "All by wildcard", access: "user", principal: "alex", projects: ["*"], capabilities: ["embeddings", "rerank"] },
    { name: "Other project", access: "team", principal: "operations", projects: [otherProject], capabilities: ["hub", "s3"], s3_operations: ["read", "write", "publish", "delete"] },
    { name: "All by empty scope", access: "authenticated", projects: [], capabilities: ["hub"] },
    { name: "All by omitted scope", access: "authenticated", capabilities: ["hub"] },
  ];
  const elements = { "grant-search": {}, "grant-count": {}, rules: {} };
  const context = vm.createContext({ $: (id) => elements[id], policy: { rules },
    escapeHTML: (value) => value, canAction: () => false });
  const start = scripts[0].indexOf("const grantPresets =");
  const end = scripts[0].indexOf("function syncGrantFields()", start);
  assert.ok(start >= 0 && end > start, "test the actual grant renderer");
  vm.runInContext(scripts[0].slice(start, end), context);

  const search = (query) => {
    elements["grant-search"].value = query;
    context.renderRules();
    const indexes = [...elements.rules.innerHTML.matchAll(/data-inspect-grant="(\d+)"/g)].map((match) => Number(match[1]));
    assert.equal(elements["grant-count"].textContent, indexes.length + " of " + rules.length + " rules");
    return indexes;
  };
  assert.deepEqual(search(" " + project.toLowerCase() + " "), [0, 1, 3, 4]);
  assert.deepEqual(search(otherProject), [1, 2, 3, 4]);
  assert.deepEqual(search("01ARZ3NDEKTSV4RRFFQ69G5FAX"), [1, 3, 4]);
  assert.deepEqual(search("00000000000000000000000000"), []);
  assert.deepEqual(search("01arz3"), [0, 2]);
  assert.deepEqual(search("all projects"), [1, 3, 4]);
  assert.deepEqual(search("engineering"), [0]);
  assert.deepEqual(search("ai tools"), [1]);
  assert.deepEqual(search("rerank"), [1]);
  assert.deepEqual(search("s3"), [2]);
  assert.deepEqual(search("publish"), [2]);
  assert.deepEqual(search(""), [0, 1, 2, 3, 4]);
});
