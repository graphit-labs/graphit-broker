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

// A minimal DOM: elements keep attributes and children; strings stay text nodes.
class Element {
  constructor(tag) { this.tag = tag; this.attributes = {}; this.children = []; }
  setAttribute(name, value) { this.attributes[name] = value; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  all() { return this.children.flatMap((c) => typeof c === "string" ? [] : [c, ...c.all()]); }
  text() { return this.children.map((c) => typeof c === "string" ? c : c.text()).join(""); }
}
function domContext(globals) {
  const context = vm.createContext({ document: { createElement: (tag) => new Element(tag) }, ...globals });
  const start = scripts[0].indexOf("      function h(");
  const end = scripts[0].indexOf("      const split =", start);
  assert.ok(start >= 0 && end > start, "use the actual element builder");
  vm.runInContext(scripts[0].slice(start, end) + "\nthis.builders = { h, tags, emptyRow };", context);
  return context;
}

test("Rendered data stays text and attribute values instead of markup", () => {
  const { h, tags: tagList, emptyRow } = domContext({}).builders;
  const hostile = '<img src=x onerror=alert(1)>"';
  const row = emptyRow(2, hostile);
  assert.equal(row.text(), hostile);
  assert.deepEqual(row.all().map((node) => node.tag), ["td"]);
  const tags = tagList([hostile, ""]);
  assert.equal(tags.length, 2);
  assert.equal(tags[0].text(), hostile);
  const button = h("button", { "data-x": hostile, disabled: true, hidden: false }, null, false, [hostile]);
  assert.deepEqual(button.attributes, { "data-x": hostile, disabled: "" });
  assert.equal(button.text(), hostile);
});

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
  const elements = { "grant-search": {}, "grant-count": {}, rules: new Element("tbody") };
  const context = domContext({ $: (id) => elements[id], policy: { rules }, canAction: () => false });
  const start = scripts[0].indexOf("const grantPresets =");
  const end = scripts[0].indexOf("function syncGrantFields()", start);
  assert.ok(start >= 0 && end > start, "test the actual grant renderer");
  vm.runInContext(scripts[0].slice(start, end), context);

  const search = (query) => {
    elements["grant-search"].value = query;
    context.renderRules();
    const indexes = elements.rules.all().filter((node) => node.attributes["data-inspect-grant"] !== undefined)
      .map((node) => Number(node.attributes["data-inspect-grant"]));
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
