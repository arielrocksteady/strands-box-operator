// The console has no build step and no modules: index.html loads three plain scripts. The tests
// load the same three files in the same order, with a page that accepts every call.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const ui = new URL("../../internal/gateway/ui/", import.meta.url);

function anything() {
  const target = () => anything();
  return new Proxy(target, {
    get: (_, name) => (name === Symbol.toPrimitive ? () => "" : anything()),
    set: () => true,
  });
}

function loadConsole() {
  const storage = { getItem: () => null, setItem() {}, removeItem() {} };
  const context = vm.createContext({
    document: anything(), sessionStorage: storage, localStorage: storage, location: { hash: "" },
    confirm: () => true, fetch: () => Promise.reject(new Error("no network in a test")),
    setInterval() {}, setTimeout() {}, console, URLSearchParams,
  });
  for (const file of ["templates.js", "forms.js", "app.js"]) {
    vm.runInContext(readFileSync(new URL(file, ui), "utf8"), context, { filename: file });
  }
  return (expression) => vm.runInContext(expression, context);
}

const page = loadConsole();
const plain = (value) => JSON.parse(JSON.stringify(value));
const box = (namespace, name) => ({ metadata: { namespace, name } });

test("the three scripts load in the order of index.html", () => {
  const order = [...readFileSync(new URL("index.html", ui), "utf8").matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(order, ["templates.js", "forms.js", "app.js"]);
});

test("the objects use the API group of the operator", () => {
  assert.equal(page("API_VERSION"), "box.strandsagents.com/v1alpha1");
  assert.equal(page("POLICY_API_VERSION"), "box.strandsagents.com/v1alpha2");
});

test("site rules go into the policy text and come back out", () => {
  const text = page("policyText")({ other: page("START_RULES"), allowed: ["pypi.org"], blocked: ["evil.example"] });
  assert.match(text, /@id\("ui_allow_pypi_org"\)/);
  assert.match(text, /@id\("ui_allow_pypi_org_requests"\)/);
  assert.match(text, /@id\("ui_block_evil_example"\)/);
  const sites = plain(page("sitesOf")(text));
  assert.deepEqual(sites.allowed, ["pypi.org"]);
  assert.deepEqual(sites.blocked, ["evil.example"]);
  assert.equal(sites.other, page("START_RULES").trim());
  assert.equal(page("policyText")(sites), text);
});

test("a block also covers the subdomains of the site", () => {
  assert.match(page("blockRule")("evil.example"), /host like "\*\.evil\.example"/);
});

test("a rule of another shape stays as text", () => {
  const own = '@id("mine")\nforbid (principal, action == Box::Action::"net:connect", resource)\nwhen { context.input.host == "x.example" };';
  const sites = plain(page("sitesOf")(own));
  assert.deepEqual([sites.allowed, sites.blocked, sites.other], [[], [], own]);
});

test("only a site name is accepted", () => {
  assert.deepEqual(plain(page("checkedHosts")(["example.com", "a-b.example.co"])), ["example.com", "a-b.example.co"]);
  for (const bad of ["https://example.com", "example", "exa mple.com", 'x.com" || true', "*.example.com"]) {
    assert.throws(() => page("checkedHosts")([bad]), /is not a site name/, bad);
  }
});

test("the summary says what the rules do", () => {
  const summary = page("summary");
  assert.equal(summary(page("START_RULES")), "Lets agents run commands.");
  const text = page("policyText")({ other: page("START_RULES"), allowed: ["pypi.org"], blocked: ["evil.example"] });
  assert.equal(summary(text), "Lets agents run commands. Lets agents reach pypi.org. Blocks evil.example.");
  assert.equal(summary(""), "The policy text has no rule that the console can describe.");
});

test("a guard reaches the namespaces of its selector", () => {
  const guard = { spec: { namespaceSelector: plain(page("selectorFor")(["research", "support"])) } };
  assert.deepEqual(plain(page("guardNamespaces")(guard)), ["research", "support"]);
  assert.equal(page("guardReaches")(guard, box("research", "atlas")), true);
  assert.equal(page("guardReaches")(guard, box("agents", "agent-a")), false);
  assert.equal(page("isGuard")(guard), true);
  assert.equal(page("isGuard")({ spec: {} }), false);
});

test("a guard for named agents reaches only those agents", () => {
  const guard = { spec: { boxes: [{ namespace: "research", name: "atlas" }] } };
  assert.equal(page("isGuard")(guard), true);
  assert.equal(page("guardReaches")(guard, box("research", "atlas")), true);
  assert.equal(page("guardReaches")(guard, box("research", "nova")), false);
  assert.equal(page("guardReaches")({ spec: { boxes: [] } }, box("research", "atlas")), false);
});

test("a selector that the forms did not write is not shown as a namespace list", () => {
  assert.equal(page("guardNamespaces")({ spec: { namespaceSelector: { matchLabels: { team: "a" } } } }), null);
  assert.equal(page("guardSelects")({ spec: { namespaceSelector: { matchExpressions: [{ key: "team", operator: "In", values: ["a"] }] } } }, "research"), false);
});

test("an exemption is added once and removed", () => {
  const exemptWith = page("exemptWith");
  const one = plain(exemptWith([], box("research", "atlas"), true));
  assert.deepEqual(one, [{ namespace: "research", name: "atlas" }]);
  assert.deepEqual(plain(exemptWith(one, box("research", "atlas"), true)), one);
  assert.deepEqual(plain(exemptWith(one, box("research", "atlas"), false)), []);
});

test("a change that goes back to the saved value leaves no draft", () => {
  const changes = page("draftOf")("policies/agent-web");
  page("stage")(changes, "description", "new", false);
  assert.equal(page("hasDraft")(), true);
  page("stage")(changes, "description", "old", true);
  assert.equal(page("hasDraft")(), false);
});

test("an agent can name several policies, each one time", () => {
  const own = page("ownPolicies")({ spec: { policyRef: { name: "a" }, policyRefs: [{ name: "a" }, { name: "b" }] } });
  assert.deepEqual(plain(own), ["a", "b"]);
});

test("each policy template has rules, and a guard template only forbids", () => {
  const templates = plain(page("POLICY_TEMPLATES"));
  assert.ok(templates.length > 0);
  for (const template of templates) {
    assert.ok(template.name && template.label && template.description && template.rules.trim(), template.name);
    if (template.guard) assert.doesNotMatch(template.rules, /^permit\b/m, template.name);
    const ids = [...template.rules.matchAll(/@id\("([^"]+)"\)/g)].map((m) => m[1]);
    assert.equal(new Set(ids).size, ids.length, template.name + " has a rule id two times");
  }
});
