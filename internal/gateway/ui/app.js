"use strict";

const REFRESH_MS = 5000;
const $ = (id) => document.getElementById(id);

const state = {
  token: sessionStorage.getItem("token") || "",
  namespace: localStorage.getItem("namespace") || "default",
  tab: location.hash.slice(1),
  selected: null,
  subtab: "logs",
  boxes: [],
  policies: [],
  reports: [],
  namespaces: [],
  all: localStorage.getItem("all-namespaces") === "1",
  errors: {},
  timer: null,
};

const STALE_MS = 15 * 60 * 1000;
const NAMESPACE_LABEL = "kubernetes.io/metadata.name";

const TEMPLATES = {
  boxes: `apiVersion: box.strandsagents.com/v1alpha1
kind: Box
metadata:
  name: my-agent
spec:
  image: amazonlinux:2023
  policyRef:
    name: my-policy
  command:
    - /usr/bin/bash
    - --noprofile
    - --norc
    - -c
    - |
      while true; do
        echo "hello from the sandbox"
        /usr/bin/sleep 30
      done
  filesystem:
    exec:
      - /usr/bin/sleep
      - /usr/bin/coreutils
`,
  policies: `apiVersion: box.strandsagents.com/v1alpha2
kind: BoxPolicy
metadata:
  name: my-policy
spec:
  # Add a namespaceSelector to make this policy a guard: a guard reaches every agent of the
  # namespaces it selects, and it can only forbid.
  # namespaceSelector:
  #   matchExpressions:
  #     - key: kubernetes.io/metadata.name
  #       operator: In
  #       values: [agents]
  policy: |
    permit(principal, action, resource);
`,
};

const KINDS = {
  boxes: { title: "Boxes", one: "Box", empty: "No Box exists in this namespace." },
  policies: {
    title: "Policies",
    one: "policy",
    empty: "No policy exists in this cluster.",
    hint: "A policy applies to the agents that name it. An agent can name more than one policy.",
  },
  reports: { title: "Reports", one: "report", empty: "No Box has reported the policy it loaded." },
};

const COLUMNS = {
  boxes: ["Name", "Phase", "Policies", "Guards", "Policy loaded", "Age"],
  policies: ["Name", "What it does", "Accepted", "Agents here", "Age"],
  guards: ["Name", "What it does", "Reaches", "Accepted", "Agents here", "Age"],
  templates: ["Name", "What it does", "Type", "Source"],
  reports: ["Box", "Loaded digest", "Policies", "Unsafe", "Observed"],
};

// Every value from the cluster is set as text, never as HTML: logs and messages come from the agent.
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(method, path, body, contentType) {
  const headers = { Authorization: "Bearer " + state.token };
  if (body !== undefined) headers["Content-Type"] = contentType || "application/json";
  const response = await fetch("/api/v1" + path, { method, headers, body });
  if (response.status === 401) {
    signOut("The token is not valid or has expired.");
    throw new Error("unauthorized");
  }
  const text = await response.text();
  const isJSON = (response.headers.get("Content-Type") || "").includes("json");
  if (!response.ok) {
    let message = text || response.statusText;
    if (isJSON) {
      try { message = JSON.parse(text).error || message; } catch { /* keep the raw text */ }
    }
    throw new Error(message);
  }
  return isJSON && text ? JSON.parse(text) : text;
}

const scoped = (path) => "/namespaces/" + encodeURIComponent(state.namespace) + path;

function pathOf(kind, name) {
  const item = name ? "/" + encodeURIComponent(name) : "";
  return kind === "boxes" ? scoped("/boxes" + item) : "/" + kind + item;
}

const ALL = "*";
// The Boxes list can show every namespace. Every other page, and each action on one Box, uses
// state.namespace, which a click on a row of that list sets.
const showsAll = () => state.all && state.tab === "boxes";
const isSelected = (item) => Boolean(item.metadata) && item.metadata.name === state.selected &&
  (!showsAll() || !item.metadata.namespace || item.metadata.namespace === state.namespace);

// The policies a Box names: policyRef first, then policyRefs, each name once.
const ownPolicies = (box) => [...new Set([
  ...(box.spec.policyRef ? [box.spec.policyRef.name] : []),
  ...(box.spec.policyRefs || []).map((ref) => ref.name),
])];
const usesPolicy = (box, name) => ownPolicies(box).includes(name);
// A guard reaches agents with no choice of theirs: by namespace, or by a list of agents (boxes).
const forBoxes = (policy) => Array.isArray(policy.spec.boxes);
const isGuard = (policy) => Boolean(policy.spec.namespaceSelector) || forBoxes(policy);
const reportOf = (box) => state.reports.find((r) => r.metadata.name === box.metadata.namespace + "." + box.metadata.name);
const isStale = (report) => Date.now() - new Date(report.spec.observedAt).getTime() > STALE_MS;

// What a guard reaches, in words. The operator matches the selector on the namespace name only.
function reach(policy) {
  const selector = policy.spec.namespaceSelector;
  if (forBoxes(policy)) {
    return policy.spec.boxes.length
      ? "agents: " + policy.spec.boxes.map((box) => box.namespace + "/" + box.name).join(", ")
      : "no agent: the list of agents is empty";
  }
  if (!selector) return "the Boxes that name it";
  const parts = Object.entries(selector.matchLabels || {}).map(([key, value]) =>
    key === NAMESPACE_LABEL ? "namespace " + value : key + "=" + value);
  for (const e of selector.matchExpressions || []) {
    const subject = e.key === NAMESPACE_LABEL ? "namespace" : e.key;
    if (e.operator === "In") parts.push(subject + " in " + (e.values || []).join(", "));
    else if (e.operator === "NotIn") parts.push(subject + " not in " + (e.values || []).join(", "));
    else parts.push(subject + " " + e.operator);
  }
  return parts.length ? parts.join("; ") : "every namespace";
}

function age(timestamp) {
  if (!timestamp) return "";
  const seconds = Math.max(0, (Date.now() - new Date(timestamp).getTime()) / 1000);
  if (seconds < 90) return Math.round(seconds) + "s";
  if (seconds < 5400) return Math.round(seconds / 60) + "m";
  if (seconds < 129600) return Math.round(seconds / 3600) + "h";
  return Math.round(seconds / 86400) + "d";
}

function badge(text, tone) {
  return el("span", { class: "badge " + tone }, text);
}

function condition(object, type) {
  return ((object.status || {}).conditions || []).find((c) => c.type === type);
}

function conditionBadge(object, type) {
  const found = condition(object, type);
  if (!found) return badge("Unknown", "idle");
  if (found.status === "True") return badge(found.reason || "True", "ok");
  if (found.status === "False") return badge(found.reason || "False", found.reason === "Suspended" ? "idle" : "bad");
  return badge(found.reason || "Unknown", "warn");
}

function phaseBadge(phase) {
  const tones = { Running: "ok", Pending: "warn", Degraded: "bad", Suspended: "idle" };
  return badge(phase || "Pending", tones[phase] || "warn");
}

const shortDigest = (digest) => (digest ? digest.replace("sha256:", "").slice(0, 12) : "");

function signOut(message) {
  // The Fleet pages get the token in a cookie, which a script cannot remove.
  fetch("/api/v1/session", { method: "DELETE" }).catch(() => {});
  state.token = "";
  sessionStorage.removeItem("token");
  clearInterval(state.timer);
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message || "";
  $("token").value = "";
}

async function signIn() {
  const who = await api("GET", "/whoami");
  sessionStorage.setItem("token", state.token);
  $("user").textContent = $("user").title = who.username;
  // Without the cookie the Fleet pages send the person back here, so the tabs show only with it.
  const fleet = who.fleet && await api("PUT", "/session").then(() => true, () => false);
  $("fleet-tabs").hidden = !fleet;
  $("title").textContent = document.title = fleet ? "Strands Fleet" : "Strands Box";
  $("login").hidden = true;
  $("app").hidden = false;
  await loadNamespaces();
  selectTab(state.tab);
  clearInterval(state.timer);
  state.timer = setInterval(refresh, REFRESH_MS);
}

function setNamespace(value) {
  dropDraft();
  state.all = value === ALL;
  localStorage.setItem("all-namespaces", state.all ? "1" : "0");
  if (!state.all) {
    state.namespace = value.trim() || "default";
    localStorage.setItem("namespace", state.namespace);
  }
  state.selected = null;
  showScope();
  refresh();
}

function showScope() {
  const control = $("namespace");
  if (control && control.tagName === "SELECT") {
    control.options[0].disabled = state.tab !== "boxes";
    control.value = showsAll() ? ALL : state.namespace;
  }
  $("scope-hint").textContent = showsAll() ? "The list shows the agents of all namespaces." : SCOPE_HINTS[state.tab];
}

function openBox(box) {
  const same = isSelected(box);
  if (!same && !keepsDraft()) return;
  state.namespace = box.metadata.namespace;
  localStorage.setItem("namespace", state.namespace);
  state.selected = box.metadata.name;
  renderList();
  renderDetail();
}

async function loadNamespaces() {
  let control;
  try {
    const names = (await api("GET", "/namespaces")).items;
    state.namespaces = [...names];
    if (!names.includes(state.namespace)) names.unshift(state.namespace);
    control = el("select", { id: "namespace", onchange: (e) => setNamespace(e.target.value) },
      el("option", { value: ALL }, "All namespaces"),
      names.map((name) => el("option", { value: name, selected: name === state.namespace ? "" : null }, name)));
  } catch {
    // The token cannot list namespaces: the person types the one they can use.
    control = el("input", { id: "namespace", value: state.namespace, onchange: (e) => setNamespace(e.target.value) });
  }
  $("namespace-slot").replaceChildren(control);
}

function selectTab(tab) {
  if (!keepsDraft()) return;
  if (!KINDS[tab]) tab = "boxes";
  state.tab = tab;
  history.replaceState(null, "", "#" + tab);
  state.selected = null;
  for (const button of $("tabs").children) {
    if (button.dataset.tab === tab) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  $("list-title").textContent = KINDS[tab].title;
  $("list-hint").textContent = KINDS[tab].hint || "";
  $("list-hint").hidden = !KINDS[tab].hint;
  showScope();
  $("new").textContent = "New " + KINDS[tab].one;
  $("new").hidden = tab === "reports";
  $("list-body").replaceChildren();
  refresh();
}

function boxRow(box) {
  const status = box.status || {};
  const report = reportOf(box);
  const guards = report ? report.spec.policies.filter((p) => !usesPolicy(box, p.name)).length : "";
  return [
    box.metadata.name,
    showsAll() ? box.metadata.namespace : null,
    phaseBadge(status.phase),
    ownPolicies(box).join(", ") || "none",
    String(guards),
    conditionBadge(box, "PolicyLoaded"),
    age(box.metadata.creationTimestamp),
  ];
}

function policyRow(policy) {
  const users = state.boxes.filter((box) => usesPolicy(box, policy.metadata.name)).length;
  return [
    policy.metadata.name,
    describe(policy),
    conditionBadge(policy, "Accepted"),
    String(users),
    age(policy.metadata.creationTimestamp),
  ];
}

function guardRow(policy) {
  const reached = state.boxes.filter((box) => guardReaches(policy, box) && !isExempt(policy, box)).length;
  return [
    policy.metadata.name,
    describe(policy),
    (guardNamespaces(policy) || [reach(policy)]).join(", "),
    conditionBadge(policy, "Accepted"),
    String(reached),
    age(policy.metadata.creationTimestamp),
  ];
}

function reportRow(report) {
  const spec = report.spec;
  return [
    spec.box.namespace + "/" + spec.box.name,
    shortDigest(spec.loadedDigest),
    spec.policies.map((p) => p.name).join(", ") || "unknown",
    spec.unsafe.length ? badge(spec.unsafe.join(", "), "bad") : badge("none", "ok"),
    isStale(report) ? badge(age(spec.observedAt) + " ago, stale", "bad") : age(spec.observedAt) + " ago",
  ];
}

const SCOPE_HINTS = {
  boxes: "The list shows the agents of this namespace.",
  policies: "Policies and guards are for the whole cluster. The agent counts are for this namespace.",
  reports: "Reports are for the whole cluster.",
};

const ROWS = { boxes: boxRow, policies: policyRow, reports: reportRow };

const columnClass = (name) => "col-" + name.toLowerCase().replace(/[^a-z]+/g, "-");

function fillTable(head, body, columns, items, row, open) {
  $(head).replaceChildren(el("tr", {}, columns.map((name) => el("th", { scope: "col", class: columnClass(name) }, name))));
  $(body).replaceChildren(...items.map((item) => {
    const name = item.metadata ? item.metadata.name : item.name;
    const choose = () => (open ? open(item) : select(name));
    return el("tr", {
      tabindex: "0",
      "aria-selected": isSelected(item) ? "true" : "false",
      onclick: choose,
      onkeydown: (event) => { if (event.key === "Enter") choose(); },
    }, row(item).filter((cell) => cell !== null).map((cell) => el("td", { class: "wrap" }, cell)));
  }));
}

const templateRow = (template) => [
  template.label,
  template.description,
  template.guard ? badge("Guard", "warn") : badge("Policy", "idle"),
  template.source,
];

function renderList() {
  const onPolicies = state.tab === "policies";
  const items = onPolicies ? state.policies.filter((policy) => !isGuard(policy)) : state[state.tab];
  const columns = showsAll() ? COLUMNS.boxes.toSpliced(1, 0, "Namespace") : COLUMNS[state.tab];
  fillTable("list-head", "list-body", columns, items, ROWS[state.tab], showsAll() ? openBox : undefined);
  $("list-empty").hidden = items.length > 0;
  $("list-empty").textContent = showsAll() ? "No Box exists in this cluster." : KINDS[state.tab].empty;
  $("guards").hidden = !onPolicies;
  if (onPolicies) {
    const guards = state.policies.filter(isGuard);
    fillTable("guards-head", "guards-body", COLUMNS.guards, guards, guardRow);
    $("guards-empty").hidden = guards.length > 0;
    fillTable("templates-head", "templates-body", COLUMNS.templates, POLICY_TEMPLATES, templateRow,
      (template) => { if (keepsDraft()) newPolicy(template.guard, [], template); });
  }
}

async function refresh() {
  if (!state.token || $("editor").open || $("form").open) return;
  const tab = state.tab;
  const kinds = ["boxes", "policies", "reports"];
  const all = showsAll();
  const answers = await Promise.allSettled(kinds.map((kind) =>
    api("GET", kind === "boxes" && all ? "/boxes" : pathOf(kind))));
  if (!state.token || tab !== state.tab || all !== showsAll()) return;
  kinds.forEach((kind, index) => {
    const answer = answers[index];
    state[kind] = answer.status === "fulfilled" ? answer.value.items || [] : [];
    state.errors[kind] = answer.status === "fulfilled" ? "" : answer.reason.message;
  });
  $("list-error").textContent = state.errors[tab] === "unauthorized" ? "" : state.errors[tab];
  renderList();
  await renderDetail();
}

function select(name) {
  if (name !== state.selected && !keepsDraft()) return;
  state.selected = name;
  renderList();
  renderDetail();
}

function conditionsTable(object) {
  const rows = ((object.status || {}).conditions || []).map((c) => el("tr", {},
    el("td", {}, c.type),
    el("td", {}, badge(c.status, c.status === "True" ? "ok" : c.status === "False" ? "bad" : "warn")),
    el("td", {}, c.reason),
    el("td", { class: "wrap" }, c.message),
    el("td", {}, age(c.lastTransitionTime))));
  if (!rows.length) return el("p", { class: "muted" }, "The operator has not reported a status yet.");
  return el("table", {},
    el("thead", {}, el("tr", {}, ["Condition", "Status", "Reason", "Message", "Age"].map((h) => el("th", {}, h)))),
    el("tbody", {}, rows));
}

async function act(run) {
  try {
    await run();
  } catch (error) {
    if (error.message !== "unauthorized") alert(error.message);
  }
  await refresh();
}

function actions(kind, object) {
  const name = object.metadata.name;
  const path = pathOf(kind, name);
  const buttons = [];
  if (kind === "boxes") {
    const suspended = Boolean(object.spec.suspend);
    buttons.push(el("button", {
      type: "button",
      onclick: () => act(() => api("PATCH", path, JSON.stringify({ spec: { suspend: !suspended } }))),
    }, suspended ? "Resume" : "Suspend"));
  }
  buttons.push(el("button", { type: "button", onclick: () => openEditor(kind, name) }, "Edit"));
  buttons.push(el("button", {
    type: "button",
    class: "danger",
    onclick: () => {
      if (!confirm("Delete " + KINDS[kind].one + " " + name + "?")) return;
      state.selected = null;
      act(() => api("DELETE", path));
    },
  }, "Delete"));
  return buttons;
}

const SUBTABS = { logs: "Logs", events: "Events", policy: "Policy file" };

async function boxOutput(path) {
  if (state.subtab === "logs") {
    return (await api("GET", path + "/logs?tail=200")) || "The Box has written no log line.";
  }
  if (state.subtab === "events") {
    const events = (await api("GET", path + "/events")).items;
    return events.length
      ? events.map((e) => [age(e.time).padStart(4), e.type, e.object, e.reason, e.message].join("  ")).join("\n")
      : "The cluster holds no event for this Box.";
  }
  const file = await api("GET", path + "/policy");
  return "# " + file.digest + "\n" + (file.text || "# The file is empty: the Box has no policy and no guard.");
}

function loadedPolicies(report) {
  if (!report) return el("p", { class: "muted" }, "The Box has not reported the policy it loaded.");
  const rows = report.spec.policies.map((p) => el("tr", {},
    el("td", { class: "wrap" }, p.name), el("td", {}, shortDigest(p.digest))));
  return [
    el("p", { class: isStale(report) ? "error" : "muted" },
      "The box said this " + age(report.spec.observedAt) + " ago" + (isStale(report) ? ". The report is stale." : "."),
      report.spec.unsafe.length ? " Unsafe settings: " + report.spec.unsafe.join(", ") + "." : ""),
    rows.length ? el("table", {},
      el("thead", {}, el("tr", {}, ["Policy", "Digest"].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows))
      : el("p", { class: "muted" }, "The box runs a policy file that the operator did not compose from the current policies."),
  ];
}

async function boxDetail(box) {
  const status = box.status || {};
  const name = box.metadata.name;
  const path = pathOf("boxes", name);
  const output = el("pre", {}, "");
  const subtabs = el("div", { class: "subtabs" }, Object.entries(SUBTABS).map(([tab, label]) => el("button", {
    type: "button",
    "aria-current": state.subtab === tab ? "true" : "false",
    onclick: () => { state.subtab = tab; renderDetail(); },
  }, label)));

  try {
    output.textContent = await boxOutput(path);
  } catch (error) {
    output.textContent = error.message;
  }

  const workload = status.workload ? status.workload.kind + "/" + status.workload.name : "none";
  return [
    el("div", { class: "bar" }, el("h2", {}, name), phaseBadge(status.phase), el("span", { class: "grow" }),
      actions("boxes", box)),
    el("dl", {},
      el("dt", {}, "Image"), el("dd", {}, box.spec.image),
      el("dt", {}, "Workload"), el("dd", {}, workload),
      el("dt", {}, "Wanted policy file"), el("dd", {}, shortDigest(status.desiredDigest) || "unknown"),
      el("dt", {}, "Loaded policy file"), el("dd", {}, shortDigest(status.loadedDigest) || "unknown")),
    boxPolicies(box),
    el("h3", {}, "Conditions"),
    conditionsTable(box),
    el("h3", {}, "What the box says it loaded"),
    loadedPolicies(reportOf(box)),
    subtabs,
    output,
  ];
}

async function policyDetail(policy) {
  const name = policy.metadata.name;
  const users = state.boxes.filter((box) => usesPolicy(box, name)).map((box) => box.metadata.name);
  const exempt = (policy.spec.exemptBoxes || []).map((box) => box.namespace + "/" + box.name);
  return [
    el("div", { class: "bar" }, el("h2", {}, name), conditionBadge(policy, "Accepted"), el("span", { class: "grow" }),
      actions("policies", policy)),
    el("dl", {},
      el("dt", {}, "What it does"), el("dd", {}, describe(policy)),
      el("dt", {}, "Type"),
      el("dd", {}, isGuard(policy) ? "Guard: a namespace-scoped policy that can only forbid" : "Agent policy"),
      el("dt", {}, "Reaches"), el("dd", {}, reach(policy)),
      isGuard(policy)
        ? [el("dt", {}, "Exempt Boxes"), el("dd", {}, exempt.length ? exempt.join(", ") : "none")]
        : [el("dt", {}, "Used by, in " + state.namespace), el("dd", {}, users.length ? users.join(", ") : "no Box")]),
    policyControls(policy),
    el("h3", {}, "Conditions"),
    conditionsTable(policy),
    el("h3", {}, "Policy text"),
    el("pre", {}, policy.spec.policy),
  ];
}

async function reportDetail(report) {
  const spec = report.spec;
  return [
    el("div", { class: "bar" }, el("h2", {}, spec.box.namespace + "/" + spec.box.name)),
    el("dl", {},
      el("dt", {}, "Loaded policy file"), el("dd", { class: "wrap" }, spec.loadedDigest || "unknown"),
      el("dt", {}, "Checked settings"), el("dd", {}, spec.checked.join(", ")),
      el("dt", {}, "Unsafe settings"), el("dd", {}, spec.unsafe.length ? spec.unsafe.join(", ") : "none")),
    el("h3", {}, "Policies the box loaded"),
    loadedPolicies(report),
  ];
}

const DETAILS = { boxes: boxDetail, policies: policyDetail, reports: reportDetail };

async function renderDetail() {
  const name = state.selected;
  const tab = state.tab;
  const namespace = state.namespace;
  const object = name && state[tab].find(isSelected);
  if (!object) {
    $("detail").hidden = true;
    return;
  }
  const content = await DETAILS[tab](object);
  if (state.selected !== name || state.tab !== tab || state.namespace !== namespace) return;
  // A redraw would take away the box that a person types in or the list that is open.
  const active = document.activeElement;
  if (!$("detail").hidden && active && $("detail").contains(active) &&
      ["INPUT", "SELECT", "TEXTAREA"].includes(active.tagName) && active.type !== "checkbox" &&
      $("detail").dataset.shows === tab + "/" + namespace + "/" + name) return;
  $("detail").dataset.shows = tab + "/" + namespace + "/" + name;
  const before = $("detail").querySelector("pre");
  const scroll = before ? before.scrollTop : 0;
  $("detail").replaceChildren(...content.flat(Infinity).filter(Boolean));
  $("detail").hidden = false;
  const after = $("detail").querySelector("pre");
  if (after) after.scrollTop = scroll;
}

let editing = null;

async function openEditor(kind, name) {
  editing = { kind, name };
  $("editor-error").textContent = "";
  $("editor-title").textContent = (name ? "Edit " : "New ") + KINDS[kind].one + (name ? " " + name : "");
  try {
    $("editor-text").value = name
      ? await api("GET", pathOf(kind, name) + "?format=yaml")
      : TEMPLATES[kind];
  } catch (error) {
    if (error.message !== "unauthorized") alert(error.message);
    return;
  }
  $("editor").showModal();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  state.token = $("token").value.trim();
  $("login-error").textContent = "";
  try {
    await signIn();
  } catch (error) {
    if (error.message !== "unauthorized") $("login-error").textContent = error.message;
  }
});

$("logout").addEventListener("click", () => signOut(""));

for (const button of $("tabs").children) {
  button.addEventListener("click", () => selectTab(button.dataset.tab));
}

$("new").addEventListener("click", () => {
  if (keepsDraft()) (state.tab === "boxes" ? newBox : () => newPolicy(false))();
});
$("new-guard").addEventListener("click", () => {
  if (keepsDraft()) newPolicy(true, []);
});
$("editor-cancel").addEventListener("click", () => $("editor").close());

$("editor-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const { kind, name } = editing;
  const path = pathOf(kind, name);
  try {
    const saved = await api(name ? "PUT" : "POST", path, $("editor-text").value, "application/yaml");
    $("editor").close();
    state.selected = saved.metadata.name;
    await refresh();
  } catch (error) {
    if (error.message !== "unauthorized") $("editor-error").textContent = error.message;
  }
});

if (state.token) {
  signIn().catch((error) => signOut(error.message === "unauthorized" ? "" : error.message));
} else {
  $("login").hidden = false;
}
