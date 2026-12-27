"use strict";

// The forms and click actions of the console. YAML stays for what a form does not cover.
// This file only declares: app.js holds the state and starts the page.

const API_VERSION = "strands.example.com/v1alpha1";
const FLEET_REVISION = "strands-fleet/revision";
const DESCRIPTION = "strands.example.com/description";
const NAME_PATTERN = "[a-z0-9]([-a-z0-9]*[a-z0-9])?";
const HOST = /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$/;

const START_RULES = `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };
`;

const START_SCRIPT = ["wh" + "ile true; do", '  echo "hello from the sandbox"', "  /usr/bin/sleep 30", "done", ""].join("\n");

const lines = (text) => text.split(/[\n,]+/).map((line) => line.trim()).filter(Boolean);
const slug = (host) => host.replace(/[^a-z0-9]/g, "_");

// The rules that the console writes for a site. A rule of another shape stays as text and is not touched.
function allowRules(host) {
  const rule = (id, action) => `@id("ui_allow_${id}")
@description("The console allowed ${host}.")
permit (principal, action == Box::Action::"${action}", resource)
when { context.input.host == "${host}" };`;
  // Box refuses one rule that reads the input of two action families.
  return [rule(slug(host), "net:connect"), rule(slug(host) + "_requests", "http:request")];
}

function blockRule(host) {
  return `@id("ui_block_${slug(host)}")
@description("The console blocked ${host}.")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "${host}" || context.input.host like "*.${host}" };`;
}

const SITE_RULE = /@id\("ui_(allow|block)_[a-z0-9_]+"\)\n@description\("[^"\n]*"\)\n(?:permit|forbid) \([^;]*?context\.input\.host == "([^"]+)"[^;]*;\n?/g;

function sitesOf(text) {
  const sites = { allowed: [], blocked: [], other: "" };
  sites.other = (text || "").replace(SITE_RULE, (_, kind, host) => {
    const list = kind === "allow" ? sites.allowed : sites.blocked;
    if (!list.includes(host)) list.push(host);
    return "";
  }).replace(/\n{3,}/g, "\n\n").trim();
  return sites;
}

function policyText({ other, allowed, blocked }) {
  const parts = [other.trim(), ...allowed.flatMap(allowRules), ...blocked.map(blockRule)].filter(Boolean);
  return parts.length ? parts.join("\n\n") + "\n" : "";
}

function checkedHosts(hosts) {
  for (const host of hosts) {
    if (!HOST.test(host)) throw new Error(`"${host}" is not a site name. Write a name such as example.com.`);
  }
  return hosts;
}

const RULE = /((?:@\w+\("[^"]*"\)\s*)*)(permit|forbid)\s*\(([^;]*);/g;

const some = (items, limit = 3) => (items.length > limit
  ? items.slice(0, limit).join(", ") + " and " + (items.length - limit) + " more"
  : items.join(", "));

// summary says in plain words what the rules do, for a policy whose author wrote no description.
function summary(text) {
  const reached = new Set();
  const blocked = new Set();
  const notes = new Set();
  const only = new Set();
  let anySite = false;
  let commands = false;
  let otherForbids = 0;
  for (const [, marks, effect, body] of (text || "").matchAll(RULE)) {
    const hosts = [...body.matchAll(/host == "([^"]+)"/g)].map((match) => match[1]);
    const conditional = /\b(when|unless)\s*\{/.test(body);
    if (effect === "permit") {
      if (!conditional && body.includes('"shell:exec"')) commands = true;
      if (/"(net:connect|http:request)"/.test(body)) {
        if (conditional) hosts.forEach((host) => reached.add(host));
        else anySite = true;
      }
      continue;
    }
    const note = (marks.match(/@description\("([^"]*)"\)/) || [])[1];
    if (marks.includes('@id("ui_block_')) hosts.forEach((host) => blocked.add(host));
    else if (hosts.length && /\bunless\s*\{/.test(body)) hosts.forEach((host) => only.add(host));
    else if (note) notes.add(note);
    else otherForbids += 1;
  }
  const parts = [];
  if (commands && anySite) parts.push("Lets agents run commands and reach any site.");
  else if (commands) parts.push("Lets agents run commands.");
  else if (anySite) parts.push("Lets agents reach any site.");
  if (!anySite && reached.size) parts.push("Lets agents reach " + some([...reached]) + ".");
  if (blocked.size) parts.push("Blocks " + some([...blocked]) + ".");
  if (only.size) parts.push("Forbids every site but " + some([...only]) + ".");
  parts.push(...[...notes].slice(0, 2));
  if (otherForbids) parts.push(otherForbids + (otherForbids === 1 ? " more rule forbids." : " more rules forbid."));
  return parts.join(" ") || "The policy text has no rule that the console can describe.";
}

const ruleIds = (text) => [...(text || "").matchAll(/@id\("([^"]+)"\)/g)].map((match) => match[1]);

const ownDescription = (policy) => ((policy.metadata.annotations || {})[DESCRIPTION] || "").trim();
const describe = (policy) => ownDescription(policy) || summary(policy.spec.policy);

const fleetOwns = (policy) => Boolean(((policy.metadata.annotations || {})[FLEET_REVISION]));

// The namespaces of a guard, when its selector is the one shape that the forms write. Null for another shape.
function guardNamespaces(policy) {
  const selector = policy.spec.namespaceSelector;
  if (!selector) return null;
  const labels = Object.entries(selector.matchLabels || {});
  const expressions = selector.matchExpressions || [];
  if (labels.length === 1 && !expressions.length && labels[0][0] === NAMESPACE_LABEL) return [labels[0][1]];
  if (!labels.length && expressions.length === 1 && expressions[0].key === NAMESPACE_LABEL &&
      expressions[0].operator === "In") {
    return [...(expressions[0].values || [])];
  }
  return null;
}

const selectorFor = (namespaces) => ({
  matchLabels: null,
  matchExpressions: [{ key: NAMESPACE_LABEL, operator: "In", values: namespaces }],
});

const isExempt = (policy, box) => (policy.spec.exemptBoxes || []).some((exempt) =>
  exempt.namespace === box.metadata.namespace && exempt.name === box.metadata.name);

// Whether a guard selects a namespace, for the selectors that the operator accepts.
function guardSelects(policy, namespace) {
  const selector = policy.spec.namespaceSelector;
  if (!selector) return false;
  const label = (selector.matchLabels || {})[NAMESPACE_LABEL];
  if (label !== undefined && label !== namespace) return false;
  return (selector.matchExpressions || []).every((e) => {
    if (e.key !== NAMESPACE_LABEL) return false;
    if (e.operator === "In") return (e.values || []).includes(namespace);
    if (e.operator === "NotIn") return !(e.values || []).includes(namespace);
    return e.operator === "Exists";
  });
}

const patch = (kind, name, change) => api("PATCH", pathOf(kind, name), JSON.stringify(change));

function field(label, control, hint) {
  return el("label", { class: "field" }, el("span", {}, label), control, hint && el("small", { class: "hint" }, hint));
}

function checkbox(label, checked, onchange, hint) {
  const input = el("input", { type: "checkbox", checked: checked ? "" : null, onchange });
  return el("label", { class: "check" }, input, el("span", {}, label), hint && el("small", { class: "hint" }, hint));
}

function policySelect(current, onchange) {
  const names = state.policies.filter((policy) => !isGuard(policy)).map((policy) => policy.metadata.name);
  if (current && !names.includes(current)) names.push(current);
  return el("select", { onchange },
    el("option", { value: "", selected: current ? null : "" }, "No policy"),
    names.map((name) => el("option", { value: name, selected: name === current ? "" : null }, name)));
}

// openForm shows a dialog with fields. save returns the saved object, which the page then selects.
function openForm(title, body, save, yamlKind) {
  const error = el("p", { class: "error", role: "alert" });
  const form = el("form", {
    method: "dialog",
    onsubmit: async (event) => {
      event.preventDefault();
      error.textContent = "";
      try {
        const saved = await save();
        $("form").close();
        if (saved && saved.metadata) state.selected = saved.metadata.name;
        await refresh();
      } catch (problem) {
        if (problem.message !== "unauthorized") error.textContent = problem.message;
      }
    },
  },
  el("h2", {}, title), body, error,
  el("div", { class: "bar" },
    yamlKind && el("button", {
      type: "button",
      onclick: () => { $("form").close(); openEditor(yamlKind, null); },
    }, "Write YAML instead"),
    el("span", { class: "grow" }),
    el("button", { type: "button", onclick: () => $("form").close() }, "Cancel"),
    el("button", { type: "submit", class: "primary" }, "Save")));
  $("form").replaceChildren(form);
  $("form").showModal();
}

function newBox() {
  const name = el("input", { required: "", placeholder: "my-agent", pattern: NAME_PATTERN, maxlength: "52" });
  const image = el("input", { required: "", value: "amazonlinux:2023" });
  const policy = policySelect("");
  const script = el("textarea", { rows: "7", spellcheck: "false", required: "" }, START_SCRIPT);
  const programs = el("textarea", { rows: "3", spellcheck: "false" }, "/usr/bin/sleep\n/usr/bin/coreutils\n");
  const memory = el("input", { value: "512Mi" });
  const keep = el("input", { type: "checkbox" });
  openForm("New Box in " + state.namespace, [
    field("Name", name),
    field("Image", image, "The agent's own image. It needs glibc 2.34 or newer, and no Box binary."),
    field("Policy", policy, "What the agent may do. Without a policy, the agent may do nothing."),
    field("Script", script, "The agent's program. It runs with /usr/bin/bash."),
    field("Programs the script can run", programs, "One full path on each line."),
    field("Memory limit", memory),
    el("label", { class: "check" }, keep, el("span", {}, "Keep the agent's files when the pod restarts")),
  ], () => {
    const spec = {
      image: image.value.trim(),
      command: ["/usr/bin/bash", "--noprofile", "--norc", "-c", script.value],
      filesystem: { exec: lines(programs.value) },
    };
    if (policy.value) spec.policyRef = { name: policy.value };
    if (!keep.checked) spec.state = { ephemeral: true };
    if (memory.value.trim()) spec.resources = { limits: { memory: memory.value.trim() } };
    return api("POST", pathOf("boxes"), JSON.stringify({
      apiVersion: API_VERSION, kind: "Box", metadata: { name: name.value.trim() }, spec,
    }));
  }, "boxes");
}

// newPolicy opens the policy form. A guard starts with the given namespaces selected.
function newPolicy(asGuard, namespaces, template) {
  const name = el("input", {
    required: "", placeholder: asGuard ? "my-guard" : "my-policy", pattern: NAME_PATTERN, value: template ? template.name : null,
  });
  const type = el("select", {},
    el("option", { value: "own", selected: asGuard ? null : "" }, "Agent policy: for the agents that you choose"),
    el("option", { value: "guard", selected: asGuard ? "" : null }, "Guard: for every agent of a namespace, and it can only forbid"));
  const known = state.namespaces.length ? state.namespaces : [state.namespace];
  const chosen = new Set(namespaces || []);
  const spaces = el("div", { class: "checks" }, known.map((namespace) => checkbox(namespace, chosen.has(namespace),
    (event) => (event.target.checked ? chosen.add(namespace) : chosen.delete(namespace)))));
  const users = new Set();
  const agents = el("div", { class: "checks" }, state.boxes.length
    ? state.boxes.map((box) => checkbox(box.metadata.name, false,
      (event) => (event.target.checked ? users.add(box.metadata.name) : users.delete(box.metadata.name)),
      ownPolicy(box) ? "now: " + ownPolicy(box) : "now: no policy"))
    : el("p", { class: "muted" }, "No Box exists in " + state.namespace + "."));
  const allowed = el("textarea", { rows: "3", spellcheck: "false", placeholder: "pypi.org" });
  const blocked = el("textarea", { rows: "3", spellcheck: "false", placeholder: "example.com" });
  const other = el("textarea", { rows: "7", spellcheck: "false" }, template ? template.rules : asGuard ? "" : START_RULES);
  const about = el("input", {
    maxlength: "200", placeholder: "Agents can read from GitHub only", value: template ? template.description : null,
  });

  const forGuard = field("Namespaces", spaces, "The guard reaches every agent of these namespaces.");
  const forOwn = [
    field("Agents in " + state.namespace + " that get this policy", agents,
      "An agent has one policy, so this one replaces the policy the agent has now."),
    field("Sites the agents can reach", allowed, "One site on each line. Only the exact name is allowed."),
  ];
  const show = () => {
    const guard = type.value === "guard";
    forGuard.hidden = !guard;
    for (const part of forOwn) part.hidden = guard;
    // The starting rules permit, and the operator refuses a guard that permits.
    if (guard && other.value === START_RULES) other.value = "";
    if (!guard && !other.value.trim()) other.value = START_RULES;
  };
  type.addEventListener("change", show);
  show();

  openForm(template ? "New from the template " + template.label : "New policy", [
    field("Name", name),
    field("Type", type),
    field("Description", about, "One short sentence on what the policy does. Empty: the console writes one from the rules."),
    forGuard,
    forOwn,
    field("Sites to block", blocked, "One site on each line. The block also covers the subdomains."),
    field("Other rules", other, "Dogwood text. Leave it as it is when you do not know the language. A guard cannot hold a permit rule."),
  ], async () => {
    const guard = type.value === "guard";
    const spec = {
      policy: policyText({
        other: other.value,
        allowed: guard ? [] : checkedHosts(lines(allowed.value)),
        blocked: checkedHosts(lines(blocked.value)),
      }),
    };
    if (!spec.policy) throw new Error("The policy has no rule. Add a site or a rule.");
    const ids = ruleIds(spec.policy);
    for (const existing of state.policies) {
      if (!guard && !isGuard(existing)) continue;
      const shared = ruleIds(existing.spec.policy).find((id) => ids.includes(id));
      if (shared) {
        throw new Error(`The rule id "${shared}" is also in ${existing.metadata.name}. An agent that gets the two rules `
          + "does not start. Change the id in Other rules.");
      }
    }
    if (guard) {
      if (!chosen.size) throw new Error("Select one namespace or more for the guard.");
      const selector = selectorFor([...chosen]);
      delete selector.matchLabels;
      spec.namespaceSelector = selector;
    }
    const saved = await api("POST", pathOf("policies"), JSON.stringify({
      apiVersion: API_VERSION,
      kind: "BoxPolicy",
      metadata: {
        name: name.value.trim(),
        ...(about.value.trim() ? { annotations: { [DESCRIPTION]: about.value.trim() } } : {}),
      },
      spec,
    }));
    if (!guard) {
      for (const box of users) await patch("boxes", box, { spec: { policyRef: { name: saved.metadata.name } } });
    }
    return saved;
  }, "policies");
}

// A change on a detail page waits here until the person selects Save: a click alone changes no agent.
let draft = { key: "", changes: {} };

function draftOf(key) {
  if (draft.key !== key) draft = { key, changes: {} };
  return draft.changes;
}

const hasDraft = () => Object.keys(draft.changes).length > 0;

function dropDraft() {
  draft = { key: "", changes: {} };
}

// keepsDraft asks before a move away from changes that are not saved. False means: stay.
function keepsDraft() {
  if (!hasDraft()) return true;
  if (!confirm("You have changes that are not saved. Discard them?")) return false;
  dropDraft();
  return true;
}

// stage records one change, or removes it when the value is again what the cluster holds.
function stage(changes, name, value, same) {
  if (same) delete changes[name];
  else changes[name] = value;
  renderDetail();
}

// stageIn does the same for one entry of a map of changes, such as one agent of a checklist.
function stageIn(changes, name, entry, value, same) {
  const map = { ...(changes[name] || {}) };
  if (same) delete map[entry];
  else map[entry] = value;
  stage(changes, name, map, Object.keys(map).length === 0);
}

const sameList = (a, b) => a.length === b.length && a.every((item) => b.includes(item));

function saveBar(save) {
  if (!hasDraft()) return null;
  return el("div", { class: "savebar" },
    el("span", {}, "These changes are not applied yet."),
    el("span", { class: "grow" }),
    el("button", { type: "button", onclick: () => { dropDraft(); renderDetail(); } }, "Discard"),
    el("button", {
      type: "button",
      class: "primary",
      onclick: async () => {
        try {
          await save();
          dropDraft();
        } catch (problem) {
          if (problem.message !== "unauthorized") alert(problem.message);
        }
        await refresh();
      },
    }, "Save changes"));
}

// siteList shows sites as removable items with a box to add one. change gets the new list.
function siteList(title, hosts, change, empty) {
  const input = el("input", { placeholder: "example.com", "aria-label": "Site to add to: " + title });
  const add = () => {
    const host = input.value.trim().toLowerCase();
    if (!host || hosts.includes(host)) return;
    try {
      checkedHosts([host]);
    } catch (problem) {
      alert(problem.message);
      return;
    }
    // The page does not redraw under a box that a person types in.
    input.blur();
    change([host, ...hosts]);
  };
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); add(); }
  });
  return [
    el("h3", {}, title),
    hosts.length
      ? el("div", { class: "chips" }, hosts.map((host) => el("span", { class: "chip" }, host,
        el("button", {
          type: "button",
          title: "Remove " + host,
          "aria-label": "Remove " + host,
          onclick: () => change(hosts.filter((kept) => kept !== host)),
        }, "\u00d7"))))
      : el("p", { class: "muted" }, empty),
    el("div", { class: "bar" }, input, el("button", { type: "button", onclick: add }, "Add")),
  ];
}

function exemptWith(exemptBoxes, box, exempt) {
  const others = (exemptBoxes || []).filter((kept) =>
    !(kept.namespace === box.metadata.namespace && kept.name === box.metadata.name));
  return exempt ? [...others, { namespace: box.metadata.namespace, name: box.metadata.name }] : others;
}

// The controls of a policy: its sites, and the agents or the namespaces that get it.
function policyControls(policy) {
  const name = policy.metadata.name;
  if (fleetOwns(policy)) {
    return el("p", { class: "note" }, "Strands Fleet writes this policy, so a change here does not stay. Block or allow a site in the ",
      el("a", { href: "/fleet/?tab=policy" }, "Policy tab"), ".");
  }
  const changes = draftOf("policies/" + name);
  const stored = sitesOf(policy.spec.policy);
  const allowed = changes.allowed || stored.allowed;
  const blocked = changes.blocked || stored.blocked;
  const written = ownDescription(policy);
  const parts = [
    field("Description", el("input", {
      maxlength: "200",
      value: "description" in changes ? changes.description : written,
      placeholder: summary(policy.spec.policy),
      onchange: (event) => stage(changes, "description", event.target.value.trim(), event.target.value.trim() === written),
    }), "One short sentence on what the policy does. Empty: the console writes one from the rules."),
  ];

  if (!isGuard(policy)) {
    const users = changes.users || {};
    parts.push(el("h3", {}, "Agents in " + state.namespace + " that use this policy"));
    parts.push(state.boxes.length
      ? el("div", { class: "checks" }, state.boxes.map((box) => {
        const uses = ownPolicy(box) === name;
        const wanted = box.metadata.name in users ? users[box.metadata.name] : uses;
        return checkbox(box.metadata.name, wanted,
          (event) => stageIn(changes, "users", box.metadata.name, event.target.checked, event.target.checked === uses),
          uses || !ownPolicy(box) ? "" : "now: " + ownPolicy(box));
      }))
      : el("p", { class: "muted" }, "No Box exists in " + state.namespace + "."));
    parts.push(siteList("Sites the agents can reach", allowed,
      (next) => stage(changes, "allowed", next, sameList(next, stored.allowed)),
      "The console added no site. See the policy text for other rules."));
  } else {
    const selected = guardNamespaces(policy);
    parts.push(el("h3", {}, "Namespaces that this guard reaches"));
    if (selected) {
      const wanted = changes.namespaces || selected;
      const known = [...new Set([...state.namespaces, ...selected, state.namespace])];
      parts.push(el("div", { class: "checks" }, known.map((namespace) => checkbox(namespace, wanted.includes(namespace),
        (event) => {
          const next = event.target.checked ? [...wanted, namespace] : wanted.filter((kept) => kept !== namespace);
          if (!next.length) {
            event.target.checked = true;
            alert("A guard needs one namespace or more. Delete the guard to remove it.");
            return;
          }
          stage(changes, "namespaces", next, sameList(next, selected));
        }))));
    } else {
      parts.push(el("p", { class: "muted" }, reach(policy) + ". Use Edit to change this selector."));
    }
    const exempt = changes.exempt || {};
    const inReach = state.boxes.filter((box) => guardSelects(policy, box.metadata.namespace));
    parts.push(el("h3", {}, "Agents in " + state.namespace + " that this guard skips"));
    parts.push(inReach.length
      ? el("div", { class: "checks" }, inReach.map((box) => {
        const skips = isExempt(policy, box);
        const wanted = box.metadata.name in exempt ? exempt[box.metadata.name] : skips;
        return checkbox(box.metadata.name, wanted,
          (event) => stageIn(changes, "exempt", box.metadata.name, event.target.checked, event.target.checked === skips));
      }))
      : el("p", { class: "muted" }, "The guard reaches no Box in " + state.namespace + "."));
  }
  parts.push(siteList("Blocked sites", blocked,
    (next) => stage(changes, "blocked", next, sameList(next, stored.blocked)), "The console blocked no site."));

  parts.push(saveBar(async () => {
    const spec = {};
    if (changes.allowed || changes.blocked) spec.policy = policyText({ other: stored.other, allowed, blocked });
    if (changes.namespaces) spec.namespaceSelector = selectorFor(changes.namespaces);
    if (changes.exempt) {
      spec.exemptBoxes = Object.entries(changes.exempt).reduce((list, [boxName, skip]) =>
        exemptWith(list, { metadata: { namespace: state.namespace, name: boxName } }, skip), policy.spec.exemptBoxes);
    }
    const change = Object.keys(spec).length ? { spec } : {};
    if ("description" in changes) change.metadata = { annotations: { [DESCRIPTION]: changes.description || null } };
    if (Object.keys(change).length) await patch("policies", name, change);
    for (const [boxName, uses] of Object.entries(changes.users || {})) {
      await patch("boxes", boxName, { spec: { policyRef: uses ? { name } : null } });
    }
  }));
  return parts;
}

// Every policy that reaches a Box: its own policy, which a list changes, and the guards of its namespace.
function boxPolicies(box) {
  const name = box.metadata.name;
  const namespace = box.metadata.namespace;
  const changes = draftOf("boxes/" + name);
  const stored = ownPolicy(box);
  const own = "own" in changes ? changes.own : stored;
  const skip = changes.skip || {};
  const added = changes.guards || [];
  const loaded = new Set(((reportOf(box) || { spec: { policies: [] } }).spec.policies).map((policy) => policy.name));
  const loadState = (policyName) => (loaded.has(policyName) ? badge("Loaded", "ok") : badge("Not loaded yet", "warn"));
  const notSaved = () => badge("Not saved", "warn");
  const missing = own && !state.policies.some((policy) => policy.metadata.name === own);
  const guards = state.policies.filter((policy) => isGuard(policy) && guardSelects(policy, namespace));
  const addable = state.policies.filter((policy) => isGuard(policy) && !fleetOwns(policy) &&
    guardNamespaces(policy) && !guardSelects(policy, namespace) && !added.includes(policy.metadata.name));

  const rows = [el("tr", {},
    el("td", {}, policySelect(own, (event) => {
      // The page does not redraw under a list that has the focus.
      event.target.blur();
      stage(changes, "own", event.target.value, event.target.value === stored);
    })),
    el("td", {}, "Own policy"),
    el("td", {}, "own" in changes ? notSaved()
      : !own ? badge("None", "bad") : missing ? badge("Does not exist", "bad") : loadState(own)),
    el("td", {}))];
  for (const guard of guards) {
    const guardName = guard.metadata.name;
    const skips = isExempt(guard, box);
    const wanted = guardName in skip ? skip[guardName] : skips;
    rows.push(el("tr", {},
      el("td", { class: "wrap" }, guardName),
      el("td", {}, "Guard of the namespace"),
      el("td", {}, guardName in skip ? notSaved() : skips ? badge("Skips this agent", "idle") : loadState(guardName)),
      el("td", {}, fleetOwns(guard) ? "" : el("button", {
        type: "button",
        onclick: () => stageIn(changes, "skip", guardName, !wanted, !wanted === skips),
      }, wanted ? "Apply to this agent" : "Skip this agent"))));
  }
  for (const guardName of added) {
    rows.push(el("tr", {},
      el("td", { class: "wrap" }, guardName),
      el("td", {}, "Guard, for every agent of " + namespace),
      el("td", {}, notSaved()),
      el("td", {}, el("button", {
        type: "button",
        onclick: () => {
          const next = added.filter((kept) => kept !== guardName);
          stage(changes, "guards", next, next.length === 0);
        },
      }, "Remove"))));
  }

  const pick = el("select", { "aria-label": "Guard to add to the namespace" },
    el("option", { value: "" }, "Add a guard that exists\u2026"),
    addable.map((guard) => el("option", { value: guard.metadata.name }, guard.metadata.name)));
  pick.addEventListener("change", () => {
    if (!pick.value) return;
    pick.blur();
    stage(changes, "guards", [...added, pick.value], false);
  });

  return [
    el("h3", {}, "Policies on this agent"),
    !own && el("p", { class: "note" }, "The agent has no policy of its own, so it may do nothing. Select one below."),
    missing && el("p", { class: "note" }, `The policy ${own} does not exist, so the agent runs with the guards only. ` +
      "Select a policy that exists, or create one with this name."),
    el("table", {},
      el("thead", {}, el("tr", {}, ["Policy", "Type", "State", ""].map((head) => el("th", {}, head)))),
      el("tbody", {}, rows)),
    el("p", { class: "hint" }, "An agent has one policy of its own. To add rules, add a guard: it reaches every agent of the namespace, and it can only forbid."),
    el("div", { class: "bar" },
      addable.length ? pick : null,
      el("button", { type: "button", onclick: () => { if (keepsDraft()) newPolicy(true, [namespace]); } }, "New guard for " + namespace)),
    saveBar(async () => {
      if (added.length && !confirm(`The guard ${added.join(", ")} will reach every agent of the namespace ${namespace}, not only ${name}. Continue?`)) {
        throw new Error("Nothing was saved.");
      }
      if ("own" in changes) await patch("boxes", name, { spec: { policyRef: own ? { name: own } : null } });
      for (const [guardName, wanted] of Object.entries(skip)) {
        const guard = state.policies.find((policy) => policy.metadata.name === guardName);
        if (guard) await patch("policies", guardName, { spec: { exemptBoxes: exemptWith(guard.spec.exemptBoxes, box, wanted) } });
      }
      for (const guardName of added) {
        const guard = state.policies.find((policy) => policy.metadata.name === guardName);
        if (guard) await patch("policies", guardName, { spec: { namespaceSelector: selectorFor([...guardNamespaces(guard), namespace]) } });
      }
    }),
  ];
}
