# Box operator architecture

This document is the source of truth for the design of the Strands Box Kubernetes operator.
It records what the operator does, why, and what is left out of this version.

The operator runs [Strands Box](https://github.com/strands-agents/box) agents on Kubernetes. It
gives each agent one policy file, changes that file while the agent runs, and reports the policy
that each running box says it loaded. It is agent-agnostic: any image that holds an agent program
can run in a Box. A policy manager, such as a security product, is a consumer of the API below and
is not part of this project.

- [The contract](#the-contract)
- [API](#api)
- [How a policy reaches an agent](#how-a-policy-reaches-an-agent)
- [The Box pod](#the-box-pod)
- [The report](#the-report)
- [Controllers and ownership](#controllers-and-ownership)
- [The gateway](#the-gateway)
- [Security boundaries](#security-boundaries)
- [Cluster requirements](#cluster-requirements)
- [Not in this version](#not-in-this-version)
- [Validated configuration](#validated-configuration)

## The contract

A policy manager and the operator never call each other. They meet in three kinds of the group
`strands.example.com`, version `v1alpha1`:

| Kind | Scope | Written by | Read by |
| --- | --- | --- | --- |
| `Box` | Namespace | The team that owns the agent | The operator, the policy manager |
| `BoxPolicy` | Cluster | The agent's team, a security team or the policy manager | The operator |
| `BoxReport` | Cluster | Only the operator | The policy manager |

Rules that follow from it:

- A policy manager learns nothing from a `Box` status or annotation. What it must know is in the
  `Box` spec, labels and name, and in the `BoxReport`.
- The operator never changes a `BoxPolicy`: no default, no dropped field, no label, no annotation,
  no finalizer. It writes the `status` subresource only. The schema keeps unknown `spec` fields.
- A `BoxReport` says what the running box recorded, never what the operator wrote.

## API

### Box

```yaml
apiVersion: strands.example.com/v1alpha1
kind: Box
metadata:
  name: agent-a
  namespace: agents
spec:
  image: amazonlinux:2023            # the agent image; it holds no Box binary
  command: [/usr/bin/agent, --serve] # the agent's command
  policyRef:
    name: agent-web                  # optional: the agent's own BoxPolicy
  env: [{name: LANG, value: C.UTF-8}]
  filesystem:                        # grants on the image, beside the workspace
    read: [/usr/lib/agent]
    exec: [/usr/bin/curl]
  state: {ephemeral: true}           # the box's own state: a volume claim by default
  workspace: {size: 5Gi}             # optional claim; an emptyDir when absent
  suspend: false
```

`status` holds the phase, the workload reference, the digest of the wanted policy file, the digest
the box loaded, and three conditions:

| Condition | Meaning |
| --- | --- |
| `Ready` | The pod is ready and the box runs under the policy file the operator wrote. |
| `PolicyLoaded` | `True`: the box loaded the wanted file. `False`, reason `Refused`: the box refused it and keeps the earlier one. `Unknown`: the box has not answered or still loads. |
| `SandboxSettingsPreserved` | `False` when admission removed a pod setting that Box needs. |

### BoxPolicy

```yaml
apiVersion: strands.example.com/v1alpha1
kind: BoxPolicy
metadata:
  name: egress-guard
spec:
  policy: |                          # Dogwood text, kept byte for byte
    forbid (principal, action == Box::Action::"net:connect", resource)
    unless { context.input.host == "pypi.org" && context.input.port == 443 };
  namespaceSelector:                 # present: the policy is a guard
    matchExpressions:
      - {key: kubernetes.io/metadata.name, operator: In, values: [agents]}
  exemptBoxes:                       # optional: Boxes the guard leaves out
    - {namespace: agents, name: break-glass}
```

- A policy with no `namespaceSelector` is an agent's own policy. A Box names it in `policyRef`.
- A policy with a `namespaceSelector` is a **guard**. It reaches every agent of the namespaces it
  selects: an agent with another policy, with no policy, or with a `policyRef` to a policy that
  does not exist. An empty selector selects every namespace.
- A guard can only forbid. The operator leaves out a guard that holds a `permit` rule and says so
  in its status: `Accepted=False`, reason `GuardPermits`.
- The operator matches a selector on the `kubernetes.io/metadata.name` label only, which every
  namespace has. A selector on another label gets `Accepted=False`, reason `BadSelector`, and the
  guard is not used. The operator therefore needs no read access to namespaces.

### BoxReport

```yaml
apiVersion: strands.example.com/v1alpha1
kind: BoxReport
metadata:
  name: agents.agent-a               # <namespace>.<box>
spec:
  box: {namespace: agents, name: agent-a}
  loadedDigest: sha256:...           # the whole policy file, as the box recorded it
  policies:                          # SHA-256 of spec.policy of each part of that file
    - {name: agent-web, digest: sha256:...}
    - {name: egress-guard, digest: sha256:...}
  observedAt: "2026-12-27T09:47:18Z"
  checked: [contain-egress-off, log-only, backend-reroute]
  unsafe: []
```

## How a policy reaches an agent

1. **Compose.** The policy file of a Box is its own policy, then each guard of its namespace in
   the order of their names. Two parts are joined with one line break. No text is changed.
2. **Write.** The file goes into one ConfigMap for each Box, beside `box.toml`. The ConfigMap
   exists before the workload, so a new agent never starts without its complete policy file.
3. **Sync.** The operator then changes the `strands.example.com/policy-digest` annotation of the
   pod. The kubelet syncs a mounted ConfigMap when a pod changes, so the new file is in the pod in
   about a second and not after the kubelet's next period.
4. **Reload.** The launcher in the pod compares the mounted file with the file the box runs on,
   once a second. On a change it writes the new text beside the old one and calls
   `strands_box::reload`. The agent process does not restart.
5. **Refusal.** When Box refuses the new text, the old policy stays active. The launcher restores
   the old file and does not try the same text again. The Box gets `PolicyLoaded=False`, reason
   `Refused`, with Box's own message, and the report keeps the old digest.
6. **Report.** The operator reads the box's records and writes the `BoxReport`.

A new, changed or deleted guard follows the same path for every Box it reaches. Each Box is
reconciled on its own, with four workers, so one Box that fails or waits does not hold up the
others.

Measured on the validated configuration: the time from `kubectl apply` of a guard to the box's
`policy_installed` record was 0.9 to 1.5 seconds, and the agent's next request was refused.

Only a change of `box.toml` (the command, the environment, the grants) or of the runtime image
changes the pod template, and so restarts the agent.

## The Box pod

The agent image holds no Box binary. An init container copies the launcher and the Box helpers
from the runtime image into a shared volume.

| Path | Content |
| --- | --- |
| `/opt/box` | `box-launcher`, `strands-box-contain-trampoline`, `strands-box-sock-alias`, `boxlet`: all from one Box build |
| `/etc/box` | The ConfigMap, mounted as a folder: `box.toml`, `policy.dw` |
| `/var/lib/box` | The state volume. Box creates `state` in it; the launcher keeps its copies in `config` |
| `/workspace` | The agent's workspace |
| `/home/box` | The home of the user that runs the box |

- **The launcher** links the Box library. It copies `box.toml` and `policy.dw` to
  `/var/lib/box/config` and starts Box on the copies, because the kubelet replaces a mounted file
  on every change. It serves `/healthz`, `/ready`, `/records` and `/refused` (the policy text that Box refused
  last) on port 8686.
- **`box.toml`** is written whole by the operator with a TOML library. It holds the name, the box
  directory, the policy source with `enforcement = "enforce"`, and the `[agent]` table. A Box spec
  has no way to add a telemetry target, a secret source, a backend or a limit. A grant that
  reaches `/opt/box`, `/etc/box` or `/var/lib/box` is refused with `Ready=False`, reason
  `ConfigInvalid`.
- **The agent's command** is in `box.toml`, not in the pod's arguments.
- **Pod settings:** `hostUsers: false`, `procMount: Unmasked`, `seccompProfile: Unconfined`,
  `restartPolicy: Always`, `automountServiceAccountToken: false`, user and group 991, no added
  capability, not privileged. `appArmorProfile` comes from the operator flag
  `--apparmor-profile` and is `Unconfined` by default.
- **The passwd file:** an init container in the agent image writes a passwd file that names user
  991 with the home `/home/box`. Box needs the entry, and the home must not be the workspace.

### Workload kinds

The flag `--workload-mode` chooses what runs each Box:

| Mode | Workload | Notes |
| --- | --- | --- |
| `statefulset` (default) | A StatefulSet with one replica | The old pod stops before the new one starts, so one agent never has two pods. |
| `sandbox` | A `Sandbox` of [Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) (`agents.x-k8s.io/v1beta1`) | `failedPodPolicy: Recreate`. The pod spec is under `spec.podTemplate.spec`. The policy digest annotation is under `spec.podTemplate.metadata`, and the Sandbox controller copies it to the running pod. |

The pod spec is the same in both modes. When the flag changes, the operator deletes the workload
of the other kind before it creates the new one. A cluster without the `Sandbox` kind gets
`Ready=False`, reason `WorkloadKindMissing`.

## The report

The box writes one record for each decision of its policy, about 4 KB each, so the control
records are a small part of its records file. The launcher reads the file as it grows, keeps the
lines that hold a control record (the newest 256 KB of them), and serves only those. The end of
the file alone would lose the control records after a few minutes of work. The operator reads
the control records of the last run: `policy_installed` carries the digest of the policy file the box loaded,
and `policy_refused` carries Box's reason.

- `loadedDigest` is the digest from the box's record.
- `policies` names the parts of the file. The operator fills it only when the recorded digest is
  the digest of the file it composed from those parts. When the box still runs an older file, the
  report keeps the older list. When the operator cannot tell, the list is empty.
- `unsafe` names each checked setting that is not safe. The operator writes `box.toml` itself with
  no egress exemption and no backend, so only `log-only` can appear, from the box's own record.
- The operator writes each report again every 5 minutes. A reader treats a report older than 15
  minutes as stale. When the box does not answer, the report is not touched and becomes stale.
- The report is deleted with its Box and when the Box is suspended. A Box has no finalizer, so a
  collector in the operator also deletes each report whose Box is gone, every 5 minutes.

## Telemetry target

The operator can send the records of every Box to one OTLP/HTTP address, for a dashboard or a
collector. It is a setting of the operator and not of a Box, so an agent's team cannot turn it
off or point it elsewhere.

| Flag | Meaning |
| --- | --- |
| `--telemetry-endpoint` | The address. Without it, a Box writes its records file only |
| `--telemetry-header` | A `name=value` header sent with each request. A value can hold `{box}` and `{namespace}` |

With an address, `box.toml` gets two targets: `[telemetry.operator]` with the kind `otlp`, and
`[telemetry.records]` with the kind `file`. Box replaces its default records file when a target
is declared, so the operator declares that file again: the launcher reads it for the report.

The headers are for values that are not secret. A change of these flags changes `box.toml`, so
each Box pod restarts once.

Strands Fleet is one such dashboard. It reads the headers `x-fleet-box` and `x-fleet-group`,
and it can write its policy to a `BoxPolicy` that Boxes name in `policyRef`. The digest that a
box reports is then the digest of the Fleet revision, unless a guard adds text to the file.

## Controllers and ownership

| Controller | Watches | Writes |
| --- | --- | --- |
| Box | `Box`, its ConfigMap and workload, the pods with its label, every `BoxPolicy` spec change | ConfigMap, StatefulSet or Sandbox, one pod annotation, `Box` status, `BoxReport` |
| BoxPolicy | `BoxPolicy` | `BoxPolicy` status only |

The ConfigMap and the workload carry an owner reference to the Box. The report is cluster-scoped
and cannot have a namespaced owner, so the controller and the collector delete it.

The operator's `ClusterRole` names each group and resource. It holds no wildcard and no access to
Secrets or namespaces:

| Group | Resources | Verbs |
| --- | --- | --- |
| `strands.example.com` | `boxes`, `boxpolicies` | get, list, watch |
| `strands.example.com` | `boxes/status`, `boxpolicies/status` | get, update, patch |
| `strands.example.com` | `boxreports` | get, list, watch, create, update, patch, delete |
| `apps` | `statefulsets` | get, list, watch, create, update, patch, delete |
| `agents.x-k8s.io` | `sandboxes` | get, list, watch, create, patch, delete |
| core | `configmaps` | get, list, watch, create, update, patch, delete |
| core | `pods` | get, list, watch, patch |

A `ClusterRoleBinding` gives the role to the operator's service account directly.

The readiness probe of the operator pod passes only while its cache follows the cluster and the
API server lets it read policies. A reader of that pod's readiness learns whether guards are
applied.

## The gateway

`box-gateway` is an HTTP API and a web console to manage the operator's objects. It is a second
Deployment of the chart and uses the operator image.

- It holds no credential and no state. The pod mounts the API server's CA certificate and no
  service account token. Each request carries the caller's own Kubernetes bearer token, so the
  cluster's RBAC decides what the caller can do.
- The console shows the Boxes of a namespace, every policy with its type and reach, and every
  report. It creates, edits, suspends and deletes Boxes and policies, and shows a Box's
  conditions, logs, events and composed policy file.
- The common actions are forms and clicks, and YAML stays for the rest:
  - A Box page lists every policy on the agent: its own policy as a list to select from, and
    each guard of its namespace, with a button to skip the agent. A note says when the agent
    has no policy or names one that does not exist.
  - A policy page has a checklist of the agents that use it, or of the namespaces that a guard
    reaches, and lists of allowed and blocked sites with a box to add one.
  - New Box and New policy are forms.
  - A change on a Box page or a policy page is not applied at once. The page marks it "Not
    saved" and shows Save changes and Discard, and it asks before a move away from it.
- The console writes a site as a rule with a fixed shape and an `ui_allow_` or `ui_block_` id.
  It reads back only rules of that shape, and it leaves every other rule as text. It does not
  offer the site lists for the policy that Strands Fleet writes.
- Every value from the cluster is set as text, and the page is served with a strict content
  security policy.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/whoami`, `GET /api/v1/namespaces` | The caller and the namespaces |
| `GET, POST /api/v1/namespaces/{ns}/boxes` | List and create Boxes |
| `GET, PUT, PATCH, DELETE /api/v1/namespaces/{ns}/boxes/{name}` | One Box; `?format=yaml` gives the editable text |
| `GET .../boxes/{name}/logs`, `/events`, `/policy` | The agent's log, the events, the composed policy file |
| `GET, POST /api/v1/policies`, `GET, PUT, PATCH, DELETE /api/v1/policies/{name}` | Policies and guards |
| `GET /api/v1/reports`, `GET /api/v1/reports/{name}` | Reports, read only |
| `PUT, DELETE /api/v1/session` | Set and remove the cookie for the Fleet pages |
| `GET, POST /fleet/...` | The Strands Fleet hub, when `--fleet-url` is set |

The chart holds a `ClusterRole` for the people who use the console and binds it to no one.

### Strands Fleet behind the gateway

Strands Fleet is a dashboard that shows what the agents do, from the records they send (see
[Telemetry target](#telemetry-target)). Its hub has no login. With `--fleet-url`, the gateway
serves the hub under `/fleet/` and decides who reaches it, so the two consoles are one: one
address, one sign-in, one look, and tabs that go from one to the other.

- **Sign-in.** A page of Fleet and its event stream are plain browser requests, which cannot
  carry an `Authorization` header. At sign-in the console calls `PUT /api/v1/session`, and the
  gateway puts the caller's token in a cookie: `HttpOnly`, `SameSite=Strict`, sent to `/fleet/`
  only. The gateway still keeps no state. `DELETE /api/v1/session` removes the cookie.
- **Who can do what.** For each Fleet request the gateway asks the cluster, with the caller's
  token, about the `BoxPolicy` named in `--fleet-policy` (a `SelfSubjectAccessReview`): a read
  needs `get`, a change needs `patch`. It keeps an answer for 30 seconds.
- **What the hub gets.** The gateway removes the cookie, the `Authorization` header and the
  origin, so the hub never sees a token. It refuses a change that comes from another site.
- **The look.** The console uses the colors, the fonts (Archivo and JetBrains Mono, embedded,
  SIL Open Font License) and the tab bar of Strands Fleet. The Fleet app is built with the base
  path `/fleet/` and shows the tabs Boxes, Policies and Reports, which open the console.

The gateway is the only door when nothing else can reach the hub's control port. That needs a
NetworkPolicy that admits only the gateway's pods, in a cluster that enforces network policies.
The rights are coarse: a person who can `patch` the Fleet policy can use every change in Fleet.

## Security boundaries

- **The agent cannot change its policy.** The policy file, `box.toml` and the Box state are in
  directories that no grant can reach. The pod has no service account token.
- **The agent's team cannot weaken a guard.** A guard reaches a Box whatever its `policyRef`
  says. The operator creates no role that lets an agent's service account read `boxpolicies`.
- **A guard cannot widen an agent's policy.** A guard with a `permit` rule is left out. The check
  reads the text for a `permit` rule outside comments and strings. It is not a parse by Box.
- **The report cannot be forged by the operator's own view.** It names a policy only when the
  box's recorded digest equals the digest of the composed file.
- **The records endpoint has no authentication.** Any pod that can reach port 8686 of a Box pod
  can read the control records of the box.
  Use a NetworkPolicy that admits only the operator's namespace.
- **A refused policy is kept out only while the box runs.** When a pod starts with a policy file
  that Box refuses, Box does not start, and the pod restarts until the policy is corrected.

## Cluster requirements

- Kubernetes 1.33 or newer, with user namespaces for pods and the `ProcMountType` feature.
- The agents' namespaces admit the pod settings above: the Pod Security level `privileged`.
- A default StorageClass, or `storageClassName` in the Box, unless the state is ephemeral.
- Agent images with glibc 2.34 or newer. An image on musl does not work.
- For the `sandbox` mode: Agent Sandbox with the `agents.x-k8s.io/v1beta1` `Sandbox` kind.
- The operator's namespace is one that the policy manager's connector can read.

The operator checks what the API server stored. It cannot prove that a node can build the
sandbox: that is proven when the pod becomes ready, which needs a real Box start.

## Not in this version

- Credentials for the agent's egress, tools, telemetry targets and limits in the Box spec.
- A credential for the operator's telemetry target, and a telemetry target for one Box only.
- A parse of a guard by Box before it is used. A guard that Box refuses reaches each Box as a
  refused policy file, and each Box keeps its earlier policy.
- Namespace selectors on labels other than the namespace name.
- Authentication on the records endpoint.
- A size limit or a rotation of the box's records file. It grows with each decision.
- A conversion path from the first design of this operator (group `box.strandsagents.com`).
- `linux/amd64` is built but not tested.

## Validated configuration

| Item | Value |
| --- | --- |
| Cluster | Kind, Kubernetes 1.37, one node, `linux/arm64`, containerd |
| Box | `main` at commit `4d7de459c128d26e4f94445b7cf9f8ed9c0af831`, built with Rust 1.98.1 |
| Agent Sandbox | v1.0.15 |
| Agent image | `amazonlinux:2023` |
| Tests | `make test` (unit and controller tests), `make test-e2e` (the acceptance test, once for each workload mode) |

The acceptance test: an agent with its own policy reaches two sites. A guard that approves one
site blocks the other while the agent runs, with no restart. The report names both policies with
their digests. The guard changes, is refused once, and is deleted, and the agent follows each
step in the same pod.

### Policy templates in the console

The Policies page of the console lists templates: the three policy starters of Strands Box (`open`,
`scoped`, `locked`), its model API examples, and guards made from its forbid examples. A template
opens the new policy form with the rules filled in, and nothing applies before the person saves.
The texts are in `internal/gateway/ui/templates.js`. The filesystem rules of the examples are left
out, because `spec.filesystem` of a Box decides what the agent reads and writes.

Box refuses a policy file that gives one `@id` to two rules, and the agent then does not start. The
operator joins an agent's policy and its guards with no check for this, so the form refuses a new
guard that shares a rule id with another policy. A check in the operator is not in this version.
