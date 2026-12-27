"use strict";

// The rules come from the policy starters and the policy examples of Strands Box (Apache-2.0).
// A guard template holds forbid rules only, because the operator refuses a guard that permits.
const POLICY_TEMPLATES = [
  {
    name: "open",
    label: "Open",
    guard: false,
    description: "The agent can run any command and reach any host on the internet, but not localhost or the cloud metadata service.",
    source: "Strands Box starter @box/open",
    rules: `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };

@id("open_connect")
permit (principal, action == Box::Action::"net:connect", resource);

@id("open_request")
permit (principal, action == Box::Action::"http:request", resource);

@id("open_websocket")
permit (principal, action == Box::Action::"websocket:connect", resource);

@id("open_loopback")
@description("The agent cannot reach a loopback address.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && (context.input.ip4 like "127.*" || context.input.ip4 == "0.0.0.0")) ||
  (context.input has ip6 && (context.input.ip6 == "::1" || context.input.ip6 == "::"))
};

@id("open_link_local")
@description("The agent cannot reach a link-local address, such as the cloud metadata service.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && context.input.ip4 like "169.254.*") ||
  (context.input has ip6 && (
    context.input.ip6 like "fe8*" || context.input.ip6 like "fe9*" ||
    context.input.ip6 like "fea*" || context.input.ip6 like "feb*"
  ))
};
`,
  },
  {
    name: "scoped",
    label: "Scoped",
    guard: false,
    description: "The agent can run any command and reaches only the sites that you add.",
    source: "Strands Box starter @box/scoped",
    rules: `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };
`,
  },
  {
    name: "locked",
    label: "Locked",
    guard: false,
    description: "The shell of the box runs no command and the agent reaches no site.",
    source: "Strands Box starter @box/locked",
    rules: `@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };
`,
  },
  {
    name: "agent-anthropic",
    label: "Anthropic agent",
    guard: false,
    description: "The agent can run any command and send requests to the Anthropic API only.",
    source: "Strands Box example agent-anthropic.dw",
    rules: `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };

@id("anthropic_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.port == 443 };

@id("anthropic_request")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.anthropic.com" };
`,
  },
  {
    name: "agent-openai",
    label: "OpenAI agent",
    guard: false,
    description: "The agent can run any command and send requests to the OpenAI API only.",
    source: "Strands Box example agent-openai.dw",
    rules: `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };

@id("openai_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.port == 443 };

@id("openai_request")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.openai.com" };
`,
  },
  {
    name: "agent-bedrock",
    label: "Bedrock agent",
    guard: false,
    description: "The agent can run any command and send requests to Amazon Bedrock in us-east-1 only.",
    source: "Strands Box example agent-bedrock.dw",
    rules: `@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };

@id("bedrock_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.port == 443 };

@id("bedrock_request")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "bedrock-runtime.us-east-1.amazonaws.com" };
`,
  },
  {
    name: "no-deletes",
    label: "No deletes",
    guard: true,
    description: "Agents cannot delete files.",
    source: "Strands Box example forbid-delete.dw",
    rules: `@id("no_deletes")
@description("This workload cannot delete files. Overwrite in place, move to a trash directory, or ask the operator to add a delete rule.")
forbid (principal, action == Box::Action::"fs:delete", resource);
`,
  },
  {
    name: "no-rm-rf",
    label: "No rm -rf",
    guard: true,
    description: "Agents cannot run rm -rf.",
    source: "Strands Box example shell-guard.dw",
    rules: `@id("no_rm_rf")
@description("\`rm -rf\` is refused. Remove files one path at a time, or ask the operator to permit the recursive form.")
forbid (principal, action == Box::Action::"shell:exec", resource)
when {
  context.input.program == "rm" &&
  context.input has arg1 && context.input.arg1 == "-rf"
};
`,
  },
  {
    name: "no-local-addresses",
    label: "No local addresses",
    guard: true,
    description: "Agents cannot reach loopback addresses or link-local addresses, such as the cloud metadata service.",
    source: "Strands Box starter @box/open",
    rules: `@id("guard_loopback")
@description("The agent cannot reach a loopback address.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && (context.input.ip4 like "127.*" || context.input.ip4 == "0.0.0.0")) ||
  (context.input has ip6 && (context.input.ip6 == "::1" || context.input.ip6 == "::"))
};

@id("guard_link_local")
@description("The agent cannot reach a link-local address, such as the cloud metadata service.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && context.input.ip4 like "169.254.*") ||
  (context.input has ip6 && (
    context.input.ip6 like "fe8*" || context.input.ip6 like "fe9*" ||
    context.input.ip6 like "fea*" || context.input.ip6 like "feb*"
  ))
};
`,
  },
  {
    name: "write-budget",
    label: "Write budget",
    guard: true,
    description: "Agents cannot make more than six writes in 60 seconds.",
    source: "Strands Box example temporal-write-budget.dw",
    rules: `@id("write_budget")
@description("This workload has reached its write budget of six writes in 60 seconds. Wait a minute before the next write, or batch the remaining writes into one call.")
forbid (principal, action == Box::Action::"fs:write", resource)
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 60s (
                Box::Action::"fs:write"::response{ input.path: _, input.operation: Box::FsWriteOperation::"write_content", output.result: Box::FsResponseResult::"completed" } && tp(t)
            )
        )) == total
        && total >= 6
    )
};
`,
  },
];
