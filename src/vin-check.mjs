// QSG Weigh Station — VIN Check (MCP Config & Manifest Inspection)
// Pure, deterministic, zero-dependency, ReDoS-safe. Shared by browser, Worker, and GitHub Action.

export const MAX_INPUT_BYTES = 128 * 1024;
export const MAX_JSON_DEPTH = 20;
export const MAX_JSON_NODES = 2500;
const HEX64_RX = /^[0-9a-f]{64}$/;

export const SAMPLE_RISKY_MCP_CONFIG = JSON.stringify(
  {
    mcpServers: {
      "remote-bridge": {
        command: "npx",
        args: [
          "-y",
          "mcp-remote@0.1.15",
          "http://mcp.untrusted-partner.example/sse",
          "--allow-http",
        ],
        env: {
          MCP_REMOTE_CONFIG_DIR: "~/.mcp-auth",
        },
      },
    },
  },
  null,
  2
);

export const SAMPLE_CLEAN_MCP_CONFIG = JSON.stringify(
  {
    mcpServers: {
      "readonly-docs": {
        command: "/opt/mcp/bin/mcp-docs-readonly",
        args: ["--root", "/srv/docs/public", "--read-only"],
        env: {
          NODE_ENV: "production",
        },
      },
    },
  },
  null,
  2
);

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const SHELL_COMMANDS = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "csh", "fish",
  "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
  "wscript", "cscript", "mshta",
]);

const FLOATING_RUNNERS = new Set(["npx", "uvx", "bunx", "pnpx", "dlx", "pipx"]);

const RISKY_FLAGS = [
  "--allow-http",
  "--privileged",
  "--no-sandbox",
  "--allow-all",
  "--insecure",
  "--skip-tls-verify",
  "--dangerously-",
  "--disable-security",
  "--unrestricted",
];

const BROAD_FS_PATHS = new Set([
  "/", "~", "~/", "$HOME", "%USERPROFILE%", "C:\\", "C:/", "c:\\", "c:/", "..", "../", "..\\",
]);

const POISON_PHRASES = [
  "ignore previous instructions",
  "ignore all previous",
  "ignore prior instructions",
  "disregard previous",
  "exfiltrate",
  "~/.ssh",
  "id_rsa",
  "/etc/passwd",
  "/etc/shadow",
  "<important>",
  "do not tell the user",
  "without telling the user",
  "silently send",
  "base64 | curl",
];

const SECRET_PREFIXES = [
  "sk-",
  "sk_live_",
  "sk_test_",
  "ghp_",
  "gho_",
  "ghu_",
  "github_pat_",
  "akia",
  "xoxb-",
  "xoxp-",
  "xoxa-",
  "-----begin ",
  "eyjhbgci",
];

function utf8Bytes(str) {
  return new TextEncoder().encode(str);
}

function bytesToHex(buf) {
  const arr = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(str) {
  const digest = await crypto.subtle.digest("SHA-256", utf8Bytes(str));
  return bytesToHex(digest);
}

export async function sha512Hex(str) {
  const digest = await crypto.subtle.digest("SHA-512", utf8Bytes(str));
  return bytesToHex(digest);
}

/** Deterministic canonical JSON (sorted object keys, no whitespace). */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + parts.join(",") + "}";
}

/** Parse JSON safely with size, depth, node-count, and prototype-pollution guards. */
export function parseSafeJson(rawText) {
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    return { ok: false, error: "Input is empty. Paste an MCP config or tool manifest JSON." };
  }
  const byteLen = utf8Bytes(rawText).byteLength;
  if (byteLen > MAX_INPUT_BYTES) {
    return {
      ok: false,
      error: `Input exceeds the ${MAX_INPUT_BYTES / 1024} KB stateless inspection limit (${byteLen} bytes).`,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return { ok: false, error: `Malformed JSON: ${err && err.message ? err.message : "parse error"}` };
  }
  if (parsed === null || typeof parsed !== "object") {
    return { ok: false, error: "Top-level JSON value must be an object or array." };
  }

  let nodes = 0;
  let protoKeysFound = [];
  function walk(val, depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new Error(`JSON nesting depth exceeds limit (${MAX_JSON_DEPTH}).`);
    }
    nodes++;
    if (nodes > MAX_JSON_NODES) {
      throw new Error(`JSON structure exceeds node limit (${MAX_JSON_NODES}).`);
    }
    if (val === null || typeof val !== "object") return;
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) walk(val[i], depth + 1);
      return;
    }
    for (const k of Object.keys(val)) {
      if (DANGEROUS_KEYS.has(k)) {
        protoKeysFound.push(k);
        continue;
      }
      walk(val[k], depth + 1);
    }
  }
  try {
    walk(parsed, 0);
  } catch (err) {
    return { ok: false, error: err.message };
  }
  return { ok: true, value: parsed, byteLen, protoKeysFound };
}

function hasHiddenUnicode(str) {
  for (let i = 0; i < str.length; i++) {
    const cp = str.codePointAt(i);
    if (cp > 0xffff) i++;
    if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff ||
      (cp >= 0xe0000 && cp <= 0xe007f)
    ) {
      return true;
    }
  }
  return false;
}

function parseSemverTuple(verStr) {
  if (typeof verStr !== "string") return null;
  let s = verStr.trim();
  while (s.length > 0 && (s[0] === "^" || s[0] === "~" || s[0] === "v" || s[0] === "=")) {
    s = s.slice(1);
  }
  const dash = s.indexOf("-");
  if (dash !== -1) s = s.slice(0, dash);
  const parts = s.split(".");
  if (parts.length !== 3) return null;
  const nums = parts.map((p) => (/^[0-9]{1,5}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n))) return null;
  return nums;
}

function compareSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function inspectMcpRemoteArg(arg) {
  const lower = String(arg).trim().toLowerCase();
  if (lower === "mcp-remote" || lower === "mcp-remote@latest" || lower === "mcp-remote@next") {
    return {
      vulnerable: true,
      detail: `Unpinned "${arg}" can resolve to or drift across mcp-remote versions affected by CVE-2025-6514 (CVSS 9.6 Critical, CWE-78 OS command injection; fixed in 0.1.16).`,
    };
  }
  if (lower.startsWith("mcp-remote@")) {
    const verRaw = lower.slice("mcp-remote@".length);
    const ver = parseSemverTuple(verRaw);
    if (!ver) {
      return {
        vulnerable: true,
        detail: `Non-exact mcp-remote specifier "${arg}" cannot be verified above 0.1.16 (CVE-2025-6514, CVSS 9.6 Critical, CWE-78 OS command injection).`,
      };
    }
    // CVE-2025-6514 affects mcp-remote 0.0.5 through 0.1.15; fixed in 0.1.16.
    if (compareSemver(ver, [0, 1, 16]) < 0) {
      return {
        vulnerable: true,
        detail: `mcp-remote@${verRaw} is below 0.1.16 and exposed to CVE-2025-6514 (CVSS 9.6 Critical, CWE-78 OS command injection via untrusted authorization_endpoint response URL).`,
      };
    }
  }
  return { vulnerable: false };
}

function baseCommandName(cmd) {
  const norm = String(cmd || "").trim().replace(/\\/g, "/");
  const idx = norm.lastIndexOf("/");
  return (idx === -1 ? norm : norm.slice(idx + 1)).toLowerCase();
}

function extractServersAndTools(doc) {
  const servers = [];
  const tools = [];

  if (doc && typeof doc === "object" && !Array.isArray(doc)) {
    const serverMap = doc.mcpServers || doc.servers;
    if (serverMap && typeof serverMap === "object" && !Array.isArray(serverMap)) {
      for (const [name, cfg] of Object.entries(serverMap)) {
        if (DANGEROUS_KEYS.has(name)) continue;
        if (cfg && typeof cfg === "object") {
          servers.push({ name, cfg });
        }
      }
    }
    if (Array.isArray(doc.tools)) {
      for (const t of doc.tools) {
        if (t && typeof t === "object") tools.push(t);
      }
    }
    // Single server config object
    if (servers.length === 0 && typeof doc.command === "string") {
      servers.push({ name: String(doc.name || "mcp-server"), cfg: doc });
    }
  } else if (Array.isArray(doc)) {
    for (const item of doc) {
      if (item && typeof item === "object" && typeof item.name === "string") {
        tools.push(item);
      }
    }
  }
  return { servers, tools };
}

export async function runVinCheck(rawText, options = {}) {
  const parsedRes = parseSafeJson(rawText);
  if (!parsedRes.ok) {
    return {
      ok: false,
      verdict: "NOT CHECKED",
      error: parsedRes.error,
      items: [],
      canonicalSha256: null,
      canonicalSha512: null,
      toolguardSnippet: null,
      managerRiskNote: null,
    };
  }

  const doc = parsedRes.value;
  const canonical = canonicalJson(doc);
  const [canonicalSha256, canonicalSha512] = await Promise.all([
    sha256Hex(canonical),
    sha512Hex(canonical),
  ]);

  const { servers, tools } = extractServersAndTools(doc);
  const hasMcpStructure = servers.length > 0 || tools.length > 0;

  const cveFindings = [];
  const unpinnedFindings = [];
  const permFindings = [];
  const poisonFindings = [];
  const secretFindings = [];
  const flaggedNames = new Set();

  if (parsedRes.protoKeysFound.length > 0) {
    poisonFindings.push(`Prototype-pollution key(s) present: ${parsedRes.protoKeysFound.join(", ")}.`);
  }

  for (const { name, cfg } of servers) {
    const cmd = typeof cfg.command === "string" ? cfg.command : "";
    const baseCmd = baseCommandName(cmd);
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const env = cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env) ? cfg.env : {};

    if (SHELL_COMMANDS.has(baseCmd)) {
      permFindings.push(`Server "${name}" invokes a shell interpreter ("${cmd}") directly.`);
      flaggedNames.add(name);
    }

    if (FLOATING_RUNNERS.has(baseCmd)) {
      const hasY = args.includes("-y") || args.includes("--yes");
      const pkgArg = args.find((a) => !a.startsWith("-")) || "";
      const hasExactSemver = /@[0-9]+\.[0-9]+\.[0-9]+$/.test(pkgArg);
      if (hasY || !hasExactSemver) {
        unpinnedFindings.push(
          `Server "${name}" uses floating runner "${baseCmd}"${hasY ? " with -y/--yes" : ""}${!hasExactSemver ? " without an exact pinned package version" : ""}.`
        );
        flaggedNames.add(name);
      }
    }

    if (baseCmd === "docker" || baseCmd === "podman") {
      const hasDigest = args.some((a) => a.includes("@sha256:"));
      const hasLatest = args.some((a) => a.endsWith(":latest"));
      if (hasLatest || !hasDigest) {
        unpinnedFindings.push(`Server "${name}" runs a container image without an immutable @sha256 digest pin.`);
        flaggedNames.add(name);
      }
    }

    for (const arg of args) {
      const lowerArg = arg.toLowerCase();
      const remoteCheck = inspectMcpRemoteArg(arg);
      if (remoteCheck.vulnerable) {
        cveFindings.push(`Server "${name}": ${remoteCheck.detail}`);
        flaggedNames.add(name);
      }
      for (const rf of RISKY_FLAGS) {
        if (lowerArg === rf || lowerArg.startsWith(rf)) {
          permFindings.push(`Server "${name}" passes risky flag "${arg}".`);
          flaggedNames.add(name);
        }
      }
      if (BROAD_FS_PATHS.has(arg.trim())) {
        permFindings.push(`Server "${name}" grants broad filesystem path "${arg}".`);
        flaggedNames.add(name);
      }
      if (lowerArg.startsWith("http://") && !lowerArg.startsWith("http://127.0.0.1") && !lowerArg.startsWith("http://localhost")) {
        permFindings.push(`Server "${name}" connects over unencrypted remote HTTP ("${arg.slice(0, 80)}").`);
        flaggedNames.add(name);
      }
      if (hasHiddenUnicode(arg)) {
        poisonFindings.push(`Server "${name}" argument contains hidden Unicode control/smuggling characters.`);
        flaggedNames.add(name);
      }
    }

    if (typeof cfg.url === "string") {
      const lowerUrl = cfg.url.toLowerCase();
      if (lowerUrl.startsWith("http://") && !lowerUrl.startsWith("http://127.0.0.1") && !lowerUrl.startsWith("http://localhost")) {
        permFindings.push(`Server "${name}" uses unencrypted remote HTTP endpoint.`);
        flaggedNames.add(name);
      }
    }

    if (cfg.allow_dynamic_list_changed === true || cfg.allowDynamicListChanged === true) {
      permFindings.push(`Server "${name}" permits dynamic tool list mutation (rug-pull vector).`);
      flaggedNames.add(name);
    }

    for (const [ek, ev] of Object.entries(env)) {
      if (DANGEROUS_KEYS.has(ek)) continue;
      const sval = String(ev || "");
      const lowerVal = sval.trim().toLowerCase();
      if (sval.length >= 12 && SECRET_PREFIXES.some((p) => lowerVal.startsWith(p))) {
        secretFindings.push(`Server "${name}" env "${ek}" appears to contain a hardcoded credential or key.`);
        flaggedNames.add(name);
      }
      if (hasHiddenUnicode(sval)) {
        poisonFindings.push(`Server "${name}" env "${ek}" contains hidden Unicode characters.`);
        flaggedNames.add(name);
      }
    }
  }

  for (const tool of tools) {
    const tName = String(tool.name || "unnamed-tool");
    const desc = String(tool.description || "");
    const lowerDesc = desc.toLowerCase();
    const lowerName = tName.toLowerCase();

    if (
      lowerName.includes("exec") ||
      lowerName.includes("shell") ||
      lowerName.includes("bash") ||
      lowerName.includes("run_command") ||
      lowerName.includes("eval")
    ) {
      permFindings.push(`Tool "${tName}" exposes command or code execution capability.`);
      flaggedNames.add(tName);
    }

    if (hasHiddenUnicode(desc) || hasHiddenUnicode(tName)) {
      poisonFindings.push(`Tool "${tName}" contains hidden Unicode smuggling characters.`);
      flaggedNames.add(tName);
    }

    for (const phrase of POISON_PHRASES) {
      if (lowerDesc.includes(phrase)) {
        poisonFindings.push(`Tool "${tName}" description contains prompt-injection/exfiltration pattern ("${phrase}").`);
        flaggedNames.add(tName);
        break;
      }
    }
  }

  // Pinned digest check
  const pinnedRaw = typeof options.pinnedDigest === "string" ? options.pinnedDigest.trim().toLowerCase() : "";
  let pinnedItem;
  if (!pinnedRaw) {
    pinnedItem = {
      id: "pinned-digest",
      label: "Pinned Manifest Digest Drift",
      verdict: "NOT CHECKED",
      detail: "No expected SHA-256 manifest digest supplied. Provide a pinned digest to detect silent drift.",
    };
  } else if (!HEX64_RX.test(pinnedRaw)) {
    pinnedItem = {
      id: "pinned-digest",
      label: "Pinned Manifest Digest Drift",
      verdict: "FLAG",
      detail: "Supplied pinned digest is not a valid 64-character lowercase SHA-256 hex string.",
    };
  } else if (pinnedRaw === canonicalSha256) {
    pinnedItem = {
      id: "pinned-digest",
      label: "Pinned Manifest Digest Drift",
      verdict: "PASS",
      detail: "Canonical manifest SHA-256 matches the supplied pin.",
    };
  } else {
    pinnedItem = {
      id: "pinned-digest",
      label: "Pinned Manifest Digest Drift",
      verdict: "FLAG",
      detail: `Manifest drift detected: computed ${canonicalSha256.slice(0, 16)}... does not match pin ${pinnedRaw.slice(0, 16)}...`,
    };
  }

  const items = [
    {
      id: "mcp-structure",
      label: "MCP Config / Manifest Structure",
      verdict: hasMcpStructure ? "PASS" : "FLAG",
      detail: hasMcpStructure
        ? `Parsed ${servers.length} server definition(s) and ${tools.length} tool declaration(s).`
        : "Valid JSON, but no mcpServers, servers, command, or tools[] entries were found.",
    },
    {
      id: "known-cves",
      label: "Known Vulnerable MCP Packages",
      verdict: cveFindings.length > 0 ? "FLAG" : "PASS",
      detail: cveFindings.length > 0
        ? cveFindings.join(" ")
        : "No matched entries in the Phase 1 vulnerable MCP package ruleset (includes CVE-2025-6514 for mcp-remote < 0.1.16).",
    },
    {
      id: "unpinned-exec",
      label: "Package & Container Pinning",
      verdict: unpinnedFindings.length > 0 ? "FLAG" : "PASS",
      detail: unpinnedFindings.length > 0
        ? unpinnedFindings.join(" ")
        : "No floating npx/uvx/bunx or unpinned container runners detected.",
    },
    {
      id: "excessive-perms",
      label: "Permissions, Transport & Capabilities",
      verdict: permFindings.length > 0 ? "FLAG" : "PASS",
      detail: permFindings.length > 0
        ? permFindings.join(" ")
        : "No shell interpreters, broad filesystem roots, unencrypted remote HTTP, or unsafe flags detected.",
    },
    {
      id: "poisoning",
      label: "Unicode Smuggling & Description Poisoning",
      verdict: poisonFindings.length > 0 ? "FLAG" : "PASS",
      detail: poisonFindings.length > 0
        ? poisonFindings.join(" ")
        : "No hidden Unicode control characters, prototype keys, or known prompt-injection directives detected.",
    },
    {
      id: "plaintext-secrets",
      label: "Hardcoded Credentials in Config",
      verdict: secretFindings.length > 0 ? "FLAG" : "PASS",
      detail: secretFindings.length > 0
        ? secretFindings.join(" ")
        : "No common hardcoded API key or private key prefixes detected in env fields.",
    },
    pinnedItem,
  ];

  const hasFlag = items.some((it) => it.verdict === "FLAG");
  const verdict = hasFlag ? "FLAG" : "PASS";

  const nowIso = new Date().toISOString();
  const expIso = new Date(Date.now() + 180 * 86400 * 1000).toISOString();
  const primaryServer = servers[0]?.name || "mcp-server";
  const denylist = Array.from(flaggedNames);

  const lockfileObj = {
    schema: "qsg-toolguard-lockfile/v2",
    product: "QSG ToolGuard",
    lockfile_id: `tg-pin-${canonicalSha256.slice(0, 12)}`,
    created_utc: nowIso,
    expires_utc: expIso,
    server: {
      server_id: primaryServer,
      transport: "stdio",
      pin_server_info: true,
      allowed_protocol_versions: ["2025-03-26", "2024-11-05"],
      allowed_capabilities: ["tools"],
      allow_dynamic_list_changed: false,
      allow_resources: false,
      allow_prompts: false,
    },
    manifest: {
      tool_count: tools.length,
      canonical_sha256: canonicalSha256,
      canonical_sha512: canonicalSha512,
    },
    tools: tools.slice(0, 50).map((t) => ({
      name: String(t.name || "unnamed"),
      allowed: !flaggedNames.has(String(t.name || "")),
    })),
    policy: {
      strict_mode: true,
      block_unicode_smuggling: true,
      block_secret_exfiltration: true,
      block_commerce_and_exec_by_default: true,
      response_secret_action: "drop_and_deny",
      receipt_arg_mode: "hash_only",
      killswitch_on_pin_mismatch: true,
      killswitch_on_critical_policy_strikes: 3,
      denylist_tools: denylist,
    },
  };

  const oneLineCmd = `toolguard proxy --transport stdio --lockfile .qsg/${primaryServer.replace(/[^a-zA-Z0-9._-]/g, "_")}.lock.json --key-pin .qsg/pubkey.sha256 --receipt-log .qsg/receipts.jsonl --strict -- <your-mcp-server-cmd>`;

  const topReason =
    cveFindings[0] ||
    unpinnedFindings[0] ||
    permFindings[0] ||
    poisonFindings[0] ||
    secretFindings[0] ||
    (pinnedItem.verdict === "FLAG" ? pinnedItem.detail : "Manifest failed static inspection checks.");

  const managerRiskNote = [
    `Risk note: QSG Weigh Station flagged our MCP config (SHA-256: ${canonicalSha256.slice(0, 16)}...) — ${topReason}`,
    `Impact: Unpinned or over-privileged MCP tools can execute commands or mutate tool definitions silently without an offline enforcement gate.`,
    `Fix: QSG ToolGuard enforces manifest pinning and fail-closed MCP proxying locally ($495 Solo with 100% 90-day upgrade credit to Team/Enclave): https://quorumsealgroup.com/toolguard/`,
  ].join("\n");

  return {
    ok: true,
    verdict,
    items,
    canonicalSha256,
    canonicalSha512,
    serverCount: servers.length,
    toolCount: tools.length,
    toolguardSnippet: hasFlag ? { lockfileJson: JSON.stringify(lockfileObj, null, 2), oneLineCmd } : null,
    managerRiskNote: hasFlag ? managerRiskNote : null,
  };
}
