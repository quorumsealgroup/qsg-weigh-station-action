import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qsg-ws-action-"));
const outFile = path.join(tmp, "github_output.txt");
const sumFile = path.join(tmp, "github_summary.md");

// 1. Artifact verify mode: ToolGuard v1.0.1 SHA-256 matches Epoch 2 + pinned station key fingerprint passes
fs.writeFileSync(outFile, "");
fs.writeFileSync(sumFile, "");
execFileSync("node", [fileURLToPath(new URL("../src/index.mjs", import.meta.url))], {
  env: {
    ...process.env,
    GITHUB_WORKSPACE: tmp,
    GITHUB_OUTPUT: outFile,
    GITHUB_STEP_SUMMARY: sumFile,
    "INPUT_SHA256": "a0038f7f855302cb3c652b8cd88020c7f76967626031893bc801ea433653d58a",
    "INPUT_FAIL-ON-MISMATCH": "true",
  },
  stdio: "pipe",
});
const outVerifyPass = fs.readFileSync(outFile, "utf8");
assert.match(outVerifyPass, /verdict=MATCHED/);
assert.match(outVerifyPass, /status=matched/);
assert.match(outVerifyPass, /QSG ToolGuard v1\.0\.1/);

// 2. Artifact verify mode: unknown SHA-256 -> fails closed with exit 1
fs.writeFileSync(outFile, "");
let mismatchFailed = false;
try {
  execFileSync("node", [fileURLToPath(new URL("../src/index.mjs", import.meta.url))], {
    env: {
      ...process.env,
      GITHUB_WORKSPACE: tmp,
      GITHUB_OUTPUT: outFile,
      GITHUB_STEP_SUMMARY: sumFile,
      "INPUT_SHA256": crypto.randomBytes(32).toString("hex"),
      "INPUT_FAIL-ON-MISMATCH": "true",
    },
    stdio: "pipe",
  });
} catch (e) {
  mismatchFailed = e.status === 1;
}
assert.equal(mismatchFailed, true, "Unknown artifact must fail closed with exit 1");

// 3. Clean MCP manifest VIN Check + live stamp
const cleanPath = path.join(tmp, "clean-mcp.json");
fs.writeFileSync(cleanPath, JSON.stringify({
  mcpServers: { docs: { command: "/opt/mcp/bin/docs-ro", args: ["--read-only"] } }
}));
fs.writeFileSync(outFile, "");
execFileSync("node", [fileURLToPath(new URL("../src/index.mjs", import.meta.url))], {
  env: {
    ...process.env,
    GITHUB_WORKSPACE: tmp,
    GITHUB_OUTPUT: outFile,
    GITHUB_STEP_SUMMARY: sumFile,
    "INPUT_MANIFEST-PATH": "clean-mcp.json",
    "INPUT_ISSUE-STAMP": "true",
    "INPUT_FAIL-ON-FLAG": "true",
  },
  stdio: "pipe",
});
const outClean = fs.readFileSync(outFile, "utf8");
assert.match(outClean, /verdict=PASS/);
assert.ok(outClean.includes("badge-url=https://qsgcyber.com/badge.svg?s="));

console.log("ACTION_TESTS_PASS: 3/3 passed against live https://qsgcyber.com (station key fingerprint pinned)");
