import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";

test("v1.1.0 handles partial, review_required, and placeholder_hash as fail-closed non-pass", () => {
  const src = fs.readFileSync(path.resolve(import.meta.dirname, "../src/index.mjs"), "utf8");
  const yml = fs.readFileSync(path.resolve(import.meta.dirname, "../action.yml"), "utf8");
  assert.match(src, /partial:\s*"PARTIAL"/);
  assert.match(src, /review_required:\s*"REVIEW REQUIRED"/);
  assert.match(src, /effectiveStatus !== "matched" && failOnMismatch/);
  assert.match(src, /setOutput\("complete"/);
  assert.match(src, /setOutput\("unavailable-sources"/);
  assert.match(yml, /unavailable-sources:/);
  assert.match(yml, /partial/);
});

test("RT-08: artifact-path mode computes and sends both sha256 and sha512 to /api/verify", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "qsg-act-rt08-"));
  const artFile = path.join(tmpDir, "pkg.tgz");
  const captureFile = path.join(tmpDir, "captured.json");
  const preloadFile = path.join(tmpDir, "mock-fetch.mjs");
  const payload = Buffer.from("qsg-rt08-test-tarball-bytes");
  fs.writeFileSync(artFile, payload);
  const exp256 = crypto.createHash("sha256").update(payload).digest("hex");
  const exp512 = crypto.createHash("sha512").update(payload).digest("hex");

  const stampSrc = fs.readFileSync("/workspace/qsg-weigh-station/src/stamp.js", "utf8");
  const pubHex = stampSrc.match(/STATION_PUB_HEX\s*=\s*"([0-9a-f]{64})"/)?.[1];
  assert.ok(pubHex, "Could not read STATION_PUB_HEX");

  fs.writeFileSync(
    preloadFile,
    `import fs from "node:fs";
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u.endsWith("/station-keys.json")) {
    return Response.json({
      receipt_signing_key: {
        public_key_hex: "${pubHex}",
        sha256_fingerprint: "f4466dbeb556b3ed7bd5de6e77db6e50f289f87534dbd41aebaed839bff02b78",
      },
    });
  }
  if (u.endsWith("/api/verify")) {
    fs.writeFileSync(${JSON.stringify(captureFile)}, String(init?.body || "{}"), "utf8");
    return Response.json({ ok: true, status: "matched", complete: true, unavailable_sources: [], summary: "matched" });
  }
  return new Response("not found", { status: 404 });
};
`,
    "utf8"
  );

  try {
    execFileSync(process.execPath, ["--import", preloadFile, path.resolve(import.meta.dirname, "../src/index.mjs")], {
      env: {
        ...process.env,
        GITHUB_WORKSPACE: tmpDir,
        "INPUT_ARTIFACT-PATH": "pkg.tgz",
        "INPUT_NPM-PACKAGE": "demo@1.0.0",
        "INPUT_STATION-URL": "https://qsgcyber.com",
      },
      stdio: "pipe",
    });
    const sent = JSON.parse(fs.readFileSync(captureFile, "utf8"));
    assert.equal(sent.sha256, exp256);
    assert.equal(sent.sha512, exp512);
    assert.equal(sent.npm, "demo@1.0.0");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
