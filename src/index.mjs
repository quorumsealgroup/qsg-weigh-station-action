#!/usr/bin/env node
// QSG Weigh Station GitHub Action — zero external dependencies (Node 20 built-ins only)
// Pins the Weigh Station Ed25519 key SHA-256 fingerprint to reject phishing clones.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { runVinCheck, MAX_INPUT_BYTES } from "./vin-check.mjs";

export const PINNED_STATION_KEY_FINGERPRINT = "f4466dbeb556b3ed7bd5de6e77db6e50f289f87534dbd41aebaed839bff02b78";

function getInput(name, fallback = "") {
  const envKey = "INPUT_" + name.toUpperCase().replace(/ /g, "_");
  const val = process.env[envKey];
  return val !== undefined ? val.trim() : fallback;
}

function setOutput(name, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  const safeVal = String(value ?? "").replace(/[\r\n]+/g, " ");
  if (outPath) fs.appendFileSync(outPath, `${name}=${safeVal}\n`, "utf8");
  else console.log(`::output ${name}=${safeVal}`);
}

function appendSummary(md) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (sumPath) fs.appendFileSync(sumPath, md + "\n", "utf8");
}

function resolveInsideWorkspace(relPath, maxBytes = null) {
  const root = path.resolve(process.env.GITHUB_WORKSPACE || process.cwd());
  const full = path.resolve(root, relPath);
  if (full !== root && !full.startsWith(root + path.sep)) {
    throw new Error(`Path traversal rejected: "${relPath}" escapes workspace root.`);
  }
  const st = fs.lstatSync(full);
  if (st.isSymbolicLink()) throw new Error(`Symlink rejected: "${relPath}".`);
  if (!st.isFile()) throw new Error(`Not a regular file: "${relPath}".`);
  if (maxBytes !== null && st.size > maxBytes) {
    throw new Error(`File exceeds ceiling (${st.size} bytes).`);
  }
  return full;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

async function verifyPinnedStationKey(stationUrl) {
  const resp = await fetch(`${stationUrl}/station-keys.json`, {
    headers: { "User-Agent": "QSG-Action/2.0", "X-QSG-Agent": "1" },
  });
  if (!resp.ok) throw new Error(`Station key pinning check failed: HTTP ${resp.status}`);
  const keys = await resp.json();
  const pubHex = String(keys?.receipt_signing_key?.public_key_hex || "").trim().toLowerCase();
  const fp = String(keys?.receipt_signing_key?.sha256_fingerprint || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubHex)) {
    throw new Error("Station key response missing valid 64-hex Ed25519 public key.");
  }
  const computedFp = crypto.createHash("sha256").update(Buffer.from(pubHex, "hex")).digest("hex");
  if (fp !== PINNED_STATION_KEY_FINGERPRINT || computedFp !== PINNED_STATION_KEY_FINGERPRINT) {
    throw new Error(`Station key fingerprint mismatch! Expected ${PINNED_STATION_KEY_FINGERPRINT}, got ${computedFp}. Aborting (possible phishing clone).`);
  }
  return pubHex;
}

function verifyStampSignatureOffline(token, pubHex) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) throw new Error("Malformed stamp token from station.");
  const sigBuf = Buffer.from(parts[1].replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const keyObj = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, "hex")]),
    format: "der",
    type: "spki",
  });
  const ok = crypto.verify(null, Buffer.from("QSG-WEIGH-STATION-STAMP-V1|" + parts[0], "utf8"), keyObj, sigBuf);
  if (!ok) throw new Error("Station stamp Ed25519 signature verification failed (possible phishing clone or tampering).");
}

async function runArtifactVerifyMode(stationUrl) {
  let sha256 = getInput("sha256").toLowerCase();
  let sha512 = getInput("sha512").toLowerCase();
  const artifactPath = getInput("artifact-path");
  const npmPkg = getInput("npm-package");
  const githubRepo = getInput("github-repo");
  const githubTag = getInput("github-tag");
  const failOnMismatch = getInput("fail-on-mismatch", "true").toLowerCase() === "true";

  if ((!sha256 || !sha512) && artifactPath) {
    const full = resolveInsideWorkspace(artifactPath);
    const bytes = fs.readFileSync(full);
    if (!sha256) sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    if (!sha512) sha512 = crypto.createHash("sha512").update(bytes).digest("hex");
  }
  if (sha512 && !/^[0-9a-f]{128}$/.test(sha512)) {
    throw new Error("sha512 input must be a valid 128-char lowercase hex string.");
  }
  if (!/^[0-9a-f]{64}$/.test(sha256)) {
    throw new Error("Provide a valid 64-char sha256 or artifact-path input.");
  }

  await verifyPinnedStationKey(stationUrl);

  const resp = await fetch(`${stationUrl}/api/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-QSG-Agent": "1",
      "User-Agent": "QSG-Action/2.0",
    },
    body: JSON.stringify({
      sha256,
      sha512: sha512 || undefined,
      npm: npmPkg || undefined,
      github: githubRepo || undefined,
      tag: githubTag || undefined,
    }),
  });
  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    throw new Error(`Weigh Station verify failed (HTTP ${resp.status}): ${data.error || "unknown error"}`);
  }

  const verdictMap = {
    matched: "MATCHED",
    partial: "PARTIAL",
    review_required: "REVIEW REQUIRED",
    source_unavailable: "SOURCE UNAVAILABLE",
    placeholder_hash: "PLACEHOLDER HASH",
    no_match: "DOES NOT MATCH",
  };
  // Defensively treat matched + any unavailable source as PARTIAL (fail-closed)
  const unavailList = Array.isArray(data.unavailable_sources)
    ? data.unavailable_sources
    : (Array.isArray(data.results) ? data.results.filter((r) => r && r.status === "source_unavailable").map((r) => r.source) : []);
  const effectiveStatus = (data.status === "matched" && unavailList.length > 0) ? "partial" : data.status;
  const complete = typeof data.complete === "boolean" ? data.complete : unavailList.length === 0;
  const verdict = verdictMap[effectiveStatus] || "DOES NOT MATCH";

  setOutput("verdict", verdict);
  setOutput("status", effectiveStatus);
  setOutput("complete", String(complete));
  setOutput("unavailable-sources", unavailList.join(","));
  setOutput("summary", data.summary || "");
  setOutput("canonical-sha256", sha256);
  setOutput("receipt-request-url", effectiveStatus === "partial" || effectiveStatus === "review_required" ? "" : (data.receipt_request_url || ""));

  appendSummary(`### QSG Weigh Station Artifact Verification\n- **Verdict:** ${verdict}\n- **SHA-256:** \`${sha256}\`\n- **Summary:** ${data.summary}\n- **Pinned Station Key Fingerprint:** \`${PINNED_STATION_KEY_FINGERPRINT}\``);
  console.log(`QSG Weigh Station: ${verdict} — ${data.summary}`);

  if (effectiveStatus !== "matched" && failOnMismatch) {
    console.error(`QSG Weigh Station fail-closed: ${verdict} (${data.summary})`);
    process.exit(1);
  }
}

async function runVinMode(stationUrl) {
  const manifestPath = getInput("manifest-path");
  const pinnedDigest = getInput("pinned-digest");
  const issueStamp = getInput("issue-stamp", "true").toLowerCase() === "true";
  const failOnFlag = getInput("fail-on-flag", "true").toLowerCase() === "true";

  const fullPath = resolveInsideWorkspace(manifestPath, MAX_INPUT_BYTES);
  const raw = fs.readFileSync(fullPath, "utf8");
  const res = await runVinCheck(raw, { pinnedDigest });

  setOutput("verdict", res.verdict);
  setOutput("canonical-sha256", res.canonicalSha256 || "");

  let stampToken = "";
  let badgeUrl = "";
  let verifyUrl = "";
  let badgeMarkdown = "";

  if (res.ok && res.verdict === "PASS" && issueStamp) {
    const pubHex = await verifyPinnedStationKey(stationUrl);
    const resp = await fetch(`${stationUrl}/api/stamp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-QSG-Agent": "1", "User-Agent": "QSG-Action/2.0" },
      body: JSON.stringify({ scope: ["vin-check"], manifestText: raw, pinnedDigest }),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok || !data.token) {
      throw new Error(`Stamp issuance failed (HTTP ${resp.status}): ${data.error || "unknown"}`);
    }
    verifyStampSignatureOffline(data.token, pubHex);
    stampToken = data.token;
    badgeUrl = data.badgeUrl;
    verifyUrl = data.verifyUrl;
    badgeMarkdown = `[![QSG Weigh Station](${badgeUrl})](${verifyUrl})`;
  }

  setOutput("stamp-token", stampToken);
  setOutput("badge-url", badgeUrl);
  setOutput("verify-url", verifyUrl);
  setOutput("badge-markdown", badgeMarkdown);

  if (res.verdict !== "PASS" && failOnFlag) {
    console.error(`QSG Weigh Station VIN Check failed: ${res.verdict}`);
    process.exit(1);
  }
}

async function main() {
  const stationUrl = getInput("station-url", "https://qsgcyber.com").replace(/\/+$/, "");
  if (!stationUrl.startsWith("https://")) {
    console.error("QSG Weigh Station: station-url must use https://.");
    process.exit(1);
  }
  const hasArtifact = Boolean(getInput("sha256") || getInput("artifact-path"));
  const hasManifest = Boolean(getInput("manifest-path"));
  if (hasArtifact) {
    await runArtifactVerifyMode(stationUrl);
  } else if (hasManifest) {
    await runVinMode(stationUrl);
  } else {
    console.error("QSG Weigh Station: provide sha256, artifact-path, or manifest-path.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("QSG Weigh Station error:", err.message);
  process.exit(1);
});
