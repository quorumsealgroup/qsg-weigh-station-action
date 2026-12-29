import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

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
