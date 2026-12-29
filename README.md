# QSG Weigh Station GitHub Action

Stateless GitHub Action for inspecting MCP tool configs and `tools/list` manifests on every pull request or release, and issuing a fresh, dated **QSG Weigh Station Stamp** badge (7-day expiry) on `PASS`.

## Example Workflow

```yaml
name: QSG Weigh Station
on:
  pull_request:
    paths: ["mcp.json"]
  release:
    types: [published]

jobs:
  inspect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Inspect MCP config
        id: weigh
        uses: QuorumSealGroup/qsg-weigh-station-action@v1
        with:
          manifest-path: mcp.json
          issue-stamp: "true"
          fail-on-flag: "true"
      - name: Print dated badge Markdown
        if: steps.weigh.outputs.verdict == 'PASS'
        run: echo "${{ steps.weigh.outputs.badge-markdown }}"
```

## What This Does Not Check

- Does not execute the MCP server, audit source code, inspect remote endpoints, or test runtime behavior.
- Does not endorse, warrant, or certify that any package or manifest is free of vulnerabilities.
- A Weigh Station Stamp records only the check scope, canonical SHA-256 input digest, and inspection date, and expires after 7 days (after which the badge turns grey and prompts re-inspection).

XRPL boundary: QSG's installed products never call any network. The hosted Weigh Station is an online service. No customer data is on-chain: only QSG release milestones and salted, one-way daily fingerprints of opt-in station receipts. An anchor proves when something existed, not that it is secure.

## Verify an artifact

Set `sha256`, or set `artifact-path` to hash a file on the GitHub runner and send only its SHA-256 digest. Optional `npm-package`, `github-repo`, and `github-tag` inputs identify the upstream source. See [action.yml](action.yml) for all inputs and outputs.

When `issue-stamp` is `"true"` (the default), the action sends the MCP manifest to the Weigh Station to obtain a signed stamp. Set it to `"false"` to inspect a manifest without requesting a stamp.

## Tests

Run `node tests/action.test.mjs` with Node 20 or later. These tests contact the live Weigh Station.
