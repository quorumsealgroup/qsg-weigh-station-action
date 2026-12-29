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

## Privacy and Data Sent to the Station

The GitHub Action sends your MCP manifest to the Station only when you request a stamp; it is checked and not stored.

Stamps are **on by default** for MCP manifests that pass the inspection. The Station receives the full manifest and any optional `pinned-digest`, because it independently repeats the inspection before signing a stamp. It does not store the manifest. Remove confidential values from your manifest before requesting a stamp. Set `issue-stamp` to `"false"` to inspect the manifest only on the GitHub runner without sending it to the Station.

Artifact verification sends only the artifact's SHA-256 and any `npm-package`, `github-repo`, or `github-tag` you provide. Outside-lookup results may be cached for 30 minutes. If you submit a separate [Request a Check](https://qsgcyber.com/request), that request is kept privately for up to 90 days to review it, then deleted.

## Tests

Run `node tests/action.test.mjs` with Node 20 or later. These tests contact the live Weigh Station.
