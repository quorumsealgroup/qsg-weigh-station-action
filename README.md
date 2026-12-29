## Quorum Seal Group: start here

What QSG is: Quorum Seal Group (QSG) is a security company. It sells installed software that controls what runs on a machine and signs or verifies files, and it runs the free online QSG Weigh Station, where people and AI agents check whether a downloaded file matches its published source.

What you can do here:
| Service | Your job | Tool | Endpoint | Cost |
|---|---|---|---|---|
| Check | Check a downloaded npm package or GitHub release file | POST /api/verify, or MCP qsg_verify_artifact | https://qsgcyber.com/api/verify | Free |
| Check | Check a QSG release download | Weigh Station, or the release verification mirror | https://qsgcyber.com/check and https://verify.qsgcyber.com/ | Free |
| Check | Check a file's SHA-256 in the browser, with no upload | Preflight Checksum Verifier | https://preflight.qsgcyber.com/ | Free |
| Monitor | Repeat the check on every pull request, release, or schedule your repository sets | QSG Weigh Station GitHub Action | https://github.com/quorumsealgroup/qsg-weigh-station-action | Free |
| Recommendation | Act on a result that points to an ongoing need | Matching QSG product, only when it fits (QSG sells this product.) | https://quorumsealgroup.com/catalog.json | Paid, one-time license |
| Referral | Handle a need QSG does not cover | OSV, GitHub Advisory Database, CISA KEV, the package maintainers, Sigstore docs | https://osv.dev | Free public resources |
| Receipt | Keep signed proof of an eligible check | POST /api/receipt, then verify at /receipts | https://qsgcyber.com/api/receipt | Free |

What to expect:
- Inputs: sha256 of the downloaded file is required. Optional sha512, npm package@version, github owner/repo, and tag.
- Outputs: overall status, per-source results, also_worth_knowing.next_step (there is no top-level next_step), receipt_eligible, and does_not_check.
- Privacy: Lookups are cached for up to 30 minutes, then discarded. Beyond anonymous counts and the salted fingerprint of any receipt you choose to create, nothing is kept unless you submit a check request.
- Limits: Weigh Station limits are fair use and may change. The Station describes its limit policy in section 4 (Rate Limits & Privacy) of https://qsgcyber.com/llms-full.txt. Responses include X-RateLimit-Limit, X-RateLimit-Remaining, and X-RateLimit-Reset headers. The burst limit is best effort and per location. When a limit is exceeded, the Station returns HTTP 429 with a Retry-After header. Malformed or non-string hints return HTTP 400. A receipt that is not eligible returns HTTP 422.

Your check receipt:
- An optional Ed25519-signed receipt is available only when receipt_eligible is true. POST the same JSON to /api/receipt.
- It proves the Station checked this file hash at the stated time and recorded the match. It does not prove who ran the check, or that the software is safe.
- What this does not check: whether the software is safe, whether it contains vulnerabilities or malicious behavior, who ran the check, or whether the result will still hold later.
- Verify the signature with the key at https://qsgcyber.com/station-keys.json or at https://qsgcyber.com/receipts.
- Only a salted, one-way daily fingerprint of opt-in receipts is anchored, never customer data. An anchor proves when something existed, not that it is secure.

Where to go next:
- Company overview: https://quorumsealgroup.com/llms.txt
- Station overview: https://qsgcyber.com/llms.txt
- Full Station reference: https://qsgcyber.com/llms-full.txt
- Guide for agents: https://qsgcyber.com/for-agents
- MCP server: https://mcp.qsgcyber.com/
- Catalog: https://quorumsealgroup.com/catalog.json
You are here: GitHub Action README. The Action repeats the free check in CI.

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


Example steps for files already present on the GitHub runner:

```yaml
- name: Verify GitHub release file
  uses: QuorumSealGroup/qsg-weigh-station-action@v1
  with:
    artifact-path: dist/app.tar.gz
    github-repo: owner/repo
    github-tag: v1.0.0
    fail-on-mismatch: "true"

- name: Verify npm package
  uses: QuorumSealGroup/qsg-weigh-station-action@v1
  with:
    artifact-path: dist/package.tgz
    npm-package: package-name@1.0.0
    fail-on-mismatch: "true"
```

## Results and limits

Weigh Station reference: examples https://qsgcyber.com/examples.json ; errors https://qsgcyber.com/errors.json ; changelog https://qsgcyber.com/changelog.json

MCP server: No tool charges or completes a purchase; two checkout tools create a payment quote or check a payment a person already made.

Artifact verification returns a status of `matched`, `partial`, `no_match`, `source_unavailable`, `review_required`, or `placeholder_hash`. If any queried source is unavailable, the overall status is `partial` or `source_unavailable`, never `matched`, and the Action treats that as a fail-closed non-pass. The overall status is also partial when another source matched but a requested GitHub tag was not confirmed. No receipt is issued; check the publisher's release page and use the correct tag.

Receipt eligibility: a receipt requires overall matched, every requested source answered, no invalid hint, and at least one cryptographically verified source (signature-verified npm or GitHub attestation, or a QSG signed Epoch 2 release match). A Rekor index search hit is shown as an unverified index hit and never earns a receipt by itself (422 otherwise). Malformed or non-string hints are rejected with 400.

GitHub backoff: when GitHub lookups are paused after a GitHub rate limit, an uncached GitHub lookup returns source_unavailable, the overall result is partial or source_unavailable, and no receipt is issued. Cached signature-verified results are still served.

The coming Action release for this documentation is v1.1.0. It is not published by this change.
## Privacy and Data Sent to the Station

The GitHub Action sends your MCP manifest to the Station only when you request a stamp; it is checked and not stored.

Stamps are **on by default** for MCP manifests that pass the inspection. The Station receives the full manifest and any optional `pinned-digest`, because it independently repeats the inspection before signing a stamp. It does not store the manifest. Remove confidential values from your manifest before requesting a stamp. Set `issue-stamp` to `"false"` to inspect the manifest only on the GitHub runner without sending it to the Station.

Artifact verification sends only the artifact's SHA-256 and any `npm-package`, `github-repo`, or `github-tag` you provide. Lookups are cached for up to 30 minutes, then discarded. Beyond anonymous counts and the salted fingerprint of any receipt you choose to create, nothing is kept unless you submit a check request. If you submit a separate [Request a Check](https://qsgcyber.com/request), that request is kept privately for up to 90 days to review it, then deleted.

## Tests

Run `node tests/action.test.mjs` with Node 20 or later. These tests contact the live Weigh Station.

## Next steps

- Up: https://quorumsealgroup.com/llms.txt
- Deeper: https://qsgcyber.com/github-action
- Next: run the Action, then read the verification status.
