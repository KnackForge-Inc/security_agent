# Sample scan reports (synthetic)

Test fixtures for the Scan, Inventory, Match and Triage agents. One promoted build,
`opintel-api` 4.2.0 (product OpIntel, commit `9f3c2a7e…`, build `opintel-api-qa-20261123.4`),
appears in every report so cross-tool logic can be tested.

**Synthetic data.** CVE IDs are real, well-known CVEs, so CISA KEV and NVD lookups behave
realistically. Scores, dates and descriptions are illustrative only. BDSA IDs are made up.
Column layouts are modelled on each tool's export: compare them with a real export from
your own Black Duck, Prisma and Coverity before finalising the parsers...


## Files

| File | Tool | Format | Contents |
|---|---|---|---|
| `blackduck/opintel-api_4.2.0_sbom.cdx.json` | Black Duck | CycloneDX 1.5 JSON (schema-valid) | 21 Maven components with purl, license, hash, match type, dependency tree |
| `blackduck/opintel-api_4.2.0_security.csv` | Black Duck | CSV | 11 vulnerability rows: CVE/BDSA ID, related ID, CVSS 3.1 score and vector, CWE, fix version, match type |
| `prisma/opintel-api_4.2.0_image_scan.json` | Prisma Cloud | twistcli-style JSON | Image metadata, 29 Debian 12 OS packages + 3 jars, 9 vulnerabilities, severity totals |
| `prisma/opintel-api_4.2.0_vulnerabilities.csv` | Prisma Cloud | CSV | The same 9 vulnerabilities as rows |
| `coverity/opintel-api_4.2.0_coverity_report.pdf` | Coverity | PDF, 3 pages | Build header, summary totals, security issues by CWE, 14-row issue table |
| `expected.json` | | JSON | Counts and IDs your parser tests should assert against |

## Scenarios built in

| Scenario | Where | What the agents should do |
|---|---|---|
| Same CVE from two tools | CVE-2021-44228, CVE-2022-22965, CVE-2023-44487 in both Black Duck and Prisma | Triage: one finding with two sources, one ticket per group key |
| Alias merge | Black Duck rows with `Related vuln id` = BDSA-… | Merge CVE and BDSA into one finding |
| CISA KEV | 5 CVEs (see `expected.json`) | Prioritize: raise priority |
| Unscored advisory | BDSA-2026-9104 on bcprov-jdk15on, no CVSS | Provisional P3 flagged `unscored` |
| Match types | Direct, Transitive, and `Files Exact` (vendored jar) | Input for the reachability / dependency match-type POC |
| Coverity security filter | 8 security issues, 6 quality issues | Scan keeps only the 8 security issues |
| Dismissed issue | CID 10290, "Dismissed (false positive)" | Decide per rule whether to ticket; don't treat as fixed |
| Totals reconciliation | PDF summary: 14 total, 8 security, 6 quality | Extraction must match the totals or mark the report incomplete |
| Provenance check | Commit and build ID in every report | Scan rejects a report whose commit/version doesn't match the promotion event |
| Distro "will not fix" | CVE-2023-45853 on zlib | Keep status; Prioritize decides |
| Source vs binary package | glibc → libc6/libc-bin, openssl → libssl3/openssl | Map Prisma's source package to installed packages |

## Regenerate or extend

```bash
uv run --with reportlab python generate_sample_reports.py output
```
Edit the `LIBS`, `BD_VULNS`, `OS_PACKAGES`, `PRISMA_VULNS` and `COVERITY_ISSUES` lists at the top of the
script to add components or scenarios. `expected.json` is regenerated each time.

Ideas for more fixtures: a second component sharing a library (product-level grouping), a report from a
different build (provenance rejection), a truncated report (totals mismatch), and a second scan where a
finding disappears (two-scan fix verification)..

# getting trigger for each workflow run irrespective pipeline success/failure
# once get the webhook request from github you will get workflow_run_id
# using the github workflow run id --> (we need to take respective run_id details ex: branch / tag name, workflow name, artifacts reports)
# we have to check and ensure the all artifacts reports are downloaded or saved.
# if any of the report not save in system, we have to retry or trigger the source to fetch the reports.

22/12/2026 - test -4 (to check scan agent will able to detect new tool report)

