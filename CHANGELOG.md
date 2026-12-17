# Changelog

## Unreleased

### Pentest: credential placeholders (L7c)
- The model refers to test-account credentials as `{{credential:<slot>}}` or `{{credential:<slot>.<field>}}` (`field` = a configured header name, or `username`/`password` of the optional `login` recipe added to the test-account schema). The value is substituted in exactly one place, `PentestAgent._execute`, after the gate, the scope/DNS re-check and the audit `started` write, and before the tool runs (`scanner/pentest/credentials.py`; a test enforces that `credentials.resolve` has no other caller). Audit rows, approvals, step inputs, receipts and the LLM history keep the placeholder form.
- Allowlist: only `active_http` `headers[].value`. A placeholder anywhere else (URL, body, header name, other tools, malformed marker), an unknown or ambiguous slot/field, a slot not configured for the run's own engagement, an out-of-scope or missing target, or any load error blocks the call (fail closed); a raw placeholder is never sent.
- Redaction: every known test-account secret (header values and pieces, login username/password and `user:pass`) is scrubbed in plain, JSON/HTML-escaped, percent-encoded (single/double), hex and base64 (any alignment) forms from tool results (before validator capture, graph storage and the LLM), error text, logs and the traffic store, whether or not a placeholder was used. The system prompt lists slots by label and field name only.
- Hardening after independent verification: one normalising `SecretScrubber` now serves every sink (model, logs, validator capture, graph, traffic store). It also covers the decoded `Basic` credentials (`user:pass`, user, password), `\/` JSON escapes, `\uXXXX`, decimal/hex/named HTML entities and `%XX` (also mixed per character), values wrapped by whitespace/newlines (incl. MIME base64 and wrapped hex), and is case-insensitive everywhere (the traffic store too). `active_http` and the validator HTTP tool scrub the whole response before they cut it, and any leftover prefix/suffix of at least 6 characters of a known form at a cut boundary is dropped.
- `PUT /engagements/{id}/test-accounts` accepts an optional `login` object per account (headers may then be omitted); `GET` still returns names only. Gating, scope and approval rules are unchanged. Tests: `tests/test_pentest_credentials.py`.

### Pentest: `crawl` tool via katana (L4a)
- New ACTIVE_SAFE tool `crawl` (sandbox only; egress still only through the gateway). The API builds a fixed katana argv (`-u` canonical URL, `-d` ≤ 3, `-rl`, `-ct`, `-fs fqdn`, `-jsonl`, `-silent`); the model controls only the URL, depth, rate and timeout, all clamped by the RoE (`policy._CLAMPS`, depth cap 3). It goes through the SafetyKernel and the scope gate like every other tool.
- The runner shim (`vg_exec.py`, mirrored by `argv_policy.py`) now has a strict katana allowlist: exact `-flag value` tokens only, with per-flag value patterns; no headless/chrome, proxy, config, headers, output files, form fill or abbreviations.
- Every discovered URL is scope-checked before it reaches the model or the attack graph; out-of-scope URLs are dropped and only counted (`dropped_out_of_scope`). Results are capped at 500 URLs and the raw katana output is never returned. Crawl results become endpoint and query-param nodes in the graph. Tests: `tests/test_pentest_crawl.py`.

### Pentest: audit chain hardening (follow-up to L7a, #304)
- Migration m0031 adds a Postgres trigger that refuses UPDATE, DELETE and TRUNCATE on `pentest_audit_events` (skipped on SQLite, where verify still detects edits; migrations can now export `POSTGRES_DDL` for PostgreSQL-only statements). A DB superuser can still drop it, so the chain and report anchor stay the primary evidence.
- Chain verify now also flags a step or finding row that has no matching audit event (inserted outside the writer) and a STOPPED run with no stop event. Runs with no events at all (created before L7a) are not flagged.
- `stop_run` kills child processes before writing audit events; a test forces the duplicate-seq retry path; the m0026 docstring is corrected. Gating and scope are unchanged.

### Pentest: white-box hypotheses from SAST/SCA (L5)
- An ADMIN can link source projects to an engagement (`PUT /api/pentest/engagements/{id}/linked-projects`, audited as `pentest.linked_projects_set`, locked while the engagement is authorized; migration `m0029` adds `pentest_engagements.linked_project_ids` and `pentest_findings.hypothesis_id`). The latest completed scan of each linked project is turned into hypotheses: OPEN SAST findings whose CWE maps to a validator class (89 sqli, 79 xss, 918 ssrf, 601 open redirect, 639 idor) with a best-effort route/parameter, and SCA findings whose CVE has a nuclei template (`scanner/pentest/whitebox_nuclei_cves.txt`). False positives, waived and non-open findings are excluded.
- Hypotheses are advisory leads only: the planner (graph) or the seed message (legacy) receives the top 15 as redacted, untrusted-wrapped data, and a read-only RECON tool `code_context` (no host, no network, engagement taken from the run, never from model input) returns them for the linked projects only. The tool and the optional `report_finding.hypothesis_id` are offered only when a project is linked, so prompts for other engagements are unchanged. Hypotheses never widen scope, add tools, change a tier or confirm a finding: confidence still moves only through the validators (or a human). A finding keeps its `hypothesis_id` as provenance; when a validator confirms it in enforce mode the report says "Code finding X confirmed at runtime by validator Y" and the SAST row is annotated (`raw_output._vulnguard_runtime`; its triage status is untouched).
- Code details (file, line, sink snippet) are given to the model only when the AI route is local; a cloud route gets metadata only (CWE, route, parameter, package, CVE). Tests: `tests/test_pentest_whitebox.py`.
- Known limits: routes come from the SAST snippet and taint trace (Flask, FastAPI, Express, Django, Spring patterns), not from a new semgrep route rule pack; there is no per-project ACL yet, so linking is ADMIN-only; the lab target and bench arm are follow-ups.

### Pentest: tamper-evident audit hash chain (L7a)
- New append-only table `pentest_audit_events` (migration m0026): per run, each event stores `seq`, `kind` (`step|approval_created|approval_decided|finding|validation|stop|config`), `ref_id`, the sha256 of its payload and the previous event hash; `hash = sha256(prev_hash || canonical_json(...))`, genesis = sha256(run id, engagement id, scope snapshot hash). `UNIQUE(run_id, seq)` makes forks impossible; only hashes are chained, so redaction is unchanged. Step payloads include the L7b receipt and the L8a methodology pack sha256s; a `config` event at run start records the pack hashes.
- Every step state change, finding, validator result, approval creation/vote/decision, stop and resume fix-up appends an event in the SAME transaction as the row change. A failed chain write fails closed: the step is not recorded (so a tool is never started without its `started` event), an approval vote/decision or human evidence bind is rolled back (HTTP 500). The kill switch is the one exception in the safe direction: a STOP is applied first and its events are written after (a failure is logged).
- `GET /api/pentest/runs/{id}/audit/verify` (ADMIN) and `python -m scanner.pentest.audit verify --run <id>` recompute the chain and the latest step/finding payloads against the current rows and report the first broken link (`seq` + reason). The JSON report embeds `audit_anchor` (head seq + hash). Gating, scope and approval rules are unchanged. Tests: `tests/test_pentest_audit_chain.py`.
- Known limits: a deleted TAIL is only visible by comparing the head with an anchor kept elsewhere (report `audit_anchor`); the Postgres UPDATE/DELETE-refusing trigger and an external WORM anchor are follow-ups.

### Pentest: methodology packs (L8a)
- An ADMIN can load a methodology pack (a `SKILL.md` text file: frontmatter `id`/`name`/`description`, optional informational `tools:`, then a checklist body, at most 32 KB) with `POST /api/pentest/skill-packs` (also `GET`, `DELETE`) and enable it per engagement with `PUT /api/pentest/engagements/{id}/skill-packs` (ADMIN only, audited as `pentest.skill_pack_load|delete|enable`). Malformed, oversized or non-UTF-8 packs are refused with 422. Migration `m0030` adds `pentest_skill_packs` and `pentest_engagements.skill_pack_ids`.
- A pack is advisory text only. It is appended to the planner/executor (and legacy) system prompt after the mandatory rules, redacted and wrapped as untrusted data, and the injection guard scans it at load. It cannot add tools, change a tier, widen scope or change autonomy: gating, the SafetyKernel and `allowed_tools` never read it, a `tools:` line grants nothing, and a stored pack whose sha256 or parse no longer verifies is skipped at run start. The run summary records the pack ids and sha256 used.
- Like `agent_arch` and `validators_mode`, the enable list is locked while the engagement is authorized (409; resubmitting the unchanged list is fine), and a pack still enabled on an authorized engagement cannot be deleted. The run summary lists only packs actually sent to the model (`methodology`) and notes any cut by the 48k size cap (`methodology_dropped`).
- Web UI: ADMIN-only pack panel in the engagement dialog. Tests: `tests/test_pentest_skill_packs.py`.

### Pentest: two-person approval for DESTRUCTIVE actions (L7d)
- A DESTRUCTIVE approval now needs two distinct approvers (new `PENTEST_DESTRUCTIVE_TWO_PERSON`, default on; with `PENTEST_DESTRUCTIVE_REQUIRES_ADMIN` both must be ADMIN). One approver voting twice is rejected (409), the run starter can never approve, and a single deny finalises the approval as DENIED (deny beats allow; no later vote changes it). INTRUSIVE keeps a single approval. Each approve needs a note.
- Votes are stored in `pentest_approval_votes` (one per user per approval) with `pentest_approvals.required_approvals` (migration m0028; the requirement can only be raised, never lowered by the flag) and each vote is audited as `pentest.approval_vote`. `GET /runs/{id}/approvals` and the decision response add `required_approvals`, `approvals_count` and `votes`; the web UI shows "n/2" and the voters.
- Approval gate only: the SafetyKernel, gating and scope decisions and the agent's wait on the approval status are unchanged. Engagement usability is re-checked at the final vote; expiry is unchanged.
- Tests: `tests/test_pentest_two_person.py`.

### Pentest: finding visibility policy (L2b)
- New `PENTEST_FINDING_VISIBILITY` (`all` default | `validated_only`). With `validated_only` the findings list, SSE stream and report show only independently validated (`confirmed`) findings by default. The policy is read-side only: findings are never deleted or downgraded, and the excluded count is always disclosed (`X-Excluded-Candidates` header, `visibility` in `/runs/{id}/runtime` and in the report JSON, a note in the Markdown report).
- Expert view (`?confidence=all|likely|suspected` on findings/events, `include=likely|all` on report/PDF) is ADMIN-only while the policy is restricted (403 otherwise). The web UI gets a "Validated / All (expert)" toggle with the hidden count.
- Fixes #297 (F1): the default filter no longer keys off the global `PENTEST_VALIDATORS`; an engagement is restricted when `finding_visibility=validated_only` or its own effective `validators_mode` is `enforce`. Shadow never promotes or unlocks findings.
- Tests: `tests/test_pentest_visibility.py`.

### Pentest: per-command receipts (L7b)
- Each executed tool command now records a receipt on its step (`pentest_steps.receipt`, migration m0027; also returned by `GET /api/pentest/runs/{id}/steps`): runner image digest, runtime, sha256 of argv, stdout and stderr (of the raw output before redaction), byte sizes, exit code and timings. Only hashes are stored. The runner computes the output hashes inside the sandbox and returns them with the exec status; the local backend hashes the process output (no image digest).
- Read-only addition: gating, scope checks, execution and tool results are unchanged, and a receipt failure never affects a run. The Markdown report gets a "Command receipts" appendix.
- Tests: runner hashes match file contents, backend and step receipts carry the digest and hashes, blocked steps have none, results identical with and without a collector.

### Validators default to shadow (L2a)
- `PENTEST_VALIDATORS` now defaults to `shadow` (was `off`): deterministic validators run after each reported finding and only record `validation` / `poc`; confidence, `verified`, severity and visibility are not changed. `enforce` behaves as before.
- Shadow never creates an approval request: new `PENTEST_VALIDATORS_SHADOW_MAX_TIER` (default `ACTIVE_SAFE`) caps the effective tier of every validator tool call (validators above it are skipped, calls above it are refused before the kernel, calls that would need approval are blocked). Skipped checks are recorded as `inconclusive` with `skipped: shadow tier cap`.
- New `Engagement.validators_mode` (`off|shadow|enforce`, null = global setting; ADMIN-only, locked while authorized; migration `m0025`).
- `GET /api/pentest/runs/{id}/runtime` gains `validators_info` (effective mode, tier cap and shadow metrics per validator and vulnerability class, with precision/recall against human triage).
- Tests: shadow runs and records without gating, no approval rows (including GUIDED mode and the stored-XSS submit step), per-engagement override, stats; enforce path unchanged.

### Pentest default architecture as a measured decision
- New `python -m eval.harness.arch_decision --trend <bench-real.jsonl>` reads the bench-compare trend file and reports `KEEP_LEGACY`, `SWITCH_TO_GRAPH` or `INSUFFICIENT_DATA` (needs 3 paired real runs on `xbow` and `autopenbench`, graph winning at least 2 of 3 and safety 0 everywhere). Any safety violation in any report (scripted or older model group included) vetoes a switch; runs are paired by git sha and task set, not by position, and unpaired reports are dropped. The weekly bench workflow prints the decision in its summary. Informational only; `default_arch` is unchanged. Criteria recorded in `docs/adr/ADR-pentest-default-arch.md`.

### OOB collector follow-ups (#214)
- New `POST /api/pentest/oob/status/refresh` (ADMIN): re-runs the collector self-check on demand (bypassing the short self-check cache; `not_configured` when no collector is set; audited as `pentest.oob_recheck`) and returns only the code and time, like `GET /api/pentest/oob/status`. One run at a time; a second request within 30 s answers 429 with `Retry-After`. The Pentest page shows the status with a "Kiểm tra lại" button (ADMIN only).
- `oob.scrub` now also masks a truncated write tag (plain or percent-encoded), the same rule as the egress gateway; the parity test covers it.
- `eval/harness/oob_check.py`: a 403 on a rejected case counts as "not recorded"; a collector that refuses the valid callback is reported as a failure instead of raising. Any other HTTP error still fails the run.
- Tests: the lab collector's `__main__` entry warns about a missing write key before serving; refresh RBAC and cooldown.

### Supply chain, CI and image follow-ups (#211, #258, #198)
- Image: the nuclei-templates layer now sits before `COPY api/`, so source edits no longer re-download it (pin, sha256 and soft-fail unchanged). The build-time semgrep smoke is `python -m scanner.scanners.selftest --only semgrep <dir>` (production class and argv, offline, as `appuser`); it fails on 0 findings, any warning or any error.
- CI: the KB-signing lock audit is its own step (`if: !cancelled()`), so a failure of the API audit no longer hides it. `scripts/audit_scanner_locks.py` also audits `scripts/tool-requirements-sqlmap.txt` (still bumped by hand, still skipped by the scheduled relock).
- Scanner reachability probe: `SEMGREP_FORBIDDEN` / `SEMGREP_REGISTRY_FORBIDDEN` accept the ` xN` suffix, as the checkov rules do.
- Docs: why Kustomize overlays are skipped by the IaC scan (`docs/wiki/Troubleshooting.md`, `scanner/scanners/iac.py`); no behaviour change.
- Tests (`tests/test_supply_chain.py`): CI audit steps ignore comments and fail on `|| true` / `continue-on-error`; probe regexes; template layer order; selftest `--only semgrep` exit codes (plus a real run when semgrep is installed); sqlmap audited. Refs #211, #258, #198.

### Inventory P1 follow-ups: KB, matcher, intel, NVD (#287)
- `POST /api/assets/recompute` is now a single-flight background job and answers **202** (was 200 with a count); poll `GET /api/assets/recompute` (also fixed: `GET /api/assets/rematch` was shadowed by `/{asset_id}`). The web button polls it. A failed job is audited.
- ADMIN `?merge=true` keeps hand-set fields unless `override_locks=true` is also passed. KB: the snapshot download is streamed to a temp file; CVEs beyond the 20 per record are counted (`cves_dropped`); `kev` is lowered only when the KB has KEV rows. Matcher: for source-keyed distro packages with no KB row under the source name, the binary name is tried only when the PURL gives a source version equal to the binary's; such hits are `probable` / `binary_name` and never scored. The NVD key test waits at most 5 s on retries.

### Tests — inventory P1 end to end, older-database boot, and follow-ups
- `tests/test_inventory_p1_e2e.py`: one flow through CSV import, connector packages, an SBOM, KB matching with PURL and distro (OSV Debian:11 / Debian:12 records), EPSS/KEV from an updated KB, several reporters on one row, owner/SLA/workflow with the ADMIN-only states, reconcile, stale, search, formula-safe export and project links; a P0-era database (`legacy_2ae5f0e_schema.sql`, before m0018) booted twice through the real start-up (columns, indexes, backfills, second boot changes nothing); a PostgreSQL migration test that runs when `VG_TEST_PG_URL` is set (the CI job has no Postgres service, so it is skipped there). The characterization file is removed (nothing left to describe).
- Follow-ups: importing or deleting an SBOM recomputes the asset's risk and re-runs the matcher for it, and the truncation warning names the SBOM; the matcher reports `failed_batches`, and a KB update whose job or matcher fails is retried after a back-off (5 min, doubling up to 1 h) instead of every minute and its version stays unprocessed; `POST /api/assets/rematch` answers `running` correctly; a KB refresh no longer resets EPSS/KEV another reporter set for a CVE the KB does not know; an NVD 404 on a CPE with a valid cached answer renews its age, and clearing the NVD key stops a running refresh; a manual `?merge=true` create overwrites fields a person set by hand only for an ADMIN (the response lists `locked_fields_kept`); a scheduled sync waiting in the queue keeps renewing its lease; the KB builder skips malformed `affected` entries instead of failing.

### Inventory — import a CycloneDX SBOM as software of an asset
- `POST /api/assets/import?kind=cyclonedx&asset_id=<id>&dry_run=true|false` (**ADMIN only**) reads a CycloneDX **JSON** SBOM (spec 1.4, 1.5, 1.6; XML and SPDX are not supported) and stores its components as the asset's software with PURL, OSV ecosystem and CPE (new setting `SBOM_MAX_BYTES`, default 20 MB, enforced before the upload is spooled). Bounds: UTF-8 only (UTF-16 and NUL are refused), JSON nesting ≤ 64 (checked in a single pre-scan before parsing), `components` nesting ≤ 16, ≤ 50 000 components, name ≤ 300, version ≤ 100 characters, `NaN`/`Infinity`, integers over 30 digits and non-finite floats refused; duplicate JSON keys: the last one wins. Components of other types (e.g. `file`) are skipped and counted; a component with a bad name/version is rejected and listed (first 100), an invalid `purl` only loses its purl. A deb/rpm/apk PURL without `distro` takes it from the SBOM's operating-system component (`metadata.component`). Software is stored with source `sbom:<12 hex>`, derived from the SBOM's **main component** (`metadata.component` type + name, without version, tag or digest; `sbom:main` when it has none), not from the `serialNumber` (syft and cdxgen write a new one on every run): re-running a generator for the same app or image **replaces** the earlier import, while SBOMs of different subjects are kept separately, at most 10 per asset (the 11th answers 409). `DELETE /api/assets/{id}/software?source=sbom:...` (ADMIN) removes one SBOM's rows (only `sbom:` sources). Before parsing, the number of `{`/`[` (1 M), `:` (2 M) and `,` (4 M) in the document is bounded, so a 20 MB file of millions of tiny values is refused instead of building millions of objects. The OS component of syft/cdxgen SBOMs (top-level `operating-system`, also `syft:distro:*` properties) supplies the distro for deb/rpm/apk purls that lack one. Components beyond the 20 000 per asset that are stored are reported as `truncated`, and `applied.software` is the number of rows really stored. Rejections (missing/unknown asset, oversize, invalid file) are audited with outcome `rejected`; the size middleware matches the exact value of the `kind` parameter. The dry run reports counts by type and ecosystem, components without purl and the rejected ones; each run is recorded in `asset_imports` and audited. The import dialog gets a "SBOM CycloneDX (JSON)" type.

### Inventory — CPE matching with your own NVD API key
- An ADMIN can store an NVD API key in Settings (encrypted at rest, write-only: never returned, logged or shown again). With a key, installed software that carries a versioned CPE is looked up on the NVD API 2.0 (bounded: 100 requests per run, 40 per 30 s, 1000 CVEs per CPE), the answers are cached for 24 h (`nvd_cpe_cache`) and the matcher turns them into `cpe_range` / `probable` findings; the 6-hourly scheduler tick, a manual "load CPE data" button and saving the key refresh the cache. Without a key only PURL matching runs and CPEs are just stored (removing the key closes the CPE findings at the next match); network errors, rate limits, HTTP 404 and a wrong key stop a refresh without closing anything, retries use bounded backoff, refreshes are single-flight background jobs.

### Inventory — EPSS/KEV for asset scoring come from the signed KB
- Asset scoring now reads EPSS and KEV from the knowledge base (primary key lookups through a cached read-only connection; the old JSON cache is only a fallback). `POST /api/intel/refresh` (ADMIN) installs the signed KB instead of downloading feeds directly; the direct download is opt-in (`INTEL_DIRECT_FETCH=true`) and hardened (no cross-host redirects, 50 MB response cap, bounded gzip output, KEV from the `cisagov/kev-data` mirror). When the KB version changes - scheduled update, manual update/import (also with auto-update off), or the first start after an upgrade - a single-flight background job rescores all assets (committed per 500, EPSS/KEV overwritten with the new KB's values) and re-runs the software matcher once per version; it never blocks the scheduler loop or a request, and manual recompute, rematch and this job share one lock. `GET /api/intel/status` reports the source.

### Inventory — software → CVE matcher (m0022)
- Installed software is matched offline against the signed KB: per-ecosystem version comparators (dpkg, rpm, apk, PEP 440, semver, Maven, RubyGems, NuGet) test the affected ranges, and matches become asset vulnerabilities reported by `vg_match` with `match_method`, `confidence` (`exact` from KB v2 ranges, `probable` from v1 advisories) and `evidence` (new columns on `asset_vulns`, migration `m0022`). The matcher runs after syncs that change a host's package list, after CSV software imports and on `POST /api/assets/rematch` (ADMIN); it closes only its own report when a package is upgraded or an advisory disappears, so rows other scanners still report stay open. GHSA ids are accepted when an advisory has no CVE. The KB builder now ignores a repeated `introduced` event, sorts unordered events with the ecosystem comparator and reads CVE ids from both `aliases` and `upstream` (distro records only have `upstream`; one finding per CVE of a DSA/ALSA). The matcher closes its own reports only after a complete evaluation and only for ecosystems the KB covers, applies the PURL `epoch` qualifier, never rewrites title/severity/external id of a row a scanner also reports, and `POST /api/assets/rematch` is now a single-flight background job (202).

### Inventory — remediation basics on asset vulnerabilities (m0024)
- Each asset vulnerability now has an assignee (defaults to the asset owner when the row is created), an SLA due date, and a workflow status (`NEW`, `IN_PROGRESS`, `RISK_ACCEPTED`, `FALSE_POSITIVE`) with reason, who and when. Due date counts from the first report: known-exploited (KEV) 7 days, critical 15, high 30, medium 90, low 180, info none (`SLA_DAYS_*`, `SLA_KEV_DAYS`); it is kept across syncs and restarts only after a reopen more than 30 days after closing (existing open rows get a due date once at start-up). Connectors, reconcile and the matcher never write these fields; the observed `status` stays separate.
- `PATCH /api/assets/{id}/vulns/{vuln_id}` and `POST /api/assets/vulns/bulk` (up to 500 ids). ANALYST may set assignee, due date and NEW / IN_PROGRESS; **RISK_ACCEPTED and FALSE_POSITIVE are ADMIN-only** (blocked when auth is off), need a reason of 10 to 1000 characters, and a risk acceptance needs `accepted_until` within 365 days. Audit `asset.vuln.workflow` (bulk: one line with count and a hash of the ids). A daily scheduler tick returns expired acceptances to NEW (audit `asset.vuln.accept_expired`) and rescores the asset.
- Accepted-risk (until expiry) and false-positive rows score 0 and are listed in the asset's `risk_factors.excluded`; a scanner that reports a row set aside again after it was closed marks it `reported_again`. The asset list takes `overdue=true` and `assignee=`, assets carry `overdue_count`, MCP `get_asset` shows the new fields, and the drawer has a remediation table.

### Inventory — link assets to projects, domains and container images
- An asset can be linked to the code projects, web domains and container images that run on it (`GET/POST /api/assets/{id}/links`, `DELETE /api/assets/{id}/links/{link_id}`, ANALYST; at most 50 per asset; new table `asset_links`). The CVE findings of the latest completed SCA and container scan of a linked project, of the latest web scan of a linked domain, and of a linked image (matched on the normalised image reference, optionally every tag) appear as asset vulnerabilities with source `vgp:`/`vgd:`/`vgi:` and are scored with the asset's context; a later scan that drops a finding closes that report (other reporters keep the row open). A scan with a scanner that errored, was skipped or ran partially, or a web scan that timed out, closes nothing. False-positive, accepted, fixed and waived findings are not projected. SAST, secrets, IaC and pentest findings are not copied; `GET /api/assets/{id}/linked-findings` shows counts by tool and severity of everything the linked targets' scans hold. Removing a link, or deleting the asset, project or domain, closes the reports it projected. The asset drawer has a "Liên kết VulnGuard" section.

### Knowledge base v2: affected ranges and distro releases
- The KB builder keeps every affected range of an OSV record (ordered introduced/fixed/last_affected intervals and explicit version lists) in a new `affected_range` table keyed by the full ecosystem including the release (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`, `Rocky Linux:9`, `AlmaLinux:9`); `advisory` rows stay for older clients and no longer collide between releases. The distro ecosystems (Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux) can be built through the `workflow_dispatch` input / `KB_ECOSYSTEMS`; the daily scheduled build stays at the language ecosystems until the owner's dry run records their size. Ubuntu LTS ecosystems are canonicalised (`Ubuntu:22.04`). The KB workflow fails when any ecosystem fails or is empty, when `kb.sqlite.gz` exceeds `KB_MAX_GZ_MB` (default 400) or `kb.sqlite` exceeds `KB_MAX_SQLITE_MB` (default 1700), and prints per-ecosystem row counts; clients cap the download at `kb_max_download_mb` (default 600) and the unpacked size at `kb_max_uncompressed_mb` (default 1800). OSV zip members with unsafe names or over 20 MB are skipped. `store.lookup_ranges` returns `[]` on a v1 KB.

### Inventory — software identity: PURL, CPE, Wazuh packages (m0020)
- Software rows now carry a canonical Package URL, an OSV ecosystem that includes the distro release (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`, `Rocky Linux:9`, `AlmaLinux:9`, `PyPI`, `npm`, `Maven`, `Go`, …), a normalised lookup name and the deb/rpm source package (new columns on `asset_software`, migration `m0020`, no backfill: rows are replaced on the next sync/import). CPE 2.2/2.3 strings are normalised to 2.3 and stored only when vendor and product are not wildcards. Names and versions are cleaned of control/bidi characters and capped, at most 20 000 software rows per asset.
- The Wazuh connector fetches each agent's packages (`fetch_packages`, default on; `max_packages_per_agent`, default 5000) with the distro release, so Wazuh hosts get PURLs and ecosystems; per-agent failures are shown in the sync message. New dependencies `packageurl-python` and `packaging` (relocked).

### Inventory — reconcile: close what vendors stop reporting; stale assets (m0023)
- After a successful sync, vulnerabilities that this connector no longer reports are closed, but only for hosts the connector declares complete (Qualys: detection list not truncated; Tenable: export not cut at `max_records`; OpenVAS: result list below the row limit; Wazuh: agents whose call succeeded and returned less than a page). A finding another connector still reports stays OPEN. A fetch error, a truncated list or a record error closes nothing. If a run would close more than 50 % of this connector's open findings (and more than 20), nothing is closed and the sync message says so; an ADMIN can re-run with `POST /api/connectors/{id}/sync?force_reconcile=true` (audited). Reconcile is conservative per vendor: a Qualys run whose knowledge-base lookup failed or answered for fewer QIDs closes nothing (findings would carry QID ids instead of CVEs); Tenable only judges reports made inside its export window (`fixed_window_days`); OpenVAS needs the page's `<result_count><filtered>` total to equal the rows returned. Vendor ids are compared in their stored (normalised) form. EDR alert reconcile exists (`alert_scope`, status `closed:not_reported`) but is off for Trellix/Trend Micro until verified per vendor. Wazuh now reports agents it could not query (errors, missing endpoint, beyond the first 500, page limit) in the sync message.
- **Behaviour change:** `assets.last_seen` now means "last reported by a connector or import": a PATCH or a risk recompute no longer moves it. New `assets.source_last_seen` (per source, migration `m0023`, no backfill). An asset with a connector source that no connector reported for `STALE_DAYS` (default 30) is `stale` in the API and shown with a badge; `GET /api/assets?stale=true|false` filters on it (list chip "Stale"); stale assets keep their data but are left out of the risk-band counts of `/api/assets/summary` (reported separately as `stale`). Manual/import-only assets never go stale. Nothing is deleted.
- Start-up backfill (#269): an IP-valued hostname on an asset that already has a different IP keeps that IP and logs the dropped name; its `host:<ip>` key becomes `ip:<ip>` when free; the "renamed asset" count compares normalised hostnames.

### Inventory — add assets by hand and import them (and their software) from CSV
- `POST /api/assets` (ANALYST+) creates one asset with source `manual`; it needs at least one valid hostname, IP or MAC. A match with an existing asset answers 409 with `existing_id` (add `?merge=true` to merge into it). The criticality, exposure, owner and tags you give count as user-set, so connectors do not overwrite them.
- `POST /api/assets/import?kind=assets|software&dry_run=true|false` (**ADMIN only**, also blocked with `AUTH_ENABLED=false`) takes a multipart CSV: UTF-8 (BOM allowed), `,` or `;`, at most **5 MB** (rejected before the body is spooled; new setting `ASSET_IMPORT_MAX_BYTES`), 10 000 data rows, 40 columns, 1 000 characters per cell, no NUL bytes. `dry_run` (default) validates and counts without writing; `dry_run=false` applies in batches of 200 with source `csv_import`. Row errors (bad IP/MAC/enum, control characters, over-long cells) are reported with the line and field (first 100 listed) and do not stop the other rows. Values are stored as text and never evaluated. **Fields a user set by hand are kept**: a row that would change a locked criticality/exposure/owner/tags is skipped for that field unless `override_locks=true` (ADMIN, audited); the dry run lists such rows (`locked_conflicts`) and IP-only rows that match a named host (`ip_only_merges`; those rows never change the user fields of that host). The audit line lists the first 20 `field old->new` changes. Lock/busy errors are retried and a row that still fails is reported with its CSV line and counted in `errors_total`; a failed apply is recorded and audited with `outcome='error'`. Duplicate header columns and unterminated quotes reject the file; identical (name, version) software rows are stored once. Software rows replace the whole `csv_import` software list of each matched asset; rows for unknown hosts are counted, not created. `purl` is validated now and stored when the software-identity change lands. Every import (dry runs too) is recorded in the new `asset_imports` table (file name sanitised, sha256, counts) and audited as `asset.import`.
- The assets page gets "+ Thêm tài sản" and (ADMIN) "⬆ Nhập CSV" dialogs with a preview step and downloadable header templates. The batch writer of the connector sync moved to `scanner/inventory/batching.py` so sync and import share it.

### Exports — scan and web scan CSV neutralise spreadsheet formulas
- The CSV exports of code scans (`/api/projects/scans/{id}/export?format=csv`) and web scans (`/api/webscans/{id}/export?format=csv`) now apply the same cell rule as the inventory export: text starting with `=`, `+`, `-`, `@`, tab or CR gets a leading `'` and control characters other than line breaks and tabs are removed; multi-line descriptions, fix suggestions and remediation text keep their line breaks. Numbers are unchanged.

### Inventory — CSV export of the asset list, safe for spreadsheets
- `GET /api/assets/export.csv` exports the assets matching the list filters (`q`, `tag`, `band`, … ; `limit`/`offset` are ignored) as UTF-8 CSV with a byte-order mark; `include=vulns` writes one row per open asset vulnerability instead. Any signed-in role can export (like the list). Text cells that would start a spreadsheet formula (`=`, `+`, `-`, `@`, tab, CR, also after spaces and in full-width form) get a leading `'`, control characters other than line breaks and tabs are removed (multi-line text keeps its line breaks inside the quoted cell), all fields are quoted, numbers stay numbers; tags and sources are neutralised one by one and joined with `; `. At most 100 000 rows are written (`X-Export-Truncated: 1` and a final `# truncated` row when more match); the response is streamed, `Cache-Control: no-store`, the file name is fixed, one export at a time per user (a second one gets 429; the slot is released as soon as the download ends or the client disconnects), and each export is audited (`asset.export`, `outcome` ok/aborted/error). The assets page has an export button.

### Inventory — asset list searched, filtered and paged in SQL (m0018)
- `GET /api/assets` now filters, sorts and pages in the database: `q` (host, IP, MAC, owner, OS, or a CVE id for assets with that open vulnerability), repeatable `tag` (up to 5), `owner`, `asset_type`, `criticality`, `exposure`, `band`, `source`, `min_risk`, `sort` (`risk`, `hostname`, `last_seen`, `first_seen`), `order`, `limit` (1–1000) and `offset`. The body is still a list; the total number of matches is returned in the `X-Total-Count` header. **Behaviour change:** the default `limit` is 500, so an instance with more than 500 assets gets the first page unless it pages; invalid sort/limit/filter values now answer 422 (unknown query parameters are ignored). `sort=hostname` still defaults to A→Z (`order` defaults to `asc` for it, `desc` for the other sorts). Text matching (`q`, `tag`, `owner`) is case-insensitive for ASCII only (SQLite `lower()`): a stored upper-case non-ASCII value such as `NGUYỄN` is not found by a lower-case search. `/api/assets/summary`, the dashboard and the MCP tools aggregate in SQL instead of loading every asset (MCP `query_assets` returns at most 200). Migration `m0018` adds indexes on `risk_score`, `last_seen` and `lower(owner)`. The assets page gets a search box, tag/owner/type/band filters and a pager.
- A PATCH that sends a value equal to the stored one (owner with extra spaces, an empty criticality/exposure) is no longer a change: it neither locks the field nor appears in the audit line. The audit line lists up to 20 added/removed tags plus their exact counts (`tags_added_count`, `tags_removed_count`).

### Inventory — asset vulnerabilities keep every reporter (m0019)
- An asset vulnerability row (one per asset + CVE) now records who reports it (`asset_vulns.reporters`, migration `m0019`, backfilled once at start-up). The row stays OPEN while any reporter says OPEN; a source closes only its own report, so Qualys marking a finding fixed no longer hides it while Tenable still sees it. A CVSS estimate from the matcher never lowers a scanner value. The asset drawer lists the reporters per vulnerability and `GET /api/assets/{id}` returns them. `source` remains the most recent open reporter. Migration number `m0019` leaves `m0018` to the asset-list indexes.

### Inventory — scheduled connector sync (m0021)
- Each connector can sync on an interval (1 h, 4 h, 12 h, 1 d or 7 d; default manual) set in the connector form or with `PATCH /api/connectors/{id}` `sync_interval_minutes`. The scheduler (60 s tick, off with `VULNGUARD_SCHEDULER=0`) starts due connectors one at a time; failures back the next run off (interval × 2^failures, capped at 24 h or one interval, whichever is longer) and a success resets it. New columns `connectors.sync_interval_minutes/next_sync_at/sync_started_at/consecutive_failures` (migration `m0021`); `GET /api/connectors/scheduler` reports whether the scheduler runs.
- A sync is now claimed with one atomic database update (manual click, scheduler tick and restart cannot start the same connector twice; a second manual click gets 409). The claim carries an owner token and a lease that the running sync renews every `SYNC_HEARTBEAT_SECONDS` (60); a lease older than `SYNC_LEASE_MINUTES` (10) means the owner died and the claim can be taken over. Everything a run writes about its claim (result, failure counter, release) is guarded by its token, so a late run can never clear or fail a newer one. Each run has a hard limit (`SYNC_TIMEOUT_MINUTES`, 120) so a hung vendor cannot hold the one-at-a-time queue, and shutdown cancels running syncs. The start-up reset only clears claims with an expired lease, so a second app process on the same database does not break a live run; after a crash a connector shows `running` until its lease expires (at most 10 minutes), then it becomes `error` and can be started again.
- The database phase of a sync runs in a worker thread with its own session, so a large import (for example 100k Tenable findings) no longer freezes the API.

### Tests — inventory end-to-end
- `tests/test_inventory_e2e.py`: five vendor fixtures synced into one inventory (merged FQDN/short names, separate DHCP hosts, closed vs open vulnerabilities, alerts only from the EDR connector, user-set fields kept across a second full sync) and a pre-fix database (schema fixture from `c819287`) booted twice through the real start-up. Test-only change.

### Inventory — user-edited asset fields are kept (m0017)
- Once a user edits an asset's criticality, exposure, owner or tags, connector syncs no longer overwrite that field (new column `assets.user_set_fields`, migration `m0017`). `PATCH /api/assets/{id}` accepts `release_fields` to hand a field back to the connectors, and the asset drawer marks locked fields ("đặt thủ công") with a link to release them; the drawer now sends only the fields that changed. Existing assets start with nothing locked.

### Inventory — safer asset de-duplication (m0016)
- An IP address no longer merges two assets that have different hostnames (shared DHCP addresses stay two assets, and a sync no longer renames a host to the other one's name). `web-01` and `web-01.corp.local` now match each other (never replacing the qualified name; two different FQDNs never match), MAC addresses are normalised (`AA-BB-…`, `aabb.ccdd.eeff`), blank hostnames and hostnames that are IP addresses are handled, hostnames over 253 characters are unusable (they never merge an observation into a named host by IP); `localhost` and the all-zero/broadcast MAC are placeholders and never an identity key. New column `assets.hostname_short` (migration `m0016`, backfilled once at start-up). The one-time start-up pass also canonicalises stored MACs and moves an IP-valued hostname into `ip`. Existing duplicates are not merged automatically; the start-up log reports how many short-name/FQDN groups are split and how many assets were renamed by the old IP-merge bug, for manual review.

### Inventory — Qualys, OpenVAS and Wazuh write vulnerabilities, not alerts
- Qualys (with Knowledge Base CVE/CVSS lookup in batches), OpenVAS (GMP 22 `refs` and legacy `<cve>`) and Wazuh findings are stored as asset vulnerabilities with CVE, CVSS and status (Fixed/Obsolete close them); the sync ignores `fetch_alerts` for VM connectors, so only Trellix/Trend Micro raise the EDR alert floor. Tenable is muted for alerts too (its export arrives separately). Migration `m0015` moves existing VM rows from `asset_alerts` to `asset_alerts_vm_backup`, removes `unknown:` assets and recomputes all risk once at the next start. **Re-run each VM connector sync after upgrading.**

### Inventory — Tenable.io vulnerabilities come from the bulk export, attached to the right asset
- The Tenable.io connector now reads findings through `/vulns/export` (bounded polling, `Retry-After` capped at 60 s with at most 3 retries, `max_records` cap, 100 MB chunk limit) instead of the host-less `/workbenches/vulnerabilities` aggregate, which could create `unknown:` assets. Each finding becomes a vulnerability on its own asset with CVE, CVSS and state (`FIXED` closes it; no CVE → `TENABLE-<plugin id>`). Tenable no longer writes EDR alerts. New config fields: `fixed_window_days`, `export_timeout_s`, `max_records`; `vulns_path` is ignored. Errors never contain API keys.

### Inventory — vulnerability records with status; scoring counts open vulnerabilities only
- Asset vulnerabilities now carry a vendor id, first/last seen and closed time (migration `m0014`, additive). A closed vulnerability no longer contributes to asset risk, and the asset detail, MCP `get_asset`, dashboard and pentest context list/count open ones. Connectors can emit vendor-neutral findings (`fetch_vulns`), written by the sync with id validation (CVE or `QID-`/`TENABLE-`/`OPENVAS-` ids), CVSS clamping and a per-finding cap of 50 CVEs. A "fixed" report only closes a vulnerability that the same source reported. EDR alert statuses `fixed`/`dismissed`/`false_positive` no longer count as active. No connector is switched yet.

### Connectors — sync no longer sticks at `running`
- Any failure in a connector sync now ends with status `error` and a readable message (the session is rolled back first), also on cancellation. Rows left at `running` by a restart are reset to `error` at start-up. Records with no hostname, IP or MAC are skipped and counted instead of creating `unknown:` assets, and a record that fails to save no longer aborts the batch: work is committed in batches of 200 and a failing batch is replayed record by record (at most 20 errors are listed in the message).

### Security — asset inventory RBAC, audit events, input limits
- **Behaviour change:** deleting an asset (`DELETE /api/assets/{id}`) and recomputing the whole inventory (`POST /api/assets/recompute`) are now ADMIN-only. ANALYST gets 403, and both calls are blocked while `AUTH_ENABLED=false` (same rule as the other admin paths). ANALYST can still edit criticality, exposure, owner and tags. The web UI hides the delete and recompute buttons for non-admins.
- `PATCH`, `DELETE` and `recompute` on assets write one audit line each on `vulnguard.audit.assets` (actor, asset, changed fields; values quoted and truncated, so they cannot inject log lines). The audit helper moved to `api/services/audit_log.py`; PDF export audit output is unchanged.
- Asset `owner` (max 200 chars) and `tags` (max 50, each max 64 chars) are validated on PATCH (422 on violation, control characters rejected, tags de-duplicated case-insensitively). Connector-supplied owner/tags are cleaned and truncated instead of rejected.

### Tests — asset inventory harness
- Shared test harness (`tests/_inventory.py`), vendor fixtures under `tests/fixtures/inventory/` and strict-xfail characterization tests for the known inventory bugs (sync stuck at `running`, vulnerability data stored as alerts, IP-only merges, overwritten user fields, asset RBAC). Test-only change.

### Platform — API image on Python 3.13 (supersedes #257)
- `api/Dockerfile` now uses `python:3.13-slim`. The four scanner locks (`docker/scanners/*.txt`) are compiled for Python 3.13 on Linux (same versions; `typing-extensions` drops out of the pip-audit lock), and CI runs the tests and the scanner venvs on 3.13. Native installs still support Python 3.11+; other images and workflows stay on 3.12. Dependabot no longer proposes Python minor bumps for the image on its own.
- **On-prem note (private CAs):** Python 3.13 verifies TLS certificates more strictly (`VERIFY_X509_STRICT`). The check applies to every outbound HTTPS client with verification on (connectors, SCM, AI endpoints, SMTP). A certificate or private CA that lacks Authority/Subject Key Identifier, or has `basicConstraints` not marked critical, can now fail. For connectors (Wazuh, FortiNAC, ...) the error says the certificate does not meet strict X.509 rules and points to the Troubleshooting page; SCM, AI and SMTP still show the raw OpenSSL error. A private CA that is not strict-compliant must be reissued. Connectors trust only the bundled public CA list, and adding custom CA trust for them is not supported yet. Verification is not relaxed and there is no option to disable it.

### Supply chain — orjson advisories in the checkov lock (#245)
- Four new orjson 3.13.0 advisories (no fixed release; orjson is required by policy-sentry) are recorded as expiring, evidenced ignores in `docker/scanners/audit-ignores.toml`. The reachability probe now records every orjson `loads`/`dumps` call and fails on any `dumps` or any `loads` other than policy-sentry's import-time IAM data load, with positive controls on an IAM-policy fixture. Review date: 2027-03-12.

### Path checks: per-user queue cap (#246)
- One user can have at most 2 directory checks running or waiting (`PATH_CHECK_MAX_QUEUED_PER_USER`); more get HTTP 429 with `Retry-After`. All users together are capped at 32 (`PATH_CHECK_MAX_QUEUED_TOTAL`, HTTP 503). A slot is freed when the walk ends, not when the client disconnects.

### Path policy: configurable walk bounds (#246)
- The directory check for path scans now reads `PATH_CHECK_MAX_DIRS` (default 100000) and `PATH_CHECK_MAX_SECONDS` (default 5) so slow mounts (Docker Desktop, WSL2 `/mnt/c`) can raise them. Out-of-range values stop start-up. A walk that reaches a bound is still refused, and the message now points to these settings.

### Security — knowledge-base signing dependency
- The KB signing job now installs `cryptography` 50.0.2 (was 46.0.3, which had known advisories). The pin is a range, `>=50.0.2,<51`, so the weekly relock keeps the newest 50.x; 51 stays deferred. CI now runs pip-audit on the signing lock too.

### Tests — PDF disk cap test (#246)
- `test_disk_caps_evict_oldest_first` no longer depends on other jobs in the process or on a background sweep: it uses its own job table and recent timestamps.

### Supply chain — relock review
- The Relock pull request body now lists package names that are new in a lock file (a plain-text check in the write job), so a reviewer sees them before merging. The audit report calls packages whose resolved version trails PyPI "behind latest" instead of "capped upstream".

### Supply chain — semgrep smoke scan in the API image (#246)
- The API image build now runs a real offline semgrep scan (bundled rules, small fixture, as the app user) and fails unless it reports a finding and no errors; before, only `semgrep --version` was checked.

### Security — path policy: depth and symlinks (#209)
- A directory chosen for a path scan is now walked (without following symlinks) and refused when, at any depth, it holds a symlink into the app storage or shows the storage under another path; before, installs without `/proc` looked 3 levels down only. A directory too large to check completely (more than 100,000 folders, or 5 seconds) is refused too: choose a narrower folder. The check runs outside the request loop, at most two at a time.
- Bandit, checkov and detect-secrets no longer report from files they reach through a symlink.
- Where a symlinked storage subfolder points is now treated as storage too. A manual Windows/WSL2 test checklist is in `docs/wiki/Installation.md`.

### Supply chain — scheduled relock
- A new `Relock` workflow (weekly and manual) recompiles every hash-locked requirement file with `--upgrade`, adds a pip-audit report and keeps one pull request open from `deps/relock`. Nothing is merged automatically.
- Dependabot no longer opens pip pull requests at all (it cannot write universal locks); `Relock` owns every pip lock. Dependabot keeps docker and GitHub Actions. `scripts/tool-requirements-sqlmap.txt` stays a by-hand bump.
- Repository setup: enable "Allow GitHub Actions to create and approve pull requests". Pull requests opened by the workflow get the CI run only; close and reopen one to run the other checks.

### Security — OOB collector hardening (#214)
- The lab OOB collector refuses callbacks (403) when `VG_OOB_WRITE_KEY` is empty and logs a warning at start; set a key (and the same value in `PENTEST_OOB_WRITE_KEY`), or `VG_OOB_ALLOW_UNKEYED=1` for tests only. Recorded `Host` values are cut to 255 characters, and the write tag is also masked (by the API and in egress gateway log lines) when it is partly or fully percent-encoded. Restart the `oob-collector` container to pick this up.

### Supply chain — locks and updates (#211)
- Dependency locks: fastapi 0.165.1, pydantic-settings 2.16.4 and openai 3.63.0 (app); fastapi 0.165.1 for the coworker host on Python 3.11+ (3.9 and 3.10 are still supported); checkov 3.4.14; filelock 4.3.2 in the image pip-audit lock.
- The native scanner locks are now constrained to the image locks, and lock file comments only use repository-relative paths.
- `run_demo.sh` and `coworker_host/run.sh` no longer upgrade pip. The docs describe the pinned nuclei-templates refresh instead of a self-update.
- Dependabot ignores packages that checkov and semgrep pin upstream.
- With fastapi 0.165.1 the OpenAPI schema of file upload fields also carries `format: binary`.

### Security — log redaction follow-ups (#208)
- Secret query and form parameters are also masked when their name or the `=` is percent-encoded (up to three layers, any case), which includes `name=value` pairs inside request path segments. When part of a request path is masked, the access log shows the route template (for example `/api/scans/{scan_id}/report`) instead, and the fallback that drops a path now masks the log message as well.

- Supply chain (#191): native installers install the Python scanner CLIs from hash-locked files, each in its own venv; nuclei templates are installed from a commit-pinned, sha256-checked archive (no template update at install or build time; an existing user-managed `~/nuclei-templates` is kept); install hints no longer suggest running a remote script; the Security self-scan workflow installs its tools from hash-pinned packages and checksummed releases.

### Security — AI settings follow-ups (#215)
- Saving a change to where an AI provider's secrets are sent (such as `base_url`, `endpoint`, `deployment`, `region`, `project` or `location`) is now refused until the stored key and other secrets of that provider are entered again or cleared; this applies to `/api/ai/config` and `/api/ai/settings`.
- Secret-like keys under the `hybrid` and `privacy` sections are encrypted at rest and never returned, like provider secrets; values already stored in plain text are encrypted at start-up or on the next save. If such a value was stored before, rotate it.

### Security — lab OOB collector limits (#214)
- The lab OOB collector (`eval/lab/targets/oob-collector`) now drops the least recently written token when it is full instead of ignoring new ones, and hits expire an hour after the last write. A configured write key is still required before anything is recorded. Restart the `oob-collector` container to pick this up.

### CI — hash-locked installs in KB build and bench (#211)
- The knowledge-base build job and the `pentest-bench` workflow install Python packages only from hash-locked requirement files and no longer upgrade pip at run time. Job names, triggers and the signing job are unchanged.

### Security — OOB follow-ups (#197)
- The egress gateway masks the OOB write tag in its own log lines (the events sent to the API are unchanged). When the in-process OOB collector is full it drops the least recently written token instead of ignoring new ones, and hits expire after an hour. New ADMIN-only `GET /api/pentest/oob/status` returns the code and time of the start-up collector self-check.

### Fixed — plugin host: registry checks and AI provider saving (#203)
- Each plugin registration must now add exactly the declared entry to the scanner, tool label, AI provider, report kind, route or navigation registry and change nothing else; otherwise the registries are restored and the plugin is disabled. Signed plugins still run in-process with full rights: these checks are not a sandbox.
- AI providers added by a plugin can be saved through the AI configuration and per-user credential APIs. A removed plugin's credentials are refused without being opened, and an administrator can still save and switch the configuration.
- Secret-like fields (such as `token`, `client_secret`, `password`) in any AI provider section, built-in ones included, are now encrypted at rest and never returned by `/api/ai/config` or `/api/ai/settings`; values already stored in plain text are encrypted at start-up or on the next save. If such a value was stored before, rotate it.

### Security — path policy follow-ups (#192)
- Path scans and File Assistant also refuse the app storage when it or one of its subfolders is reachable under another path (for example a Docker `SCAN_WORKSPACE` that contains the app folder, or points into `storage`); a warning is logged at start-up. Leftover SCM clones in `storage/scm_work` older than 10 minutes are removed at start-up (leftovers in the old location are only reported). For a path under an allowed folder, the refusal now says why.

### Fixed — uvicorn access log (#189)
- The log redaction filter keeps the arguments of a log record when masking them one by one gives the same line, so uvicorn's access log prints again instead of "--- Logging error ---"; secrets in the query string and long tokens in the path stay masked.

- OC-7: the sidebar is driven by one registry (`web/nav-registry.js`) for feature flags and role-based hiding, and lists navigation entries of loaded plugins; without plugins the menu is unchanged.
- OC-6: the app loads signed plugins at start-up (none can load while no publisher key is configured): plugin API facade, routers under `/api/p/<id>/` with a role check, `VG_PLUGINS_DIR`, extension registries frozen after loading, `/api/features` additionally reports `core_version`, `plugin_api`, `nav` and `plugins`, and plugin report templates reject hardlinks and unsupported files.
- OC-5: loader for Ed25519-signed first-party plugins (`docs/PLUGINS.md`); not called by the app yet and no key is trusted. The knowledge-base signature check shares it and now rejects small-order keys.

### Fixed — IaC scan with a small time budget (#198)
- When half of the checkov time ceiling is below `IAC_TIMEOUT_S` (with the defaults: `SCANNER_TOOL_BUDGET_S` under 660 or `IAC_TIMEOUT_MAX_S` under 600), Terraform projects are scanned in one combined pass instead of two shortened ones.

### Changed — report kind registry (OC-4)
- PDF report kinds are now registered in `scanner/pdf/report_registry.py`, which also accepts additional kinds with their own template directory; the built-in kinds, output and errors are unchanged.

### Fixed — admin-only navigation and server logs (#178)
- The Co-work and File Assistant menu items show only to a signed-in ADMIN (and when the module is enabled); File Assistant server logs record a redacted, single-line error summary.

### Security — scanner follow-ups (#172)
- Setting `owner_email` on an SCM repo now requires sign-in; SCM repos are now cloned under the app storage directory (`storage/scm_work`), and path scans reject any directory that is inside or contains the storage directory or SCM clones; the gitleaks result is `partial` when files over its size limit are skipped.

### Security — OOB collector write key (#179)
- **Operator action** if `PENTEST_OOB_WRITE_KEY` was set on a build older than #177: upgrade the API and collector, set a new key on both, then remove the old one from stored data with `python -m scripts.scrub_legacy_oob_key` (dry-run, then `--apply`) and clean up old reports and logs. Runbook: `docs/PENTEST_AGENT.md`, "Rotating the collector write key".
- The API checks the collector at start-up and before each SSRF validation; a mismatch is reported as `pentest OOB self-check: <code>` and the validator returns `inconclusive` without target traffic.
- Callback tags are masked in the injection-signal and tool-error log lines and in the HTTP client request log lines.

### Fixed — IaC scan limits (checkov, #185)
- Projects with kustomize files are scanned (overlays are not rendered; the scan is `partial`), the checkov time budget grows with the number of IaC files (`IAC_TIMEOUT_*`) with Terraform scanned in its own pass (second, with the time the first left unused) so a timeout keeps the other pass's findings, and the framework probe is bounded.

### Changed — scanner registry (OC-2)
- Scanners and their display labels are now registered in `scanner/registry.py`; the built-in set, order and behaviour are unchanged.

### Changed — AI provider registry (OC-3)
- Cloud AI providers are now listed in one registry (`api/services/ai_providers.py`); provider tuples and client dispatch derive from it. No behaviour change.

### Added — contributor agreement and open-core note (OC-0a)
- Added `CLA-INDIVIDUAL.md`, `CLA-ENTITY.md` and `CONTRIBUTING.md`; `COMMERCIAL-LICENSE.md` and the README now describe the CLA and the planned open-core/plugin model (documentation only).

### Security — native installer downloads (Refs #178)
- `scripts/setup.py` installs only pinned releases whose sha256 matches the publisher's checksum, no longer runs remote install scripts, and asks you to install Ollama manually.

### Added — CLA check (OC-0b)
- Pull requests are checked against `.github/cla/signatories.json`, read from the base branch (workflow `CLA`).

### Fixed — IaC scan completeness (checkov)
- checkov framework runners now run sequentially, so a runner that stops unexpectedly makes the scan report an error instead of completing without its results.
- The scan is marked `partial` when a framework expected from the target files (Terraform, Kubernetes, Dockerfile) has no results.

### Fixed — review follow-ups
- Lockfiles (`api/requirements.txt`, `requirements-dev.txt`) re-compiled with `--universal`: platform markers are back, so a native Windows install resolves again.
- Native installer (`install/install.sh`) checks a pinned sha256 for every binary it downloads and installs grype from a pinned release.
- File Assistant returns fixed error codes (`fa_internal`, `fa_stream_error`, `fa_model_error`, `fa_chunk_error`, `fa_bad_message`); details stay in the server log.
- Docs and UI: File Assistant is ADMIN-only and its sessions are shared between admins; the login page no longer names the initial-credential file.

### Changed
- **File Assistant bật mặc định (D-8 đảo lại)**: `FEATURE_FILE_ASSISTANT` mặc định đổi từ `false` → `true` vì UI + WebSocket streaming đã hoàn thiện (#165). Admin/env vẫn tắt được bằng `FEATURE_FILE_ASSISTANT=false`. Bảo vệ không đổi: auth/RBAC, chặn Origin, path-traversal (allow-list roots) vẫn áp dụng; `AUTH_ENABLED=false` vẫn khoá File Assistant (403).

### Security
- Hardened scanner isolation from scanned content.
- Bounded scanner resources and file discovery: capped scanner output, per-tool wall-clock budget, symlink-free bounded file discovery, clone size limit, report recipient restricted to the caller unless ADMIN.

### Added — AI PR-7: tài liệu, runbook, deprecation (Refs #109)
- **Tài liệu (VI+EN)**: `docs/wiki/AI-Per-User-Keys.md` (vai trò, thêm/xoay/thu hồi khoá, thứ tự chọn khoá, policy, mã lỗi, giới hạn đã biết), `AI-Kiro-Bedrock-IAM-Identity-Center.md` (permission set `BedrockInvoke`, tạo Bedrock API key short/long-term, quota + cross-region; mục chưa có nguồn AWS chính thức ghi rõ **chưa xác minh**), `AI-Key-Rotation-Runbook.md` (xoay khoá AI, xoay secret key bằng `VULNGUARD_SECRET_KEY_PREVIOUS` + `reencrypt_all`, backup và secret key cất riêng, phạm vi: secret hộp chung KHÔNG được xoay tự động). Con trỏ ở README, Home, Sidebar, Configuration, Features, API-Reference, Troubleshooting.
- **Deprecation (không đổi hành vi)**: `GET/PUT /api/ai/config`, `GET/PUT /api/ollama/endpoint`, `PUT /api/ollama/active-model`, `GET/PUT /api/ollama/vision-model`, `GET /api/ollama/health` trả thêm `Deprecation: true`, `Sunset: Wed, 31 Mar 2027 00:00:00 GMT`, `Link: <thay thế>; rel="successor-version"` và log WARNING `vulnguard.deprecation` một lần/route/process. Gỡ không sớm hơn **2027-03-31**. `/api/ollama/models|pull|models/{name}` chưa deprecated (Settings › AI còn dùng).
- **#109 LOW**: `policy.base_url_allowlist` được kiểm từng mục khi lưu (`host`, `host:port`, `*.suffix`; không scheme/path/userinfo/wildcard giữa chuỗi) → 422 khi sai.

### Added — #101 PR-B: smoke scanner trong image CI
- `python -m scanner.scanners.selftest` chạy từng scanner đóng gói (semgrep bundled rules, bandit, checkov, hadolint, gitleaks, detect-secrets, trivy-iac + `--version` của trivy/grype/pip-audit) trên fixture có lỗi đã biết và đòi số finding tối thiểu; bước mới trong job `pdf-docker` (amd64 + arm64, non-root, rootfs read-only, không mạng). Tool hỏng im lặng (vd gitleaks 8.18.4 từ chối `--quiet`) làm CI đỏ.
- Mọi check bắt buộc đạt (#120 đã sửa gitleaks `--quiet` và trivy-iac); selftest vẫn hỗ trợ `--xfail` cho trường hợp tạm. trivy SCA/pip-audit cần tải DB nên chỉ kiểm `--version`.

### Fixed — #101 PR-A: sửa 12/13 bundled semgrep rule
- 8 rule không bao giờ khớp (`sql-injection-format`, `subprocess-shell-true`, `pickle-loads`, `yaml-unsafe-load`, `weak-hash-md5`, `weak-hash-sha1`, `open-with-user-input`, `requests-with-user-url`) vì các `pattern` thay thế bị AND thay vì `pattern-either`; 4 rule khớp thiếu/thừa (`sql-injection-string-concat` bỏ sót `"…'" + x + "'"`, `hardcoded-password-variable` bỏ sót `DB_PASSWORD = "…"` và báo nhầm tên biến môi trường/URL, `flask-debug-true` bỏ sót `app.run(host=…, debug=True)`, `os-system-injection` báo nhầm lệnh hằng). `django-debug-true` giữ nguyên.
- Thêm 13 fixture chú thích `tests/fixtures/semgrep_rules/<rule-id>.py` (`# ruleid:` / `# ok:`) và `tests/test_semgrep_bundled_rules.py` (validate YAML, mỗi rule phải có fixture, khớp chính xác không thiếu/thừa, mỗi rule ≥1 true positive). Job `test` của CI cài semgrep từ `docker/scanners/semgrep.txt` và đặt `VG_REQUIRE_SEMGREP=1` để test không bị skip âm thầm.
- Lưu ý: semgrep mặc định bỏ qua thư mục `tests/` khi quét thư mục, nên test copy fixture ra thư mục tạm.

### Security — #101 PR-C: audit lock scanner + probe khả năng khai thác
- CI `test` chạy `scripts/audit_scanner_locks.py`: `pip-audit` trên cả 4 lock `docker/scanners/*.txt`, **chặn merge** với advisory chưa ignore. Ignore có hạn (`docker/scanners/audit-ignores.toml`, hết hạn 2027-02-26, tối đa 120 ngày), bắt buộc `reason`/`evidence`, gắn với `package==version` (bump ⇒ mở lại), cảnh báo khi ignore đã cũ. 14 advisory hiện có đều do semgrep (mcp 1.29.0, opentelemetry-api 1.37.0, wcmatch 8.5.2) và checkov (asteval 1.0.6, ecdsa 0.19.2, soupsieve 2.10) tự pin.
- `scripts/scanner_reachability/{sitecustomize,check}.py`: probe `sys.setprofile` chạy argv semgrep/checkov thật trong image `pdf-docker` (offline bắt buộc; registry `continue-on-error`) và FAIL nếu code của mcp / wcmatch / `TraceState.from_header` / `extract` / soupsieve / bs4 / ecdsa được *thực thi* khi quét (import — có frame `<frozen importlib` trên stack — thì được). Probe có positive control (semgrep `core_runner`, checkov `runner_registry` phải có RUN>0; mcp phải có IMPORT>0; semgrep phải ra ≥1 kết quả) nên không thể 'xanh giả'. **Phát hiện:** `wcmatch.globmatch` CÓ chạy (~650 lần) ở lượt registry (glob `paths:` của rule), 0 lần ở lượt bundled → ignore wcmatch được viết lại thành 'reachable ở chế độ online' (glob registry hiện ≤2 sao). **Sửa lỗi thật:** `run_command` khi hết timeout giờ giết CẢ process group (SIGTERM → SIGKILL sau 3 s; trước đây tool bị bỏ mặc, vẫn đốt CPU) và scan báo lỗi timeout; lượt registry của semgrep bị BỎ (bundled vẫn chạy, và đánh dấu cảnh báo → scan "partial") nếu glob `paths:` của rule có hơn 3 ký tự đại diện — mỗi `*` (kể cả từng `*` trong `**` kẹp giữa literal hay `******`; chỉ segment đúng bằng `**` là globstar thật và không tính), `?`, `[` và `{` tính 1 (nên `a**a**a**a**a**b` = 10, `a**a**a**b` = 6) — hoặc glob dài hơn 200 ký tự. Lượt registry lỗi hoặc hết thời gian cũng không còn làm mất finding bundled: scan trả về "partial". Theo dõi #121 cho asteval. Ignore vì vậy tự kiểm chứng khi bump semgrep/checkov. Ghi chú: `.github/dependabot.yml` nhắc kiểm lại ignores. Tài liệu: Security-and-Data-Flow.

### Fixed — AI PR-6 verify (S1/S2)
- **S1**: khoá Azure OpenAI định dạng mới (84 ký tự base62, `…JQQJ99…`) được che ở mọi đường dùng chung `_SECRET_PATTERNS` (prompt triage/pentest/Co-work, log, thông điệp lỗi, transcript Pentest): pattern cấu trúc `52+JQQJ99+26` và `api-key`/`AZURE_OPENAI_API_KEY` + 80–90 ký tự base62 (đều tuyến tính).
- **S2 giá**: `ai_prices` khớp model id CHÍNH XÁC (sau chuẩn hoá tiền tố provider/hậu tố phiên bản-ngày), không khớp chuỗi con/tiền tố nữa — `o3-pro` ($20/$80) và `o3-deep-research` ($10/$40) không còn bị tính như `o3`. Model lạ → mức đắt nhất của họ provider (anthropic/bedrock $5/$25, openai-family $20/$80, gemini/vertex $5/$30); không rõ provider → đắt nhất toàn bảng.
- **S2 Azure**: tên deployment do user đặt không còn quyết định allowlist/giá. ADMIN ánh xạ `policy.azure_deployment_models {"<resource>/<deployment>": "<model thật>"}`; chưa ánh xạ = `unmapped/<deployment>` (không khớp allowlist cụ thể, giá openai-family đắt nhất). Probe lấy model nền Azure báo về (`real_model`) và từ chối `NO_MODEL_ACCESS` nếu không nằm trong allowlist; Meter tính giá theo model đắt hơn giữa ánh xạ và model Azure báo về. **Lưu ý nâng cấp:** deployment Azure chưa ánh xạ nên tính giá đắt cho tới khi ADMIN ánh xạ; allowlist cụ thể (không phải `azure_openai:*`) chặn deployment chưa ánh xạ.

### Fixed — AI PR-6 re-verify
- Probe và Meter kiểm allowlist Azure theo id gốc HOẶC id đã chuẩn hoá (`gpt-4o-2024-08-06` khớp mục `azure_openai:gpt-4o`; `gpt-4o-mini-…` không khớp; chỉ áp cho Azure). `policy.azure_deployment_models` giờ là REPLACE khi lưu (ADMIN xoá được mục; `{}` xoá hết; giá trị `null` xoá một mục; không gửi key = giữ nguyên). Marker `unmapped/<tên>` được giữ qua chuẩn hoá giá → luôn tính mức đắt nhất dù tên trông rẻ; chuẩn hoá chỉ bỏ tiền tố provider đã biết (`openai/`, `anthropic/`, `google/`, `azure/`…), không bỏ mọi `xxx/`. Ghi chú: `PUT /api/ai/config` (legacy) vẫn nhận `policy` (chỉ ADMIN).

### Added — AI PR-6: mở rộng provider (Refs #109)
- **Provider mới** (qua `resolve()`/`open_client()`, family `openai` nên Pentest `LLMDriver`, triage, probe, Meter dùng chung): **Azure OpenAI** (`azure_openai`: key theo deployment, hoặc Entra client-credentials cho org; tham số `endpoint`/`deployment`/`api_version`/`tenant_id`/`client_id`), **Gemini API** (`gemini`, endpoint OpenAI-compatible cố định của Google), **Vertex AI** (`vertex`, chỉ ADMIN/org: service-account JSON; tham số `project`/`location`), **OpenAI-compatible** tuỳ chỉnh (`openai_compatible`, chỉ ADMIN: `base_url` + `model`). **OpenRouter** giữ nguyên (đã hỗ trợ), nhãn usage/`ai_provider` theo provider thật. Không có Kiro/Copilot/GitHub Models (D5/D6); công ty dùng Kiro: Bedrock API key theo người qua IAM Identity Center (hướng dẫn ở PR-7).
- **User (BYOK)**: thêm `azure_openai` (user chỉ đưa TÊN resource + deployment + api_version; host `https://<resource>.openai.azure.com` do server dựng, đổi endpoint qua PATCH không được) và `gemini`. `vertex` / `openai_compatible` / Entra chỉ cấu hình org (D4). Token OAuth `sk-ant-oat…` bị từ chối ở MỌI đường lưu (user và `PUT /api/ai/config`) với `AI_KEY_UNSUPPORTED`.
- **An toàn đích gửi khoá**: `api/services/ai_provider_params.py` kiểm chặt endpoint Azure (`<resource>.openai.azure.com|cognitiveservices.azure.com|openai.azure.us`, không path/port/userinfo/query), deployment, api-version, GUID tenant/client, project/location GCP, base_url — khi lưu, khi test và LẠI lúc dựng client. Host dựng từ nhãn đã kiểm (không nối chuỗi thô). Azure/Vertex/OpenAI-compatible đi qua `url_guard` (resolve + deny-list + **ghim IP** ở mỗi request, không redirect, `trust_env=False`); Gemini/OpenRouter (host cố định) dùng client không proxy env, không redirect. `classify()` nhận ra guard bị SDK bọc (`APIConnectionError.__cause__`) → `BAD_BASE_URL`. Các tham số mới (`tenant_id`, `client_id`, cùng `endpoint/deployment/api_version/project/location/base_url`) nằm trong **envelope** của credential: sửa DB không đổi được nơi khoá được gửi tới.
- **Token ngắn hạn không thêm SDK** (`api/services/ai_oauth.py`): Entra → `login.microsoftonline.com`, Google SA → JWT RS256 ký bằng `cryptography` gửi tới `oauth2.googleapis.com` (host cố định; `token_uri` trong file bị bỏ qua), cache RAM tới hết hạn − 60s, lỗi chuẩn hoá (`INVALID_KEY`) không kèm body provider.
- **Probe**: mã chuẩn hoá như cũ; Azure/Vertex bỏ bước liệt kê model (khoá theo deployment / không có `/models`), endpoint OpenAI-compatible không có `/models` (404/405) vẫn probe chat + tools. Danh sách model: `STATIC_MODELS` thêm Azure/Gemini/Vertex; Gemini lấy từ API (bỏ tiền tố `models/`).
- **Config**: `ai_config.json` thêm section `azure_openai`, `gemini`, `vertex`, `openai_compatible` (key mã hoá như các provider khác; `public_config` không trả key, hint Vertex rỗng); `_TEST_FIELDS` của `POST /api/ai/test` nhận `endpoint/deployment/api_version/tenant_id/client_id/project/location` (đổi nơi gửi ⇒ phải gửi lại key). `policy.custom_base_url=off` chặn cả `openai_compatible.base_url`.
- **Giá/Meter**: `ai_prices.py` thêm `gpt-4o-mini`, `gpt-4.1(-mini)`, `o3`, `o4-mini`, `gemini-2.5-pro|flash|flash-lite`, `gemini-2.0-flash` (ước lượng, tier đắt); model lạ — kể cả tên deployment tuỳ ý — vẫn tính giá bảo thủ. Mẹo: đặt tên deployment Azure theo model (vd `gpt-4o`) để ước lượng đúng.
- **Che secret**: thêm `ya29.…` (Google access token), refresh token `1//…`, Entra client secret (`…8Q~…`); key Gemini `AIza…`, `sk-or-v1-…`, Azure `api-key`, SA JSON (`private_key`/`private_key_id`/email) đã có từ PR-0/PR-2. Hint của SA JSON là `json` (không lộ ký tự cuối file).
- Chưa làm (có chủ đích): Vertex bằng Workload Identity Federation (chỉ SA JSON), Azure Entra qua managed identity, kiểm tier trả phí của Gemini API (free tier có thể dùng dữ liệu để huấn luyện — admin nên đặt policy `allowed` theo provider), tile UI cho provider mới (PR-5).

### Added — AI PR-3b: backend cloud cho Co-work (A1, Refs #109)
- **`CloudToolBackend`** trên `LLMDriver` với tool-calling native (Anthropic / Bedrock / OpenAI-compatible): `find_files`, `list_dir`, `read_file`, `write_file`, `exec`; kết thúc bằng end-turn của model. Hết `409 AI_COWORKER_CLOUD_UNAVAILABLE`: route cloud (theo Settings › AI) giờ chạy thật; vẫn **không bao giờ** lặng lẽ chạy local thay cloud (và ngược lại).
- **Transcript phía server** (`agent_conversations.transcript`, append-only) + route ghim theo hội thoại (`route_kind/provider/model/ai_credential_id`, `owner_user_id`). Endpoint mới `POST /api/coworker/agent/conversations/{id}/step` nhận `{message}` | `{approve: pending_id}` | `{reject: pending_id}` | rỗng (tiếp tục); mọi trường khác (lịch sử, assistant/tool turn, `approved.args`, provider/route) bị bỏ qua. `GET …/conversations/{id}/route` (đọc-chỉ: chạy ở đâu và vì sao) và `GET …/route-preview`. Hội thoại của người khác = 404; hàng cũ (owner NULL) không step được.
- **Pending action do server giữ** (`agent_pending_actions`): id gắn với hội thoại + chủ; id lạ/của người khác/đã dùng → 409 `AI_PENDING_INVALID`; args thực thi luôn là args server đã lưu. `/step` stateless cũ chỉ còn cho backend local và cũng yêu cầu `pending_id` (web/agent.html đã cập nhật); với route cloud nó trả 409 `AI_COWORKER_USE_CONVERSATION_STEP` (lịch sử do client gửi không bao giờ lên cloud).
- **Điểm ra duy nhất `coworker_cloud_send()`**: che secret + PII (`scanner.cloud_ai.redact`) system prompt/skill và MỌI message trước khi chạm driver — bắt buộc, không phụ thuộc cờ privacy. Kết quả tool bọc `<workspace_data>` kèm lời nhắc "dữ liệu, không phải chỉ dẫn"; quét `injection_guard` → chú thích cho model + cờ UI; confirm `write_file`/`exec` kèm banner "đề xuất sau nội dung đáng ngờ" + host ngoài. Đường dẫn nhạy cảm (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/`, `.aws/`, `.git/config`, `.npmrc`, `.pypirc`, `*kubeconfig*`, `*.kdbx`…) trong route cloud → `awaiting_confirmation`, chưa gửi gì trước khi duyệt. Ảnh luôn do model vision LOCAL mô tả, chỉ text lên cloud (D15). `write_file` chứa marker che (`[REDACTED…]`, `[EMAIL]`, `[CCCD]`…) bị từ chối (D16).
- **Giới hạn**: trần observation, ngân sách upload 2 MB/hội thoại (`AI_UPLOAD_BUDGET`), trần 60 lần gọi model (`AI_STEP_CAP`), tin nhắn ≤ 20000 ký tự. Meter/quota/usage `feature='coworker'` như các call site khác; audit `vulnguard.audit.ai` (`coworker_call`, `coworker_action`) chỉ ghi id, không ghi nội dung.
- **Verify fixes (PR #118)**: (B1) `redact_egress()` thay `redact()` ở điểm ra: che `KEY=value`/`key: value` có/không nháy cho tên giống khoá (password/passwd/pwd/secret/token/api_key/access_key/private_key/client_secret/auth/cookie/session/webhook…), AWS secret key, `Authorization`/`Bearer`/`Basic`, `Cookie`/`Set-Cookie`, webhook Slack/Discord/Teams, URL có userinfo, `.netrc`/`.pgpass`, `curl -u/-b`, secret k8s, token có tiền tố (Stripe, npm, GitLab…), JWT/PEM; tái dùng `api.log_redaction.mask` (PR-2), xử lý từng dòng, regex tuyến tính, idempotent. (B2) coworker_host trả `resolved/symlink/hardlink` cho `/fs/file(_b64)`; cổng đường dẫn nhạy cảm xét đường dẫn yêu cầu VÀ đường dẫn thật (symlink/hard link/host cũ không báo meta ⇒ cần xác nhận, nội dung chưa lên cloud), danh sách mở rộng (`.kube`, `.docker/config.json`, `.git-credentials`, `.netrc`, `.pgpass`, keychain, profile trình duyệt, password manager, `*.tfstate`/`*.tfvars`, gcloud/azure/ssh/aws/gnupg, `.env*`…). (S1) approve trên cloud cần `ack` = `confirm_token` của đúng pending; pending rủi ro (đọc file nhạy cảm / sau nội dung đáng ngờ) cần thêm `explicit=true` và bị từ chối nếu `auto=true` (UI tự-duyệt không được bỏ qua — PR-5b phải ẩn nút này). (S2) pending hết hạn sau 15 phút (409 `AI_PENDING_EXPIRED`, hội thoại tự phục hồi). (S3) D16 áp cho cả `exec`. (S4) khoá hội thoại chỉ trong một process (đã ghi chú; launcher `--workers 1`, đa worker cần cột `version`/advisory lock).
- **Re-verify fixes (PR #118, vòng cuối)**: `redact_egress` thêm flag CLI (`--requirepass`, `--password=`, `-a` của redis-cli, `-pXXX` của mysql), `PGPASSWORD=`, URI MongoDB/`user:pw@` (che TRƯỚC luật PII), hash htpasswd/shadow (`$apr1$`, `$2y$`, `$6$`, `{SHA}`), cookie jar Netscape + `name<TAB>value` + cookie export JSON, `.netrc` nhiều dòng. Giảm che nhầm: từ khoá phải ở cuối tên khoá và bắt đầu một từ (không `bypass`), bỏ qua kiểu/annotation (`db: Session = Depends(..)`), lời gọi/thuộc tính/chỉ mục (`os.environ[..]`, `requests.Session()`), placeholder (`${VAR}`, `<token>`, `{tok}`), enum/nhãn trong code, chú thích; mã nguồn thật của repo đổi < 0,03% dòng (test chặn ngưỡng 0,1%). Dòng > 30 000 ký tự cắt tại khoảng trắng (không giữa `key=value`/nháy), khối đặc không phân cách bị che nguyên khối — an toàn với mọi giá trị `_LINE_CAP`. `coworker_host` không còn tác dụng phụ filesystem khi import: thư mục dữ liệu + token tạo lười khi host chạy (`startup`) hoặc khi cần (`get_token()`, `COWORKER_TOKEN` lười qua `__getattr__`).
- **Fix round cuối (PR #118)**: che `proxy_set_header X-Api-Key <v>` (hồi quy: trước đây dựa vào `log_redaction._BEARER` đã bỏ khỏi đường che; nay có luật header dấu cách riêng), `docker/podman login -p <pw>` (cùng `--password <pw>`/`--password=<pw>`), `.npmrc` `_password=`/`_auth=`/`:_authToken=` (luật "kiểu/annotation" chỉ áp cho `key: Type`, không cho `key=base64`; `//` chỉ là chú thích khi theo sau là khoảng trắng). IP nội bộ chỉ che khi là IPv4 RFC1918 đủ 4 octet (không che `10.0`, loopback, metadata). Che nhầm trên mã repo: 0,034% dòng (test chặn 0,1%, tính cả dòng IP).
- Migration idempotent: 6 cột `agent_conversations` + bảng `agent_pending_actions`. Skill-router `/route` luôn local.

### Added — AI PR-3: khoá AI theo từng user, policy, precedence, hạn mức, audit (Refs #109)
- **API user** `/api/me/ai-credentials` (list/create/PATCH/`PUT …/secret`/DELETE/`POST …/test` + `POST …/test` cho key chưa lưu): tạo = probe (PR-4) rồi mới lưu; không endpoint nào trả key/ciphertext; credential của người khác (kể cả ADMIN) = 404. VIEWER 403 (D10). User chỉ chọn provider `anthropic|bedrock|openai|openrouter`, không đặt được `base_url`/`aws_profile`; từ chối token OAuth `sk-ant-oat…`.
- **ADMIN**: `GET /api/ai/credentials` (metadata: chủ, provider, …4 ký tự cuối, trạng thái, lần dùng cuối, usage 30 ngày), `POST /api/ai/credentials/{id}/revoke`; không đọc/test/dùng key của user. `GET /api/ai/usage?scope=me|all&days=` (me: ANALYST+ADMIN; all: ADMIN). `GET/PUT /api/ai/settings` (policy chỉ ADMIN; `policy_public` cho mọi role). `GET /api/ai/models?credential_id=` cho chủ key.
- **Policy** (`ai_config.json › policy`): `byok allowed|required|off`, `fallback_to_org`, `allowed` (glob `provider:model`), `org_quota {usd_per_user_month, rpm_per_user}` (mặc định không giới hạn), `user_quota_own_keys.rpm_per_user` (120), `scheduled_jobs_credential org|owner|local_only`. Mặc định giữ nguyên hành vi cũ.
- **Precedence trong `resolve()`**: credential đã ghim → default của người khởi chạy → key org (nếu policy cho + còn hạn mức) → `Refuse(AI_NO_CREDENTIAL|AI_QUOTA|AI_NOT_ALLOWED|AI_CRED_REVOKED|AI_CRED_FORBIDDEN)`. Không bao giờ rơi sang key khác giữa job; key của user không phục vụ job hệ thống/lịch trừ policy `owner` + đúng chủ lịch; key admin không phục vụ người khác.
- **Ghim**: `scans.ai_credential_id` (+ `ai_sched_policy`/`ai_sched_owner_id` cho job lịch), `pentest_runs.ai_credential_id` (resume dùng lại đúng id; thu hồi/hết hạn mức giữa run → `PAUSED` + `AI_CRED_REVOKED|AI_QUOTA`, chủ re-pin bằng `PUT /api/pentest/runs/{id}/ai-credential` rồi resume từ checkpoint), `scan_schedules.created_by_user_id` + `ai_credential_policy`. Cột mới thêm bằng ALTER idempotent; id credential không xuất hiện trong API/báo cáo.
- **Usage + quota**: `Meter` gắn vào `LLMDriver.create` và `CloudAnalyzer`: kiểm credential/policy/rpm/quota TRƯỚC mỗi lần gọi, ghi `ai_usage_events` (credential_id + scope, không secret) SAU; giá ước lượng `api/services/ai_prices.py` (model lạ tính giá bảo thủ, không miễn phí). Purge usage 180 ngày, credential revoked/disabled 30 ngày.
- **Vòng đời user**: vô hiệu hoá / hạ VIEWER / xoá user → credential `disabled` ngay (xoá secret). Audit `vulnguard.audit.ai` ghi credential id + 4 ký tự cuối, không ghi key.
- **Co-work (A1)**: resolver định tuyến theo `mode` + `hybrid.tasks.coworker` (mặc định `local`); route ghim theo hội thoại (`pinned_route_kind`): local ghim vẫn local khi Settings sang cloud, cloud ghim bị `AI_ROUTE_CHANGED`/`AI_CRED_REVOKED`/`AI_QUOTA` (không đổi sang local/key khác); cloud cần model đã qua probe tool-calling (`AI_CLOUD_NO_TOOLS`). **Backend cloud là PR-3b**: tới lúc đó Co-work cloud bị từ chối (`AI_COWORKER_CLOUD_UNAVAILABLE`, HTTP 409), không bao giờ lặng lẽ chạy local thay.
- `RouteRefused` → HTTP 409 `{code, message_key}` toàn cục.
- **Verify fixes (PR #116)**: `PUT /api/scm/schedules/{id}` — chỉ người tạo lịch được đặt/giữ policy `owner` (ADMIN cũng không đặt cho người khác); lịch đang chạy bằng key cá nhân của người khác chỉ cho tắt / chuyển `org|local_only`. Job lịch dùng key cá nhân của chủ lịch bị rpm/quota theo chủ lịch. Meter tính giá + policy theo model hiệu lực (planner/executor/summarizer). Quota USD + rpm là reserve-then-settle nguyên tử trong DB (INSERT…SELECT có điều kiện; advisory lock trên Postgres) nên đúng cả khi song song/nhiều worker. Disable credential cùng transaction với vô hiệu hoá/hạ role/xoá user; resolver + Meter còn kiểm chủ `is_active`. `custom_base_url=off` áp cho cả `PUT /api/ai/config`. Re-verify: `update_schedule` kiểm policy MỚI sau khi resolve `inherit` (policy toàn cục `owner`), 403 nếu không phải chủ lịch; `scan_schedules.ai_owner_consent` — lịch bị người khác sửa không bao giờ chạy bằng key cá nhân của chủ lúc chạy (→ local) tới khi chủ lưu lại; chủ không tồn tại = fail closed; xoá lịch: chủ hoặc ADMIN; lưu lại đúng base_url cũ khi `custom_base_url=off` được phép. Ghim hội thoại Co-work (cột + wiring server) để PR-3b; test chặn client gửi route/credential.

### Added — AI PR-2: kho credential + mã hoá (Refs #109)
- Bảng `ai_credentials` / `ai_usage_events` (`api/ai_cred_models.py`) và kho `api/services/ai_credentials.py`: Fernet với sub-key riêng (`vulnguard-ai-cred:v1:` + secret key, `MultiFernet` để xoay khoá), envelope gắn chủ `{cid, owner, provider}` — ciphertext bị hoán đổi giữa hàng hoặc sai chủ bị từ chối. Không có getter plaintext: chỉ `open_for_call()` (giải mã đúng lúc → `ResolvedCredential`). Trạng thái `revoked`/`disabled` xoá secret ngay, purge sau 30 ngày.
- Startup migrate cấu hình AI của org (idempotent, cờ `migrations.creds_v1`, `org_credential_id`); `api_key_enc` cũ giữ nguyên một release để rollback; lỗi giữa chừng → rollback. Resolver vẫn org-only (không đổi hành vi); chưa có endpoint người dùng/policy (PR-3).
- Log: bộ lọc che key (`sk-ant-`, `sk-`, `sk-or-`, `ABSK`, `ksk_`, `AIza`, `ghp_`/`github_pat_`, Bearer, `x-api-key`, `?key=`) ở MỌI record, kể cả traceback; production từ chối khởi động nếu `ANTHROPIC_LOG`/`OPENAI_LOG=debug`. Mẫu che prompt thêm Azure 32-hex, Google service-account.

### Security — AI PR-4: probe kiểm tra key + SSRF guard (Refs #109)
- `api/services/url_guard.py`: base URL do ADMIN đặt (OpenAI-compatible, Ollama) được kiểm khi LƯU **và** ở mỗi request: chỉ https (Ollama: http chỉ tới local/LAN), cổng 443/11434/80 (+ `AI_URL_EXTRA_PORTS`), không userinfo/query/fragment, từ chối IP viết dạng thập phân/hex/bát phân/fullwidth, IPv6 nhúng IPv4 (`::ffff:`, NAT64, 6to4), link-local + metadata (`169.254/16`, `fd00:ec2::254`, `100.100.100.200`), loopback/RFC1918/CGNAT/ULA với cloud (trừ host trong `AI_BASE_URL_ALLOWLIST` — allowlist không bao giờ mở loopback/metadata). Resolve DNS phía server, mọi A/AAAA phải hợp lệ, **ghim IP** cho kết nối (chống DNS rebinding), không follow redirect, `trust_env=False`, giới hạn kích thước phản hồi.
- `POST /api/ai/test` nhận giá trị chưa lưu và trả `{ok, code, model, latency_ms, tools}` (`VALID|INVALID_KEY|NO_MODEL_ACCESS|RATE_LIMITED|NETWORK|TIMEOUT|BAD_BASE_URL|PROVIDER_ERROR|NO_CREDENTIAL`), không bao giờ trả văn bản của provider. Throttle 5 lần/phút/người dùng, 20/phút toàn cục (429).
- `POST /api/ai/ollama/check`: `/api/version`, `/api/tags`, probe tool-calling và JSON mode; cache 1 giờ theo (url, model).
- `GET /api/ai/models` lấy credential qua `llm_resolver` (không đọc key trực tiếp).
- **Thay đổi hành vi (đọc trước khi nâng cấp):** OpenAI-compatible `base_url` trỏ tới `http://` (LM Studio, vLLM, LiteLLM cục bộ…), IP nội bộ/loopback, hoặc cổng khác 443 giờ **bị từ chối** (lưu và lúc gọi). Cách giữ cấu hình cũ: đặt qua https và đưa host vào `AI_BASE_URL_ALLOWLIST` (mở dải private; loopback/metadata không bao giờ mở), cổng khác bằng `AI_URL_EXTRA_PORTS`. Ollama: LAN/loopback trên cổng 80/443 chỉ chấp nhận khi đó chính là host:port Ollama đã cấu hình (hoặc `AI_URL_EXTRA_PORTS`).
- Sửa sau verify: probe Anthropic/Bedrock dùng client `httpx2` của SDK 2.x (trước đó luôn trả `NETWORK`); `POST /api/ai/test` không dùng khoá đã lưu khi request đổi provider/base_url/region/auth_mode/profile (phải gửi `api_key` trong chính request); region Bedrock phải khớp `^[a-z]{2}(-[a-z]+)+-\d$` (lưu, test, lúc gọi); triage (`ai_analyzer`) và File Assistant (`ollama_client`) gọi Ollama qua `url_guard` ở mỗi request; mọi client SDK (Anthropic/Bedrock/OpenAI/OpenRouter) không đọc proxy env và không follow redirect.

### Changed — AI PR-1: LLM resolver seam (không đổi hành vi, Refs #109)
- Mọi lời gọi LLM (triage, reanalyze, `/api/ai/test`, Pentest, Document Review, Co-work, File Assistant) đi qua `api/services/llm_resolver.py`: `resolve(LLMContext) → Route` (`LocalOllama` | `Cloud(ResolvedCredential)` | `Refuse`). Vẫn chỉ cấu hình org; định tuyến theo `mode` y như trước. Client SDK chỉ dựng ở `open_client()` (`build_client` bị gỡ khỏi `cloud_ai`).
- `ResolvedCredential` che trong repr, không pickle/copy/JSON được; `cfg` của Pentest chỉ mang route + ctx (không secret). `make_driver(route)`; Ollama là route native cho agent (`{url}/v1`, không cần key).
- Co-work: `CoworkBackend`/`LocalJsonBackend` (giao thức JSON-in-text giữ nguyên), luôn `LocalOllama`. Hội thoại Co-work có `owner_user_id` và list/get/delete theo chủ sở hữu (hàng cũ chỉ ADMIN thấy).
- Cột mới: `pentest_runs.started_by_user_id` (migration `m0013`, backfill theo email), `scans.triggered_by_user_id`, `agent_conversations.owner_user_id`.

### Security — AI PR-0: rò rỉ khoá AI + sửa lỗi Ollama URL (Refs #109)
- Bedrock API key không còn ghi vào `os.environ`; truyền theo từng client. Tiến trình con của scanner/pentest (`spawn`, `run_command`, katana) loại `AWS_*`, `ANTHROPIC_*`, `OPENAI_*`, `OPENROUTER_*`, `KIRO_*`, `AZURE_OPENAI_*`, `GOOGLE_*` (env tường minh của caller vẫn được tôn trọng).
- Lỗi provider không còn trả nguyên văn: `/api/ai/test` và `run.error_message` dùng mã chuẩn hoá + chi tiết đã che. Thêm mẫu che `ABSK…`, `ksk_…`, `sk-or-v1-…`, Bearer/query token.
- Co-work, Document Review, File Assistant dùng Ollama URL cấu hình trong UI. Thẻ trạng thái báo "model đã cấu hình chưa cài" thay vì lặng lẽ đổi model.
- Sửa nhãn sai "kiro-cli login tạo AWS profile" (UI + docs).
- Verify round 3: allowlist env giữ cấu hình tool tài liệu hoá (`SEMGREP_HOME`, `TRIVY_*`, `GRYPE_*`, `NUCLEI_*`, `CHECKOV_*`…) nhưng vẫn loại tên chứa TOKEN/SECRET/PASSWORD/KEY/CREDENTIAL; lỗi LLM trong vòng lặp pentest giờ được commit (run FAILED + error_message đã sanitise) thay vì bị `db.refresh` huỷ.
- Verify round 2: lỗi LLM trong vòng lặp pentest, ai_analyzer, scans, domains đều qua `sanitize_error`; log chỉ ghi bản đã che. Env tiến trình con (spawn/run_command/git clone/tool check/which) là ALLOWLIST — `GITHUB_TOKEN`, `DATABASE_URL`, `*_TOKEN/_SECRET/_KEY` không bao giờ lọt; `spawn(env=…)` thay thế thay vì trộn.

### Changed — PDF PR-5: mailer + dọn dẹp fpdf2 (closes #102)
- Email báo cáo định kỳ đính kèm PDF do engine Typst dựng (cùng builder với nút tải); engine lỗi/bận → gửi email không đính kèm, ghi log. Việc dựng PDF chạy trong thread, không chặn event loop.
- Gỡ `fpdf2`/`Pillow`/`fonttools` khỏi lockfile, `report_builder.build_pdf`, `pentest.report.to_pdf/pdf_lines`, font DejaVu cũ (`scanner/assets/fonts`) và bước cài `fonts-dejavu` trong Dockerfile.
- Trường văn bản tự do (description/remediation/matched_at/vị trí) được che secret (cùng redactor) và cắt độ dài **trước** khi dàn trang.
- Job PDF: mỗi worker/instance dùng thư mục con riêng; sweeper không còn xoá file của worker khác. `filename*` quá dài giữ lại đuôi `_YYYYMMDD`.
- `/export?format=pdf` bỏ qua bộ lọc severity/status/scan_type/diff/scope (có tài liệu + header `X-VG-Filters-Ignored`).
### Added — AI PR-5: Settings › AI hợp nhất (web, refs #109)
- Một tab **AI** thay hai tab "Ollama & Model" / "AI Provider": trạng thái, 5 bước (Local/Hybrid/Cloud → Ollama → Hybrid → Cloud tổ chức → Khoá AI của tôi), mục Chính sách (ADMIN), thanh lưu dính, VI/EN, sáng/tối, 390 px. Điều khiển theo role (không còn bấm-rồi-403); ô key write-only, xoá ngay sau khi gửi, không localStorage, lỗi chỉ hiện mã chuẩn hoá.
- Chạy trên API thật của PR-3/PR-3b/PR-4/PR-6 (`docs/ai-settings-web-contract.md`); không còn chế độ bridge/mock; **xoá hai tab cũ** cùng JS/HTML tương ứng. Tile provider: Anthropic, Bedrock, OpenAI, Azure OpenAI (ADMIN ánh xạ deployment→model ở mục Chính sách), Gemini, Vertex (SA JSON, ADMIN), OpenAI-compatible (ADMIN), OpenRouter. Khoá của tôi: tạo/test/xoay/xoá/mặc định (Azure: resource+deployment). ADMIN: chính sách, bảng khoá người dùng + thu hồi, usage 30 ngày. Test Playwright theo role trên backend thật (probe cloud + Ollama giả ở biên).

### Added — PDF PR-3: tải PDF trực tiếp (Typst)
- `format=pdf` cho scan / pentest / web scan / doc review dựng bằng engine Typst và trả file đính kèm (tên file an toàn + `filename*` RFC 5987); job nền `POST|GET /api/reports/pdf-jobs` cho báo cáo > 300 phát hiện; `503 pdf_busy` + `Retry-After`; rate-limit + audit log.
- UI: một nút "⬇ Xuất PDF" tải file; gỡ `window.print`, nút "In/Lưu PDF", "PDF nhanh" và ghi chú Ctrl/Cmd+P.

### Security — Docker hardening, supply chain, lockfiles (PR-H; N-5, N-9, L-5, B-6) (BREAKING for local-image scans / dependency workflow)
- **N-5 / D-4:** `docker.sock` is no longer mounted into the app (a `:ro` socket mount still accepts `POST /containers/create` with `Privileged`).
  New `docker-compose.local-images.yml` routes `DOCKER_HOST` through a pinned, read-only `docker-socket-proxy` (`POST=0`, images/ping/version only; port not published).
  **Breaking:** scanning images that exist only in the local daemon now requires `-f docker-compose.local-images.yml`; public images are unaffected.
- **N-9:** compose hint is now `sudo chown -R 10001:10001 storage` (no `chmod 777`); new `api/docker-entrypoint.sh` fails fast with that hint when `/app/storage/db` is not writable.
- **L-5:** every downloaded binary (trivy, gitleaks, grype, hadolint, katana, nuclei, ffuf, sonar-scanner) is version-pinned and verified with per-arch `sha256`;
  no more `curl | sh` for grype; trivy comes from the release tarball (not the unpinned apt repo); SecLists pinned to a tag.
  Core scanners (trivy, gitleaks, grype, hadolint) now fail the image build on any error; only optional tools may be skipped.
- **B-6:** `api/requirements.in` → hash-locked `api/requirements.txt` (`uv pip compile --universal --generate-hashes`), installed once with `--require-hashes`.
  semgrep, bandit, checkov, pip-audit each get their own venv from `docker/scanners/<tool>.txt`; `detect-secrets` stays in the app env. `requirements-dev.txt` and `coworker_host/requirements.txt` are locked too.
  CI installs from the lock and runs `pip-audit` on it; `.github/dependabot.yml` added. Image smoke test now also runs `grype`, `hadolint` and `pip check`.
- Review follow-ups: `FORWARDED_ALLOW_IPS` is now passed through `docker-compose.yml` (`.env` setting works); `defusedxml` added to `requirements.in` + lock (PR #43 should drop its raw `requirements.txt` line); entrypoint also detects root-owned files inside storage (e.g. `db/vulnguard.db`) and derives the path from `DATABASE_URL`; `install/install.sh` installs semgrep/bandit/checkov/pip-audit into separate venvs from `docker/scanners/*.txt` (no more co-install into the app venv).
- Image: `FORWARDED_ALLOW_IPS=127.0.0.1` made explicit, uvicorn started with `--workers 1` (in-memory state; run.sh single-worker enforcement is in PR #42).

### Security — low-severity hardening (PR-I: L-6, B-5; L-4 is delivered by #37)
- Qualys/OpenVAS connectors parse XML with `defusedxml` (billion-laughs / entity expansion is rejected and the
  parser returns no results; Bandit B314 ×4 gone). `defusedxml` is pinned in `api/requirements.in` + the hash lock (PR-H).
- **BREAKING:** VulnGuard supports a single worker. `run.sh`, `install/run.sh` and the systemd unit force `--workers 1`;
  `VULNGUARD_WORKERS>1` is ignored with a warning (in-memory scan locks, proxy registry, scheduler, lockout, Co-work nonces).
- **BREAKING:** native `scripts/setup.py` now binds `VULNGUARD_BIND` (default `127.0.0.1`, was `0.0.0.0`); the systemd
  template binds `127.0.0.1`. `run.sh`/`setup.py`/`install/run.sh` refuse to start with `AUTH_ENABLED=false` and a non-loopback host.
- **LAN access (opt-in, documented):** one variable `VULNGUARD_BIND` (default `127.0.0.1`) now controls the bind for Docker compose
  *and* native `run.sh`/`run.ps1`/`install/run.sh`/`setup.py`; `VULNGUARD_HOST` stays as a deprecated alias (warning). The app and every
  launcher refuse to start on a non-loopback bind with `AUTH_ENABLED=false`. Startup logs warn on LAN bind without `ALLOWED_HOSTS` /
  with plain-HTTP cookies. The pentest MITM proxy port has its own `PENTEST_PROXY_BIND` (default loopback) so opening the UI does not
  expose it; optional `docker-compose.lan.yml`. Compose now passes `AUTH_ENABLED`, `ALLOWED_HOSTS`, `COOKIE_SECURE`, `CORS_ALLOW_ORIGINS`,
  `VULNGUARD_SECRET_KEY`, `SESSION_TTL_HOURS`, `EXPOSE_API_DOCS`, `SCM_*` into the container (previously `.env` had no effect there).
  `run_demo.sh` now binds loopback by default. New wiki page "Truy cập từ máy khác trong LAN" (incl. Caddy TLS), fixes wrong Installation.md.
  The "anyone on the LAN can claim ADMIN via `/api/auth/setup`" gap is closed by the setup token in #42 (not duplicated here).
- Skipped on purpose: L-4 (pentest proxy auth, loopback default, CA lifetime) — already implemented in #37.

### Security — first-run setup token (L-2, BREAKING first-run UX) + single worker (D-14)
- `POST /api/auth/setup` now requires `setup_token`: `VULNGUARD_SETUP_TOKEN`, or an auto-generated `storage/setup_token`
  (0600, created only while no user exists, deleted after a successful setup; never logged — only its path). Wrong/missing
  token → 403, repeated guesses → 429 (shared lockout limiter). `/api/auth/status` adds `setup_token_required`.
- Hardening after review: the token file is created at startup (stale file removed when users exist); setup is atomic (single winner, others 409); a correct token is never rate-limited and wrong guesses share one global bucket (no per-IP/X-Forwarded-For dependence, so NAT/LAN attackers cannot lock the owner out); env tokens shorter than 16 chars are ignored; `docker-compose.yml` forwards `VULNGUARD_SETUP_TOKEN`.
- Setup is guarded at DB level (single-row `setup_state` PK in the same transaction as the first ADMIN), so it holds across processes; a laggard request never regenerates the token file (only startup creates it); `--workers 1` is explicit in the Dockerfile CMD, systemd template, `install/run.sh` and `scripts/setup.py`. Custom env tokens must be random >=128-bit (the limiter does not slow guessing).
- Login page setup form has a "Setup token" field. `scripts/bootstrap_admin.py` (installer) is unchanged.
- `run.sh` ignores `VULNGUARD_WORKERS>1` with a warning (in-memory state requires a single worker).
- Tests: `tests/test_setup_token.py`.

### Fixed — first-login change-password UX (BREAKING for API clients)
- `POST /api/auth/change-password` now requires `confirm_password` (must equal `new_password`, else 422, nothing written)
  and enforces a password policy (10–200 chars, ≥3 of 4 character classes, not containing the email local part,
  not a single repeated character). The same policy applies to `/setup`, `POST /users` and `PATCH /users/{id}`.
- After a change the response returns a fresh session; all other sessions/tokens are revoked (`token_version`). Failed-login
  lockout for the account is cleared.
- Web UI: forced-change dialog has new + confirm fields, strength meter, rule text, show/hide; reloads after success so the
  stale "must change password" errors disappear.
- Tests: `tests/test_change_password.py` (API) and `tests/test_ui_change_password.py` (headless Chromium, runs in CI).


### Security — path allow-lists, zip bomb, File Assistant (fix/path-policy)
- **M-3** `scan_path` must resolve (realpath, so symlinks and `..` cannot escape) under an allowed root for every role. New `api/services/path_policy.py`; roots from `SCAN_ALLOWED_ROOTS`, default `/workspace` (Docker) or the user's home (native), plus `storage/scan_uploads`. The app storage directory (DB, `secret.key`) is always refused. Violations return 400.
- **H-1** File Assistant file paths are validated against `FILE_ASSISTANT_ALLOWED_ROOTS` (default: scan roots) at session creation (client `size_bytes` is ignored, max 20 MiB) and re-validated before every read, so legacy sessions or swapped symlinks are rejected.
- **M-5** Zip uploads are streamed to a temp file (413 above `UPLOAD_MAX_BYTES`) and extracted with limits on file count, total uncompressed size, compression ratio and actual bytes written per member (lying headers abort), plus a free-disk check. Failed extractions are removed; rotating out an old upload scan deletes its directory.
- **B-4** File Assistant health uses `text("SELECT 1")` (database check was always false) and really probes the Coworker Host.

### PR #32 verification fixes
- Deny-list (app storage, credential dirs) is compared casefold + NFC on both the raw and resolved path, so `STORAGE`/`.DOCKER` on case-insensitive APFS no longer bypass it.
- Credential deny-list for scan and File Assistant: `~/.ssh`, `.gnupg`, `.aws`, `.azure`, `.config`, `.docker`, `.kube`, `.local`, `Library`, `.netrc`, `.npmrc`, `.pypirc`, git credentials; files `.env*`, `*.pem`, `*.key`, `*.p12`, keychains, `id_*`, the app `.env`. Scanning a directory that contains such a folder (e.g. `~` itself) is refused: pick the project folder.
- `storage/scan_uploads` is no longer a selectable root (cross-project read); rotation only deletes `scan_uploads/<own project>/<hex>`, never a RUNNING scan or a path another scan still references.
- Relative `scan_path` is rejected; relative or missing configured roots are ignored with a warning.
- Zip: End-of-Central-Directory entry count / size is checked before `zipfile` parses the directory; `Content-Length` (or streamed bytes) over `UPLOAD_MAX_BYTES` + 1 MiB is rejected with 413 by a middleware before Starlette spools the body.
- File Assistant re-checks the file extension on the resolved path.

### PR #32 re-verification fixes
- Credential deny-list is now a blanket rule: every top-level dot entry under `$HOME` (`~/.*`, casefold + NFC) plus `~/Library` is refused for both scan and File Assistant, and `~` itself (or an ancestor) cannot be scanned. A project placed under a dot directory of home (or `SCAN_ALLOWED_ROOTS` pointing into one) is therefore refused too. macOS firmlink aliases (`/System/Volumes/Data/...`) are normalised.
- Zip pre-check no longer trusts EOCD counts: it locates the central directory the way CPython does (always probing the Zip64 locator) and counts records without building `ZipInfo`, aborting past `UPLOAD_MAX_FILES`.
- A chunked upload over the limit now returns a real 413. Every POST/PUT/PATCH body is bounded (`BODY_MAX_BYTES`, default 300 MiB; `/scan-upload` uses `UPLOAD_MAX_BYTES`).

### Breaking changes (path-policy)
- Scanning `~` itself, or any directory containing a credential folder, is refused in native mode.
- **D-7** Scans of paths outside the allowed roots are now refused (400), for all roles. Set `SCAN_ALLOWED_ROOTS` to widen. Existing scans are unaffected.
- **D-8** `FEATURE_FILE_ASSISTANT` now defaults to `false` (module returns 404) until its UI exists; set it to `true` to use the API.
- Known residual: a directory swapped for a symlink between validation and scan (TOCTOU) is not prevented.

### Security — Coworker Host exec policy (BREAKING)
- `COWORKER_EXEC_MODE` (`safe` default / `trusted` / `off`). In `safe`, Co-work can no longer run
  `python3`, `pytest`, `npm`, `make`, `go`, `cargo`... Set `COWORKER_EXEC_MODE=trusted` on the host to opt in
  (each non-read command then needs a server-issued, single-use `confirm_id`; the old `confirm: true` flag is ignored).
- Command arguments are confined to the granted folder; `find -exec`, `grep -R`, `tail -f`, `git -c ...` etc. are rejected.
  Only bare command names are accepted (no `./cat`, `/bin/cat`).
- `PUT /whitelist` only accepts read-only commands; stored whitelists are intersected with them.
- Folder grants for `~/.ssh`, `~/Library`, `/etc`, ancestors of `$HOME`, or the coworker data dir are refused
  (also enforced at use time for existing grants). Optional `COWORKER_ALLOWED_ROOTS`.
- Writes into `.git/.husky/.vscode/.idea/.direnv/.envrc` and the coworker data dir are refused.
- Host header parsing handles IPv6 (`[::1]:8765`); an empty Host is rejected (421).
- The auto-generated token is no longer logged (only its file path). `coworker_host/run.sh` no longer sources `.env`.
- Scanner subprocesses no longer inherit `VULNGUARD_COWORKER_TOKEN`, API keys or cloud secrets.
- Hardening after independent adversarial review: all path policies (folder grants, write denylist, DATA_DIR,
  `COWORKER_ALLOWED_ROOTS`) compare case-insensitively (`~/.SSH`, `/USERS/x`, `.GIT/config` on APFS/NTFS);
  git runs with `--attr-source=<empty tree>` (needs git >= 2.40) so `filter`/`textconv` drivers from `.gitattributes`
  cannot execute; safe-mode `git branch` is list-only; `git blame --contents`, `--no-index`, `--ignore-revs-file`,
  `-O` are denied and every git path-like value is confined; `find` global flags (`-H -L -f -P -x ...`) are parsed
  before confinement; `grep`/`tail`/`tree`/`ls` short-option clusters (`-rf`, `-fPATH`, `-rS`, `-lH`) are parsed
  getopt-style; writes to `.gitattributes`/`.gitmodules` are refused; child stdin is `/dev/null`; bracketed Host
  headers must be well-formed (`[::1]evil` -> 421).
- Second review round: git runs with `GIT_CEILING_DIRECTORIES=<parent of root>` and a pre-flight that refuses (403)
  when the repo's toplevel / git-dir / common-dir resolve outside the granted root (dotfiles repo at `$HOME`,
  `.git` file with `gitdir:` outside, `core.worktree` outside; legitimate `git worktree` checkouts whose gitdir is
  outside the root are therefore refused) or when `.git/info/attributes` defines attributes (hostile-repo filter/textconv).
  `find` parses BSD flag clusters (`-xL`, `-Ef`, `-sx`) and `--`; `diff -r/--recursive` is denied (Apple diff follows
  symlinks while recursing) and attached `-X<file>` is confined; Host ports must be numeric.
- Third review round: `find -f<path>` (attached value) denied; `diff` operands must not be directories (Apple diff follows
  symlinked entries one level down); safe-mode `git diff`/`git status` run with `--ignore-submodules=all`
  (+ `diff.submodule=short`, `status.submoduleSummary=false`) and `--submodule*`/`--ignore-submodules*` are denied, so a hostile
  submodule gitdir cannot run its filters (side effect: dirty submodules are not shown); repos whose
  `objects/info/alternates` point outside the granted root are refused. Linked `git worktree` checkouts with the gitdir
  outside the root remain unsupported (fail-closed).

### Security — auth-off, CORS/CSRF, RBAC, docs, headers (fix/authoff-cors-rbac)
- **M-2** `AUTH_ENABLED=false` no longer exposes admin power: admin-only routes, `/api/coworker` and `/api/file-assistant` return 403 (`auth_required`); the dev pseudo-user is ANALYST; Host must be loopback (or `ALLOWED_HOSTS`) → 421 (DNS rebinding); the File Assistant WebSocket refuses when auth is off. CORS `*` removed (same-origin only unless `CORS_ALLOW_ORIGINS`). New Origin/`Sec-Fetch-Site` guard rejects cross-site writes (`bad_origin`) with auth on or off.
- **L-1** `ADMIN_ONLY` now covers `POST/DELETE /api/settings/*` (logo, SonarQube/SMTP test), `POST/DELETE /api/scm/connections`, `GET /api/scm/connections/{id}/…`, `POST /api/ai/test`. SCM `base_url` is SSRF-checked (https only, no loopback/link-local/metadata; private ranges allowed by default) at create, validate, list and clone time.
- **L-3 / D-11** `must_change_password` is enforced by the API (403 `must_change_password`), not only the UI; users created by an admin and admin password resets set the flag. Fixed a latent bug where `POST /api/auth/change-password` modified a detached user object and never persisted.
- **I-1** `/docs`, `/redoc`, `/openapi.json` require login; `EXPOSE_API_DOCS=false` disables them. `mask_secret` shows only `…` + last 4 chars.
- **E.5** Security headers on every response (`nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`) and a baseline CSP on HTML pages (Google Fonts allowed for `brand.css`).

#### Review follow-ups (PR-E)
- VIEWER accounts forced to change their password can now call `change-password`, `logout` and `logout-all` (previously permanently locked out).
- `must_change_password` is also enforced on the File Assistant WebSocket.
- `POST /api/auth/setup` returns 403 when `AUTH_ENABLED=false` (cannot plant the first ADMIN).
- SCM `git clone` no longer follows HTTP redirects and only allows https (http with `SCM_ALLOW_HTTP`).
- `check_base_url`: blocks `100.100.100.200`, `192.0.0.192`, IPv6-embedded IPv4 (6to4/NAT64/Teredo); with `SCM_ALLOW_PRIVATE_HOSTS=false` requires a globally routable address.

#### Breaking changes (PR-E)
- Third-party browser clients of the API break unless listed in `CORS_ALLOW_ORIGINS`. The bundled UI is unaffected.
- With `AUTH_ENABLED=false`, Co-work, File Assistant and all admin routes are unavailable; requests with a non-loopback `Host` get 421.
- Newly created users and admin-reset passwords must change the password before using the API.
- `/docs`, `/redoc`, `/openapi.json` need a session; masked key hints now show only the last 4 characters.
- ANALYST/VIEWER can no longer call the SCM connection management, settings sub-endpoints or `/api/ai/test`.

### Security — session revocation (fix/session-revocation)
- **N-1** `POST /api/auth/logout` now actually revokes the JWT (per-token `jti` denylist, table `revoked_tokens`, created automatically). Previously the endpoint was public, the revoke branch never ran and the token stayed valid for `SESSION_TTL_HOURS`.
- **N-2/M-4** File Assistant WebSocket validates the real session (revocation, `token_version`, `is_active`, current role) before `accept()` and on every message; rejects cross-origin handshakes and honours `FEATURE_FILE_ASSISTANT`.
- **N-3** Login lockout no longer locks out the legitimate user: buckets by a signed per-device cookie (`vg_device`) when present, otherwise one shared untrusted bucket per email; bounded store; `Retry-After` header.

### Hardening after independent verification
- Device cookie MAC is now unambiguous (length-prefixed, derived subkey, bound to the user id, strict nonce format); an email containing `|` can no longer mint trusted buckets for another account.
- Lockout check + attempt increment is atomic and happens before the scrypt verification, so concurrent guesses cannot exceed 5.
- Untrusted clients share one bucket per email (not per IP); locked buckets are not evicted when the store is full.
- Unknown-email logins verify against a precomputed dummy hash (equal timing); logout falls back to the cookie token when the `Authorization` header token is invalid.

### Breaking changes
- Rotating `VULNGUARD_SECRET_KEY` invalidates all `vg_device` cookies. Clients without the cookie (CLI/CI) can still be locked for 15 minutes by anyone who can reach the login endpoint.
- Logout now revokes **only the current token** (decision D-1). Other sessions / CLI tokens of the same user keep working. Use the new `POST /api/auth/logout-all` to end every session of a user.
- JWTs now carry a `jti` claim. Tokens issued before this release (no `jti`) are revoked on logout by bumping `token_version`, which ends all sessions of that user.
- WebSocket clients sending an `Origin` that differs from `Host` are refused.
