# FwDiagnose: status and remaining work

Branch `khorton/FirewallRuleAnalysis`. Read this file first. It tracks status, gates and working rules; the plan is [WORK-PLAN.md](WORK-PLAN.md). The other documents describe the tool as it is ([README.md](README.md#documentation)).

## Current state

- `-json` is implemented and schema-validated for all seven commands (`analyze_rules`, `clean_rules`, `list_app_packages`, `analyze_wfp`, `shields_up_change`, `wfp_events`, `tcpip_events`), and `-jsonl` is implemented and schema-validated for `wfp_events` and `tcpip_events` ([JSON-OUTPUT.md](JSON-OUTPUT.md)).
- **Implemented and verified locally across Steps 1–8, `06-Q1`, `06-Q2`, and AppContainer augmentation:**
  - Item 12 (`CommandLine.*`, no output file created/truncated on rejected CLI or `-?`), B1 (`On`/`Off`, blank line, once-per-run equivalence note), B2 (no full-name `app_container_sid_not_derived` flood, no rankings in `-clean-rules`), Issue 5 (read-only store note + post-cleanup remaining duplicates), Issue 3 (`DeleteMissingPackageRules` with `GetAppContainerCoverage() == Unresolved` report-only until VM fixture `F-AC`), Step 6 fold (`-analyze-inbound-rules` and `-analyze-app-package-rules` removed and folded into `-analyze-rules`, plus `userAnalysis`), B3 (`thirdPartyCalloutDrivers` grouped by driver with SCM display name and `-verbose` image path), Step 8 live event JSON & JSONL (`EventRecords.h`, `EventSink.*`, `ProfileJsonReportEvents.cpp`, single-handle spool-and-assemble, schemas), `06-Q1` (`Test-FwDiagnoseJsonSchemas.ps1 -ReportsOnly` + SelfTest), `06-Q2` (`FlushPromptOutput`), and Step 8b `NetworkIsolationEnumAppContainers` (`NETISO_FLAG_FORCE_COMPUTE_BINARIES`, binaries & capabilities) integration in `-list-app-packages` (`data.appContainers`) and `-analyze-rules` / `-clean-rules` (`packageAnalysis` matching + `matched_app_container` deletion guard).
- **Verified locally against current working tree:** `4/4` warning-free MSBuild configurations (`Debug|x64` full solution, `Release|x64`, `Debug|ARM64`, `Debug|Win32`), all `4` unit-test suites across `10` runs (`ProfileJsonReportTests`, `EventPrintTests` `303/303`, `FirewallRulePrintTests` `2218/2218`, `NormalizedStringTests`), `186` JSON captures (`159` conformance, `27` helper) + `4` JSONL streams, `Test-FwDiagnoseJsonSchemas.ps1` (`2,232` mutations, `507/508` coverage predicates, `56` known gaps, `0` failures) + `-SelfTest` (`30/30` PASS), `clang-format`/CRLF clean, safe CLI smoke checks (`-?`), and live `-list-app-packages -json` validated with `-ReportsOnly`.
- **Open validation debt & remaining work:**
  - **Gate 5 (live console comparison):** deferred across Steps 1–8 and Step 8b; run back-to-back on an authorized, network-isolated test machine for `-analyze-rules`, `-analyze-rules -verbose`, `-list-app-packages`, `-analyze-wfp`, and live `-wfp-events` / `-tcpip-events` (`-json` and `-jsonl`).
  - **Step 9 VM E2E ([06](work-plan/06-vm-e2e.md)):** awaiting user approvals `A1–A8` (`V1–V5` and fixture `F-AC`, which verifies logged-off user AppContainer coverage and `03-3Q6`/`03-3Q7` before enabling missing-package deletion).
  - **Step 10 ([07](work-plan/07-wow64.md)):** deferred (`07-Q9..Q11`).
  - **Deferred product follow-ups:** listed in [WORK-PLAN.md](WORK-PLAN.md#deferred-product-follow-ups).

## Remaining work

Local host implementation and automated/synthetic gates for Steps 1–8, `06-Q1`, `06-Q2`, and the AppContainer augmentation are complete. Next steps are running the deferred live **Gate 5** comparisons, obtaining approvals **A1–A8** for Step 9 VM provisioning and end-to-end validation (including `F-AC`), and addressing the deferred Step 10 WOW64 work and follow-up cleanups in [WORK-PLAN.md](WORK-PLAN.md#work-order).

## The user's manual-test issues (verbatim)

From the user's review of the tool's output:

1. `-analyze-rules`, Firewall Policies per profile: `Enabled` prints `1`; print `On`/`Off` as the Windows UI does, like the other fields.
2. `-clean-rules`: do not print "Top 3 rule names by WFP filter count" or "Top 3 rule names by WFP filter-condition count".
3. `-clean-rules` does not remove rules whose package family name refers to a package that is not installed. Find out whether the code was never written or does not work; remove rules whose package is confirmed not installed.
4. `-analyze-rules`: add an empty line before "* Summary of duplicate analysis of firewall rules:".
5. After `-clean-rules`, duplicates are still reported (example: Windows Service Hardening (Static) store, 1 set of 2 duplicate rules). Find the root cause and fix it.
6. `-analyze-inbound-rules`: print the "Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public" banner once at the start, not for every store.
7. `-analyze-rules`: add a "Summary of user analysis of firewall rules", like the application and app-package summaries, with the same "- Targeting ..." counts as `-analyze-inbound-rules`, including "- Targeting an individual user".
8. Plan folding the unique information from `-analyze-inbound-rules` into `-analyze-rules`, so one command produces it.
9. Fold `-analyze-app-package-rules` into the app-package analysis of `-analyze-rules`; remove the separate command.
10. "Total 3rd party callouts": list each driver once (`\Driver\<name>` with its friendly name) and its callout IDs under it, instead of repeating the driver for every callout.
11. JSON `packageAnalysis`: stop writing the many `app_container_sid_not_derived` entries; they are not useful in a package analysis.

## Gates (run all before committing a pass)
Run from the repo root in a VS developer shell.
1. Build `WindowsNetworkingTools.sln` Debug x64, and `FwDiagnose\FwDiagnose.vcxproj` for Release x64, Debug ARM64, Debug Win32 (use `/p:SolutionDir=<root>\`). No warnings.
2. Run `.\x64\Debug\ProfileJsonReportTests.exe`, `NormalizedStringTests.exe`, `FirewallRulePrintTests.exe`, `EventPrintTests.exe`; all exit 0.
3. Capture diff: set `FWDIAGNOSE_JSON_CAPTURE_DIR` to an empty folder, run `ProfileJsonReportTests.exe`, then `pwsh -NoProfile -File FwDiagnose\tests\Compare-JsonCaptures.ps1 -BasePath <base> -HeadPath <head>`. It normalizes timestamps, run id and WIL messages. For a pure refactor, the result must be 0 failures. For a change that alters output on purpose, inspect every difference.
   - The baseline for a pass is the captures from the commit before it; later passes make a new baseline. Older capture folders are out of date.
4. Schema validator: `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -CapturePath <head> -JsonLinesPath <jsonlHead>` (plus `-SelfTest`, and `-ReportsOnly -ReportPath <report>` for real VM/host reports) ends with "no failures".
5. Console comparison: run a base and a head `FwDiagnose.exe` back to back on an authorized test machine for `-analyze-rules`, `-analyze-rules -verbose`, `-list-app-packages`, `-analyze-wfp`, and live `-wfp-events`/`-tcpip-events`. Use a network-isolated machine when rule analysis could resolve machine-supplied paths. Check that each difference is intended (`-analyze-inbound-rules` and `-analyze-app-package-rules` were removed in Step 6).
6. `clang-format` on changed lines only (`clang-format -i --lines=a:b`, ranges from `git diff -U0`); CRLF line endings, no bare LF.

**Never run** `-clean-rules`, `-enable-shields-up`, `-disable-shields-up`, `-remove-callouts` or `-signal-restore-callouts` as smoke tests on the development machine.

## Working rules agreed with the user
- Be as efficient as possible: group stages, run parallel agents, no rounds of reviewer agents. Verify with the gates above.
- Console and JSON must agree; one fact in one place.
- Repository conventions are in `.github\copilot-instructions.md` (tabs, CRLF, `has_value()`, `enum class` flags, designated initializers for aggregate/struct initialization, anonymous namespace plus `static`, braces everywhere, BreakAfterReturnType, warning-clean on all architectures).
- Design a change with a worked example and get the user's approval before coding it.
- An analysis lives in its own module and returns one result, which both the console text and the JSON are written from.
- The JSON writer, the schemas, `tests\schema-coverage.json` and a `conformance` test change together; a new JSON key is added to its object kind in `c_jsonObjectKinds` ([ARCHITECTURE.md](ARCHITECTURE.md#design-rules)).
- Commit only when the user asks.
- Builds work in Interactive mode; Assisted Permissions blocked builds and file deletion in earlier sessions.

## Housekeeping
- `issues.txt` at the repo root is the user's original list of the manual-test issues; it is recorded in [the user's manual-test issues](#the-users-manual-test-issues-verbatim) and is not committed.
