# Resume: FwDiagnose JSON output work

Branch `khorton/FirewallRuleAnalysis`. Last updated 2026-12-12 22:40. Everything through Batch B is committed and pushed (`15c262d`); R8 and Batch C are in the working tree, passed their gates, and are being committed by the user. Read this file first; the detailed history is in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md) and [JSON-REVIEWS.md](JSON-REVIEWS.md).

## Where we are

| Stage | State |
|---|---|
| Batch A (14.1, 14.2, 17, 18 for the rule commands) | Done, committed |
| Refactor passes 1-2 (R1-R4, R6, R7 of [REFACTOR-PLAN.md](REFACTOR-PLAN.md)) | Done, committed. Output-identical to `65bcb03` (151/151 captures) |
| Pass 3 = Batch B (item 15: exact failed API in `operation`) | Done, committed. Output changes on purpose |
| Pass 4 = R8 (shared WFP counts and filtering, `JsonReport::Active()`, split of `ProfileJsonReport.cpp` into `ProfileJsonReportInternal.h` plus `Core`, `Rules`, `Wfp` and `ShieldsUp` `.cpp` files) | Done 2026-12-12. Output-identical to `15c262d` (152/152 captures; console byte-identical except `-analyze-wfp`, which differs only by live WFP state) |
| Pass 4 = Batch C ([BATCH-C-DESIGN.md](BATCH-C-DESIGN.md)) | Done 2026-12-12; committed with R8. Gates in `x64\Debug\review-batchc`: builds warning-free; four test exes pass (143 `conformance` + 35 `helper` captures); validator 1713 mutations, 379/380 predicates (the unmet one is the known gap `ruleCount` on a `partial` store, unreachable in production), 58 known gaps, no failures; console unchanged. The validator's failures in `g5j` are all in the `15c262d` base reports, as expected |
| **Item 12** (no JSON file for a rejected command line) | **Next.** User chose option (c) on 2026-12-12; see BATCH-C-DESIGN.md section 6 |
| Manual-test issues 1-11 (below) | After item 12 |

### What passes 1-3 delivered
- `JsonCommand` (public enum + traits table), `JsonReport` (no globals; lookups never create; an unrequested command throws), `SectionWriter`, `JsonDiagnostic` with per-code factories (error is omitted, `null`, or an HRESULT object), `JsonStatus`, `NewRuleEntry`, and a data-driven `c_jsonObjectKinds` table for `PrettifyJson` key order (all now in `ProfileJsonReportInternal.h` and `ProfileJsonReportCore.cpp`).
- `ProfileJsonReportTests` fails when `PrettifyJson` writes a key its kind does not list (`FWDIAGNOSE_CHECK_JSON_KEY_ORDER`). New JSON keys must be added to the matching kind.
- Batch B decisions ([BATCH-B-INVENTORY.md](BATCH-B-INVENTORY.md), "User decisions (final)"): a failure with no API keeps a snake_case step name in `operation` (no `step` field); COM is `Interface::Method` / `CoCreateInstance(Class)`; names are as called (`FwpmFilterEnum0`, `ConvertStringSidToSidW`); the console prints `<API> failed (0x...)` from the same recorded string; run-stopping exceptions use the code `run_interrupted`; deletion failures carry `FWDeleteFirewallRule`.
- Bugs fixed: the inbound analysis reports its real interrupted step; WFP analysis says a callout is "not present" only when `calloutInventoryComplete`.
- Known coverage gaps: several operation values cannot be produced without fault injection; they are documented in `tests\schema-coverage.json`.

## What Batch C delivered

The four other commands (`list_app_packages`, `analyze_app_package_rules`, `analyze_wfp`, `shields_up_change`) are fully schema-validated (new `schemas\*.schema.json` files; `envelopeOnly` is empty), follow the same status rule as the rule commands, and pass items 11, 13 and item 17's audit. App-package writers moved to `ProfileJsonReportAppPackages.cpp`. `schemaVersion` stays `"1.0"` (user confirmed 2026-12-12). Details and decisions: [BATCH-C-DESIGN.md](BATCH-C-DESIGN.md) section 13; scenarios: [TESTING-PLAN.md](TESTING-PLAN.md) "Batch C scenarios".

## Next: item 12, then the manual-test issues

**Item 12 (user decision 2026-12-12, option (c)):** create no JSON file until every command-line argument is validated and work is about to start. Move all option parsing and validation ahead of `InitializeProfileJsonReport` (`FwDiagnose.cpp`). `-?` prints the usage and writes no file; `-signal-restore-callouts` acts only after the whole command line is validated. Console text and exit codes do not change.

**Manual-test issues (from the user's review of the tool's output, 2026-12-12):**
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

Issues 8 and 9 remove or merge commands, so they change `COMMAND-LINE.md`, the JSON schemas and the captures; plan them together before implementing.

## Gates (run all before committing a pass)
Run from the repo root in a VS developer shell.
1. Build `WindowsNetworkingTools.sln` Debug x64, and `FwDiagnose\FwDiagnose.vcxproj` for Release x64, Debug ARM64, Debug Win32 (use `/p:SolutionDir=<root>\`). No warnings.
2. Run `.\x64\Debug\ProfileJsonReportTests.exe`, `NormalizedStringTests.exe`, `FirewallRulePrintTests.exe`, `WfpEventPrintTests.exe`; all exit 0.
3. Capture diff: set `FWDIAGNOSE_JSON_CAPTURE_DIR` to an empty folder, run `ProfileJsonReportTests.exe`, then `pwsh -NoProfile -File FwDiagnose\tests\Compare-JsonCaptures.ps1 -BasePath <base> -HeadPath <head>`. It normalizes timestamps, run id and WIL messages. For a pure refactor, the result must be 0 failures. For a change that alters output on purpose, inspect every difference.
   - The baseline for the next pass is the captures from the R8 + Batch C commit; `x64\Debug\review-batchc\captures` was made from that working tree. `base-15c262d` and `captures-base` (`65bcb03`) are out of date.
4. Schema validator: `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -CapturePath <head>` ends with "no failures".
5. Console comparison: run a base and a head `FwDiagnose.exe` back to back for `-analyze-rules`, `-analyze-rules -verbose`, `-analyze-inbound-rules`, `-analyze-app-package-rules`, `-list-app-packages`, `-analyze-wfp` and compare the text. The manual-test issues change console text on purpose; check each difference is intended.
6. `clang-format` on changed lines only (`clang-format -i --lines=a:b`, ranges from `git diff -U0`); CRLF line endings, no bare LF.

**Never run** `-clean-rules`, `-enable-shields-up`, `-disable-shields-up` or `-remove-callouts` as smoke tests.

## Working rules agreed with the user
- Be as efficient as possible: group stages, run parallel agents, no rounds of reviewer agents. Verify with the gates above.
- Console and JSON must agree; one fact in one place.
- Repository conventions are in `.github\copilot-instructions.md` (tabs, CRLF, `has_value()`, `enum class` flags, anonymous namespace plus `static`, braces everywhere, BreakAfterReturnType, warning-clean on all architectures).
- Builds work in Interactive mode; Assisted Permissions blocked builds and file deletion in earlier sessions.

## Housekeeping
- The scratch files (`inbound_new.txt`, `FwDiagnose\base_pjr.cpp`, `FwDiagnose\tests\base_pjrt.cpp`) are deleted. Keep `tests\Compare-JsonCaptures.ps1`.
- `issues.txt` at the repo root is the user's original list of the manual-test issues; it is recorded above and is not committed.
- [REFACTOR-PLAN.md](REFACTOR-PLAN.md) is the original assessment and phase plan (its "Corrections" section supersedes the text above it). All its phases, including R8, are done.
