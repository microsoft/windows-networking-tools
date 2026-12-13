# Resume: FwDiagnose JSON output work

Branch `khorton/FirewallRuleAnalysis`. Last updated 2026-12-12. Everything below through Batch B is committed and pushed (latest commit `15c262d`). Read this file first; the detailed history is in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md) and [JSON-REVIEWS.md](JSON-REVIEWS.md).

## Where we are

| Stage | State |
|---|---|
| Batch A (14.1, 14.2, 17, 18 for the rule commands) | Done, committed |
| Refactor passes 1-2 (R1-R4, R6, R7 of [REFACTOR-PLAN.md](REFACTOR-PLAN.md)) | Done, committed. Output-identical to `65bcb03` (151/151 captures) |
| Pass 3 = Batch B (item 15: exact failed API in `operation`) | Done, committed. Output changes on purpose |
| **Pass 4 = R8 + Batch C** | **Next. Not started** |

### What passes 1-3 delivered
- `ProfileJsonReport.cpp` now has `JsonCommand` (public enum + traits table), `JsonReport` (no globals; lookups never create; an unrequested command throws), `SectionWriter`, `JsonDiagnostic` with per-code factories (error is omitted, `null`, or an HRESULT object), `JsonStatus`, `NewRuleEntry`, and a data-driven `c_jsonObjectKinds` table for `PrettifyJson` key order.
- `ProfileJsonReportTests` fails when `PrettifyJson` writes a key its kind does not list (`FWDIAGNOSE_CHECK_JSON_KEY_ORDER`). New JSON keys must be added to the matching kind.
- Batch B decisions ([BATCH-B-INVENTORY.md](BATCH-B-INVENTORY.md), "User decisions (final)"): a failure with no API keeps a snake_case step name in `operation` (no `step` field); COM is `Interface::Method` / `CoCreateInstance(Class)`; names are as called (`FwpmFilterEnum0`, `ConvertStringSidToSidW`); the console prints `<API> failed (0x...)` from the same recorded string; run-stopping exceptions use the code `run_interrupted`; deletion failures carry `FWDeleteFirewallRule`.
- Bugs fixed: the inbound analysis reports its real interrupted step; WFP analysis says a callout is "not present" only when `calloutInventoryComplete`.
- Known coverage gaps: several operation values cannot be produced without fault injection; they are documented in `tests\schema-coverage.json`.

## Next: Pass 4 (R8 + Batch C)

Do R8 first, since it makes Batch C smaller.

**R8 (no output change; gate it with the capture diff)**
1. Share the WFP third-party filtering and counts between the console (`WfpAnalysis.cpp`) and the JSON writer (`ProfileJsonReport.cpp`). Share counts and filtering only. The console and JSON sort orders differ on purpose.
2. Replace the remaining `JsonReport` global access with `JsonReport::Active()` if it is still spread around.
3. Split `ProfileJsonReport.cpp` (about 4000 lines) by responsibility, for example core (report, status, diagnostics, `PrettifyJson`), rule commands, WFP, app packages, Shields Up. The tests `#include` the `.cpp`, so update that include or add the new files to the test project. Keep the `CoCreateGuid` test seam.

**Batch C** ([JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md), item list at lines ~41-44): the four other commands (`list_app_packages`, `analyze_app_package_rules`, `analyze_wfp`, `shields_up_change`).
- Schema batch 4b (its 25 known gaps).
- Q8: the same status rule as the rule commands (completed = nothing failed; partial = something failed but data was collected; failed = nothing collected).
- Items 11, 12, 13, and item 17's audit (always-empty keys) for these commands.
- Item 14.1/14.2 behavior for these commands (section rule: a section that writes a failed entry is partial).

## Gates (run all before committing a pass)
Run from the repo root in a VS developer shell.
1. Build `WindowsNetworkingTools.sln` Debug x64, and `FwDiagnose\FwDiagnose.vcxproj` for Release x64, Debug ARM64, Debug Win32 (use `/p:SolutionDir=<root>\`). No warnings.
2. Run `.\x64\Debug\ProfileJsonReportTests.exe`, `NormalizedStringTests.exe`, `FirewallRulePrintTests.exe`, `WfpEventPrintTests.exe`; all exit 0.
3. Capture diff: set `FWDIAGNOSE_JSON_CAPTURE_DIR` to an empty folder, run `ProfileJsonReportTests.exe`, then `pwsh -NoProfile -File FwDiagnose\tests\Compare-JsonCaptures.ps1 -BasePath <base> -HeadPath <head>`. It normalizes timestamps, run id and WIL messages. For a pure refactor (R8), the result must be 0 failures. For Batch C, inspect every difference.
   - The baseline for R8 is the captures from the current commit (`15c262d`): build it, run the tests with the capture variable set, and keep that folder. The old `x64\Debug\captures-base` is from `65bcb03` and is out of date.
4. Schema validator: `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -CapturePath <head>` ends with "no failures".
5. Console comparison: run a base and a head `FwDiagnose.exe` back to back for `-analyze-rules`, `-analyze-rules -verbose`, `-analyze-inbound-rules`, `-analyze-app-package-rules`, `-list-app-packages`, `-analyze-wfp` and compare the text. Batch C may change console text on purpose.
6. `clang-format` on changed lines only (`clang-format -i --lines=a:b`, ranges from `git diff -U0`); CRLF line endings, no bare LF.

**Never run** `-clean-rules`, `-enable-shields-up`, `-disable-shields-up` or `-remove-callouts` as smoke tests.

## Working rules agreed with the user
- Be as efficient as possible: group stages, run parallel agents, no rounds of reviewer agents. Verify with the gates above.
- Console and JSON must agree; one fact in one place.
- Repository conventions are in `.github\copilot-instructions.md` (tabs, CRLF, `has_value()`, `enum class` flags, anonymous namespace plus `static`, braces everywhere, BreakAfterReturnType, warning-clean on all architectures).
- Builds work in Interactive mode; Assisted Permissions blocked builds and file deletion in earlier sessions.

## Housekeeping
- Delete the scratch files if they are still present: `inbound_new.txt`, `FwDiagnose\base_pjr.cpp`, `FwDiagnose\tests\base_pjrt.cpp`. Keep `tests\Compare-JsonCaptures.ps1`.
- [REFACTOR-PLAN.md](REFACTOR-PLAN.md) is the original assessment and phase plan (its "Corrections" section supersedes the text above it). Its phase table is now complete through R7 and B; R8 remains.
- After Pass 4, update the status paragraph at the top of [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md) (it still describes Batch A as uncommitted) and note the refactor in [JSON-REVIEWS.md](JSON-REVIEWS.md) if a review entry is wanted.
