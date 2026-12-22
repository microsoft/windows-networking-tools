# FwDiagnose: status and remaining work

Branch `khorton/FirewallRuleAnalysis`. Read this file first. It tracks status, gates and working rules; the plan is [WORK-PLAN.md](WORK-PLAN.md). The other documents describe the tool as it is ([README.md](README.md#documentation)).

## Current state

- `-json` is implemented and fully schema-validated for the seven report commands ([JSON-OUTPUT.md](JSON-OUTPUT.md)).
- **Implemented in the current change set:** item 12 (reject invalid arguments or show help before touching the JSON output file), B1 (issues 1, 4 and 6), the related documentation cleanup, and prompt flushing (06-Q2). The VM prompt controller has not been exercised.
- **Verified December 20, 2026 against `49fb247`:** four warning-free build configurations, all four test executables, 178/178 matching normalized JSON captures, the schema validator and its self-test, and C++ formatting/CRLF. Actual help and invalid read-only CLI cases left missing output paths absent and preserved existing files. See [TESTING-PLAN.md](TESTING-PLAN.md#command-line).
- **Still open for this change set:** the full base/head console comparison on an authorized, network-isolated test machine (gate 5) and independent review. The synthetic B1 tests passed; the live once-per-run banner count was not checked. `-list-app-packages` returned access denied in both builds on the non-elevated host. The baseline file-overwrite case was not executed with live mutating-mode arguments; synthetic coverage and the safe CLI checks are the substitute evidence.

## Remaining work

Close the remaining checks for item 12 and B1 first; neither needs to be reimplemented. The first new change is B2, issue 11 then issue 2, after approval of the output scope. The [work order](WORK-PLAN.md#work-order) is the authoritative list of later changes and dependencies.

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
2. Run `.\x64\Debug\ProfileJsonReportTests.exe`, `NormalizedStringTests.exe`, `FirewallRulePrintTests.exe`, `WfpEventPrintTests.exe`; all exit 0.
3. Capture diff: set `FWDIAGNOSE_JSON_CAPTURE_DIR` to an empty folder, run `ProfileJsonReportTests.exe`, then `pwsh -NoProfile -File FwDiagnose\tests\Compare-JsonCaptures.ps1 -BasePath <base> -HeadPath <head>`. It normalizes timestamps, run id and WIL messages. For a pure refactor, the result must be 0 failures. For a change that alters output on purpose, inspect every difference.
   - The baseline for a pass is the captures from the commit before it. For the first pass that is the current HEAD (the R8 + Batch C commit), for which `x64\Debug\review-batchc\captures` was made; later passes make a new baseline. Older capture folders are out of date.
4. Schema validator: `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -CapturePath <head>` ends with "no failures".
5. Console comparison: run a base and a head `FwDiagnose.exe` back to back on an authorized test machine for `-analyze-rules`, `-analyze-rules -verbose`, `-analyze-inbound-rules`, `-analyze-app-package-rules`, `-list-app-packages`, `-analyze-wfp` and compare the text. Use a network-isolated machine when rule analysis could resolve machine-supplied paths. Check that each difference is intended. After [step 6](WORK-PLAN.md#work-order) (the fold), `-analyze-inbound-rules` and `-analyze-app-package-rules` no longer exist; drop them from the head run.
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
