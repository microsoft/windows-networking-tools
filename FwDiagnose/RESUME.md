# FwDiagnose: status and remaining work

Branch `khorton/FirewallRuleAnalysis`. Read this file first. It tracks status, gates and working rules; the plan is [WORK-PLAN.md](WORK-PLAN.md). The other documents describe the tool as it is ([README.md](README.md#documentation)).

## Current state

- `-json` is implemented and schema-validated for all seven commands (`analyze_rules`, `clean_rules`, `list_app_packages`, `analyze_wfp`, `shields_up_change`, `wfp_events`, `tcpip_events`), and `-jsonl` is implemented and schema-validated for `wfp_events` and `tcpip_events` ([JSON-OUTPUT.md](JSON-OUTPUT.md)).
- **Implemented and verified locally + on isolated `FwDiagnose-E2E` (`26300.9457`) across Steps 1–10:**
  - Steps 1–8b (`HEAD 85e73be`): Item 12 (`CommandLine.*`), B1–B3 (`On`/`Off`, blank line, once-per-run equivalence note, no `app_container_sid_not_derived` flood, no rankings in `-clean-rules`, `thirdPartyCalloutDrivers`), Issue 5 (read-only store note + post-cleanup remaining duplicates), Issue 3 (`DeleteMissingPackageRules`), Step 6 fold (`-analyze-rules` + `userAnalysis`, removed flags), Step 8 live event JSON & JSONL (`EventRecords.h`, `EventSink.*`, `ProfileJsonReportEvents.cpp`), `06-Q1` (`-ReportsOnly`), `06-Q2` (`FlushPromptOutput`), and Step 8b `NetworkIsolationEnumAppContainers` (`NETISO_FLAG_FORCE_COMPUTE_BINARIES`, `data.appContainers`, `matchedAppContainerRules`, `matched_app_container` guard).
  - Step 9 VM E2E & probes (`FwDiagnose-E2E`, approvals `A1–A8`): `FwDiagnose\tests\e2e\` (`Invoke-FwDiagnoseE2E.ps1`, `FwDiagnoseE2E.Guest.ps1`, `FwDiagnoseE2E.Fixtures.psm1`, `Test-E2EHarnessSelfTest.ps1`, `New-FwRuleAtSchemaVersion.vcxproj`) and `FwDiagnose\tests\wow64-probe\Wow64Probe.vcxproj` (`x64` & `x86`); passed `Gate 5` base-vs-head (`49fb247` vs `85e73be`) console comparisons, schema `2.27`/`2.31`/`2.33` rules, `F-AC` logged-off AppContainer probe (`flags0` & `NETISO_FLAG_FORCE_COMPUTE_BINARIES` both true for `ac2LoggedOnCount=0`), `S-M1` prompt controller, `S-M2` Shields Up, `S-EV1..S-EV4` live UDP drop capture (`ctrl_c`, `ctrl_break`, `console_close`), and `Wow64Probe` (`x86` `agentservice.exe` `0x80070002` redirected / `0x00000000` unredirected; `Sysnative` `0x80070003` on native `x64`).
  - Step 10 (`x64` scope), `F-AC` x64 `Complete`, WOW64 command policy, & follow-ups: `ParseCommandLine` rejects `-clean-rules` and `-remove-callouts` in 32-bit WOW64 processes (`ERROR_NOT_SUPPORTED` / `50`, before any `-json`/`-jsonl` file is created, naming the native 64-bit build) while keeping `-enable-shields-up`, `-disable-shields-up`, `-signal-restore-callouts`, and all read-only commands (`-analyze-rules`, `-analyze-wfp`, `-list-app-packages`, `-wfp-events`, `-tcpip-events`) supported on WOW64; `GetAppContainerCoverage` (`ResolveAppContainerCoverageForMachine` via `IsWow64Process2`) returns `Complete` on native `AMD64` (`Unresolved` on `ARM64` and emulated `x64`-on-`ARM64`, and no longer reached on WOW64 in production), verified live by `S-M1` deleting `v233-absent-pfn` while protecting `v233-fac-user1`/`v233-fac-user2` in `matchedAppContainerRules`; `ExpandStringAsNative` + `FindFileAsNative` (`Wow64DisableWow64FsRedirection` + fail-fast revert; `\Sysnative\` `ERROR_PATH_NOT_FOUND`) enable `x86`-on-`x64` `-analyze-rules` application checks matching `x64` (`WOW64-AnalyzeRulesParity`), while `RunningUnderWow64OnArm64()` keeps `ARM64` skipped (`wow64_redirection`); `07-Q11` (`ExpandStringResourcePath` WOW64 redirection) and `x86` `F-AC` probing are permanently closed as not needed (`FWEnumFirewallRules` resolves system indirect strings natively on live machines and WOW64 cannot run `-clean-rules`); `FirewallRules.cpp` uses `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`; `TcpipEvents.cpp` removes the duplicate `PathDirection` read while intentionally retaining the `IpDiscardReason`, `InetDiscardReason`, and `FlDiscardReason` reference enums; `ProfileJsonReportAppPackages.cpp` builds local `data` and synthesizes fallback `app_container_enumeration_failed` on double-OOM; and `WfpEvents.cpp` fixes `05-Q7`/`05-Q8` console quirks and `FAIL_FAST` fallbacks.
- **Verified against current working tree:** `8` warning-free MSBuild builds (`0` warnings, `0` errors: `WindowsNetworkingTools.sln` `Debug|x64`, `Release|x64`, `Debug|x86`, `Release|x86`, `New-FwRuleAtSchemaVersion` `Debug|x64`/`Release|x64`, `Wow64Probe` `Debug|x64`/`Debug|Win32`), `8` unit-test runs (`0` failures: `FirewallRulePrintTests` `2243`/`2244`, `EventPrintTests` `305`/`305`, `ProfileJsonReportTests`, `NormalizedStringTests`), `Test-FwDiagnoseJsonSchemas.ps1` (`198` `PASS` lines / `0` `FAIL` lines across `186` JSON captures [`159` conformance, `27` helper] + `4` JSONL streams, `2,232` mutations, `507/508` coverage predicates, `56` known gaps) + `-SelfTest` (`30/30` PASS), `Test-E2EHarnessSelfTest.ps1` (`43/43` PASS), VS 18 `clang-format` (`13/13` changed C/C++ files clean) and `0` lone LFs across all modified/untracked files, `8` read-only CLI checks (`x64`/`x86`: exit `0`), and live `FwDiagnose-E2E` runs (`18/18` PASS full suite + independent subset parity/cleanup verification).
- **Remaining work (ARM64 hardware / future follow-ups):**
  - **ARM64 hardware probes (`03-3Q7`, `07-Q9`, `07-Q10`):** Run `F-AC` and `Wow64Probe` on an `ARM64` Windows machine before deciding `GetAppContainerCoverage` on `ARM64`, replacing `RunningUnderWow64OnArm64()`, or removing `wow64_redirection` from `analyze-rules.schema.json`.
  - **Closed as not needed:** `07-Q11` (`ExpandStringResourcePath` WOW64 redirection) and `x86` `F-AC` probing (`FWEnumFirewallRules` resolves system indirect strings natively on live machines and WOW64 rejects `-clean-rules`, so `GetAppContainerCoverage` is not reached on WOW64 in production).
  - **Minor test boundary cleanup:** Replace the modulo-0 boundary values (`65536` network, `256` framing) in `EventPrintTests.cpp` if stricter single-value assertions are desired alongside `65537` / `257`.

## Remaining work

Steps 1–10 (`x64`/`x86` scope), Gate 5, `F-AC` (`x64`), WOW64 `-clean-rules`/`-remove-callouts` rejection, and all planned product follow-ups are implemented and verified locally and on `FwDiagnose-E2E`. `07-Q11` and `x86` `F-AC` probing are permanently closed as not needed; only `ARM64` hardware probes (`03-3Q7`, `07-Q9`/`07-Q10`) and minor test boundary cleanup remain open in [WORK-PLAN.md](WORK-PLAN.md#remaining-hardware-dependent-follow-ups).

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
