# FwDiagnose: work plan

The branch work order, including completed implementation and remaining checks. Read [RESUME.md](RESUME.md) for the latest evidence, [gates](RESUME.md#gates-run-all-before-committing-a-pass), and working rules, then the relevant workstream file. Each file under `work-plan/` is self-contained and source-anchored: [F] verified in source, [I] inferred, [R] recommended. Line numbers are approximate; search for the named function before editing.

## How to use this plan

- Do the steps in the order of the [work order](#work-order). Do not start a step before the steps it depends on are merged and their gates passed.
- Before implementing a part, the user must answer that part's open questions ([decisions](#decisions-needed-from-the-user)). Present the recommended answer and the workstream file's worked example; code only after approval ([working rules](RESUME.md#working-rules-agreed-with-the-user)).
- Ownership: the implementer (forge) writes production code; a separate tester writes the tests and comment-only test changes; the implementer never writes the tests. Reviews and validation follow the [gates](RESUME.md#gates-run-all-before-committing-a-pass).
- Never run `-clean-rules`, `-enable-shields-up`, `-disable-shields-up`, `-remove-callouts` or `-signal-restore-callouts` as smoke tests on the development machine. Commands that change state run only on the dedicated test VM ([06](work-plan/06-vm-e2e.md)), with the user's separate approval.
- When a step is done, set its status below and update RESUME.md "Current state". Commit only when the user asks.

## Work order

| # | Item | Workstream file | Depends on | Size | Status |
|---|------|-----------------|------------|------|--------|
| 1 | Item 12: no JSON file for a rejected command line (new `CommandLine.cpp`), plus the comment fixes | [01](work-plan/01-item12-command-line.md) | none | M | Implemented; local Gates 1–4, 6 & safe CLI checks pass; Gate 5 open |
| 2 | B1: issues 1 (`On`/`Off`), 4 (blank line), 6 (Equivalent-to-Public note once per run) | [02](work-plan/02-console-json-fixes.md#batching-recommendation) | 1 (soft: separate capture diff) | S | Implemented; local Gates 1–4 & 6 pass; Gate 5 open |
| 3 | B2: issue 11 (no `app_container_sid_not_derived` flood), then issue 2 (no Top 3 rankings in `-clean-rules`) | [02](work-plan/02-console-json-fixes.md#batching-recommendation) | 2 | M | Implemented; local Gates 1–4 & 6 pass; Gate 5 open |
| 4 | Issue 5: duplicates in read-only stores, which `-clean-rules` never modifies, get a per-store note (then the 03-5Q2 line) | [03](work-plan/03-clean-rules.md#issue-5-duplicates-are-still-reported-after--clean-rules) | 3 | S | Implemented; local Gates 1–4 & 6 pass; Gate 5 open |
| 5 | Issue 3: `-clean-rules` deletes rules whose package is confirmed not installed | [03](work-plan/03-clean-rules.md#issue-3--clean-rules-does-not-delete-rules-whose-package-is-not-installed) | 3 (issue 11), 4 | L | Implemented (`Complete` on native `AMD64` after `F-AC` proof; `Unresolved` on `ARM64` & emulated `x64`-on-`ARM64`; `-clean-rules` rejected on WOW64, so `GetAppContainerCoverage` is not reached on WOW64); local Gates 1–4 & 6 + VM pass |
| 6 | Issues 7, 8, 9: fold `-analyze-inbound-rules` and `-analyze-app-package-rules` into `-analyze-rules` | [04](work-plan/04-fold-analysis-commands.md) | 1, 2, 3; 4 and 5 (soft: same function) | L | Implemented; local Gates 1–4 & 6 + VM pass |
| 7 | B3: issue 10 (third-party callouts grouped by driver) | [02](work-plan/02-console-json-fixes.md#issue-10-group-third-party-callouts-by-driver-with-the-drivers-friendly-name) | 3 (may move earlier; independent of 4-6) | M | Implemented; local Gates 1–4 & 6 + VM pass |
| 8 | Event JSON: E1 console refactor, E2 sink, E3-E4 `-jsonl`, E5 `-json` spool, E6 termination, E7 docs, `05-Q7`/`05-Q8` console fixes | [05](work-plan/05-event-json.md#13-increments) | 1 (E0 is item 12) | L | Implemented; local Gates 1–4 & 6 + VM pass |
| 8b | AppContainer augmentation: `NetworkIsolationEnumAppContainers` (`NETISO_FLAG_FORCE_COMPUTE_BINARIES`, binaries & capabilities) in `-list-app-packages` and `-analyze-rules`/`-clean-rules` | [ARCHITECTURE](ARCHITECTURE.md), [JSON-OUTPUT](JSON-OUTPUT.md) | 5, 6 | M | Implemented; local Gates 1–4, 6 + VM pass |
| 9 | VM end-to-end tests V1-V5 (`F-AC`, Gate 5, `Wow64Probe`) | [06](work-plan/06-vm-e2e.md#28-increments-for-scope-2) | 6; user approvals A1-A8 | L | Implemented and verified on `FwDiagnose-E2E` (`26300.9457`, approvals `A1–A8`) |
| 10 | WOW64 native application-file checks (`x64` scope; `ARM64` skipped until probed) and WOW64 command policy (`-clean-rules` / `-remove-callouts` rejected; Shields Up & read-only supported) | [07](work-plan/07-wow64.md) | probe; user go-ahead | M | Implemented (`x64` probe verified on `26300.9457`; `ARM64` stays skipped per `07-Q9`/`07-Q10`; `07-Q11` and `x86` `F-AC` probing closed as not needed) |

Dependency notes: 04 phase 1 lists item 12 and issues 1, 4, 6, 11, 2, 5, 3 as prerequisites; 5 and 3 are soft (independent logic, but they edit `ProcessFirewallRules` too). 02 says B3 can go anywhere after B2. 05's increments need only item 12; they can run in parallel with steps 2-7 if a second implementer is free, but each pass still has its own capture baseline.

## Overlaps resolved

- **(a) Issue 6** is in 02 and 04. It is implemented standalone in step 2 (02, `PrintInboundEquivalenceNote()`, once per run). 04 keeps the behavior and only places the call (04-Q5: in the first store whose inbound total is greater than 0); its former `InboundEquivalenceNote` parameter is not needed. Both files say so.
- **(b) Item 12** is 01 and 05's "E0". 01 owns it; E0 in 05 is a pointer.
- **(c) Issue 2 vs 04's `clean_rules` section order:** 04's per-store order for `clean_rules` has no `filterRankings`, contingent on the answer to 02-2a (recommended: drop from console and JSON). If the user keeps them in JSON, 04 section 3.1 restores the entry.
- **(d) Issue 5 and issue 3 in 04's per-store order (04 section 3.1):** the issue 5 read-only note goes after step 2 (load failure / "No Rules") and before step 3 (`SortRulesByName`); the 5Q2 "remaining" line goes at the end of step 13. Issue 3's `DeleteMissingPackageRules` goes after step 9; its 3Q3 sub-line goes in the step 7 app-package summary, before 04's two package-reference lines, and issue 3 renames the count line.
- **(e) The `tests\ProfileJsonReportTests.cpp` ~8104 comment** points to [JSON-OUTPUT.md "Run"](JSON-OUTPUT.md#run), not "Sections and stores" as an earlier RESUME.md said (01-Q3, resolved).
- **(f) Issue 11 before issue 3 and 04:** issue 11 changes verbose console output and `AnalyzePackageRules`/`PrintPackageAnalysis`, which issue 3 and 04 also change. Landing it first keeps each capture diff separate.
- **(g) Parsing after item 12** lives in `CommandLine.cpp`. 04's removed-flag message becomes a new `CommandLineRejection` value there, checked right after `-?` and before every other check (01 step 0b, 04-Q11), and 01's parse tests that use the removed flags are updated in step 6.
- **(h) 05 "open the file at validation time"** for `-jsonl` and the spool conflicts with item 12. Resolved: validate in `ParseCommandLine`; create files only after validation, when work starts.
- **(i) Build list:** 05's per-increment build list (x64 and x86 Debug) is weaker than gate 1. RESUME's gates govern every pass.
- **(j) VM scenarios:** 06's S-R2/S-R3 used the removed commands; they target the folded `-analyze-rules` sections, S-H1 also checks the removed-flag message, and S-M1 checks issue 3's package phase.
- **(k) Step enum:** issue 3's new step `delete_missing_package_rules` may need adding to the store step enum in `common.schema.json` (03 lists it under JSON impact).
- **(l) Gate 3 baseline:** `x64\Debug\review-batchc\captures` is valid only for the first pass; each later pass uses captures made from the commit before it. Gate 5's command list drops the two removed commands after step 6.
- **(m) Issue 3 and the VM:** issue 3 offers a deletion only when AppContainer coverage is proven complete; the proof is fixture F-AC on the VM (06 section 2.5). Step 5 can merge first with coverage `Unresolved` (it then reports and never deletes; 03-3Q7). 06's prompt controller needs prompts flushed (06-Q2); the flush is implemented.

## Decisions needed from the user

Already decided: item 12 = option (c); `schemaVersion` stays `"1.0"` for the report changes; `-json` is not yet released (schema changes need no version bump); `F-AC` logged-off AppContainer coverage is `Complete` on native `AMD64`; `x86`-on-`x64` WOW64 application-file checks are implemented for `-analyze-rules` (`ARM64` remains `Unresolved` / skipped until probed on `ARM64` hardware); and 32-bit WOW64 processes reject `-clean-rules` and `-remove-callouts` with `ERROR_NOT_SUPPORTED` (`50`) before any `-json`/`-jsonl` file is created (naming the native 64-bit build), while keeping `-enable-shields-up`, `-disable-shields-up`, `-signal-restore-callouts`, and all read-only commands (`-analyze-rules`, `-analyze-wfp`, `-list-app-packages`, `-wfp-events`, `-tcpip-events`) supported (`07-Q11` and `x86` `F-AC` probing are permanently closed as not needed). Detail and alternatives are in each file.

All item 12, B1–B3, Issue 3/5, Fold, Event JSON, `06-A1..A8`, `06-Q1`/`06-Q2`, and `07-Q9..Q11` decisions below are approved by the user and reflected in the current implementation; only the deferred `ARM64` hardware probes (`03-3Q7`, `07-Q9`/`07-Q10`) remain open for future hardware follow-up.

| ID | Question | Decision / Recommended | Blocks |
|----|----------|-------------|--------|
| 01-Q1 | Keep `parse_arguments` run step? | **Decided (user):** Remove; start at `load_configuration` | 1 |
| 01-Q2 | When to print "Temporarily removing filters for callout driver"? | **Decided (user):** At execution, only when removal runs | 1 |
| 01-Q3 | Target of the ~8104 comment | **Decided (fact):** JSON-OUTPUT.md "Run" | - |
| 01-Q4 | Package commands still ignore unknown arguments? | **Decided (user):** Keep | 1 |
| 01-Q5 | `-json -?` | **Decided (user):** Usage, exit 0, no file | 1 |
| 02-1a | Also `True`/`False` to `Yes`/`No`? | **Decided (user):** No | 2 |
| 02-2a | Drop rankings from JSON too? | **Decided (user):** Yes, both; skip computing | 3, 6 |
| 02-2b | Skip loading WFP filters for `-clean-rules`? | **Decided (user):** Not now | 3 |
| 02-6a | Note unconditionally once? | **Decided (user):** Yes | 2 |
| 02-10a | Driver friendly-name source | **Decided (user):** SCM `DisplayName`; also find the image path (SCM `ImagePath`, then loaded-driver list) and add `driverImagePath` to the JSON | 7 |
| 02-10b | Callout IDs per line | **Decided (user):** 10; applies only to the `-verbose` ID list | 7 |
| 02-10c | Keep callout names in the summary? | **Decided (user, changed):** Yes, names per driver; callout IDs dropped from the summary (verbose and JSON only) | 7 |
| 02-10d | Group the JSON too? | **Decided (user):** add `thirdPartyCalloutDrivers` (name, display name, image path, callout names/IDs); keep `thirdPartyCallouts`; user will review with real-world data | 7 |
| 02-10e | Print the image path in the console? | **Decided (user):** Only under `-verbose` | 7 |
| 02-11a | Drop full-name `info` diagnostics from the inventory too? | **Decided (user):** No | 3 |
| 02-11b | Keep a full-name count line? | **Decided (user):** No | 3 |
| 03-3Q1 | Delete package-ID-only rules with no matching package? | **Decided (user):** No | 5 |
| 03-3Q2 | Delete an AppIso rule whose owner lacks the package but another user has it? | **Decided (user):** No | 5 |
| 03-3Q3 | Split the "non-existing package" count (package-shaped vs other AppContainers)? | **Decided (user):** Yes, with a sub-line | 5 |
| 03-3Q4 | Record not-confirmed rules in JSON? | **Decided (user):** Yes: `cleanup` info diagnostic `missing_package_not_confirmed` | 5 |
| 03-3Q5 | `CheckFailed` for one name fails the store? | **Decided (user):** No | 5 |
| 03-3Q6 | `NetworkIsolationEnumAppContainers` flags | **Decided (user):** `NETISO_FLAG_FORCE_COMPUTE_BINARIES` until the VM probe shows `0` is equal (required for `binaries` output in `-list-app-packages` and `-analyze-rules`) | 5, 8b |
| 03-3Q7 | Logged-off users' AppContainers not enumerated, or platform not probed | **Decided (user) + VM F-AC verified (`26300.9457`):** `Complete` on native `AMD64` (`IsWow64Process2`); `Unresolved` (report-only, never delete) on `ARM64` (including emulated `x64`) and unprobed platforms (`GetAppContainerCoverage` is no longer reached on WOW64 in production and `x86` `F-AC` probing is permanently closed as not needed because `-clean-rules` is rejected on WOW64) | 5 |
| 03-3Q8 | Approved rule fails the pre-deletion re-check | **Decided (user):** `NotAttempted` + console line + diagnostic | 5 |
| 03-5Q1 | Add the read-only fact to `analyze_rules` JSON? | **Decided (user):** No | 4 |
| 03-5Q2 | Add an "After cleanup ... remaining" line in writable stores? | **Decided (user):** Yes, separate step after the note | 4 |
| 03-5Q3 | Name Defender/OS policy as the source of WSH duplicates? | **Decided (user):** No | 4 |
| 04-Q1 | User summary counts | **Decided (user):** All rules in the store | 6 |
| 04-Q2 | Inbound section position | **Decided (user):** Last in the store, new heading | 6 |
| 04-Q3 | User summary position | **Decided (user):** After app-package summary | 6 |
| 04-Q4 | Old flags | **Decided (user):** Remove; specific message, usage, `ERROR_BAD_ARGUMENTS` | 6 |
| 04-Q5 | Equivalence note position | **Decided (user):** First store with inbound total > 0 | 6 |
| 04-Q6 | `-clean-rules` prints both new sections? | **Decided (user):** Yes, for stores it modifies | 6 |
| 04-Q7 | Verbose inbound per-rule lists? | **Decided (user):** Yes | 6 |
| 04-Q8 | JSON rule lists for user analysis? | **Decided (user):** No, counts only | 6 |
| 04-Q9 | Keep `excludedDeletedRuleCount`? | **Decided (user):** Keep | 6 |
| 04-Q10 | Keep `-list-app-packages`? | **Decided (user):** Keep and augment with `NetworkIsolationEnumAppContainers` (`data.appContainers`) | 6, 8b |
| 04-Q11 | `-?` with a removed flag | **Decided (user):** Usage, exit 0; removed-flag check next, before all others | 6 |
| 05-Q1 | Ctrl-C end status | **Decided (user):** `completed`; `stopReason` tells cases apart | 8 |
| 05-Q2 | Event `schemaVersion` | **Decided (user):** "1.0" stays for event output too, no version change | 8 |
| 05-Q3 | `-jsonl` share-read while capturing? | **Decided (user):** Yes | 8 |
| 05-Q4 | Event and report commands under `-json` | **Decided (user):** Exclusive | 8 |
| 05-Q5 | `-assemble-event-spool` later? | **Decided (user):** Not now | 8 |
| 05-Q6 | Where event tests live | **Decided (user):** Rename to `EventPrintTests`; JSON in `ProfileJsonReportTests` | 8 |
| 05-Q7 | Fix WFP console quirks now? | **Decided (user):** Byte-identical in Step 8, then fixed in follow-up pass | 8, 10 |
| 05-Q8 | Replace `FAIL_FAST` on time conversion? | **Decided (user):** Yes, implemented in follow-up pass | 8, 10 |
| 05-Q12 | Queue capacity and timeout | **Decided (user):** Constants | 8 |
| 05-Q13 | `-json` event target after a failed assembly | **Decided (user):** Complete or untouched (temp file + rename); spool kept | 8 |
| 06-A1..A8 | VM approvals (create, copy, read-only, mutating, clean, Shields Up, traffic, revert) | **Decided (user, 2026-12-23):** Approved for `FwDiagnose-E2E` | 9 |
| 06-Q1 | Validating VM reports | **Decided (user):** Tester adds a `-ReportsOnly` validator mode (implemented) | 9 |
| 06-Q2 | Prompts not flushed before reading stdin | **Decided (user):** Flush implemented (`FlushPromptOutput` / `fflush(stdout)` before each stdin prompt read; not ConPTY) | 9 (V4) |
| 07-Q9 | ARM64 probe; skip until then? | **Decided (user):** Keep the `ARM64` skip until probed on `ARM64` hardware (`x64` probe verified on `26300.9457`) | 10 |
| 07-Q10 | `wow64_redirection` in schema | **Decided (user):** Keep while the `ARM64` skip emits it; remove only after an `ARM64` probe removes the last producer | 10 |
| 07-Q11 | Native redirection for string-resource DLLs? | **Decided (user, closed as not needed):** `FWEnumFirewallRules` resolves system indirect strings natively on live machines and WOW64 cannot run `-clean-rules` | 10 |

## Gates

Every pass runs all six [gates in RESUME.md](RESUME.md#gates-run-all-before-committing-a-pass), with the baseline note in overlap (l). Extra per-workstream gates:

- 04: the phased sequence and its gates ([04 section 10](work-plan/04-fold-analysis-commands.md#10-phased-sequence-with-gates)).
- 05: the executor rules ([05](work-plan/05-event-json.md#executor-rules)), which also apply to 06 and 07.
- 06: the user approvals A1-A8 ([06 section 2.1](work-plan/06-vm-e2e.md#21-roles-and-approvals)); never on a working machine.
- 07: the probe result before the design is final ([07 section 3.2](work-plan/07-wow64.md#32-probe-first-before-any-design-is-final)).

## Definition of done

- 01: every item of the [01 acceptance checklist](work-plan/01-item12-command-line.md#acceptance-checklist) is checked.
- 02: every item of the [02 acceptance checklist](work-plan/02-console-json-fixes.md#acceptance-checklist), per batch.
- 03: the issue 3 [acceptance checklist](work-plan/03-clean-rules.md#acceptance-checklist) and the issue 5 [acceptance checklist](work-plan/03-clean-rules.md#acceptance-checklist-1).
- 04: the [04 acceptance checks](work-plan/04-fold-analysis-commands.md#12-acceptance-checks).
- 05: the [05 acceptance checks](work-plan/05-event-json.md#15-acceptance-checks).
- 06: every item of the [06 acceptance checks](work-plan/06-vm-e2e.md#29-acceptance-checks).
- 07: the [07 acceptance checks](work-plan/07-wow64.md#37-acceptance-checks).

## Remaining hardware-dependent follow-ups

The `FirewallRules.cpp` (`LoadLibraryExW`), `FirewallRulePrintTests.cpp` (`InstalledPackageLookups` designated initializers), `TcpipEvents.cpp` (duplicate `PathDirection` read removed; `IpDiscardReason`, `InetDiscardReason`, and `FlDiscardReason` reference enums intentionally retained), `ProfileJsonReportAppPackages.cpp` (local `data` build & double-OOM fallback), `WfpEvents.cpp` (`05-Q7`/`05-Q8`), WOW64 `-clean-rules`/`-remove-callouts` rejection (`ERROR_NOT_SUPPORTED`), and `ARCHITECTURE.md` / `TESTING-PLAN.md` mixed-reference wording items are implemented. `07-Q11` (`ExpandStringResourcePath` WOW64 redirection) and `x86` `F-AC` probing are permanently closed as not needed (`FWEnumFirewallRules` resolves system indirect strings natively on live machines and WOW64 cannot run `-clean-rules`, so `GetAppContainerCoverage` is no longer reached on WOW64 in production). Remaining items requiring separate `ARM64` hardware or future cleanup:

- **ARM64 hardware probes (`03-3Q7`, `07-Q9`, `07-Q10`):** Run `F-AC` and `Wow64Probe` (`ARM64` + `x86` emulation) on an `ARM64` Windows machine before changing `GetAppContainerCoverage` (`Unresolved` on `ARM64`), `RunningUnderWow64OnArm64`, or removing `wow64_redirection` from `analyze-rules.schema.json`.
- **`EventPrintTests.cpp` wrap-boundary cleanup:** Replace the modulo-0 boundary values (`65536` network, `256` framing) if stricter single-value assertions are desired alongside the existing `65537` / `257` tests.
