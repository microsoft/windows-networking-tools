# 02: console and JSON fixes for manual-test issues 1, 2, 4, 6, 10 and 11

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools` (paths are relative to its root), branch `khorton/FirewallRuleAnalysis`, folder `FwDiagnose\`.
All paths below are relative to `FwDiagnose\` unless they start with `x64\` (repo root).
Markers: **[F]** fact read from code or captures, **[I]** inference, **[R]** recommendation.
Line numbers are approximate (±10). Search for the quoted text, not the line number.

Cross-workstream notes:
- Issue 6 is implemented here, standalone, in batch B1. [04-fold-analysis-commands.md](04-fold-analysis-commands.md) keeps the once-per-run behavior when it folds the inbound analysis into `-analyze-rules`, and reuses `PrintInboundEquivalenceNote()`.
- Issue 2 decides whether `clean_rules` stores keep `filterRankings` (open question 2a). 04 follows that answer.
- Issue 11 lands before issue 3 ([03-clean-rules.md](03-clean-rules.md)) and before 04: both edit `AnalyzePackageRules`/`PrintPackageAnalysis` and the `packageAnalysis` captures, and a separate capture diff per change is easier to review.
- Issue 10 (batch B3) is independent of 03 and 04; it can run any time after batch B2.

Rules that apply to every batch (from JSON-OUTPUT.md lines 17-28 and RESUME.md):
- [F] Console and JSON come from the same result. JSON may add detail. JSON must not leave out anything the console reports. The representation may differ.
- [F] Output order must not depend on enumeration order. Sort with `NormalizedString::AlphabeticalCompare`, then a stable tie-break.
- [F] `schemaVersion` stays `"1.0"` (`-json` is unreleased).
- [F] When a JSON key is added or removed, these change together:
  - the writer
  - `schemas\*.schema.json`
  - `tests\schema-coverage.json`
  - `c_jsonObjectKinds` in `ProfileJsonReportCore.cpp`, for a new object or array key
  - a `conformance` capture in `ProfileJsonReportTests`
- [F] Never run `-clean-rules`, Shields Up or `-remove-callouts` as smoke tests.
- [F] `FirewallRulePrintTests` does **not** compile `FirewallRules.cpp` or `FwDiagnose.cpp`. Console code there can be unit-tested only after it moves into a module the test project compiles, such as `ShieldsUpChange.cpp`, `DuplicateAnalysis.cpp`, `InboundProfileAnalysis.cpp`, `WfpAnalysis.cpp` or `PackageAnalysis.cpp`.

---

## Issue 1: profile "Enabled" prints `1`

### Current behavior [F]
- `FirewallRules.cpp`, `ProcessFirewallPolicy`, profile loop at about lines 1095-1192:
  - Line ~1105 reads `data.enabled` with `ReadFirewallProfileProperty<int32_t>(..., {0, 1, 2})`.
  - Line ~1163 prints it with `data.enabled.has_value() ? std::to_wstring(*data.enabled).c_str() : L"Unavailable"`. The format line is `"    Enabled: %ls\n"`, at about line 1152.
- No other field in this block prints a raw integer:

| Field | Printed by | Values |
|---|---|---|
| Shield's Up | inline | `Enabled`, `Disabled`, `Unavailable` |
| Default Inbound/Outbound Action | `PrintFirewallAction` (~882) | words |
| Allow Inbound Rules, Allow Local Firewall Rules, Allow User Apps, Allow User Ports, Allow Unicast Response To Multicast | `PrintFirewallBoolean` (~902) | `0`→`False`, `1`→`True`, `2`→`Not Configured`, other→`<Unknown Boolean value: N>`, nullopt→`Unavailable` |
| Disabled Interface Aliases | inline | `None`, a list, or `Unavailable` |

- Capture `x64\Debug\review-batchc\g5\analyze-rules.head.txt` prints `    Enabled: 1` for Domain, Private and Public.
- JSON (`ProfileJsonReportRules.cpp`, `WriteFirewallProfileJson`, ~111-139) writes `enabled` as `GetJsonCodedValueObject(profile.enabled, PolicyValueKind::Boolean)`. That gives `{ "code": 1, "state": "true" }`, with states `true`, `false`, `not_configured`, `unknown` and `unavailable`.

### Change
Console only. The text becomes the Windows UI words:

| `data.enabled` | Before | After |
|---|---|---|
| 1 | `    Enabled: 1` | `    Enabled: On` |
| 0 | `    Enabled: 0` | `    Enabled: Off` |
| 2 | `    Enabled: 2` | `    Enabled: Not Configured` |
| N, any other value | `    Enabled: N` | `    Enabled: <Unknown Enabled value: N>` |
| nullopt | `    Enabled: Unavailable` | unchanged |

[R] The JSON does not change: it is already typed (`code` + `state`). The console words are a representation of the same `state`, which the agreement rule allows.

### Steps
1. In `ShieldsUpChange.h`, next to `GetFirewallProfileConsoleName` (~81), declare:
   ```cpp
   // the console text of a profile's Enabled setting, as the Windows Firewall UI words it
   std::wstring
   GetFirewallProfileEnabledConsoleText(const std::optional<int32_t>& enabled);
   ```
   Add `#include <optional>` if it is missing.
   [R] Use this module because the profile console-name helper already lives there and `FirewallRulePrintTests` compiles it. No project file changes are needed.
2. In `ShieldsUpChange.cpp`, implement the function with the table above. Use `std::format(L"<Unknown Enabled value: {}>", *enabled)` for an unknown value.
3. In `FirewallRules.cpp` at ~1163, replace the `std::to_wstring(...)` expression with `GetFirewallProfileEnabledConsoleText(data.enabled).c_str()`.
   - Keep the temporary alive for the `printf` call. A temporary in the argument list lives until the end of the full expression, so this is safe.
   - Add `#include "ShieldsUpChange.h"` if it is not already included.
4. Do not change `PrintFirewallBoolean` or `PrintFirewallAction`. See open question 1a.

### Tests
- `tests\FirewallRulePrintTests.cpp`: add `TestFirewallProfileEnabledConsoleText`, mirroring the style of the existing `GetFirewallProfileConsoleName` tests (search `GetFirewallProfileConsoleName(` in that file). Check the inputs 1, 0, 2, 7, -1 and nullopt. Register it in `wmain`.
- JSON: no change. `TestProfileDiagnosticsProductionOrderJson` already covers the unrecognized `Enabled` code.

### JSON / schema / docs impact
- JSON: none. Schemas: none. Captures: none.
- Docs: JSON-OUTPUT.md line ~162 lists `enabled` as a field. No change is needed. Optionally add: "the console prints On/Off/Not Configured".
- TESTING-PLAN.md: add one row, or extend the profile-console row, for the new test.

### Risks
- [I] Low. Scripts that parse `Enabled: 1` from the console would break, but console text is not a contract.

### Open questions
- **1a.** Should `True`/`False` (Allow Inbound Rules etc.) also become `Yes`/`No` to match the Windows UI? **[R] No.** Change only `Enabled`, which is what the user reported. Ask before touching the others.

---

## Issue 2: `-clean-rules` prints the Top 3 filter rankings

### Current behavior [F]
- `FirewallRules.cpp`, `details::RankRulesByFilterCounts` (~266-287):
  - calls `SortFilterDetailsByName`
  - calls `AnalyzeFilterRankings` (which uses `CountFiltersByName` and `CountFilterConditionsByName`)
  - calls `RecordOperationFailure` if the WFP filters failed to load
  - calls `WriteFilterRankingsJson`
  - prints `PrintFilterRankings(...)`. In `FilterRanking.cpp` (~205), each block starts with `"\n"`: `* Top 3 rule names by WFP filter count` / `... filter-condition count`.
- `ProcessFirewallRules` calls it unconditionally (step `rank_filters`, ~1385-1389) for both `-analyze-rules` and `-clean-rules`. The command is decided at ~1213 with `CleanBrokenRulesEnabled()`.
- `FwDiagnose.cpp` `wfp_thread` (~693-703) loads the WFP callouts, sublayers, providers and filters for every command except `-remove-callouts`. Skipping the ranking therefore saves only the ranking computation, not the WFP enumeration.
- JSON:
  - `filterRankings` is an optional key of `ruleStoreBase` in `schemas\analyze-rules.schema.json` (~77).
  - `cleanRuleStore` in `schemas\clean-rules.schema.json` (~32-62) is `allOf: [ruleStoreBase, {cleanup ...}]`.
  - JSON-OUTPUT.md line ~208 has the `filterRankings` row; line ~215 says clean_rules has "the same `data` as `analyze_rules`".
  - COMMAND-LINE.md line ~25: "Filter rankings come from the WFP filters read once before any deletion, so they still include rules deleted earlier in the run."
- A WFP filter load failure today records a `failed` `filterRankings` section (`wfp_filters_not_loaded`) and a run failure for `-clean-rules` too.

### Agreement rule check [F]
JSON must not omit anything the console prints, but may add detail. So:
- Removing the rankings from the console only, and keeping `filterRankings` in the JSON, would be allowed.
- Removing them from both is also allowed.

### Change
[R] Remove ranking entirely from `-clean-rules`: no computation, no console text, no JSON section, and no `wfp_filters_not_loaded` failure path.
- The rankings are informational and are not used by cleanup.
- Keeping a JSON-only section would keep work and a failure path that the user said is not needed.

Console before (each `-clean-rules` store):
```
  * Summary of user-owner analysis ...
   - ...

  * Top 3 rule names by WFP filter count
   ...

  * Top 3 rule names by WFP filter-condition count
   ...
  * Summary of duplicate analysis of firewall rules:
```
After: the two Top-3 blocks are gone. With issue 4, the duplicate summary keeps one blank line before it.

### Steps
1. `FirewallRules.cpp`, `ProcessFirewallRules` ~1385: wrap the `rank_filters` step in `if (!cleanBrokenRules)`. Use the local variable already computed from `CleanBrokenRulesEnabled()` at ~1213; check its name.
   - The running-step name must still be set only when the step runs.
   - Check that `g_runningStep` / `store_analysis_interrupted` step ordering in JSON (the `step` enum in `analyze-rules.schema.json`) still validates when `rank_filters` is never reached for clean_rules. The step enum is shared; a value that is never written is fine.
2. Leave `wfp_thread` WFP filter loading unchanged.
   - [I] It is needed for `-analyze-rules`.
   - [I] For `-clean-rules`, skipping `LoadWfpFilters` would save time, but it changes the WFP failure diagnostics in the `run` section. Out of scope; see open question 2b.
3. `schemas\clean-rules.schema.json`, `cleanRuleStore`: add `"not": { "required": ["filterRankings"] }`. Add it next to the existing `allOf`, as a new `allOf` member with a `description`: `"-clean-rules does not rank rules by WFP filter count."`.
4. `tests\schema-coverage.json`:
   - Find every predicate with `"command": "clean_rules"` whose `instancePath` contains `filterRankings`. Delete it, or move it to `analyze_rules` if no analyze_rules predicate already covers the same `schemaLocation`. Search for `filterRankings` and check each hit's `command`.
   - Add a mutation, or rely on the validator's existing "unexpected key" mutation, so that a clean_rules store with `filterRankings` fails. Check `Invoke-Mutations` in `tests\Test-FwDiagnoseJsonSchemas.ps1` for a generic key-insertion mutation before adding one.

### Tests
- `tests\ProfileJsonReportTests.cpp`:
  - `WriteProductionOrderStoreJson` helper (~3948-4040): it calls `WriteFilterRankingsJson` for every store. Guard that call with `if (!cleanup)`, or the helper's equivalent flag, so the clean_rules production order matches.
  - `TestCleanRulesProductionOrderJson` (~4750). Expected key lists at ~4886 and ~5030 include `filterRankings`; remove it there.
  - `TestCleanRulesPromptsProductionOrderJson` (~5603). Line ~5772 reads `filterRankings` from a clean_rules store; delete that check, or replace it with `Check(!store.HasKey(L"filterRankings"), "...")`.
  - The `wmain` `writeCompletedResult` / `reportStatus` block (~8522): if it writes `WriteFilterRankingsJson` for `JsonCommand::CleanRules`, remove that call. Grep `WriteFilterRankingsJson(` and inspect each call's command.
  - Add an assertion in `TestCleanRulesProductionOrderJson` that no clean_rules store has `filterRankings`. That is the test that fails without the change.
- Console: `RankRulesByFilterCounts` is in `FirewallRules.cpp`, so it is not unit-testable. Rely on gate 5 (console base/head), but do not run `-clean-rules` on the real machine. Verify by code review and the JSON tests.

### JSON / schema / docs impact
- `clean_rules` stores lose `filterRankings`. Schema: the `clean-rules.schema.json` `not required`.
- JSON-OUTPUT.md:
  - line ~208 row: append "(`analyze_rules` only)"
  - line ~215: "The same `data` as `analyze_rules` except `filterRankings`, plus ..."
- COMMAND-LINE.md line ~25: delete the sentence "Filter rankings come from the WFP filters read once before any deletion, ...". Add "`-clean-rules` does not print filter rankings" where `-clean-rules` output is described.
- TESTING-PLAN.md: G2 rows (`TestCleanRulesProductionOrderJson`, prompts) mention "summary (`limit` 3)". Remove the limit mention for G2.
- Captures: the clean_rules conformance captures change. The capture diff (gate 3) must show only the removed `filterRankings`.

### Risks
- [I] Medium-low. Clean-rules no longer reports a WFP filter load failure under the stores. The `run`-level WFP load diagnostics, if any, are unaffected.
- [I] The step enum still lists `rank_filters`; clean_rules simply never writes it.

### Open questions
- **2a.** Drop the rankings from the JSON too, or from the console only? **[R] Drop from both, and skip the computation.**
- **2b.** Also skip loading WFP filters for `-clean-rules`? **[R] Not now.** It changes run-level WFP diagnostics; do it as a separate item if wanted.

---

## Issue 4: no blank line before "Summary of duplicate analysis"

### Current behavior [F]
- `DuplicateAnalysis.cpp`, `PrintDuplicateAnalysis` (~132-160) builds text starting with `"  * Summary of duplicate analysis of firewall rules:\n"`, with no leading `"\n"`. For Summary output with no duplicates it returns an empty string.
- It is called from `FirewallRules.cpp` `CheckForDuplicateRules` (~303-312).
- Spacing in `analyze-rules.head.txt` (summary mode):
  - The status, application and package summaries are contiguous.
  - Each ranking block starts with `"\n"` (`FilterRanking.cpp` ~205).
  - The duplicate summary follows the last ranking line directly.
- In `analyze-rules-verbose.head.txt`, every section is preceded by a blank line except the duplicate summary.

### Change
Before:
```
   2: 'core networking - ...' (14)
  * Summary of duplicate analysis of firewall rules:
```
After:
```
   2: 'core networking - ...' (14)

  * Summary of duplicate analysis of firewall rules:
```
[R] Prepend `"\n"` inside `PrintDuplicateAnalysis`, only when the returned text is not empty, matching `PrintFilterRankings`.
[R] Do not add blank lines between the status, application and package summaries. They are a contiguous summary group in both modes today, and the user reported only the duplicate summary.

### Steps
1. `DuplicateAnalysis.cpp` `PrintDuplicateAnalysis`: change the first literal to `L"\n  * Summary of duplicate analysis of firewall rules:\n"`. The early empty return for "no duplicates, summary" stays empty.
2. `-clean-rules`: `FirewallRules.cpp` prints a `"\n"` before `DeleteDuplicateRules`. Check that no double blank line appears between the duplicate summary and the delete prompt. If one does, remove the extra `"\n"` in `FirewallRules.cpp` (search `DeleteDuplicateRules(`).

### Tests
Update these in `tests\FirewallRulePrintTests.cpp` (the expected summary strings gain a leading `\n`):
- `TestDuplicateAnalysisFindsAndOrdersSets` (~1994)
- `TestDuplicateAnalysisWithoutDuplicates` (~2027). If the verbose no-duplicates text is non-empty, it gains `\n` too; the summary empty string stays empty.
- `TestDuplicateAnalysisSkipsDeletedRules` (~2410)

These need no change:
- `TestRuleTextCannotForgeConsoleLines` (~5453) compares equal line counts on both sides.
- `TestRuleTextInFindingPrinters` (~6284) uses `find`.

Run the test exe and fix any other exact-match failure the same way.

### JSON / schema / docs impact
None.

### Risks
Low.

### Open questions
None.

---

## Issue 6: the "Equivalent to Public" note prints once per store

> Overlap with 04: implement this here, in batch B1. When 04 deletes `ProcessInboundRules`, only the one-line call site moves; `PrintInboundEquivalenceNote()` and its test stay, and the note still prints once per run (04 question Q5 decides where).

### Current behavior [F]
- `InboundProfileAnalysis.cpp`, `PrintInboundProfileAnalysis` (~416-460):
  - Text starts with `"\nAnalysis of Firewall rules allowing inbound connectivity\n"`.
  - When `totalRuleCount > 0` it appends the 7-line note ("Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public ...") plus `"\n"`.
- `FirewallRules.cpp`, `ProcessInboundRules` (~1430-1500) loops over the stores. For each it prints the store banner (which starts with `"\n"`) and then `PrintInboundProfileAnalysis`. So the note repeats for every store that has rules (`g5\analyze-inbound-rules.head.txt`).

### Change
[R] Move the note out of the per-store text and print it once, before the first store banner, unconditionally. Every invocation of `-analyze-inbound-rules` prints it once at the start of that command's output.

### Steps
1. `InboundProfileAnalysis.h/.cpp`: add
   ```cpp
   // the explanation of the Equivalent to Public group, printed once before the stores
   std::wstring
   PrintInboundEquivalenceNote();
   ```
   - It returns `"\n"` plus the exact 7 note lines currently in `PrintInboundProfileAnalysis`. Move the literal; do not reword it, because JSON-OUTPUT.md line 27 requires the wording to match the JSON terms.
   - It ends with the same trailing `"\n"` the note has today.
2. Remove the note (and its `totalRuleCount > 0` condition) from `PrintInboundProfileAnalysis`.
3. `FirewallRules.cpp` `ProcessInboundRules`: before the store loop, `std::printf("%ls", PrintInboundEquivalenceNote().c_str());`. Keep the existing console printing helper used in that function if it is not `printf`.
   - When `-analyze-rules` output precedes it, the leading `"\n"` separates them.
   - Each store banner already starts with `"\n"`.

### Tests
- `tests\FirewallRulePrintTests.cpp` `TestInboundConsoleText` (~4927-5017): remove the note from `expected_summary` (~4958). Add `TestInboundEquivalenceNoteText`, which checks that the note text is exactly the previous lines and that `PrintInboundProfileAnalysis` no longer contains `"Note that if a Private"`. The latter fails without the change.
- `tests\ProfileJsonReportTests.cpp` `RenderInboundConsoleFromJson` (~438-493): remove the branch that emits the note when the total is greater than 0 (~480-493). The callers that compare render against print (~794-799, ~1042) stay consistent because both sides drop the note.

### JSON / schema / docs impact
- JSON: none.
- COMMAND-LINE.md ~31: no change needed. Optionally add "the console explains the group once, before the first store."

### Risks
- [I] Low. With `-analyze-inbound-rules` alone and no store having rules, the note now prints anyway. That is acceptable (see 6a).

### Open questions
- **6a.** Print unconditionally, or only when some store has inbound rules? **[R] Unconditionally once.** It is simpler, and the stores are processed one at a time, so "any store has rules" is not known before the loop.

---

## Issue 10: group third-party callouts by driver, with the driver's friendly name

### Current behavior [F]
- `WfpAnalysis.cpp`, `GetWfpAnalysisConsoleLines` (~368-397) prints `Total callouts` and `Total 3rd party callouts`. Then, for each callout in `analysis.callouts` order where `IsThirdParty`, it prints:
  ```
         %ls [callout id: %u] [%ls]
  ```
  with name = `consoleName` or `(no name)`, and driver = `GetConsoleDriverName` (~107-110), which gives `(hidden)` when `driverName` is empty.
- The order is `analysis.callouts` order: enabled filter count descending, then key text. It is not grouped, so drivers repeat.
- Verbose additionally prints the per-layer `consoleText` list (~399-413). That list is unchanged by this plan.
- `driverName` comes from the ETW callout rundown `DriverName` property, for example `\Driver\ilowfp` (`WfpCallouts.cpp` ~434-517), matched by callout ID. `CalloutDetails` (`WfpCounters.h` ~207-226) has no display name.
- No friendly-name source exists today. The code base has no calls to `QueryServiceConfigW`, `OpenSCManagerW`, `RegLoadMUIStringW` or `SHLoadIndirectString`. `NormalizedFirewallRule.h` has `GetResolvedRuleText(PCWSTR, const StringResourceLoader&)` / `GetDefaultStringResourceLoader()` (~150-170), which resolve `@file,-id` strings.
- `-remove-callouts` already groups by driver (`WfpCallouts.cpp` `GroupThirdPartyCalloutsByDriver`, ~1174-1215: first-seen order, `NormalizedString` equality). Leave it unchanged.
- Production caller: `WfpOutput.cpp` ~39 calls `AnalyzeWfp(...)`.
- JSON (`ProfileJsonReportWfp.cpp` ~305-374): `summary.thirdPartyCallouts` is per-callout entries from `GetJsonWfpCalloutObject` (~31-62) with these keys: `calloutKey`, `calloutId`, `name`, `driverName`, `driverNameResolution`, `layerKey`, `layerName`, `toolClassification`, `enabledFilterCount`, `disabledFilterCount`. Schema: `analyze-wfp.schema.json` `summaryData` ~149-230.
- Capture `g5\analyze-wfp.head.txt` / `g5j\analyze-wfp.head.json`: 44 third-party callouts.
  - `\Driver\ilowfp` has 32: 28 named "Illumio WFP Callout" and 4 named "Illumio IPsec WFP Callout".
  - `\Driver\GlobalSecureAccessDriver` has 6.
  - `\Driver\WdNisDrv` has 6.

### Change
Decided by the user (10a-10d, with changes): the summary prints, per driver, the driver name, its friendly name and the distinct callout **names**. Callout IDs are not printed in the summary. Before (real capture `x64\Debug\review-batchc\g5\analyze-wfp.head.txt`, lines 6-50; 44 lines in enumeration order, so a driver repeats):
```
  * Total 3rd party callouts: 44
       Illumio WFP Callout [callout id: 320] [\Driver\ilowfp]
       Illumio WFP Callout [callout id: 324] [\Driver\ilowfp]
       Illumio WFP Callout [callout id: 318] [\Driver\ilowfp]
       Illumio WFP Callout [callout id: 322] [\Driver\ilowfp]
       ... (40 more lines, for example)
       Microsoft NaaS Platform IPv4 Connection End [callout id: 263] [\Driver\GlobalSecureAccessDriver]
       windefend_stream_v6 [callout id: 297] [\Driver\WdNisDrv]
```
After, without `-verbose` (data from the same capture: `\Driver\ilowfp` has 32 callouts with 2 distinct names, `\Driver\GlobalSecureAccessDriver` 6 callouts with 6 names, `\Driver\WdNisDrv` 6 callouts with 6 names; the bracketed friendly names are illustrative, they come from SCM):
```
  * Total 3rd party callouts: 44
       \Driver\GlobalSecureAccessDriver [Global Secure Access Driver]
           Microsoft NaaS Platform IPv4 Connection End
           Microsoft NaaS Platform IPv4 Connection Redirection
           Microsoft NaaS Platform IPv4 Connection Start
           Microsoft NaaS Platform IPv6 Connection End
           Microsoft NaaS Platform IPv6 Connection Redirection
           Microsoft NaaS Platform IPv6 Connection Start
       \Driver\ilowfp [Illumio WFP Driver]
           Illumio IPsec WFP Callout
           Illumio WFP Callout
       \Driver\WdNisDrv [Microsoft Defender Antivirus Network Inspection System Driver]
           windefend_datagram_v4
           windefend_datagram_v6
           windefend_flow_established_v4
           windefend_flow_established_v6
           windefend_stream_v4
           windefend_stream_v6
```
After, with `-verbose`: each group additionally prints the image path and the IDs (the `(hidden)` group would print `callout ids:` only):
```
       \Driver\ilowfp [Illumio WFP Driver]
           image: C:\Windows\System32\drivers\ilowfp.sys
           callout ids: 318, 319, 320, 321, 322, 323, 324, 325, 326, 327
                        328, 329, 330, 331, 332, 333, 334, 335, 336, 337
                        338, 339, 340, 341, 342, 343, 344, 345, 346, 347
                        348, 349
           Illumio IPsec WFP Callout
           Illumio WFP Callout
```
The image path line is printed only with `-verbose` (recommendation, open question 10e). The path shown is illustrative.

Rules [R]:
- One group per driver. Compare driver names with `NormalizedString` equality, as `GroupThirdPartyCalloutsByDriver` does. Display the spelling from the group's lowest callout ID.
- Sort the groups with `NormalizedString::AlphabeticalCompare` on the driver name. Put the `(hidden)` group (empty `driverName`) last. A tie cannot occur after grouping.
- Within a group, list each distinct callout name once, sorted with `NormalizedString::AlphabeticalCompare`. Tie-break (names equal under normalized compare but different text): ordinal compare of the raw text, then the lowest callout ID. An empty or missing name is shown as `(no name)` and sorts as that text. The names are the callouts' `consoleName`, escaped with `GetEscapedConsoleText`.
- Callout IDs are stored in the group, sorted ascending as numbers, and in JSON. They are printed only under `-verbose`, 10 per line (10b); continuation lines align under the first ID.
- Friendly name in brackets: the SCM service display name of the driver.
  - When the lookup fails, print `[display name unavailable]`.
  - For `(hidden)`, print `[driver name unavailable]` and skip the lookup.
  - Escape both names with `GetEscapedConsoleText`.
- Image path (10a addition): never printed without `-verbose`. With `-verbose`, print `image: <path>` under the driver line, or `image: (not found)` when absent. Escape with `GetEscapedConsoleText`.
- The verbose per-layer callout list is unchanged.

### Friendly-name and image-path lookup [R]
1. Strip a leading `\Driver\` (case-insensitive) from `driverName` to get the service name. If there is no `\Driver\` prefix (for example `\FileSystem\x`), use the text after the last `\`.
2. `OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)`, then `OpenServiceW(scm, name, SERVICE_QUERY_CONFIG)`, then `QueryServiceConfigW`. Call it twice: first get `ERROR_INSUFFICIENT_BUFFER` and the needed size, then call with the buffer. Use `wil::unique_schandle` for both handles. One query yields both `lpDisplayName` and `lpBinaryPathName`.
3. If `lpDisplayName` starts with `@`, resolve it with `GetResolvedRuleText(displayName, GetDefaultStringResourceLoader())`. If that resolution fails, keep the raw string and record that it is unresolved. [I] Most driver display names are plain text.
4. Record each failure as `{operation, HRESULT}`, where operation is `OpenSCManagerW`, `OpenServiceW` or `QueryServiceConfigW`. `ERROR_SERVICE_DOES_NOT_EXIST` is a normal "unavailable".
5. Image path lookup order (first success wins, record the source):
   1. SCM `lpBinaryPathName` (source `service_config`). Normalize:
      - trim, and strip surrounding double quotes
      - `\??\` prefix: remove it (`\??\C:\x.sys` becomes `C:\x.sys`)
      - `\SystemRoot\` prefix (case-insensitive): replace with `%SystemRoot%\` expanded via `ExpandEnvironmentStringsW`
      - `System32\...` relative path (no drive, no leading `\`): prefix with the Windows directory (`GetSystemWindowsDirectoryW`)
      - anything else that is not an absolute `X:\` path is treated as not found for this source. Do not guess.
   2. The loaded-driver list: `EnumDeviceDrivers` plus `GetDeviceDriverFileName` for each base address (source `loaded_driver_list`). Take the entry whose file name stem equals the service name (case-insensitive), then normalize the same way (`\SystemRoot\` and `\??\` prefixes). This covers drivers whose SCM path is empty or unusable. Link `psapi.lib` (or `kernel32` PSAPI forwarders); confirm all four configurations link.
   3. Not found: record an explicit absent value (`std::nullopt`, JSON `null`), `imagePathSource` absent, and an `info` diagnostic (below). Never construct a path from the driver name (no `drivers\<name>.sys` guessing).
   - [R] Do not check that the file exists on disk. The path is what the system reports; existence checks add file I/O and race conditions. The info diagnostic is about the lookup, not the file.
6. Look up each distinct driver name once, after the WFP load and before `AnalyzeWfp`, in `WfpOutput.cpp` (~39). Pass the results into `AnalyzeWfp` as a new parameter:
   ```cpp
   std::function<WfpDriverInfo(const std::wstring& driverName)> lookupDriverInfo
   ```
   Enumerate the loaded-driver list once and reuse it for all drivers. Tests pass a fake. Put the real implementation in `WfpCallouts.cpp` (production only) or a new small function in `WfpOutput.cpp`.
   - [R] Do not add it to `WfpAnalysis.cpp`, so the tests stay free of SCM calls.
   - Link `advapi32.lib`. It is in `$(CoreLibraryDependencies)` today; confirm the Release, ARM64 and Win32 builds link.

### Data model [R]
In `WfpAnalysis.h`:
```cpp
struct WfpDriverInfo
{
	std::optional<std::wstring> displayName;   // nullopt when the lookup failed
	std::optional<std::wstring> imagePath;     // normalized; nullopt when not found, never invented
	PCWSTR imagePathSource{};                  // "service_config" or "loaded_driver_list"; nullptr when imagePath is nullopt
	PCWSTR operation{};                        // the API that failed for the display name, a static literal; nullptr on success
	HRESULT error{S_OK};
	PCWSTR imagePathOperation{};               // "QueryServiceConfigW", "EnumDeviceDrivers" or "normalize_image_path"; nullptr when found
	HRESULT imagePathError{S_OK};
};

struct WfpCalloutDriverGroup
{
	std::wstring driverName;                   // empty when hidden
	WfpDriverInfo info;                        // not looked up (all nullopt/nullptr) when driverName is empty
	std::vector<std::wstring> calloutNames;    // distinct, console order
	std::vector<uint32_t> calloutIds;          // ascending
};
```
Add `std::vector<WfpCalloutDriverGroup> thirdPartyCalloutDrivers;` to `WfpAnalysisResult` (~112-142), in console order.

`AnalyzeWfp` fills it from the third-party callouts. Its result must stay independent of callout and filter order (header comment ~144).

### Steps
1. Add the structs, field and `AnalyzeWfp` parameter. Update the one production caller (`WfpOutput.cpp` ~39) and every test caller (grep `AnalyzeWfp(` in `tests\`). For tests that do not care, add a test helper `NoDriverInfo()` that returns an all-empty `WfpDriverInfo`.
2. In `AnalyzeWfp`, build the groups as described above (names deduplicated and sorted, IDs ascending).
3. In `GetWfpAnalysisConsoleLines` (~381-393), replace the per-callout loop with a loop over `thirdPartyCalloutDrivers`. Emit one `lines` element per group, so a group's lines are one `printf`. Without `-verbose` print the driver line and the callout names. With `-verbose` also print the `image:` line and the `callout ids:` lines (10 per line). `GetWfpAnalysisConsoleLines` already receives the verbose flag; confirm when implementing.
4. JSON:
   1. `ProfileJsonReportWfp.cpp` (~305-374): after `thirdPartyCallouts`, write `summary.thirdPartyCalloutDrivers` as an array in console order. Each entry has:
      - `driverName`: string, or `null` when hidden
      - `displayName`: string, or `null`
      - `displayNameResolution`: present only when `displayName` is `null` and `driverName` is not. It is `"unavailable"` plus an `info` diagnostic, modeled on `driverNameResolution` and `wfp_callout_driver_name_unavailable` (~49).
      - `calloutIds`: an array of integers, ascending
      - `calloutNames`: an array of distinct strings, in console order
      - `driverImagePath`: string, or `null` when not found (always present, also for the hidden driver, where it is `null`)
      - `driverImagePathSource`: `"service_config"` or `"loaded_driver_list"`; present only when `driverImagePath` is a string
      - `driverImagePathResolution`: present only when `driverImagePath` is `null` and `driverName` is not. It is `"unavailable"` plus an `info` diagnostic.
      Also add `driverImagePath` (string or `null`) to the per-callout object from `GetJsonWfpCalloutObject` (~31-62), so every JSON place that names a callout driver carries the path (`summary.thirdPartyCallouts` and any per-layer callout listing that uses that helper). Look the value up by the callout's `driverName` from the same `WfpDriverInfo` map. This is the only change to `thirdPartyCallouts`; its other keys and order are unchanged (10d).
   2. New diagnostic code `wfp_callout_driver_display_name_unavailable`:
      - severity `info`
      - `operation`: `OpenSCManagerW`, `OpenServiceW`, `QueryServiceConfigW` or `resolve_display_name`
      - subject `{ "driverName": ... }`
      - error object
      It does not lower the status: info never does (JSON-OUTPUT.md status rules ~85-127).
      A second `info` code `wfp_callout_driver_image_path_unavailable` covers the image path: `operation` is `QueryServiceConfigW`, `EnumDeviceDrivers` or `normalize_image_path`, subject `{ "driverName": ... }`, error object. It is written once per driver whose path was not found, and never for the hidden driver (no lookup was attempted; the hidden state is already reported by `wfp_callout_driver_name_unavailable`). No invented path is ever written.
   3. Add `thirdPartyCalloutDrivers` (array) to `c_jsonObjectKinds` in `ProfileJsonReportCore.cpp`.
5. Schemas:
   - `analyze-wfp.schema.json`: add `thirdPartyCalloutDrivers` to `summaryData` `properties` and `required` (it is always written, even if empty, like `thirdPartyCallouts`). Add a `calloutDriverGroup` `$def` with `additionalProperties: false`, including the new fields. Add `driverImagePath` (`string` or `null`) to the callout object `$def`.
   - `common.schema.json`: add both codes to the `diagnosticCode` enum. Add a `diagnostic` `allOf` branch per code (operation enum, subject, error required) at the **end** of the `allOf` list. Existing branch indexes are referenced by `schema-coverage.json` IDs such as `allOf/7`, so inserting in the middle would renumber them.
6. `tests\schema-coverage.json`:
   - Predicates for both new codes, the new branches and each `operation` value, and for `driverImagePathSource` (`service_config`, `loaded_driver_list`) and `driverImagePath` string / `null`.
   - Use `knownGaps` for any operation that only fault injection reaches, with the reason.
   - Raise `captureFloors.conformance` if new conformance captures are added.

### Tests
- `tests\FirewallRulePrintTests.cpp`, WFP tests (~7099-8040). Lines ~7310, ~7501 and ~7925 assert `Total 3rd party callouts` followed by per-callout lines; update them to the grouped format. Add `TestWfpThirdPartyCalloutsGroupByDriver` with:
  - two drivers that differ only in case and a third driver
  - a hidden (empty) driver
  - IDs given out of order
  - callouts sharing a name (printed once), names that sort differently from enumeration order, and one callout with no name (`(no name)`)
  - 12 IDs for one driver, to test the 10-per-line wrap (verbose only)
  - a fake lookup that fails for one driver
  - a driver with an image path found (source `service_config`), one found via `loaded_driver_list`, and one with no path

  Assert the exact console lines, without and with verbose: no IDs and no `image:` line without verbose; `image:` and `callout ids:` with verbose, and `image: (not found)` for the absent path. Assert that reversing the input callout order gives identical lines.
- Image path normalization is a pure function (`\??\C:\x.sys`, `\SystemRoot\System32\drivers\x.sys`, `System32\drivers\x.sys`, quoted path, empty, non-absolute). Put it where the test project can compile it (a module such as `WfpAnalysis.cpp`) and add `TestNormalizeDriverImagePath`. The SCM and `EnumDeviceDrivers` calls themselves stay untested (production only), covered by the manual run.
- `tests\ProfileJsonReportTests.cpp`, WFP JSON tests (~2240-2590; `TestWfpJsonShapeAndOrder`, `TestWfpJsonVerbosity`, ~3426):
  - Add an assertion that `thirdPartyCalloutDrivers` matches the console groups (names, IDs, path).
  - Add a `conformance` capture `wfp-driver-display-name-unavailable` (summary) with one failed lookup, and `wfp-driver-image-path` with one found and one absent path.
  - Add expected key-order updates for `summary` and for the callout object (`driverImagePath`).
  - Update `TestBatchCWfpFailureScenarios` captures if `summary` is written there.
- Add rows to TESTING-PLAN.md for the tests.

### JSON / schema / docs impact
- New key `summary.thirdPartyCalloutDrivers` (with `calloutNames`, `driverImagePath`) and two new diagnostic codes; new per-callout `driverImagePath`.
- `thirdPartyCallouts` keeps its keys and order, plus `driverImagePath`. It already carries each callout's driver and callout ID, so the grouping is a representation change. The display name, the callout-name grouping and the image path are console or new data, so the JSON must carry them. The console does not print callout IDs in the summary; the JSON still has all of them.
- JSON-OUTPUT.md `analyze_wfp` (~261-266): add `thirdPartyCalloutDrivers` to the `summary` list, describe the entry fields and add its order rule to "Order:".
- README.md / COMMAND-LINE.md: describe the grouped `-analyze-wfp` callout list (driver, friendly name, callout names; IDs and image path under `-verbose`) if they describe this output. Grep `3rd party callouts`.
- ARCHITECTURE.md ~23 (`WfpCounters.*` row) / the WfpAnalysis row: mention the driver groups and the display-name and image-path lookup.

### Risks
- [I] Medium.
- SCM access as a standard user: `SC_MANAGER_CONNECT` and `SERVICE_QUERY_CONFIG` are normally granted to Authenticated Users. Failures are info only.
- Adds about 3 SCM calls per distinct driver (typically fewer than 10) and one `EnumDeviceDrivers` pass. That is negligible.
- `AnalyzeWfp` gets a new parameter, which touches many test call sites.
- An ETW driver name that is not `\Driver\<service>` gives an unavailable display name. That is acceptable.
- The path is what the system reports and may differ from the file actually loaded (for example a service entry that was changed after the driver loaded). Verify against real-world data (the user will review with it).

### Open questions
Decided by the user, with the changes noted:
- **10a. DECIDED (approved, with an addition).** Friendly name is the SCM service `DisplayName`. New requirement: also find the driver's image path (SCM `ImagePath`, then the loaded-driver list; normalized) and put it in the JSON as `driverImagePath`. Console printing of the path: see 10e.
- **10b. DECIDED (approved).** 10 IDs per line. It applies only to the `-verbose` `callout ids:` list, because the summary no longer prints IDs (10c).
- **10c. DECIDED (changed).** The user wants callout **names** in the console summary. If anything is dropped, it is the callout IDs. Layout: per driver, the driver with its friendly name, then the distinct callout names; IDs only under `-verbose` and in JSON.
- **10d. DECIDED (approved; the user will review with real-world data later).** Add `thirdPartyCalloutDrivers` (driver name, display name, image path, callout names and IDs) and keep `thirdPartyCallouts` as it is (plus the per-callout `driverImagePath` that the 10a addition requires).

Open (recommended, not yet decided):
- **10e.** Print the image path in the console? **[R] Only under `-verbose`** (an `image:` line under the driver). Paths are long and rarely needed in the summary; the JSON always has it. Alternative: always print it.

---

## Issue 11: `app_container_sid_not_derived` floods `packageAnalysis`

### Current behavior [F]
- Source of the failures: `AppContainers.cpp` `GetAppContainerSidFailures` (~269-291) lists, per installed package:
  - a `FamilyName` failure when `familyNameSidError` failed
  - a `FullName` failure when `fullNameSidError` failed

  A full name over 64 characters is never a valid app-container name (`PackageAnalysis.h` ~45-49), so most machines have many full-name failures.
- `FirewallRules.cpp:340` passes them to `AnalyzePackageRules` (`PackageAnalysis.cpp` ~11-71). That function keeps all of them in `analysis.sidFailures` when the packages loaded.
- JSON: `ProfileJsonReportRules.cpp` `WritePackageAnalysisJson` (~363-443):
  - marks the section `partial` only for `packageIdFailed` or a `FamilyName` failure (~385-394)
  - writes one diagnostic per `sidFailures` entry (~424-440): `error` for a family name, `info` for a full name (text: "...Rules use the family-name SID, so this does not affect the analysis")

  The status rollup does **not** depend on the full-name entries.
- Console (`PackageAnalysis.cpp` `PrintPackageAnalysis` ~73-140):
  - a family-name failure prints a `WARNING` count line, plus a per-package list with `-verbose`
  - a full-name failure prints only with `-verbose`: a count line ("...could not be derived from the full name (rules use the family name, so this does not affect the analysis): N") plus one line per package
- Quantified from the captures:
  - `g5j\analyze-rules.head.json` and `analyze-rules-verbose.head.json`: each of the 5 stores' `packageAnalysis` has **119** diagnostics, all `info`, all with subject `packageFullName`, so 595 per report. Every section status is `completed`. There are no family-name failures on this machine.
  - `g5\analyze-rules-verbose.head.txt` prints the full-name count line (`...: 119`) for each of the 5 stores (lines 117, 309, 486, 657, 874), each followed by the 119 package lines, so about 600 of the file's 1016 lines.
  - `list_app_packages` (`inventory.diagnostics`) and `analyze_app_package_rules` (`appPackageInventory.diagnostics`) each carry the same 119 `info` entries once. They come from the inventory writer (`AppPackageReferenceAnalysis.cpp` ~154/172). There they explain why a package row's `fullNameSid` is `null`.

### Change [R]
Drop full-name SID failures from the rule analysis, in **both** console and JSON, and keep family-name failures.
- The agreement rule forbids removing only the JSON entries while verbose console still prints them. Both outputs already say the failures do not affect the analysis.
- Keep the inventory commands (`-list-app-packages`, `-analyze-app-package-rules`) unchanged. There, each diagnostic explains a `null` `fullNameSid` in a package row, which is package-inventory data the user still sees. See open question 11a.

Console before (verbose, per store):
```
   - count of installed packages whose app-container SID could not be derived from the full name (rules use the family name, so this does not affect the analysis): 119
     'Microsoft....'  (0x80070057)
     ... (119 lines)
```
After: those lines are gone. The family-name `WARNING` line and its verbose list are unchanged. Summary mode is unchanged.

JSON before: `packageAnalysis.diagnostics` has 119 `info` `app_container_sid_not_derived` entries with `subject.packageFullName`. After: the key `diagnostics` is absent unless there is a family-name failure, which is `error`. Status is unchanged (`completed`), because info entries never lowered it.

### Steps
1. `PackageAnalysis.cpp` `AnalyzePackageRules` (~26): instead of `analysis.sidFailures = std::move(sidFailures);`, keep only `kind == PackageNameKind::FamilyName` entries, in input order. Use `std::ranges::copy_if` or erase-remove.
   - Update the header comment in `PackageAnalysis.h` (~94-96 and the `sidFailures` field comment ~71): "installed packages whose app-container SID could not be derived from the family name".
   - Keep the `AppContainerSidFailure` / `PackageNameKind` types. `GetAppContainerSidFailures` and the inventory still use `FullName`.
2. `PackageAnalysis.cpp` `PrintPackageAnalysis` (~93-129): remove `fullNameFailures`, the full-name block (~121-129) and the `appendFailures` `kind` parameter if it only has one caller left.
3. `ProfileJsonReportRules.cpp` `WritePackageAnalysisJson` (~424-440): the loop now sees only family-name failures. Simplify to always `DiagnosticSeverity::Error`, the family-name text and the `packageFamilyName` subject. Simplify the partial check (~385-394) to `analysis.packageIdFailed || !analysis.sidFailures.empty()`, and update the comment above it.
4. Schema, `analyze-rules.schema.json` `packageAnalysis` `else` branch (~720-735): optionally tighten `diagnostics.items` to require `subject.packageFamilyName` and `severity: "error"`. [R] Do this, so a full-name entry in packageAnalysis now fails validation.
   - `common.schema.json` `app_container_sid_not_derived` branch (`diagnostic/allOf/7`, ~429-480): unchanged. The inventory still writes both kinds. Update its `description` only if it mentions the rule analysis.
5. `tests\schema-coverage.json` (line numbers are those of the `"id"` lines):
   - ~872 `common:diagnostic.allOf.7.then.allOf.1.then` (`command: analyze_rules`, `where subject/packageFullName present`): after the change no analyze_rules capture reaches it. Change it to `"command": "list_app_packages"` and `"instancePath": "/results/*/data/inventory/diagnostics/*"`. The conformance capture `list-app-packages-full-sid-failure` meets it.
   - Entries ~313 (`diagnosticCode=app_container_sid_not_derived`), ~842 (`allOf.7.then`), ~855 (`allOf.7.then.allOf.0.then`, family), ~1292 and ~1305 (operation values) stay on `analyze_rules`. They are still met by family-name and convert-failure captures. Confirm with gate 4.
   - knownGap ~4381 (`derive_app_container_sid`): unchanged.

### Tests
- `tests\FirewallRulePrintTests.cpp`:
  - `TestPackageAnalysisWithSidFailures` (~4211-4260): it expects `loaded.sidFailures.size() == 2`, full first. Change it to expect 1 entry (the family one), which is the test that fails without the change. Remove or invert the `fullLine` expectation: verbose text must **not** contain "derived from the full name".
  - ~6873 (`app_container_sid_not_derived` inventory diagnostics) stays; that is the inventory path.
- `tests\ProfileJsonReportTests.cpp`:
  - `TestAnalyzeRulesProductionOrderJson` G1(b) (~4516-4519, ~4606-4610): `degradedPackages.sidFailures` includes a `FullName` entry. That struct is set directly, bypassing `AnalyzePackageRules`, so remove the `FullName` entry; production can no longer produce it. The expected codes become two `app_container_sid_not_derived`.
  - `wmain` status loop (~8697-8745): `fullSidFailure` with scenario `status-analyze-sid-failure-full`. Drop `fullSidFailure` from the loop's list, because production no longer writes it into packageAnalysis. Otherwise the `namesOperation` check fails, since there is no diagnostic.
  - The SID failures block (~9288-9318): the loop `{familySidFailure, fullSidFailure}`. Keep only the family case. Add a check that a `PackageAnalysis` produced by `AnalyzePackageRules` with only a full-name failure writes no `diagnostics` key and status `completed`.
  - Inventory tests (~1915-1975, `list-app-packages-full-sid-failure`): unchanged.
- Captures: the `status-analyze-sid-failure-full` helper capture disappears. Check the capture floor (`helper: 35`) and lower it by one if the validator enforces an exact or minimum count.

### JSON / schema / docs impact
- JSON-OUTPUT.md:
  - line ~213: "An installed package whose app-container SID could not be derived from its family name is `app_container_sid_not_derived` (`error`, makes the section `partial`). Full-name failures are not reported here (rules match the family-name SID); `-list-app-packages` reports them."
  - line ~142 (severity exception): adjust if it cites the analyze_rules full-name info case.
  - line ~241 (`list_app_packages`): unchanged.
- TESTING-PLAN.md:
  - line ~19 (package analysis row): replace "a full-name failure prints only with `-verbose`" with "full-name failures are dropped".
  - line ~120 says "(same rule as `-analyze-rules`)". Change it to say that only the inventory reports full-name failures.
- WORK-PLAN.md: mark the step done when finished.

### Risks
- [I] Low. The status is unchanged, because info never lowered it.
- The verbose console loses a list that was explicitly labeled "does not affect the analysis".
- The inventory commands still report the failures, so nothing is hidden from the user.

### Open questions
- **11a.** Also drop the full-name `info` diagnostics from the `-list-app-packages` / `-analyze-app-package-rules` inventory? **[R] No.** There they explain a `null` `fullNameSid` value in the package row. Ask the user only if they want the inventory to be quieter too.
- **11b.** Keep the full-name count in the analyze-rules console as a single line, with no list? **[R] No.** It does not affect the analysis.

---

## Batching recommendation

In [WORK-PLAN.md](../WORK-PLAN.md) B1 is step 2, B2 is step 3 and B3 is step 7.

| Batch | Issues | Why together | Touches JSON? |
|---|---|---|---|
| **B1: console-only quick fixes** | 1, 4, 6 | Small, independent text changes in tested modules (`ShieldsUpChange`, `DuplicateAnalysis`, `InboundProfileAnalysis`) | No. The `ProfileJsonReportTests` inbound renderer changes, but the JSON output does not. |
| **B2: removals with JSON impact** | 2, 11 | Both remove output (rankings in clean_rules; full-name SID failures in packageAnalysis) and change schemas, coverage and captures; one capture-diff review | Yes |
| **B3: callout grouping** | 10 | Decided by the user (10a-10d; 10e is a recommendation); new SCM and loaded-driver lookup, new JSON array, new per-callout `driverImagePath` and two new diagnostic codes | Yes |

Order: B1, then B2, then B3. B1 and B2 can each be one commit; B3 is its own commit.
Within B2, do issue 11 before issue 2: `TestAnalyzeRulesProductionOrderJson` is touched by 11 and the clean-rules tests by 2, so they conflict less in that order.
Each batch runs all gates before commit.

## Acceptance checklist

B1 is implemented. Its synthetic console checks passed, and all 178 JSON captures matched the `49fb247` baseline with Item 12 and B1 tested together. Gate 5 still needs the live base/head output, including the number of inbound equivalence notes; this is not proved by the per-store renderer tests. B2 and B3 have not started.

1. Builds: Debug x64 solution, plus Release x64, ARM64 and Win32 project builds, with no warnings.
2. All four test exes pass, including the new tests:
   - `TestFirewallProfileEnabledConsoleText`
   - `TestInboundEquivalenceNoteText`
   - `TestWfpThirdPartyCalloutsGroupByDriver`
   - the clean-rules no-`filterRankings` check
   - the full-name-dropped checks
3. Capture diff (`FWDIAGNOSE_JSON_CAPTURE_DIR` plus `Compare-JsonCaptures.ps1`, against `x64\Debug\review-batchc\captures`) shows only:
   - B2: no `filterRankings` in clean_rules stores; no full-name `app_container_sid_not_derived` in packageAnalysis; the removed `status-analyze-sid-failure-full` helper capture
   - B3: the new `thirdPartyCalloutDrivers` and the new capture
4. `tests\Test-FwDiagnoseJsonSchemas.ps1` and its self-test pass. The coverage count rises or falls only by the predicates this plan adds or moves. Update the counts in TESTING-PLAN.md (~171-175).
5. Console base/head comparison (gate 5), using `-analyze-rules`, `-analyze-rules -verbose`, `-analyze-inbound-rules`, `-analyze-wfp` and `-analyze-wfp -verbose`. Do **not** run `-clean-rules`, Shields Up or `-remove-callouts`.
   - [ ] `Enabled: On` (or `Off`) for every profile
   - [ ] a blank line before every `* Summary of duplicate analysis`
   - [ ] the "Note that if a Private or Domain rule ..." text appears exactly once (`(Select-String -Pattern 'Note that if a Private').Count -eq 1`)
   - [ ] verbose analyze-rules has no "derived from the full name" line; the file is about 600 lines shorter
   - [ ] `-analyze-wfp` lists each driver once, sorted, with its friendly name and its distinct callout names (no IDs); `-verbose` adds `image:` and ascending `callout ids:`; on this machine three driver groups (2 + 6 + 6 names), 44 callouts in total
   - [ ] no other diff lines
6. clang-format on the changed lines; CRLF line endings.
7. Docs updated as listed per issue: JSON-OUTPUT.md, COMMAND-LINE.md, TESTING-PLAN.md, ARCHITECTURE.md (B3), and the step status in WORK-PLAN.md.
