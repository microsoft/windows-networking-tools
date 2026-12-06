# FwDiagnose test plan

Status (2026-12-02): The `-list-app-packages` / `-analyze-app-package-rules` JSON batch and its Tester-owned tests are committed as `085ff8e`, after the full review and the targeted review of its fixes passed. Other existing tests described below remain the baseline coverage. Status (2026-12-05): the same-name rule order (JSON-OUTPUT-PLAN.md, What to do next, item 8) is committed as `4e4b40b`, with reversed-input tests for the shared comparator and the filter-ranking `ruleIds` in `FirewallRulePrintTests.cpp`; one existing filter-ranking expectation changes to rule-ID order. Status (2026-12-05): `-analyze-wfp` JSON (Review 12) is committed as `86badaf`, with its Tester-owned tests ([WFP analysis](#wfp-analysis)) written and passing. Status (2026-12-06): the Shields Up change JSON (Review 13) is committed as `96dda2b`, with its Tester-owned tests ([Shields Up change](#shields-up-change)) written and passing; `2e24b04` changes only how the policy object is created. Status (2026-12-06): JSON schema validation batch 4a is in progress and not yet reviewed ([JSON schemas](#json-schemas)); its `ProfileJsonReportTests` capture hook and gap-fill tests pass, and the validator and its self-test are not run yet.

Review 11 (resolved rule names, JSON-REVIEWS.md) is implemented and covered, with fake `StringResourceLoader` callbacks and fake `RuleTextResolver`s (synthetic modules and strings only; on real machines the firewall API already resolves indirect strings, so these tests are the only coverage of the resolved and failure paths). `FirewallRulePrintTests`: `TestResolvedRuleTextStatuses` (absent, plain, empty, AppX with no callback, resolved text keeping case, an embedded NUL, and its full length, the module released after the copy), `TestResolvedRuleTextFailureCodes` (each failure with its HRESULT, E_UNEXPECTED for an empty expansion or null module, an invalid reference before any callback, the codes and marker, a `std::bad_alloc` from a callback propagating with the module released), `TestStringResourceReferenceSyntax` (valid 0, 65535, `-0`, leading zeros, a path with a comma; invalid empty path or ID, sign, whitespace, trailing characters, overflow, non-ASCII digits, each with no callback), `TestDefaultStringResourceLoader` (a missing module and a missing string ID, reading files only), `TestRuleTextForRules` (resolver order, keys without the marker, `PrintRule` and `PrintRuleContents`), `TestRuleTextInFindingPrinters` (application, package, SID-owner, duplicate printers and the deletion prompt; keep choices without the marker), `TestRuleTextInInboundConsole`, `TestRuleTextResolutionFailureList` (order, escaping, error only when there is one, empty when none), `TestRuleTextSurvivesReorder` (findings and records after the duplicate analysis reorders the rules), and `TestRuleTextKeysIgnoreResolutionFailures` (different failures, identical references with different failures, equal resolved names from different references, a resolved name equal to a raw fallback: name counts, keep choices and kept rule IDs, `filterRankings` names). `ProfileJsonReportTests`: `TestRuleTextResolutionJson` (every rule-entry projection after the rules are reordered, the cleanup `keptRule`, inbound rules and matched Public rules, inbound `contents.description` unchanged, `ruleTextResolutionFailures` without `-verbose` agreeing with the console, empty, with a null rule ID, and its store key order). Not covered: the `FirewallRules.cpp` wiring that prints and writes the per-store failure list (not compiled into any test).

Principles: tests use synthetic data only, never read or change system firewall/WFP state, and return nonzero on failure. One test project per area, compiling the module's `.cpp` as a project source (like `FirewallRulePrintTests`), with stubs for global flags (`VerboseOutputEnabled`, `DebugOutputEnabled`). For each analysis, check that the console text and the JSON written from the same result report the same counts, classifications, and rules, never contrary data, and that output order does not change when the input rules are reordered.

## Phase 1 - pure functions (no seams needed)
| Area | Units | Key cases |
|---|---|---|
| Rule normalization | `NormalizedFirewallRule` ctor, `RuleDetailsComparison` + `ComparisonPolicy` | each policy flag relaxes only its step; name/ID/description/version excluded; status/origin included; 2.27 vs 2.33 rules compare equal when common fields match |
| Rule printing | `PrintRule`, `PrintRuleContents` (done: `FirewallRulePrintTests`) | same labels across versions/protocols; common values match across 2.27/2.31/2.33; placeholders; effective policy for empty conditions, including keyword-only restrictions; resolved user without embedded null |
| Keyword/format helpers | `AddressKeywordToString`, `PortKeywordToString`, `PortRangesToString`, `IcmpTypeCodeConstraintsToString` (partly covered through `PrintRuleContents`), enum `ToString`s | single/multiple/unknown bits; no trailing separators |
| Path classification | `ContainsPerUserEnvironmentVariable`, `ContainsServiceProfileEnvironmentVariable`, `IsRuleAnAppxRule` | case-insensitivity, partial matches |
| Inbound analysis | `IsInboundAllowRule`, `GetInboundProfileCategory`, `GetInboundRuleTarget`, `AnalyzeInboundProfiles`, `PrintInboundProfileAnalysis` (`InboundProfileAnalysis.*`); `GetRuleContentFields`, `FormatRuleContents` (`NormalizedFirewallRule.*`); JSON in `ProfileJsonReportTests` through `WriteInboundProfileAnalysisJson` and `WriteInboundStoreUnavailableJson` (done: six tests in `FirewallRulePrintTests`, three in `ProfileJsonReportTests`) | outbound and Block rules skipped; Domain-only and Domain\|Private rules classify as `includes_domain`, Private-only as `private_only`, any rule with the Public bit as `includes_public`; a positive Domain match; a mismatch in action, protocol, or ports prevents a match; the Local Subnet keyword ignored only for Private-only rules, checked for each address field; a match with a disabled Public rule still classifies as `equivalent_to_public`; every matching Public rule recorded with `matchIgnoredLocalSubnet`; `onlyMatchesIgnoredLocalSubnetCount` counts only rules with no exact match; target precedence (service, system, application, neither); rules deleted earlier in the run excluded and counted in `excludedDeletedRuleCount`; console and JSON (non-verbose and verbose) byte-identical across permutations of the input rules; console and JSON report the same counts, rules, and contents; a failed store and a `not_present` store |
| Duplicates | `AnalyzeDuplicateRules`, `PrintDuplicateAnalysis`, `GetDuplicateKeepChoices`, `DeleteDuplicateRules` (done: `FirewallRulePrintTests`; JSON in `ProfileJsonReportTests`) | sets found; profile and active-flag differences each prevent a match; name/ID/description excluded; set and rule order; null names and IDs; keep choices; each prompt answer, end of input, and a failed deletion, with scripted input and a fake delete function; the keep prompt prints `[rule id: ...]` after each name, so two names that differ only by a real line feed and a literal `\n` are told apart (`TestDuplicateKeepPromptShowsRuleIds`), and the JSON `keepChoice.choiceRuleIds` matches `choices` in order, length, and null entries |
| Package and application analysis | `AnalyzePackageRules`, `PrintPackageAnalysis`, `AnalyzeApplicationRules`, `PrintApplicationAnalysis`, `ProcessPackageIdentity` (done: `FirewallRulePrintTests`) | SID failures kept only when the packages loaded, in order; a family-name failure prints a WARNING, a full-name failure prints only with `-verbose`; a rule's package ID, or the SID derived from a family-name-only rule, including a family name over 64 characters and schema version 31; findings and deletion records keep their rule's identity after reordering; a rule whose path could not be expanded is unchecked, not missing |
| Same-name rule order | `IsOrderedByNameThenId` (`NormalizedFirewallRule.*`), `AnalyzeFilterRankings`, and the analyses that report the rules in the order `SortRulesByName` leaves them | rules with the same name, including names differing only in case and empty names, ordered by rule ID with a missing ID first; the same order for forward and reversed input; a filter-ranking entry's `ruleIds` in rule-ID order for either input order |
| WFP formatting | `FwpmLayerToString`, `Built-in*ToString`, `IpProtocolToString`, discard-reason and ICMP type/code strings, `PrintNetEvent*` with synthetic events (console escaping done: `WfpEventPrintTests`, see below) | known GUIDs, unknown/third-party paths, version-specific event fields |
| JSON report | `ProfileJsonReportTests` (done for `-analyze-rules`, `-clean-rules`, `-analyze-inbound-rules`, and `-analyze-wfp`; Shields Up change in [Shields Up change](#shields-up-change)) | result and run status computation: completed, partial for each incomplete store, section, error diagnostic, family-name SID failure, or interrupted store, failed when stopped early; no `json_export_incomplete` diagnostic for any command; `WriteStoreInterruptedJson` on completed, missing, and not_present stores and after the report finishes; package identity keys and order on every rule entry; unchecked application rules; `app_container_sid_not_derived` severity by name kind; a failed `InitializeProfileJsonReport` (output path not openable, or a failure after the output opens) and a failed `FinishProfileJsonReport` (flush fails on `NUL`) leave no report open, so the report globals are released before COM uninitializes (`TestFailedInitializeLeavesNoReportOpen`, `TestFailedFinishClosesReport`); the test harness closes the report with `CloseProfileJsonReport` and catches `winrt::hresult_error`, so a failed check prints its message and exits 1 instead of crashing |

Known coverage gap: `SortRulesByName` (`FirewallRules.cpp`) and its call before the `-analyze-rules` phases are not unit-tested; it sorts with the shared `IsOrderedByNameThenId`, which the same-name rule order tests check directly, and the orchestration is checked by source review and live output.

### WFP event text on the console

`WfpEventPrintTests` compiles `WfpEvents.cpp` and `NormalizedFirewallRule.cpp` as project sources, with test stubs for the WFP, firewall, and interface functions `WfpEvents.cpp` calls in other modules; each stub counts its calls and the run fails if any is reached. Events are synthetic, with a valid timestamp and no address flags; the tests never open a WFP engine. Each test prints an event whose text holds CR, LF, tab, an escape sequence, DEL, C1 controls, and U+2028/U+2029, and the same event with that text replaced by plain text, and checks every printed line exactly, so a field printed without `GetEscapedConsoleText` adds lines and fails.

- `TestNetEventHeaderEscapesEventText`: `PrintNetEventHeader` AppId, EnterpriseId, and EffectiveName; backslashes in device paths print unchanged; the NUL that ends each blob is not printed.
- `TestNetEventHeaderBlobNuls`: NULs inside the AppId and EffectiveName blobs are removed, not printed as `\u0000`, and the text after them still prints, escaped.
- `TestIkeExtMmFailureEscapesPrincipalText`, `TestIkeExtEmFailureEscapesPrincipalText`: local and remote principal names and each local and remote group SID.

Not covered by unit tests: these read globals or live system state, and testing them would need a production seam the product does not need, so they are checked by source review instead.

- The `-analyze-wfp` wiring in `OutputWfpDetails` (`WfpOutput.cpp`): the order of the JSON registration, the access check, `AnalyzeWfp`, the printing, and the JSON write. The console text itself is built by `GetWfpAnalysisConsoleLines` and is covered under [WFP analysis](#wfp-analysis).
- The WFP loaders' load-step tracking (`WfpObjectLoadResult` in `LoadWfpCallouts`, `LoadWfpSubLayers`, `LoadWfpProviders`, and `LoadWfpFilters`), and the live string helpers `AnalyzeWfp` calls (`GetInternalCalloutString`, `FwpmLayerToString`, the built-in name lookups); the analysis tests stub them.
- The `ListenForWfpNetEvents` callback, which prints the matched filter's name, description, callout, and sublayer for a classify-drop event.
- The UserId user and domain names in `PrintNetEventHeader`, which come from `LookupAccountSidW` on the event's SID.
- The live WFP session user and display names that `-remove-callouts` prints from `FwpmSessionEnum` (`WfpCallouts.cpp`).

### WFP analysis

`-analyze-wfp` JSON (Review 12, JSON-REVIEWS.md) is implemented against `3bbf85e`; these tests are tester-owned and written. All synthetic: no WFP engine, no ETW, no global state, and no production seams. `AnalyzeWfp` takes vectors and load results as parameters, the renderer and the JSON writer take the result, and the JSON sequence (`StartWfpAnalysisJson`, `RecordWfpAnalysisFailure`, `WriteWfpAnalysisJson`, `FinishProfileJsonReport`) is called in the production order.

Project wiring: `FirewallRulePrintTests.vcxproj` compiles `..\WfpAnalysis.cpp`; `FirewallRulePrintTests.cpp` defines inline stubs, deterministic from the input (no call counting), for the helpers `AnalyzeWfp` calls in other modules: `IsBuiltInCalloutKey` (a fixed set of fixture keys), `GetInternalCalloutString`, `PrintCallout(const CalloutDetails&)`, `FwpmLayerToString`, `SublayerToString`, `ProviderToString`, `GetBuiltInSublayerName`, and `GetBuiltInProviderName`. The JSON tests build `WfpAnalysisResult` directly, so `ProfileJsonReportTests` needs no stubs (`ProfileJsonReport.cpp` is `#include`d; `WfpCounters.h` needs only headers).

Console (`FirewallRulePrintTests`):

- T1 counts; T2 callout order (enabled count descending, then key text, for permuted input); T3 filter order (filter ID, then key, permuted input, equal IDs); T3b combined-run order (the filters in name order give the same lines as in ID order); T4 third-party selection; T5 unresolved reference (WARNING line position, not counted); T6 driver name (`(hidden)`, escaped); T7 sublayer name lookup; T8 exact verbose and summary lines, including blank lines, repeated layer headers, and skipped zero counts; T9 escaping and one external string per element; T10 inputs unchanged.
- T16 partial callout enumeration: collected third-party callouts classified by key and listed; `calloutInventoryComplete` false; the uncollected reference reported. With `{error, ReadDriverNames}`, the inventory is complete.
- T17 real CRT output with non-ASCII names in the default `C` locale: the new per-line printing against the `3bbf85e` format strings for the affected sections, captured through the file's existing `CaptureStdout` class (`freopen_s` of stdout to a file).

Test functions: T1 `TestWfpAnalysisCounts`, T2 `TestWfpCalloutOrder`, T3 `TestWfpCalloutFilterOrder`, T3b `TestWfpCombinedRunFilterOrder`, T4 `TestWfpThirdPartyCalloutSelection`, T5 `TestWfpUnresolvedCalloutReference`, T6 `TestWfpCalloutDriverName`, T7 `TestWfpFilterSublayerName`, T8 `TestWfpConsoleText`, T9 `TestWfpConsoleTextIsEscaped`, T10 `TestWfpAnalysisLeavesInputsUnchanged`, T16 `TestWfpPartialCalloutEnumeration`, T17 `TestWfpConsoleBytesMatchTheEarlierPrintfCalls`.

JSON (`ProfileJsonReportTests`):

- T11 shape and key order, value types, `null` cases; T12 verbose keys absent without `-verbose`; T14 preflight (accepted alone, rejected with any other report command in either order or twice, file and sentinel untouched).
- T13 status, following the Q7 decision as revised 2026-12-05 22:12: `partial` only when some data was collected; `failed` when nothing was collected, that is, every object type failed at `OpenEngine` or `CreateEnumHandle`, for any reason including access denial; one object type denied at the start while the others were collected is `partial`; an enumeration or driver-name failure is `partial`; an unresolved reference alone is `completed` with a warning; `RecordWfpAnalysisFailure` gives `failed` with `firewall_admin_access_denied`.
- T15 early failure: an exception after `StartWfpAnalysisJson` leaves one `analyze_wfp` result, `partial`, `data: {}`, run `failed`; with `RecordWfpAnalysisFailure` first, the result is `failed`.

Test functions: T11 `TestWfpJsonShapeAndOrder`, T12 `TestWfpJsonVerbosity`, T13 `TestWfpJsonStatus` and `TestWfpJsonNothingCollectedIsFailed`, T14 `TestWfpJsonPreflight`, T15 `TestWfpJsonEarlyFailure`; the data is published once: `TestWfpJsonDataIsPublishedOnce`.

Checked by the live byte comparison and source review instead: the `OutputWfpDetails` wiring, the load-step tracking, and the live string helpers (see the list above). A non-elevated live run, and the WFP load-failure paths (including the Q6 classification change), were not run.

### Shields Up change

The Shields Up change JSON (Review 13, JSON-REVIEWS.md) is implemented; these tests are tester-owned and written. Everything is synthetic: a fake setter function, no `INetFwPolicy2`, and no change to the firewall. `ApplyShieldsUpChange` takes the profiles, the requested state, the policy-creation HRESULT and the setter as parameters. `GetShieldsUpChangeResult` takes the readback as `FirewallProfileData` records. The JSON tests build `ShieldsUpChangeResult` directly. The writer's profile names are a local lookup in `ProfileJsonReport.cpp`, so `ProfileJsonReportTests` needs `ShieldsUpChange.cpp` only if its tests call the module's functions.

Module (`FirewallRulePrintTests`, compiling `..\ShieldsUpChange.cpp`):

- The fake setter is called once per profile, in input order, with the requested value. The outcomes and HRESULTs match what it returned.
- With a failed policy HRESULT, the setter is never called, and every profile is `Failed`/`CreatePolicy` with that HRESULT.
- The console lines are byte-exact for success (true and false) and for failure (lowercase hex, no padding), for Public, Private and Domain, one element per profile, in order.
- `GetShieldsUpChangeResult`:
  - A matched record with a value is `Observed`.
  - A matched record whose value could not be read is `Unavailable`, with no value (never false).
  - No matching record, or a record with no name, is `NotCollected`.
  - The name match ignores case, and profiles that were not targeted are ignored.

Test functions: setter calls and outcomes `TestApplyShieldsUpChangeCallsTheSetterPerProfile`; failed policy creation `TestApplyShieldsUpChangePolicyCreationFailure`; console lines `TestShieldsUpChangeConsoleLines`; readback `TestShieldsUpChangeReadback`.

JSON (`ProfileJsonReportTests`):

- Shape: `requestedState`, `targetProfiles` (lowercase, in order), and one entry per target with `setOutcome.status`, `operation` and `error` (`null` on success, the `hresult` object on failure).
- Key order: `data` has `firewallProfiles`, then `change`. `change` has `status`, `setting`, `friendlyName`, `requestedState`, `targetProfiles`, `profiles`. Each entry has `profile`, `setOutcome`, `observedState`, `observedStateStatus`. `setOutcome` is on one line.
- `observedState` is `null` whenever `observedStateStatus` is not `observed`, and an observed `false` stays `false`.
- Status:
  - Every set succeeded and every target observed: result and run `completed`.
  - Some sets failed: `partial`.
  - Every set failed: `failed`, and it stays `failed` after `FinishProfileJsonReport`.
  - A target unavailable or not collected: `partial`.
  - A `RecordProfileJsonFailure` on `shields_up_change`: stays `failed`.
- No `json_export_incomplete` diagnostic and no `stores` key.
- An exception from `WriteShieldsUpChangeJson` before it publishes (a profile value other than Public, Private or Domain): a `wil::ResultException`, the file is still written, the result is `partial` with no `change`, and the run is `failed`.
- Combined with `-analyze-rules`: two results, and each status is computed separately.

Test functions: shape, `observedState` and the lowercase target profiles `TestShieldsUpChangeJsonShape`; status `TestShieldsUpChangeJsonStatus`; writer exception `TestShieldsUpChangeJsonWriterException`; the key orders of `data`, `change` and each entry, `setting` and `friendlyName`, the exact one-line `setOutcome` (success and failure), no `json_export_incomplete` and no `stores`, and the combined run: the Shields Up block in `wmain`.

Not covered by unit tests, checked by source review:

- The `ProcessShieldsUp` wiring.
- Translating a WinRT `hresult_error` to a WIL error in the writer; a test cannot make `Windows.Data.Json` throw on demand.
- The end-to-end set and readback, which needs a dedicated VM (Phase 5).

### App-package batch (implemented and reviewed)

Keep package-reference classification distinct from `AnalyzePackageRules`, which detects references to packages not installed. Tests use synthetic plain-data inventory and rule inputs only; they do not call PackageManager or change firewall/WFP state.

`FirewallRulePrintTests`: `TestAppPackageInventoryOutcomes`, `TestAppPackageInventorySidDiagnostics`, `TestAppPackageDisplayOrdering`, `TestAppPackageReferenceClassificationAndOrdering`. `ProfileJsonReportTests`: `TestAppPackageInventoryJsonStatuses`, `TestAppPackageReferenceJsonStores`, `TestAppPackageJsonOptionsAndPreflight`.

| Scenario | Required behavior | Covered by |
|---|---|---|
| Inventory success, empty | Successful enumeration with zero packages gives `completed` and an empty array, not a load error. | `TestAppPackageInventoryOutcomes` |
| Inventory load failed | Failure before any package gives `failed`, empty records, and the exact enumeration HRESULT. JSON has one `app_package_enumeration_failed` diagnostic with operation `load_app_packages`, subject `installedPackages`, `error` severity, and that HRESULT. | `TestAppPackageInventoryOutcomes`, `TestAppPackageInventoryJsonStatuses` |
| Inventory partial enumeration | Failure after one or more records gives `partial`, keeps only those records, and keeps the enumeration HRESULT; JSON diagnostic as above. | `TestAppPackageInventoryOutcomes`, `TestAppPackageInventoryJsonStatuses` |
| Full-name SID failure | `app_container_sid_not_derived` / `derive_app_container_sid`, `subject.packageFullName`, `info` severity, `null` SID. The inventory stays `completed`: a full name over 64 characters is never a valid app-container name, so most machines have many of these (same rule as `-analyze-rules`). | `TestAppPackageInventorySidDiagnostics`, `TestAppPackageInventoryJsonStatuses` |
| Family-name SID failure | Same code and operation, `subject.packageFamilyName`, `error` severity, `null` SID; the inventory is `partial`. | `TestAppPackageInventorySidDiagnostics`, `TestAppPackageInventoryJsonStatuses` |
| SID null versus empty | A failed SID is `null`; a successful SID is a nonempty string; both name kinds. | `TestAppPackageInventorySidDiagnostics`, `TestAppPackageInventoryJsonStatuses` |
| Display order | Packages and their SID diagnostics sort deterministically (family name, full name, then tie-breaks) without changing the source snapshot's order. | `TestAppPackageDisplayOrdering`, `TestAppPackageInventorySidDiagnostics` |
| Reference classification precedence | PFN plus package ID classifies only as PFN; package ID without PFN classifies as package ID; package-like name is the final fallback. | `TestAppPackageReferenceClassificationAndOrdering` |
| Reference ordering | Counts and verbose IDs match the result; order is the same for every input permutation (`NormalizedString::AlphabeticalCompare`, then rule ID). | `TestAppPackageReferenceClassificationAndOrdering` |
| Reference JSON stores | All configured stores appear; zero-match stores have three zero counts and, with `-verbose`, empty ID arrays; failed and not-collected stores have diagnostics and no invented counts. | `TestAppPackageReferenceJsonStores` |
| Inventory failure does not skip classification | Reference categories still appear after inventory failure under the separate `appPackageInventory` key; result and run are not `completed`. | `TestAppPackageReferenceJsonStores` |
| JSON options and preflight | Each package command with `-json` and optional `-verbose` is accepted with its `requestedCommands` token; combining a package command with another report command is rejected before the output file is created or truncated. | `TestAppPackageJsonOptionsAndPreflight` |

Checked by source review and live output, not unit tests (the code is in `AppContainers.cpp`, `FirewallRules.cpp`, and `FwDiagnose.cpp`, which no test project compiles, and calls PackageManager or the firewall API directly):

- The console printers for both package commands, including that the reference console omits zero-match stores, and console/JSON agreement. The 2026-12-02 independent run compared them on a live machine: all 316 packages and every verbose rule ID matched in order.
- Building the classifier's input from each rule: the name key is the resolved name without the failure marker, the same key `-analyze-rules` uses.
- The no-JSON early exits and the real `GetWmainExitCode` path; the tests call `FinishProfileJsonReport` directly.

Known coverage gap: replacing the published inventory on a second `LoadAllAppPackages` call is not unit-tested. The loader calls PackageManager directly, and the CLI loads packages once per process, so a test would need a production seam that the product does not need. The replacement and failure fallback are checked by source review instead. The normalized package names that `FindPackageFamilyName` compares are built and replaced with the snapshot; this is a behavior-preserving optimization, so it has no fail-before test, and it is validated by unchanged `-analyze-rules` and package-command output before and after the change.

Project metadata: `AppPackageReferenceAnalysis.cpp/.h` is in `FwDiagnose.vcxproj`, `tests\FirewallRulePrintTests.vcxproj`, and `tests\ProfileJsonReportTests.vcxproj`.

The real firewall/WFP end-to-end phase remains Phase 5, on a dedicated disposable VM with separate authorization. It is not part of this batch's validation.

### JSON schemas

Batch 4a validates `-analyze-rules`, `-clean-rules` and `-analyze-inbound-rules` reports against the schemas in `FwDiagnose\schemas`, and the other four commands at the envelope level only, until batch 4b. `tests\Test-FwDiagnoseJsonSchemas.ps1` (PowerShell 7.4+, `pwsh`) does the validation; `tests\schema-coverage.json` says which commands are fully validated.

**Capture hook.** Every `ProfileJsonReportTests` call that finishes a report goes through `FinishTestReport`, with an explicit scenario ID and class; only `TestFailedFinishClosesReport` calls `FinishProfileJsonReport` directly. When `FWDIAGNOSE_JSON_CAPTURE_DIR` names a folder, which must be empty or not exist, each report that finishes successfully is copied there as `<NNNN>-<conformance|helper>-<scenarioId>.json`. `NNNN` counts successful copies only, so a run's numbers are exactly 1..N. A copy that fails, including onto an existing file, fails the test. At the end, the test checks that the folder holds exactly the reports it copied. With the variable unset, nothing is copied and no test result changes.

- **Scenario ID rule:** the ID matches `^[a-z0-9][a-z0-9-]{0,79}$` and is unique in the run. A call site in a loop builds it from the loop value, for example `wfp-status-<index>`.
- **Classification rule:**
  - `conformance` is a report a real command could write. Its `InitializeProfileJsonReport` arguments are a valid command line, and `run.verbose` is not rewritten to another value. Every writer call is one production makes for that command, each section is written at most once per store, and the order is production's or a prefix of it. Every value is one the production producer can emit. These reports are validated against the full schema.
  - `helper` is a report that deliberately breaks one of those rules to test a writer. Each such call site has a `// helper:` comment naming the rule it breaks. These reports are validated against the envelope only.
  - Schemas are never loosened to accept a `helper` report. When a `helper` report is the only evidence for a shape, a `conformance` test is added.

| Behavior (JSON-schema plan, section 8) | Where | Covered by |
|---|---|---|
| 21. Capture hook: a Finish that throws writes nothing and leaves the count; a successful copy is `0001` with the report's bytes; a copy onto an existing file fails and leaves the file and the count; an uppercase letter, backslash, colon, space, leading hyphen, 81 characters or an empty ID fails before Finish; 80 characters is accepted; an empty sink copies nothing; the isolated sink never advances the collection sink; the collection folder holds exactly the copied reports; a non-empty folder is rejected | PJT | `TestCaptureHook`; the end of `wmain` |
| 24. G1: `-analyze-rules` in production write order, summary and verbose: (a) every finding kind in an Application-Isolation store after a not-present RSOP store; (b) an unread Public profile setting, a Group Policy store stopped before its record, and a degraded Application-Isolation store stopped at `check_duplicates`; (c) a profile failure after one profile, then a store whose packages did not load | PJT | `TestAnalyzeRulesProductionOrderJson` |
| 24. G2: `-clean-rules` in production write order, summary and verbose: a cleaned Local store with each deletion kind, a Group Policy store skipped because it cannot be modified locally, and an Application-Isolation store whose cleanup stopped at `delete_duplicates` | PJT | `TestCleanRulesProductionOrderJson` |
| 10 (PJT part). Every diagnostic code has a `conformance` capture. `unknown_policy_value` and `policy_property_read_failed` come from a profile shaped as `ReadFirewallProfileProperty` records them: an unrecognized `DefaultInboundAction` value and a failed `AllowUserPorts` read, then an empty Local store, in summary and verbose. The `reportStatus` callers write the Local store with every section (rule-text failures included, and the cleanup for `-clean-rules`), then the unloaded Group Policy store, then the not-present RSOP store without analysis, as production orders them | PJT | `TestProfileDiagnosticsProductionOrderJson`; `writeCompletedResult` in `wmain` |
| 3. The shipped schemas pass the lint; a wrong `$id` base or `$schema` fails it | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (not run yet) |
| 4. A typo keyword (`additionalProperty`) fails the lint | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (not run yet) |
| 5. A `$ref` to a missing definition fails the bundle step | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (not run yet) |
| 6. Manifest consistency: a command in both lists or in neither; an envelope-only command with a command file or a non-placeholder branch; a fully validated command with the placeholder; an unreferenced definition in `common`, the root or a command file; a placeholder left when `envelopeOnly` is empty | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (not run yet) |
| 12 (A part). `uint64String` accepts `0`, the maximum and the maximum minus 1, and rejects the maximum plus 1, `18446744073709551625`, 20 nines, 21 digits, `00`, `-1`, `""` and the JSON number 1 | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (this case, run on its own, passes against the shipped definition and fails against one loosened to `^[0-9]*$`; the whole self-test is not run yet) |
| 23 (lint). A diagnostic-subject predicate whose `where` drops its `code` condition fails the lint | validator self-test | `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` (not run yet) |
| 1, 2, 7-11, 13-15, 19, 20, 22, 23, 25. Captures and real reports validate; mutations, cross-checks, capture-folder tampering and coverage fail as specified | validator over captures and real reports | not run yet |

The self-test runs the validator as a black box. It works on copies of the schemas and manifest in its own temp folder, and runs the test exe once to make the capture folder every validator run reads. It requires the unchanged copy to pass, and each break to fail with a `FAIL` line that names it.

Known gaps (`knownGaps` in `tests\schema-coverage.json`): to be listed here from the manifest once Review 14a agrees them.

## Phase 2 - seams for Windows APIs
- Firewall: inject the FirewallAPI function table (already resolved at runtime in `LoadFirewallFunctions`) so `LoadFirewallRulesFromStore` can be fed synthetic rule arrays per store and version, including `ERROR_FILE_NOT_FOUND` and other failures.
- App packages, IP properties, WFP enumerations: separate "collect" from "analyze" so analyses take vectors rather than globals.
- Deletion paths: `DeleteMissingAppRules` (`ApplicationAnalysis.cpp`), `DeleteUnresolvedUserAccountRules` (`UserOwnerAnalysis.cpp`), and `DeleteDuplicateRules` take the input stream and a `DeleteFirewallRuleFunction` (`RuleDeletion.h`), and are tested with scripted answers and a fake delete function (done: each answer, end of input, a failed deletion, rules not checked or already deleted, and a rule deleted by one phase not offered by a later one). Each also records a `CleanupAction` per proposal into a `StoreCleanup`; tests check decisions, approval sources, outcomes, counts, and that records keep naming the right rules after the store's rules are reordered. `AskAgainAtEndOfInput` is tested with streams; the real console path (Ctrl+Z at `std::wcin`) is manual.

## Phase 3 - real firewall rules at each schema version (test machine only)
- Script or test executable that opens the Local store at 2.27, 2.31, and 2.33 with `FWOpenPolicyStore`, adds rules in a dedicated rule group using a broad set of fields (service, application, package ID/PFN, owner SID, authorization lists, address keywords and lists, TCP/UDP ports and keywords, ICMPv4/v6 type/codes, interfaces, dynamic keywords), runs `-analyze-rules` and `-analyze-inbound-rules -verbose`, compares the output against expected label sets, and deletes the group even on failure.
- Mutates the firewall, so it runs only on a dedicated test VM.

## Phase 4 - non-mutating integration smoke tests (manual or scripted)
- Compare output before and after a change: build the previous commit separately, run the same read-only commands with both builds, and diff (non-verbose output should be identical unless the change is intended).
- `FwDiagnose.exe -?`, `-list-app-packages`, `-analyze-app-package-rules`, `-analyze-rules`, `-analyze-inbound-rules`, `-analyze-wfp`, and `-json` with each read-only command; `-wfp-events` and `-tcpip-events` are read-only but run until interrupted; verify exit codes and JSON parses.
- Validate the JSON against the schemas: `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportPath <folder of reports>` ([JSON schemas](#json-schemas)).
- Mutating modes (`-clean-rules`, `-enable-shields-up`, `-disable-shields-up`) only on a dedicated test VM.

## Phase 5 - end-to-end command and output validation (dedicated test VM)
- Use a disposable, isolated test VM with a restorable snapshot. The test harness creates uniquely identified firewall rules and WFP provider/sublayer/filter objects, records their original state, and removes only its own objects in guaranteed cleanup paths. Never use production firewall/WFP state. Do not invoke or change `-remove-callouts` or `-signal-restore-callouts`.
- For every in-scope command-line option and supported combination in the JSON coverage matrix, run the actual executable against the test objects and capture console output and JSON where supported. Cover normal and `-verbose` output, success, empty and partial/error outcomes where reproducible, and verify that console and JSON agree on findings, counts, ordering, and statuses. Also verify help and argument-validation paths by their expected console output and exit codes; do not require JSON where the command contract disallows it.
- Add real rules in a dedicated rule group across supported schema versions and verify `-analyze-rules`, `-analyze-inbound-rules`, `-analyze-app-package-rules`, and `-clean-rules`. Prepare the VM with no unrelated cleanup candidates, verify cleanup targets only the test group, and restore the VM snapshot afterward. Include rule names and conditions that exercise duplicate detection, package references, inbound classifications, and rule-to-WFP filter rankings.
- Add real test-owned WFP objects and filters and verify `-analyze-wfp` inventory, classification, counts, and console/JSON projections. Where event JSON support is implemented, generate controlled test traffic in the isolated VM and verify `-wfp-events` and `-tcpip-events` records and console output.
- Verify `-list-app-packages` against the VM's actual package inventory, and exercise Shields Up set/readback plus JSON/console agreement while restoring the exact pre-test profile values in cleanup.
- Record the VM image/build, command line, fixture identities, expected results, observed console/JSON artifacts, and cleanup outcome. An unexecuted or incomplete scenario remains a documented gap; synthetic unit tests and read-only smoke tests do not substitute for this end-to-end phase.

## Decisions
- Static functions that tests need are declared in headers and made non-static, rather than tests including `.cpp` files.
- JSON reports are validated against the schemas by a PowerShell 7.4+ script that uses only the built-in `Test-Json` (JSON Schema draft 2020-12), so neither the test exes nor the build gain a dependency. The script is not wired into msbuild.
