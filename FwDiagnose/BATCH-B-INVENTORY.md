# Batch B (item 15): inventory of `operation` values

This is a read-only analysis. Line numbers are approximate: `ProfileJsonReport.cpp` and `tests\ProfileJsonReportTests.cpp` were being edited at the same time, so each site is also identified by its function name. All paths are under `FwDiagnose\`.

Conventions already agreed (JSON-OUTPUT-PLAN item 15, ITEM14-DESIGN Q1/3.6/3.7, Review 14d D6):
- `operation` is the literal API, as called.
- COM calls use the `Interface::Method` form, and the existing `CoCreateInstance(NetFwPolicy2)` stays as written.
- Batch B changes the console.
- `-debug` and verbose lines must use the exact name.

## 1. Inventory: JSON `operation` producers

Abbreviations used in the table:
- **PJR** = `ProfileJsonReport.cpp`
- **FR** = `FirewallRules.cpp`
- **NFR** = `NormalizedFirewallRule.cpp`
- **cs** = `schemas\common.schema.json` `$defs/diagnostic/allOf[i]`
- **ar** = `schemas\analyze-rules.schema.json`
- **cov** = `tests\schema-coverage.json`
- **val** = `tests\Test-FwDiagnoseJsonSchemas.ps1`
- **PJT** = `tests\ProfileJsonReportTests.cpp`
- **FPT** = `tests\FirewallRulePrintTests.cpp`

In the "Producer change?" column:
- **map** = a static rename in the writer is enough.
- **carry** = the producer must record which API failed, because the step calls several APIs or has API-less failure paths.

| # | Site (writer; producer) | Current value | JSON path(s) | Console text today | APIs that can fail in the step (from the producer code) | Proposed value | Producer change? | Schema, coverage, validator and tests affected |
|---|---|---|---|---|---|---|---|---|
| 1 | PJR `GetJsonRuleTextDiagnosticObject` ~L200-240; NFR `GetResolvedRuleText` ~L540-590 | `parse_string_resource_reference` | rule entry `nameResolution.diagnostic` / `descriptionResolution.diagnostic`; store `ruleTextResolutionFailures[*]` | " (string resource resolution failed: string_resource_invalid_reference)" (NFR ~L630) | none: the step parses `@dll,-id` | **API-less**, see decision (a) | none | cs allOf[11]; PJT ~L1348 |
| 2 | same | `expand_string_resource_path` | same | same, plus verbose "Failed to ExpandEnvironmentStrings(%ls)" at NFR `ExpandString` ~L341, which gives the wrong name | `ExpandEnvironmentStringsW` (NFR ~L329). An empty expansion gives E_UNEXPECTED, still attributed to this API. | `ExpandEnvironmentStringsW` | map | cs allOf[12]; PJT ~L1350 |
| 3 | same | `load_string_resource_module` | same | verbose "Failed to LoadLibraryExW(%ls)" (NFR ~L467) | `LoadLibraryExW` (~L460) | `LoadLibraryExW` | map | cs allOf[13]; PJT ~L1345 |
| 4 | same | `load_string_resource` | same | verbose "Failed to LoadStringW(%u)" (~L508) | `LoadStringW` (~L501) | `LoadStringW` | map | cs allOf[14]; PJT ~L1346 |
| 5 | `UserOwnerAnalysis.cpp` `GetUserOwnerLookupApiName` L61-73, used by PJR local_profile_name_not_resolved ~L2362, the `uncheckedSidRules` entry ~L2401 and inbound `userResolution` ~L2785; NFR `GetPropertyFailures` ~L2662, `RecordUserOwnerLookupFailure` ~L1505 | `ConvertStringSidToSid` (this is the A/W macro name, not the literal function) | `localProfiles` diagnostics; `userOwnerAnalysis.uncheckedSidRules[*].operation`; inbound `userResolution.diagnostic`; `propertyFailures[*]` (localUserOwner) | "Failed to ConvertStringSidToSid(%ls)" (FR ~L390, NFR ~L1605); the unchecked row "(ConvertStringSidToSid failed (0x..))" | `ConvertStringSidToSidW`. The code calls the macro at FR ~L384 and NFR ~L1599; change those calls to the explicit W name. | `ConvertStringSidToSidW` | map. The name is duplicated in 3 places; merge them into one helper. | cs allOf[22], allOf[24]; ar `uncheckedSidEntry.operation` enum; cov L988, L1092, L1793 (3 ids); val L1615; PJT ~14 lines (L3344, L5028, L5160, L5493, L5694/5697, L5856, L6410, ...); FPT L4036, L4067, L4170, L5390 |
| 6 | same | `LookupAccountSidW` (already literal) | same | "Failed to LookupAccountSid(%ls)" at FR ~L428/L465 and NFR ~L1643/L1685; these need the W suffix | `LookupAccountSidW` | keep | none | console strings only |
| 7 | PJR `GetPackageIdOperation` ~L136; NFR `GetPropertyFailures` ~L2639 | `DeriveAppContainerSidFromAppContainerName` / `ConvertSidToStringSidW` (already literal) | rule `packageIdResolution`; `propertyFailures` (packageId) | AppContainers.h L114 "Failed to derive AppContainer SID from FullName", L128 "Failed to convert AppContainer SID to string" | as named | keep | none (the mapping is duplicated in two places; optionally merge) | cs allOf[23] unchanged |
| 8 | `AppPackageReferenceAnalysis.cpp` `GetAppPackageInventoryResult` `addDiagnostic` ~L114; PJR `WritePackageAnalysisJson` ~L2128 | `derive_app_container_sid` (derive step) and `ConvertSidToStringSidW` (convert step) | `packageAnalysis.diagnostics`; `list_app_packages` / `analyze_app_package_rules` `inventory` diagnostics (code app_container_sid_not_derived) | PackageAnalysis.cpp L111/L123 (counts only) | `DeriveAppContainerSidFromAppContainerName` (AppContainers.h ~L108). There is also an E_UNEXPECTED placeholder, written when the SID is empty and no error was recorded (AppPackageReferenceAnalysis ~L143/L156); no API failed there. | `DeriveAppContainerSidFromAppContainerName`; for the placeholder, see decision (a) | carry: the step already exists; the placeholder needs a distinct value or no `operation` | cs allOf[7] enum; cov L1014 (1 id); val L1676 (mutation value, still valid as a "wrong" value); PJT L1871, L1888, L8263, L8798; FPT L6843 |
| 9 | PJR `WritePackageAnalysisJson` ~L2051 (app_packages_not_loaded); AppPackageReferenceAnalysis.cpp ~L184 (app_package_enumeration_failed); producer `AppContainers.cpp` `LoadAllAppPackages` L111-190 | `load_app_packages` | `packageAnalysis.diagnostics`; `inventory.diagnostics` | "Failed to load app packages: %s (0x..)" (AppContainers.cpp ~L156/L163); PackageAnalysis.cpp L79 "Skipping the app-package analysis: installed packages could not be loaded (0x..)" | WinRT `PackageManager` activation (`RoActivateInstance`); `IPackageManager::FindPackages`; iterator `MoveNext`/`Current`; `IPackage::Id`; `IPackageId::FullName`/`FamilyName`/`Architecture`; bad_alloc; the inventory catch(...), which involves no API | first failing call, for example `IPackageManager::FindPackages`; see decision (b) | carry | cs allOf[6], allOf[8] const; PJT L1832, L7200; FPT L6788 |
| 10 | PJR `RecordProfileJsonFailure` ~L1802 (firewall_profile_collection_failed); producer FR `ProcessFirewallPolicy` L1003-1140. It is **also** called from `FwDiagnose.cpp` `RunFwDiagnose` catch blocks ~L757-773 with command nullptr, for **any** run-stopping exception. | `collect_firewall_profiles` | `get_firewall_profiles` result `diagnostics`, or the run-level `diagnostics` | "An unexpected error occurred while processing firewall policies: %s" (FR ~L1136) | `CoCreateInstance(WbemContext)`, `IWbemContext::SetValue`, then inside `ctl::ctWmiEnumerate`: `CoCreateInstance(WbemLocator)`, `IWbemLocator::ConnectServer`, `CoSetProxyBlanket`, `IWbemServices::ExecQuery`, `IEnumWbemClassObject::Next` (not verified, because ctl could not be read); std exceptions | the failed WMI/COM call; for the run-level misuse, see decision (e1) | carry (WMI step), plus split the run-level use | cs allOf[2] const; no test or coverage hits |
| 11 | FR `ReadFirewallProfileProperty` ~L940/L962 | `IWbemClassObject::Get` | profile `properties` diagnostics (policy_property_read_failed) | " ** Failed to read firewall profile property %ls (0x..) **" (~L959) | `IWbemClassObject::Get`; also the `ctWmiReadFromVariant` type mismatch (WBEM_E_VALUE_OUT_OF_RANGE, no API) and the unknown-value warning (no failure) | keep for real Get failures; decision (a) for the other two | carry, to separate the type mismatch | cs allOf[0] (no constraint); PJT L4654-6745; SelfTest L394 |
| 12 | FR `ReadShieldsUp` L974-1001 | `INetFwPolicy2::get_BlockAllInboundTraffic` | profile `shieldsUp` diagnostic | L991 names INetFwPolicy2 | `CoCreateInstance(NetFwPolicy2)`; `INetFwPolicy2::get_BlockAllInboundTraffic`; a missing profile name or `StringToEnum` E_INVALIDARG (no API) | `CoCreateInstance(NetFwPolicy2)` or `INetFwPolicy2::get_BlockAllInboundTraffic` per call | carry (today a create failure is mislabeled as the get) | none in the schema; PJT L4137, L4730 |
| 13 | PJR `ShieldsUpSetOperationName` ~L3747; `ShieldsUpChange.cpp` `ApplyShieldsUpChange` L68 | `CoCreateInstance(NetFwPolicy2)` / `INetFwPolicy2::put_BlockAllInboundTraffic` | `shields_up_change` `data.profiles[*].set.operation` (envelope-only schema until batch 4b) | ShieldsUpChange.cpp ~L97 "Failed to set BlockAllInboundTraffic ... from INetFwPolicy2 (0x..)": names the interface but not the method; the create failure is printed with the same text | as named | keep | none (the console line should name the actual operation) | PJT L3092-3093, L8373, L8400 |
| 14 | PJR store-unavailable ~L560 (firewall_store_collection_unavailable); producer FR `LoadFirewallRules` L731-756, `LoadFirewallFunctions` L111-131, `LoadFirewallRulesFromStore` L133-243 | `load_firewall_rules` | `stores[*].diagnostics` | "Failed to open %s firewall policy store. Error: 0x%lx" (~L190); "Failed to enumerate firewall rules. Error: 0x%lx" (~L207); `PrintStoreLoadFailure` L97-105 "Could not load the rules from the %hs store (0x%lx)"; "Administrative privileges required..." (~L171) | `LoadLibraryW(FirewallAPI.dll)`, `GetProcAddress` ×4, `FWOpenPolicyStore` (version loop), `FWEnumFirewallRules`; `NormalizedFirewallRule` construction (bad_alloc, no API) | `FWOpenPolicyStore` / `FWEnumFirewallRules` / `LoadLibraryW` / `GetProcAddress` | carry (a `load_operation` member on `FirewallPolicyObjects`) | cs allOf[3] const; PJT L8446, L8456 (passed as the *step* argument of `WriteStoreInterruptedJson`) |
| 15 | PJR `RecordWfpAnalysisFailure` ~L3655; producer FR `HasFirewallAdminAccess` L702-726; caller WfpOutput.cpp L24-31 | `check_firewall_admin_access` | `analyze_wfp` `diagnostics` (firewall_admin_access_denied) | "Administrative privileges required - try running from an elevated..." (WfpOutput.cpp L26) | `FWOpenPolicyStore`. Only ERROR_ACCESS_DENIED returns false; other errors throw. | `FWOpenPolicyStore` | map (the denied path has exactly one API) | cs allOf[21] const; PJT L2901 |
| 16 | PJR local_profiles_not_read ~L2381; producer FR `CheckUnresolvedUserAccountRules` L501-527 | `read_profile_list` | `userOwnerAnalysis.localProfiles` diagnostics | UserOwnerAnalysis.cpp L163 "Skipping the local-profile check: local profiles could not be read (0x..)" | `RegOpenKeyExW` (`wil::reg::open_unique_key`); `RegQueryInfoKeyW` / `RegEnumKeyExW` (`wil::reg::key_iterator`); `BuildLocalProfiles` bad_alloc (no API) | `RegOpenKeyExW` / `RegEnumKeyExW` / `RegQueryInfoKeyW` | carry | cs allOf[9] const; val L1548 (mutation value); PJT L7381 |
| 17 | PJR `WriteFilterRankingsJson` ~L2480 (wfp_filters_not_loaded); producer `WfpFilters.cpp` `LoadWfpFilters` L62-200 | `enumerate_wfp_filters` | store `filterRankings.diagnostics` | FilterRanking.cpp L208 "Skipping the filter rankings: WFP filters could not be read (0x..)"; "*** FwpmFilterCreateEnumHandle0 failed: 0x%lx", "*** FwpmFilterEnum0 failed: 0x%lx" (verbose); "*** Exception occurred while reading filters (0x%08X)" | `FwpmEngineOpen0` (WfpCounters.cpp `GetFwpmEngineHandle` L23-38), `FwpmFilterCreateEnumHandle0`, `FwpmFilterEnum0`; `FilterDetails` copy (bad_alloc, no API) | `FwpmEngineOpen0` / `FwpmFilterCreateEnumHandle0` / `FwpmFilterEnum0` | carry: the step is not enough, because the Enumerate step also covers the bad_alloc while copying | cs allOf[10] const; PJT L7515 |
| 18 | PJR `GetWfpLoadStepOperation` ~L3393, written by `GetJsonWfpLoadDiagnostic` ~L3461; producers WfpCallouts.cpp `LoadWfpCallouts` L341-499, WfpSublayers.cpp ~L327-392, WfpProviders.cpp ~L192-280, WfpFilters.cpp; `WfpObjectLoadResult{error, step}` (WfpCounters.h L37-55) | `open_wfp_engine` / `create_wfp_enum_handle` / `enumerate_wfp_objects` | `analyze_wfp` `data.collection.diagnostics` (wfp_access_denied, wfp_object_enumeration_failed) | "*** Fwpm<Type>CreateEnumHandle0 failed" / "*** Fwpm<Type>Enum0 failed" (already literal); "*** Exception occurred while reading ..." | `FwpmEngineOpen0`; `Fwpm{Callout,SubLayer,Provider,Filter}CreateEnumHandle0`; `Fwpm{Callout,SubLayer,Provider,Filter}Enum0`; copy/sort exceptions (no API) | per the failed call, for example `FwpmCalloutEnum0` | carry (`WfpObjectLoadResult.operation`; keep `step`, because the inventory/atStart logic uses it) | cs allOf[15], allOf[17] enums; cov L754-914 (5 ids) and L2993-3051 (5 values); PJT L2704-2751, L2958 (~10 lines) |
| 19 | same, step `ReadDriverNames` | `read_callout_driver_names` | `wfp_callout_driver_names_unavailable` | "*** Exception occurred while reading callouts : %hs" (WfpCallouts ~L496) | ETW rundown via `ctl::ctEtwReader`: `StartTraceW`, `EnableTraceEx2`, `ControlTraceW`, `OpenTraceW`/`ProcessTrace` (not verified, because ctl could not be read); `std::stoul` (no API) | the failed ETW API; API-less for parse/stoul | carry (the failure is inside ctl; ctl must surface the API) | cs allOf[16] const; PJT L2724 |
| 20 | PJR `GetJsonWfpCalloutObject` ~L3260 (wfp_callout_driver_name_unavailable, info, error null) | `read_callout_driver_names` | `callouts[*].driverNameResolution.diagnostic` | none | none: the rundown simply did not report a name | **API-less**, decision (a) | none | cs allOf[18]; PJT L2441 |
| 21 | PJR `GetJsonWfpCollectionObject` ~L3534 (referenced_callout_not_found / not_collected, error null) | `resolve_callout` | `data.collection.diagnostics` | " ** WARNING: Filter %ls references a callout that is not present..." (WfpFilters / WfpAnalysis ~L556) | none: this is a finding | **API-less**, decision (a) | none | cs allOf[19], allOf[20]; PJT L2778 |
| 22 | PJR `WriteCleanupJson` ~L3098 (cleanup_interrupted) | `clean_rules` | `cleanup.diagnostics` | " -- an error occurred ... --" (FR) | any C++ exception during cleanup; per-rule `FWDeleteFirewallRule` errors are recorded per rule and do not throw | **API-less**, decision (a) | none | cs allOf[5] const; PJT L7971 |
| 23 | PJR `WriteStoreInterruptedJson` ~L3174 (store_analysis_interrupted); step names from FR `ProcessFirewallRules` L1174-1356: `check_rule_status`, `check_missing_applications`, `check_missing_packages`, `delete_missing_application_rules`, `check_user_owners`, `delete_user_owner_rules`, `rank_filters`, `check_duplicates`, `delete_duplicates`, `write_cleanup`; FR `ProcessInboundRules` ~L1387 passes `analyze_inbound_rules` | step name | `stores[*].diagnostics` | " -- an error occurred (0x%lx) -- " / " -- an unexpected error occurred: %s -- " (FR ~L1362/L1369, L1450/L1456). The step is not printed. | none directly: C++ exceptions (bad_alloc, WIL THROW_*, WinRT JSON) | **API-less**, decision (a). Fix the inbound value. | none (rename, or move to `step`) | cs allOf[4] (no constraint); PJT L1048-1050 (asserts `analyze_inbound_rules`, so the "bug" is tested behavior), L4160, L4182, L4508, L8446/L8456 |
| 24 | PJR `WriteApplicationAnalysisJson` ~L1972/L1979 | `FindFirstFileExW` / `ExpandEnvironmentStringsW` | `applicationAnalysis.uncheckedApplicationRules[*].operation` | NFR L1482 "FindFirstFileExW failed" (OK); L1555 "Failed to expand environment variables" (the API is not named) | as named | keep | none | ar `applicationRuleEntry` unchanged |
| 25 | Deletion results (ApplicationAnalysis.cpp L279, UserOwnerAnalysis.cpp L381, DuplicateAnalysis.cpp L392) | (no `operation` today) | `cleanup.actions[*]` / rule entries `error` | "Failed to delete the firewall rule (0x%lx)" | `FWDeleteFirewallRule` (through `g_FWDeleteFirewallRule`) | `FWDeleteFirewallRule`, if added; see decision (e4) | map | clean-rules schema, if added |

## 2. Console-only failure text (not in the JSON)

| Site | Text | Change |
|---|---|---|
| WfpEvents.cpp L994, L1029, L1069, L1106 | "Failed to LookupAccountSid" | `LookupAccountSidW` |
| WfpEvents.cpp L1094 | calls the `ConvertSidToStringSid` macro; the message is "Failed to convert Package SID to string" | call `ConvertSidToStringSidW` and name it |
| AppContainers.h L114 / L128 | "Failed to derive AppContainer SID from FullName" / "Failed to convert AppContainer SID to string" | name `DeriveAppContainerSidFromAppContainerName` / `ConvertSidToStringSidW` |
| NFR L1555 | "Failed to expand environment variables" | name `ExpandEnvironmentStringsW` |
| NFR L1496-1497 (expected-absence text) | "Failed to convert string SID to SID" / "Failed to lookup account SID" | name the API |
| FR L1136 | "An unexpected error occurred while processing firewall policies" | name the WMI API when it is carried |
| PackageAnalysis L79, UserOwnerAnalysis L163, FilterRanking L208 | "could not be loaded/read (0x..)" | append "<API> failed" |
| WfpCallouts.cpp L978-1137, L1427-1435; FwDiagnose.cpp L282 | callout removal/restore | out of scope (matches the plan) |

## 3. DECISIONS NEEDED (with recommendations)

**(a) API-less failures.** These are rows 1, 8 (placeholder), 11 (type mismatch), 12 (bad profile name), 20, 21, 22, 23, and the exception paths in 9/14/16/17/18/19.

*Recommendation:*
- Omit `operation` when no API failed. The `code` stays the discriminator.
- For interruptions (rows 22, 23), add a separate `step` field (snake_case, a closed enum in the schema), and keep `operation` only when an API is known.
- For exceptions inside a carried step (for example bad_alloc during the WFP copy), write no `operation` and keep the `error` HRESULT.
- Fix row 23 inbound to pass a real step, and update PJT L1048-1050.

The schema makes `operation` optional only for these codes.

**(b) COM/WinRT naming.**
- Keep `Interface::Method` (`INetFwPolicy2::get_BlockAllInboundTraffic`, `IWbemClassObject::Get`) and `CoCreateInstance(<CoClass>)`.
- Name WinRT calls by their ABI interface: `IPackageManager::FindPackages`, and `RoActivateInstance(PackageManager)` for activation, or `CoCreateInstance`-style `Activate(PackageManager)`. Pick one; I recommend `RoActivateInstance(Windows.Management.Deployment.PackageManager)` shortened to `RoActivateInstance(PackageManager)`.

**(c) Console.** Yes, print "<API> failed (0x..)" wherever a failure is printed, using the same carried string as the JSON, so the two cannot disagree. FirewallRulePrintTests/WfpEventPrintTests expectations change with it.

**(d) Versioned names.** Use the name as called (`FwpmFilterEnum0`, `FwpmEngineOpen0`) and the explicit W name (`ConvertStringSidToSidW`, `LookupAccountSidW`). Never use the unsuffixed macro name. The FirewallAPI.dll exports (`FWOpenPolicyStore`, `FWEnumFirewallRules`, `FWDeleteFirewallRule`) have no suffix, so use them as written.

**(e) Other.**
1. `FwDiagnose.cpp` `RunFwDiagnose` sends every run-stopping exception through `RecordProfileJsonFailure`, so each one is labeled `collect_firewall_profiles`. Recommendation: a separate run-level code (for example `run_interrupted`) with no `operation`, plus `step` if it is known.
2. `ReadShieldsUp` labels a `CoCreateInstance` failure as `get_BlockAllInboundTraffic`. Carry the per-call value.
3. The ShieldsUpChange console line should name the actual operation (create vs `put_`).
4. Deletion failures (row 25): add `operation: FWDeleteFirewallRule` for consistency (recommended), or leave them and document why.
5. The ctl internals (WMI enumerate, ETW reader) are unverified here; carrying the exact API out of ctl needs a ctl change, or accept the outer call (for example `IWbemServices::ExecQuery`) as the best attribution. Recommendation: extend ctl to throw with an operation string, or wrap its calls with a coarse literal for each wrapper call.
6. Stop calling A/W macros where a name is recorded: `ConvertStringSidToSid` (FR L384, NFR L1599) and `ConvertSidToStringSid` (WfpEvents L1094).

## 4. Mechanism to carry the operation

- Each loader result gains `PCWSTR operation{}`, pointing to a static literal: `FirewallPolicyObjects::load_operation`, `WfpObjectLoadResult::operation` (keep `step` for the atStart logic), `LocalProfiles` readResult, the app-package inventory load result, `FirewallProfileData` property/Shields Up diagnostics, and the ETW/WMI wrappers. The producer sets it *immediately before* each call (the same pattern as `g_filters_load_result.step = ...`). A catch(...) that is not preceded by an API failure clears it to `nullptr`; the cleanest way is to set it only on the failure branch: `if (err) { result.operation = FW_API(FwpmFilterEnum0); THROW_WIN32(err); }`.
- A compile-checked literal:
  ```cpp
  #define FW_API(fn) (static_cast<void>(sizeof(&fn)), L## #fn)
  ```
  - `sizeof(&fn)` is unevaluated, so it makes no link reference and needs no import, but it fails to compile when `fn` is not a declared function.
  - Use it only with explicit names (`ConvertStringSidToSidW`, `FwpmFilterEnum0`). The `#fn` operator stringizes the token as written. `FW_API(ConvertStringSidToSid)` would compile but give the macro name, because `#` stringizes the unexpanded argument. Prevent that by code review plus a test grep, or with a `static_assert` helper that rejects names lacking a W/A suffix where both variants exist; the review rule is simpler.
  - The FirewallAPI exports are typedef'd function pointers loaded with `GetProcAddress` (`g_FWOpenPolicyStore`), so use `FW_API(g_FWOpenPolicyStore)` with a mapping, or a plain literal.
- COM/WinRT: hand-written literals (they cannot be address-checked meaningfully).
- One shared helper per mapping, to remove the duplicates (owner lookup ×3, package ID ×2).
- Alternative: an `enum class FailedApi` plus a name table. It is safer against typos but adds a table and an enum per module. Recommend the literal plus `FW_API`.

## 5. Estimate

| Area | Count |
|---|---|
| Producer files | ~12: FR, NFR, AppContainers.cpp/.h, AppPackageReferenceAnalysis.cpp, UserOwnerAnalysis.cpp, WfpCounters.cpp/.h, WfpCallouts.cpp, WfpSublayers.cpp, WfpProviders.cpp, WfpFilters.cpp, ShieldsUpChange.cpp, FwDiagnose.cpp, WfpEvents.cpp (console), plus ctl if (e5) |
| Writer sites in PJR | ~14 (rows 1-4, 5, 8, 9, 10, 14, 15, 16, 17, 18-23) |
| Producer failure sites setting `operation` | ~35 (each API call in the carried steps) |
| Schema constraints | common.schema.json: allOf 2, 3, 4, 5, 6, 7, 8, 9, 10, 11-14, 15, 16, 17, 18, 19, 20, 21, 22, 24 (~20); analyze-rules `uncheckedSidEntry` (1); a new `step` property (+1, if (a) is accepted); clean-rules, if (e4) |
| schema-coverage.json | ~14 ids/values (L754-914, L988, L1014, L1092, L1793, L2993-3051), plus new ids for the new API values |
| Validator | val L1548, L1615, L1676 (update the values), plus new mutations: an API-less code with `operation`, and a wrong API per code |
| Tests | PJT ~60 lines (the WFP tables, owner, packages, interruption, rule text, admin); FPT ~10 (owner console text, package diagnostics); WfpEventPrintTests if the console text changes; new tests for each carried multi-API step (WFP open/create/enum, store load, profile list, Shields Up create vs get) |

## User decisions (final)
- (a) Failures with no API keep a step name in `operation` (snake_case step); no separate `step` field.
- (b) COM: `Interface::Method` and `CoCreateInstance(Class)`.
- (c) Console prints `<API> failed (0x..)` from the same recorded operation string.
- (d) Names as called, with W/version suffix (e.g. `FwpmFilterEnum0`).
- (e) Yes: run-level exceptions get their own code; add FWDeleteFirewallRule; attribute ctl failures to their API; call W/versioned names directly where recorded.
- Pass 1-2 snapshot: ea58a41ff4f855cef52c3da7adacb4dc7eaa008c

