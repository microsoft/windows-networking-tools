# FwDiagnose architecture

FwDiagnose is a single-process C++ console application. It takes a snapshot of system state into in-memory global collections, then runs analyses over those snapshots and prints the results. It has no service, no persisted state, and no shared repository library beyond the header-only wrappers in `ctl/`.

## Modules

| File | Responsibility |
|---|---|
| `FwDiagnose.cpp` | `wmain`, loader threads, command dispatch. Holds the validated `CommandLineOptions` (`g_options`) behind accessors declared in `FwDiagnose.h`. |
| `CommandLine.*` | `ParseCommandLine`: parses and validates the whole command line into `CommandLineOptions`, including rejecting `-clean-rules` and `-remove-callouts` in 32-bit WOW64 processes (`ERROR_NOT_SUPPORTED`, before `-json`/`-jsonl` validation or file creation) while keeping `-enable-shields-up`, `-disable-shields-up`, `-signal-restore-callouts`, and read-only commands enabled; pure (no globals, printing or file access), tested in `ProfileJsonReportTests`. |
| `FwDiagnose.h` | Option accessors, `GuidToString`, deletion prompts, `ChronoTimer`. |
| `firewall.h` | Declarations for the undocumented-in-SDK `FW_*` types and functions from `FirewallAPI.dll`. |
| `FirewallRules.*` | Loads rules from all stores; runs the rule analyses and deletion per store (duplicate deletion is in `DuplicateAnalysis.*`); profile policy (`ProcessFirewallPolicy` returns the profile records it read); the Shields Up command (`ProcessShieldsUp`). |
| `ShieldsUpChange.*` | Shields Up change: `ApplyShieldsUpChange` runs the set per target profile through a setter function, `GetShieldsUpChangeConsoleLines` renders the console lines, and `GetShieldsUpChangeResult` adds the observed state from the profile records read back. Stateless; the JSON report is written from the same result. |
| `NormalizedFirewallRule.*` | Canonical per-rule record and comparison functions. Each record also holds the rule's package identity (`RulePackageIdentity.h`): its package ID, or the SID derived from its package family name, which findings and deletion records copy for the JSON report. |
| `NormalizedString.h` | Case-insensitive string with an ASCII fast path. |
| `RulePackageIdentity.h` | A rule's package identity (package ID, its source, family name), the failure of an SID derivation, and the operation it reports (`GetAppContainerSidOperation`). |
| `RuleDeletion.h` | `-clean-rules` records: `StoreCleanup`, with each proposed action, the user's answer and the outcome, and the deletion operation (`FWDeleteFirewallRule`). |
| `ApplicationAnalysis.*`, `PackageAnalysis.*`, `RuleTargetAnalysis.*`, `UserOwnerAnalysis.*`, `FilterRanking.*`, `DuplicateAnalysis.*`, `InboundProfileAnalysis.*` | Per-store application, app-package/AppContainer, user/target, SID-owner, duplicate, and inbound-profile analyses, and filter rankings. `PackageAnalysis.*` also holds the plain-data `AppContainerInventoryResult` snapshot types, deterministic AppContainer display ordering, and `FormatAllAppPackages`. Each returns a result that both the console text and the JSON report are written from, so they can be tested with synthetic rules. Package and AppContainer lookups and filter counts are passed in, keeping WinRT, `FirewallAPI.dll` AppContainer enumeration, and WFP out of these files. |
| `RuleStatusAnalysis.*` | Per-store rule-status analysis: `AnalyzeRuleStatus` sorts the rules into the status categories, and `GetRuleStatusConsoleLines` renders the `-verbose` console lines from them without printing; the JSON report is written from the same result. Also the store checks `StoreAllowsOnlyReadAccess` and `StoreFailedToLoad`, and `SortRulesByName`, which orders the rules before the per-store analyses. No globals, WMI, COM, or WFP. |
| `AppPackageReferenceAnalysis.*` | Per-store classification of rule package references (family name, package ID without family name, package-like name) for `-analyze-rules`/`-clean-rules`, and the installed-package inventory status reported by `-list-app-packages`. |
| `AnalysisOutput.h` | Summary/verbose selector and the rule label shared by analysis console output. |
| `AppContainers.*` | Installed-package (`PackageManager`) and registered-AppContainer (`NetworkIsolationEnumAppContainers` with `NETISO_FLAG_FORCE_COMPUTE_BINARIES`, dynamically loaded from `FirewallAPI.dll`) inventories, SID derivation, AppContainer lookup (`FindAppContainer`), run-scoped AppContainer coverage probe (`GetAppContainerCoverage` / `ResolveAppContainerCoverageForMachine`), and live/provisioned/all-users package confirmation (`CheckPackageFamilyInstalled`). `GetAppContainerCoverage` returns `Complete` on native 64-bit processes (`AMD64`, native `ARM64`, and emulated `x64`-on-`ARM64`, via `IsWow64Process2`) and returns `Unresolved` under WOW64 (`GetAppContainerCoverage` is not reached on WOW64 in production because `ParseCommandLine` rejects `-clean-rules` on WOW64). Each package records why its full-name or family-name SID could not be derived; `GetAppContainerSidFailures` lists them for the app-package analysis. |
| `WfpCounters.*` | Shared WFP engine handle, layer names and ordering, and the WFP types shared by the loaders and analyses: `FilterDetails`, `CalloutDetails` (with `name_is_null`, and `GetCalloutConsoleName`), the sublayer and provider records, the load result `WfpObjectLoadResult` and the operation it reports (`GetWfpLoadOperation`), `PrintWfpLoadFailure`, and `GroupThirdPartyCalloutsByDriver`. |
| `WfpCallouts.cpp` | Callout inventory, built-in list and per-key classification (`IsBuiltInCalloutKey`), driver names from ETW, filter removal and restoration. |
| `WfpFilters.cpp`, `WfpSublayers.cpp`, `WfpProviders.cpp` | Inventories, lookups, and built-in lists. Each loader, like `LoadWfpCallouts`, records the step at which it failed and the error (`WfpObjectLoadResult`, `WfpCounters.h`). |
| `WfpAnalysis.*` | `-analyze-wfp` analysis: `AnalyzeWfp` builds a plain-data `WfpAnalysisResult` from copies of the loaded WFP objects, their load results, and an injected driver-info lookup, grouping third-party callouts by driver (`thirdPartyCalloutDrivers`); `GetWfpAnalysisConsoleLines` renders the console text from it; also pure helpers `ExtractWfpDriverServiceName` and `NormalizeDriverImagePath`. Stateless; the JSON report is written from the same result. |
| `WfpOutput.cpp` | `-analyze-wfp` report: registers the JSON result, checks firewall-policy access, resolves driver display names and image paths via SCM (`QueryServiceConfigW`) with loaded-driver fallback (`EnumDeviceDrivers`/`GetDeviceDriverFileNameW`), runs `AnalyzeWfp`, prints its lines, and writes the JSON. |
| `EventRecords.h` | Pure value-type event records (`WfpEventRecord`, `TcpipEventRecord`, `EventDiagnostic`, `EventItem`) shared by console rendering and live event JSON serialization. |
| `EventSink.*` | Bounded MPSC event queue (`EventSink`), console control-handler coordinator (`EventCaptureStopper`), and concurrent multi-source capture driver (`RunEventCapture`). |
| `WfpEvents.*` | `-wfp-events` subscription (`WfpEventSubscription`), structured `CaptureWfpEvent` extraction, and console rendering (`RenderWfpEventConsole`). |
| `TcpipEvents.*` | `-tcpip-events` ETW session (`TcpipEventSubscription`), noise filtering, `CaptureTcpipEvent` extraction, ETW `EventsLost` query, and discard-reason names. |
| `WilNetworkLocal.h` | Temporary `ResetCompleteAddressNothrow`, until `socket_address::reset_complete_address_nothrow` is published in `wil/network.h`. |
| `IpProperties.*` | Interface and unicast, multicast, and anycast address snapshot, used to annotate WFP events. |
| `ProfileJsonReport.h` | The `-json` and `-jsonl` report interface to the rest of the tool: `InitializeProfileJsonReport`, `FinishProfileJsonReport`, the per-command write functions, `EventJsonLinesWriter`, and `EventJsonSpoolSession`. |
| `ProfileJsonReportInternal.h` | Types and helpers shared by the report's source files: `JsonStatus`, `JsonCommandFamily`, the command traits table (`c_jsonCommands`), `JsonReport`, `JsonDiagnostic`, `SectionWriter`, `PrettifyJson`, `SerializeCompactJson`, the store rollup (`RollUpJsonStoreStatus`) and the collected-data and completeness checks that decide statuses. |
| `ProfileJsonReportCore.cpp` | The envelope: opens the file, validates `-json` / `-jsonl` requests, records results and run diagnostics, sets the result and run statuses (`JsonReport::Finish`), and writes objects with the fixed key order per object kind (`c_jsonObjectKinds`). |
| `ProfileJsonReportRules.cpp`, `ProfileJsonReportAppPackages.cpp`, `ProfileJsonReportWfp.cpp`, `ProfileJsonReportShieldsUp.cpp`, `ProfileJsonReportEvents.cpp` | The `data` writers: firewall profiles, stores and their sections, and cleanup; `-list-app-packages` and `packageReferenceAnalysis`; `analyze_wfp`; `shields_up_change`; and live event JSON (`wfp_events`, `tcpip_events`, `EventJsonLinesWriter`, and O(1)-memory streaming `EventJsonSpoolSession`). The rules for what they write are in [JSON-OUTPUT.md](JSON-OUTPUT.md). |
| `tests/NormalizedStringTests.cpp` | `NormalizedString` comparison checks; separate test project in the solution. |
| `tests/ProfileJsonReportTests.cpp` | JSON report checks on synthetic data; separate test project in the solution. |
| `tests/FirewallRulePrintTests.cpp` | `PrintRule` and `PrintRuleContents` checks on synthetic `FW_RULE` data across schema versions and protocols; separate test project in the solution. |
| `tests/EventPrintTests.cpp` | Console-escaping, structured capture, and `EventSink` / `EventCaptureStopper` checks for WFP and TCP/IP events; separate test project in the solution. |
| `schemas/` | JSON Schema (Draft 2020-12) files for `-json` and `-jsonl`: `fwdiagnose-report.schema.json`, `fwdiagnose-events-line.schema.json`, shared definitions in `common.schema.json`, and one file per command for its `data`: `analyze-rules`, `clean-rules`, `list-app-packages`, `analyze-wfp`, `shields-up-change`, `wfp-events`, and `tcpip-events`. |
| `tests/Test-FwDiagnoseJsonSchemas.ps1` | Validates the schemas and JSON reports against them (PowerShell 7.4, `Test-Json`); coverage is listed in `tests/schema-coverage.json`. Not part of the build. |
| `tests/Test-FwDiagnoseJsonSchemas.SelfTest.ps1` | Self-test for the validator: runs it on deliberately broken copies of the schemas and the coverage manifest. |
| `tests/Compare-JsonCaptures.ps1` | Compares two folders of `ProfileJsonReportTests` captures, ignoring run timestamps, run IDs and WIL failure text, to show that a refactor did not change the JSON. |

## Execution flow

```text
wmain
  CoInitializeEx (multithreaded)
  ParseCommandLine: -?, removed flags, WOW64 rejection of -clean-rules / -remove-callouts (ERROR_NOT_SUPPORTED), -json / -jsonl checks, every option; a rejection or usage prints and exits here, creating no file
  -signal-restore-callouts: signals only now, after validation
  init structured output (report -json, event -jsonl, or event -json spool preflight + <path>.spool.jsonl)
  RunFwDiagnose (execution only)
    early exit: -list-app-packages
    load phase (threads)
      wfp:      callouts -> sublayers -> providers -> filters -> counts and sorts
      firewall: all policy stores
      packages: installed packages and registered AppContainers
      network:  interfaces and addresses
      (-remove-callouts joins wfp only, runs, and returns)

    analysis phase (main thread, fixed order)
      policy + rules -> shields -> WFP report -> live event capture (WFP and/or TCP/IP concurrently via RunEventCapture)
  FinishProfileJsonReport / finalize -jsonl or assemble -json event spool
```

The loader functions are `noexcept` or catch at their boundary, and print failures. Firewall stores and app packages record their load result, and the analyses report a failure rather than treating the data as empty. The WFP loaders record theirs too (`Get*LoadResult`); `-analyze-wfp` and the filter rankings report a failed WFP load, but the console totals still count only what was collected. A failed IP load keeps whatever was collected before the failure, and WFP event annotation uses that partial snapshot. Worker threads make WinRT and COM calls using the process-wide multithreaded apartment created in `wmain`.

The load phase runs for every non-early-exit command, even ones that need only part of the data, such as Shields Up.

The JSON file is created by `InitializeProfileJsonReport` (`GetWmainExitCode`, `FwDiagnose.cpp`) only after `ParseCommandLine` (`CommandLine.cpp`) has validated the whole command line, so a rejected command line, and `-?`, create no file.

## Data model

Each snapshot inventory is a file-scope global populated by one loader thread. After the loader threads join, inventories are read on the main thread, with in-place mutations limited to the sorting, cleanup, and cache-miss reload paths noted below.

| Global | Type | Notes |
|---|---|---|
| `g_policy_objects` | `FirewallPolicyObjects[10]` | One per store, in fixed order; each embeds its load result. `ProcessFirewallRules` sorts `normalizedRules` in place, and `-clean-rules` marks deleted rules in place. |
| `g_all_filters`, `g_filters_load_result` | `std::vector<FilterDetails>`, `WfpObjectLoadResult` | Re-sorted in place during a run; reloaded in place on a cache miss in `FindFilterDetailsById`. |
| `g_all_callouts`, `g_callouts_load_result` | `std::vector<CalloutDetails>`, `WfpObjectLoadResult` | Driver names merged from ETW; filter counts updated while filters load and refreshed/re-sorted on a `FindFilterDetailsById` cache miss. |
| `g_all_sublayers`, `g_sublayers_load_result` | `std::vector<SubLayerDetails>`, `WfpObjectLoadResult` | Filter counts updated while filters load. |
| `g_all_providers`, `g_providers_load_result` | `std::vector<ProviderDetails>`, `WfpObjectLoadResult` | Filter counts updated while filters load. |
| `g_app_package_inventory`, `g_app_package_lookup_names` | `AppPackageInventoryResult`, `std::vector<PackageLookupNames>` | Installed packages from `PackageManager`, their derived SIDs, and index-aligned normalized lookup names. |
| `g_app_container_inventory`, `g_app_container_lookup_names` | `AppContainerInventoryResult`, `std::vector<AppContainerLookupNames>` | Registered AppContainers from `NetworkIsolationEnumAppContainers` and index-aligned normalized lookup names. |
| `g_ip_details` | `std::vector<IpInterfaceDetails>` | Local IP interfaces and addresses. |

The ten stores are Local, Group Policy, RSOP, static and configurable Windows Service Hardening, static and dynamic Interface Isolation, Application Isolation, MDM, and Tenant Restrictions. A store that does not exist (`ERROR_FILE_NOT_FOUND`) has no rules. A store that fails for any other reason is reported as not analyzed, and the remaining stores still load.

Non-inventory process globals hold runtime coordination state rather than snapshots: validated CLI/run/output state in `FwDiagnose.cpp` (`g_options`, `g_firstOperationFailure`, `g_runStoppedByException`, `g_runningStep`, `g_debugOutputEnabled`, `g_activeEventJsonl*`, `g_activeEventSpoolSession`) and the active JSON report singleton (`JsonReport::Active()` in `ProfileJsonReportCore.cpp`); the shared WFP engine handle (`g_wfp_engineHandle`, `g_wfp_engineHandleLock` in `WfpCounters.cpp`) and callout-removal synchronization/restore state (`g_callouts_loaded_event`, `g_deletedWfpFilters`, `g_deletedWfpFiltersLock` in `WfpCallouts.cpp`); and callback/import hooks (`g_activeStopper` and `g_inFlightCtrlCallbacks` in `EventSink.cpp`, `g_FirewallApiModule` and `g_FW*` pointers in `FirewallRules.cpp`, and `g_findIpv4InterfaceAnnotation` / `g_findIpv6InterfaceAnnotation` in `IpProperties.cpp`). Unused WMI globals in `WfpCounters.cpp` (`g_wmi`, `g_wmi_performance`, `g_wfp_filter_count`) are noted under [Known issues](#known-issues).

### Firewall rule access

The firewall APIs are resolved at runtime from `FirewallAPI.dll`. Each store is opened at the newest supported schema version: 2.33, then 2.31, then 2.27.

`FW_RULE` allocations are laid out according to the **requested** version, so a field is safe to read only if both the requested version and the rule's `wSchemaVersion` support it. `NormalizedFirewallRule` stores the requested version for this reason. `NormalizedFirewallRule::SupportsFieldsFromVersion` applies that check, and `PackageFamilyName()` returns `nullptr` when the 2.33 field is unavailable; every version-dependent read goes through them. Schema versions are used only to decide which fields are readable; no analysis groups or classifies rules by version.

### Rule printing

`NormalizedFirewallRule::PrintRule` (full rule details) and `PrintRuleContents` (the verbose inbound-rule summary), both in `NormalizedFirewallRule.cpp`, print the same labels, in the same order, for every rule, whatever its schema version or protocol. Each field is one `Label: value` line, and a field with no value is never left out:

| Case | Printed value |
|---|---|
| Empty **condition** field (an empty value means the rule matches anything) | the effective policy, for example `(not restricted - any port)`, `(not restricted - any address)`, `(not restricted - any application)`, `(not restricted - all users)` |
| Empty port or address list whose side is restricted by keywords | `(set by port keywords: DynamicRpcPorts)` or `(set by address keywords: LocalSubnet)` |
| Empty remote address list restricted only by dynamic keyword addresses (2.31+) | `(set by dynamic keyword addresses)` |
| Empty address list when another list on the same side has entries | `(none)`; the other list is the restriction |
| Informational string pointer is `nullptr` | `(none)` (`FirewallRuleNoValueText`) |
| Informational string is empty | `(empty)` (`FirewallRuleEmptyText`) |
| Field is newer than the readable schema version | `(not available in schema version X.Y)`, using the lower of the requested and rule versions |
| Field does not apply to the rule's protocol | `(not applicable to IP protocol N)` |

Condition fields: profiles (when all profiles are set), protocol (`FW_IP_PROTOCOL_ANY`, in `PrintRuleContents`), local/remote ports, ICMP type/codes, local/remote addresses, interface IDs, interface types (`0x0`), application, service, package ID, package family name, local user owner, local and remote user/machine authorization lists, platform validity, network names, security realm ID, remote out server names, FQBN, and remote dynamic keyword addresses. Informational fields keep `(none)`/`(empty)`: rule ID, name, description, embedded context, GPO name, metadata, and provider context key. Keyword and flag fields always print their value. A non-empty value prints as is.

`PrintRuleContents` prints the fields `GetRuleContentFields` returns, through `FormatRuleContents`. The inbound-rule analysis prints the same fields without the not-installed line, and its JSON `contents` object has the same values keyed by field.

Ports and ICMP type/code lists share a union in `FW_RULE`, so ports are read only for TCP (6) and UDP (17), ICMPv4 lists only for protocol 1, and ICMPv6 lists only for protocol 58. Flags, profiles, and other bit masks print in hexadecimal with a `0x` prefix. Status prints `FW_RULE_STATUS_OK` or its hexadecimal value.

Rule memory from `FWEnumFirewallRules` is intentionally never freed. `NormalizedFirewallRule::fw_rule` points into it for the life of the process, and it remains valid after the store is closed.

Each `FirewallPolicyObjects` holds its store handle, which stays open until the process exits. `-clean-rules` opens stores read/write and deletes rules through the handle of the store being cleaned. `StoreAllowsOnlyReadAccess` lists the stores that cannot be modified locally: Group Policy, RSOP, static and configurable Windows Service Hardening, and MDM. They are always opened read-only; `-analyze-rules` prints a note under the store banner when they have rules, and `-clean-rules` skips them entirely, without analysis.

A rule's application file is checked only when the result is meaningful: `System` and packaged apps are skipped. A lookup (`FindFirstFileExW`) that fails with `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_INVALID_DRIVE` or `ERROR_INVALID_NAME` means the file is missing; any other error, or a failed expansion, means the rule was not checked (`GetFileLookupFailureKind`, `NormalizedFirewallRule.cpp`). An unchecked rule is reported with its error and is never a deletion candidate. A path using a per-user variable such as `%HOMEPATH%` is treated as broken without a file lookup, because the Firewall service (`mpssvc`) resolves rule paths as LocalService rather than as the user. A path using `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, or `%TMP%` resolves within that account's profile, which may be deliberate, so it is reported as a warning and is never a deletion candidate. In a 32-bit WOW64 process (`RunningUnderWow64`), on both `x64` and `ARM64` Windows, `-analyze-rules` uses `ExpandStringAsNative` (mapping `%ProgramFiles%`, `%CommonProgramFiles%`, and `%PROCESSOR_ARCHITECTURE%` to their `W6432` / `ARCHITEW6432` equivalents) and `FindFileAsNative` (temporarily disabling WOW64 filesystem redirection via `Wow64DisableWow64FsRedirection` / fail-fast `Wow64RevertWow64FsRedirection`, while rejecting `\Sysnative\` paths with `ERROR_PATH_NOT_FOUND`) to match native 64-bit builds. `-clean-rules` and `-remove-callouts` are rejected in 32-bit WOW64 processes (`ERROR_NOT_SUPPORTED`), while `-enable-shields-up`, `-disable-shields-up`, `-signal-restore-callouts`, and read-only commands remain supported. `FWEnumFirewallRules` resolves system indirect strings natively on live machines and WOW64 cannot run `-clean-rules`, so `ExpandStringResourcePath` needs no WOW64 redirection.

A rule's package ID (an AppContainer SID) and package family name are each checked against the installed `PackageManager` packages first, and if not found there, against registered AppContainers from `NetworkIsolationEnumAppContainers` (by `appContainerSid` for `wszPackageId` and by `appContainerName` or derived SID for `PackageFamilyName`). Rules matching a registered AppContainer on either reference are recorded once per distinct rule in `matchedAppContainerRules` and protected from `-clean-rules` deletion; matched references are excluded from `missingPackageRules` and `missingPackageFamilyNameShapeRuleCount`, while any unmatched sibling reference on the same rule stays reported in `missingPackageIdRules` or `missingPackageFamilyNameRules` (and counted in `missingPackageFamilyNameShapeRuleCount` when MSIX-shaped). A 2.27 rule cannot carry a package family name, so only its package ID is checked. If the installed packages could not be loaded, no rule is checked or flagged, because every package would look missing. If `PackageManager` succeeded and `NetworkIsolationEnumAppContainers` failed, `packageAnalysis` is marked `partial` with `app_container_enumeration_failed` and unmatched rules remain in `missingPackageRules` (marked unverified on console; `DeleteMissingPackageRules` still protects them).

A rule's local user owner (`wszLocalUserOwner`) is resolved to an account when the rule is normalized; a SID string that cannot be parsed (`ERROR_INVALID_SID` or `ERROR_INVALID_PARAMETER`) and a SID with no account (`ERROR_NONE_MAPPED`) are both reported as unresolved, with the failing API and its error. Any other error means the owner was not checked (`GetUserOwnerLookupFailureKind`): the rule is listed as unchecked and is never deleted. Only Application-Isolation and Interface-Isolation rules are also checked against the local profiles in the registry (`ProfileList`), because those rules are recreated for each local profile. If the profile list could not be read, that check is skipped and recorded as a failure, and unresolved owners are still reported.

`BuildLocalProfiles` (`UserOwnerAnalysis.cpp`) makes the local profile list from the `ProfileList` key names. Every key counts as a local profile, even when its account name does not resolve. A key named `<SID>.bak` (the suffix in any case) counts as a profile for `<SID>`; only one `.bak` is removed, and only from a name longer than 4 characters. Names that are equal without regard to case, or `<SID>` and `<SID>.bak`, are one profile, resolved once, at the first key's position. The account name is used only for the debug trace. A name that does not resolve is not a failure: the check stays completed, and the JSON adds one `info` diagnostic, `local_profile_name_not_resolved`, for each such profile, in registry order, with the API that failed (`ConvertStringSidToSidW` or `LookupAccountSidW`) and its error.

### Rule normalization and comparison

`NormalizedFirewallRule` resolves `@file,-id` resource strings in names and descriptions, then builds `normalized_rule_details`, a comma-separated string of the rule's semantic fields.

Comparison (`RuleDetailsComparison`) has separate steps so that a `ComparisonPolicy` can relax them:

| Step | Policy flag that relaxes it |
|---|---|
| `dwProfiles` | `skip_comparing_profiles` |
| `wFlags` | `skip_comparing_if_enabled` (ignores only the active flag) |
| Address keywords | `skip_comparing_local_subnet` (ignores only Local Subnet) |
| `normalized_rule_details` | None |

The rule ID, name, description, and schema version are **excluded**, which is why duplicates can have different names and why deletion may ask which to keep. Status and origin are included, so otherwise identical rules with different statuses are not duplicates. `AnalyzeDuplicateRules` compares with the default policy (nothing relaxed) and returns the sets that the console text, the JSON report, and `-clean-rules` all use. `DeleteDuplicateRules` takes the input stream and the delete function as parameters (`std::wcin` and `FWDeleteFirewallRule` in the tool), so tests can script the answers and use a fake delete function; `GetDuplicateKeepChoices` lists the names it offers to keep. All four deletion functions (`DeleteMissingAppRules`, `DeleteMissingPackageRules`, `DeleteUnresolvedUserAccountRules`, and `DeleteDuplicateRules`) record each rule they propose, with the answer and the outcome, in a `StoreCleanup` (`RuleDeletion.h`); `DeleteMissingPackageRules` also records withheld flagged rules in `StoreCleanup::packageNotConfirmed`, and the JSON `cleanup` section is written from it.

`NormalizedString` lowercases ASCII until the first non-ASCII character and leaves the rest unchanged, then compares with `memcmp` when both strings are ASCII and with `CompareStringOrdinal` otherwise. Two consequences: strings of different length never compare equal, and printed rule and filter names appear in lowercase because the normalized text is what gets displayed. Use `fw_rule->wszName` when the original spelling matters, as the JSON report does. Its `operator<` orders shorter strings first, which is fine for lookups and grouping; sort anything a user sees with `NormalizedString::AlphabeticalCompare`, which has the same equality.

### Rules and filters

The only link from a firewall rule to its WFP filters is the display name, so filter counts are by name and not exact. `AnalyzeFilterRankings` groups rules by normalized name and counts filters once per name, and lists each name's rule IDs in rule-ID order. The counts span every WFP filter on the machine, not only the store being analyzed. `WfpFiltersLoadResult` reports whether the last `LoadWfpFilters` read every filter, so a failure is reported rather than producing empty rankings.

### WFP notes

- `GetFwpmEngineHandle` lazily opens one shared engine handle under a lock, and it is never closed.
- `FilterDetails::filterConditions` is a **shallow** copy; its pointers are invalid once the enumeration buffer is freed. Only `numFilterConditions` is safe. A condition export must deep-copy while the native data is valid.
- Driver names are not available from `FwpmCalloutEnum0`. `LoadWfpCallouts` gets them from a one-second ETW rundown of provider `{00e7ee66-5b24-5c41-22cb-af98f63e2f90}`.
- Third-party status means the key is absent from the `BuiltIn*` GUID arrays; a callout with a firewall-plumber key is also built in. `IsBuiltInCalloutKey` classifies each callout by its own key, so a callout enumeration that stops early still classifies the callouts it collected. Add newly identified Windows GUIDs there and in the matching `*ToString` function. `BuiltInCalloutsToString` fails fast on a GUID missing from its chain.
- `AnalyzeWfp` takes copies of the loaded callouts, sublayers, providers, and filters, and sorts only its copies (filters by filter ID, then key), so its output does not depend on the order earlier analyses left the globals in. `-analyze-wfp` therefore prints the same filter order alone and after `-analyze-rules` or `-clean-rules`.

## Callout removal

`TemporarilyRemoveWfpCalloutFilters` works in these stages:

1. Build the list of third-party drivers, filtered by `-driver` if given.
2. Install a console control handler, so an interruption at any later point restores what was deleted.
3. Prompt per driver, unless `-driver` was given.
4. For each matching filter: fetch the full filter, fetch its original owner, group, and DACL, take ownership, delete by key, and confirm that it is gone. If the filter is not deleted, its original security is put back. Save the filter and descriptor to `g_deletedWfpFilters`. `g_deletedWfpFiltersLock` is held across this step, and the control handler takes it and never releases it, so a filter being deleted is recorded and restored, and no further deletions start.
5. Start a thread waiting for Enter, and create the named event.
6. Wait for either signal, restore, and call `TerminateProcess`. Every restore path holds `g_deletedWfpFiltersLock`, so filters are only restored once.

`TerminateProcess` is deliberate: the Enter thread may still be blocked in `getline`, which breaks CRT shutdown. Anything that must happen at exit on this path has to happen before that call, which matters for future JSON reporting.

Restoration uses `FwpmFilterAdd0` with the original security descriptor. If that fails, it retries with default security and prints a warning, because getting the filter back matters more than its security. The SACL is not preserved. A restored filter keeps its key but may get a new runtime ID. On `FWP_E_WRONG_SESSION`, it tries again through each active WFP session.

## Design rules

- Collect once, then render. Printing and JSON take the same collected record (see `FirewallProfileData`); JSON code must not query the system itself.
- Console and JSON output must match semantically and never report different or contrary data. The JSON may add detail the console does not print, and console wording must not claim more than the analysis computes. Output order a user sees must not depend on rule enumeration order. See [Console and JSON agreement](JSON-OUTPUT.md#console-and-json-agreement).
- Pass every piece of externally supplied text printed to the console through `GetEscapedConsoleText` (`NormalizedFirewallRule.*`) at the point it is printed, in every command. This covers firewall-rule text; WFP filter, provider, sublayer, callout, and session names, descriptions, and driver names; WFP event app IDs, user and domain names, principal names, enterprise IDs, and effective names; interface aliases and descriptions; app-package names and publishers; and profile SIDs read from the registry. It shows control characters as `\n`, `\r`, `\t`, or `\uXXXX`, so such text cannot forge console lines. Backslashes and Unicode format characters are left as they are, and text with nothing to escape prints unchanged. Do not escape strings that also feed the JSON; the JSON serializer escapes them itself. See [Console and JSON agreement](JSON-OUTPUT.md#console-and-json-agreement) for the full escape set.
- Preserve the difference between "not configured", "false", and "could not read". `FirewallProfileData` uses `std::optional` for this.
- Print all error codes as base-16 with a `0x` prefix, converted as [JSON-OUTPUT.md](JSON-OUTPUT.md#diagnostics) describes, and name the failing API as its `operation` rule describes; the console and the JSON use the same recorded operation string.
- Keep the semantics of the comparison policies when changing duplicate or inbound grouping.
- Respect the requested-version rule when adding `FW_RULE` fields.
- Prefer `enum class` to boolean parameters and explicit `.has_value()`. The remaining conventions are in `.github/copilot-instructions.md`.
- The JSON writer and the schemas in `schemas/` change together: a change to the report shape updates the schemas, `tests/schema-coverage.json`, a conformance test, and, for a new key, its object kind in `c_jsonObjectKinds`, in the same commit.

## Testing

The solution includes four test projects in `tests/`. `NormalizedStringTests` covers `StrStrComparison` and `AlphabeticalCompare`. `ProfileJsonReportTests` includes the five `ProfileJsonReport*.cpp` files (`Core`, `Rules`, `AppPackages`, `Wfp`, `ShieldsUp`) directly, compiles `NormalizedFirewallRule.cpp` and the analysis modules the writers call (`ApplicationAnalysis`, `PackageAnalysis`, `UserOwnerAnalysis`, `FilterRanking`, `DuplicateAnalysis`, `InboundProfileAnalysis`, `AppPackageReferenceAnalysis`, `RuleStatusAnalysis`), and checks the JSON report using synthetic data. `FirewallRulePrintTests` compiles `NormalizedFirewallRule.cpp` and checks that `PrintRule` and `PrintRuleContents` print the same labels for every schema version and protocol, that values common to every version match, and that a resolved user name has no embedded null. It also compiles the analysis modules, `WfpAnalysis.cpp` and `ShieldsUpChange.cpp`, checks the console text and findings of the application, app-package, SID-owner, duplicate, inbound, app-package-reference, rule-status, WFP and Shields Up analyses and the filter rankings, and runs duplicate deletion with scripted answers and a fake delete function. It resolves the well-known SYSTEM SID but otherwise does not touch the system. `EventPrintTests` compiles `WfpEvents.cpp`, `TcpipEvents.cpp`, `EventSink.cpp`, and `NormalizedFirewallRule.cpp` with link stubs for the WFP engine lookups, and checks structured capture, console escaping, noise filtering, `EventSink` backpressure/shutdown, and `EventCaptureStopper` lifecycle behavior. None changes system state. Run them from the build output, or set one as the startup project in Visual Studio; the exit code is nonzero if a test fails:

```powershell
msbuild WindowsNetworkingTools.sln /m /p:Configuration=Debug /p:Platform=x64
.\x64\Debug\NormalizedStringTests.exe
.\x64\Debug\ProfileJsonReportTests.exe
.\x64\Debug\FirewallRulePrintTests.exe
.\x64\Debug\EventPrintTests.exe
```

`NormalizedStringTests` checks millions of combinations and takes about a minute in Debug. See [TESTING.md](TESTING.md) for unit, schema, and end-to-end test instructions.

`tests/Test-FwDiagnoseJsonSchemas.ps1` checks the JSON report against the schemas in `schemas/`. It needs PowerShell 7.4 or later and uses only the built-in `Test-Json`; it is not part of the build. It lints the schemas, runs `ProfileJsonReportTests.exe` with `FWDIAGNOSE_JSON_CAPTURE_DIR` set so the tests save each report they finish, validates those captures and any real reports passed with `-ReportPath`, checks that broken copies of the captures are rejected, and checks that every schema branch and enum value is reached by a capture or listed as a known gap in `tests/schema-coverage.json`. Each capture is classed `conformance` (a report the tool could write) or `helper` (built from test helpers); coverage counts only `conformance` captures, so it does not depend on the machine. Real reports are validated against the schemas but never count toward coverage. `-SelfTest` runs the script's own tests. It exits nonzero on any failure:

```powershell
pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportPath <folder of -json reports>
```

Otherwise, the safe smoke test is `FwDiagnose.exe -?`, which exits before loading any data. Other commands depend on the machine's state, and the mutating ones need a test machine.

## Known issues

Found by reading the code; none were reproduced by running the tool.

### High impact

| Issue | Location | Effect |
|---|---|---|
| A crash or forced kill strands removed filters | `TemporarilyRemoveWfpCalloutFilters` | The saved filters exist only in this process's memory, so they cannot be restored if it ends without running its console control handler. |

### Lower impact

| Issue | Location |
|---|---|
| `DebugBreak()` in the shared ETW record parser; without a debugger the process crashes, and a C++ `try` does not catch it. | `ctl\ctEtwRecord.hpp` |
| In the default C locale, `printf("%ls")` stops at the first character it cannot convert and prints nothing more for that call, so non-ASCII WFP names can be cut short on the console (the JSON has the full text). `-analyze-wfp` prints one line per call, so only that line is affected. | `WfpOutput.cpp`, other console printers |
| Output order may depend on enumeration order. Order independence is a tool-wide goal ([Console and JSON agreement](JSON-OUTPUT.md#console-and-json-agreement)). `-analyze-rules` and `-clean-rules` (including their package-reference and inbound-rule summaries) have been checked: their rule lists use `IsOrderedByNameThenId` (name, then rule ID), and `SortRulesByName` reorders the rules that way before the `-analyze-rules` phases. The load-time sort still uses `RuleDetailsComparison` with an unstable `std::ranges::sort` and no rule-ID tie-break, so rules that compare equal (such as duplicates, which differ only in rule ID, name, or description) keep enumeration order until they are reordered. The `-analyze-wfp` JSON lists have full tie-breaks, and its filters print in filter-ID order; its console callout, sublayer, and provider lists keep their existing order. Audit the other commands' lists. | `LoadFirewallRulesFromStore` |
| The deletion header says `s` skips deleting any more rules from this store, but it skips only the rest of that category; the next category prompts again. | `PrintDeletionHeader` |
| After `a` in the duplicate phase, each set whose rules have different names still asks which name to keep, so `a` does not mean no more prompts. | `DeleteDuplicateRules` |
| Unused code: `InitializeWfpPerfCounters` and `ReadWfpPerfCounters` have no callers, and `GetRulesWithAppPackages` is declared but never defined. | `WfpCounters.*`, `FirewallRules.h` |

### Documentation and test drift

- The help text says `-driver` must follow `-remove-callouts`, which does not match the code.
