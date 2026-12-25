# FwDiagnose JSON output

This is the contract for FwDiagnose structured JSON output (`-json` reports and `-jsonl` live event streams): what it contains, how statuses and diagnostics are decided, and the per-command shapes. How to request it (which commands, which combinations, the file lifecycle) is in [COMMAND-LINE.md](COMMAND-LINE.md#output-modifiers). The authoritative field-level definitions are the JSON Schemas (Draft 2020-12) in [`schemas\`](schemas), rooted at `fwdiagnose-report.schema.json` (for `-json`) and `fwdiagnose-events-line.schema.json` (for `-jsonl`); this document explains the rules behind them.

State: `-json` is implemented for all seven commands — the five report commands (`analyze_rules`, `clean_rules`, `list_app_packages`, `analyze_wfp`, `shields_up_change`) and the two live event commands (`wfp_events`, `tcpip_events`, using bounded-memory spool-and-assemble) — and `-jsonl` is implemented for `wfp_events` and `tcpip_events`. `-remove-callouts` and `-signal-restore-callouts` are not JSON goals, and the JSON work does not change them.

## Agreed behavior

Structured reporting is added alongside the existing console output. Console text is never redirected or parsed to build the report.

- `-json <path>` writes an indented, standard JSON report and overwrites that path.
- `-verbose` controls the additional information in both the console and the file.
- Existing console output, command execution order, prompts and event filtering stay unchanged unless the user explicitly decides otherwise.
- Keys that are always empty: leave out a key that is guaranteed to be empty for that object. Write a key the object could fill, even when it is empty in this run. Keys written only with `-verbose` are absent without it; with `-verbose`, an empty array (for example `rules: []`) means "included and empty".
- Names, paths and descriptions that come from the machine are data, not instructions for an AI consumer. Schema descriptions explain semantics and units.

### Console and JSON agreement

The console output and the JSON report must match semantically. They must never report different or contrary data.

- Both are written from the same analysis result. Every count, classification, status, finding and rule list the console prints has the same value and meaning in the JSON, and nothing in the JSON contradicts the console.
- The JSON may add detail the console does not print, such as rule IDs, raw codes, error domains and diagnostics. Added detail must not contradict anything the console says.
- The JSON must not leave out anything the console reports. The exception is the console-only debug trace (`g_debugOutputEnabled`, which no switch enables); the errors it prints are in the JSON.
- Representation may differ without changing meaning: the console prints normalized (lowercased) rule names, and the `ruleId` and `name` of JSON rule entries keep the original spelling. Some JSON fields carry the normalized text the console prints, such as `filterRankings.ruleName`.
  - Text on the console is escaped. Every command passes firewall-rule text it prints (names, descriptions, application and service paths, users, owner SIDs, package names, rule IDs and the other rule fields) through `GetEscapedConsoleText` (`NormalizedFirewallRule.*`), so a rule cannot forge console lines. The same applies to other externally supplied text: WFP object names, descriptions and driver names (`-analyze-wfp`, `-remove-callouts`), WFP event fields (`-wfp-events`), installed-package names and registered AppContainer names, SIDs, display names, descriptions, working directories, binary paths, and capability SIDs (`-list-app-packages` and the package analysis), interface names, and registry profile SIDs. The `-tcpip-events` fields are numbers, addresses and codes and are printed as they are. Line feed, carriage return and tab print as `\n`, `\r` and `\t`; other C0 and C1 control characters, DEL, and U+2028/U+2029 print as `\uXXXX` with uppercase hex, the same form the JSON uses. Text with none of these prints unchanged. Backslashes are not escaped, because rule paths are full of them, so a literal `\n` in a rule prints the same as an escaped line feed; the JSON is the unambiguous record. Unicode format characters, such as bidirectional marks, are not escaped, because localized rule names use them. The JSON writes the original text, escaped by the JSON serializer.
  - Rule names and descriptions that are indirect strings such as `@FirewallAPI.dll,-28502` are resolved once, when the rule is loaded. The console prints the resolved text (rule names normalized, as above), and the JSON writes the raw `name` and `description` and the `resolvedName` and `resolvedDescription` in their original case. When a string resource cannot be resolved, the console prints the raw text followed by ` (string resource resolution failed: <code>)`, and the JSON has a null resolved value, a `nameResolution` or `descriptionResolution` diagnostic with the same code, and a store-level `ruleTextResolutionFailures` entry. The comparison and grouping keys, and `filterRankings.ruleName`, use the resolved text, or the raw text when the resolution failed, never the marker.
- Wording counts too. Console explanations, notes and headings must not claim more than the analysis computes, and they use the same terms as the JSON. For example, `inboundRuleAnalysis` uses `equivalent_to_public` in the JSON and "Equivalent to Public" on the console.
- Order a user sees must not depend on rule enumeration order, or on whether another command reordered the rules earlier in the run. Sort with `NormalizedString::AlphabeticalCompare`, and use the rule ID to break ties, in both outputs.

## Report structure

One versioned envelope, with an ordered `results` array, so commands that run together share one report:

```json
{
  "schemaVersion": "1.0",
  "tool": "FwDiagnose",
  "run": {
    "id": "{a generated GUID}",
    "startedAt": "2026-10-11T01:30:00.000Z",
    "finishedAt": "2026-10-11T01:30:04.000Z",
    "requestedCommands": ["analyze_rules"],
    "verbose": false,
    "status": "completed",
    "exitCode": 0
  },
  "results": [
    {
      "command": "analyze_rules",
      "status": "completed",
      "data": { "firewallProfiles": [], "stores": [] },
      "diagnostics": []
    }
  ],
  "diagnostics": []
}
```

- `run.status` describes execution, not whether the firewall configuration is healthy. `exitCode` is the process exit code, recorded separately.
- `requestedCommands` lists what the command line asked for; `results` lists only what actually produced a result. The report never claims that a requested command ran when it did not.
- The command tokens are `analyze_rules`, `clean_rules`, `list_app_packages`, `analyze_wfp`, `shields_up_change`, `wfp_events` and `tcpip_events`. Report commands and live event commands belong to separate families and cannot be mixed in one `-json` run. Event capture commands given more than once are deduplicated in first-seen order.
- Profile, store, section and inventory records each have their own `status` and `diagnostics`, separate from the findings.
- Key order is fixed per object kind (`c_jsonObjectKinds`, `ProfileJsonReportCore.cpp`); `ProfileJsonReportTests` fails when the writer emits a key its kind does not list.

### Schema version

`schemaVersion` is `"1.0"` (`ProfileJsonReportCore.cpp`, `InitializeProfileJsonReport`; the `const` in `schemas\fwdiagnose-report.schema.json`). It changes only for a breaking change to a released report shape, and then the schemas change with it; the next value would be `"1.1"`, decided by the user. `-json` has not been released, so keys added or removed so far kept `"1.0"`. `interrupted` is not a 1.0 status.

### Representation conventions

| Data | Representation |
|---|---|
| Property names | Stable `camelCase`; command and discriminator values use `snake_case` |
| GUIDs and SIDs | Canonical strings, never names substituted for identifiers |
| 64-bit identifiers (such as WFP filter IDs), LUIDs, 64-bit weights | Decimal strings, to avoid precision loss in JavaScript and other JSON tools |
| Counts, ports, indices, enum codes, and 16- or 32-bit values such as sublayer weights and callout IDs | JSON integers with schema-defined bounds |
| Boolean settings | JSON booleans where genuinely binary |
| Configurable policy settings | Named states such as `true`, `false`, `not_configured`, `unknown`, alongside the raw code |
| Enums | `{ "code": 6, "name": "tcp" }`; unknown values keep their code |
| Flags | Raw mask plus an array of decoded names; unknown bits are kept |
| Timestamps | UTC RFC 3339 with fractional seconds |
| Collections | Arrays, not objects keyed by display names |
| Missing information | `null`, plus an explicit availability or resolution state when the distinction matters. A failed derivation is `null`, never an empty string |

## Status

Statuses are `completed`, `partial` and `failed` at every level, plus `not_present`, `not_collected` and `skipped` where the schema allows them (stores, sections, observed states).

The rule at every level: `completed` when nothing failed; `partial` when something failed but some data was collected; `failed` when nothing was collected.

- An expected outcome is a finding, not a failure: a missing application file, an owner SID with no account (`ERROR_NONE_MAPPED`), a malformed SID string, a store that does not exist (`not_present`). `not_present` is not collected data.
- Findings never lower a status. Examples: an `info` `driverNameResolution`, a `referenced_callout_not_found` warning, a `local_profile_name_not_resolved` info diagnostic, a Shields Up readback that differs from the request.

### Sections and stores

- A section that writes an entry with a failed derivation (`nameResolution`, `descriptionResolution` or `packageIdFailures`, or an inbound `userResolution`) is `partial`. This is decided from the analysis structs, so summary and verbose output agree. `filterRankings` is never lowered.
- A section with its own failure keeps it: `applicationAnalysis` is `skipped` (reason `wow64_redirection`) in a 32-bit process on `ARM64` Windows, and `packageAnalysis` is `failed` when the installed packages could not be loaded.
- `cleanup` is `partial` when it was interrupted, when `failedCount` is greater than 0, or when a record has a failed derivation.
- Store rollup (`RollUpJsonStoreStatus`, `ProfileJsonReportInternal.h`): a `completed` store becomes `partial` when a section is `partial` or `failed`, or when `ruleTextResolutionFailures` or `propertyFailures` is not empty. The rollup never raises a status and never changes `failed`, `not_collected`, `not_present`, `skipped` or `partial`.
- Under `-clean-rules`, the stores opened read-only (`StoreAllowsOnlyReadAccess`, `RuleStatusAnalysis.cpp`: Group Policy, RSOP, static and configurable Windows Service Hardening, MDM) are not cleaned and their rule status is not analyzed. Such a store is `skipped` (reason `store_cannot_be_modified_locally`) only when its rules loaded and it has at least one rule; only a `skipped` store is listed in `cleanupSummary.skippedStores`. Otherwise it is written as for any store (`WriteFirewallRuleStatusJson`, `ProfileJsonReportRules.cpp`): a store whose load failed is `not_present` (file not found), `not_collected` (`E_PENDING`) or `failed` (`SetJsonStoreLoadFailure`, `ProfileJsonReportInternal.h`), and a store that loaded with no rules is `completed` with `ruleCount` `0`.
- A `skipped` store, and a store that loaded with no rules (written with `ruleCount`), have no `diagnostics`.

### Results

`JsonReport::Finish` (`ProfileJsonReportCore.cpp`) sets each result's status after the run. A result is complete (`IsJsonResultComplete`, `ProfileJsonReportInternal.h`) when it has no result diagnostic, every firewall profile is `completed`, every store is `completed`, `not_present` or `skipped` with no `partial` or `failed` section and no `error` diagnostic, every reported app-package and AppContainer inventory is `completed`, and, for `analyze_wfp` and `shields_up_change`, the `collection` or `change` is written and `completed`.

- Rule commands (`analyze_rules`, `clean_rules`): `failed` when nothing was collected (no firewall profile, and no store `completed` or `partial`); otherwise `completed` when complete, else `partial`.
- The other three commands: a result a writer marked `failed` stays `failed`. Otherwise it is `failed` when it collected no data, `completed` when complete, and `partial` otherwise. Collected data (`JsonResultCollectedData`):

| Command | Collected data when |
|---|---|
| `list_app_packages` | `data.inventory` or `data.appContainers` is written and not `failed` |
| `analyze_wfp` | `data.collection` is written and not `failed` |
| `shields_up_change` | `data.change` is written and not `failed`, or a firewall profile was read back |

- `shields_up_change` is `failed` when no set succeeded, even though a readback exists: the command's purpose is the change.
- `analyze_wfp` is `failed` when `collection` is `failed`, and when the firewall-policy access check fails (`firewall_admin_access_denied`, with no `collection` or `summary`).
- The package and Shields Up results are created when their first record is written. A run interrupted before that has no result for the command.

### Run

For every command:

- `completed`: the run was not stopped early, the exit code is 0, there is no run diagnostic, and every result is `completed`.
- `partial`: any other run in which at least one result collected data (a result a writer failed counts its collected data, such as a Shields Up readback).
- `failed`: no result collected data, including a run stopped before any command produced data. Such a run has one `run_interrupted` diagnostic and may have no results.

## Diagnostics

```json
{
  "severity": "warning",
  "code": "referenced_callout_not_found",
  "message": "A filter references a callout not found in the collected inventory.",
  "operation": "resolve_callout",
  "subject": { "filterId": "12345", "filterKey": "{...}", "filterName": "...", "calloutKey": "{...}", "enabled": true },
  "error": null
}
```

- `severity` is `info`, `warning` or `error`; each code has a fixed severity, except `app_container_sid_not_derived` (below).
- `error` is the failing code, formatted as base-16 with a `0x` prefix, or `null` (or absent) when no call failed. Win32 (`DWORD`) codes are converted with `HRESULT_FROM_WIN32`; `NTSTATUS` codes are left unconverted. Every error from `Fwpm*` and `Fwps*` functions is converted the same way, because those APIs return both kinds and `HRESULT_FROM_WIN32` leaves an `HRESULT` unchanged.
- The codes, and the `operation` values allowed for each, are the `diagnosticCode` enum and the `diagnostic` branches in `schemas\common.schema.json`.

### `operation`

`operation` names the API that failed, as called, and the console prints `<operation> failed (0x........)` from the same recorded string:

- Win32 and other C APIs by their literal name, with the `W` and version suffixes: `FwpmFilterEnum0`, `FwpmEngineOpen0`, `ConvertStringSidToSidW`, `LookupAccountSidW`, `FindFirstFileExW`, `ExpandEnvironmentStringsW`, `DeriveAppContainerSidFromAppContainerName`, `ConvertSidToStringSidW`, `StartTraceW`, `RegOpenKeyExW`.
- `FirewallAPI.dll` exports as exported: `FWOpenPolicyStore`, `FWEnumFirewallRules`, `FWDeleteFirewallRule`, `NetworkIsolationEnumAppContainers`.
- COM and WinRT methods as `Interface::Method`, such as `INetFwPolicy2::get_BlockAllInboundTraffic`, `IWbemClassObject::Get`, `IPackageManager::FindPackages`. Object creation is `CoCreateInstance(Class)` or `RoActivateInstance(Class)`, such as `CoCreateInstance(NetFwPolicy2)`.
- When no single API failed (for example `std::bad_alloc`, or a check made by the tool), the snake_case name of the step that was running, such as `open_wfp_engine`, `load_app_packages`, `load_app_containers`, `derive_app_container_sid`, `resolve_callout` or `parse_string_resource_reference`. There is no separate `step` field.
- An exception that stops the run is `run_interrupted` (`error`, `subject.property` `run`), with `operation` the command step that was running, such as `analyze_rules` or `load_configuration`.
- A store whose analysis stopped is `store_analysis_interrupted`, with the running step, such as `check_rule_targets`, `check_duplicates`, `delete_duplicates` or `check_inbound_profiles`.
- A cleanup record has `operation` `FWDeleteFirewallRule` when its deletion failed, and `null` otherwise.

## Shared definitions

### Firewall profile

Collected once by `ProcessFirewallPolicy()` (`FirewallRules.cpp`) and written from the same records the console prints. Fields: `profile`, `policyStore`, `enabled`, `blockAllInboundTraffic`, `defaultInboundAction`, `defaultOutboundAction`, `allowInboundRules`, `allowLocalFirewallRules`, `allowUserApps`, `allowUserPorts`, `allowUnicastResponseToMulticast`, `disabledInterfaceAliases`. "Not configured", `false` and "could not be read" stay distinct: a failed read is `null` with a `policy_property_read_failed` diagnostic, and an unrecognized value keeps its code with an `unknown_policy_value` warning. `blockAllInboundTraffic` is an object with `friendlyName: "Shields-Up"` and a boolean `value`.

### Rule entries

Every rule entry, in every command and projection (rule-status details, application, package and SID-owner findings, duplicate sets, inbound rule lists and matched Public rules, and `-clean-rules` actions and kept rules), has `ruleId` and:

- `name` and `description`: the text stored in the rule, or `null` when the rule has none.
- `resolvedName` and `resolvedDescription`: the text in its original case, with an indirect string (`@<path>,<id>`) replaced by its string resource. Plain text and AppX `@{...}` resource names are not resolved, so they equal the raw text. `null` when the raw text is `null` or the resolution failed.
- `nameResolution` and `descriptionResolution`, only when the resolution failed: `{ "status": "failed", "diagnostic": {...} }`, a `warning` with `subject.property` `name` or `description` and one of these codes, the first failure in this order:
  - `string_resource_invalid_reference` (`parse_string_resource_reference`): no comma, an empty path or ID, or an ID that is not an optional `-` followed by ASCII digits up to 65535. Checked before anything is loaded; no `error`.
  - `string_resource_path_expansion_failed` (`ExpandEnvironmentStringsW`).
  - `string_resource_dll_load_failed` (`LoadLibraryExW`).
  - `string_resource_not_found` (`LoadStringW` returned 0).
- The rule's package identity: `packageId`, `packageIdSource` and `packageFamilyName`.

Version-dependent fields respect both the negotiated API version and the rule's schema version. The exported spelling is the original display string, not the `NormalizedString` comparison form.

### Failed derivations

A value the tool could not derive is `null`, and the raw value it started from is kept, with the operation and error beside it:

- Package ID: `packageId: null` and `packageIdFailures` `{ "status": "failed", "diagnostic": {...} }`, code `package_id_not_derived`, `operation` `DeriveAppContainerSidFromAppContainerName` or `ConvertSidToStringSidW`.
- Inbound rule owner: `localUserOwnerSid` holds the raw text; after an operational lookup failure the entry also has `userResolution`, code `local_user_owner_not_resolved`, `operation` `ConvertStringSidToSidW` or `LookupAccountSidW`.
- Each analyzed store has `ruleTextResolutionFailures`, with and without `-verbose`: one `{ ruleId, field, raw, diagnostic }` per failed name or description, sorted by rule ID.
- Each analyzed store has `propertyFailures`, with and without `-verbose`: one `{ ruleId, property, raw, diagnostic }` per rule and failed property (`packageId`, or `localUserOwner` after an operational owner-lookup failure), sorted by rule name, then rule ID. It is written only for facts not already listed in `uncheckedSidRules`, and it keeps failures in rules that no written section lists.

### Operational lookup errors

A rule's application file and local user owner are checked by lookups that can fail for two reasons. An expected absence (`ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_INVALID_DRIVE` or `ERROR_INVALID_NAME` for a file; `ERROR_INVALID_SID` or `ERROR_INVALID_PARAMETER` when parsing an owner SID, `ERROR_NONE_MAPPED` when looking it up) is a finding: the file is missing, or the owner is unresolved. Any other error is operational (`GetFileLookupFailureKind`, `GetUserOwnerLookupFailureKind`, `NormalizedFirewallRule.cpp`): the rule was not checked, and it is never offered for deletion.

- Applications: the rule is listed in `uncheckedApplicationRules`, with `reason` `file_lookup_failed` (`operation` `FindFirstFileExW`) or `environment_expansion_failed` (`operation` `ExpandEnvironmentStringsW`) and `error`.
- Owners: the rule is listed in `uncheckedSidRules`, always written with its count, each entry with `operation` and `error` and no `reason`.
- In a 32-bit process on `ARM64` Windows the application check is skipped (`skipped`, `wow64_redirection`), and the unchecked keys are still written; on `x64` Windows a 32-bit process checks native 64-bit paths directly.

## Commands

### `analyze_rules`

`data` has `firewallProfiles` and `stores`. Each of the ten configured stores (Local, Group Policy, RSOP, static and configurable service hardening, static and dynamic interface isolation, application isolation, MDM and tenant restrictions) has its identity, negotiated API version and status, and, when its rules were read and the store has at least one rule, these sections (in store key order). Empty stores (`ruleCount: 0`), `not_present` stores, and stores skipped as read-only under `-clean-rules` have none of these sections. Under `-verbose` each section adds its finding records and rule entries.

| Section | Contents |
|---|---|
| `ruleDetails` | Total and error rule counts, and the nonzero partially ignored, ignored, parsing, semantic, runtime and unknown status categories |
| `applicationAnalysis` | Application-targeted rules, rules whose executable is missing, rules using per-user or service-profile variables, and `uncheckedApplicationRules` |
| `packageAnalysis` | Package-SID and package-family-name references not matching an installed `PackageManager` package or a registered AppContainer, `missingPackageFamilyNameShapeRuleCount` (how many flagged package-family-name rules have the MSIX `<Name>_<PublisherId>` shape that `-clean-rules` can consider for confirmation), and `matchedAppContainerRuleCount` / verbose-only `matchedAppContainerRules` (distinct rules whose unmatched references resolved to a registered AppContainer from `NetworkIsolationEnumAppContainers`). AppContainer matching is evaluated per reference (`wszPackageId` and `wszPackageFamilyName`): matched references on the same rule are coalesced into one `matchedAppContainerRules` entry, any matched reference prevents `-clean-rules` from offering the rule, and an unmatched sibling reference on that rule stays in `missingPackageIdRules` / `missingPackageFamilyNameRules` (`missingPackageRules`). When `NetworkIsolationEnumAppContainers` failed while `PackageManager` succeeded, `packageAnalysis.status` is `partial` with an `error` `app_container_enumeration_failed` diagnostic (`subject.property: "packageAnalysis"`). |
| `packageReferenceAnalysis` | Exclusive classification of how rules reference packages (`status: "completed"` and three `categories` in order: `package_family_name`, `package_id_without_family_name`, `package_like_name`), each with `count` and verbose-only `ruleIds` sorted by classification name then rule ID. Still written when installed-package loading fails |
| `userAnalysis` | Target counts across all rules in the store (`status: "completed"`): `ruleCount`, the four exclusive target counts (`applicationRuleCount`, `systemRuleCount`, `serviceRuleCount`, `noApplicationOrServiceRuleCount`, summing to `ruleCount`), and `localUserRuleCount` (rules with a non-empty `wszLocalUserAuthorizationList`, distinct from `wszLocalUserOwner` in `userOwnerAnalysis`) |
| `userOwnerAnalysis` | SID-owner counts, unresolved owners, missing local profiles and `uncheckedSidRules`. Every `ProfileList` key is a local profile; a profile whose name does not resolve adds a `local_profile_name_not_resolved` `info` diagnostic, one per profile in registry order, and `localProfileCheck` stays `completed` |
| `filterRankings` | Top rule names by WFP filter count and filter-condition count: 3, or 10 with `-verbose` (`limit`) (`analyze_rules` only) |
| `duplicateAnalysis` | The number of duplicate sets and of rules in those sets |
| `inboundRuleAnalysis` | Inbound Allow and Allow-bypass exposure by profile: `status`, `comparisonPolicy`, `totalRuleCount`, `excludedDeletedRuleCount`, and four `groups` in console order (`private_only`, `includes_domain`, `includes_public`, `equivalent_to_public`) |

- Duplicate membership is not the same as redundant copies: the total counts every member of each set.
- Rule-to-filter correlation is by name, not a unique identifier: `correlationMethod` is `rule_name`, with the number of rules sharing that name.
- An installed package whose app-container SID could not be derived from its family name is `app_container_sid_not_derived` (`error`, makes the section `partial`). Full-name failures are not reported here (rules match the family-name SID); `-list-app-packages` reports them.
- `packageReferenceAnalysis` uses the resolved rule name (or raw name when resolution failed) to test `package_like_name` (starts with `@`); "package-like" does not prove package ownership. Its `ruleIds` are ordered by `NormalizedString::AlphabeticalCompare` on the classification name, then rule ID, matching console `-verbose` order.
- Each `inboundRuleAnalysis` group has total, enabled, disabled, allow and allow-bypass counts (there is no block count: only inbound Allow and Allow-bypass rules are analyzed), and counts of rules targeting applications, System, services, neither, and individual users. `equivalent_to_public` adds `onlyMatchesIgnoredLocalSubnetCount` (rules equivalent only because the Local Subnet keyword was ignored). Under `-verbose`, each group adds `ruleLists` grouped by target; each rule entry has `ruleId`, `name`, package identity, `enabled`, `action`, `targetsLocalUser` and `contents` (plus `localUserOwnerSid` and optional `userResolution` when owned, and `matchedPublicRules` for `equivalent_to_public`). `inboundRuleAnalysis.status` is `partial` when any examined rule has a failed derivation, and `completed` otherwise. The classification is an analysis, not a rewrite of profiles; equivalence ignores profiles, enabled state, and (for Private-only rules) Local Subnet.

### `clean_rules`

The same `data` as `analyze_rules` except `filterRankings`, plus a `cleanup` section per cleaned store and a `cleanupSummary` (`cleanedStoreCount`, `counts`, `skippedStores` with reason `store_cannot_be_modified_locally`). Read-only stores with rules are skipped before any analysis (so they have no `packageReferenceAnalysis`, `userAnalysis`, `inboundRuleAnalysis`, or other store sections). In cleaned stores, `inboundRuleAnalysis` runs after duplicate deletion and leaves out rules deleted earlier in the same store (`excludedDeletedRuleCount`).

- `cleanup` has `status`, `counts` (`candidateRuleCount`, `attemptedCount`, `succeededCount`, `failedCount`, `declinedCount`, `skippedCount`), optional `remainingDuplicateSetCount` and `remainingDuplicateRuleCount` (present together when duplicate sets existed before cleanup and `DeleteDuplicateRules` completed, computed from the in-memory rules excluding deleted rules), `actions` in the order they were proposed, and `diagnostics`.
- An action is `delete_rule` (reason `missing_application`, `missing_package_family_name`, `unresolved_user_owner` or `missing_local_profile`) or `delete_duplicates` (reason `duplicate`, with the `keepChoice`, the `keptRule` and the outcome of each rule). Each records the user's `decision`, its `approvalSource`, and the `outcome`. A `missing_package_family_name` action carries the rule's package identity (`packageFamilyName`) without `application` or `localUserOwnerSid`; a rule approved for deletion that fails the pre-deletion re-check stays `outcome: "not_attempted"` and is also counted in `missing_package_not_confirmed`.
- When flagged package-family-name rules are withheld from deletion (non-MSIX AppContainer name, failed package load, unresolved AppContainer coverage, or failed/installed targeted re-check), `cleanup.diagnostics` includes an `info` `missing_package_not_confirmed` diagnostic (`operation: "delete_missing_package_rules"`, `subject: { property: "cleanup", ruleCount, coverage }`, plus `ruleIds` under `-verbose` only, and optional `error` when the coverage probe returned a failing `HRESULT`). An `info` diagnostic does not lower `cleanup.status`. `GetAppContainerCoverage` returns `Complete` on native `AMD64` builds (after VM fixture `F-AC` proved logged-off user enumeration on `x64`) and remains `Unresolved` (report-only: flagged package-family-name rules are withheld with `missing_package_not_confirmed` and not offered for deletion) on `ARM64` (including emulated `x64`) until probed there. In 32-bit WOW64 processes, `-clean-rules` (with or without `-json`) is rejected with `ERROR_NOT_SUPPORTED` (`50`) before any output file is created, so `GetAppContainerCoverage` is not reached on WOW64 in production and `x86` `F-AC` probing is not needed.
- Findings observed before an action stay separate from the action's outcome. A successful deletion is not a fresh post-cleanup inventory: the tool does not enumerate again.
- `keepChoice.choiceRuleIds` matches `choices` in order and length, with `null` where a rule ID is missing.

### `list_app_packages`

`data` holds two sibling inventories, both always written without `-verbose`:

- `data.inventory` (`PackageManager`): `status` (`completed`, `partial`, or `failed`), `packageCount`, `packages` and `diagnostics`.
  - Each package has `name`, `version` (`major`, `minor`, `build`, `revision`), `architecture`, `resourceId`, `publisher`, `publisherId`, `fullName`, `fullNameSid`, `familyName` and `familyNameSid`.
  - Rows are sorted by family name (`NormalizedString::AlphabeticalCompare`), then full name, version, architecture and publisher ID, in both outputs. This replaces PackageManager enumeration order for this command only; the shared snapshot keeps collection order.
  - `completed` with `packages: []` when nothing is installed. Enumeration that fails before any package is `failed`; after at least one package, `partial` with the collected rows. Enumeration failure is `app_package_enumeration_failed`.
  - A SID that could not be derived is `null` with `app_container_sid_not_derived`, distinguished by `subject.packageFullName` or `subject.packageFamilyName`. A family-name failure is `error` and makes the inventory `partial`; a full-name failure is `info` and does not lower the status.
- `data.appContainers` (`NetworkIsolationEnumAppContainers` with `NETISO_FLAG_FORCE_COMPUTE_BINARIES`): `status` (`completed` or `failed`), `appContainerCount`, `appContainers` and `diagnostics`.
  - Each entry has `appContainerName`, `appContainerSid`, `userSid` (`string | null`), `kind` (`"packaged"` or `"non_packaged"`), `packageFullName` (`string | null`), `registeredWithPackageManager` (`"registered"`, `"not_registered"`, or `"unknown"` when `PackageManager` did not complete), `displayName` (`string | null`), `description` (`string | null`), `workingDirectory` (`string | null`), `binaries` (`string[]`), and `capabilities` (`{ sid, attributes }[]`).
  - Rows are sorted deterministically across every serialized field (`appContainerName` via `NormalizedString::AlphabeticalCompare`, then `appContainerSid`, `userSid`, `packageFullName`, `registeredWithPackageManager`, `displayName`, `description`, `workingDirectory`, `binaries`, `capabilities`).
  - Enumeration failure records an `error` `app_container_enumeration_failed` diagnostic (`subject.property: "installedAppContainers"`).
- The `list_app_packages` result status is `failed` only when both `inventory` and `appContainers` failed (or the run was interrupted before writing `data`); `partial` when `inventory` is `partial` or one inventory failed while the other succeeded; and `completed` when both inventories are `completed`.

### `analyze_wfp`

Written from the `WfpAnalysisResult` that `AnalyzeWfp` (`WfpAnalysis.*`) builds from copies of the loaded WFP objects.

- `collection`: `status` and `diagnostics`: one `error` per WFP object type whose load failed, in the order callouts, sublayers, providers, filters, then one `warning` per filter that references a callout not in the collected inventory, in filter-ID order.
  - Load errors are `wfp_access_denied` (access denied opening the engine or creating the enumeration handle), `wfp_callout_driver_names_unavailable` (every callout was collected but the driver-name rundown failed) or `wfp_object_enumeration_failed`. `subject` is `{ objectType, inventory }`, where `inventory` is `unavailable` (nothing of that type collected) or `incomplete`.
  - Unresolved references are `referenced_callout_not_found`, or `referenced_callout_not_collected` when the callout inventory is incomplete, so the callout may exist. The console prints the same `** WARNING` line for both.
  - `failed` when no WFP inventory was collected (every object type failed when opening the engine or creating its enumeration handle, for any reason); otherwise `partial` when any load failed; otherwise `completed`. When not `completed`, counts and lists are lower bounds.
- `summary`: the 13 counts the console prints (`calloutCount`, `thirdPartyCalloutCount`, `sublayerCount`, `thirdPartySublayerCount`, `providerCount`, `thirdPartyProviderCount`, `filterCount`, `disabledFilterCount`, `persistentFilterCount`, `enabledCalloutFilterCount`, `thirdPartyEnabledCalloutFilterCount`, `disabledCalloutFilterCount`, `thirdPartyDisabledCalloutFilterCount`), then `thirdPartyCallouts`, `thirdPartyCalloutDrivers`, `thirdPartySublayers` (`sublayerKey`, `displayName`, `weight`), `thirdPartyProviders` (`providerKey`, `displayName`, `serviceName`), and `filters`: every filter that invokes a third-party callout (`filterId`, `filterKey`, `name`, `layerKey`, `layerName`, `sublayerKey`, `sublayerName`, `calloutKey`, `enabled`; `sublayerName` is `null` when no collected sublayer has that key).
- `thirdPartyCalloutDrivers` groups third-party callouts by driver name (case-insensitive `NormalizedString` equality; display spelling from the group's lowest callout ID). Each entry has `driverName` (string or `null` when hidden), `displayName` (the SCM service display name, with `@file,-id` resource strings resolved, or `null`), `displayNameResolution` (present only when `driverName` is non-null and `displayName` is `null`: `"unavailable"` with `info` diagnostic `wfp_callout_driver_display_name_unavailable`, `operation` `OpenSCManagerW`, `OpenServiceW`, `QueryServiceConfigW`, or `resolve_display_name`, subject `{ driverName }`, and error object), `driverImagePath` (normalized absolute `X:\` path from SCM `lpBinaryPathName` or the loaded-driver list, or `null`; never invented and never existence-checked), `driverImagePathSource` (`"service_config"` or `"loaded_driver_list"`, present only when `driverImagePath` is non-null), `driverImagePathResolution` (present only when `driverName` is non-null and `driverImagePath` is `null`: `"unavailable"` with `info` diagnostic `wfp_callout_driver_image_path_unavailable`, `operation` `QueryServiceConfigW`, `EnumDeviceDrivers`, or `normalize_image_path`, subject `{ driverName }`, and error object), `calloutIds` (distinct callout IDs, ascending), and `calloutNames` (distinct callout console names, with empty names shown as `(no name)`). When `driverName` is `null` (the hidden group), no lookup is performed: `displayName` and `driverImagePath` are `null`, and `displayNameResolution`, `driverImagePathSource`, and `driverImagePathResolution` are absent. Neither `info` diagnostic lowers any status.
- With `-verbose` only: `callouts` (every callout), `sublayers` (adding `description`, `symbolicName`, `toolClassification` and three filter counts), `providers` (adding `symbolicName`, `toolClassification` and three filter counts) and `filtersWithoutProviderCount`. The console's per-callout, per-sublayer and per-provider count sections are these entries' counts, not separate arrays.
- A callout entry has `calloutKey`, `calloutId`, `name`, `driverName`, `driverImagePath`, `layerKey`, `layerName`, `toolClassification`, `enabledFilterCount` and `disabledFilterCount`; the verbose `callouts` entries also have `symbolicName` (`null` when none). `name` is `""` for a null or empty name and the literal name otherwise; the console prints `(no name)` for both. A missing driver name is `null` with `driverNameResolution` (`unavailable`, `info` diagnostic `wfp_callout_driver_name_unavailable`); the console prints `(hidden)`. `driverImagePath` is the driver's normalized absolute image path when resolved, or `null`.
- `displayName` is the raw string, `""` when empty (the console prints `(no display name)`); `serviceName` is `null` when empty.
- `toolClassification` is `third_party` or `built_in`: the tool's classification, not a verified publisher. A callout is built in when its key is in the built-in table or is a firewall-plumber key (`IsBuiltInCalloutKey`), decided per callout, so it holds even when enumeration stopped early.
- Order: callouts by enabled filter count descending, then key text; `thirdPartyCalloutDrivers` alphabetically by `driverName` (`NormalizedString::AlphabeticalCompare`) with the hidden (`null`) group last, `calloutIds` ascending, and `calloutNames` by `NormalizedString::AlphabeticalCompare` then raw ordinal; sublayers by weight descending, then key; providers built-in first, then display name, then key; filters by filter ID, then key.
- Filter conditions are not exported. `FilterDetails::filterConditions` is a shallow copy that is invalid after enumeration, so an export would need owning records made while the native data is valid.

### `shields_up_change`

`data` has `firewallProfiles` (read back after the sets, unchanged) and `change`, and no `stores`.

- `change`: `status`, `setting` (`blockAllInboundTraffic`), `friendlyName` (`Shields-Up`), `requestedState`, `targetProfiles` (lowercase, in order) and `profiles`: per target, `profile`, `setOutcome` (`status`, `operation`, `error`), `observedState`, `observedStateStatus` (`observed`, `unavailable` or `not_collected`) and `observedMatchesRequest`.
- `observedState` is `null` unless observed; a failed readback is unknown, never `false`. `observedMatchesRequest` is `true` or `false` when observed and `null` otherwise; it does not affect any status.
- `change.status`: `failed` when no set succeeded, `completed` when every set succeeded and every target was observed, otherwise `partial`.
- When the policy object cannot be created, every target's `setOutcome` is `failed` with `CoCreateInstance(NetFwPolicy2)` and its error, and the profiles are still read back.
- When the whole readback fails, the result is `failed` with `firewall_profile_collection_failed`; `change` is still written.

### `wfp_events`

Captures WFP NetEvents (`FWPM_NET_EVENT5`) from `FwpmNetEventSubscribe4` via `WfpEventSubscription`, `EventSink`, and `ProfileJsonReportEvents.cpp`. Both `-json` and `-jsonl` share the same per-event schema (`schemas\wfp-events.schema.json#/$defs/event`).

- `data` (in `-json`) has `capture` (`common.schema.json#/$defs/eventCaptureMetadata`: `startedAt`, `finishedAt`, `stopReason`, `eventCount`, `droppedCount`, `etwLostCount`, `diagnosticCount`, `abandonedOnCloseCount`, `contextCollectedAt`) and `events`.
- Each event has:
  - `sequence` (1-based recording sequence number), `eventType` (discriminated `snake_case` variant name), `rawEventType` (`uint32`), `timestamp` (UTC ISO-8601 milliseconds or `null` with an `event_timestamp_invalid` warning diagnostic).
  - `header`: `flags`, `ipVersion` (`none`, `v4`, `v6`, `unknown`), `addressFamily` (`inet`, `inet6`, `ether`, `unknown`), `ipProtocol`, `ipProtocolNumber`, `localAddress`, `remoteAddress`, `localPort`, `remotePort`, `scopeId`, `appId`, `userId` (`{ sid, accountName, domain }` or `null`, emitting `wfp_event_user_not_resolved` when SID conversion or `LookupAccountSidW` fails), `packageSid`, `enterpriseId`, `policyFlags` (`uint64String` or `null`), `effectiveName`, and `localInterface` (interface annotation from the startup snapshot, or `null`). Header presence flags (`FWPM_NET_EVENT_FLAG_*`) determine which optional fields are populated vs `null`.
  - `details`: closed variant object keyed by `eventType` (`ike_mm_failure`, `ike_qm_failure`, `ike_em_failure`, `classify_drop`, `ipsec_kernel_drop`, `ipsec_dosp_drop`, `classify_allow`, `capability_drop`, `capability_allow`, `classify_drop_mac`, `lpm_packet_arrival`, `unknown`).
  - `classifyDropContext`: `null` for non-drop events, or `{ filterId, filterName, filterDescription, invokesCallout, calloutKey, calloutText, layerKey, layerName, sublayerKey, sublayerText, contextCollectedAt }` for `classify_drop`, with `wfp_event_filter_not_found` / `wfp_event_sublayer_not_found` warnings when startup snapshot lookups fail.
  - `diagnostics`: per-event diagnostics array.

| Event type | `details` payload |
|---|---|
| `ike_mm_failure` | `failureErrorCode`, `failureErrorHex`, `failurePoint`, `flags`, `keyingModuleType`, `mmState`, `saRole`, `mmAuthMethod`, `endCertHash`, `mmId`, `mmFilterId`, `localPrincipalNameForAuth`, `remotePrincipalNameForAuth`, `localPrincipalGroupSids`, `remotePrincipalGroupSids`, `providerContextKey` |
| `ike_qm_failure` | `failureErrorCode`, `failureErrorHex`, `failurePoint`, `keyingModuleType`, `qmState`, `saRole`, `saTrafficType`, `qmFilterId`, `mmSaLuid`, `mmProviderContextKey` |
| `ike_em_failure` | `failureErrorCode`, `failureErrorHex`, `failurePoint`, `flags`, `emState`, `saRole`, `emAuthMethod`, `endCertHash`, `mmId`, `qmFilterId`, `localPrincipalNameForAuth`, `remotePrincipalNameForAuth`, `localPrincipalGroupSids`, `remotePrincipalGroupSids`, `saTrafficType` |
| `classify_drop` | `filterId`, `layerId`, `reauthReason`, `reauthReasonName`, `originalProfile`, `originalProfileName`, `currentProfile`, `currentProfileName`, `direction`, `isLoopback`, `vSwitchId`, `vSwitchSourcePort`, `vSwitchDestinationPort` |
| `classify_allow` | Same classification fields as `classify_drop`, without virtual-switch fields |
| `ipsec_kernel_drop` | `failureStatus`, `failureStatusHex`, `direction`, `spi`, `filterId`, `layerId` |
| `ipsec_dosp_drop` | `ipVersion`, `publicHostAddress`, `internalHostAddress`, `failureStatus`, `failureStatusHex`, `direction` |
| `capability_drop` / `capability_allow` | `networkCapabilityId`, `networkCapabilityName`, `filterId`, `isLoopback` |
| `classify_drop_mac` | `localMacAddress`, `remoteMacAddress`, `mediaType`, `ifType`, `etherType`, `ndisPortNumber`, `reserved`, `vlanTag`, `ifLuid`, plus classification and virtual-switch fields |
| `lpm_packet_arrival` | `spi` |
| `unknown` | `rawType`, `unsupportedPayload` |

- `reauthReasonName` decodes the `FWP_CONDITION_REAUTHORIZE_REASON_*` bitmask (`reauthReason`): `0` maps to `"none"`; single bits map to `policy_change` (`0x1`), `new_arrival_interface` (`0x2`), `new_nexthop_interface` (`0x4`), `profile_crossing` (`0x8`), `classify_completion` (`0x10`), `ipsec_properties_changed` (`0x20`), `mid_stream_inspection` (`0x40`), `socket_property_changed` (`0x80`), `new_inbound_mcast_bcast_packet` (`0x100`), `edp_policy_changed` (`0x200`), `proxy_handle_changed` (`0x4000`), and `check_offload` (`0x10000`); multiple set bits are joined with `" | "` in ascending bit order (for example `"policy_change | profile_crossing"`), with any unknown residual bits appended as `"0x<8-digit-hex>"`.

### `tcpip_events`

Captures `Microsoft-Windows-TCPIP` ETW events via `TcpipEventSubscription`, `EventSink`, and `ProfileJsonReportEvents.cpp`. Both `-json` and `-jsonl` share `schemas\tcpip-events.schema.json#/$defs/event`.

- `data` (in `-json`) has `capture` (`eventCaptureMetadata`, including `etwLostCount` queried via `ControlTraceW` on stop) and `events`.
- Each event has `sequence` (1-based), `eventKind` (`transport_drop`, `network_drop`, `framing_drop`, `security_event`, `unknown`), `providerGuid`, `eventId`, `eventVersion`, `timestamp` (UTC ISO-8601 milliseconds or `null`), `clockType` (`qpc`, `system_time`, `unknown`), `processId`, `threadId`, `fields`, and `diagnostics`.
- Every field in `fields` is a typed field object carrying `state` (`present`, `not_set`, `read_failed`, `parse_failed`) and `raw` (`string | null`), plus `code` + `name` (coded fields), `value` (text fields), or `value` as `uint64String | null` (security counter fields). Property read, parse, and optional not-set states emit `etw_property_read_failed`, `etw_property_parse_failed`, and `etw_property_not_set` diagnostics respectively.
- Existing noise filtering ([COMMAND-LINE.md](COMMAND-LINE.md#wfp)) applies identically to console, `-json`, and `-jsonl`. The subscription stays scoped to drop IDs 1214, 1215, and 1478 while preserving payload definitions for security event IDs 1025, 1055-1058, and 1063.

### Live event JSON and JSON Lines lifecycle

- **Shared capture pipeline (`-wfp-events` and `-tcpip-events`)**: When both commands are passed, both subscriptions run concurrently through one `RunEventCapture` coordinator and bounded `EventSink` queue. Queue drops emit `events_dropped`; ETW buffer loss emits `etw_events_lost`.
- **`-jsonl <path>`**: Streams compact, single-line UTF-8 JSON records (`\n`-terminated, flushed after each line, opened with `FILE_SHARE_READ` so tailers can read live). Every line conforms to `schemas\fwdiagnose-events-line.schema.json` with `schemaVersion: "1.0"` and 1-based `sequence` (`1, 2, 3, ...`):
  - `capture_started`: `schemaVersion`, `recordType`, `sequence`, `timestamp`, `tool`, `runId`, `requestedCommands`, `verbose`, `contextCollectedAt`.
  - `event`: `schemaVersion`, `recordType`, `sequence`, `timestamp`, `source` (`wfp_events` or `tcpip_events`), `event`.
  - `diagnostic`: `schemaVersion`, `recordType`, `sequence`, `timestamp`, `source` (`wfp_events`, `tcpip_events`, or `capture`), `diagnostic`.
  - `capture_finished`: `schemaVersion`, `recordType`, `sequence`, `timestamp`, `status` (`completed`, `partial`, `failed`), `stopReason`, `exitCode`, `eventCount`, `droppedCount`, `etwLostCount`, `diagnosticCount`, `abandonedOnCloseCount`.
  - Complete flushed lines survive abrupt termination; a missing `capture_finished` record signals an incomplete capture.
- **`-json <path>` (complete-or-untouched spool-and-assemble)**:
  1. Validates target writability without truncating `<path>`.
  2. Atomically creates `<path>.spool.jsonl` (`CREATE_NEW`, refusing to overwrite an existing spool file from an earlier interrupted run).
  3. Streams valid JSONL records to `<path>.spool.jsonl` during capture.
  4. On clean stop, streams a pretty-printed standard report in O(1) memory per event into `<path>.<runId>.tmp`, flushes with `FlushFileBuffers`, atomically replaces `<path>` via `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, and deletes `<path>.spool.jsonl`.
  5. On startup privilege or subscription failure (`!HasFirewallAdminAccess()` or subscribe failure), records the diagnostic (`firewall_admin_access_denied` or `event_capture_callback_failed`) and assembles a valid `failed` report with no orphan spool.
  6. On urgent console close (`CTRL_CLOSE_EVENT` / `CTRL_LOGOFF_EVENT` / `CTRL_SHUTDOWN_EVENT`), write failure, corrupt spool, or rename failure, `<path>` is left untouched, any `.tmp` file is deleted, `<path>.spool.jsonl` is preserved, and its path is printed for recovery.
- **Validation & end-to-end coverage**: Live event JSON and JSONL output validate against `schemas\fwdiagnose-report.schema.json`, `schemas\wfp-events.schema.json`, `schemas\tcpip-events.schema.json`, and `schemas\fwdiagnose-events-line.schema.json`, keeping `schemaVersion: "1.0"` ([Schema version](#schema-version)) and agreeing with console output ([Console and JSON agreement](#console-and-json-agreement)). Live VM validation is tracked in [TESTING-PLAN.md](TESTING-PLAN.md#phase-5---end-to-end-command-and-output-validation-dedicated-test-vm).
