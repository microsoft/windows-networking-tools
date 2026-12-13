# Batch C design: the other four commands

Applies to `-list-app-packages`, `-analyze-app-package-rules`, `-analyze-wfp` and the Shields Up change
(`-enable-shields-up*`, `-disable-shields-up*`), in the JSON report written with `-json`.

Citations are `file:line` against the working tree after the R8 split (`ProfileJsonReportInternal.h`,
`ProfileJsonReportCore.cpp`, `ProfileJsonReportRules.cpp`, `ProfileJsonReportWfp.cpp`,
`ProfileJsonReportShieldsUp.cpp`). Tags: **[F]** fact read from the code, **[I]** inference, **[R]** recommendation.

Contents: 1 status rule, 2 failed entries and sections, 3 always-empty keys, 4 empty callout name,
5 `observedMatchesRequest`, 6 conflicting Shields Up options (decided: option (c), not yet implemented), 7 schemas and coverage,
8 console, 9 file layout, 10 worked examples, 11 impact, 12 implementation split, 13 decision log.

## 1. Status rule

The rule at every level: `completed` when nothing failed; `partial` when something failed but some data was
collected; `failed` when nothing was collected. The rule commands already follow it
(`JsonReport::Finish`, `ProfileJsonReportCore.cpp` ~620-690). Batch C applies it to the other four commands and lifts
the run-level restriction.

### 1.1 Per command

**[F]** The four commands use `ResultStatusRule::Recorded` (`ProfileJsonReportInternal.h:183-255`): a result is
`failed` only when a writer called `FailResult`; otherwise `completed` when `IsJsonResultComplete`
(`ProfileJsonReportInternal.h` ~1233-1315) says so, else `partial`.

| Command | Today | Proposed | Why |
| --- | --- | --- | --- |
| `list_app_packages` | Result `failed` when the inventory is `Failed` (`ProfileJsonReportRules.cpp:514`); `partial` when the inventory is `Partial`; else `completed`. The inventory is `Failed` only when enumeration failed and no package was collected (`AppPackageReferenceAnalysis.cpp:195-205`). | No change. Already follows the rule. | Collected = at least one package. `Partial` = packages plus an enumeration error or a family-name SID failure. |
| `analyze_app_package_rules` | `FailResult` is called only for `list_app_packages` (`ProfileJsonReportRules.cpp:514`). A failed inventory with failed stores therefore gives `partial` with nothing collected. | `failed` when nothing was collected: the inventory is `Failed` and no store has status `completed`. `partial` when something failed (inventory not `completed`, or a store `failed`/`not_collected`) and the inventory or a store collected data. `completed` otherwise. | `not_present` stores and `skipped` stores are not failures and collect nothing; they do not make a result `partial`. |
| `analyze_wfp` | `data.collection.status` is `failed` only when every object type failed at collection start, `partial` when any failed, else `completed` (`ProfileJsonReportWfp.cpp` `GetJsonWfpCollectionObject`, ~255). A failed collection calls `FailResult` (~465). `RecordWfpAnalysisFailure` (~390) also fails the result for `firewall_admin_access_denied`. | No change to the rule. Stated explicitly: a callout without a driver name (info) and a filter whose callout is not in the inventory (warning) are findings, not failed steps; they do not lower the status. | The inventory-incomplete case already lowers the status through the load failure that caused it. |
| `shields_up_change` | `data.change.status` is `failed` when no target profile was set, `completed` when every set succeeded and every profile was observed, else `partial` (`ProfileJsonReportShieldsUp.cpp` `WriteShieldsUpChangeJson`, ~100-110). A failed change calls `FailResult`. | No change. A mismatch between the observed and the requested state does not change the status (see section 5). | The command's purpose is the change. When no set succeeded, nothing was changed; the readback in `firewallProfiles` is incidental, and the result stays `failed`. |

### 1.1.1 Results that ended with no data

**[F]** A `Recorded` result is `failed` only when a writer called `FailResult`; any other result that is not
complete is `partial`, even when nothing was collected. Examples in the tests: an exception after
`StartWfpAnalysisJson` leaves `analyze_wfp` with `data: {}` and, without the admin-check failure, status `partial`
(`TestWfpJsonEarlyFailure`, `tests\ProfileJsonReportTests.cpp:2925-2950`); a Shields Up writer exception leaves
`data` with the readback and no `change`, status `partial` (`:3367-3372`). That breaks the rule of section 1 for the
first case.

Proposed: `JsonReport::Finish` applies the collected-data rule to every `Recorded` result, not only to the writer's
`FailResult`: a result in which nothing was collected is `failed`; otherwise `partial` or `completed` as above.
Collected data, per command:

| Command | Collected data when |
| --- | --- |
| `list_app_packages` | `data.inventory` exists and its status is not `failed`. |
| `analyze_app_package_rules` | `data.appPackageInventory` exists with status not `failed`, or any store has status `completed`. |
| `analyze_wfp` | `data.collection` exists and its status is not `failed`. |
| `shields_up_change` | `data.change` exists and its status is not `failed`, or `data.firewallProfiles` holds a readback that is not `failed`. |

Resulting statuses of interrupted results (a result a writer failed with `FailResult` stays `failed`):

| Interrupted | Data | Result |
| --- | --- | --- |
| `analyze_wfp`, before the writer ran (`data: {}`) | none | `failed` (today `partial`) |
| `analyze_wfp`, `firewall_admin_access_denied` | none | `failed` (unchanged) |
| `shields_up_change`, after the set, before the readback | none | unreachable: the result is created with `firewallProfiles` (empty), so data is at least `{firewallProfiles: []}`; with no change and no readback the result is `failed` |
| `shields_up_change`, writer exception after the readback | `firewallProfiles` | `partial` (unchanged: the readback was collected, although the set may have been applied) |
| `list_app_packages` / `analyze_app_package_rules`, before the inventory was written | none | `failed` (today `partial`); `list_app_packages` data is `{}` and `analyze_app_package_rules` data is `{stores: []}`, because that result is created with `stores` |

`data` of an interrupted result keeps whatever was written before the interruption; section 7.1 gives the schema
shapes.

### 1.2 Run-level rule

**[F]** `JsonReport::Finish` applies the run rule only when every requested command is a rule command
(`allRuleCommands`). Any other run is `failed` when it stopped early, `completed` when the exit code is 0 and every
result is `completed`, else `partial` (`ProfileJsonReportCore.cpp` ~620-690).

Proposed, for every command (the restriction is lifted):

- `completed`: the run was not stopped early, the exit code is 0 and every result is `completed`.
- `partial`: any other run in which at least one result collected data.
- `failed`: no result collected data (including a run that stopped before any command produced data).

"Collected data" is the table in section 1.1.1, one helper beside `JsonRuleResultCollectedData`
(`ProfileJsonReportInternal.h` ~1330), used for both the result and the run.

**[I]** A run that stopped early after one result completed is `partial` under this rule; today it is `failed`.

**[I]** Shields Up run outcomes under this rule (the result stays `failed` in all four; the run follows the collected data):
every set failed with the readback written: run `partial`; policy could not be created, readback written: run `partial`;
query failed before the change, readback written: run `partial`; failure after a completed change: run `partial`
(the change and the readback are collected). Each is `failed` only when no readback and no change were written, which
the lazily created result makes unreachable for a Shields Up result that ran its writer.

## 2. Failed entries and sections

Rule (same as the rule commands): a section that writes a failed entry is `partial`. A failed derivation keeps the
raw value and writes the operation and error beside it. A finding (an info or warning about the system, not about a
step of the tool) is not a failed entry.

| Command | Section | Entries that can fail | Treatment |
| --- | --- | --- | --- |
| `list_app_packages`, `analyze_app_package_rules` | `inventory` / `appPackageInventory` | Per package: the family-name SID (error), the full-name SID (info). Per run: enumeration (`app_package_enumeration_failed`). | **[F]** Already follows the rule: the SID is `null`, `fullName` / `familyName` keep the raw value, the diagnostic names the failed step and error (`AppPackageReferenceAnalysis.cpp:140-190`). Only family-name failures and enumeration errors lower the status; a full-name SID failure stays informational because rules match the family-name SID (`AppPackageReferenceAnalysis.cpp:134-136`). |
| `analyze_app_package_rules` | each `stores[]` record | Store load failure; reference analysis cannot fail otherwise. | **[F]** `SetJsonStoreLoadFailure` sets `failed`, `not_collected` or `not_present` and appends the diagnostic (`ProfileJsonReportInternal.h:1222-1230`). |
| `analyze_wfp` | `collection` | One error per object type that failed to load (callouts, sublayers, providers, filters); `wfp_callout_driver_names_unavailable` when only the driver-name step failed. | **[F]** Status as in section 1.1. |
| `analyze_wfp` | `summary`, `callouts` (verbose) | None. A callout with no driver name carries an info `driverNameResolution`; that is a finding. | No change. |
| `shields_up_change` | `change.profiles[]` | The set of each profile (`setOutcome.status = failed`, with operation and error); the readback of a profile (`observedStateStatus` of `unavailable` or `not_collected`). | **[F]** Any failed set or unobserved profile makes `change` `partial` (`ProfileJsonReportShieldsUp.cpp` ~72-76, ~100-106). |

**[I]** Batch C adds no derivation that can fail, so item 14.2 needs no new writer code for these commands; the
audit above records that each failed derivation already keeps its raw value.

## 3. Always-empty keys (audit of every key)

The rule (`JSON-OUTPUT-PLAN.md` "Keys that are always empty"): a key that is guaranteed empty in every output is not
written. A key that can be filled in some output stays, and is written empty only when empty. Verbose-only keys are
absent without `-verbose`; with `-verbose` an empty array means "included, and empty".

### 3.1 `list_app_packages` (`data.inventory`) and `analyze_app_package_rules` (`data.appPackageInventory`)

| Key | Verdict |
| --- | --- |
| `status`, `packageCount`, `packages` | Keep. `packages` can be empty when nothing is installed or enumeration failed. |
| `packages[].name`, `version{major,minor,build,revision}`, `architecture`, `resourceId`, `publisher`, `publisherId`, `fullName`, `familyName` | Keep. Values as loaded; an empty string is a value (for example `resourceId` of a main package). |
| `packages[].fullNameSid`, `familyNameSid` | Keep. `null` on a failed derivation. |
| `diagnostics` | Keep. Filled by SID and enumeration failures (`ProfileJsonReportRules.cpp:490-508`). Written always, as an empty array when there are none: it is the failure channel of a collection that can fail. |

### 3.2 `analyze_app_package_rules` (`data.stores[]`)

| Key | Verdict |
| --- | --- |
| `store`, `displayName`, `status` | Keep. |
| `diagnostics` | **Remove from `completed` and `not_present` records; keep on `failed` and `not_collected`.** **[F]** `WriteAppPackageReferenceStoreJson` writes `diagnostics: []` for every store (`ProfileJsonReportRules.cpp:541`); only `SetJsonStoreLoadFailure` appends to it (`ProfileJsonReportRules.cpp:548`, `ProfileJsonReportInternal.h:1229`), and the writer's own `not_present` branch (`ProfileJsonReportRules.cpp:543-545`) writes none. So a `completed` or `not_present` record always has an empty array. Change: the writer stops pre-creating the array; `SetJsonStoreLoadFailure` creates it on demand. The rule-command writers create the array before calling it, so their output does not change. |
| `packageReferenceAnalysis.categories[]` | Keep (always three categories). `category`, `count`: keep. `ruleIds`: verbose-only; with `-verbose` present, an empty array when the category has no rules. |

### 3.3 `analyze_wfp` (`data`)

| Key | Verdict |
| --- | --- |
| `collection.status`, `collection.diagnostics` | Keep. `diagnostics` is filled by load failures and unresolved-callout warnings. |
| `summary.*Count` (13 counts) | Keep. |
| `summary.thirdPartyCallouts`, `thirdPartySublayers`, `thirdPartyProviders`, `filters` | Keep. Empty arrays are real (no third-party objects). |
| `summary.thirdPartyCallouts[].symbolicName` | **Remove.** **[I]** `symbolicName` is `GetInternalCalloutString` (`WfpCallouts.cpp:241-249`), non-empty exactly for built-in and firewall-plumber keys; `IsThirdParty` is `!IsBuiltInCalloutKey` (`WfpAnalysis.h:32`; `IsBuiltInCalloutKey` includes the plumber keys, `WfpCallouts.cpp:~238`). The summary lists only third-party callouts, so the key is `null` in every entry. Change: the summary entry omits `symbolicName`; the verbose `callouts[]` entry keeps it. The tester proves the premise with a test over every key in `BuiltInCallouts` and every plumber key. |
| `summary.thirdPartyCallouts[].toolClassification` | Keep. It is a constant (`third_party`), not an empty value; the entry shape stays shared with the verbose list. (Open to removal if the user prefers.) |
| `summary.thirdPartyCallouts[].driverName`, `driverNameResolution` | Keep. `driverNameResolution` is written only when the name is empty (already conditional). |
| `callouts[].name` | Keep; may be `""` (section 4). |
| `callouts[].symbolicName`, `driverName`, `layerKey`, `layerName`, `toolClassification`, `enabledFilterCount`, `disabledFilterCount` | Keep. |
| `sublayers[]`, `providers[]` entries | Keep every key; `symbolicName` and `serviceName` are filled for some objects. |
| `summary.filters[].sublayerName` | Keep; `null` when no collected sublayer has the key. |
| `callouts`, `sublayers`, `providers`, `filtersWithoutProviderCount` | Verbose-only (`ProfileJsonReportWfp.cpp` ~455-470). No change. |

### 3.4 `shields_up_change` (`data`)

| Key | Verdict |
| --- | --- |
| `firewallProfiles`, `change` | Keep. |
| `change.status`, `setting`, `friendlyName`, `requestedState`, `targetProfiles`, `profiles` | Keep. `setting` and `friendlyName` are constants, not empty values. |
| `profiles[].profile`, `setOutcome{status, operation, error}`, `observedState`, `observedStateStatus` | Keep. `setOutcome.error` is `null` on success and an error object on failure; `observedState` is `null` when not observed. |
| `profiles[].observedMatchesRequest` (new) | Keep; `null` when there is no readback (section 5). |

**Result:** two keys are removed (`summary.thirdPartyCallouts[].symbolicName`, and the empty `diagnostics` of a
`completed` / `not_present` app-package store). Nothing else in these four commands is guaranteed empty.

## 4. Empty callout name

### 4.1 Today

**[F]** `displayData.name` can be null or a non-null empty string. The loader replaces only a null name with the text
`(no name)` (`WfpCallouts.cpp:393`); an empty string is kept. So today three inputs exist, and the console treats
them differently:

| Loaded name | `CalloutDetails::name` today | Console today |
| --- | --- | --- |
| null | `(no name)` | `(no name)` at every site |
| `""` | `""` | `(no name)` at `WfpAnalysis.cpp:392` and `WfpCallouts.cpp:267`; `no name` (no parentheses) at `WfpCallouts.cpp:261`; an empty string at `WfpAnalysis.cpp:607`/`:637` (through `GetConsoleCalloutName`); an empty entry in remove-callouts, apart from the `(no name)` entry |
| literally `(no name)` | `(no name)` | same as null, and merged with null in remove-callouts (`WfpCallouts.cpp:1193-1203`) |

The JSON `name` (`ProfileJsonReportWfp.cpp:35`) cannot tell the first from the third. The comment at
`WfpAnalysis.h:24` records the substitution.

### 4.2 Proposed

The console must print exactly what it prints today for all three inputs, and the JSON must tell null from a
literal `(no name)`. One string cannot carry both, so `CalloutDetails` records the null:

- `CalloutDetails::name` is the name as loaded: `L""` for a null name (`WfpCallouts.cpp:393`) and for an empty name;
  the literal text otherwise. New member `bool name_is_null{false}`, set when `displayData.name` is null.
- New accessor `GetCalloutConsoleName(const CalloutDetails&)` returns the value the loader stored before this change:
  `(no name)` when `name_is_null`, else `name`. It does not escape and applies no empty-name rule of its own.
- Every console site that reads `callout.name` reads the accessor instead (table below); the empty-name branches that
  exist today (`:261`, `:267`, `:392`) stay as they are, so an empty (non-null) name prints as it does today.
- `WfpCalloutEntry` (`WfpAnalysis.h:24`) gets `consoleName` (the accessor's value, used by the console code that
  reads `name` today) and keeps `name` as loaded (used by the JSON). Its comments say so.
- The JSON writes `name` as loaded: `""` for a null or an empty name, the literal text otherwise. **[I]** The JSON
  cannot tell a null name from an empty one; neither carries information the consumer can use.
- `description` (`:396`) is not in the JSON and is not changed.

### 4.3 Consumers of `CalloutDetails::name`

| Site | Use | Change |
| --- | --- | --- |
| `WfpCallouts.cpp:393` | Loader substitution. | Store `name` as loaded and set `name_is_null`. |
| `WfpCallouts.cpp:251-267` `PrintCallout(const CalloutDetails&)` | Console text; the internal-name branch prints `no name` for an empty name, the other `(no name)`. **[F]** The first is live today for a non-null empty name. | Read `GetCalloutConsoleName(callout)` instead of `callout.name`; keep both branches unchanged. |
| `WfpAnalysis.cpp:175` | Copies `name` into `WfpCalloutEntry`. | Also copy `consoleName = GetCalloutConsoleName(callout)`. |
| `WfpAnalysis.cpp:392` | Third-party callout line: `name.empty() ? L"(no name)" : GetEscapedConsoleText(name)`. | Read `consoleName`; branch unchanged. |
| `WfpAnalysis.cpp:101-104` `GetConsoleCalloutName` | Returns `symbolicName`, else `name`; used at `:607` and `:637` inside `GetEscapedConsoleText`. | Return `consoleName` instead of `name`; an empty name still prints as an empty string, as today. |
| `WfpCallouts.cpp:1193`, `:1203` | Remove-callouts grouping: `NormalizedString::Create(callout.name)`; de-duplicates within a driver; printed at `~1230`. | Create from `GetCalloutConsoleName(callout)`: a null name and a literal `(no name)` still merge, an empty name stays separate. |
| `WfpCallouts.cpp:~1275` | Remove-callouts line `WFP callout %ls - registered with driver ...`. | Print `GetCalloutConsoleName(callout)`, escaped as today. |
| Sorting | `SortCalloutsByFilterCounts` (`WfpCallouts.cpp:~318-337`) sorts by counts then GUID; the load sort (`:~412`) by layer priority. **[F]** Neither reads the name. | None. |
| `WfpFilters.cpp:249` | Finds a callout by key. | None. |
| `tests\FirewallRulePrintTests.cpp:84`, `:7802` | Test copy of `PrintCallout`; a fixture reads `callout.name`. | Tester: the test copy reads the accessor too; add the three-name test of section 7.4 (N1). |

**[R]** The accessor is the only new console code; no site gets a new substitution, so the console text cannot drift.
The remove-callouts sites run only under `-remove-callouts`, which must never be run; forge extracts the grouping
(`WfpCallouts.cpp:1170-1215`) into a function that takes the callout list and returns the driver/name groups, with
no change in behavior, so a test can call it.

### 4.4 Both outputs for a callout with no name (third-party, driver `wfpdrv.sys`, id 77)

Console (unchanged for a null name):

```
       (no name) [callout id: 77] [wfpdrv.sys]
```

JSON (`summary.thirdPartyCallouts[]`, was `"name": "(no name)"`):

```json
{
  "calloutKey": "{11111111-2222-3333-4444-555555555555}",
  "calloutId": 77,
  "name": "",
  "driverName": "wfpdrv.sys",
  "layerKey": "{...}",
  "layerName": "FWPM_LAYER_...",
  "toolClassification": "third_party",
  "enabledFilterCount": 2,
  "disabledFilterCount": 0
}
```

The same callout under the three loaded names (console text of the third-party line `WfpAnalysis.cpp:392`, and the
JSON `name`):

| Loaded name | Console (before and after) | JSON `name` before | JSON `name` after |
| --- | --- | --- | --- |
| null | `       (no name) [callout id: 77] [wfpdrv.sys]` | `"(no name)"` | `""` |
| `""` | `       (no name) [callout id: 77] [wfpdrv.sys]` (via the `:392` branch) | `""` | `""` |
| `(no name)` | `       (no name) [callout id: 77] [wfpdrv.sys]` | `"(no name)"` | `"(no name)"` |

## 5. `observedMatchesRequest`

Each `change.profiles[]` entry gains `observedMatchesRequest` after `observedStateStatus`:

- `true`: the state was observed (`observedStateStatus = observed`) and equals `requestedState`.
- `false`: observed, and different.
- `null`: not observed (`unavailable` or `not_collected`).

It is derived from `ShieldsUpProfileChange::observedState` and `observation` (`ShieldsUpChange.h`) and
`ShieldsUpChangeResult::requestedState`, so it is computed where the entry is written
(`ProfileJsonReportShieldsUp.cpp` ~88-97). It has **no status effect**: a failed set whose readback equals the
request still gives `true`, and a succeeded set whose readback differs gives `false` with the change status unchanged.
`c_shieldsUpProfileOrder` gets the new key after `observedStateStatus`.

Entry with a succeeded set that did not take effect:

```json
{
  "profile": "public",
  "setOutcome": { "status": "succeeded", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": null },
  "observedState": false,
  "observedStateStatus": "observed",
  "observedMatchesRequest": false
}
```

## 6. Conflicting Shields Up options (item 12)

**User decision 2026-12-12: option (c).** No JSON file is created until every command-line argument has been
validated and work is about to start. Not part of Batch C; it is implemented after the R8 + Batch C commit.

### 6.1 Today

**[F]** `GetWmainExitCode` removes `-json <path>` and calls `InitializeProfileJsonReport` (`FwDiagnose.cpp:830`)
before `RunFwDiagnose` (`:833`). `RunFwDiagnose` parses the options and rejects `-enable-shields-up` together with
`-disable-shields-up` at `FwDiagnose.cpp:580-585`: it prints
`-enable-shields-up and -disable-shields-up cannot be specified together`, prints the usage and returns
`E_INVALIDARG`. The same function rejects a repeated Shields Up option (`:430`, `:453`, `:476`, `:519`, `:542`,
`:565`) and the other option errors (`:237`, `:248`, `:279`, `:622`, `ERROR_BAD_ARGUMENTS` at `:688`). By then the
report is open, and `E_INVALIDARG` differs from `FirstOperationFailure()`, so `FinishProfileJsonReport` writes a file
with the run `failed` (`FwDiagnose.cpp:834-837`).

### 6.2 Options

| Option | Behavior | Cost |
| --- | --- | --- |
| (a) Defer | Leave as is. A conflicting command line writes a JSON file whose run is `failed` and whose `requestedCommands` records what was asked. | None. The file exists, and a script that reads it finds the failure. |
| (b) Check Shields Up options before the file is opened | The conflict and repeated-option checks run before `InitializeProfileJsonReport`. No JSON file is written; the console text and the exit code (`E_INVALIDARG`) are unchanged. | **[I]** The checks depend on flags that the parse sets, so the Shields Up parsing block (`FwDiagnose.cpp:~396-586`) moves into a function called first, and `RunFwDiagnose` keeps the consequences. Moderate; touches the parse. |
| (c) As (b), for every option-parsing error | No file for any rejected command line (unrecognized arguments, missing `-driver` name, `-signal-restore-callouts` misuse, no arguments). | Largest; all parsing moves before the report opens. `-?` and `-signal-restore-callouts` have side effects during the parse. |

**[R]** (b): it is what the item asks for (reject conflicting Shields Up options before the file is created), it is
the smallest change that does so, and it changes no console text. (c) is the cleaner end state but belongs in its own
change. Whichever is chosen, no console text changes; the JSON effect is that no file is written for a rejected
command line.

**Decision (user, 2026-12-12): (c)**, not the (b) recommended above. Implementation notes: all option parsing and
validation runs before `InitializeProfileJsonReport`; `-?` prints the usage and writes no JSON file; the
`-signal-restore-callouts` side effect runs only after the whole command line is validated; console text and exit
codes do not change. Until it is implemented, the code behaves as (a).

## 7. Schemas and coverage (batch 4b)

### 7.1 New schema files (`FwDiagnose\schemas\`)

| File | Describes |
| --- | --- |
| `list-app-packages.schema.json` | `data` of `list_app_packages`: `inventory` (shared def below). |
| `analyze-app-package-rules.schema.json` | `data` of `analyze_app_package_rules`: `appPackageInventory`, `stores[]` (record with `packageReferenceAnalysis`, conditional `diagnostics`, verbose-only `ruleIds`). |
| `analyze-wfp.schema.json` | `data` of `analyze_wfp`: `collection`, `summary`, verbose-only `callouts`, `sublayers`, `providers`, `filtersWithoutProviderCount`. |
| `shields-up-change.schema.json` | `data` of `shields_up_change`: `firewallProfiles`, `change` with the profile entries. |

Reuse from `common.schema.json`: `diagnostic` (and its `allOf` branches for the operation and subject of each code),
`guid`, `int32`/count types, the status enums, `hresultError`. **[R]** The package inventory object is one `$defs`
entry in `analyze-app-package-rules.schema.json`, referenced by `list-app-packages.schema.json`, so the two commands
cannot drift. The validator's allow-list of schema files (`tests\Test-FwDiagnoseJsonSchemas.ps1:76-81`) gets the four
names.

`fwdiagnose-report.schema.json`: the four envelope-only blocks (`$comment "envelope-only: batch 4b"`, ~60-120) become
`$ref`s to the new `data` schemas. The verbose/summary overlays (~160-250, rule commands only) gain overlays for the
WFP verbose-only keys and the package `ruleIds`.

Conditional rules the schemas state (not only shapes): a `completed` store has no `diagnostics`; a `failed` /
`not_collected` store has at least one; `driverNameResolution` appears iff `driverName` is `null`;
`observedMatchesRequest` is `null` iff `observedStateStatus` is not `observed`; `change.status` and
`setOutcome.status` agree (`failed` change iff every `setOutcome.status` is `failed`).

Interrupted shapes the data schemas must accept (a result that ended before its writer finished; section 1.1.1):

| Command | Shapes of `data` |
| --- | --- |
| `analyze_wfp` | `{}` (interrupted before the writer, or `firewall_admin_access_denied`), or the full object (`collection` and `summary` together). With `-verbose` the four verbose-only keys are required only when `collection` is present; the verbose overlay must not demand them from `{}`. |
| `shields_up_change` | `{firewallProfiles: []}` (results are created lazily with `firewallProfiles`, so `{}` is unreachable); `{firewallProfiles}` without `change` (writer exception after the readback, or a failed change whose readback was collected); or `firewallProfiles` with `change`. |
| `list_app_packages` | `{}` (interrupted before the inventory) or `{inventory}`. |
| `analyze_app_package_rules` | `{stores: []}` (interrupted before the inventory; `stores` is required, so `{}` is unreachable and invalid), `{stores}` without `appPackageInventory` as the helper captures write it (a completed store, status `completed`), or both. |

The report schema ties the result status to the shape: `data` of `{}` is allowed only with result status `failed`;
`change` absent is allowed only with a result status other than `completed`. Conformance cases: W8, S6, S7, I1 (7.4).
Validator mutations: a `completed` WFP result with `data: {}`; a `completed` Shields Up result without `change`; a
verbose WFP capture with `data: {}` and the verbose keys deleted (must still pass); `change` present with status
`failed` while a `setOutcome` is `succeeded` (must fail).

### 7.1.1 Schema version

**Decision: `schemaVersion` stays `"1.0"`.** The rule: `JSON-OUTPUT-PLAN.md:233` bumps `schemaVersion` for a breaking
change to a shape that has been released. `-json` has not been released, and the same decision was made for removing
`packageIdError` (`JSON-REVIEWS.md` D4, `ITEM14-DESIGN.md:387`, `JSON-OUTPUT-PLAN.md:74`); Batch C removes keys and
adds one the same way. These shapes were not validated by any schema before. If the user decides the report is
released, the bump is a user decision, to `"1.1"` (keys are removed and added, none renamed). **[F]** The places that
carry the value, all of which change together: `ProfileJsonReportCore.cpp:583` (writer);
`schemas\fwdiagnose-report.schema.json:5` and `:254` (descriptions) and `:333-334` (`"const": "1.0"`); the plan text
`JSON-OUTPUT-PLAN.md:74, 175, 233, 273, 536-538` and the decision records `JSON-REVIEWS.md:563, 579` and
`ITEM14-DESIGN.md:387, 713`. **[F]** No test and no validator script contains a literal `1.0` version (the validator
reads the schema's constant), so none changes. Confirmed by the user on 2026-12-12 (section 13).

### 7.2 `schema-coverage.json`

- Move `analyze_wfp`, `list_app_packages`, `analyze_app_package_rules` and `shields_up_change` from `envelopeOnly` to
  `fullyValidated`.
- `knownGaps`: **[F]** the manifest has 94 entries; 53 carry the reason "Written only inside the data of an
  envelope-only command ... covered when batch 4b validates that data". The brief's figure of 25 does not match the
  file; the 53 are re-derived below.
- `captureFloors`: re-read the current values and raise them by the number of scenarios added; the floors are the
  measured counts after Batch C.

### 7.3 The 53 batch-4b gaps, re-derived against the writer

| Group | Closed by | Stays |
| --- | --- | --- |
| Diagnostic codes `app_package_enumeration_failed`, `wfp_access_denied`, `wfp_callout_driver_names_unavailable`, `wfp_object_enumeration_failed`, `wfp_callout_driver_name_unavailable`, `referenced_callout_not_found`, `referenced_callout_not_collected` (branches 8, 15-20) | The scenarios in 7.4 | Nothing; each is reachable in production |
| `wfpLoadSubject` object types (callouts, sublayers, providers, filters) and inventory values (`unavailable`, `incomplete`) | Scenarios W3a-W3d (`incomplete`, one per object type) and W5a-W5d (`unavailable`, one per object type) | Nothing |
| WFP operation values reachable through the API: `FwpmEngineOpen0`; `FwpmCalloutCreateEnumHandle0`, `FwpmSubLayerCreateEnumHandle0`, `FwpmProviderCreateEnumHandle0`, `FwpmFilterCreateEnumHandle0`; `FwpmCalloutEnum0`, `FwpmSubLayerEnum0`, `FwpmProviderEnum0`, `FwpmFilterEnum0`; `StartTraceW`, `EnableTraceEx`, `ControlTraceW` (`WfpCounters.h:~116`, `WfpCallouts.cpp:354/374/470/472/478`, `WfpFilters.cpp:81/103`, `WfpSublayers.cpp:334/353`, `WfpProviders.cpp:199/218`) | W3a-W3d (the four `*Enum0`), W4 (the three trace APIs), W5 (`FwpmEngineOpen0`) and W5a-W5d (the four `*CreateEnumHandle0`); a value is closed only when its own scenario exists | Nothing |
| `read_callout_driver_names` | Scenario W2 (the `driverNameResolution` operation, `ProfileJsonReportWfp.cpp:47`) | Nothing |
| Step-name fallbacks `open_wfp_engine`, `create_wfp_enum_handle`, `enumerate_wfp_objects` (and `read_callout_driver_names` as a load operation) (`GetWfpLoadOperation`, `WfpCounters.h:~71-90`) | n/a | **Stay as fault-injection-only.** **[F]** These values are not stale: they are returned when a load fails with an exception that names no API (for example `std::bad_alloc`), which production can produce but a conformance scenario cannot do faithfully. |
| App-package operations under branch 8 | Scenarios L2, L3 | Package-load operations of branch 6 (9 values), which are fault-injection-only |
| `derive_app_container_sid` (branch 7) | Scenario L2, for each `AppContainerSidStep` the production code can fail in | Any step the production code cannot reach |

The gaps outside Batch C stay as they are: the five WMI operations (branch 2), `RegOpenKeyExW` (branch 9), the five
WFP filter-ranking operations (branch 10), the `run_interrupted` steps (branch 25), the store-interrupted steps
(branch 4), `read_firewall_profile_property` (branch 0), the unreachable `ruleCount` partial.

### 7.4 New conformance scenarios (production-faithful)

Each scenario is built the way production builds it: the production writer called in production order with every
field production writes, including `firewallProfiles`, the result diagnostics and the verbose keys when `-verbose`.

| ID | Command | Scenario |
| --- | --- | --- |
| L1 | `list_app_packages` | Two packages, every SID derived; result `completed`. |
| L2 | `list_app_packages` | One package with a family-name SID failure (error) and a full-name SID failure (info); inventory and result `partial`. |
| L3 | `list_app_packages` | Enumeration fails with no package (`failed`); and fails after some packages (`partial`). |
| P1 | `analyze_app_package_rules` | One store `completed` with three categories, one `not_present`; result `completed`. |
| P2 | `analyze_app_package_rules` | As P1 with `-verbose`: `ruleIds` present, one category with an empty list. |
| P3 | `analyze_app_package_rules` | Inventory `failed`, one store `completed`: result `partial`; and inventory `failed` with every store `failed`: result `failed`. |
| P4 | `analyze_app_package_rules` | A store that fails to load: record `failed`, with `diagnostics`; no `diagnostics` on the `completed` and `not_present` records. |
| W1 | `analyze_wfp` | Non-verbose, third-party callout with a driver name; no `symbolicName` in the summary entry. |
| W2 | `analyze_wfp` | `-verbose`; a callout with `name: ""` and no driver name (`driverNameResolution`); built-in callouts with `symbolicName`. |
| W3a-W3d | `analyze_wfp` | One scenario per object type, the load failing after some objects were collected: callouts `FwpmCalloutEnum0`, sublayers `FwpmSubLayerEnum0`, providers `FwpmProviderEnum0`, filters `FwpmFilterEnum0`. Each: `collection` `partial`, `wfp_object_enumeration_failed`, `subject.objectType` the type, `inventory: incomplete`, and the data of the other types complete. |
| W4 | `analyze_wfp` | Driver-name step fails (`StartTraceW`, `EnableTraceEx`, `ControlTraceW`, one scenario each): `partial`, `wfp_callout_driver_names_unavailable`. |
| W5 | `analyze_wfp` | Every object type fails at start with access denied (`FwpmEngineOpen0`): `failed`, `wfp_access_denied`. |
| W5a-W5d | `analyze_wfp` | One scenario per object type, `*CreateEnumHandle0` failing at start with a non-denied error while the other types load: `partial`, `wfp_object_enumeration_failed`, `inventory: unavailable`. A fifth scenario has all four fail this way: `failed`. |
| W6 | `analyze_wfp` | Filters that reference a callout not in the inventory, with a complete and with an incomplete callout inventory: both warning codes. |
| W7 | `analyze_wfp` | `firewall_admin_access_denied`: result `failed`, no `data`. |
| W8 | `analyze_wfp` | An exception after `StartWfpAnalysisJson`, before the writer ran: `data: {}`, result `failed`, run `failed` (replaces the `partial` of `TestWfpJsonEarlyFailure`). With `-verbose` as well, to prove the verbose overlay accepts `{}`. |
| S1 | `shields_up_change` | Every set succeeded and observed equal: `completed`, `observedMatchesRequest: true`. |
| S2 | `shields_up_change` | A succeeded set whose readback differs: `change` stays `completed` and `observedMatchesRequest: false`. |
| S3 | `shields_up_change` | One of three sets fails: `change` `partial`. |
| S4 | `shields_up_change` | Readback `unavailable` and `not_collected`: `observedState` and `observedMatchesRequest` `null`; `change` `partial`. |
| S5 | `shields_up_change` | Policy creation fails (`CoCreateInstance(NetFwPolicy2)`): every set `failed`; result `failed`; the run is `partial` when a readback was collected (section 1.2), else `failed`. |
| S6 | `shields_up_change` | Writer exception after the readback (`:3367` shape): `data` has `firewallProfiles` and no `change`; result `partial`. |
| S7 | `shields_up_change` | Unreachable as first designed (neither readback nor change: the result is created with `firewallProfiles`); the interrupted shape is `{firewallProfiles: []}`, result `failed`. |
| I1 | package commands | Interrupted before the inventory was written: `list_app_packages` `{}`, `analyze_app_package_rules` `{stores: []}`; result `failed`. As first designed (`data: {}` for both) it is unreachable for the second command. |
| R1 | any | Run-level rule for these commands: `completed`, `partial` (one result collected, one did not), `failed` (nothing collected, including an interrupted run whose results are all empty). |
| N1 | `analyze_wfp` console and JSON | Callouts with a null, an empty and a literal `(no name)` name together: the console text of every path of section 4.3 is byte-identical to the text before the change (compared against fixed expected strings written from the old code), the remove-callouts grouping keeps null and literal merged and empty separate, and the JSON `name` is `""`, `""`, `"(no name)"`. |

The validator's mutation set gets one mutation per conditional rule in 7.1 (including each interrupted shape), and
per new key (`observedMatchesRequest`, the removed `symbolicName`).

## 8. Console

No console text changes, for any of the three name inputs of section 4.1: the accessor returns the value the loader
stored before, so every site prints what it printed. Option (b) or (c) in section 6, if chosen, changes the JSON only
(no file), not the console.

## 9. File layout

**Decision: move the app-package writers out of `ProfileJsonReportRules.cpp` into a new
`ProfileJsonReportAppPackages.cpp`.**

Reasons: `ProfileJsonReportRules.cpp` is the rule-command writer; `WriteAppPackageInventoryJson` and
`WriteAppPackageReferenceStoreJson` (`ProfileJsonReportRules.cpp:445-585`) serve the two package commands and are the
code Batch C changes (store `diagnostics`, the new `failed` rule). The split follows the existing one (one file per
command family: Core, Rules, Wfp, ShieldsUp). `WritePackageAnalysisJson` (`:361`) is a rule-command section and
stays. The move carries the helpers that only these writers use (the `GetAppPackage*Name` helpers); the tester or
forge checks that none is also used in `Rules.cpp` (otherwise it goes to `ProfileJsonReportInternal.h`).

Mechanics:
- `FwDiagnose.vcxproj` (`:256-258`): add `<ClCompile Include="ProfileJsonReportAppPackages.cpp" />` (and the filters
  file, if the project has one).
- The writers are declared in `ProfileJsonReport.h`; no declaration moves.
- `tests\ProfileJsonReportTests.cpp` includes the `.cpp` files into one translation unit (`:28-31`). Include order
  after the change: `ProfileJsonReportCore.cpp`, `ProfileJsonReportRules.cpp`, `ProfileJsonReportAppPackages.cpp`,
  `ProfileJsonReportWfp.cpp`, `ProfileJsonReportShieldsUp.cpp`. Each file's own anonymous-namespace names must not
  collide in that one translation unit.
- The `c_jsonObjectKinds` table (`ProfileJsonReportCore.cpp:317`) is unchanged by the move; the new key
  `observedMatchesRequest` needs an entry in `c_shieldsUpProfileOrder` only.

## 10. Worked examples

### 10.1 `analyze_app_package_rules`, inventory failed, one store collected

Before: the result is `partial` (the inventory is not complete); the `completed` store carries `diagnostics: []`.
After: the same status (data was collected), and the store has no `diagnostics`:

```json
{
  "command": "analyze_app_package_rules",
  "status": "partial",
  "data": {
    "appPackageInventory": { "status": "failed", "packageCount": 0, "packages": [], "diagnostics": [ { "code": "app_package_enumeration_failed" } ] },
    "stores": [
      { "store": "local", "displayName": "Local", "status": "completed",
        "packageReferenceAnalysis": { "categories": [ { "category": "package_family_name", "count": 0 } ] } }
    ]
  }
}
```

(Abbreviated; the diagnostic and the categories carry every field the writer writes.)

With the inventory `failed` and every store `failed`, the result is `failed` (before: `partial`).

### 10.2 Shields Up, partial set, readback mismatch

```json
"change": {
  "status": "partial",
  "setting": "blockAllInboundTraffic",
  "friendlyName": "Shields-Up",
  "requestedState": true,
  "targetProfiles": ["domain", "private", "public"],
  "profiles": [
    { "profile": "domain",  "setOutcome": { "status": "succeeded", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": null },
      "observedState": true,  "observedStateStatus": "observed",    "observedMatchesRequest": true },
    { "profile": "private", "setOutcome": { "status": "failed", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": { "domain": "hresult", "code": -2147024891, "hex": "0x80070005" } },
      "observedState": false, "observedStateStatus": "observed",    "observedMatchesRequest": false },
    { "profile": "public",  "setOutcome": { "status": "succeeded", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": null },
      "observedState": null,  "observedStateStatus": "not_collected", "observedMatchesRequest": null }
  ]
}
```

### 10.3 Run level

`-analyze-wfp` completes (`completed`), then the run is interrupted: the run is `partial` (before: `failed`).
`-list-app-packages` with a failed enumeration and no package: result `failed`, run `failed`.

## 11. Impact

- Output changes: `name: ""` for a nameless callout; `change.profiles[].observedMatchesRequest`;
  `summary.thirdPartyCallouts[].symbolicName` removed; no `diagnostics` on a `completed` or `not_present`
  app-package store; `analyze_app_package_rules` status `failed` when nothing was collected; run status for
  non-rule commands.
- Schema version: stays `"1.0"` (section 7.1.1); confirmed by the user on 2026-12-12.
- Code: `WfpCallouts.cpp`, `WfpAnalysis.cpp/.h`, `ProfileJsonReportWfp.cpp`, `ProfileJsonReportShieldsUp.cpp`,
  `ProfileJsonReportRules.cpp` (writers move out), the new `ProfileJsonReportAppPackages.cpp`,
  `ProfileJsonReportCore.cpp` (`Finish`, `c_jsonObjectKinds`), `ProfileJsonReportInternal.h`
  (`SetJsonStoreLoadFailure`, the collected-data helper, `c_shieldsUpProfileOrder`), `FwDiagnose.vcxproj`.
- Tests: assertions on `"(no name)"` in the JSON, on `diagnostics` in app-package stores, on the status of
  `analyze_app_package_rules`, on the interrupted WFP result (`TestWfpJsonEarlyFailure`, now `failed`), and on the run
  status of non-rule commands change; see section 7.4.

## 12. Implementation split

| Owner | Work |
| --- | --- |
| forge | Production `.cpp`/`.h` (sections 1-5, 9), the four schemas and the `fwdiagnose-report.schema.json` edits (7.1), the `c_jsonObjectKinds` entries. |
| tester | The scenarios in 7.4, the `schema-coverage.json` changes (7.2, 7.3), the validator mutations, the updates to existing assertions (section 11), the console comparison, the capture diff. |
| user | The decision in section 6: made on 2026-12-12, option (c). |

## 13. Decision log

- Result of `shields_up_change` stays `failed` when no set succeeded, even though the readback was collected: the
  change is the command's purpose.
- `analyze_app_package_rules` becomes `failed` when nothing was collected; a `not_present` store is not a failure.
- Findings (the info `driverNameResolution`, the unresolved-callout warnings) do not lower the status of `analyze_wfp`.
- `summary.thirdPartyCallouts[].toolClassification` stays (constant, not empty).
- App-package writers move to `ProfileJsonReportAppPackages.cpp`.
- Item 12 (section 6): user chose option (c) on 2026-12-12 (no JSON file until every argument is validated);
  implemented after the R8 + Batch C commit.
- Results with no data are `failed` (section 1.1.1); a writer's own `FailResult` also stays `failed`, so a Shields Up
  change whose every set failed is `failed` although the readback exists.
- A callout's null name is recorded in `name_is_null`; the console reads the accessor that returns the old stored value
  (section 4.2), so null, empty and literal `(no name)` names print as before.
- `schemaVersion` stays `1.0` (section 7.1.1): confirmed by the user on 2026-12-12.
