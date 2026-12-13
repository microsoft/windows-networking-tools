# FwDiagnose JSON output reviews

The worked console and JSON examples for each implemented review, in order. Each review was proposed, approved, implemented, and tested as described in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md), "How each review is done". The plan has the current status, the next steps, the agreed behavior, and the per-command schemas; this file has the detailed history and field-level contracts each review settled.

## Archived reviews

Reviews 1-11 are complete. Their text is in [JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md):

- [Review 1: `-analyze-rules` - firewall-profile configuration](JSON-REVIEWS-ARCHIVE.md#review-1--analyze-rules---firewall-profile-configuration)
- [Review 2: `-analyze-rules` - rule-status analysis per policy store](JSON-REVIEWS-ARCHIVE.md#review-2--analyze-rules---rule-status-analysis-per-policy-store)
- [Review 3: `-analyze-rules` - application analysis per policy store](JSON-REVIEWS-ARCHIVE.md#review-3--analyze-rules---application-analysis-per-policy-store)
- [Review 4: `-analyze-rules` - app-package analysis per policy store](JSON-REVIEWS-ARCHIVE.md#review-4--analyze-rules---app-package-analysis-per-policy-store)
- [Review 5: `-analyze-rules` - SID-owner analysis per policy store](JSON-REVIEWS-ARCHIVE.md#review-5--analyze-rules---sid-owner-analysis-per-policy-store)
- [Review 6: `-analyze-rules` - filter rankings per policy store](JSON-REVIEWS-ARCHIVE.md#review-6--analyze-rules---filter-rankings-per-policy-store)
- [Review 7: `-analyze-rules` - duplicate analysis per policy store](JSON-REVIEWS-ARCHIVE.md#review-7--analyze-rules---duplicate-analysis-per-policy-store)
- [Review 8: `-clean-rules` - deletion history per policy store](JSON-REVIEWS-ARCHIVE.md#review-8--clean-rules---deletion-history-per-policy-store)
- [Review 9: finish `-analyze-rules` and `-clean-rules`](JSON-REVIEWS-ARCHIVE.md#review-9-finish--analyze-rules-and--clean-rules)
- [Review 10: `-analyze-inbound-rules`](JSON-REVIEWS-ARCHIVE.md#review-10--analyze-inbound-rules)
- [Review 11: resolved rule names](JSON-REVIEWS-ARCHIVE.md#review-11-resolved-rule-names)

## Review 12: `-analyze-wfp`

Status: implemented 2026-12-05 on top of `3bbf85e`, committed as `86badaf` after the full review passed. The tester-owned tests (T1-T17 and T3b, [TESTING-PLAN.md](TESTING-PLAN.md#wfp-analysis)) are written and pass.

`-analyze-wfp -json <path> [-verbose]` writes one result, `analyze_wfp`. The new stateless `WfpAnalysis` module (`WfpAnalysis.h`, `WfpAnalysis.cpp`) has `AnalyzeWfp`, which builds a plain-data `WfpAnalysisResult` from copies of the loaded WFP callouts, sublayers, providers and filters, and `GetWfpAnalysisConsoleLines`, which renders the console text from that result. `WfpOutput.cpp` prints those lines and passes the same result to `WriteWfpAnalysisJson` (`ProfileJsonReport.cpp`). The `Write*` and `Print*FilterDetails` printers in `WfpCallouts.cpp`, `WfpSublayers.cpp`, `WfpProviders.cpp` and `WfpFilters.cpp` are removed. The schema is in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md#-analyze-wfp).

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| 1 | Verbose sections | Sections the console prints only with `-verbose` (`callouts`, `sublayers`, `providers`, `filtersWithoutProviderCount`) go under `data` and are absent without `-verbose`. |
| 2 | Failed reads | Each loader records the step at which it failed (`WfpObjectLoadResult`: open engine, create enum handle, enumerate, read driver names) and the error. A failed read gives a `partial` result when some data was collected; when nothing was collected the result is `failed` (Q7 below). |
| 3 | Unknown driver name | JSON `driverName: null` plus `driverNameResolution` with an `info` diagnostic; the console placeholder `(hidden)` is unchanged. |
| 4 | Filter order | `AnalyzeWfp` sorts its copy of the filters by filter ID, then filter key. |
| 5 | Combinations | With `-json`, `-analyze-wfp` is accepted only alone (plus `-verbose`). Preflight rejects any other combination, including `-analyze-wfp` twice, with `E_INVALIDARG` before the file is created or truncated. |
| 6 | Option A | Without `-json`, `-analyze-rules -analyze-wfp` and `-clean-rules -analyze-wfp` print the filters under each third-party callout in filter-ID order, the same as `-analyze-wfp` alone, instead of the name order the rule analysis left the shared filter list in. |
| Q1 | Verbose breakdowns | The console's "Filters per Callout", "Filter counts per sublayer" and "Filter counts per provider" sections are the counts on the inventory entries, not separate arrays. |
| Q2 | `(no name)` | Callout `name` is the name as loaded, including the loader's `(no name)` placeholder. Keeping an empty name in the loader is a follow-up. |
| Q3 | Integers | Sublayer `weight` (16-bit) and `calloutId` (32-bit) are JSON integers; 64-bit values (`filterId`) are decimal strings. |
| Q6 | Callout classification | A callout is built in when its key is in the built-in callout table or has a firewall-plumber name (`IsBuiltInCalloutKey`), evaluated per callout. Before, a failed callout enumeration made every collected callout print as built in; now the collected third-party callouts print as third party. This changes the console only on that failure path; the unsupported-plumber-key behavior is unchanged. |
| Q7 | Status | `partial` when any WFP inventory was collected and any load failed; `failed` when nothing was collected (every object type failed when opening the engine or creating the enumeration handle), for any reason, including access denial. User decision 2026-12-05 22:12 replaced the earlier rule, which also required one of those failures to be access denied. Each unavailable or incomplete inventory has its own diagnostic. |

`data` is built completely in a local object and published once, so an exception cannot leave an incomplete result marked `completed`; the result stays `partial`, as for the other commands. When the firewall-policy access check (made after the WFP objects are read, as before) fails, the result is `failed` with a `firewall_admin_access_denied` diagnostic and has no `collection` or `summary`.

### Console

Without `-verbose` (from the development machine, third-party lists shortened):

```text
**************************************************************************************
                                     WFP Callouts
**************************************************************************************
  * Total callouts: 126
  * Total 3rd party callouts: 44
       Illumio WFP Callout [callout id: 315] [\Driver\ilowfp]
       ...

**************************************************************************************
                                     WFP Sublayers
**************************************************************************************
  * Total sublayers: 30
  * Total 3rd party sublayers: 6
      MdeRpcAuditingSublayer [weight 65535]
      ...

**************************************************************************************
                                     WFP Providers
**************************************************************************************
  * Total Providers: 18
  * Total 3rd party providers: 6
      Illumio WFP IPsec Provider
      ...

**************************************************************************************
                                     WFP Filters
**************************************************************************************

  * Total filters: 4207
    * Disabled filters: 0
    * Persistent filters: 32
  * Total enabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): 818 [3rd party callout filters: 136]
  * Total disabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): 0 [3rd party callout filters: 0]
    * 3rd party callouts filters
      callout id 315 : [33 filters enabled] [0 filters disabled] [callout name: Illumio WFP Callout] [driver name: \Driver\ilowfp]
        - filter id 3835481 : [filter name: ilo_4d000051] [layer: FWPM_LAYER_ALE_AUTH_CONNECT_V6] [sublayer: Illumio WFP SubLayer]
        ...
```

With `-verbose`, each section also lists every object, and the Filters section adds the per-sublayer and per-provider counts and "Filters per Callout":

```text
  * Filter counts per sublayer
    {B3CDD441-AF90-41BA-A745-7C6008FF2301} : [filter count: 1967] FWPM_SUBLAYER_MPSSVC_WF (disabled filters: 0, persistent filters: 15)
    ...
  * Filter counts per provider
    * Filters without provider: 12
    {DECC16CA-3F33-4346-BE1E-8FB4AE0F3D62} : [filter count: 3711] FWPM_PROVIDER_MPSSVC_WF [Microsoft Corporation] (service name mpssvc) (disabled filters: 0, persistent filters: 32)
    ...
```

A filter that references a callout that is not in the collected inventory prints, as before:

```text
  ** WARNING: Filter <filter name> references a callout that is not present on the system: <callout key>
```

### JSON

Without `-verbose`, `data` has `collection` and `summary` (shortened):

```json
{
  "command": "analyze_wfp",
  "status": "completed",
  "diagnostics": [],
  "data": {
    "collection": { "status": "completed", "diagnostics": [] },
    "summary": {
      "calloutCount": 126,
      "thirdPartyCalloutCount": 44,
      "sublayerCount": 30,
      "thirdPartySublayerCount": 6,
      "providerCount": 18,
      "thirdPartyProviderCount": 6,
      "filterCount": 4207,
      "disabledFilterCount": 0,
      "persistentFilterCount": 32,
      "enabledCalloutFilterCount": 818,
      "thirdPartyEnabledCalloutFilterCount": 136,
      "disabledCalloutFilterCount": 0,
      "thirdPartyDisabledCalloutFilterCount": 0,
      "thirdPartyCallouts": [
        {
          "calloutKey": "{9EEE03FA-95EC-48B5-BDF1-C42E70ABC3A5}",
          "calloutId": 315,
          "name": "Illumio WFP Callout",
          "symbolicName": null,
          "driverName": "\\Driver\\ilowfp",
          "layerKey": "{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}",
          "layerName": "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
          "toolClassification": "third_party",
          "enabledFilterCount": 33,
          "disabledFilterCount": 0
        }
      ],
      "thirdPartySublayers": [
        { "sublayerKey": "{C4D50501-D548-41C8-8B16-5157A8D94370}", "displayName": "MdeRpcAuditingSublayer", "weight": 65535 }
      ],
      "thirdPartyProviders": [
        { "providerKey": "{2CEE43B9-EC0D-4FBF-B280-8B1685A92939}", "displayName": "Illumio WFP IPsec Provider", "serviceName": null }
      ],
      "filters": [
        {
          "filterId": "3468523",
          "filterKey": "{B9BF586E-8C01-46F2-BEF4-E9DCDF261B32}",
          "name": "microsoft naas platform ipv4 connection start",
          "layerKey": "{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}",
          "layerName": "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
          "sublayerKey": "{EEBECC03-CED4-4380-819A-2734397B2B74}",
          "sublayerName": "WFP Built-in Universal Sublayer",
          "calloutKey": "{0E671C76-A0F4-4C56-A301-DAB9F5D528A2}",
          "enabled": true
        }
      ]
    }
  }
}
```

With `-verbose`, `data` also has `callouts`, `sublayers`, `providers` and `filtersWithoutProviderCount`. A callout without a driver name in the rundown:

```json
{
  "calloutKey": "{079B1010-F1C5-4FCD-AE05-DA41107ABD0B}",
  "calloutId": 27,
  "name": "WFP Built-in Edge Traversal ALE Resource Assignment v4 Layer Callout",
  "symbolicName": "FWPM_CALLOUT_EDGE_TRAVERSAL_ALE_RESOURCE_ASSIGNMENT_V4",
  "driverName": null,
  "driverNameResolution": {
    "status": "unavailable",
    "diagnostic": {
      "severity": "info",
      "code": "wfp_callout_driver_name_unavailable",
      "message": "The callout rundown did not report a driver name for this callout.",
      "operation": "read_callout_driver_names",
      "subject": { "calloutKey": "{079B1010-F1C5-4FCD-AE05-DA41107ABD0B}", "calloutId": 27 },
      "error": null
    }
  },
  "layerKey": "{1247D66D-0B60-4A15-8D44-7155D0F53A0C}",
  "layerName": "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4",
  "toolClassification": "built_in",
  "enabledFilterCount": 160,
  "disabledFilterCount": 0
}
```

A sublayer and a provider in the verbose lists:

```json
{ "sublayerKey": "{C4D50501-D548-41C8-8B16-5157A8D94370}", "displayName": "MdeRpcAuditingSublayer", "description": "", "symbolicName": null, "weight": 65535, "toolClassification": "third_party", "filterCount": 11, "disabledFilterCount": 0, "persistentFilterCount": 0 }
{ "providerKey": "{3CC2631F-2D5D-43A0-B174-614837D863A1}", "displayName": "@bfe.dll,-1217", "serviceName": "mpssvc", "symbolicName": "FWPM_PROVIDER_MPSSVC_APP_ISOLATION", "toolClassification": "built_in", "filterCount": 22, "disabledFilterCount": 0, "persistentFilterCount": 0 }
```

As in the other diagnostics, the keys inside `diagnostic` are not in a fixed order.

### Console-to-JSON mapping

| Console | JSON |
|---|---|
| `Total callouts`, `Total 3rd party callouts` | `summary.calloutCount`, `summary.thirdPartyCalloutCount` |
| Third-party callout line (`name [callout id: N] [driver]`) | `summary.thirdPartyCallouts[]`: `symbolicName` or else `name`, `calloutId`, `driverName` (`(hidden)` is `null` plus `driverNameResolution`) |
| `Total sublayers`, third-party sublayer lines | `summary.sublayerCount`, `summary.thirdPartySublayers[]` (`displayName`, `weight`) |
| `Total Providers`, third-party provider lines | `summary.providerCount`, `summary.thirdPartyProviders[]` |
| `Total filters`, `Disabled filters`, `Persistent filters` | `summary.filterCount`, `disabledFilterCount`, `persistentFilterCount` |
| Enabled/disabled callout filter totals and their `[3rd party callout filters: N]` | `enabledCalloutFilterCount`, `thirdPartyEnabledCalloutFilterCount`, `disabledCalloutFilterCount`, `thirdPartyDisabledCalloutFilterCount` |
| `callout id N : [E filters enabled] [D filters disabled] ...` | The callout entry's `enabledFilterCount` and `disabledFilterCount` |
| `- filter id N : ...` under a callout | `summary.filters[]` with that `calloutKey`, in the same filter-ID order |
| `** WARNING: Filter ... references a callout that is not present` | `collection.diagnostics[]` `referenced_callout_not_found` (or `referenced_callout_not_collected`) |
| Verbose object lists, per-sublayer and per-provider counts, `Filters without provider`, `Filters per Callout` | `callouts`, `sublayers`, `providers` and their counts, `filtersWithoutProviderCount` |

### Console compatibility

The console output is byte-identical to `3bbf85e` for every invocation, except:

- `-analyze-rules -analyze-wfp` and `-clean-rules -analyze-wfp` (without `-json`, with or without `-verbose`): the filters under each third-party callout, and the WARNING lines, print in filter-ID order, the same as `-analyze-wfp` alone (decision 6).
- `-?`: the `-json` help lines list `-analyze-wfp` and say that it must be used alone.
- Q6: when callout enumeration fails after at least one page, the collected third-party callouts print as third party instead of all as built in. This failure path cannot be triggered on a healthy machine.

### On the development machine

The Debug/x64 build had no warnings and all four test executables passed. Each comparison ran the saved `3bbf85e` binary and the new binary back to back, with stdout and stderr redirected by `cmd.exe` to separate files, and compared them byte for byte (SHA-256 and the first differing offset):

- The four README baseline commands: console and stderr identical, exit code 0, JSON identical apart from `run.id`, `startedAt` and `finishedAt`.
- `-analyze-wfp` and `-analyze-wfp -verbose`: identical to the base; the console with `-json` is identical to the console without it; stderr is empty and the console has no non-ASCII bytes.
- The JSON agrees with the same run's console: 126 callouts (44 third party), 30 sublayers (6), 18 providers (6), 4207 filters, 818 enabled callout filters (136 third party), and for each third-party callout the counts, the driver name and the filter IDs in order. No WARNING lines and no unresolved-reference diagnostics.
- The four combined runs (stdin redirected from `NUL`, so `-clean-rules` deletes nothing): the part before the WFP output is byte-identical, the WFP part equals the standalone run, and the output has the same lines as the base, in a different order (option A).
- Preflight: `-analyze-wfp -analyze-rules -json`, `-analyze-wfp` twice, and `-analyze-wfp -wfp-events -json` fail with `E_INVALIDARG` without creating or truncating the file.

Some first attempts differed because a third-party product re-created its WFP filters with new IDs between the two runs; the retries were identical. A run without elevation was not done.

### Review round

Done. The tester-owned tests (T1-T17 and T3b) pass, and the full review passed after three documentation fixes; committed as `86badaf`.

## Review 13: Shields Up change

Status: implemented 2026-12-05 on top of `2bd5781`, committed as `96dda2b` after the full review passed. `2e24b04` then creates the policy object with `wil::CoCreateInstance` instead of a direct `CoCreateInstance` call, with no change in behavior. The tester-owned tests ([TESTING-PLAN.md](TESTING-PLAN.md)) are written and pass.

`-enable-shields-up[:profile]` and `-disable-shields-up[:profile]` with `-json` write one `shields_up_change` result. The new stateless `ShieldsUpChange` module (`ShieldsUpChange.h`, `ShieldsUpChange.cpp`) has:

- `ApplyShieldsUpChange`: runs the set for each target profile through a setter function and records each outcome.
- `GetShieldsUpChangeConsoleLines`: renders the existing set lines from that result.
- `GetShieldsUpChangeResult`: adds the observed state from the profile records that `ProcessFirewallPolicy` read back and returned.

`ProcessShieldsUp` (`FirewallRules.cpp`) prints the lines, records each failure, reads the profiles back, and passes the result to `WriteShieldsUpChangeJson` (`ProfileJsonReport.cpp`). `SetShieldsUp` is removed. `PrintFirewallProfileBitmask` moved into the module as `GetFirewallProfileConsoleName`. The last `json_export_incomplete` producer and the console NOTE are removed, so every exported command can now be `completed`.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| D1 | Policy creation fails | `ProcessShieldsUp` keeps the `CoCreateInstance(NetFwPolicy2)` HRESULT and records every target profile as failed with that error and operation, then reads the profiles back. Before this change the process terminated with no output. |
| D2 | The whole readback throws | The existing `RecordProfileJsonFailure` behavior stays: the result is `failed` with a `firewall_profile_collection_failed` diagnostic. `change` is still written, so the set outcomes are kept, and the profiles not read back are `not_collected`. |
| D3 | Conflicting Shields Up options with `-json` | Deferred. The file is still created, the CLI rejects the options with its existing message and usage, and the run is `failed`. Moving the check earlier needs its own console decision. |
| D4 | Change-level diagnostics | None. The error is on `setOutcome`. The reason a profile could not be read back is in that profile's `firewallProfiles[].diagnostics`. |
| D5 | Observed value differs from the request | No effect on status and no new field. A succeeded set whose readback differs is still `observed`. Follow-up: `observedMatchesRequest`. |
| D6 | `stores` | A `shields_up_change` result has no `stores` key. `data` has `firewallProfiles` and then `change`. |

### JSON

`data.firewallProfiles` is unchanged: every profile read back, with its `blockAllInboundTraffic` object. `data.change` refers to it and does not copy it:

```json
"change": {
  "status": "partial",
  "setting": "blockAllInboundTraffic",
  "friendlyName": "Shields-Up",
  "requestedState": true,
  "targetProfiles": ["public", "private", "domain"],
  "profiles": [
    {
      "profile": "public",
      "setOutcome": { "status": "succeeded", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": null },
      "observedState": true,
      "observedStateStatus": "observed"
    },
    {
      "profile": "private",
      "setOutcome": { "status": "failed", "operation": "INetFwPolicy2::put_BlockAllInboundTraffic", "error": { "domain": "hresult", "code": 2147942405, "hex": "0x80070005" } },
      "observedState": false,
      "observedStateStatus": "observed"
    },
    ...
  ]
}
```

- `targetProfiles` and `profile` are lowercase (`public`, `private`, `domain`), in the order the console prints them: Public, Private, Domain.
- `setOutcome.operation` is `INetFwPolicy2::put_BlockAllInboundTraffic`, or `CoCreateInstance(NetFwPolicy2)` when the policy object could not be created (D1). `error` is `null` when the set succeeded.
- `observedStateStatus` is `observed`, `unavailable` (the profile was read back, but its Shields-Up value could not be read), or `not_collected` (no profile record with that name). `observedState` is `null` unless it is `observed`; a failed readback is unknown, never `false`.
- Key order: `data` has `firewallProfiles`, then `change`. `change` has `status`, `setting`, `friendlyName`, `requestedState`, `targetProfiles`, `profiles`. Each profile entry has `profile`, `setOutcome`, `observedState`, `observedStateStatus`. `setOutcome` (`status`, `operation`, `error`) is written on one line, and so is its `error` (`domain`, `code`, `hex`).

Status:

- `change.status` is `failed` when no target profile's set succeeded, `completed` when every set succeeded and every target is `observed`, and `partial` otherwise.
- The result is `failed` when `change.status` is `failed`. Otherwise it is `completed` only when `change` is completed, every `firewallProfiles` record is completed, and the result has no diagnostics; otherwise it is `partial`.
- If writing the JSON throws, the result has no `change`, the result is `partial` and the run is `failed`. The writer rethrows a WinRT JSON error as a WIL error, so the existing `RunFwDiagnose` catch finishes the report.
- Combined with `-analyze-rules`, `-clean-rules` or `-analyze-inbound-rules`, each result's status is computed separately.

### Console-to-JSON mapping

| Console | JSON |
|---|---|
| ` ** Successfully set BlockAllInboundTraffic to <true or false> for profile <Name>` | `requestedState`; that profile's `setOutcome.status` `succeeded` |
| ` ** Failed to set BlockAllInboundTraffic for profile <Name> from INetFwPolicy2 (0x<hex>) **` | That profile's `setOutcome.status` `failed`, with `error` |
| The firewall-profile configuration printed after the sets | `firewallProfiles` (unchanged), and each target's `observedState` and `observedStateStatus` |

### Console compatibility

The console output is byte-identical to the base for every invocation, except:

1. With `-json` and a Shields Up command, the line `  NOTE: JSON export of a Shields Up change currently includes only the firewall profiles.` is no longer printed.
2. `-?`: the last usage line, about a Shields Up change exporting only the firewall profiles, is removed.
3. When the policy object cannot be created, the existing failure line prints for each target profile with that HRESULT, followed by the readback, instead of the process terminating (D1).

The set lines print in the same order before the readback, but now as a batch after all the sets, instead of one after each set.

### On the development machine

No Shields Up enable or disable command was run on the development machine. The end-to-end set and readback needs a dedicated VM ([TESTING-PLAN.md](TESTING-PLAN.md), Phase 5). The saved base binary and the new binary were run back to back, with stdout and stderr redirected by `cmd.exe` to separate files:

- The README baseline commands (`-analyze-rules`, `-analyze-inbound-rules`, `-analyze-wfp`, each with and without `-verbose`, with `-json`): console and stderr byte-identical, the same exit code, and the JSON identical apart from `run.id`, `startedAt` and `finishedAt`.
- `-?`: identical apart from the removed line (change 2).
- Rejection paths, which stop before any firewall change: `-enable-shields-up -disable-shields-up -json` creates the file with the run `failed`, and differs from the base only by the NOTE and usage lines. `-enable-shields-up:invalid -json` and `-enable-shields-up -analyze-wfp -json` fail with `E_INVALIDARG` without creating the file, as before. In those two runs the only console difference is the source line number, address and thread ID in the WIL error text.

## Review 14a: JSON Schema files, batch 4a

Status: implemented 2026-12-06 on top of `e023785`, committed as `9865e15` after the full review passed. The user agreed the known gaps below on 2026-12-08 (D5).

Batch 4a is item 10, section 7 step 1 of [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md). It changes no console or JSON output; it describes the report that `ProfileJsonReport.cpp` already writes, and checks it.

- `schemas\`: the Draft 2020-12 root `fwdiagnose-report.schema.json`, `common.schema.json`, and full `data` schemas for `analyze_rules`, `clean_rules` and `analyze_inbound_rules`. The other four commands are validated at the envelope level only until batch 4b.
- `tests\Test-FwDiagnoseJsonSchemas.ps1` lints the schemas, validates the `ProfileJsonReportTests` captures and any real reports passed with `-ReportPath`, checks that broken copies are rejected (mutations), and checks coverage against `tests\schema-coverage.json`. `tests\Test-FwDiagnoseJsonSchemas.SelfTest.ps1` tests the validator as a black box.
- `ProfileJsonReportTests` copies every report it finishes, classed `conformance` or `helper`, when `FWDIAGNOSE_JSON_CAPTURE_DIR` is set ([TESTING-PLAN.md](TESTING-PLAN.md#json-schemas)). The tester's production-order `Conformance` tests fill the coverage gaps.
- The new stateless `RuleStatusAnalysis` module (`RuleStatusAnalysis.h`, `RuleStatusAnalysis.cpp`) has `AnalyzeRuleStatus`, which classifies a store's rules by status into one `RuleStatusResult`, and `GetRuleStatusConsoleLines`, which renders the per-category console lines from it. `StoreAllowsOnlyReadAccess`, `StoreFailedToLoad` and `SortRulesByName` moved there from `FirewallRules.cpp`. `CheckForRulesWithErrorStatus` and both test executables call it, so the conformance captures use production's own classifier.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| D1 | What coverage counts | Only `conformance` captures count toward coverage. Real reports passed with `-ReportPath` are still validated, but never count. |
| D2 | The null `profileName` predicate (2026-12-06 18:57) | The predicate looks in the diagnostics of a `firewallProfiles` entry, where a null profile is written, not in result-level diagnostics, which never have a profile. The gap is removed. |
| D3 | A store whose section failed (2026-12-06 19:16) | The batch 4a schema describes the writer as it is today: the store stays `completed` while the result and run are `partial`. Changing the store status, and keeping the literal value when a derivation fails, is item 14, a separate batch after 4a. |
| D4 | Tests that copied production logic (2026-12-06 22:37) | Fixed in this batch with the separate `RuleStatusAnalysis` module rather than inline functions in `FirewallRules.h`, to keep the analysis apart from the other `FirewallRules` header constructs. This follows "How each review is done" step 2 and the TESTING-PLAN decision that static functions tests need are declared in headers and made non-static. |
| D5 | The 26 known gaps (2026-12-08 20:34) | Agreed as listed below. The 25 WFP and app-package gaps are deferred to batch 4b, which adds their `data` schemas and conformance tests. The `ruleCount` gap on a `partial` store stays a known gap, because production cannot write it; the schema is not tightened. |

### Known gaps, agreed

The manifest lists 26 `knownGaps`, down from 58 ([TESTING-PLAN.md](TESTING-PLAN.md#json-schemas)):

- 25 for batch 4b: the WFP and app-package diagnostic codes and their diagnostic branches, the WFP operation values, and the `wfpLoadSubject` values. They are written only inside the data of an envelope-only command.
- `ruleCount` with store status `partial`: not reachable. `ruleCount` is written only for a store that loaded with no rules, and an interruption before the store is written records it as `failed`.

### Deferred follow-ups

- Existing `conformance` captures that break the classification rule (store subsets, the filter-ranking `limit` of 10 in summary captures, and mismatched findings in `TestAnalyzeRulesProductionOrderJson` and G2); listed in "Where we left off" in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md).
- The validator's work-folder check and delete is not atomic; a same-user process could change the folder in between. Non-blocking; listed in the same place.
- The `-analyze-rules` summary, count and verbose console block in `FirewallRules.cpp` is not unit-tested ([TESTING-PLAN.md](TESTING-PLAN.md)).

### On the development machine

An independent Debug and Release x64 rebuild of the committed source had 0 warnings, and all four test executables passed in both. The read-only `-analyze-rules` (with and without `-verbose`), `-analyze-inbound-rules` and `-analyze-wfp` reports completed and validated. The validator, with and without `-ReportPath`, checked 93 `conformance` and 30 `helper` captures and 1110 mutations, and met 198 of 224 coverage predicates; the self-test passed 17 of 17. The `-analyze-rules` console, with and without `-verbose`, was byte-identical to a binary built before the `RuleStatusAnalysis` change.

### Review round

Done. The full review (Vault with the code-structure review, bug-hunter, security-sdl) passed with one Low finding, the copied logic (D4). After the fix, the targeted re-review passed.

## Review 14b: item 14.0, local profiles whose name does not resolve

Status: implemented and reviewed 2026-12-09 on top of `071333b`, committed as `ede704e`. This is item 14.0 of [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md), designed in [ITEM14-DESIGN.md](ITEM14-DESIGN.md) section 8.

The defect: `CheckUnresolvedUserAccountRules` (`FirewallRules.cpp`) left a `ProfileList` key out of the local profiles when its account name did not resolve. A live user's Application-Isolation and Interface-Isolation rules were then reported as having no local profile, and `-clean-rules` offered to delete them.

- The new `BuildLocalProfiles` (`UserOwnerAnalysis.cpp`) builds the list from the key names. Every key counts as a local profile, even when its name does not resolve. The account name is used only for the debug trace.
- A key named `<SID>.bak` (the suffix in any case) counts as a profile for `<SID>`. Only one `.bak` is removed, and only from a name longer than 4 characters. Names that are equal without regard to case, or `<SID>` and `<SID>.bak`, are one profile, resolved once, at the first key's position and in its spelling.
- Each name that does not resolve is kept with the step and error (`LocalProfiles::nameFailures`, copied to `UserOwnerAnalysis::localProfileNameFailures` when the check completed). It is not an operation failure: `localProfileCheck` stays `completed`, and no status changes.
- `CheckUnresolvedUserAccountRules` now only reads the key names and passes its existing resolver to `BuildLocalProfiles`. The resolver prints the same debug lines as before.
- Schemas: `common.schema.json` adds the `local_profile_name_not_resolved` diagnostic code, its `diagnostic.allOf[22]` branch and `localProfileSubject`. In `analyze-rules.schema.json`, `userOwnerAnalysis.allOf[1]` (the `completed` branch) now allows `diagnostics`, but only with this code, and at least one entry. `clean_rules` uses the same definitions. `tests\schema-coverage.json` adds four predicates and raises the `conformance` capture floor from 93 to 97.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| D1 | Which keys are local profiles (design section 8; plan approved by the user 2026-12-08 22:05) | Every `ProfileList` key, whether or not its name resolves. Owners are still matched by a case-insensitive string comparison. |
| D2 | Name failures (design section 8) | One `info` diagnostic, `local_profile_name_not_resolved`, per failure, in `userOwnerAnalysis.diagnostics`, in summary and verbose. The section, store, result and run status do not change. |
| D3 | `operation` (Q1, 2026-12-08 20:44-20:51) | The literal API that failed, as called: `ConvertStringSidToSid` or `LookupAccountSidW`. |
| D4 | Order (2026-12-08, OQ-8 in the 21:45-21:57 decisions) | The diagnostics are in registry enumeration order. |
| D5 | `.bak` keys (2026-12-09 07:11) | "Be conservative and allow both": a key named `<SID>` or `<SID>.bak` means `<SID>` has a local profile. `subject.localProfileSid` holds the name without `.bak`, which is the name owners are matched against. |

### JSON

The Application-Isolation store of the verbose `analyze-rules-local-profile-name-not-resolved-verbose` capture (`TestLocalProfileNameFailureProductionOrderJson`). Its `ProfileList` has three keys: one resolves, the lookup of `S-1-5-21-1-2-3-2002` fails, and `NotASid-2003` is not a SID string. The rule owned by `S-1-5-21-1-2-3-2002` is not missing a local profile; the rule owned by `S-1-5-21-1-2-3-2004`, which has no key, still is:

```json
"userOwnerAnalysis": {
  "status": "completed",
  "localUserOwnerRuleCount": 2,
  "unresolvedSidRuleCount": 0,
  "localProfileCheck": "completed",
  "missingLocalProfileRulesRecreated": true,
  "missingLocalProfileRuleCount": 1,
  "unresolvedSidRules": [],
  "missingLocalProfileRules": [ { "ruleId": "{n-no-profile}", ..., "localUserOwnerSid": "S-1-5-21-1-2-3-2004", "domain": "CONTOSO", "user": "bob" } ],
  "diagnostics": [
    {
      "code": "local_profile_name_not_resolved",
      "message": "The local profile's ProfileList key did not resolve to an account name; a rule owner whose account name resolved and that matches localProfileSid is not reported as missing a local profile.",
      "subject": { "localProfileSid": "S-1-5-21-1-2-3-2002", "property": "localProfiles" },
      "operation": "LookupAccountSidW",
      "severity": "info",
      "error": { "domain": "hresult", "code": 2147944122, "hex": "0x800706BA" }
    },
    {
      "code": "local_profile_name_not_resolved",
      "message": "...",
      "subject": { "localProfileSid": "NotASid-2003", "property": "localProfiles" },
      "operation": "ConvertStringSidToSid",
      "severity": "info",
      "error": { "domain": "hresult", "code": 2147943737, "hex": "0x80070539" }
    }
  ]
}
```

- `diagnostics` is written only when there is at least one name failure, and only when `localProfileCheck` is `completed`.
- `error` is never `null` in this diagnostic. `localProfileSid` is not empty, and need not be a valid SID string.
- The message says only what is true for every owner: an owner whose own account name did not resolve is still in `unresolvedSidRules`, whatever the profile list holds.

### Console

- No new line in summary or verbose output. On a machine where every profile name resolves, the console and the JSON are unchanged.
- The debug trace (`g_debugOutputEnabled`, which no switch enables) keeps its `Local profile SID:` lines in the same format. For a `<SID>.bak` key it shows `<SID>`.
- On a machine where a profile name does not resolve, that profile's rules with a resolved owner are no longer reported under "no local profile", and `-clean-rules` no longer offers them for deletion. In summary mode, if they were the only owner findings, the owner block is no longer printed. The exact before and after is in [ITEM14-DESIGN.md](ITEM14-DESIGN.md) section 8.

### On the development machine

The independent build, on the final revision (2026-12-09):

- Debug x64 rebuild: 0 warnings, 0 errors. `NormalizedStringTests` had 0 failures, `FirewallRulePrintTests` 1932 checks with 0 failures, `ProfileJsonReportTests` passed, and `WfpEventPrintTests` 8 checks with 0 failures.
- The validator exited 0: 97 `conformance` and 32 `helper` captures, 1168 mutations, 202 of 228 coverage predicates met, and the 26 known gaps. The self-test passed 17 of 17.
- A base binary of `071333b` and the new binary were run back to back, elevated: `-analyze-rules`, `-analyze-inbound-rules` and `-analyze-wfp`, each with and without `-verbose`. All 12 stdout and stderr pairs were byte-identical.
- The 5 README `-json` commands gave reports that were identical after removing the run ID and times, and they validated. No profile name failed on this machine, so these runs do not show the fix.

Fail-before: the new tests call new functions, so they do not compile at `071333b`. With only the `.bak` removal taken out of a scratch copy, 22 of the 23 new `FirewallRulePrintTests` checks fail, and 6 of the 13 check executions of `TestLocalProfileBakKeyProductionOrderJson` fail.

### Review round

Done.

- The full review passed: Vault with the code-structure review, bug-hunter, security-sdl, a separate security review that found no vulnerabilities, and an independent build. Vault found a stale test comment (Low). bug-hunter found that a profile whose only key was `<SID>.bak` did not match its owner `<SID>` (Low); the user's `.bak` decision (D5) followed.
- The targeted re-review of the `.bak` change: security-sdl and bug-hunter passed, and bug-hunter's finding was closed. Vault found three issues: the diagnostic message and schema description claimed that a matching owner is never reported as missing, which is false when the owner's own lookup failed (Medium); the `.bak` conformance capture paired a failed name lookup with a resolved owner for the same SID, which production would not write (Low); and a header comment and a fail-before count were wrong (Low). The wording was fixed, and the tester rewrote the capture to use the real `ConvertStringSidToSidW` and a lookup that resolves every SID.
- The second targeted re-review passed, with every finding closed, and the independent build of that revision passed.
- The advisory Agency review was not run; the session did not allow the `git worktree` or `git apply` it needs.

### Limitations and follow-ups

- Not tested: a real `LookupAccountSidW` failure on a live machine, and live `-clean-rules`, which needs a dedicated VM and the user's approval.
- An owner whose own account lookup fails for an operational reason is still reported as unresolved and offered for deletion. That is C3, fixed in item 14.3 (Review 14c).
- Follow-up (Low, existing pattern): `wil::unique_sid` frees with `FreeSid`, but `ConvertStringSidToSid` memory must be freed with `LocalFree`. Item 18 in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md) lists the places.

## Review 14c: item 14.3, operational lookup errors are not checked, not deleted

Status: implemented on top of `ede704e` and committed as `11be9db`; reviewed and validated 2026-12-10. One test case from the review, and these docs, are to be committed. This is item 14.3 of [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md), designed in [ITEM14-DESIGN.md](ITEM14-DESIGN.md) sections 4.3 and 7 (Q1, Q10, Q12, OQ-2/3/4/7/8).

The defect (C2, C3): a `FindFirstFileExW` or owner lookup that failed for an operational reason (a network error, an unreachable domain controller, low memory) was reported as a missing file or an unresolved owner, and `-clean-rules` offered to delete the rule.

- Two `noexcept` classifiers in `NormalizedFirewallRule.*` decide whether a failure is an expected absence or an operational error. `GetFileLookupFailureKind`: only `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_INVALID_DRIVE` and `ERROR_INVALID_NAME` mean absent (Q10). UNC errors are not checked, and an existing folder written with a trailing `\` stays missing. `GetUserOwnerLookupFailureKind`: only `ERROR_INVALID_SID` or `ERROR_INVALID_PARAMETER` from `ConvertStringSidToSid`, and `ERROR_NONE_MAPPED` from `LookupAccountSidW`, mean unresolved.
- `RecordFileLookupFailure` and `RecordUserOwnerLookupFailure` record the result on the rule. An operational error leaves `local_application_exists` or `successfully_resolved_user_name` unset, so the rule is not checked. Both deletion paths skip unset results, so it is never offered for deletion.
- `AnalyzeApplicationRules` adds such a rule to `uncheckedApplicationRules` (reason `FileLookupFailed`). `AnalyzeUserOwnerRules` adds it to the new `UserOwnerAnalysis::uncheckedSidRules`.
- Schemas (`analyze-rules.schema.json`, used by `clean_rules` too): `operation` on application entries, required with `file_lookup_failed` and forbidden otherwise; `uncheckedSidRuleCount` and `uncheckedSidRules` in `userOwnerAnalysis`, with the section `partial` exactly when the list is not empty. `tests\schema-coverage.json` adds eight predicates and raises the `conformance` capture floor from 97 to 103.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| D1 | API names (Q1, 2026-12-08) | Every operational failure writes `operation`, the literal API as called, and `error`, in summary and verbose. |
| D2 | Absent list (Q10, 2026-12-08 21:06) | The four errors above; UNC errors are not checked; a folder with a trailing `\` stays missing. |
| D3 | File reason (OQ-2) | One reason, `file_lookup_failed`, in both `missingApplicationRules` and `uncheckedApplicationRules`; every such entry has `operation: FindFirstFileExW` and `error`; other reasons have no `operation`. |
| D4 | Owner list (OQ-3, OQ-4) | `uncheckedSidRules` / `uncheckedSidRuleCount`, always written, in summary and verbose. Entries have `operation` and `error`, and no `reason`. |
| D5 | WOW64 (OQ-7, 2026-12-08 21:56) | `uncheckedApplicationRules` and its count are still written where the check is skipped (item 16 will fill them). |

### JSON

The Local store of the verbose `analyze-rules-unchecked-lookups-verbose` capture (`TestUncheckedLookupsProductionOrderJson`), rule text keys trimmed:

```json
"applicationAnalysis": {
  "status": "partial",
  "applicationRuleCount": 2,
  "missingApplicationRuleCount": 1,
  "uncheckedApplicationRuleCount": 1,
  ...
  "uncheckedApplicationRules": [
    { "ruleId": "{l-app-net}", "name": "Network app rule", ..., "application": "\\\\fwdiagnose-test-server\\share\\app.exe",
      "reason": "file_lookup_failed", "operation": "FindFirstFileExW",
      "error": { "domain": "hresult", "code": 2147942453, "hex": "0x80070035" } }
  ],
  "missingApplicationRules": [
    { "ruleId": "{l-app-absent}", "name": "Absent app rule", ..., "application": "C:\\FwDiagnoseTest-missing\\app.exe",
      "reason": "file_lookup_failed", "operation": "FindFirstFileExW",
      "error": { "domain": "hresult", "code": 2147942403, "hex": "0x80070003" } }
  ]
},
"userOwnerAnalysis": {
  "status": "partial",
  "localUserOwnerRuleCount": 1,
  "unresolvedSidRuleCount": 0,
  "uncheckedSidRuleCount": 1,
  "localProfileCheck": "not_applicable",
  "missingLocalProfileRulesRecreated": false,
  "uncheckedSidRules": [
    { "ruleId": "{l-own-convert}", "name": "Convert owner rule", ..., "localUserOwnerSid": "S-1-5-21-1-2-3-3003",
      "operation": "ConvertStringSidToSid",
      "error": { "domain": "hresult", "code": 2147942408, "hex": "0x80070008" } }
  ],
  "unresolvedSidRules": [],
  "missingLocalProfileRules": []
}
```

### Console

Only a lookup that fails operationally changes the console; on a healthy machine it is byte-identical.

- Application analysis: the rule leaves `count of rules with an application exe referencing non-existing file` (and its verbose row) and is counted under `count of rules with an application exe that could not be checked`, in summary and verbose, with the row `Application-exe:  '<app>'  (FindFirstFileExW failed (0x...)) [Rule Name:  <name>]`.
- SID owner analysis: the rule leaves `count of rules with LocalUserOwner SID referencing unresolved SID` (and its verbose `Unresolved SID` row). A new block, in summary and verbose, after the unresolved count and the local-profile count: `count of rules with LocalUserOwner SID that could not be checked: M`, with one `Unchecked SID:  '<sid>'  (LookupAccountSidW failed (0x...))  [Rule Name:  <name>]` row each (or `ConvertStringSidToSid failed`). In summary mode the owner block now prints when unchecked owners are its only finding.
- `-clean-rules` prompts no deletion for these rules; a deletion header disappears when they were its only rules.
- The debug and verbose trace lines and the WOW64 skip line are unchanged.

### On the development machine

Run 2026-12-10, on a new machine, with one combined review in place of the separate reviewers:

- Debug x64 solution build of `11be9db`: warning-clean. `NormalizedStringTests` 0 failures, `FirewallRulePrintTests` 1987 checks (1988 with the review's added case) with 0 failures, `ProfileJsonReportTests` passed, `WfpEventPrintTests` 8 checks with 0 failures.
- The validator (PowerShell 7) exited 0 with `-ReportPath`: 103 `conformance` captures, 1209 mutations, 210 of 236 coverage predicates met, and the 26 known gaps; the 4 real reports below validated. The self-test passed.
- A base binary of `ede704e` and the new binary were run back to back, elevated: `-analyze-rules` and `-analyze-inbound-rules`, each with and without `-verbose`, with `-json`. All 4 console pairs were byte-identical. No lookup failed operationally on this machine, so these runs do not show the fix.

### Review round

Done. One combined review (correctness, contract and security) of `ede704e..11be9db` found no blocking or important issues. It confirmed the classifiers, that neither deletion path can reach an unchecked rule, the writer against D1-D5, the schemas and manifest against the writer, the 14.0 local-profile logic unchanged, and that the tests call production code. Its one Minor finding, that the Q10 decision for an existing folder with a trailing `\` was not tested, is fixed: `TestNormalizedRuleMissingApplicationIsMissing` now checks that folder through the real `FindFirstFileExW`, the classifier and `AnalyzeApplicationRules`.

### Limitations and follow-ups

- Not tested: a real operational `FindFirstFileExW` or `LookupAccountSidW` failure on a live machine, and live `-clean-rules`, which needs a dedicated VM and the user's approval.
- `clang-format --dry-run` with the Visual Studio 18 LLVM reports existing violations in `tests\FirewallRulePrintTests.cpp` (from line 4145 on, in code from earlier commits, including 14.3's). They are not reformatted here; check whether this clang-format version differs from the one used before.

## Review 14d: Batch A, status rollup, failed derivations, items 17 and 18

Status: implemented on top of `a2fdee0`, reviewed and validated 2026-12-11; uncommitted, awaiting the user's commit. This is Batch A of [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md): items 14.1 and 14.2, item 18, item 17 for the rule commands, and the deferred capture fixes. The design is [ITEM14-DESIGN.md](ITEM14-DESIGN.md) Revision 4, approved by the user on 2026-12-10 with the renames and the wider section rule, and run scope option B.

- 14.1 status rollup: at every level `completed` means nothing failed, `partial` means something failed but some data was collected, and `failed` means nothing was collected. A `completed` store becomes `partial` when a member section is `partial` or `failed`, or when `ruleTextResolutionFailures` or `propertyFailures` is not empty. A rule result with no profile and no collected store is `failed`. The run-level rule applies only to runs that contain only rule-command results (option B); other commands wait for Batch C.
- 14.2 failed derivations keep the raw value, the API and the error:
  - Each entry with a failed package-ID derivation writes `packageIdFailures`; `packageIdError` is removed, and `schemaVersion` stays `1.0`.
  - Each store writes `propertyFailures`, one record per rule and failed property (`packageId`, `localUserOwner`), so failures in rules no section lists are still reported.
  - Inbound entries write `localUserOwnerSid` and, after an operational owner-lookup failure, `userResolution`.
  - Row 10: the installed-package SID convert step writes `operation ConvertSidToStringSidW`. Row 2a: an environment expansion failure writes `operation ExpandEnvironmentStringsW`.
- The section rule: every section that writes an entry with a failed derivation is `partial`, including `duplicateAnalysis`, the inbound section and the cleanup.
- Item 18: `ConvertStringSidToSid` SIDs are held in WIL's `wil::unique_any_psid`, which frees with `LocalFree`, at `FirewallRules.cpp:383`, `NormalizedFirewallRule.cpp:1598` and the test at `tests\ProfileJsonReportTests.cpp:5065`.
- Item 17 (rule commands): a `skipped` store or a store with `ruleCount` writes no `diagnostics`; a `not_present` inbound store writes neither failure list. The other commands are Batch C.
- The deferred capture fixes: the G1/G2 captures write all ten stores, and the G2 backing rules are repaired, so no capture breaks the classification rule.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| D1 | Rollup (Q1-Q3) | Expected outcomes are findings, not failures; `not_present` is not collected data; every rule-text failure is a failure. |
| D2 | Names (approval, 2026-12-10) | Per-entry `packageIdFailures` (was `packageIdDerivation`); store list `propertyFailures` (was `propertyDerivationFailures`); `PropertyFailure`, `PropertyFailureScope`, `GetPropertyFailures`, `WritePropertyFailuresJson`, the common def `propertyFailure`. |
| D3 | Section rule (approval, 2026-12-10) | Every section that writes an entry with a failed derivation is `partial` (`EntryHasDerivationFailure`, `RuleHasDerivationFailure`). |
| D4 | `packageIdError` (Q9) | Removed; `packageIdFailures` (`{status, diagnostic}`, code `package_id_not_derived`) replaces it. `schemaVersion` stays `1.0`, because `-json` has not been released. |
| D5 | Run scope | Option B: only rule-only runs use the new run rule. |
| D6 | API names (Q1) | Every new `operation` is the literal API. Existing step names (for example `derive_app_container_sid`) stay until item 15 (Batch B). |

### Deviations from the design

- `ReportRuleTextResolutionFailures` has a third parameter, `PropertyFailureScope`.
- `GetPropertyFailures` sorts by rule name, then rule ID.
- The API-name constants are in `NormalizedFirewallRule.cpp`, not `UserOwnerAnalysis.cpp`, because `WfpEventPrintTests` does not link `UserOwnerAnalysis.cpp`.
- A package `sidFailures` diagnostic's `operation` names the step that failed (`ConvertSidToStringSidW` or `derive_app_container_sid`).
- The schemas write "a failed entry makes the section `partial`" as "a `completed` section has no failed entry", because the validator lint allows only `properties`, `const`, `enum` and `required` in an `if`.
- New common defs: `packageIdSubject`, `localUserOwnerSubject`, `entryWithFailedDerivation` and its inbound and cleanup variants.
- A store with `ruleCount` may not have `diagnostics`; inbound `userResolution` requires `localUserOwnerSid`.
- `applicationAnalysis.then` and `.else` moved into `allOf.0`; the coverage predicates are renamed to match.

### Defect found during integration

The `userOwnerAnalysis` `allOf` in `analyze-rules.schema.json` (`localProfileCheck` `completed` or `not_applicable` with `uncheckedSidRuleCount 0`) required `status: completed`, which rejected the section rule's `partial`. It now also allows `partial` when an entry in `unresolvedSidRules` or `missingLocalProfileRules` has a failed derivation, or in summary output, which omits `unresolvedSidRules` and keeps the evidence in the store's failure lists ([ITEM14-DESIGN.md](ITEM14-DESIGN.md) section 3.8.2).

The design also said in section 2.6 that `analyze-rules-empty-access-denied` becomes `failed`; the table, the code and the test keep `partial`, because a run with no results keeps today's logic. The design text is corrected.

### JSON

The inbound store of the `inbound-user-resolution-summary` capture (`TestInboundUserResolutionJson`), one of two failures shown. The owner SID could not be converted, so the section and the store are `partial`:

```json
"propertyFailures": [
  { "ruleId": "{u-convert}", "property": "localUserOwner", "raw": "S-1-5-21-1-2-3-3002",
    "diagnostic": {
      "code": "local_user_owner_not_resolved",
      "message": "The rule owner's account name could not be looked up because of an error; the rule owner was not checked.",
      "subject": { "property": "localUserOwner", "localUserOwnerSid": "S-1-5-21-1-2-3-3002" },
      "operation": "ConvertStringSidToSid",
      "severity": "warning",
      "error": { "domain": "hresult", "code": 2147942414, "hex": "0x8007000E" } } },
  ...
],
"status": "partial"
```

In `section-rule-analyze-summary` (`TestDerivationFailureSectionsProductionOrderJson`), two duplicate rules in the AppContainer store fail their package ID, one at `DeriveAppContainerSidFromAppContainerName` and one at `ConvertSidToStringSidW`. `applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis` and `duplicateAnalysis` are `partial`, the store, result and run are `partial`, and `filterRankings` stays `completed`.

### Console

No change. Batch A changes only the JSON. Item 15 (Batch B) is the next console change.

### On the development machine

Run 2026-12-11 (Debug x64 unless stated):

- Builds: the full solution is warning-clean; `FwDiagnose` Release x64 and Debug ARM64 are warning-clean.
- Tests: `FirewallRulePrintTests` 1988 checks, `WfpEventPrintTests` 8 checks, `NormalizedStringTests` 0 failures, `ProfileJsonReportTests` passed. New tests: `TestRollUpJsonStoreStatus`, `TestDerivationFailureHelpers`, `TestDerivationFailureSectionsProductionOrderJson`, `TestInboundUserResolutionJson`; new cases for a package-ID failure at the convert step, an inbound owner failure at `ConvertStringSidToSid`, and a convert-step SID failure in the degraded capture.
- The validator with 4 real `-ReportPath` reports: no failures. 116 `conformance` and 35 helper captures (was 103 and 32), 1338 mutations (was 1209), 245 of 271 coverage predicates met (was 210 of 236), and the 26 known gaps. The self-test passed.
- Console: a base binary of `a2fdee0` was built in a temporary worktree. Base and head were run back to back with `-analyze-rules` and `-analyze-inbound-rules`, each with and without `-verbose`: all 4 outputs are byte-identical (`fc /b`). A first comparison taken hours apart differed only because the machine's firewall rules changed in between (an Edge mDNS rule was added). `-?` with `-json` differs only in the WIL source path, line and address of the parameter-error message. `-clean-rules` was not run, because it changes firewall state. The artifacts are in `x64\Debug\compare-a2fdee0\`.
- `clang-format` was applied only to changed lines.

### Review round

Done. The design had a rubber-duck review (1 blocking, 3 important and 1 minor finding), all fixed before the user's approval. Two agents implemented it in parallel with disjoint file ownership: production code and schemas, and tests, coverage and mutations. One combined review (correctness, contract and security) found no issues.

### Limitations and follow-ups

- One mutation did not run: no capture has a cleanup duplicate `rules[]` record with `packageIdFailures`. Add one.
- Batch B is item 15: literal API names for the existing step names, across all commands. It changes the console.
- Batch C: the 14.1 rollup and item 17 for the other commands.
- Not tested: a real derivation failure on a live machine, and live `-clean-rules`.
- The existing `clang-format` violations in `tests\FirewallRulePrintTests.cpp` (from line 4145 on, Review 14c) remain.