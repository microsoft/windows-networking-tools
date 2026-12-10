# Item 14 design proposal: Revision 3 (Q1, Q10 and Q12 decided 2026-12-08; Q2-Q9 and Q11 open; 14.0 committed as `ede704e`, 14.3 as `11be9db`)

- **Workflow:** `os:squad:forge`, ID item14-design.
- **Repository:** `windows-networking-tools`, branch `khorton/FirewallRuleAnalysis`, HEAD `5622288` (code at `9865e15`). Paths are relative to `FwDiagnose\`.
- **Scope:** a proposal only. No repo file was edited, and nothing was built or run.
- **Revision 1:** kept in the session worker folder only (`design-rev1.md`); this file is revision 3.
- **Legend:** **[F]** = a fact read in the source for this revision. **[I]** = an inference.

## Revision 3 changes (plan-gate re-review)

| Point | Change |
|---|---|
| 1 (B1, blocking) | A section that contains a failed derivation is now `partial`. `packageAnalysis` is lowered by rule package-ID failures in the rules it analyzed. Inbound `inboundRuleAnalysis` is lowered by any rule-text or property-derivation failure in a rule it examined. Changed: section 4.2 status table, section 4.4 (rewritten), section 2.7 and section 5 schema (`inboundRuleAnalysis.status` becomes `enum [completed, partial]`, plus store-level `if`/`then` links), and tests. Q5 dropped; the exemption is listed only as an alternative the user could choose, recommended against (section 4.4). |
| 2 (blocking) | The run-level rule is mandatory in 14.1 (section 2.6): `StoppedEarly` with collected data gives `partial`, and `failed` only when nothing was collected. Q4 removed; questions renumbered. |
| 3 | section 8 console before/after corrected. In summary mode, removing the last owner findings suppresses the whole owner summary block (`UserOwnerAnalysis.cpp:93-96`). Under `-debug`, each corrected rule gains a "Rule with a SID matching a local profile" line (`FirewallRules.cpp:537-550`, driven by `UserOwnerAnalysis.cpp:63`). |

## Revision 2 changes (plan-gate feedback)

| Point | Change |
|---|---|
| B1 | Q1 reversed. A failed derivation that keeps the raw value means "something failed, data collected" = `partial`, and that rolls up to section, store and result. **[F]** Inbound writes its section as `completed` (`ProfileJsonReport.cpp:2381`) and sets the store status after attaching it (`2485-2490`). One shared rollup, `RollUpJsonStoreStatus(store)`, takes an existing store object. It is called after the store's initial status is set, from every path that attaches a section, including inbound (section 2). |
| B2 | Failed deletions now make `cleanup` `partial` (section 2.4). **[F]** Today the status depends only on interruption (`2685`). The per-action `outcome` is computed at `2649-2658`. |
| B3 | A rule-command result is `failed` only when nothing was collected (section 2.5). **[F]** `RecordProfileJsonFailure` forces `failed` (`1585`). Finalization keeps it (`1411-1418`). The stores are still processed afterward (`FwDiagnose.cpp:724-728`; the catch at `FirewallRules.cpp:1130-1135`). G1(c) and `status-analyze-profile-failure` change. |
| B4 | Installed-package SID derivation added to the audit (row 10). The failed step is carried through `AppContainers.h:63-68,85-126`, `AppPackageReferenceAnalysis.h:52-54`, `AppContainers.cpp:87-93,229-240` and `PackageAnalysis.h:50-55`, so JSON can write `convert_sid_to_string` as well as `derive_app_container_sid`. |
| B5 | Audit rows 2 and 3 corrected. Two changes: a store-level `propertyDerivationFailures` array, written in summary and verbose (section 4.2), so failure evidence does not depend on the verbose lists; and an expected-outcome / operational-error split for file lookup and owner lookup (section 4.3). |
| Non-blocking | `ruleDetails` (`1699`) and `inboundRuleAnalysis` (`2381`) are covered by the shared rollup. Existing captures, including G1(a) and G1(c), are regenerated as part of 14.1. Clean stores get the `cleanup` constraint (`clean-rules.schema.json:32-40`). 14.2 now depends on 14.1. |
| Item C | Rewritten as a separate bug-fix proposal (section 8), which may go ahead of 14.1. It states the exact console change. Siblings C2 (file lookup) and C3 (owner lookup) are deletion-path risks of the same kind, each needing its own decision. |

---

## 1. Facts: how status is written today

### 1.1 Result and run

- **[F]** Results start as `partial` (`ProfileJsonReport.cpp:313`).
- **[F]** `FinishProfileJsonReport` (`1411-1431`):
  - a result marked `failed` stays `failed` (comment at `1411`, check at `1416`);
  - any other result is `completed` when `IsJsonResultComplete`, otherwise `partial` (`1418`);
  - the run is `failed` when `StoppedEarly`, `completed` when the exit code is 0 and every result is completed, otherwise `partial` (`1426-1431`).
- **[F]** `IsJsonResultComplete` (`437-520`) is false when any store has a status outside `completed`/`not_present`/`skipped` (`484-490`), any member object with status `partial`/`failed` (`492-505`), or any `error` store diagnostic (`507-...`). It does not look at arrays, such as `ruleTextResolutionFailures`.
- **[F]** `RecordProfileJsonFailure` (`1570-1592`) with a command sets the result to `failed` and appends `firewall_profile_collection_failed`. Its only production caller with a command is `FirewallRules.cpp:1133`, inside `ProcessFirewallPolicy` (`998-1137`). `FwDiagnose.cpp:724-728` then still calls `ProcessFirewallRules()`, so stores are written into a result that is already `failed`.

### 1.2 Stores and sections

| Object | Writer | Status today | Attach / assign |
|---|---|---|---|
| Store record | `WriteFirewallRuleStatusJson` `1598-1700` | `not_present` `1618`; load failure via `SetJsonStoreLoadFailure` `395-421`; `skipped` `1627`; otherwise `completed` `1632` | `ruleDetails` (no status) set at `1699`; store appended `1702` |
| `applicationAnalysis` | `WriteApplicationAnalysisJson` `1703-1789` | `skipped` (WOW64) `1765`; `partial` when there are `uncheckedApplicationRules` `1770-1773`; otherwise `completed` | `1788` |
| `packageAnalysis` | `WritePackageAnalysisJson` `1792-1893` | `failed` (`app_packages_not_loaded`) `1799-1812`; `partial` when a family-name SID failed `1844-1851` | `1812`, `1892` |
| `userOwnerAnalysis` | `WriteUserOwnerAnalysisJson` `2052-2142` | `partial` only when `localProfileCheck == Failed` `2065-2068` | `2142` |
| `filterRankings` | `WriteFilterRankingsJson` `2160-2219` | `failed`/`completed` from `filtersLoadResult` `2168` | `2183`, `2218` |
| `duplicateAnalysis` | `WriteDuplicateAnalysisJson` `2237-2292` | always `completed` `2252` | `2291` |
| `ruleTextResolutionFailures` | `WriteRuleTextResolutionFailuresJson` `2497-2531` | array, no status; written in summary and verbose | `2530` |
| `cleanup` | `WriteCleanupJson` `2534-2701` | `partial` only when interrupted `2685` | `2700` |
| Inbound store | `WriteInboundProfileAnalysisJson` `2335-2495` | section `completed` `2381`; store `not_present`/`completed` `2487-2489`, set **after** the section is attached `2485` | appended `2491` |
| Interrupted store | `WriteStoreInterruptedJson` `2756-2805` | new record `failed` `2791`, or `completed` -> `partial` `2794-2798` | |

### 1.3 Console

- **[F]** No JSON writer prints.
- **[F]** The console prints come from `FirewallRules.cpp`:

  | Output | Lines |
  |---|---|
  | Rankings | `273-274` |
  | Duplicates | `294-297` |
  | Applications | `308-311` |
  | Packages | `334-337` |
  | Owners | `554-557` |
  | Rule text (`ReportRuleTextResolutionFailures`) | `573-578` |
  | Status | `595` |
  | Inbound | `1422-1432` |
  | Deletion prompts | `DeleteUnresolvedUserAccountRules`, `UserOwnerAnalysis.cpp:~180-300` |

- 14.1 and 14.2 change JSON only. section 8 (item C, and C2/C3 if approved) changes the console, and the change is stated exactly there.

---

## 2. Status rollup design (14.1)

### 2.1 Rule being implemented

- **At every level:**
  - `completed` = nothing failed;
  - `partial` = something failed, but some data was collected;
  - `failed` = nothing was collected.
- **Store whose rules were read:** it becomes `partial` when either
  - one of its sections is `partial` or `failed`, or
  - it records a property derivation failure (`ruleTextResolutionFailures`, or 14.2's `propertyDerivationFailures`, is non-empty).
- **Stores that were not read:** `not_present`, `not_collected`, `failed` and `skipped` stores are never lowered.

**Interpretation needing confirmation (Q1):** an expected outcome of a lookup is a finding, not a failure. Examples: the file does not exist, the account does not exist, the SID string is malformed. A failure is an operational error that kept the property from being derived (section 4.3).

### 2.2 Shared rollup

The helper is file-local in `ProfileJsonReport.cpp`, after `GetJsonStoreObject` (`384-390`):

```cpp
// Lowers a completed store to partial when one of its sections is partial or failed, or when it records a
// property that could not be derived. The sections keep their own status. Reads only the store's own members.
void
RollUpJsonStoreStatus(const JsonObject& store)
{
    if (store.GetNamedString(L"status") != L"completed")
    {
        return;
    }
    for (const auto& member : store)
    {
        const auto value = member.Value();
        const std::wstring_view key = member.Key();
        const bool lowers =
            value.ValueType() == JsonValueType::Object
                ? [&] {
                      const auto section = value.GetObject();
                      if (!section.HasKey(L"status")) return false;
                      const std::wstring_view status = section.GetNamedString(L"status");
                      return status == L"partial" || status == L"failed";
                  }()
                : value.ValueType() == JsonValueType::Array &&
                      (key == L"ruleTextResolutionFailures" || key == L"propertyDerivationFailures") &&
                      value.GetArray().Size() > 0;
        if (lowers)
        {
            store.SetNamedValue(L"status", String(L"partial"));
            return;
        }
    }
}

void
SetJsonStoreSection(PCWSTR command, FW_STORE_TYPE storeType, PCWSTR key, const IJsonValue& section)
{
    const auto store = GetJsonStoreObject(command, storeType);
    store.SetNamedValue(key, section);
    RollUpJsonStoreStatus(store);
}
```

**Call sites.** In every case the rollup runs after the store's initial status has been set:

| Writer | Change |
|---|---|
| The 9 attach calls in section 1.2 (`1788, 1812, 1892, 2142, 2183, 2218, 2291, 2530, 2700`) | Become `SetJsonStoreSection(...)` |
| `WriteFirewallRuleStatusJson` | `RollUpJsonStoreStatus(store)` just before the append at `1702`. It is a no-op today (`ruleDetails` has no status), but it covers that path for the future |
| `WriteInboundProfileAnalysisJson` | `RollUpJsonStoreStatus(store)` after the status assignment at `2487-2489` and before the append at `2491` |
| 14.2's `WritePropertyDerivationFailuresJson` | Goes through `SetJsonStoreSection` |

- **One result, no re-query.** The rollup reads only JSON objects the writers have just built from their single analysis result, already in memory. Nothing is derived again, and the firewall, registry, WFP and package inventory are not queried again. It is idempotent.
- **`WriteStoreInterruptedJson`:** unchanged. It only lowers `completed` (`2794-2798`), so a store the rollup already made `partial` keeps `partial` and still gets `store_analysis_interrupted`.
- **`IsJsonResultComplete`:** unchanged. Its section walk (`492-505`) becomes redundant for these commands but still guards other commands.

### 2.3 Rule text failures now lower the store (B1)

- **[F]** `ruleTextResolutionFailures` is written in summary and verbose (`2510-2531`, called from `ReportRuleTextResolutionFailures`, `FirewallRules.cpp:573-578`, and inbound `1433`). Through the rollup, a non-empty array makes the store `partial`, and through `IsJsonResultComplete` (`484-490`) the result `partial`.
- **[I] Real-world effect:** any machine with a rule whose string resource cannot be loaded (for example, an app that was uninstalled) now reports a `partial` store, result and run where today it reports `completed`. This follows the decision, but it is a visible change; see Q2.

### 2.4 Cleanup (B2)

- **`WriteCleanupJson` `2683-2685`:**
  `status = FAILED(interruption) || counts.failed > 0 ? partial : completed`.
  - The counts are computed from `CountCleanup`, which already reads `DeletionOutcome::Failed` (`RuleDeletion.h:~114-130`), so no new data is needed.
- **No new diagnostic.** The evidence is already written in summary and verbose:
  - each failed action has `outcome: failed` plus `error` (`2649-2658`, `2676-2679`);
  - the section has `counts.failedCount` (`534`).
- **Not failures** (user choices, not errors): declined, skipped and `end_of_input`.
- The store becomes `partial` through `SetJsonStoreSection` (`2700`).
- **[I]** The run is already `partial` today: a failed deletion calls `RecordOperationFailure`, so the exit code is nonzero (`UserOwnerAnalysis.cpp:289-294`).

### 2.5 Result `failed` only when nothing was collected (B3)

- **Change in `FinishProfileJsonReport` (`1411-1419`):** for results whose command is `analyze_rules`, `clean_rules` or `analyze_inbound_rules`:
  - when the result is `failed` but `JsonRuleResultCollectedData(result)` is true, the "failed stays failed" rule no longer applies;
  - the result then takes `partial`, because `IsJsonResultComplete` is false while the result diagnostic is present.
- **`JsonRuleResultCollectedData`** is true when either
  - `data.firewallProfiles` is non-empty, or
  - any `data.stores[]` has status `completed` or `partial`.
- **Not counted as collected:** `not_present` (Q3: is "the RSOP file is absent" collected data?), `skipped`, `not_collected` and `failed`.
- `RecordProfileJsonFailure` is unchanged and still marks the result `failed` when called. The decision moves to finalization because the stores are written after the failure (`FwDiagnose.cpp:724-728`).
- **Other commands are unchanged.** `list_app_packages` `1974`, `analyze_wfp` `3254, 3317`, and `shields_up_change` `3448` are out of item 14's scope; see Q8.

### 2.6 Run level (mandatory in 14.1)

- **[F]** The run is `failed` whenever it `StoppedEarly` (`1429`).
- **[F]** `status-analyze-stopped-early` expects `{result completed, run failed}` (`ProfileJsonReportTests.cpp:6184-6186`).
- **Change** (`FinishProfileJsonReport` `1426-1431`): the run is
  - `failed` only when nothing was collected: no result is `completed` or `partial`, and `JsonRuleResultCollectedData` is false for every rule-command result;
  - `partial` when it stopped early (or otherwise failed) after collecting data;
  - `completed` as today.
- This uses only the result objects already finalized above it: one pass, no re-query.
- **Tests:**
  - `status-analyze-stopped-early` changes to `{result completed, run partial}`;
  - add a stopped-early case with no data collected, which gives run `failed`;
  - update the envelope tests that assert run `failed` after a stop with data.

### 2.7 Schema (14.1)

| File | Change |
|---|---|
| `analyze-rules.schema.json` `ruleStoreBase` (`39-160`) | Rewrite the description (`40`). Add `allOf[3]`: `if {status: const completed}` `then`  -  each of `applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis`, `filterRankings`, `duplicateAnalysis` has `properties.status.not.enum [partial, failed]`, and `ruleTextResolutionFailures` (plus 14.2's `propertyDerivationFailures`) has `maxItems: 0` |
| `clean-rules.schema.json` `cleanRuleStore` (`32-40`) | Add an `allOf` with the same `if completed then cleanup.status not partial` |
| `clean-rules.schema.json` `cleanup` (`72-128`) | `then`: replace `required diagnostics, minItems 1` with `anyOf [ {required diagnostics, diagnostics.minItems 1}, {counts.failedCount.minimum 1} ]`. `diagnostics.items.code` stays `const cleanup_interrupted`. `else` adds `counts.failedCount const 0` |
| `analyze-inbound-rules.schema.json` `inboundStore` (`22-77`) | Add `allOf`: `if completed then ruleTextResolutionFailures maxItems 0` (and `propertyDerivationFailures` in 14.2). `inboundRuleAnalysis.status` (`84-86`) changes from `const completed` to `enum [completed, partial]`. Add `if ruleTextResolutionFailures minItems 1 then inboundRuleAnalysis.status const partial` (section 4.4), plus the completed-store rule that `inboundRuleAnalysis.status` is not `partial` |
| `fwdiagnose-report.schema.json` | No change. Result-status derivation is "checked by the tests instead" (`:5`) |

**[F]** Every keyword used (`anyOf`, `minimum`, `maxItems`, `not`, `if`/`then`/`else`) is on the validator's allow-list (`tests\Test-FwDiagnoseJsonSchemas.ps1:76-82`).

### 2.8 Captures and tests regenerated in 14.1 (non-blocking point)

The new invariants intentionally invalidate current captures. Regenerate them in the same batch:

| Test or capture | Today | After |
|---|---|---|
| G1(a) `TestAnalyzeRulesProductionOrderJson` (`~3660-3714`) | Asserts run, result and store all `completed` with one `ruleTextResolutionFailures` entry (`3690-3705`) | Store, result and run `partial`. Either keep the failure and change the assertions, or drop the failure from (a) and keep (a) as the all-completed case, moving the failure to its own capture. **Recommend:** the latter |
| G1(b) (`3726-3807`) | Store `partial` via interruption | Unchanged |
| G1(c) (`3809-3842`) | `result == failed` | Store `partial` (packages not loaded) and **result `partial`** (a profile and a store were collected) |
| New G1(d) |  -  | Profile failure before any profile, and no store data: result `failed` |
| `status-analyze-profile-failure` (`6317-6327`, Helper) | `{failed, partial}` | `{partial, partial}` (stores were written); the message changes |
| `rule-text-resolution-failures-summary` (`~1536`) | | Store and result `partial` |
| `status-analyze-*` section helpers (`6236-6290`) | | Add a store-status assertion: the family-name SID failure makes the store `partial`; the full-name failure (info) leaves it `completed` |
| `TestCleanRulesProductionOrderJson` | | Add a failed deletion: `cleanup` `partial`, store `partial`, and no `cleanup_interrupted` |

---

## 3. Worked example (as in Reviews 1-7)

### 3.1 A failed `packageAnalysis` (Local store, packages not loaded, `E_ACCESSDENIED`), with a profile read failure earlier in the run (G1(c))

Before:

```json
"run": { "status": "partial", "exitCode": 2147942405 },
"results": [ { "command": "analyze_rules", "status": "failed",
  "diagnostics": [ { "code": "firewall_profile_collection_failed", "...": "..." } ],
  "data": { "firewallProfiles": [ { "name": "Domain", "status": "completed", "...": "..." } ],
    "stores": [ { "store": "local", "status": "completed", "diagnostics": [],
      "packageAnalysis": { "status": "failed",
        "diagnostics": [ { "severity": "error", "code": "app_packages_not_loaded", "...": "..." } ] },
      "...": "..." } ] } } ]
```

After: the result changes from `failed` to **`partial`**, and the store from `completed` to **`partial`**. Everything else, including `packageAnalysis.status: failed`, is byte-identical.

### 3.2 A rule-text failure only (G1(a) shape)

`stores[0].status`, `results[0].status` and `run.status` all change from `completed` to `partial`. `ruleTextResolutionFailures[0]` is unchanged.

### 3.3 `-clean-rules` with one failed deletion, not interrupted

- `cleanup.status` changes from `completed` to `partial`.
- The store changes from `completed` to `partial`.
- `counts.failedCount: 1`; the action has `outcome: failed` plus `error`.
- The result was already `partial`, because the exit code is nonzero.

### 3.4 Console

No change. The rollup, the cleanup status and the finalization change touch only `JsonObject`s.

---

## 4. Derived-property audit (Revision 2)

"Compliant" means that a failure keeps the raw value plus, beside it and **in summary as well as verbose**, what failed and the error code. A section or store is `partial` per section 2.1.

| # | Property | Derived at | Written at | Failure today | Compliant | 14.2 change |
|---|---|---|---|---|---|---|
| 1 | Rule `resolvedName`/`resolvedDescription` | `NormalizedFirewallRule.cpp:737-740` | `SetJsonRuleText` `174-216`; store `ruleTextResolutionFailures` `2510-2531` (summary and verbose) | Raw value, `*Resolution {status failed, diagnostic}`, store list | **Yes** for evidence; **no** for status today | Status fixed in 14.1 (section 2.3) |
| 2a | Application environment expansion | `NormalizedFirewallRule.cpp:1467-1477` | `uncheckedApplicationRules` (summary and verbose, `1782`); `reason environment_expansion_failed` + `error` (`1736-1741`) | Section `partial` | **Yes** | none |
| 2b | Application file existence (`FindFirstFileExW`) | `1480-1500` | `missingApplicationRules`, **verbose only** (`1783-1786`); `reason file_lookup_failed` + `error` (`1730-1735`) | **[F]** Every error is treated as "missing" (`1489-1499`), including `ERROR_ACCESS_DENIED`, so it can be offered for deletion. Summary mode loses the error | **No** | section 4.3: split expected absence from operational errors; operational errors go into `propertyDerivationFailures` and make the section `partial`. Reclassification is C2 (section 8) |
| 3 | Local user owner -> account | `ProcessLocalUserSid` `1514-1625` (always called, `832`) | `unresolvedSidRules`, **verbose only** (`2104-2124`); summary has only `unresolvedSidRuleCount` (`2070`) | Raw SID, reason and error in verbose only. Section `completed`. **[F]** The `cleanup` entry's `error` is about the deletion, not the owner lookup (`2673-2679`) | **No** | section 4.3: operational errors go into `propertyDerivationFailures` and make the section `partial`. Expected `ERROR_NONE_MAPPED` / `ERROR_INVALID_SID` stay findings. Not deleting on operational errors is C3 (section 8) |
| 4 | `missingLocalProfileRules[].domain/user` | same | `2127-2138` | Written only when resolution succeeded | n/a | none |
| 5 | Rule status category | `RuleStatusAnalysis.*` | `1640-1690` | Raw `status.code`/`statusHex`; no failure path | **Yes** | none |
| 6 | Profile coded values | `ReadFirewallProfileProperty` | profile writer | Unknown value: raw `code` plus warning. Read failure: `null` plus `policy_property_read_failed` (no raw value exists) | **Yes** | none |
| 7 | `keepChoice.choices` names | `DuplicateAnalysis.cpp:208-214` | `~2600-2620` | Raw text on failure, `choiceRuleIds`, and the store list | **Yes** | none |
| 8 | `filterRankings[].ruleName` | `FilterRanking.cpp:156-179` | `2185-2218` | Raw on failure; covered by the store list | **Yes**, through the store list (Q6) | none |
| 9 | Inbound non-user `contents`, `enabled`, `action`, `targetsLocalUser`, `classification`, duplicate `application` | `NormalizedFirewallRule.cpp:2212-2337` | `2438-2454` | No failure path (formatting of raw fields); `description` is covered by #1 | **Yes** | none |
| **A** | Rule `packageId` derived from `packageFamilyName` | `ProcessPackageIdentity` `868-915` (`898-899` derive, `903-910` convert) | `SetJsonPackageIdentity` `66-95` (9 callers, all three commands) | `packageId null`, raw `packageFamilyName`, `packageIdError`; **which step failed is lost**. Rule entries are verbose-only in most sections | **No** | section 4.1 and section 4.2 |
| **B** | Inbound `contents.user` | `GetRuleContentFields` `2234-2252` | `2449-2454` (verbose-only rule lists, `2417`) | Text `"<SID> (not resolved)"`; no error, no step, nothing in summary | **No** | section 4.1 and section 4.2 |
| **10** (B4) | Installed-package family-name and full-name SIDs | `AppContainers.h:99-126` (`DeriveAppContainerSidFromAppContainerName` `102-112`, `ConvertSidToStringSidW` `114-126`; both call `RecordSidError`, which keeps only the HRESULT, `85-96`) | `packageAnalysis.diagnostics` `1856-1887`; `GetAppContainerSidFailures` `AppContainers.cpp:229-243`; inventory `AppPackageReferenceAnalysis.cpp:105-165` | **[F]** `operation` is always `derive_app_container_sid` (`ProfileJsonReport.cpp:1873`, `AppPackageReferenceAnalysis.cpp:113`), even when the convert step failed | **No** | section 4.1: carry the step |
| C | Local-profile SID list | `FirewallRules.cpp:366-470, 491-519` | not written | SID dropped silently | **No** (and a classification bug) | section 8 (separate) |

**Counts:**
- **7 compliant:** 2a, 5, 6, 7, 8, 9, and 1 for its evidence.
- **1 not applicable:** 4.
- **6 non-compliant:** 2b, 3, A, B, 10, C.
- Row 1's status gap is fixed in 14.1.

### 4.1 Recording the failed step

- **New shared enum** in `RulePackageIdentity.h` (included by `AppContainers.h`):
  `enum class AppContainerSidStep : uint8_t { DeriveAppContainerSid, ConvertSidToString };`
- **`RulePackageIdentity`** (`RulePackageIdentity.h:30`): add `AppContainerSidStep packageIdFailedStep`, set at `NormalizedFirewallRule.cpp:898-910`.
- **Installed-package record:**
  - `AppContainers.h`: `RecordSidError(type, error, step)` stores `full_name_sid_failed_step` / `family_name_sid_failed_step` next to the errors (`63-68`). Called with `DeriveAppContainerSid` at `111` and `ConvertSidToString` at `125`.
  - `AppPackageRecord` (`AppPackageReferenceAnalysis.h:52-54`): add `fullNameSidFailedStep` / `familyNameSidFailedStep`, copied at `AppContainers.cpp:87-93`.
  - `AppContainerSidFailure` (`PackageAnalysis.h:50-55`): add `step`, filled at `AppContainers.cpp:234-240`.
  - The inventory diagnostic operation (`AppPackageReferenceAnalysis.cpp:113`) takes the step instead of the literal.
  - The placeholder `E_UNEXPECTED` case (`143-158`; the SID is missing with no recorded error) keeps `derive_app_container_sid`, as today.
- **JSON:** `ProfileJsonReport.cpp:1873` writes `operation` from `failure.step`.
- **Schema:** in `common.schema.json`, the `app_container_sid_not_derived` branch (`~368-420`) changes `operation` from `const derive_app_container_sid` to `enum [derive_app_container_sid, convert_sid_to_string]`.
- **Superseded (user decision 2026-12-08, Q1 in section 7):** `operation` is the literal name of the API that failed, not a snake_case step name such as `convert_sid_to_string`.
- **[I]** This also changes `list_app_packages` / `analyze_app_package_rules` JSON when the convert step fails. Those commands share the record, and the operation becomes more accurate. Their console is unchanged.

### 4.2 Store-level `propertyDerivationFailures` (summary and verbose)

The evidence must not depend on verbose lists (B5). Mirror `ruleTextResolutionFailures` (`common.schema.json` `ruleTextResolutionFailure`) with a store-level array.

**Writer and call sites**

- New writer `WritePropertyDerivationFailuresJson(policy, failures, command)`.
- It is called right after `WriteRuleTextResolutionFailuresJson`: from `ReportRuleTextResolutionFailures` (`FirewallRules.cpp:573-578`) for analyze/clean, and at `1433` for inbound.
- Data comes from `GetPropertyDerivationFailures(policy.normalizedRules)`, a pure function over fields that normalization already set. It does not re-query.
- Written in summary and verbose, and JSON only. No console print, so no console change.

**Entry shape**

```json
"propertyDerivationFailures": [
  { "ruleId": "{...}", "property": "packageId", "raw": "Bad.Family_x",
    "diagnostic": { "severity": "warning", "code": "package_id_not_derived", "component": "rules",
      "operation": "derive_app_container_sid", "subject": { "property": "packageId", "packageFamilyName": "Bad.Family_x" },
      "message": "...", "error": { "...": "..." } } },
  { "ruleId": "{...}", "property": "localUserOwner", "raw": "S-1-5-21-...-1001",
    "diagnostic": { "severity": "warning", "code": "local_user_owner_not_resolved", "operation": "lookup_account_sid",
      "subject": { "property": "localUserOwner", "localUserOwnerSid": "S-1-5-21-...-1001" }, "error": { "...": "..." } } },
  { "ruleId": "{...}", "property": "application", "raw": "C:\\Locked\\app.exe",
    "diagnostic": { "severity": "warning", "code": "application_lookup_failed", "operation": "find_first_file",
      "subject": { "property": "application", "application": "C:\\Locked\\app.exe" }, "error": { "...": "..." } } }
]
```

`property` is one of `packageId | localUserOwner | application`. Environment expansion failures are already compliant through `uncheckedApplicationRules` and are not duplicated.

**Per-entry evidence (verbose rule entries)**

- **A:** every rule entry gets `packageIdDerivation: {status: failed, diagnostic}` beside `packageIdError` (a `SetJsonPackageIdentity` change).
- **B:** inbound rule entries add raw `localUserOwnerSid` (for every rule with an owner, Q7) and `userResolution: {status: failed, diagnostic}` when resolution failed (any outcome, so the verbose entry explains its text). `contents` stays byte-identical to the console.
- **Shape:** both reuse the `ruleTextResolution` shape (`common.schema.json:1252-1267`).

**Status effects (14.2, all through the 14.1 rollup)**

| Section or store | Becomes `partial` when |
|---|---|
| Store | `propertyDerivationFailures` is non-empty |
| `applicationAnalysis` | there is any operational file-lookup error (2b), in addition to the existing unchecked case |
| `userOwnerAnalysis` | there is any operational owner-lookup error (3) |
| `packageAnalysis` | any rule counted in this section (`packageIdRuleCount`/`packageFamilyNameRuleCount`) has a failed `packageId` derivation. The derived ID is written in this section's rule entries (`SetJsonPackageIdentity` at `1835`), so the section's output contains the failed derivation. This applies in addition to the existing family-name SID case (`1844-1851`) |
| inbound `inboundRuleAnalysis` | any rule the section examined has a rule-text failure (`resolvedName`/`resolvedDescription`), a `packageId` failure, or a local-user-owner failure (`contents.user`) (section 4.4) |

**New diagnostic codes**

- Add to `common.schema.json` `diagnosticCode` (`83-106`), each with a `diagnostic.allOf` branch appended at the end so existing `allOf.N` predicate ids do not shift:

  | Code | `operation` values |
  |---|---|
  | `package_id_not_derived` | `derive_app_container_sid`, `convert_sid_to_string` |
  | `local_user_owner_not_resolved` | `convert_string_sid_to_sid`, `lookup_account_sid` |
  | `application_lookup_failed` | `find_first_file` |

- **Superseded (user decision 2026-12-08, Q1 in section 7):** the `operation` values in this section (the example and the table) are the literal API names, for example `FindFirstFileExW` and `LookupAccountSidW`, not `find_first_file` and `lookup_account_sid`.
- Each branch also has a `subject` that requires `property` plus the raw field, and `required: [error]`.
- `packageIdError` is kept and marked deprecated (Q9).

### 4.3 Expected outcome versus operational error

| Lookup | Expected outcome (a finding: section stays `completed`, classification unchanged) | Operational error (a failure: section `partial`, plus a `propertyDerivationFailures` entry) |
|---|---|---|
| `FindFirstFileExW` (`NormalizedFirewallRule.cpp:1480-1500`) | `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_INVALID_DRIVE`, `ERROR_INVALID_NAME` (Q10) | anything else, e.g. `ERROR_ACCESS_DENIED`, `ERROR_NOT_READY`, `ERROR_BAD_NETPATH`, `ERROR_NOT_ENOUGH_MEMORY` |
| `ConvertStringSidToSid` (`1527-1540`) | `ERROR_INVALID_SID` / `ERROR_INVALID_PARAMETER` (a malformed string in the rule) | anything else |
| `LookupAccountSidW` (`1545-1625`) | `ERROR_NONE_MAPPED` (no such account) | anything else, e.g. `RPC_S_SERVER_UNAVAILABLE`, `ERROR_TRUSTED_RELATIONSHIP_FAILURE`, `ERROR_NOT_ENOUGH_MEMORY` |
| Package ID derive or convert |  -  (no finding category exists) | every failure (Q11) |

- Implement one pure classifier per lookup (for example `IsExpectedFileAbsence(HRESULT)`) in the module that records the error, and unit-test each.
- **In 14.2 this is JSON-only:** an operational file error stays in `missingApplicationRules` (the console is unchanged) and is also listed as a failure.
- **C2/C3 (section 8):** whether the console and cleanup should stop treating operational errors as missing or unresolved is a separate decision.
- **Superseded (user decision 2026-12-08, Q1 and Q12 in section 7):** the two bullets above. 14.3 goes before 14.2 and builds these classifiers; an operational file or owner lookup error is listed as not checked, with `operation` and `error`, and is never offered for deletion.

### 4.4 Lowering the containing section: `inboundRuleAnalysis` and `packageAnalysis`

Following the user's decision, a section whose output contains a failed derivation is `partial`. Its own failed items keep `failed`.

**Inbound** (`WriteInboundProfileAnalysisJson`, `2335-2491`)
- **[F]** The section is built before the store-level failure arrays are written: section at `2381`, arrays at `FirewallRules.cpp:1433`, after the call at `1426-1432`.
- **Proposed:** compute the section status in the writer from the same in-memory `policy.normalizedRules` the section already reads, using the same pure helpers that feed the arrays: the existing rule-text failure collection, and 14.2's `GetPropertyDerivationFailures`. The section is `partial` when any rule it examined has a failure; otherwise `completed`.
- **14.1** covers rule text (it already exists). **14.2** adds `packageId` and `localUserOwner`.
- The store then follows through `RollUpJsonStoreStatus`, which runs after the store status is set (section 2.2).
- **[I]** The scope is store-wide when the section examines every rule in the store; if it examines only inbound rules, filter on the same predicate it uses.

**`packageAnalysis`** (14.2, `WritePackageAnalysisJson` `1792-1893`)
- `partial` when any rule in the package rule set has `packageIdError` set.
- Evidence:
  - the entry's `packageIdDerivation` (verbose);
  - the store's `propertyDerivationFailures` entry with `property: packageId` (summary and verbose).
- No new section diagnostic: one fact, one place.

**Schema and tests**
- `analyze-inbound-rules.schema.json` `inboundRuleAnalysis.status` changes from `const completed` (`84-86`) to `enum [completed, partial]`.
- Store-level `if`/`then` links (`contains` and `const` are allowed):
  - inbound: `if ruleTextResolutionFailures minItems 1 or propertyDerivationFailures minItems 1 then inboundRuleAnalysis.status const partial`;
  - `ruleStoreBase`: `if propertyDerivationFailures contains {property const packageId} then packageAnalysis.status not const completed`.
- Coverage: the new `then` predicates and `inboundRuleAnalysis.status=partial`.
- Captures:
  - inbound with an unresolved resource string gives section and store `partial`;
  - inbound with an operational owner-lookup failure (14.2) gives section `partial`;
  - analyze-rules with a bad family name gives `packageAnalysis` `partial`, and the store `partial`.
- Mutations: a completed inbound section with a non-empty `ruleTextResolutionFailures` is invalid.

**Alternative the user could choose (recommended against):**
- Keep `inboundRuleAnalysis` `completed` and `packageAnalysis` unaffected, on the grounds that their classifications compare raw fields (`NormalizedFirewallRule.cpp:2212-2337`; `PackageAnalysis.cpp:28-62`).
- Recommended against: the decision ties status to failure in the section's output, not to the classification inputs.

---

## 5. Impact list

| Area | 14.1 | 14.2 |
|---|---|---|
| Code | `ProfileJsonReport.cpp`: `RollUpJsonStoreStatus`, `SetJsonStoreSection`, 9 call sites, `1702`, `2487-2491`, cleanup status `2685`, finalization `1411-1419`, run `1426-1431`, inbound section status `2381` (rule text) | `RulePackageIdentity.h`, `NormalizedFirewallRule.cpp` (`898-910`; error classifiers), `AppContainers.h/.cpp`, `AppPackageReferenceAnalysis.h/.cpp`, `PackageAnalysis.h`, `ApplicationAnalysis.cpp` and `UserOwnerAnalysis.cpp` (section status inputs), `FirewallRules.cpp:573-578, 1433` (new writer call), `ProfileJsonReport.cpp` (`SetJsonPackageIdentity`, inbound entry, `1873`, new writer, section statuses `1770-1773`, `2065-2068`) |
| Schemas | section 2.7 | `common.schema.json`: 3 codes plus branches, `app_container_sid_not_derived` operation enum, `ruleReferenceBase` `packageIdDerivation` (+ `dependentRequired`), new `propertyDerivationFailure` def. `analyze-rules` / `analyze-inbound-rules`: a `propertyDerivationFailures` property on both stores, `inboundRule.localUserOwnerSid` / `userResolution` (`275-306`), and `maxItems 0` added to the 14.1 completed-store conditionals |
| `tests\schema-coverage.json` | `then` of the new `ruleStoreBase.allOf.3`, the clean-store and inbound-store conditionals; the `cleanup.then.anyOf.0/1` branches; `analyze-rules:storeStatus=partial` reached without `store_analysis_interrupted` (a `where` predicate); `clean-rules:cleanup.status=partial` without `cleanup_interrupted` | `common:diagnosticCode=` x 3, the new `diagnostic.allOf.N.then` predicates, the `app_container_sid_not_derived` operation=`ConvertSidToStringSidW` predicate, and `propertyDerivationFailures` / `packageIdDerivation` / `userResolution` presence predicates |
| Validator mutations (`Invoke-Mutations` `1444-...`) | completed store with a failed section -> invalid; completed store with a non-empty `ruleTextResolutionFailures` -> invalid; partial cleanup with `failedCount 0` and no diagnostic -> invalid | `packageIdDerivation` without `packageIdError` -> invalid |
| Tests | section 2.8 | One conformance capture per new code. Step tests for rule and inventory. Classifier unit tests. An inbound unresolved owner: `contents.user` unchanged, `userResolution` / `localUserOwnerSid` present. Summary-mode tests that `propertyDerivationFailures` is present with no verbose lists |
| Docs | `COMMAND-LINE.md:119` (status rule, cleanup, result failed); `JSON-OUTPUT-PLAN.md:32`, `52-55`, and section 3 (`255-312`); `JSON-REVIEWS.md` D3 (`353`) resolved; `TESTING-PLAN.md` coverage and gaps (`174`); `ARCHITECTURE.md` (the rollup helper, if it lists writer helpers) | `JSON-OUTPUT-PLAN.md` section 2 Firewall rule (`201-231`), Diagnostic (`232-252`), section 3 inbound; `TESTING-PLAN.md` (`117`: the full-name SID operation); `COMMAND-LINE.md` (no change unless it lists fields) |

**Deferred follow-up** ("conformance captures that break the classification rule"):
- 14.1 regenerates the captures that break the new status invariants (section 2.8).
- The follow-up should start from the 14.1 statuses, or be merged into 14.1 so each capture is rewritten once.

---

## 6. Batch split (revised)

| Batch | Contents | Depends on | Console change |
|---|---|---|---|
| **14.0** (bug fix, may go first) | Item C: keep enumerated profile SIDs regardless of name resolution (section 8). **Implemented and reviewed 2026-12-09, to be committed** (Review 14b in [JSON-REVIEWS.md](JSON-REVIEWS.md)) | none | yes, stated in section 8 |
| **14.1** | Shared rollup, sections -> store, rule-text -> store, cleanup failed deletions, result and run `failed` only when nothing was collected, inbound section lowered by rule-text failures, schema, coverage, capture regeneration | none | none |
| **14.2** | A + 10 (failed step), B (inbound evidence), `propertyDerivationFailures`, error classifiers, section statuses for operational errors | **14.1** (rollup, completed-store conditionals) | none |
| **14.3** (optional, per decision) | C2: operational file-lookup errors are not "missing" (not deleted). C3: operational owner-lookup errors are not "unresolved" (not deleted) | 14.2 (classifiers) | yes, stated in section 8 |

**Superseded (user decision 2026-12-08, Q12 in section 7):** 14.3 is approved, not optional, and does not depend on 14.2. The order is 14.0, 14.3, 14.1, 14.2; 14.3 builds the classifiers and 14.2 reuses them.

---

## 7. Open questions for the user

1. **Q1.** Confirm that expected lookup outcomes are findings, not failures: the file does not exist, `ERROR_NONE_MAPPED`, a malformed SID string. Only operational errors make a section `partial`. **Recommendation: yes.** Otherwise every stale rule would make its store `partial`.
   - **Decided (user, 2026-12-08 20:37): yes, with a requirement.** Every operational lookup failure must write the API that failed and its error code to the JSON. For 14.3, which goes before 14.2, operational errors go into `uncheckedApplicationRules` (already written in both modes) with `reason`, `operation` and `error`.
   - **Decided (user, 2026-12-08 21:06):** the API name and error code are written in summary as well as verbose output. The coordinator proposed this at 20:37; the user confirmed it at 21:06.
   - **Decided (user, 2026-12-08 20:44-20:51):**
     - `operation` is the literal name of the API that failed, as called (for example `FindFirstFileExW`, `ConvertStringSidToSid`, `LookupAccountSidW`), not a snake_case step name. This supersedes the snake_case `operation` values proposed in sections 4.1, 4.2, 5 and 8 (for example `find_first_file`, `lookup_account_sid`, `convert_sid_to_string`); new fields in item 14 use the API name.
     - The owner lookup gets the same treatment: an operational failure writes `operation` (the API) and `error`, the rule is listed as not checked, and it is never offered for deletion (C3).
     - Existing `operation` values and console error text are changed to literal API names in a separate item (JSON-OUTPUT-PLAN.md item 15), not in item 14. A step that calls several APIs reports the exact API that failed.
2. **Q2.** Rule-text resolution failures (for example, an uninstalled app's resource DLL) will make the store, result and run `partial` on many machines. Accept this as the decision requires, or class some outcomes as expected (such as `ERROR_MOD_NOT_FOUND` for the DLL)? **Recommendation:** accept; the decision says derivation failure = `partial`.
3. **Q3.** Does a `not_present` store count as collected data when deciding whether a result is `failed`? **Recommendation: no.** Only `completed` or `partial` stores, or any profile, count.
4. *(Q4 and Q5 from revision 2 were removed: the run-level rule and section lowering follow the decision; section 2.6, section 4.4.)*
6. **Q6.** Are `filterRankings[].ruleName` failures covered well enough by the store-level list? **Recommendation: yes.**
7. **Q7.** Should inbound `localUserOwnerSid` be written for every rule with an owner? **Recommendation: yes.**
8. **Q8.** Apply the same rule to the other commands' result statuses (`list_app_packages`, `analyze_wfp`, `shields_up_change`) in a later item? **Recommendation:** yes, as a separate item. It is out of item 14's scope.
9. **Q9.** Should `packageIdError` be kept but deprecated, or removed? **Recommendation:** keep and deprecate.
10. **Q10.** Which `FindFirstFileExW` errors mean "absent"? **Proposed:** `FILE_NOT_FOUND`, `PATH_NOT_FOUND`, `INVALID_DRIVE` and `INVALID_NAME`.
    - **Decided (user, 2026-12-08 20:43): accepted as proposed.** UNC errors are not on the list, so they are operational ("not checked", never deleted).
    - **Probe evidence** (2026-12-08, development machine, same arguments as `NormalizedFirewallRule.cpp:1487-1488`):
      - missing file in an existing folder: `ERROR_FILE_NOT_FOUND` (2)
      - missing folder: `ERROR_PATH_NOT_FOUND` (3)
      - drive letter that does not exist: `ERROR_PATH_NOT_FOUND` (3), not `ERROR_INVALID_DRIVE`
      - folder path with a trailing `\`: `ERROR_FILE_NOT_FOUND` (2)
      - invalid character in the name: `ERROR_INVALID_NAME` (123)
      - UNC path to a host that does not exist: `ERROR_NETNAME_DELETED` (64), 2.7 s
      - UNC path to a missing share on an existing host: `ERROR_BAD_NET_NAME` (67), 5.0 s
      - folder path instead of a file: succeeds
    - UNC codes may differ with the DNS or SMB configuration.
    - A rule whose application is a folder path without a trailing `\` counts as present (`FindFirstFileExW` succeeds), so it is never offered for deletion. The user decided it needs no change.
    - **Decided (user, 2026-12-08 21:06):** a folder path with a trailing `\` returns `ERROR_FILE_NOT_FOUND`, so the rule stays reported as missing and can be offered for deletion, as today. Only the firewall rule is deleted (`-clean-rules` uses `FWDeleteFirewallRule`), never the folder.
11. **Q11.** Should every package-ID derivation failure count as a failure (`partial`), including `E_INVALIDARG` from a malformed family name? **Recommendation:** yes; there is no finding category for it.
12. **Q12.** Approve 14.0 (item C) ahead of 14.1? And approve 14.3 (C2, C3)?
    - **Decided (user, 2026-12-08 20:59):**
      - **Order:** 14.0, then 14.3, then 14.1, then 14.2. This supersedes the section 6 dependency of 14.3 on 14.2.
      - **Classifiers:** the section 4.3 error classifiers (file lookup, using the Q10 list, and owner lookup) are built first in 14.3, and 14.2 reuses them.
      - **Owner "not checked" list:** 14.3 adds one, with its console and JSON output, because only file lookups have one today (`uncheckedApplicationRules`).
13. **Implementation-plan questions for 14.0 and 14.3** (the plan is a session artifact, not in the repo; the user approved it 2026-12-08 22:05).
    - **Decided (user, 2026-12-08 21:45-21:57):**
      - OQ-2: a file-lookup failure uses one reason, `file_lookup_failed`, in both `missingApplicationRules` and `uncheckedApplicationRules`. Every such entry has `operation` (`FindFirstFileExW`) and `error`; entries with other reasons have no `operation`. (14.3)
      - OQ-3: the owner list is `uncheckedSidRules` / `uncheckedSidRuleCount`, always written, in summary and verbose. (14.3)
      - OQ-4: unchecked owner entries have `operation` and `error`, and no `reason`. (14.3)
      - OQ-7: leave out keys that are always empty, and write keys the object could fill ([JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md#agreed-behavior)). Both owner lists are always written. Under WOW64, where the file check is skipped, the unchecked application keys are still written, because item 16 will fill them (21:56).
      - OQ-8: profile-name diagnostics are in registry enumeration order. (14.0)
14. **`.bak` profile keys** (raised by the 14.0 review: a profile whose only key is `<SID>.bak` did not match its owner `<SID>`).
    - **Decided (user, 2026-12-09 07:11): "be conservative and allow both".** A key named `<SID>` or `<SID>.bak` means `<SID>` has a local profile. One `.bak` suffix, in any case, is removed from a name longer than 4 characters. `<SID>` and `<SID>.bak`, or names that differ only in case, are one profile. Implemented in 14.0 (section 8).

---

## 8. Separate bug-fix proposal: item C, live user's rules proposed for deletion (14.0)

**Status: implemented and reviewed 2026-12-09, committed as `ede704e`** (Review 14b in [JSON-REVIEWS.md](JSON-REVIEWS.md)). As built, beyond the proposal below: a `<SID>.bak` key counts as a profile for `<SID>`, and duplicate keys are one profile (section 7, question 14). The diagnostic message says only that an owner whose name resolved and that matches `localProfileSid` is not reported as missing a local profile; an owner whose own lookup failed is still unresolved (C3). The debug lines are written by the resolver; no command-line switch turns them on.

**Scope:** App-Isolation and Interface-Isolation stores only (`FirewallRules.cpp:344-345`), under `-analyze-rules` (reporting) and `-clean-rules` (deletion).

### Defect (facts)

- **[F]** For every key in `HKLM\...\ProfileList`, `CheckUnresolvedUserAccountRules` calls `convert_sid_to_name` (`FirewallRules.cpp:366-470`). That function runs `ConvertStringSidToSid` and then `LookupAccountSidW`. When either fails, it returns `nullopt`, and the key is **not added** to `local_profiles.sids` (`491-517`). The failure is printed only under `-debug` (`512-516`) and is not recorded. The account name is never used except for that `-debug` print (`499-507`).
- **[F]** Each rule's owner is resolved earlier and separately, during normalization (`NormalizedFirewallRule.cpp:832`, `1514-1625`). When that lookup succeeded, `AnalyzeUserOwnerRules` compares the owner SID with `local_profiles.sids` (`UserOwnerAnalysis.cpp:32-66`). If the SID is not in the list, it adds the rule to `missingLocalProfileRules`.
- **[F]** Under `-clean-rules`, `DeleteUnresolvedUserAccountRules` prompts for "Valid SID but no local profile" and deletes the rule on Yes or All (`UserOwnerAnalysis.cpp:202-228, 253-297`; called at `FirewallRules.cpp:1305-1314`).
- **[I] Scenario:** the rule-owner lookup succeeds, but a later lookup of the same SID in the profile list fails transiently (domain controller or RPC unavailable, low memory, a trust failure). The live user's rules are then reported as having no local profile, and offered for deletion. On Windows these rules are recreated only when the profile is next created, so deleting them for a profile that still exists removes app firewall rules for that user.

### Fix

1. **Keep every enumerated profile key name.** Extract the loop into a pure, testable function in `UserOwnerAnalysis.cpp`:
   `LocalProfiles BuildLocalProfiles(const std::vector<std::wstring>& keyNames, Resolver resolveForDisplay)`.
   - Every key name goes into `sids`; the comparison is still a case-insensitive string match.
   - Name resolution is used only for the `-debug` line.
2. **Record failures.** Each name-resolution failure is kept as `{sid, step, error}`. In JSON, `userOwnerAnalysis.diagnostics` gets `local_profile_name_not_resolved`:
   - severity `info`, `operation` `convert_string_sid_to_sid` or `lookup_account_sid`, `subject.localProfileSid`, `error`;
     **Superseded (user decision 2026-12-08, Q1 in section 7):** `operation` is the literal API name, `ConvertStringSidToSid` or `LookupAccountSidW`.
   - the section stays `completed`, because the name is no longer used for anything.
   - A new code, `diagnosticCode` and branch in `common.schema.json`, plus coverage predicates.
3. **Tests.** The asymmetric scenario with a fake resolver:
   - the owner resolves at normalization, but its profile key fails in `resolveForDisplay`;
   - expect `missingLocalProfileRules` empty and no cleanup action;
   - plus a control case where the key is truly absent, which is still reported.

### Console impact (exact)

- **`-analyze-rules`**, on the affected machine state only. The owner block is printed by `PrintUserOwnerAnalysis` (`UserOwnerAnalysis.cpp:83-...`, called at `FirewallRules.cpp:555-558`).
  - **Summary mode:** **[F]** the block is suppressed when both `unresolvedSidRules` and `missingLocalProfileRules` are empty (`UserOwnerAnalysis.cpp:93-96`).
    - If the corrected rules were the only findings, the whole block (`98-108`: header, owner-rule count, unresolved count, missing-profile count) disappears.
    - Otherwise the block still prints, and the missing-profile count drops by the number of corrected rules.
  - **Verbose mode:** the block always prints. The missing-profile count drops, the corrected rules leave the "rules with no local profile" list (`125-...`), and the list header disappears if the list becomes empty.
- **`-clean-rules`:** the prompt block per affected rule is no longer printed, so the rule is neither prompted for nor deleted:
  ```
    - Valid SID but no local profile '<SID>' (<domain>\<user>)
        [Rule Name:  <name>]
  ```
- **`-debug`:**
  - the line `Local profile SID: <SID>  (Failed to resolve the SID)` is still printed (`512-516`);
  - **[F]** each corrected rule now gets `successfully_resolved_user_name_with_local_profile = true` (`UserOwnerAnalysis.cpp:63`), so it **gains** the lines from `FirewallRules.cpp:537-550`:
    ```
        Rule with a SID matching a local profile:  '<SID>' (<domain>\<user>)
          [Rule Name:  <name>]
    ```
- **No change** on machines where every profile name resolves. That is the common case and is what the existing tests cover.

**Before/after on an affected machine** (one profile `S-1-5-21-...-1001` whose `LookupAccountSidW` fails transiently, owning 3 App-Isolation rules):

| | Before | After |
|---|---|---|
| Summary mode, no other owner findings | owner block printed: `count of rules with LocalUserOwner SID referencing non-existing local profile: 3` | **whole owner block absent** (`UserOwnerAnalysis.cpp:93-96`) |
| Summary mode, other owner findings exist (e.g. 1 unresolved) | block with missing-profile count 3 | block with missing-profile count 0 |
| Verbose | count 3 plus 3 "no local profile" entries | count 0, no list header or entries |
| `-debug` | no "matching a local profile" lines for these rules | 3 x "Rule with a SID matching a local profile" blocks (`FirewallRules.cpp:537-550`) |
| `-clean-rules` | 3 deletion prompts; Yes or All deletes the live user's rules | no prompts |
| JSON | `missingLocalProfileRuleCount: 3` | `0`, plus one `local_profile_name_not_resolved` info diagnostic |

### Not covered by this fix

The separate **unresolved-owner** path (`CleanupReason::UnresolvedUserOwner`, `UserOwnerAnalysis.cpp:~185-200, 230-232`) still proposes deleting a rule whose own owner lookup failed for operational reasons. That is C3, which needs the section 4.3 classifier from 14.2.

- **C3:** treat only `ERROR_NONE_MAPPED` / `ERROR_INVALID_SID` as unresolved; list other errors as not checked, and do not propose them for deletion. Console change: those rules leave the "unresolved SID" list and its prompts.
- **C2** is the equivalent for applications: an operational `FindFirstFileExW` error moves the rule from "missing" to "unchecked", which is not deleted.

Both are behavior changes for the user to decide (Q12).
