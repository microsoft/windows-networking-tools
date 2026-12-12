# Item 14 design: Revision 4 (Batch A: 14.1 status rollup, 14.2 derivation failures, item 18, item 17 for the rule commands)

- **Repository:** `windows-networking-tools`, branch `khorton/FirewallRuleAnalysis`, HEAD `a2fdee0` (code identical to `11be9db`, plus one test case). Paths are relative to `FwDiagnose\`.
- **Status:** implemented (Batch A, Review 14d), uncommitted. Approved by the user on 2026-12-10 (worked examples approved with the changes in the last row of the table below); nothing is open (section 11). The implementation's deviations from this design are listed in Review 14d in [JSON-REVIEWS.md](JSON-REVIEWS.md).
- **Scope:** the design. Its line numbers are at `a2fdee0`, before the implementation.
- **Legend:** **[F]** = a fact read in the source at `a2fdee0`, with file:line. **[I]** = an inference. **[R]** = a recommendation; every one was decided on 2026-12-10 (section 9).
- **Hard constraint:** Batch A does not change the console. Only the JSON report, the schemas, the tests and the item 18 memory fix change (section 6.13).

## Revision 4 changes

| Area | Change from Revision 3 |
|---|---|
| Line numbers | Every [F] re-read at `a2fdee0`. Revision 3 cited `9865e15`, before 14.0 (`ede704e`) and 14.3 (`11be9db`). |
| Layering | "Superseded" notes removed; every section states the decided design. The Revision 2/3 change tables are replaced by this table and the history below. |
| 14.3 reconciled | Audit rows 2b and 3 are compliant at HEAD (section 3.1). `propertyFailures` keeps only the facts 14.3 does not already record (section 3.2). |
| Operation names | Every new `operation` is the literal API name (Q1). Existing step names stay until item 15 (section 3.7). |
| `packageIdError` | Removed everywhere; `packageIdFailures` replaces it (Q9). |
| Empty rule result | New finding: a rule result with no profiles and no collected stores finalizes as `completed` today (section 1.1). 14.1 makes it `failed`. |
| Run rule scope | Applied to runs that contain only rule-command results; other commands wait for Batch C (section 2.6). |
| Scope added | Item 18 (section 4), item 17 for the three rule commands (section 5), and the deferred capture fixes (section 2.8). |
| Examples | Twelve worked before/after examples (section 6). |
| Split | Code and test task lists with disjoint file ownership (section 8). |
| Review fixes (2026-12-10) | The section rule was stated precisely (later replaced by the approval row below). Audit row 2a gets `operation ExpandEnvironmentStringsW` (sections 3.1, 6.11). Owner failures are deduplicated by actual coverage, so a `-clean-rules` rule deleted before the owner analysis keeps its operational owner failure (sections 3.2, 6.12). The G2 capture repair fixes the backing rules (section 2.8). Item 17 also omits the failure lists on `not_present` inbound stores (sections 5, 6.10). |
| Approval (2026-12-10) | The per-entry key is `packageIdFailures` (was `packageIdDerivation`); the store list is `propertyFailures` (was `propertyDerivationFailures`), with `PropertyFailure`, `PropertyFailureScope`, `GetPropertyFailures`, `WritePropertyFailuresJson`, `propertyFailureOrder` and the common-schema def `propertyFailure`; `PackageAnalysis::packageIdFailed`. Every section that writes an entry with a failed derivation is `partial` (section 3.8), with the `EntryHasDerivationFailure` helper and schema links (section 3.8.2). Recommendations 1-6 are decided (sections 9, 11). |

**History.** Revision 1 (session folder only) proposed the status rule and the derived-property audit. Revision 2 added the audit rows A, B and 10 and the store-level failure list. Revision 3 answered the plan-gate review (B1-B5: a section is `partial` when a failed derivation affects the analysis it performs; the run-level rule is mandatory) and asked Q1-Q12. The user decided every question on 2026-12-08 and 2026-12-10 (section 9). 14.0 (`ede704e`, section 10) and 14.3 (`11be9db`) are committed. Revision 4 is the Batch A design: 14.1, 14.2, item 18, and item 17 for `analyze_rules`, `clean_rules` and `analyze_inbound_rules`. On 2026-12-10 the user approved the worked examples with two renames and the wider section rule (every section that writes an entry with a failed derivation is `partial`), which replaces the Revision 3 rule.

---

## 1. Facts at HEAD

### 1.1 Result and run

- **[F]** `GetJsonResultObject` creates a result with status `partial`, "FinishProfileJsonReport sets the final status" (`ProfileJsonReport.cpp:299-333`, status at `313`). Rule commands get `data.firewallProfiles` (except `analyze_inbound_rules`) and `data.stores` (`317-328`).
- **[F]** `RecordProfileJsonFailure` sets the result to `failed` (`ProfileJsonReport.cpp:1573-1595`, at `1588`). `ProcessFirewallPolicy` calls it when profile collection fails (`FirewallRules.cpp:1134`), and `wmain` calls it with no command on an unexpected exception (`FwDiagnose.cpp:758-772`).
- **[F]** `FinishProfileJsonReport` (`ProfileJsonReport.cpp:1400-1450`):
  - a result marked `failed` stays `failed` (`1415`, `1420-1423`); every other result becomes `completed` if `IsJsonResultComplete`, else `partial` (`1422`);
  - `allCompleted` starts from "no top-level diagnostics" (`1416`);
  - run status (`1427-1434`): `StoppedEarly` gives `failed`; exit code 0 with every result `completed` gives `completed`; otherwise `partial`.
- **[F]** `IsJsonResultComplete` (`ProfileJsonReport.cpp:425-520`) returns false for a result diagnostic (`439-442`), a profile or inventory not `completed` (`444-462`), a store not `completed`/`not_present`/`skipped` (`484-490`), a member section `partial`/`failed` (`492-505`), or a store `error` diagnostic (`507-516`). It ignores arrays, so `ruleTextResolutionFailures` never lowers anything.
- **[F]** A result with no `stores` key is complete (`478-481`). **[I]** A rule result whose profiles failed and whose stores were all `not_collected` is `failed` only because `RecordProfileJsonFailure` marked it; a rule result where no profile was written and every store is `not_collected` or `not_present`, without that call, finalizes `completed`. This contradicts "failed = nothing collected".

### 1.2 Stores and sections

| Object | Written at | Status today |
|---|---|---|
| Rule store (analyze, clean) | `WriteFirewallRuleStatusJson` `ProfileJsonReport.cpp:1598-1706` | `not_present` (RSOP, `FILE_NOT_FOUND`, no `diagnostics`, `1620-1624`); load failure via `SetJsonStoreLoadFailure` (`1625-1628`, `404-421`); `skipped` + `reason store_cannot_be_modified_locally` (`1629-1633`); else `completed` (`1636`), with `ruleCount 0` when not analyzed (`1637-1640`). Appended at `1705`. Never lowered by its sections. |
| Interrupted store | `WriteStoreInterruptedJson` `2811-2849` | New record `failed` (`2834`); existing `completed` -> `partial` (`2838-2841`); adds `store_analysis_interrupted`. |
| `applicationAnalysis` | `1709-1793` | `skipped` under WOW64 (`1769-1770`); `partial` when `uncheckedApplicationRules` is non-empty (`1775-1777`). |
| `packageAnalysis` | `1796-1907` | `failed` when packages were not loaded (`1804-1817`); `partial` on a family-name SID failure (`1847-1855`). Rule package-ID failures do not lower it. |
| `userOwnerAnalysis` | `2052-2189` | `partial` when `uncheckedSidRules` is non-empty or the local-profile check failed (`2070-2075`). |
| `filterRankings` | `2203-2264` | its own status, attached at `2227`/`2263`. |
| `duplicateAnalysis` | `2278-2335` | always `completed` (`2295`). |
| `cleanup` | `WriteCleanupJson` `2593-2760` | `partial` only when interrupted (`2728`); a failed deletion leaves it `completed`. |
| `ruleTextResolutionFailures` | `2551-2577` | an array; attached through `GetJsonStoreObject` (`2576`). |
| Inbound store | `WriteInboundProfileAnalysisJson` `2379-2535` | `not_present` or `completed` (`2530-2532`), `diagnostics []` (`2533`), appended at `2534`. |
| `inboundRuleAnalysis` | same, `2424` | always `completed`; schema `const completed` (`schemas\analyze-inbound-rules.schema.json:84-86`). |

- **[F]** Sections are attached with `GetJsonStoreObject(command, storeType).SetNamedValue(key, section)` at `ProfileJsonReport.cpp:1792`, `1816`, `1906`, `2188`, `2227`, `2263`, `2334`, `2576` and `2744`. `GetJsonStoreObject` throws `E_UNEXPECTED` when the store record is missing (`384-389`).
- **[F]** In `-analyze-rules`/`-clean-rules`, the store record is written in `CheckForRulesWithErrorStatus` (`FirewallRules.cpp:1254`), then rule text (`1257-1259`), then the sections.
- **[F]** In `-analyze-inbound-rules`, the store record is appended by `WriteInboundProfileAnalysisJson` (`FirewallRules.cpp:1433`) **before** `ReportRuleTextResolutionFailures` (`1434`); the catches are at `1436-1448`.

### 1.3 Derivation evidence

- **[F]** `SetJsonPackageIdentity` (`ProfileJsonReport.cpp:66-97`) writes `packageId`, `packageIdSource`, `packageIdError` (only when `FAILED`, `89-92`) and `packageFamilyName`. It is called for every rule entry in all three commands.
- **[F]** `ProcessPackageIdentity` (`NormalizedFirewallRule.cpp:873-914`) derives the package ID when the rule has only a family name: `DeriveAppContainerSidFromAppContainerName` (`898-899`), then `ConvertSidToStringSidW` (`903`); the convert failure is `E_UNEXPECTED` or `HRESULT_FROM_WIN32(gle)` (`910`). Both go into `RulePackageIdentity::packageIdError` (`RulePackageIdentity.h:30`), so the failing API is lost.
- **[F]** Owner resolution: `ProcessLocalUserSid` (`NormalizedFirewallRule.cpp:1588-1690`) records failures with `RecordUserOwnerLookupFailure` (`1485-1506`; calls at `1607`, `1646`, `1688`), which sets `resolve_name_failure`, `resolve_name_error` and, for an expected outcome only, `successfully_resolved_user_name = false` (`NormalizedFirewallRule.h:239-242`, `387-392`). `GetUserOwnerLookupFailureKind` classifies (`NormalizedFirewallRule.cpp:1443`); `GetUserOwnerLookupApiName` maps the step to `ConvertStringSidToSid` or `LookupAccountSidW` (`UserOwnerAnalysis.cpp:60-73`).
- **[F]** Inbound rule entries are written only with `-verbose` (`ProfileJsonReport.cpp:2429`, `2463`), with `contents` from `GetRuleContentFields` (`NormalizedFirewallRule.cpp:2273`); an unresolved owner is `"<SID> (not resolved)"` (`2316`). Inbound entries have no owner SID key and no owner error.
- **[F]** Installed-package SIDs: `ResolveAppContainerNameToSid` (`AppContainers.h:98-160`) calls `RecordSidError(type, hr)` after a failed derive (`110`) or convert (`125`); `RecordSidError` keeps only the HRESULT (`85-96`). Every writer uses the operation `derive_app_container_sid` (`ProfileJsonReport.cpp:1877`, `AppPackageReferenceAnalysis.cpp:113`).

### 1.4 Console

- **[F]** The JSON writers only build `JsonObject`s; none prints. The console text for these sections comes from `Print*` functions (for example `PrintRuleTextResolutionFailures`, `FirewallRules.cpp:576`; `PrintInboundProfileAnalysis`, `1425-1430`; `PackageAnalysis.cpp:69` and later) that read the analysis structs, not the JSON.

---

## 2. 14.1 design: status rollup

### 2.1 The rule

At every level: **`completed`** = nothing failed; **`partial`** = something failed, but some data was collected; **`failed`** = nothing was collected. Expected outcomes (a missing file, `ERROR_NONE_MAPPED`, a malformed SID) are findings, not failures (Q1). `not_present` is not collected data (Q3). Every rule-text failure is a failure (Q2).

### 2.2 Store rollup

New file-local helpers in `ProfileJsonReport.cpp`, after `GetJsonStoreObject` (`384-389`):

```cpp
// lowers a completed store to partial when a member section failed or a derivation failed
static void
RollUpJsonStoreStatus(const JsonObject& store);

// attaches a section, or a failure list, to the store record, then rolls up its status
static void
SetJsonStoreSection(PCWSTR command, FW_STORE_TYPE storeType, PCWSTR key, const IJsonValue& value);
```

- `RollUpJsonStoreStatus` changes only a `completed` store, to `partial`, when:
  - a member object has `status` `partial` or `failed`; or
  - `ruleTextResolutionFailures` or `propertyFailures` (section 3.2) is non-empty.
- It never raises a status, and never changes `failed`, `not_collected`, `not_present`, `skipped` or `partial`.
- `SetJsonStoreSection` replaces `GetJsonStoreObject(...).SetNamedValue(...)` at `ProfileJsonReport.cpp:1792`, `1816`, `1906`, `2188`, `2227`, `2263`, `2334`, `2576` and `2744`, and at the new `propertyFailures` writer.
- `WriteInboundProfileAnalysisJson` calls `RollUpJsonStoreStatus(store)` after setting the status (`2530-2532`), before the append (`2534`), so a `partial` `inboundRuleAnalysis` lowers the store.
- **[I]** Inbound order matters: the rule-text list is attached after the inbound store is appended (`FirewallRules.cpp:1433-1434`), so it must go through `SetJsonStoreSection`, not a one-time rollup.
- `IsJsonResultComplete` (`492-505`) keeps its section check; with the rollup, a `partial` store already lowers the result through `484-490`.

### 2.3 Cleanup

- `WriteCleanupJson` status (`ProfileJsonReport.cpp:2728`): `FAILED(interruption) || counts.failed > 0 || <an action record with a failed derivation> ? partial : completed` (the third term is section 3.8).
- No new diagnostic: the evidence is each action's `outcome: failed` plus `error`, and `counts.failedCount` (one fact, one place).
- `cleanupSummary` is unchanged.

### 2.4 Inbound section status

- `inboundRuleAnalysis.status` (`ProfileJsonReport.cpp:2424`) is `partial` when any rule the analysis examined (every `entry.rule` in `analysis.groups`) has a failed derivation; otherwise `completed`.
- A failed derivation is: a rule-text failure (14.1), a package-ID derivation failure, or an operational owner-lookup failure (14.2). An expected owner outcome is not one.
- New pure helpers, testable without JSON, in `NormalizedFirewallRule.h`/`.cpp` next to `GetRuleTextResolutionFailures` (`NormalizedFirewallRule.h:447`):

```cpp
// true when an entry's name or description failed to resolve, or its package ID could not be derived:
// exactly the entries SetJsonRuleText/SetJsonPackageIdentity write nameResolution, descriptionResolution or
// packageIdFailures for
bool
EntryHasDerivationFailure(const std::optional<RulePackageIdentity>& packageIdentity, const RuleText& ruleText) noexcept;

// EntryHasDerivationFailure for the rule, or an operational (not expected) owner-lookup failure
bool
RuleHasDerivationFailure(const NormalizedFirewallRule& rule) noexcept;
```

- A failed rule text is `RuleTextStatus::Failed` on `ruleText.name` or `ruleText.description` (`NormalizedFirewallRule.h:75-87`, `102-119`); a failed package ID is `packageIdentity.has_value() && FAILED(packageIdentity->packageIdFailure)` (section 3.5).

- Deleted rules (`excludedDeletedRuleCount`, `InboundProfileAnalysis.cpp:345`) are not examined and do not lower the section; their failures still appear in the store lists, which lower the store.
- Schema: `inboundRuleAnalysis.status` becomes `enum [completed, partial]` (links in section 3.8.2).
- [F] Public rules named in `matchedPublicRules` are themselves examined: every `IncludesPublic` rule is added to a group (`InboundProfileAnalysis.cpp:351-354`), so the section rule of 3.8 adds nothing for inbound.

### 2.5 Result finalization (rule commands)

In `FinishProfileJsonReport`, for a result whose `command` is `analyze_rules`, `clean_rules` or `analyze_inbound_rules`:

```cpp
// nothing collected: no profile written, and no store completed or partial (not_present is not data, Q3)
if (!JsonRuleResultCollectedData(result))          -> failed
else if (marked failed || !IsJsonResultComplete)   -> partial
else                                               -> completed
```

- `JsonRuleResultCollectedData(const JsonObject& result)` (file-local): `data.firewallProfiles` is non-empty, or any store has status `completed` or `partial`. A `skipped` clean store is not collected data; a `completed` store with `ruleCount 0` is (its rules were read).
- A result `RecordProfileJsonFailure` marked `failed` becomes `partial` when stores were collected; its result diagnostic is unchanged.
- Other commands keep today's code (Batch C, Q8).

### 2.6 Run finalization

[R] Apply the new rule only when every result is a rule-command result (option B). Runs with any other command keep today's logic until Batch C, because those commands' result statuses do not follow the rule yet (they start `partial`, `GetJsonResultObject:313`, and are finalized by special cases, `IsJsonResultComplete:464-476`).

| Condition (rule-only run) | Run status |
|---|---|
| not `StoppedEarly`, exit code 0, every result `completed`, no top-level diagnostic | `completed` |
| otherwise, and any result collected data (`completed` or `partial`) | `partial` |
| otherwise | `failed` |

- A run with no results keeps today's logic.
- **Effect on tests** (`tests\ProfileJsonReportTests.cpp`): `status-analyze-stopped-early` `{completed, failed}` -> `{completed, partial}` (`7065-7067`); `status-analyze-profile-failure` `{failed, partial}` -> `{partial, partial}` (`7197-7207`); `analyze-rules-empty-access-denied` stays `partial` (`6600-6602`), because the run has no results and keeps today's logic (bullet above); `analyze-rules-empty-stopped-early` stays `failed` (`6604-6606`). Under option B, the `list_app_packages`, `analyze_app_package_rules`, WFP and Shields Up assertions (`1832-1838`, `2022-2029`, `2594-2597`, `2843`, `3259`, `7284-7292`) do not change.

### 2.7 Schema (14.1)

All keywords used are on the validator allow-list (`tests\Test-FwDiagnoseJsonSchemas.ps1:76-81`).

- `analyze-rules.schema.json` `ruleStoreBase` (`39-156`), new `allOf[3]`: `if` `status const completed`, `then` each section property (`applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis`, `filterRankings`, `duplicateAnalysis`) has `properties.status.not.enum [partial, failed]`, and `ruleTextResolutionFailures` and `propertyFailures` have `maxItems 0`.
- `clean-rules.schema.json` `cleanRuleStore` (`32-40`): `allOf` [`$ref ruleStoreBase`, `if status const completed then properties.cleanup.properties.status.const completed`].
- `clean-rules.schema.json` `cleanup` (`73-135`): `then` (status `partial`) becomes `anyOf` [`required diagnostics` with `minItems 1` and `code const cleanup_interrupted`, `properties.counts.properties.failedCount.minimum 1`, `properties.actions.contains $ref #/$defs/cleanupActionWithFailedDerivation` (section 3.8.2)]; `diagnostics`, when present, still holds only `cleanup_interrupted`. `else` (status `completed`) keeps `not required diagnostics` and adds `counts.failedCount const 0` and `properties.actions.not.contains $ref #/$defs/cleanupActionWithFailedDerivation`.
- `analyze-rules.schema.json` `duplicateAnalysis.status` (`933-935`) becomes `enum [completed, partial]` (section 3.8.2).
- `analyze-inbound-rules.schema.json` `inboundStore` (`22-80`): `if status const completed then` `ruleTextResolutionFailures` and `propertyFailures` `maxItems 0`, and `inboundRuleAnalysis.properties.status.const completed`. `inboundRuleAnalysis.status` (`84-86`) becomes `enum [completed, partial]`.
- Result and run statuses are already `enum`s that include all three values; no schema change.

### 2.8 Captures and tests (14.1, with the deferred capture fixes)

The deferred follow-up "existing captures that break the classification rule" (`JSON-OUTPUT-PLAN.md`, "Where we left off"; `TESTING-PLAN.md`, JSON schemas) is folded in, because 14.1 rewrites these captures anyway:

- `TestAnalyzeRulesProductionOrderJson` (`tests\ProfileJsonReportTests.cpp:3654`) and `TestCleanRulesProductionOrderJson` (`3941`) write all ten stores in production order, not a subset.
- Summary captures write `filterRankings.limit` 3, as production does without `-verbose` (`FilterRanking.cpp:137`).
- G1(a) findings match its rules: package findings only on rules with a package ID or family name, owner findings only on rules with an owner, and one duplicate set for identical rules. Per-user application paths use `%HOMEPATH%`, `%USERNAME%` or `%ONEDRIVE%` (`NormalizedFirewallRule.cpp:682`), not `%LOCALUSERPROFILE%`.
- G2 (`TestCleanRulesProductionOrderJson`, `tests\ProfileJsonReportTests.cpp:3941`; the `degraded` capture at `3858` is the analyze-rules G1(b) scenario, not G2): the findings and cleanup actions name rules whose backing `NormalizedFirewallRule`s do not support them. "Owner rule" (`3959`) and "Profile rule" (`4010`) have no owner, yet have owner findings (`3972-3980`, `4013-4022`) and owner cleanup actions (`3993-3996` declined `UnresolvedUserOwner`; `4030-4035` succeeded `MissingLocalProfile`). [R] Repair the backing rules so the existing findings and actions follow from them; the action kinds, counts and assertions stay:
  - "Owner rule": `SetOwnerLookupFailure(local, 1, L"not-a-sid", UserOwnerResolveFailure::InvalidSidString, HRESULT_FROM_WIN32(ERROR_INVALID_SID))`, an expected outcome (`NormalizedFirewallRule.cpp:1447-1451`) that matches the `unresolvedSidRules` finding and the `UnresolvedUserOwner` action.
  - "Profile rule": owner `S-1-5-21-1-2-3-1002` resolved to `CONTOSO\alice`, as the `setOwner` lambda does (`4468-4475`), matching `missingLocalProfileRules` and the `MissingLocalProfile` action; `is_rule_deleted = true`, because its deletion succeeded.
  - "Missing app rule" (`3958`): `RecordFileLookupFailure(..., HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))` to match its finding (`3965-3971`), and `is_rule_deleted = true` for its succeeded deletion (`3988-3992`).
  - `SetOwnerLookupFailure` (`4900-4910`) and `SetApplicationLookupFailure` (`4887-4892`) are defined after G2; move them above `TestCleanRulesProductionOrderJson` (with `ProductionOrderStore`, `3348`).
  - Alternative: remove both owner findings and both owner actions and lower the counts (`localUserOwnerRuleCount`, `cleanupSummary`, candidate/attempted counts) and their assertions; this loses the only production-order coverage of the two owner action kinds.
  - Summary `limit` 3 (`4052`, `4067` write 10 in both modes).
- [R] G1(a) (`complete`, `3771`) stays all-`completed`: its rule-text failure moves to its own capture (`analyze-rules-production-rule-text-*`), which shows store, result and run `partial`. In that capture the failed rule is also one rule of a duplicate set, so `duplicateAnalysis` is `partial` too (section 3.8, example 6.2).
- Section statuses in every existing capture and unit test are re-derived from the section rule (section 3.8): a section that writes, in any mode, an entry with `nameResolution`, `descriptionResolution` or `packageIdFailures` is `partial`. Known case: `TestRuleTextResolutionJson` (`tests\ProfileJsonReportTests.cpp:1307`) writes cleanup records with failed rule text (`1391-1409`), so its `cleanup` becomes `partial`; any assertion on that status changes.
- New G1(d): a profile failure with no store collected gives result `failed`. The existing `profile-failure` capture (`3913`) has stores, so it becomes result `partial`.
- G2 already has one failed deletion (`4003`), so under 14.1 its Local store's `cleanup` and the store become `partial`. A separate `clean-rules-production-failed-deletion-*` capture is still added with no other failure, so the cleanup rule is shown alone.
- New unit test for the owner deduplication (section 3.2): a `-clean-rules` store where "Missing app rule" is deleted (`is_rule_deleted = true`) and also has an operational owner failure (`SetOwnerLookupFailure(..., AccountLookupFailed, HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE))`). `AnalyzeUserOwnerRules` gives no `uncheckedSidRules` entry; `GetPropertyFailures(rules, DeletedRuleLocalUserOwner)` gives one `localUserOwner` entry with `LookupAccountSidW`; after both writers the store has that entry and is `partial`. A second rule with the same owner failure that is not deleted appears only in `uncheckedSidRules`.
- Unit checks for `RollUpJsonStoreStatus` through the writers: a `completed` store with each section `partial`/`failed`; a non-empty failure list; and stores that are `skipped`, `not_present`, `not_collected` or `failed`, which never change.

---

## 3. 14.2 design: failed derivations keep the raw value, the API and the error

### 3.1 Audit at HEAD

"Compliant" means a failure keeps the raw value plus, beside it and in summary as well as verbose, the API that failed and the error.

| # | Property | Derived at [F] | Written at [F] | At HEAD | Compliant | Batch A |
|---|---|---|---|---|---|---|
| 1 | Rule `resolvedName`/`resolvedDescription` | `NormalizedFirewallRule.cpp:737-740` | `SetJsonRuleText` `ProfileJsonReport.cpp:185`; store list `2551-2577` | raw, `*Resolution`, store list (summary and verbose) | evidence yes; status no | 14.1 |
| 2a | Application environment expansion | `ExpandEnvironmentStringsW` `NormalizedFirewallRule.cpp:329` (in `ExpandString`, `320-359`) | `uncheckedApplicationRules`, `reason environment_expansion_failed` + `error`, **no `operation`** (`ProfileJsonReport.cpp:1747-1752`); schema allows `operation` only for `file_lookup_failed` (`schemas\analyze-rules.schema.json:341-345`, `412-428`) | section `partial` | **no** (API missing) | 3.10 |
| 2b | Application file lookup | `FindFirstFileExW` `NormalizedFirewallRule.cpp:1565`; `RecordFileLookupFailure` `1466`, `1577` | `file_lookup_failed`, `operation FindFirstFileExW`, `error` (`ProfileJsonReport.cpp:1740-1746`); unchecked list in summary | operational -> unchecked, section `partial` (14.3) | yes (analyze, clean) | none |
| 3 | Local user owner (analyze, clean) | `ProcessLocalUserSid` `1588-1690` | `uncheckedSidRules` with `operation` + `error` (`ProfileJsonReport.cpp:2133-2146`), summary and verbose | operational -> unchecked, section `partial` (14.3) | yes, except `-clean-rules` rules deleted for a missing application before the owner analysis, which `AnalyzeUserOwnerRules` skips (`UserOwnerAnalysis.cpp:88-92`) and so appear nowhere | 3.2 |
| 4 | `missingLocalProfileRules[].domain/user` | same | `userOwnerAnalysis` verbose list | written only when resolved | n/a | none |
| 5 | Rule status category | `CheckForRulesWithErrorStatus` | `ruleDetails` (`1641-1700`) | raw `status`/`statusHex`; no failure path | yes | none |
| 6 | Profile coded values | profile reader | profile writer | unknown: raw `code` + warning; read failure: `null` + `policy_property_read_failed` | yes | none |
| 7 | `keepChoice.choices` | `DuplicateAnalysis.cpp` | `ProfileJsonReport.cpp:2632-2662` | raw text, `choiceRuleIds`, store list | yes | none |
| 8 | `filterRankings[].ruleName` | `FilterRanking.cpp` | `ProfileJsonReport.cpp:2237` | raw; covered by the store list (Q6) | yes | none |
| 9 | Inbound non-user `contents`, flags | `GetRuleContentFields` `NormalizedFirewallRule.cpp:2273` | `ProfileJsonReport.cpp:2480-2496` | formatting of raw fields; no failure path | yes | none |
| A | Rule `packageId` from `packageFamilyName` | `NormalizedFirewallRule.cpp:873-914` | `SetJsonPackageIdentity` `ProfileJsonReport.cpp:66-97` | `packageIdError` only; API lost; most entries verbose only; no section or store effect | **no** | 3.3, 3.4 |
| B | Inbound owner (`contents.user`) | `ProcessLocalUserSid`; `NormalizedFirewallRule.cpp:2302-2317` | `ProfileJsonReport.cpp:2491-2496` (verbose only) | `"<SID> (not resolved)"`; no API, no error, nothing in summary; inbound has no `userOwnerAnalysis` | **no** | 3.3, 3.4 |
| 10 | Installed-package SIDs | `AppContainers.h:98-160` | `ProfileJsonReport.cpp:1867-1890`; `AppPackageReferenceAnalysis.cpp:105-165` | `operation` always `derive_app_container_sid`, even for the convert step | **no** | 3.6 |
| C | Local-profile SID list | `FirewallRules.cpp` | - | fixed by 14.0 (`ede704e`) | yes | none |

Non-compliant at HEAD: 2a (API name), A, B, 10, and the status half of row 1 (14.1).

### 3.2 `propertyFailures`: decision

[R] **Keep a store-level list, narrowed to the facts nothing else records.** Without it, a summary report has no evidence for rows A and B: rule entries in `packageAnalysis` and inbound are verbose-only (`ProfileJsonReport.cpp:1861-1866`, `2463`), and the store would be `partial` with no reason.

| Property | Commands | Entries | Why not elsewhere |
|---|---|---|---|
| `packageId` | all three | every rule in the store whose package-ID derivation failed | no section owns rule package IDs; entries are verbose only |
| `localUserOwner` | `analyze_inbound_rules`: every rule; `clean_rules`: rules deleted before the owner analysis; `analyze_rules`: none | every rule whose owner lookup failed with an **operational** error **and** that `userOwnerAnalysis.uncheckedSidRules` does not hold | inbound has no `userOwnerAnalysis`; `-clean-rules` deletes missing-application rules (`FirewallRules.cpp:1279-1292`) before `CheckUnresolvedUserAccountRules` (`1298-1301`), and `AnalyzeUserOwnerRules` skips deleted rules (`UserOwnerAnalysis.cpp:88-92`) |

- **Deduplication is by actual coverage, not by command.** A fact is written in the store list only when no 14.3 list holds it. In `-analyze-rules` every rule reaches `AnalyzeUserOwnerRules`, so the list has no `localUserOwner` entries. The console and the deletions do not change.
- Not included: application file lookups and expansion failures (14.3 `uncheckedApplicationRules`), rule text (`ruleTextResolutionFailures`), expected owner outcomes (findings, Q1).
- `packageId` entries cover every rule in the store, like `ruleTextResolutionFailures` (`FirewallRules.cpp:575`), including rules later deleted and, in inbound, non-inbound rules.
- Always written for rule stores that reached analysis (the key can be filled), in summary and verbose, next to `ruleTextResolutionFailures`; omitted on `not_present` inbound stores (section 5).
- Entry: `{ruleId, property, raw, diagnostic}`. `raw` is the family name (`packageId`) or the owner SID string (`localUserOwner`).
- New pure function in `NormalizedFirewallRule.h`/`.cpp`, next to `GetRuleTextResolutionFailures` (`NormalizedFirewallRule.h:426-447`):

```cpp
enum class DerivedProperty : uint8_t { PackageId, LocalUserOwner };
enum class PropertyFailureScope : uint8_t
{
    PackageId,                  // analyze_rules, clean_rules: every rule
    PackageIdAndLocalUserOwner, // analyze_inbound_rules: every rule
    DeletedRuleLocalUserOwner,  // clean_rules, after the owner analysis: owners of rules with is_rule_deleted
};

struct PropertyFailure
{
    std::optional<std::wstring> ruleId;
    DerivedProperty property{DerivedProperty::PackageId};
    std::wstring raw;
    PCWSTR operation{};   // the literal API name
    HRESULT error{S_OK};
};

// in rule order
std::vector<PropertyFailure>
GetPropertyFailures(const std::vector<NormalizedFirewallRule>& rules, PropertyFailureScope scope);
```

- Writer `WritePropertyFailuresJson(policy, failures, command)` in `ProfileJsonReport.cpp`. It appends the entries to the store's `propertyFailures` array, creating the array when it is missing, and attaches it through `SetJsonStoreSection`, so the store rolls up after each call. It does nothing for a `not_present` inbound store (section 5).
- First call: from `ReportRuleTextResolutionFailures` (`FirewallRules.cpp:573-578`), which already runs for every analyzed store in all three commands (`1257-1259`, `1434`), with scope `PackageId` (analyze, clean) or `PackageIdAndLocalUserOwner` (inbound). It prints nothing new. The function keeps its name to limit churn; its comment is updated.
- Second call, `-clean-rules` only: in `ProcessFirewallRules` right after `CheckUnresolvedUserAccountRules` (`FirewallRules.cpp:1300-1301`), before `DeleteUnresolvedUserAccountRules` (`1303-1315`), with scope `DeletedRuleLocalUserOwner`. At that point `is_rule_deleted` is set only by `DeleteMissingAppRules` (`ApplicationAnalysis.cpp:285`), so the entries are exactly the operational owner failures `AnalyzeUserOwnerRules` skipped. Rules deleted later (owners, `UserOwnerAnalysis.cpp:387`; duplicates, `DuplicateAnalysis.cpp:400`) were already in `uncheckedSidRules`, or had an expected outcome. No `printf`; the step name is unchanged. [I] If the missing-application deletion is interrupted, the store is already `partial` with `store_analysis_interrupted`, and the owner facts of that store are not collected.
- Entry order: `packageId` entries in rule order (rules are sorted by name at `FirewallRules.cpp:1250`), then the appended `localUserOwner` entries in rule order.
- Schema: a shared `propertyFailure` in `common.schema.json` `{ruleId, property enum [packageId, localUserOwner], raw, diagnostic}`, with `if property const packageId then diagnostic.properties.code.const package_id_not_derived`, else `local_user_owner_not_resolved`. `ruleStoreBase` (shared by `analyze_rules` and `clean_rules`) and `inboundStore` reference it; the schema does not forbid `localUserOwner` in `analyze_rules`, which never writes one (an analyze-only restriction would need its own store definition).
- `PrettifyJson`: add `propertyFailures` after `ruleTextResolutionFailures` in `storeOrder` (`ProfileJsonReport.cpp:698-713`), and a `propertyFailureOrder` `{ruleId, property, raw, diagnostic}` matched by `ruleId` + `property` + `raw`, before the rule-entry order (`1219-1231`).

### 3.3 Per-entry shapes

**Package ID.** `SetJsonPackageIdentity` writes `packageIdFailures` instead of `packageIdError`:

```json
"packageId": null,
"packageIdSource": "derived_from_family_name",
"packageIdFailures": { "status": "failed", "diagnostic": { "...": "package_id_not_derived" } },
"packageFamilyName": "Contoso.App_8wekyb3d8bbwe"
```

- Same `{status, diagnostic}` shape as `nameResolution`; `PrettifyJson` already orders 2-key `{status, diagnostic}` objects (`ProfileJsonReport.cpp:1225`).
- Written wherever `SetJsonPackageIdentity` is, in all three commands. Key order: `packageIdFailures` replaces `packageIdError` in `ruleEntryOrder` (`793`), `inboundRuleEntryOrder` (`845`) and `cleanupActionOrder` (`919`).

**Inbound owner** (verbose rule entries only, `ProfileJsonReport.cpp:2480-2521`):

- `localUserOwnerSid`: the raw owner string, for every rule with an owner (Q7).
- `userResolution {status: failed, diagnostic}`: only for an **operational** failure. An expected outcome is a finding, shown by `contents.user` `"(not resolved)"` and the raw SID beside it.
- `contents.user` is unchanged, byte for byte.
- Key order in `inboundRuleEntryOrder` (`836-851`): `localUserOwnerSid`, `userResolution` after `packageFamilyName`.

### 3.4 New diagnostic codes

Added to the end of `diagnosticCode` (`common.schema.json:83-109`), with branches `allOf[23]` and `allOf[24]` of `diagnostic`, after `local_profile_name_not_resolved` (`851-880`).

| Code | Severity | `operation` | `subject` | `error` |
|---|---|---|---|---|
| `package_id_not_derived` | `warning` | `enum [DeriveAppContainerSidFromAppContainerName, ConvertSidToStringSidW]` | `{property: packageId, packageFamilyName}` | required |
| `local_user_owner_not_resolved` | `warning` | `enum [ConvertStringSidToSid, LookupAccountSidW]` (as `GetUserOwnerLookupApiName` writes) | `{property: localUserOwner, localUserOwnerSid}` | required |

- [R] `warning`, as for rule-text failures: the rule is reported, but one property is unknown.
- Messages: "The package ID (app-container SID) could not be derived from the rule's package family name." and "The rule owner's account name could not be looked up because of an error; the rule owner was not checked."
- Each is built by a helper beside `GetJsonRuleTextDiagnosticObject` (`ProfileJsonReport.cpp:131`), used by both the per-entry object and the store list.

### 3.5 Recording the API

- New enum in `RulePackageIdentity.h`: `enum class AppContainerSidStep : uint8_t { DeriveAppContainerSid, ConvertSidToString };` (`AppContainers.h` already includes it through `NormalizedFirewallRule.h` [I]; include it directly where used).
- `RulePackageIdentity` (`RulePackageIdentity.h:22-31`): `packageIdError` becomes `packageIdFailure` (`HRESULT`, `S_OK` otherwise) plus `AppContainerSidStep packageIdFailedStep`. Set at `NormalizedFirewallRule.cpp:898-910`.
- Owner: no new field; `resolve_name_failure` and `resolve_name_error` already hold the step and error (`NormalizedFirewallRule.h:240-241`).

### 3.6 Row 10: installed-package SIDs

- `RecordSidError(type, error, step)` (`AppContainers.h:85-96`) also stores `full_name_sid_failed_step`/`family_name_sid_failed_step` next to the errors (`63`, `68`); called with `DeriveAppContainerSid` (`110`) and `ConvertSidToString` (`125`).
- `AppPackageRecord` (`AppPackageReferenceAnalysis.h:52-54`) gains `fullNameSidFailedStep`/`familyNameSidFailedStep`, copied at `AppContainers.cpp:87-93`. `AppContainerSidFailure` (`PackageAnalysis.h:50-55`) gains `step`, filled at `AppContainers.cpp:234-240`.
- Operation written: `ConvertSidToStringSidW` for the convert step; `derive_app_container_sid` for the derive step and for the placeholder `E_UNEXPECTED` case (SID missing with no recorded error, `AppPackageReferenceAnalysis.cpp:143`, `156`).
- Writers: `ProfileJsonReport.cpp:1877` and `AppPackageReferenceAnalysis.cpp:113` (inventory, also used by `list_app_packages` and `analyze_app_package_rules`, because the diagnostic is shared).
- Schema: branch 7 (`common.schema.json:369-377` and later) `operation` `const derive_app_container_sid` becomes `enum [derive_app_container_sid, ConvertSidToStringSidW]`.
- [I] The derive step's literal name (`DeriveAppContainerSidFromAppContainerName`) is item 15, because it renames an existing value.

### 3.7 Existing operation values left for item 15 (Batch B)

Batch A writes literal API names only for the new fields above and the row 10 convert step. It leaves these existing values: `derive_app_container_sid` (derive step and placeholder), `load_app_packages`, `read_profile_list`, `clean_rules`, `load_firewall_rules`, `collect_firewall_profiles`, `enumerate_wfp_filters`, `parse_string_resource_reference` and the other rule-text step names, and the store-interruption step names (for example `check_rule_status`, `FirewallRules.cpp:1170`).

### 3.8 Status effects (14.2)

| Failure | Section | Store | Result, run |
|---|---|---|---|
| Rule-text failure (14.1, Q2) | every section that writes an entry for the rule is `partial` (3.8.1) | `partial` (store list) | `partial` |
| Rule package-ID derivation (Q11: every one) | `packageAnalysis` `partial` when the rule has a family name it counted (`PackageAnalysis.cpp:47-64`); every section that writes an entry for the rule is `partial` (3.8.1); `inboundRuleAnalysis` `partial` when the rule was examined | `partial` (store list) | `partial` |
| Inbound operational owner failure | `inboundRuleAnalysis` `partial` when examined | `partial` (store list) | `partial` |
| `-clean-rules` operational owner failure on a rule deleted for a missing application | unchanged: `userOwnerAnalysis` never saw the rule, and the `applicationAnalysis` and `cleanup` entries for it write no owner derivation | `partial` (store list) | `partial` |
| Installed-package convert step | unchanged (`packageAnalysis` already `partial` for family-name failures, `ProfileJsonReport.cpp:1847-1855`) | via section | unchanged |

- `PackageAnalysis` (`PackageAnalysis.h:57-66`) gains `bool packageIdFailed`, set in `AnalyzePackageRules` (`PackageAnalysis.cpp:47-64`); the writer uses it with `familyNameFailed`. `PrintPackageAnalysis` does not read it.

#### 3.8.1 The section rule (decided 2026-12-10)

**A section is `partial` when it writes an entry with a failed derivation**, in any mode: an entry that carries `nameResolution`, `descriptionResolution` or `packageIdFailures` (and, for inbound rule entries, `userResolution`). This replaces the Revision 3 rule (only the sections whose analysis is affected). `packageAnalysis` and `inboundRuleAnalysis` keep their analysis-based lowering as well (OR).

- **Detection is from the analysis structs, never from the JSON**, so a summary report and a verbose report of the same analysis have the same statuses, even where the list is verbose-only. Each writer tests every finding it would write in any mode with `EntryHasDerivationFailure(packageIdentity, ruleText)` (section 2.4); inbound uses `RuleHasDerivationFailure`.
- **One fact, one place.** No new section diagnostic. The evidence is the entry's own keys (verbose) and the store lists `ruleTextResolutionFailures`/`propertyFailures` (summary and verbose).
- **Precedence:** `applicationAnalysis` `skipped` (WOW64) and `packageAnalysis` `failed` are not changed by this rule; the store list still lowers the store.
- An operational owner failure is not an entry derivation outside inbound: `applicationAnalysis`, `userOwnerAnalysis`, `duplicateAnalysis` and `cleanup` entries write no owner-resolution key. `userOwnerAnalysis` already lowers for it through `uncheckedSidRules` (14.3).

| Section | Writer [F] | Entries written (mode) [F] | Struct fields tested | New status at [F] |
|---|---|---|---|---|
| `applicationAnalysis` | `WriteApplicationAnalysisJson` `ProfileJsonReport.cpp:1709-1793`; entries by the `ruleEntries` lambda `1724-1763` (`SetJsonPackageIdentity`/`SetJsonRuleText` `1759-1760`) | `serviceProfileVariableRules`, `uncheckedApplicationRules` (both modes, `1785-1786`); `missingApplicationRules` (verbose, `1789`) | `ApplicationRuleFinding::packageIdentity`, `ruleText` (`ApplicationAnalysis.h:50-52`) over the three vectors (`60-63`) | `1773-1777`: not skipped and (`uncheckedApplicationRules` non-empty or any finding has a failed derivation) -> `partial` |
| `packageAnalysis` | `WritePackageAnalysisJson` `1796-1907`; `ruleEntries` lambda `1828-1845` (`1839-1840`) | `missingPackageIdRules`, `missingPackageFamilyNameRules` (verbose, `1863-1869`), both from `missingPackageRules` | `PackageRuleFinding::packageIdentity`, `ruleText` (`PackageAnalysis.h:35-37`) over `missingPackageRules` (`64`) | `1855`: `familyNameFailed` or `packageIdFailed` or any finding with a failed derivation -> `partial`; the `failed` path (`1804-1817`) writes no entries and is unchanged |
| `userOwnerAnalysis` | `WriteUserOwnerAnalysisJson` `2052-2189` | `uncheckedSidRules` (both, `2134-2146`); `unresolvedSidRules` (verbose, `2151-2167`); `missingLocalProfileRules` (verbose, `2170-2182`) | `UnresolvedSidFinding` (`UserOwnerAnalysis.h:86-88`) over `uncheckedSidRules`/`unresolvedSidRules` (`109-110`); `MissingLocalProfileFinding` (`99-100`) over `missingLocalProfileRules` (`112`) | `2070-2075`: today's condition or any finding with a failed derivation -> `partial` |
| `duplicateAnalysis` | `WriteDuplicateAnalysisJson` `2278-2335` | `duplicateSets[].rules[]` (verbose, `2305-2331`; `2325-2326`) | `NormalizedFirewallRule::package_identity`, `rule_text` for every rule in `[duplicate_rule_begin, duplicate_rule_end)` (`DuplicateAnalysis.h:21-22`) of every set (`31`) | `2295`: any such rule with a failed derivation -> `partial`, else `completed` |
| `cleanup` | `WriteCleanupJson` `2593-2760` | duplicate actions: `keptRule` (`2665-2676`, rule text only) and `rules[]` (`2682-2694`); `delete_rule` actions (`2704-2722`); both modes | `RuleDeletionRecord::packageIdentity`, `ruleText` (`RuleDeletion.h:70-75`) for every record in every action's `rules` (`95`); `keptRule` is one of those records (`2667`) | `2728`: interrupted or `failed > 0` or any record with a failed derivation -> `partial` (section 2.3) |
| `inboundRuleAnalysis` | `WriteInboundProfileAnalysisJson` `2379-2535` | `groups[].ruleLists[].rules[]` (verbose, `2467-2518`) and their `matchedPublicRules[]` (`2500-2515`, rule text only) | `RuleHasDerivationFailure(*entry.rule)` for every entry of every group (section 2.4); public matches are examined rules too | `2424`: as section 2.4 (no further change) |

- `filterRankings` writes `ruleName` and `ruleIds` only (`ProfileJsonReport.cpp:2231-2260`), not rule entries, so it is not lowered (Q6).
- The store-level `ruleDetails` (`1690-1691`) is not a section; the store lists already lower the store.

#### 3.8.2 Schema for the section rule

Only allow-listed keywords (`tests\Test-FwDiagnoseJsonSchemas.ps1:76-81`: `contains`, `not`, `anyOf`, `allOf`, `if`/`then`/`else`, `required`, `const`, `enum` are all on it).

- `common.schema.json` new def `entryWithFailedDerivation`: `anyOf [required nameResolution, required descriptionResolution, required packageIdFailures]`. `nameResolution`/`descriptionResolution` exist only when failed (`ruleTextResolution.status const failed`, `common.schema.json:1306-1321`), and `packageIdFailures` likewise (section 3.9).
- `analyze-inbound-rules.schema.json` new def `inboundEntryWithFailedDerivation`: `anyOf [$ref common entryWithFailedDerivation, required userResolution]`.
- Each link below is one direction (a failed entry forces `partial`), except where noted, because the other reasons for `partial` are checked by their own rules. In every `contains` subschema the inspected key is also `required`, so an absent (summary) list never satisfies an `if`.

| Section | Schema change |
|---|---|
| `duplicateAnalysis` (`analyze-rules.schema.json:929-964`) | `status` `const completed` -> `enum [completed, partial]`. New `if required duplicateSets then (if properties.duplicateSets.contains {required rules, properties.rules.contains $ref entryWithFailedDerivation} then status const partial else status const completed)`: in a verbose report the status is exactly determined; in summary any of the two is valid. |
| `applicationAnalysis` (`247-324`) | The existing `if`/`then`/`else` on `skipped` (`305-323`) moves into `allOf[0]`. New `allOf[1]`: `if {properties.status.not.const skipped, anyOf [each of serviceProfileVariableRules, uncheckedApplicationRules, missingApplicationRules: required + contains $ref entryWithFailedDerivation]} then status const partial`. Status enum unchanged (`250-256`). |
| `packageAnalysis` (`432-523`) | The existing `if status failed` block (`477-522`) moves into `allOf[0]`. New `allOf[1]`: `if {properties.status.not.const failed, anyOf [missingPackageIdRules, missingPackageFamilyNameRules: required + contains $ref]} then status const partial`. No diagnostic is required for `partial` (`503-522` only constrains present diagnostics). |
| `userOwnerAnalysis` (`538-760`) | New element of the existing `allOf` (after `701-726`): `if anyOf [uncheckedSidRules, unresolvedSidRules, missingLocalProfileRules: required + contains $ref entryWithFailedDerivation] then status const partial`. `partial` with `uncheckedSidRuleCount 0` and `localProfileCheck completed` is already valid (`701-726`, `664-700`). |
| `cleanup` (`clean-rules.schema.json:73-135`) | New def `cleanupActionWithFailedDerivation`: `anyOf [$ref common entryWithFailedDerivation, {required rules, properties.rules.contains $ref common entryWithFailedDerivation}]` (`keptRule` is also in `rules`). Used in the `then` `anyOf` and `else` of section 2.7, so `cleanup.status` is exactly determined in both modes (actions are always written). |
| `inboundRuleAnalysis` (`analyze-inbound-rules.schema.json:81-`) | `status` `enum [completed, partial]` (section 2.4). New `if properties.groups.contains {required ruleLists, properties.ruleLists.contains {required rules, properties.rules.contains $ref inboundEntryWithFailedDerivation}} then status const partial`. Public matches need no branch: every public match is also an entry of the `includes_public` group. |

- The store rule of section 2.7 (`completed` store has no `partial`/`failed` section) needs no change.
- **As implemented (Review 14d):**
  - Each link is written as "`completed` -> no entry with a failed derivation", the equivalent of "failed entry -> `partial`", because the validator lint allows only `properties`, `const`, `enum` and `required` in an `if`. The `applicationAnalysis` `skipped` and `packageAnalysis` `failed` exceptions stay.
  - `common.schema.json` also has `packageIdSubject` and `localUserOwnerSubject`; `entryWithFailedDerivation` has inbound and cleanup variants.
  - `userOwnerAnalysis`: the existing `allOf` element for `localProfileCheck` `completed` or `not_applicable` with `uncheckedSidRuleCount` 0 forced `status: completed`, which rejected the section rule's `partial`. It now also allows `partial` when an entry in `unresolvedSidRules` or `missingLocalProfileRules` has a failed derivation, or in summary output, which omits those lists; the evidence is then in the store's failure lists.
- **Coverage** (`tests\schema-coverage.json`): predicates for `duplicateAnalysis.status=partial` (verbose, with a failed entry); `applicationAnalysis` `partial` with `uncheckedApplicationRuleCount 0`; `packageAnalysis` `partial` with no `diagnostics`; `userOwnerAnalysis` `partial` with `uncheckedSidRuleCount 0` and `localProfileCheck` not `failed`; `cleanup` `partial` with `failedCount 0` and no `diagnostics`; and the `then` branch of each new `if` (`duplicateAnalysis` inner `then` and `else`, `applicationAnalysis.allOf.1.then`, `packageAnalysis.allOf.1.then`, the new `userOwnerAnalysis` element's `then`, `inboundRuleAnalysis` `then`).
- **Validator mutations:** `duplicateAnalysis.status failed`; verbose `duplicateAnalysis` `completed` with a rule carrying `nameResolution`; verbose `duplicateAnalysis` `partial` with no failed rule; `applicationAnalysis` `completed` with a `missingApplicationRules` entry carrying `packageIdFailures`; `packageAnalysis` `completed` with a failed `missingPackageFamilyNameRules` entry; `userOwnerAnalysis` `completed` with an `unresolvedSidRules` entry carrying `descriptionResolution`; `cleanup` `completed` with a `delete_rule` action carrying `nameResolution`, and one with a duplicate `rules[]` record carrying `packageIdFailures`; `cleanup` `partial` with `failedCount 0`, no diagnostics and no failed entry; `inboundRuleAnalysis` `completed` with a rule carrying `userResolution`.
- **Tests:** for each of the six writers, a unit test whose only failure is one finding's failed derivation (rule text for one, package ID for another), checked in summary and verbose: the section and the store are `partial`, and the section has no new diagnostic. `EntryHasDerivationFailure`: nullopt identity and no text failure (false); `RuleTextStatus::Failed` on name, on description (true); `AppxResource`/`NotIndirect` (false); `packageIdFailure` failed (true).

### 3.9 Q9: removing `packageIdError`

- `ProfileJsonReport.cpp`: comment `66-75`, writer `89-92`, orders `793`, `845`, `919`.
- `common.schema.json` `ruleReferenceBase`: remove `packageIdError` (`1356-1358`) and its `dependentRequired` (`1375-1377`); add `packageIdFailures` (`allOf [$ref ruleTextResolution, diagnostic.code const package_id_not_derived]`) with `dependentRequired packageIdFailures: [packageIdSource]`, and `if required packageIdFailures then properties.packageId.type null`.
- Tests: `tests\FirewallRulePrintTests.cpp:3561`, `3578`, `3601`, `3622`; `tests\ProfileJsonReportTests.cpp:7395`, `7407`, `7412-7414`, `7561`, `7590`, `7629`.
- Validator: the plan's proposed "packageIdDerivation without packageIdError" mutation is not added (none exists at HEAD); add "packageIdFailures without packageIdSource" and "packageIdFailures with a packageId string".
- `schemaVersion` stays `1.0`; `-json` has not been released.

### 3.10 Row 2a: environment expansion names its API

- **[F]** `ExpandString` (`NormalizedFirewallRule.cpp:320-359`) calls only `ExpandEnvironmentStringsW` (`329`) and records `HRESULT_FROM_WIN32(gle)` or `E_UNEXPECTED` (`335-336`). The unchecked entry (`ProfileJsonReport.cpp:1747-1752`) writes `reason` and `error` but no `operation`.
- **Code:** add `entry.SetNamedValue(L"operation", String(L"ExpandEnvironmentStringsW"));` between `reason` and `error`, as the `file_lookup_failed` case does (`1742-1744`). It stays in the existing `uncheckedApplicationRules` entry (summary and verbose); nothing is added to `propertyFailures`. `PrettifyJson` already orders `reason`, `operation`, `error` for these entries (asserted at `tests\ProfileJsonReportTests.cpp:5012-5017`).
- **Schema** (`analyze-rules.schema.json` `applicationRuleEntry`, `325-431`):
  - `properties.operation` (`341-345`) becomes `enum [FindFirstFileExW, ExpandEnvironmentStringsW]`.
  - `allOf[2]` (`395-411`): `if reason enum [file_lookup_failed, environment_expansion_failed] then required operation`.
  - `allOf[3]` (`412-428`): `if required operation then reason enum [file_lookup_failed, environment_expansion_failed]`.
  - New `allOf[4]`: `if reason const environment_expansion_failed then properties.operation.const ExpandEnvironmentStringsW`; new `allOf[5]`: `if reason const file_lookup_failed then properties.operation.const FindFirstFileExW`.
  - `clean-rules` reuses `applicationRuleEntry` through `ruleStoreBase`; no separate change.
- **Coverage** (`tests\schema-coverage.json`): add `analyze-rules:applicationRuleEntry.operation=ExpandEnvironmentStringsW` (instance path `.../applicationAnalysis/uncheckedApplicationRules/*/operation`), and predicates for `allOf.4.then` and `allOf.5.then`; update the `allOf.2.then` predicate (`1326-1342`) to the new reason set.
- **Validator** (`tests\Test-FwDiagnoseJsonSchemas.ps1:1594-1602`): the "environment_expansion_failed entry with operation FindFirstFileExW" mutation stays (now rejected by `allOf[4]`); add "environment_expansion_failed entry without operation" and "file_lookup_failed entry with operation ExpandEnvironmentStringsW"; the `per_user_environment_variable` mutation stays.
- **Tests:** `tests\ProfileJsonReportTests.cpp:5006-5011` expects `{L"{u-app-expand}", L"ExpandEnvironmentStringsW", L"0x80070008"}` and its message no longer says "naming no operation"; `5018-5020` also checks the operation. The other `environment_expansion_failed` sites (`3817`, `7125`, `7445`, `7656`; `tests\FirewallRulePrintTests.cpp:3730`, `3874`) are reviewed for exact-key assertions.

---

## 4. Item 18: free `ConvertStringSidToSid` SIDs with `LocalFree`

- **[F]** Sites: `FirewallRules.cpp:383-384`, `NormalizedFirewallRule.cpp:1596-1597`, `tests\ProfileJsonReportTests.cpp:4582-4583`. Each holds the SID in `wil::unique_sid`, which frees with `FreeSid`; `ConvertStringSidToSid` requires `LocalFree`.
- **[F]** `tests\FirewallRulePrintTests.cpp:3538` and `NormalizedFirewallRule.cpp:897` hold `DeriveAppContainerSidFromAppContainerName` SIDs, which are freed with `FreeSid`: correct, unchanged.
- **Fix (as implemented):** use WIL's own `wil::unique_any_psid` (`wil\resource.h`: `unique_any<PSID, decltype(&::LocalFree), ::LocalFree>`, defined when `SID_DEFINED` and the desktop partition are available) at the three sites, each of which includes `<wil/resource.h>` directly. The design first proposed a local `unique_local_sid` alias; it was replaced by the WIL type on 2026-12-11 at the user's request, so no project-local type is needed.
- **Tests:** none new. Behavior is unchanged, the paths are covered by `TestUserOwnerNameFailureJson` (`3273`) and `TestLocalProfileBakKeyProductionOrderJson` (`4567`), and a wrong deallocator is not observable in a unit test.

---

## 5. Item 17: keys that are always empty (rule commands)

Rule (`JSON-OUTPUT-PLAN.md`, Agreed behavior): leave out a key guaranteed to be empty for that object; write a key the object could fill; verbose-only keys follow the verbose rule.

| Key | Object | Fillable? [F] | Verdict |
|---|---|---|---|
| store `diagnostics` | `clean_rules` `skipped` store | Written `[]` (`ProfileJsonReport.cpp:1617-1618`, `1629-1633`) on a path outside the `try` (`FirewallRules.cpp:1162-1164`), followed by `continue`. Nothing can add to it. | **breaks the rule** |
| store `diagnostics` | `completed` store with `ruleCount 0` (empty store, analyze and clean) | Appended as the last statement (`ProfileJsonReport.cpp:1705`) before `continue` (`FirewallRules.cpp:1236-1242`); nothing after it can throw. | **breaks the rule** |
| store `diagnostics` | analyzed rule store | filled by `WriteStoreInterruptedJson` (`2811-2849`) | ok |
| inbound store `diagnostics` | inbound store | fillable: the rule-text and new failure lists are written after the append (`FirewallRules.cpp:1433-1434`) and can throw into `writeInterruptedStore` | ok |
| `cleanup.diagnostics` | cleanup | written only when interrupted (`2729-2741`) | ok |
| `cleanup.actions`, `cleanupSummary.skippedStores` | cleanup | fillable | ok |
| `ruleTextResolutionFailures`, `propertyFailures` | analyzed rule store, present inbound store | fillable | ok |
| `ruleTextResolutionFailures`, `propertyFailures` | `not_present` inbound store | Inbound analyzes an absent store with no rules (`FirewallRules.cpp:1420-1421`), writes `not_present` (`ProfileJsonReport.cpp:2529-2532`), and then `ReportRuleTextResolutionFailures` writes the list for it (`FirewallRules.cpp:1434`). No rules, so nothing can fill either list. | **breaks the rule** |
| `uncheckedApplicationRules`, `uncheckedSidRules` | sections | fillable; under WOW64 kept per OQ-7 (item 16 fills it) | ok |
| `onlyMatchesIgnoredLocalSubnetCount` | inbound group | written only for `equivalent_to_public` (`2455-2460`) | ok |
| `missingLocalProfileRules` (verbose) | `userOwnerAnalysis` when `localProfileCheck` is `not_applicable` or `failed` | always empty there | verbose rule: noted, unchanged |

**Proposal.** `WriteFirewallRuleStatusJson` omits `diagnostics` for a `skipped` store and for a `completed` store with `ruleCount`. `WriteStoreInterruptedJson` already adds `diagnostics` when missing (`2811-2849`), so a later failure would still be recorded. `WriteRuleTextResolutionFailuresJson` (`2551-2577`) and `WritePropertyFailuresJson` write nothing when `policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)` (the `not_present` test at `2532`); the inbound `not_present` store keeps its `diagnostics` (`2533`), which an interruption can fill. Analyze and clean `not_present` stores already stop before the lists (`ProfileJsonReport.cpp:1620-1624`, `FirewallRules.cpp:1229-1245`).

**Schema** (`analyze-rules.schema.json` `ruleStoreBase` `allOf`, `96-155`):
- `allOf[0]`: `diagnostics` is required for `not_collected`, `failed` and `partial`, and for `completed` without `ruleCount`.
- `allOf[1]` `then` (`skipped`): adds `not required diagnostics`.
- `allOf[2]` `then` (`ruleCount`): adds `not required diagnostics`.
- New mutations: a `skipped` store with `diagnostics`; a `ruleCount` store with `diagnostics`; a `completed` analyzed store without `diagnostics`.

**Schema** (`analyze-inbound-rules.schema.json` `inboundStore`, `22-80`): add `propertyFailures` to `properties` (`25-56`, `additionalProperties false` at `63`), and `allOf` [the existing `if inboundRuleAnalysis` rule (`64-79`), `if status const not_present then not anyOf [required ruleTextResolutionFailures, required propertyFailures]`]. New mutations: a `not_present` inbound store with `ruleTextResolutionFailures []`, and one with `propertyFailures []`. Test: `TestInboundStoreRecords` (`tests\ProfileJsonReportTests.cpp:909`) also calls `WriteRuleTextResolutionFailuresJson` and `WritePropertyFailuresJson` for `absentRsop` (`946`) and asserts neither key is present, while `diagnostics` is.

---

## 6. Worked examples (approved 2026-12-10)

Only the keys that change are shown; `"...": "..."` stands for unchanged keys. Store keys follow `storeOrder` (`ProfileJsonReport.cpp:698-713`): sections, then the lists, then `status`, `reason`, `diagnostics`. Error objects follow `errorOrder`.

### 6.1 A store lowered by a failed section (`-analyze-rules`, packages not loaded)

Before:

```json
{ "store": "local", "displayName": "...",
  "packageAnalysis": { "status": "failed", "diagnostics": [ { "severity": "error", "code": "app_packages_not_loaded", "...": "..." } ] },
  "ruleTextResolutionFailures": [],
  "status": "completed", "diagnostics": [] }
```

After: the same, with `"propertyFailures": []` after `ruleTextResolutionFailures` and **`"status": "partial"`**. Result `partial` and run `partial`, as before (the result was already lowered by `IsJsonResultComplete:492-505`). Summary and verbose are the same.

### 6.2 A rule-text failure only

Before: store, result and run `completed`; `ruleTextResolutionFailures` has one entry. After: store **`partial`**, result **`partial`**, run **`partial`** (Q2). The entry is unchanged:

```json
"ruleTextResolutionFailures": [ { "ruleId": "{...}", "field": "name", "raw": "@contoso.dll,-101",
  "diagnostic": { "severity": "warning", "code": "string_resource_dll_load_failed", "...": "..." } } ],
"propertyFailures": [],
"status": "partial"
```

If the rule is also one of a duplicate set, `duplicateAnalysis` becomes `partial` as well, in summary and verbose (section 3.8.1); no section diagnostic is added. Summary:

```json
"duplicateAnalysis": { "status": "partial", "ignoredFields": [ "..." ], "duplicateSetCount": 1, "duplicateRuleCount": 2 }
```

Verbose adds the set, whose entry for the rule carries the existing `nameResolution` (unchanged):

```json
"duplicateSets": [ { "ruleCount": 2, "application": "...", "rules": [
  { "ruleId": "{...}", "name": "@contoso.dll,-101", "...": "...",
    "nameResolution": { "status": "failed", "diagnostic": { "code": "string_resource_dll_load_failed", "...": "..." } } },
  { "ruleId": "{...}", "...": "..." } ] } ]
```

The same applies to any other section listing the rule: an `applicationAnalysis`, `packageAnalysis` or `userOwnerAnalysis` finding, or a `cleanup` action record.

### 6.3 `-clean-rules` with one failed deletion

Before:

```json
"cleanup": { "status": "completed",
  "counts": { "candidateRuleCount": 2, "attemptedCount": 2, "succeededCount": 1, "failedCount": 1, "declinedCount": 0, "skippedCount": 0 },
  "actions": [ { "action": "delete_rule", "...": "...", "outcome": "failed",
                 "error": { "domain": "hresult", "code": 2147942405, "hex": "0x80070005" } }, "..." ] },
"status": "completed"
```

After: **`"cleanup": { "status": "partial", ...`** and store **`"status": "partial"`**; no new diagnostic (the action's `outcome` and `error` and `failedCount` are the evidence). Result `partial`; run `partial` (it was already `partial` when the exit code was non-zero).

### 6.4 Result after a profile failure, stores collected

Before: `"results": [ { "command": "analyze_rules", "status": "failed", "diagnostics": [ { "code": "firewall_profile_collection_failed", "...": "..." } ], "data": { "firewallProfiles": [], "stores": [ { "store": "local", "status": "completed", "...": "..." }, "..." ] } } ]`, run `partial`.

After: result **`"status": "partial"`** (stores were collected); the diagnostic is unchanged; run `partial`. With no store collected (new capture G1(d)), the result stays `failed` and the run becomes **`failed`**.

### 6.5 Run stopped early with data

Before: `"run": { "status": "failed", ... }`, result `completed` (`status-analyze-stopped-early`). After: run **`"partial"`**, result unchanged. With no data collected the run stays `failed`.

### 6.6 Rule package-ID derivation failure

Verbose entry, before (`packageAnalysis.missingPackageFamilyNameRules[0]` and any other list naming the rule):

```json
{ "ruleId": "{...}", "name": "Contoso", "...": "...",
  "packageId": null, "packageIdSource": "derived_from_family_name",
  "packageIdError": { "domain": "hresult", "code": 2147942487, "hex": "0x80070057" },
  "packageFamilyName": "Contoso.App_8wekyb3d8bbwe" }
```

After:

```json
{ "ruleId": "{...}", "name": "Contoso", "...": "...",
  "packageId": null, "packageIdSource": "derived_from_family_name",
  "packageIdFailures": { "status": "failed",
    "diagnostic": { "severity": "warning", "code": "package_id_not_derived",
      "message": "The package ID (app-container SID) could not be derived from the rule's package family name.",
      "operation": "DeriveAppContainerSidFromAppContainerName",
      "subject": { "property": "packageId", "packageFamilyName": "Contoso.App_8wekyb3d8bbwe" },
      "error": { "domain": "hresult", "code": 2147942487, "hex": "0x80070057" } } },
  "packageFamilyName": "Contoso.App_8wekyb3d8bbwe" }
```

Store, summary and verbose:

```json
"packageAnalysis": { "status": "partial", "...": "..." },
"ruleTextResolutionFailures": [],
"propertyFailures": [ { "ruleId": "{...}", "property": "packageId", "raw": "Contoso.App_8wekyb3d8bbwe",
  "diagnostic": { "...": "same diagnostic as above" } } ],
"status": "partial"
```

Before, summary output had no evidence and every status was `completed`. Every other section that lists the rule (for example `duplicateAnalysis` when the rule is a duplicate, or a `cleanup` record in `-clean-rules`) is also `partial` (section 3.8.1); its entry carries the same `packageIdFailures` object, and no section diagnostic is added.

### 6.7 Installed-package SID convert step

Before: `packageAnalysis.diagnostics[0]` `{ "severity": "error", "code": "app_container_sid_not_derived", "operation": "derive_app_container_sid", "subject": { "property": "installedPackages", "packageFamilyName": "Contoso.App_8wekyb3d8bbwe" }, "error": { "domain": "hresult", "code": 2147942414, "hex": "0x8007000E" }, "...": "..." }`.

After: **`"operation": "ConvertSidToStringSidW"`**; everything else unchanged. The same change applies to `list_app_packages` and `analyze_app_package_rules` inventory diagnostics. A derive-step failure still writes `derive_app_container_sid` (item 15).

### 6.8 Inbound rule with an operational owner-lookup failure

Verbose rule entry, before:

```json
{ "ruleId": "{...}", "name": "Owner rule", "...": "...",
  "enabled": true, "action": "allow", "targetsLocalUser": false,
  "contents": { "user": "S-1-5-21-1-2-3-1001 (not resolved)", "...": "..." } }
```

After:

```json
{ "ruleId": "{...}", "name": "Owner rule", "...": "...",
  "localUserOwnerSid": "S-1-5-21-1-2-3-1001",
  "userResolution": { "status": "failed",
    "diagnostic": { "severity": "warning", "code": "local_user_owner_not_resolved",
      "message": "The rule owner's account name could not be looked up because of an error; the rule owner was not checked.",
      "operation": "LookupAccountSidW",
      "subject": { "property": "localUserOwner", "localUserOwnerSid": "S-1-5-21-1-2-3-1001" },
      "error": { "domain": "hresult", "code": 2147944122, "hex": "0x800706BA" } } },
  "enabled": true, "action": "allow", "targetsLocalUser": false,
  "contents": { "user": "S-1-5-21-1-2-3-1001 (not resolved)", "...": "..." } }
```

Store, summary and verbose: `inboundRuleAnalysis.status` **`partial`**; `"propertyFailures": [ { "ruleId": "{...}", "property": "localUserOwner", "raw": "S-1-5-21-1-2-3-1001", "diagnostic": { "...": "same" } } ]`; store **`partial`**; result and run `partial`. An owner with `ERROR_NONE_MAPPED` (expected) gets only `localUserOwnerSid`; nothing is lowered.

### 6.9 Item 17

Before (`-clean-rules`, a read-only store with rules; and an empty store):

```json
{ "store": "group_policy", "displayName": "...", "status": "skipped", "reason": "store_cannot_be_modified_locally", "diagnostics": [] }
{ "store": "mdm", "displayName": "...", "ruleCount": 0, "status": "completed", "diagnostics": [] }
```

After: the same, **without `"diagnostics": []`**.

### 6.10 Item 17: `not_present` inbound store

Before (`-analyze-inbound-rules`, RSOP absent):

```json
{ "store": "group_policy_rsop", "displayName": "...", "inboundRuleAnalysis": { "...": "zero counts" },
  "ruleTextResolutionFailures": [], "status": "not_present", "diagnostics": [] }
```

After: **without `"ruleTextResolutionFailures": []`**, and no `propertyFailures`; `diagnostics` stays.

### 6.11 Environment expansion failure (row 2a)

`applicationAnalysis.uncheckedApplicationRules[0]`, summary and verbose. Before:

```json
{ "ruleId": "{...}", "name": "...", "application": "%BADVAR%\\app.exe",
  "reason": "environment_expansion_failed",
  "error": { "domain": "hresult", "code": 2147942408, "hex": "0x80070008" }, "...": "..." }
```

After: **`"operation": "ExpandEnvironmentStringsW"`** between `reason` and `error`. Section and store statuses are as 14.1 gives them (`applicationAnalysis` already `partial`, so the store is `partial`).

### 6.12 `-clean-rules`: operational owner failure on a rule deleted for a missing application

Before: the rule's `delete_rule` action has `reason missing_application`, `outcome succeeded`; `userOwnerAnalysis.uncheckedSidRules` is `[]` (the rule was skipped); the owner failure is nowhere; store `completed` (if nothing else failed).

After, summary and verbose:

```json
"userOwnerAnalysis": { "status": "completed", "uncheckedSidRules": [], "...": "..." },
"ruleTextResolutionFailures": [],
"propertyFailures": [ { "ruleId": "{...}", "property": "localUserOwner", "raw": "S-1-5-21-1-2-3-1001",
  "diagnostic": { "severity": "warning", "code": "local_user_owner_not_resolved",
    "message": "The rule owner's account name could not be looked up because of an error; the rule owner was not checked.",
    "operation": "LookupAccountSidW",
    "subject": { "property": "localUserOwner", "localUserOwnerSid": "S-1-5-21-1-2-3-1001" },
    "error": { "domain": "hresult", "code": 2147944122, "hex": "0x800706BA" } } } ],
"status": "partial"
```

The same failure on a rule that was not deleted appears only in `uncheckedSidRules` (14.3), as today. The console and the deletion prompt do not change. `cleanup` and `applicationAnalysis` stay as they are: their entries for the rule write no owner-resolution key, so they hold no entry with a failed derivation (section 3.8.1); the fact is written once, in `propertyFailures`.

### 6.13 Console

Unchanged, byte for byte. The rollup, finalization, new keys and item 17 change only `JsonObject`s, and no JSON writer prints (section 1.4). The new analysis data (`packageIdFailedStep`, `packageIdFailed`, the failed-step fields, `GetPropertyFailures`) is read only by JSON writers. `ReportRuleTextResolutionFailures` keeps its `printf` unchanged; the `-clean-rules` second `WritePropertyFailuresJson` call (section 3.2) prints nothing and does not change what is offered for deletion. The row 2a `operation` is a JSON key only; the console's expansion message (`NormalizedFirewallRule.cpp:339-342`) is unchanged. Item 18 changes only the deallocator.

---

## 7. Impact

- **Code:** `ProfileJsonReport.cpp` (helpers, every section attach, the section rule in the six writers (section 3.8.1), cleanup status, inbound status and entries, `SetJsonPackageIdentity`, new appending writer, `not_present` skip in both list writers, row 2a `operation`, `PrettifyJson` orders, `FinishProfileJsonReport`, `WriteFirewallRuleStatusJson` item 17); `ProfileJsonReport.h` (new writer declaration, if the writer is not file-local); `FirewallRules.cpp` (`ReportRuleTextResolutionFailures`, the `-clean-rules` deleted-rule owner call after `1300-1301`, item 18); `NormalizedFirewallRule.h/.cpp` (`EntryHasDerivationFailure`, `RuleHasDerivationFailure`, `GetPropertyFailures` with three scopes, `wil::unique_any_psid`, package step); `RulePackageIdentity.h`; `AppContainers.h/.cpp`; `AppPackageReferenceAnalysis.h/.cpp`; `PackageAnalysis.h/.cpp`.
- **Schemas:** `common.schema.json` (2 codes, branches 23-24, branch 7 operation, `ruleReferenceBase`, `propertyFailure`, `entryWithFailedDerivation`); `analyze-rules.schema.json` (`ruleStoreBase` `allOf[0-3]`, `propertyFailures`, `applicationRuleEntry` operation and `allOf[2-5]`, the section-rule links on `duplicateAnalysis` (status `enum [completed, partial]`), `applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis`); `clean-rules.schema.json` (`cleanRuleStore`, `cleanup`, `cleanupActionWithFailedDerivation`); `analyze-inbound-rules.schema.json` (`inboundStore` incl. `propertyFailures` and the `not_present` rule, `inboundRuleAnalysis.status` and its link, `inboundEntryWithFailedDerivation`, `inboundRule` keys).
- **`tests\schema-coverage.json` predicates:** `common:diagnostic.allOf.23.then` and `.24.then` (`where code equals ...`); branch 7 `operation equals ConvertSidToStringSidW`; `packageIdFailures` present; `propertyFailures` items for `packageId` and `localUserOwner` (inbound, and `clean_rules` deleted rule); store `status partial` with only a failure list; `cleanup.status partial` with `failedCount >= 1` and no diagnostics; `inboundRuleAnalysis.status partial`; inbound `userResolution` present; result `failed` with no data; `applicationRuleEntry.operation=ExpandEnvironmentStringsW` and `allOf.4.then`/`allOf.5.then`, updated `allOf.2.then` (section 3.10); the section-rule predicates (section 3.8.2). Remove any `packageIdError` predicate.
- **Validator mutations:** sections 3.8.2, 3.9, 3.10 and 5, plus: a `completed` store with a `partial` section; a `completed` store with a non-empty failure list; a `completed` cleanup with `failedCount 1`; a `completed` inbound store with a `partial` analysis; `package_id_not_derived` without `error`; `local_user_owner_not_resolved` with operation `derive_app_container_sid`.
- **Tests:** section 2.8 (incl. the G2 backing-rule repair, the deleted-rule owner test and re-derived section statuses); section 3.8.2; section 3.10; the `packageIdError` assertions (section 3.9); run/result status assertions (section 2.6); item 17 store assertions, incl. the `not_present` inbound store (section 5); new tests in section 8.
- **Docs (after implementation):** `JSON-OUTPUT-PLAN.md` "Where we left off" and items 14, 17 (rule commands done), 18; `TESTING-PLAN.md` totals and the deferred capture follow-up; `JSON-REVIEWS.md` new review entry.

---

## 8. Implementation split

Two agents work in parallel; file ownership is disjoint.

### 8.1 Code agent

Owns production `.cpp`/`.h` in `FwDiagnose\` and `FwDiagnose\schemas\`.

1. Item 18 (`wil::unique_any_psid`, three sites; the test site is changed by the test agent).
2. 14.1: `RollUpJsonStoreStatus`, `SetJsonStoreSection`, cleanup status, `JsonRuleResultCollectedData`, result and run finalization (run scope option B, section 2.6).
3. 14.2: `AppContainerSidStep`, `RulePackageIdentity` fields, row 10 fields and writers, `EntryHasDerivationFailure`, `RuleHasDerivationFailure`, `GetPropertyFailures` (three scopes), `WritePropertyFailuresJson` (appending) and its `-clean-rules` second call in `FirewallRules.cpp`, `packageIdFailures`, inbound `localUserOwnerSid`/`userResolution` and section status, `PackageAnalysis::packageIdFailed`, `PrettifyJson` orders, `packageIdError` removal, row 2a `operation` (section 3.10).
4. The section rule (section 3.8.1) in the six writers: `applicationAnalysis` (`ProfileJsonReport.cpp:1773-1777`), `packageAnalysis` (`1855`), `userOwnerAnalysis` (`2070-2075`), `duplicateAnalysis` (`2295`), `cleanup` (`2728`, with section 2.3), `inboundRuleAnalysis` (`2424`, section 2.4). No new section diagnostic.
5. Item 17 in `WriteFirewallRuleStatusJson`, and the `not_present` skip in `WriteRuleTextResolutionFailuresJson`/`WritePropertyFailuresJson`.
6. All schema changes (sections 2.7, 3.4, 3.6, 3.8.2, 3.9, 3.10, 5).

### 8.2 Test agent

Owns `tests\*.cpp`, `tests\schema-coverage.json` and the mutations in `tests\Test-FwDiagnoseJsonSchemas.ps1`.

1. Item 18 test site (`tests\ProfileJsonReportTests.cpp:4582`).
2. Capture fixes and new captures (section 2.8), including the G2 backing-rule repair and moving `SetOwnerLookupFailure`/`SetApplicationLookupFailure` above it.
3. Status assertion updates (section 2.6; section statuses re-derived under section 3.8.1, e.g. `TestRuleTextResolutionJson` `cleanup`), `packageIdError` -> `packageIdFailures` replacements (section 3.9) and the row 2a assertions (section 3.10).
4. New unit tests: `GetPropertyFailures` (package step, inbound scope, `DeletedRuleLocalUserOwner` scope, expected owner outcome excluded); the deleted-rule owner deduplication test (section 2.8); `EntryHasDerivationFailure` and `RuleHasDerivationFailure`; one section-rule test per writer, summary and verbose (section 3.8.2); row 10 operation; inbound entry keys; item 17 stores, incl. the `not_present` inbound store; cleanup failed deletion; empty rule result `failed`.
5. Coverage predicates and mutations (sections 3.8.2 and 7).

### 8.3 Interfaces the tests rely on

`wil::unique_any_psid`; `AppContainerSidStep`; `RulePackageIdentity::packageIdFailure`, `packageIdFailedStep`; `AppContainerSidFailure::step`; `AppPackageRecord::fullNameSidFailedStep`, `familyNameSidFailedStep`; `EntryHasDerivationFailure`; `DerivedProperty`, `PropertyFailureScope` (`PackageId`, `PackageIdAndLocalUserOwner`, `DeletedRuleLocalUserOwner`), `PropertyFailure`, `GetPropertyFailures`; `RuleHasDerivationFailure`; `PackageAnalysis::packageIdFailed`; `WritePropertyFailuresJson(policy, failures, command)`. `RollUpJsonStoreStatus`, `SetJsonStoreSection` and `JsonRuleResultCollectedData` are file-local in `ProfileJsonReport.cpp`, which `ProfileJsonReportTests.cpp` includes directly (`26`), so tests may call them.

### 8.4 Validation

From the repository root, in a Visual Studio Developer PowerShell:

```powershell
nuget restore WindowsNetworkingTools.sln -NonInteractive
msbuild WindowsNetworkingTools.sln /m /p:Configuration=Debug /p:Platform=x64
.\x64\Debug\NormalizedStringTests.exe
.\x64\Debug\ProfileJsonReportTests.exe
.\x64\Debug\FirewallRulePrintTests.exe
.\x64\Debug\WfpEventPrintTests.exe
pwsh -NoProfile -Command "& .\FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportPath (Resolve-Path .\x64\Debug\schema-validation)"
pwsh -NoProfile -Command "& .\FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -SelfTest"
clang-format --dry-run --Werror <changed FwDiagnose C++ files>
```

Console byte comparison: build `a2fdee0` in a separate worktree (`git worktree add ..\wnt-base a2fdee0`), then run both binaries with `-analyze-rules`, `-analyze-rules -verbose`, `-analyze-inbound-rules`, `-analyze-inbound-rules -verbose` and `-?`, and compare the redirected output with `fc.exe /b` (non-mutating commands only; `-clean-rules` is not run). Lines that print timings, if any, are masked first.

---

## 9. Decision log

| Q | Decision (user) |
|---|---|
| Q1 | Expected outcomes are findings. Every operational failure writes `operation` (the literal API, as called) and `error`, in summary and verbose (2026-12-08 20:37-21:06). Renaming existing values is item 15. |
| Q2 | Accept: rule-text failures make store, result and run `partial` (2026-12-10). |
| Q3 | `not_present` is not collected data (2026-12-10). |
| Q6 | `filterRankings[].ruleName` is covered by the store list (2026-12-10). |
| Q7 | Inbound entries write the raw `localUserOwnerSid` for every rule with an owner (2026-12-10). |
| Q8 | Other commands' result statuses: Batch C (2026-12-10). |
| Q9 | Remove `packageIdError`; a per-entry `{status, diagnostic}` replaces it, named `packageIdFailures` at approval; `schemaVersion` stays `1.0` (2026-12-10). |
| Q10 | "Absent" `FindFirstFileExW` errors: `FILE_NOT_FOUND`, `PATH_NOT_FOUND`, `INVALID_DRIVE`, `INVALID_NAME` (2026-12-08; probe evidence in Revision 3). |
| Q11 | Every package-ID derivation failure is a failure (2026-12-10). |
| Q12 | Order 14.0, 14.3, 14.1, 14.2; classifiers built in 14.3 (2026-12-08). |
| OQ-2/3/4/7/8 | 14.3/14.0 implementation choices: one `file_lookup_failed` reason; `uncheckedSidRules`; unchecked owner entries carry `operation` + `error`; write fillable keys; profile-name diagnostics in registry order (2026-12-08). |
| Q14 | `<SID>.bak` profile keys count for `<SID>` (2026-12-09). |
| B1-B5 | Revision 3 plan gate: the run-level rule is mandatory. B1's section rule (only sections whose analysis is affected) is superseded by Rec 5 below. |
| Batch A | 14.1 + 14.2 + item 18 + item 17 (rule commands) + deferred capture fixes; no console change (2026-12-10). |
| Rec 1 | Run rule scope option B: only runs whose results are all rule commands; other runs wait for Batch C (section 2.6) (2026-12-10). |
| Rec 2 | Inbound `userResolution` only for operational owner failures, severity `warning` (sections 3.3, 3.4) (2026-12-10). |
| Rec 3 | Item 17: omit `diagnostics` on `skipped` and `ruleCount` stores, and both failure lists on `not_present` inbound stores (section 5) (2026-12-10). |
| Rec 4 | G1(a) stays all-`completed`; the rule-text failure gets its own capture (section 2.8) (2026-12-10). |
| Rec 5 | The alternative: every section that writes an entry with a failed derivation is `partial` (`duplicateAnalysis`, `applicationAnalysis`, `userOwnerAnalysis`, `cleanup`, `packageAnalysis`, `inboundRuleAnalysis`); no new section diagnostic (section 3.8) (2026-12-10). |
| Rec 6 | Owner failures deduplicated by actual coverage: a `localUserOwner` entry in `propertyFailures` for every operational owner failure not in `uncheckedSidRules` (section 3.2) (2026-12-10). |
| Names | `packageIdFailures` (per entry) and `propertyFailures` (store), with `GetPropertyFailures`/`WritePropertyFailuresJson` (2026-12-10, approval of the worked examples). |

## 10. 14.0 (done)

Item C (a live user's rules proposed for deletion in the App-Isolation and Interface-Isolation stores) was implemented and committed as `ede704e`, reviewed in Review 14b ([JSON-REVIEWS.md](JSON-REVIEWS.md)). A `<SID>.bak` key counts as a profile for `<SID>` (Q14); `local_profile_name_not_resolved` diagnostics are written in registry order (OQ-8). Item 18 is the review's follow-up (section 4).

## 11. Open questions

None. Every recommendation was decided on 2026-12-10 (section 9):

1. Run rule scope: option B, rule-only runs (section 2.6).
2. `userResolution` only for operational owner failures, severity `warning` (sections 3.3, 3.4).
3. Item 17 omissions as proposed (section 5).
4. G1(a) stays all-`completed`; the rule-text failure has its own capture (section 2.8).
5. The alternative section rule: every section that writes an entry with a failed derivation is `partial` (section 3.8).
6. Owner deduplication by actual coverage (section 3.2).

## 12. Code facts that contradict the plan documents

- `JSON-OUTPUT-PLAN.md` item 18 cites `NormalizedFirewallRule.cpp:1522`; the site is now `1596-1597`. Item 15 cites `ProfileJsonReport.cpp:1873`; it is now `1877`. Other plan and Revision 3 line numbers predate `ede704e` and `11be9db`.
- The inbound store status is written at `ProfileJsonReport.cpp:2530-2532`, not `2489`.
- Inbound `targetsLocalUser` is about `LocalUserAuthorizationList` (`NormalizedFirewallRule.cpp:1376-1379`), not the rule owner, so it is not owner evidence.
- An empty rule result finalizes `completed` (`ProfileJsonReport.cpp:478-481`), against "failed = nothing collected" (section 1.1).
- Item 18 needs `<wil/resource.h>` in `NormalizedFirewallRule.h`; today it compiles only through `WfpCounters.h` (`NormalizedFirewallRule.h:19`).
