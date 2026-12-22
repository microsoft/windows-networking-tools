# 03: `-clean-rules` manual-test issues 3 and 5

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools`, branch `khorton/FirewallRuleAnalysis`, tool `FwDiagnose\`. All paths below are relative to `FwDiagnose\` unless they say otherwise. Line numbers are approximate (as of this investigation, 2026-12-12).

Tags: **[F]** fact read from source or real output; **[I]** inference, verify before relying on it; **[R]** recommendation.

RESUME.md working rules apply: design with a worked example and get the user's approval before coding; one analysis module returns one result that both console and JSON are written from; JSON writer + schema + `tests\schema-coverage.json` + a `conformance` capture change together; never run `-clean-rules` as a smoke test (only on a dedicated VM).

## Cross-workstream notes

- Order: issue 5 (primary) first, then issue 3. Both come after issue 11 and issue 2 ([02-console-json-fixes.md](02-console-json-fixes.md)) and before the fold ([04-fold-analysis-commands.md](04-fold-analysis-commands.md)).
- In 04's per-store order (its section 3.1): the issue 5 read-only note goes after step 2 (load failure / "No Rules") and before step 3 (`SortRulesByName`); the issue 5 "After cleanup" line (5Q2) goes at the end of step 13; the issue 3 deletion phase goes right after step 9 (`DeleteMissingAppRules`); the issue 3 sub-line (3Q3) is part of the app-package summary in step 7, before 04's two package-reference lines.
- Questions are referenced in WORK-PLAN.md as 03-3Q1 ... 03-3Q5 (issue 3) and 03-5Q1 ... 03-5Q3 (issue 5).

---

## Issue 3: `-clean-rules` does not delete rules whose package is not installed

User's words: "-clean-rules does not seem to fix rules matching 'count of rules with a package family name referencing a non-existing package' --- did we never write that code or is it just not working? we should remove rules that do not match packages we have confirmed are not installed."

### Root cause [F]: the deletion phase was never written

- `ProcessFirewallRules` (`FirewallRules.cpp`, about lines 1211-1429) runs, per writable store: `CheckForRulesWithErrorStatus`, `CheckForMissingAppRules`, `CheckForMissingAppPackage` (about line 1334), then **only three** deletion phases: `DeleteMissingAppRules` (about line 1343), `DeleteUnresolvedUserAccountRules` (about line 1371), `DeleteDuplicateRules` (about line 1400). There is no package deletion call.
- `AnalyzePackageRules` (`PackageAnalysis.cpp`, lines 12-70) sets `rule.missing_package_id` / `rule.missing_package_family_name` (`NormalizedFirewallRule.h` about lines 261-262). The only consumer of those flags besides tests is the "Inbound rule targeting an application that is not installed" notice in `NormalizedFirewallRule.cpp` about line 2472. No deletion code reads them.
- `CleanupReason` (`RuleDeletion.h` lines 31-37) has `MissingApplication`, `UnresolvedUserOwner`, `MissingLocalProfile`, `Duplicate` — no package reason. The schema enum `deleteRuleActionBase.reason` (`schemas\clean-rules.schema.json` about lines 286-292) matches: `missing_application`, `unresolved_user_owner`, `missing_local_profile`.
- `COMMAND-LINE.md` line 19 documents only the three phases. The usage text (`FwDiagnose.cpp` `PrintUsage`, about lines 186-189) lists duplicates, missing application files, unknown SIDs and isolation rules with SIDs without profiles — nothing about packages.

So it is "never written", not "not working".

### Critical finding [F]: the current "non-existing package" count includes AppContainers that are not packages

Real run `x64\Debug\review-batchc\g5\analyze-rules-verbose.head.txt` lines 238-240 and 778-810 list the "missing" package family names. Most are **not MSIX packages at all**; they are AppContainer profile names created with `CreateAppContainerProfile` by non-packaged software, which `PackageManager` never enumerates:

| "Package family name" in the rule | What it is [I] | Safe to delete? |
|---|---|---|
| `windows_ie_ac_001` | Internet Explorer / WebView AppContainer | **No** |
| `cr.sb.cdm…`, `cr.sb.odm…` (Rule Name "chrome sandbox") | Chrome sandbox AppContainers | **No** |
| `defenderaiplatformhost`, `lpacsensendr`, `lpacsenseimdscollector`, `sensebrowsercookiesparser` | Microsoft Defender / MDE LPAC containers | **No** — would break Defender networking |
| `microsoft.windows.fontdrvhost` | User-mode font driver host container | **No** |
| `1_https___df.addin.insights.static.microsoft04aca5` | Office web add-in AppContainer | **No** |
| `Microsoft.Copilot_8wekyb3d8bbwe`, `Microsoft.WritingAssistant_8wekyb3d8bbwe` | Real MSIX package family names | Candidates, if confirmed not installed |

`FindPackageFamilyName` (`AppContainers.cpp` about lines 315-334) compares only against `PackageManager.FindPackages()` results (`LoadAllAppPackages`, about lines 125-230). So a phase that simply deletes every rule with `missing_package_family_name == true` would delete Defender, font-driver and browser-sandbox rules. **That must not be built.** The same applies to package IDs: an `S-1-15-2-…` SID is an AppContainer SID, and non-packaged AppContainers have one too (`FindPackageSid`, about lines 294-310, only knows package SIDs).

### What "confirmed not installed" must mean [R]

A rule is offered for deletion only if **all** of these hold. Any failed or inconclusive check means "not confirmed": the rule is not offered.

1. **Writable store** — `!StoreAllowsOnlyReadAccess(store_type)` (`RuleStatusAnalysis.cpp` lines 21-25). Already guaranteed: `ProcessFirewallRules` skips read-only stores under `-clean-rules` (about lines 1217-1236).
2. **Complete inventory** — `GetAppPackagesLoadResult()` is `S_OK` (`AppContainers.cpp` about line 47). A failed or partial enumeration (`AppPackageEnumerationStatus::Failed` with some records → status `Partial`, `AppPackageReferenceAnalysis.cpp` `GetAppPackageInventoryResult` about lines 91-110) already makes `AnalyzePackageRules` return early without flagging any rule (`PackageAnalysis.cpp` lines 20-24) [F]. Keep that; add an explicit check in the new phase too (defense in depth).
3. **Reference is a package family name, not only a package ID** — the rule has a non-empty `rule.PackageFamilyName()` and `rule.missing_package_family_name == true`. Rules with only a package ID (`missing_package_id` without a family name; also every 2.27-schema rule, which cannot carry a family name) are **reported but never offered** in this version, because AppContainer SIDs of non-packaged containers are indistinguishable from uninstalled package SIDs.
4. **The name has the shape of a real package family name** — `<Name>_<PublisherId>`: split at the **last** `_`; `Name` is 3-50 characters of `[A-Za-z0-9.-]`; `PublisherId` is exactly 13 characters of the Crockford base32 alphabet `[0-9a-hjkmnp-tv-z]` (case-insensitive). This excludes `windows_ie_ac_001` (`001` is 3 chars), `cr.sb.…`, `defenderaiplatformhost`, `lpacsense…`, `microsoft.windows.fontdrvhost`, `1_https___…04aca5` (suffix is not 13 base32 chars after the last `_`… verify each in a unit test). Put it in a pure function `IsPackageFamilyNameShape(std::wstring_view)` so it is unit-testable.
   - **The shape test is a filter, not a proof** [F, Microsoft Learn `CreateAppContainerProfile`: `pszAppContainerName` is up to 64 characters matching `[-_. A-Za-z0-9]+`]. A non-packaged app can name its AppContainer exactly like a package family name (for example `Contoso.Sandbox_1234567890abc`). A rule that passes the shape test is offered only if 5, 6 and 7 also hold.
5. **Not in the all-users inventory** — `FindPackageFamilyName` returns `AppContainerName::None` (already what sets the flag). `PackageManager.FindPackages()` with no arguments enumerates packages for all users and needs elevation [I — confirm in Microsoft Learn, "PackageManager.FindPackages()"]; `-clean-rules` already runs elevated (stores opened `FW_POLICY_ACCESS_RIGHT_READ_WRITE`, `FirewallRules.cpp` about lines 144-146).
6. **Verified, complete, system-wide AppContainer coverage: a hard prerequisite, not an optional guard.** Without it a package-shaped name cannot be told apart from a non-packaged AppContainer, so the phase offers nothing, in any store, unless the run's AppContainer inventory has status `Complete`.
   - API [F, Microsoft Learn]: `NetworkIsolationEnumAppContainers(Flags, &count, &list)` (`netfw.h`, `FirewallAPI.dll`, Windows 8 / Server 2012 and later), freed with `NetworkIsolationFreeAppContainers`. Pin `Flags = NETISO_FLAG_FORCE_COMPUTE_BINARIES` (Learn: without it the returned data "may be stale or incomplete"); 3Q6 decides whether `0` is acceptable once the VM probe shows identical results. Load both functions the way `LoadFirewallFunctions` loads the other firewall functions (`FirewallRules.cpp` about lines 114-136); a missing export means `Unresolved`.
   - Match: an entry whose `appContainerName` equals the family name (case-insensitive, `CompareStringOrdinal(..., TRUE)`), **or** whose `appContainerSid` equals `DeriveAppContainerSidFromAppContainerName(familyName)`, is a live AppContainer: the rule is not offered. Any entry's `userSid` counts: another user's container blocks the deletion too.
   - Completeness for all users [I, must be proven before the phase can offer anything]: Learn says the function enumerates "all app containers created in the system", but does not say whether containers in the profiles of users who are not logged on are included. The VM probe (fixture F-AC in [06](06-vm-e2e.md#25-fixtures)) must show that a package-shaped, non-packaged AppContainer created by a second local user, who is then logged off, is returned with that user's `userSid` to the elevated caller. Until the probe passes on a platform (x64 Windows; ARM64 Windows; the x86 build under WOW64 on each), the inventory status on that platform is `Unresolved` (3Q7).
   - Error handling: a return other than `ERROR_SUCCESS`, a null list with a nonzero count, an entry with a null `appContainerName` or `appContainerSid`, a failed load, or any exception → `Unresolved` for the run. A failed `DeriveAppContainerSidFromAppContainerName` for one candidate → `CheckFailed` for that name. Every rule withheld for these reasons is counted in the "Not offered" line and the `missing_package_not_confirmed` diagnostic (3Q4), with the reason.
   - The status and reason are stored in `StoreCleanup` (see "Stored facts in `StoreCleanup`" below), so the console line and the JSON diagnostic come from one fact.
7. **Targeted re-check per family name, immediately before each prompt and again immediately before each deletion**: a new `CheckPackageFamilyInstalled(pfn)` (in `AppContainers.cpp`) returns `enum class PackageInstallCheck { NotInstalled, Installed, CheckFailed }`:
   - `PackageManager.FindPackagesWithPackageTypes(pfn?)`: [I] the no-user overload filtered by family name with `PackageTypes::Main | Framework | Resource | Bundle | Optional` may not exist; if not, use `FindPackages(pfn)` (all users, by family name) **and** `FindPackagesWithPackageTypes(PackageTypes all)` scanning for the family name. Any element → `Installed`.
   - `PackageManager.FindProvisionedPackages()` (Windows 10 2004+): a provisioned (staged for new users) package with that family name → `Installed`. If the API is missing (`hresult_no_interface`/`E_NOINTERFACE`/class not registered) or throws → `CheckFailed`.
   - A fresh `NetworkIsolationEnumAppContainers` enumeration (as in 6, not the run's stored inventory): a match → `Installed`; a failure → `CheckFailed`.
   - Any exception → `CheckFailed`.
   - **No caching of `NotInstalled`.** Only `Installed` and `CheckFailed` may be cached for the run (they only withhold a deletion). The check runs before the prompt and again just before `deleteRule`, also for rules approved by an earlier `a` (no prompt). The deletion goes ahead only if the second check is also `NotInstalled`. Otherwise the rule is not deleted: its record gets `DeletionOutcome::NotAttempted`, the console prints `       - Not deleted: the package or AppContainer now exists, or the check failed`, and the rule is counted in the not-confirmed facts (3Q8).
8. **Not deleted by an earlier phase** — `!rule.is_rule_deleted`.

Per-user vs all-users [R]: a package or AppContainer that exists for *any* user counts as installed (criteria 5-7), so a per-user AppIso rule whose owner does not have the package but another user does is **not** offered. That is conservative; such per-user leftovers stay (and the owner phase still removes rules whose owner has no local profile). Full name vs family name: the rule field is the family name; `FindPackageFamilyName` also matches a full name (asserts) — keep. Package SID: not used for deletion in this version.

### Proposed fix [R]

A new deletion phase, **"rules with a package family name referencing a package that is not installed"**, modeled on `DeleteMissingAppRules` (`ApplicationAnalysis.cpp` lines 159-310), run right after `DeleteMissingAppRules` and before `CheckUnresolvedUserAccountRules`, so the owner phase (which skips `is_rule_deleted`, `UserOwnerAnalysis.cpp` lines 76 and 253) never offers a rule it already deleted, and `AnalyzeDuplicateRules` (`DuplicateAnalysis.cpp` lines 55-120) leaves it out of duplicate sets.

New order within a writable store: missing applications → **missing packages** → unresolved SIDs / no local profile → duplicates.

Console, worked example (Local store from the g5 run, user answers `y` then `n`):

```
     Deleting rules with a package family name referencing a package that is not installed - will prompt for input (y/n/s/a)
     - indicate 'Y' to delete the one rule prompted
     - indicate 'N' to not delete the one rule prompted
     - indicate 'S' to SKIP deleting any more rules from this store
     - indicate 'A' to delete ALL rules with a package family name referencing a package that is not installed from this store without further prompts

     Package-Family-Name:  'Microsoft.Copilot_8wekyb3d8bbwe'  [Rule Name:  copilot]
       Delete this rule (y/n/s/a)? y
       - Successfully deleted the firewall rule

     Package-Family-Name:  'Microsoft.WritingAssistant_8wekyb3d8bbwe'  [Rule Name:  writingassistant]
       Delete this rule (y/n/s/a)? n
       - Skipping this rule
```

(Header via `PrintDeletionHeader` in `FwDiagnose.h` about lines 90-101; prompt `RuleDeletionPrompt`, line 104; the exact prompt suffix comes from `PromptForDeletion`.) Skip text: `"       - Skipping the remainder of the rules with a package family name referencing a package that is not installed in this store\n"`. All text: `"       - Deleting all rules with a package family name referencing a package that is not installed in this store\n"`. Rule label follows `DeleteMissingAppRules` (`rule.rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name"`).

Rules flagged by the analysis but not confirmed (shape check fails, AppContainer coverage is not `Complete`, a package or AppContainer with that name exists, or a check failed) are not prompted. Print once per store, after the phase, only when nonzero:

```
       - Not offered for deletion: 30 rules whose package family name could not be confirmed as a package that is not installed (AppContainer names of non-packaged apps, or the check failed)
```

### Stored facts in `StoreCleanup` [R]

`StoreCleanup` (`RuleDeletion.h` about line 118) holds only `std::vector<CleanupAction> actions` today [F]. Console and JSON must render from stored facts, not recompute them, so extend it (one shared result for issues 3 and 5):

```cpp
enum class AppContainerCoverage : uint8_t { NotNeeded, Complete, Unresolved };

struct PackageNotConfirmed
{
	size_t ruleCount{};                        // flagged by the analysis, then not offered or not deleted
	AppContainerCoverage coverage{AppContainerCoverage::NotNeeded};
	HRESULT coverageError{S_OK};               // why coverage is Unresolved, when known
	std::vector<std::wstring> ruleIds;         // always filled; written to JSON under -verbose only
};

struct RemainingDuplicateCounts                // issue 5, 5Q2
{
	size_t setCount{};
	size_t ruleCount{};
};

struct StoreCleanup
{
	std::vector<CleanupAction> actions;
	std::optional<PackageNotConfirmed> packageNotConfirmed;      // set by DeleteMissingPackageRules
	std::optional<RemainingDuplicateCounts> remainingDuplicates; // set right after DeleteDuplicateRules
};
```

- `DeleteMissingPackageRules` fills `packageNotConfirmed` (including rules withheld by the second check of criterion 7) and prints the "Not offered" line from it; `WriteCleanupJson` writes the `missing_package_not_confirmed` diagnostic from it (3Q4).
- Interruption: `writeInterruptedCleanup` (the `catch` paths of `ProcessFirewallRules`, `FirewallRules.cpp`) writes whatever is stored; an unset optional writes nothing, and its console line was not printed either.
- Tests (tester): console and JSON agree for both facts (same counts; same rule IDs under `-verbose`); an exception thrown by the fake `deleteRule` during the package phase leaves `packageNotConfirmed` unset in the interrupted JSON and prints no "Not offered" line; `CountCleanup` is unchanged by the new members.

### Analysis-count consistency [R] (needs user decision, Q3)

Today's line "count of rules with a package family name referencing a non-existing package: 33" (AppIso, g5) mixes real uninstalled packages with non-packaged AppContainers, which is misleading even without cleanup. Recommended: keep the existing line's meaning but rename and add a sub-count, computed in `AnalyzePackageRules` with the same `IsPackageFamilyNameShape` + inventory test (not the targeted re-check, which runs only under `-clean-rules`):

```
   - count of rules with a package family name not matching an installed package: 33
     - of which have the shape of a package family name (can be offered by -clean-rules): 3
```

so the -clean-rules prompt count is ≤ the sub-count, and the difference is explained by the "Not offered" line.

### Steps

1. `RuleDeletion.h` `CleanupReason` (lines 31-37): add `MissingPackageFamilyName` after `MissingLocalProfile`.
2. `NormalizedFirewallRule.h` (about line 262): no new field needed if the confirmation is a function argument (step 4). Do not overload `missing_package_family_name`.
3. `PackageAnalysis.h/.cpp`:
   - `bool IsPackageFamilyNameShape(std::wstring_view name) noexcept;` (pure).
   - In `AnalyzePackageRules`, add `size_t packageFamilyNameShapeMissingCount{}` to `PackageAnalysis`, incremented when a family-name finding also passes the shape test (only if Q3 = yes). `PrintPackageAnalysis` prints the sub-line.
   - `using PackageInstalledCheck = std::function<PackageInstallCheck(const NormalizedString& packageFamilyName)>;`
   - `void DeleteMissingPackageRules(std::vector<NormalizedFirewallRule>& rules, HRESULT packagesLoadResult, AppContainerCoverage appContainerCoverage, const PackageInstalledCheck& checkInstalled, std::wistream& input, const DeleteFirewallRuleFunction& deleteRule, StoreCleanup& cleanup);` — copy the body of `DeleteMissingAppRules` exactly (header flags, `GetRuleDeletionRecord` before `emplace_back`, `skip_remaining_rules` recording without printing, `delete_all_with_no_more_prompts`, failure → `DeletionOutcome::Failed` + `c_deleteFirewallRuleOperation` + `RecordOperationFailure`, success → `is_rule_deleted = true`). Selection: offer nothing (but still count the flagged rules into `cleanup.packageNotConfirmed`) if `FAILED(packagesLoadResult)` or `appContainerCoverage != AppContainerCoverage::Complete`; skip unless `!is_rule_deleted && missing_package_family_name && PackageFamilyName() non-empty && IsPackageFamilyNameShape(...) && checkInstalled(normalized_package_family_name) == NotInstalled`; count the flagged-but-not-offered rules into `cleanup.packageNotConfirmed` and print the "Not offered" line from it. Call `checkInstalled` lazily (only for shape-passing rules), and call it again immediately before each `deleteRule`, also after `a` (criterion 7), so a scripted test can count calls.
   - Must include `FwDiagnose.h` for `PrintDeletionHeader`, `PromptForDeletion`, `RecordOperationFailure` (check what `ApplicationAnalysis.cpp` includes and mirror it).
4. `AppContainers.h/.cpp`: `enum class PackageInstallCheck : uint8_t { NotInstalled, Installed, CheckFailed };` and `PackageInstallCheck CheckPackageFamilyInstalled(const NormalizedString& packageFamilyName) noexcept;` with the three probes and a per-run cache of `Installed` and `CheckFailed` results only (`std::map<std::wstring, PackageInstallCheck>` keyed by `NormalizedString::value`; never cache `NotInstalled`, criterion 7). Also `AppContainerCoverage GetAppContainerCoverage(HRESULT& error) noexcept`, computed once per run (criterion 6), which returns `Unresolved` on any platform the probe has not proven (3Q7). Load `NetworkIsolationEnumAppContainers` the same way the firewall functions are loaded (`details::LoadFirewallFunctions`, `FirewallRules.cpp` about lines 114-136) or link `FirewallAPI.lib` — check `FwDiagnose.vcxproj` for how FirewallAPI is linked; prefer the existing dynamic-load pattern.
5. `FirewallRules.cpp` `ProcessFirewallRules`: after the `DeleteMissingAppRules` block (about lines 1338-1352) add, inside `if (CleanBrokenRulesEnabled())`:
   `step = L"delete_missing_package_rules"; DeleteMissingPackageRules(policy.normalizedRules, GetAppPackagesLoadResult(), GetAppContainerCoverage(coverageError), &CheckPackageFamilyInstalled, std::wcin, [&policy](PCWSTR ruleId){ return g_FWDeleteFirewallRule(policy.store_handle, ruleId); }, cleanup);` preceded by `std::printf("\n");` like the others. `cleanup_started` is already true there. If the schemas or JSON-OUTPUT.md list the store `step` values (search `check_duplicates`, as 04 section 3.1 does), add `delete_missing_package_rules` there.
6. `ProfileJsonReportRules.cpp`:
   - `CleanupReasonName` (about lines 40-52): `case CleanupReason::MissingPackageFamilyName: return L"missing_package_family_name";`.
   - `WriteCleanupJson` (about lines 1062-1090): the `else` branch currently writes `localUserOwnerSid` for every non-application reason. Change to: `MissingApplication` → `application`; `UnresolvedUserOwner`/`MissingLocalProfile` → `localUserOwnerSid`; `MissingPackageFamilyName` → nothing extra (the rule entry from `NewRuleEntry(record, PackageIdentityOutput::Include)` already carries `packageFamilyName`/`packageId` from `RuleDeletionRecord::packageIdentity`) [F, `ProfileJsonReportRules.cpp` about line 982].
7. Schema `schemas\clean-rules.schema.json` `deleteRuleActionBase` (about lines 280-400): add `"missing_package_family_name"` to `reason.enum`; replace the two-way `if missing_application … else localUserOwnerSid` with three `if/then` blocks: missing_application → require `application`, forbid `localUserOwnerSid`; unresolved_user_owner|missing_local_profile → require `localUserOwnerSid`, forbid `application`; missing_package_family_name → require `packageFamilyName`, forbid `application` and `localUserOwnerSid`. If Q4 adds a cleanup diagnostic, add its code to the cleanup diagnostics enum.
8. `tests\schema-coverage.json`: add `clean-rules:deleteRuleActionBase.reason=missing_package_family_name` mirroring the `missing_local_profile` entry (about line 2361), and update the `where` blocks near lines 2555/2572 that key on `missing_application`/`notEquals`.
9. `PrintUsage` (`FwDiagnose.cpp` about lines 186-189): add `"                 : Prompts to delete rules with a package family name referencing a package that is not installed\n"`.
10. Docs: `COMMAND-LINE.md` line 16 and line 19 (new order and what "not installed" means, including that package-ID-only rules and non-packaged AppContainer names are never deleted); `JSON-OUTPUT.md` line 220 (new reason, its `packageFamilyName`); `ARCHITECTURE.md` about line 122 (package check paragraph: deletion rules) and about line 141 ("All three deletion functions" → four); `TESTING-PLAN.md` rule-deletion rows; the step status in `WORK-PLAN.md` → done.
11. If Q3 = yes: `WritePackageAnalysisJson` (`ProfileJsonReportRules.cpp` about lines 400-440) adds the new count key (e.g. `missingPackageFamilyNameShapeRuleCount`), add it to `schemas\analyze-rules.schema.json` (and the shared def used by clean-rules), to `c_jsonObjectKinds` (ARCHITECTURE.md "Design rules"), `schema-coverage.json`, and the console/JSON agreement tests.

### Tests

`tests\FirewallRulePrintTests.cpp` (fake delete, scripted answers):

- `TestIsPackageFamilyNameShape`: true for `Microsoft.Copilot_8wekyb3d8bbwe`, `Contoso.App_1234567890abc`; false for every non-package name in the table above (`windows_ie_ac_001`, `cr.sb.cdmf5200eafd3ad904629cbb0f87a78a3c7211081fe`, `defenderaiplatformhost`, `lpacsensendr`, `microsoft.windows.fontdrvhost`, `1_https___df.addin.insights.static.microsoft04aca5`), empty, a 12- and 14-char suffix, a suffix containing `i`, `l`, `o` or `u`.
- `SetMissingPackageResults(rules)` mirroring `SetMissingAppResults` (about line 503): seven rules `{c1}`…`{c7}` with family names; `{c1}`, `{c4}`, `{c7}` missing and package-shaped; `{c2}` missing but not package-shaped; `{c3}` installed; `{c5}` missing but already deleted; `{c6}` missing, shaped, but the fake `checkInstalled` returns `Installed`. Add `DeleteMissingPackageRules` to `TestDeleteCleanupRules` (about line 2610) via a small adapter lambda that binds `S_OK` and a fake checker to the `DeleteRulesFunction` signature, so it inherits every existing answer case (`y/n/a/s`, case-insensitivity, end of input, failed deletion keeps going and is recorded).
- `TestMissingPackageDeletionNeedsConfirmation`: (a) `packagesLoadResult = E_ACCESSDENIED` → nothing offered and `checkInstalled` never called; (b) checker returns `CheckFailed` → not offered; (c) package-ID-only rule with `missing_package_id` → never offered; (d) the "Not offered" line is printed with the right count, and not printed when zero; (e) `appContainerCoverage = Unresolved` → nothing offered, `checkInstalled` never called, every flagged rule counted with the coverage reason.
- `TestMissingPackageDeletionSkipsNonPackagedAppContainers`: a fake AppContainer inventory holds `Contoso.Sandbox_1234567890abc` (package-shaped, not a package, the current user's SID) and `Fabrikam.Tool_abcdefghjkmnp` (package-shaped, not a package, **another user's** SID). Rules naming them pass the shape test and are absent from the package inventory, yet neither is offered, and both are counted in `packageNotConfirmed`. Cover a match by name and, separately, a match by derived SID only.
- `TestMissingPackageDeletionRevalidatesBeforeEachDeletion`: the fake checker returns `NotInstalled` for the prompt and `Installed` for the deletion check (absent → installed in between) → `deleteRule` is never called, the record is `NotAttempted`, and the rule is counted as not confirmed; the same for a second rule approved by an earlier `a` (no prompt). A rule that stays `NotInstalled` is deleted after exactly two checks (no `NotInstalled` caching).
- Extend `TestCleanupPhasesSkipRulesDeletedEarlier` (about line 2655): a rule with a missing application **and** a missing package deleted by `DeleteMissingAppRules` is not offered by `DeleteMissingPackageRules`; a rule deleted by the package phase is not offered by `DeleteUnresolvedUserAccountRules`.
- Extend `TestSingleRuleDeletionWording` (about line 2794) and `TestCleanupActionsForSingleRules` (about line 2959) with the new phase (header, prompt, skip/all wording; `CleanupReason::MissingPackageFamilyName`, one action per proposed rule including unprompted ones after `s`).
- `TestCountCleanup` (about line 3280): one action with the new reason counts like a single-rule action.

`tests\ProfileJsonReportTests.cpp`:

- `WriteProductionOrderStoreJson` (about lines 3946-4040) must mirror production: add `DeleteMissingPackageRules(rules, S_OK, fakeChecker, cleanup->input, cleanup->deleteRule, storeCleanup);` right after `DeleteMissingAppRules`; its `missingFamily` parameter already exists — use a package-shaped name for it.
- `TestCleanRulesProductionOrderJson` (about line 4750) and `TestCleanRulesPromptsProductionOrderJson` (about line 5603): add a rule with the missing family name in a writable store; assert the action `reason == "missing_package_family_name"`, `packageFamilyName` present, no `application`/`localUserOwnerSid`, and the cleanup counts. These produce the `conformance` captures the schema validator checks.

### JSON / schema / docs impact

- New `CleanupReason` value → `clean_rules` `actions[].reason` = `"missing_package_family_name"`; schema enum + three-way `allOf`; `schema-coverage.json` entry; captures change (Compare-JsonCaptures will show new actions — inspect each).
- Console: new prompt block and "Not offered" line under `-clean-rules`; if Q3 = yes, a new sub-line in every store's app-package summary under `-analyze-rules` too (console comparison gate 5 will show it).
- Docs listed in step 10. Exit code: a failed package deletion makes the run fail like other deletions (COMMAND-LINE.md line 170) — no doc change.

### Risks

- **Deleting security-relevant rules of non-packaged AppContainers** (Defender, font driver host, browser sandboxes, and any app that names its container like a package): mitigated by the required complete AppContainer coverage (criterion 6), the package-ID-only exclusion, and the shape filter. This is the main reason the phase is conservative; do not relax it without new evidence.
- A package installed only for a user whose profile is not loaded, or staged/provisioned: covered by all-users enumeration and `FindProvisionedPackages`; any API failure → not offered.
- A package or AppContainer created while the tool runs: the re-check runs before the prompt and again immediately before each deletion, including deletions approved by `a` (which are not prompted), and `NotInstalled` is never cached (criterion 7). A small window remains between the last check and `FWDeleteFirewallRule`; if the package is installed later, the firewall service recreates its rules [I].
- AppIso rules are maintained by the firewall service for package capabilities; deleting a leftover rule for an uninstalled package is safe [I]; if the package is reinstalled, the service recreates its rules.
- `NetworkIsolationEnumAppContainers` can be slow on machines with many containers (more so with `NETISO_FLAG_FORCE_COMPUTE_BINARIES`): the coverage enumeration runs once per run, and only when at least one candidate passes the shape test; the re-enumeration runs only for rules about to be prompted or deleted.
- Tests must never call the real `CheckPackageFamilyInstalled` or delete function.

### Open questions (with recommended answers)

IDs 3Q1-3Q8 in WORK-PLAN.md.

1. Delete rules with only a package ID (no family name) whose SID matches no installed package? **Recommended: no** (non-packaged AppContainer SIDs look the same). Revisit only with `NetworkIsolationEnumAppContainers` SID matching proven on a VM.
2. Should an AppIso rule whose owner user lacks the package (but another user has it) be deleted? **Recommended: no** (any user having it = installed).
3. Split the analysis count so the console says how many are package-shaped (offerable) vs other AppContainer names? **Recommended: yes**, with the sub-line above; otherwise the analysis keeps over-reporting "non-existing package" for Defender/IE/Chrome containers.
4. Record the "not offered/not confirmed" rules in JSON? **Recommended: yes**, a `cleanup` diagnostic `missing_package_not_confirmed` (severity `info`, with the count, the coverage reason and, under `-verbose`, the rule IDs), written from `StoreCleanup::packageNotConfirmed` (the console line comes from the same value), so console and JSON agree. Alternative: console only (violates "console and JSON agree").
5. Treat `CheckFailed` for a single name as a store-level failure (exit code)? **Recommended: no** — not a deletion failure; record via the diagnostic in Q4 and `RecordOperationFailure` only if the whole probe API failed.
6. `NetworkIsolationEnumAppContainers` flags: `NETISO_FLAG_FORCE_COMPUTE_BINARIES` or `0`? **Recommended: `NETISO_FLAG_FORCE_COMPUTE_BINARIES`** until the VM probe shows that `0` returns the same entries; it is slower but documented as complete.
7. If the VM probe shows that AppContainers of logged-off users are not enumerated (or a platform has not been probed)? **Recommended: the phase runs with coverage `Unresolved` on that platform: it reports the candidates and offers no deletion.** Do not load other users' registry hives to fill the gap in this item.
8. How is a rule that was approved (`y` or `a`) but fails the pre-deletion re-check recorded? **Recommended: `DeletionOutcome::NotAttempted`** (counted as skipped by `CountCleanup`), a console line, and inclusion in the not-confirmed diagnostic; no new outcome value.

### Acceptance checklist

- [ ] With a scripted inventory where `Microsoft.Copilot_8wekyb3d8bbwe` is not installed, `-clean-rules` (tests only) offers exactly the rules with that family name; `windows_ie_ac_001`, `cr.sb.*`, `defenderaiplatformhost`, `lpacsense*`, `microsoft.windows.fontdrvhost`, `1_https___*` rules are **never** offered.
- [ ] Failed or partial package inventory, or a failed targeted check → zero package prompts.
- [ ] Package-ID-only rules are never offered.
- [ ] With AppContainer coverage `Unresolved`, zero package prompts; a package-shaped non-packaged AppContainer (the current user's or another user's) is never offered (unit tests; fixture F-AC on the VM).
- [ ] Every deletion, including those approved by `a`, is preceded by a fresh `NotInstalled` check; absent → installed between prompt and deletion means no deletion.
- [ ] The "Not offered" line and the `missing_package_not_confirmed` diagnostic come from `StoreCleanup::packageNotConfirmed` and agree.
- [ ] A rule deleted by one phase is not offered by a later one; a failed deletion is offered again by the next phase (existing behavior preserved).
- [ ] Phase order in console, JSON `actions` and COMMAND-LINE.md: application → package → owner → duplicates.
- [ ] `actions[].reason == "missing_package_family_name"` validates; schema coverage entry hit; captures inspected.
- [ ] All four test executables pass; schema validator "no failures"; builds warning-free on x64/ARM64/Win32/Release; clang-format on changed lines; CRLF.
- [ ] Real `-clean-rules` only on the dedicated VM (RESUME.md "Never run").

---

## Issue 5: duplicates are still reported after `-clean-rules`

User's words: "after running -clean-rules, we still have a print showing there are duplicate rules. we should have removed duplicates -- why didn't we?" Example: Windows Service Hardening (Static) store, 188 rules, 3 parsing errors, package counts 0, Top-3 rankings, "count of sets of duplicate rules: 1 / count of rules in sets of duplicate rules: 2".

### Root cause [F]

1. **The store is read-only; `-clean-rules` never touches it.** `StoreAllowsOnlyReadAccess` (`RuleStatusAnalysis.cpp` lines 21-25) returns true for `FW_STORE_TYPE_WSH_STATIC` (also MDM, GPO, GP_RSOP, WSH_CONFIGURABLE). Under `-clean-rules`, `ProcessFirewallRules` (`FirewallRules.cpp` about lines 1216-1236) prints only "Skipping the … Firewall Policy Store / NOTE: … cannot be modified locally. Skipping any deletion of rules in this store." and `continue`s — no analysis, no duplicate summary, no `DeleteDuplicateRules`. The store is also opened read-only (`FW_POLICY_ACCESS_RIGHT_READ`, about lines 144-146). The static service-hardening rules come from the OS's built-in policy and cannot be changed locally.
2. **The example output therefore comes from `-analyze-rules`, not `-clean-rules`.** The quoted section matches `x64\Debug\review-batchc\g5\analyze-rules.head.txt` lines 76-99 exactly (185/188 no errors, 3 parsing errors, package counts 0, the PeerDistSvc / DHCP rankings, 1 set / 2 rules). The verbose run (`analyze-rules-verbose.head.txt`) shows the set is `[2 rules] (no Rule Name) RuleId:  MDEServer-1` — two WSH static rules with the same rule ID `MDEServer-1` [F]; they are Microsoft Defender for Endpoint service-hardening rules, not something the user can remove.
3. Nothing in `-analyze-rules` says which findings `-clean-rules` can act on, so the user reasonably expected them to be gone. ARCHITECTURE.md about line 225 already records a related gap ("the read-only stores are skipped without analysis … the skip message suggest[s] they are still reported on").

Other causes checked:

- Duplicates across stores: not a cause; `AnalyzeDuplicateRules` (`DuplicateAnalysis.cpp` lines 55-120) works on one store's rules only, so cross-store copies are never reported.
- Pre- vs post-deletion print in writable stores [F]: under `-clean-rules`, `CheckForDuplicateRules` (`FirewallRules.cpp` about lines 1388-1391, function at about lines 303-312) prints the duplicate summary **before** `DeleteDuplicateRules` (about lines 1393-1411) and it is never recomputed; JSON-OUTPUT.md line 221 says the tool does not enumerate again. So in a *writable* store (e.g. Application-Isolation, `[28 rules] udk package` ×2 in the g5 run) the `-clean-rules` console shows the duplicate counts even when every set is then deleted. Not the cause of this example, but the same user confusion.
- `DeleteDuplicateRules` offers every set and deletes all members but the kept one (`DuplicateAnalysis.cpp` about lines 235-420) [F]; duplicates remain only on `n`, `s`, end of input (also at the "which name to keep" question: "No more input - keeping all of these rules"), or a failed `FWDeleteFirewallRule`. All are recorded in the `cleanup` JSON.
- Status is part of the comparison (ARCHITECTURE.md about line 141), so rules with parsing errors are not merged with good ones — not a cause.

### Proposed fix [R]

Primary (recommended, small; after the fold in 04 the note keeps this place: directly under the banner, before every summary): under `-analyze-rules`, mark each read-only store so the user knows its findings cannot be fixed with `-clean-rules`. Print one note right after the store banner, only when the store has rules (after the `StoreFailedToLoad || empty` early-out, about lines 1290-1302):

```
**************************************************************************************
        Analyzing the Windows Service Hardening (Static) Firewall Policy Store
**************************************************************************************
  NOTE: The Windows Service Hardening (Static) Firewall Policy Store cannot be modified locally.
        -clean-rules does not delete rules from this store, so the findings below remain after it runs.
  * Summary of status analysis of firewall rules:
   ...
  * Summary of duplicate analysis of firewall rules:
   - count of sets of duplicate rules: 1
   - count of rules in sets of duplicate rules: 2
```

Format string: `"  NOTE: The %hs Firewall Policy Store cannot be modified locally.\n        -clean-rules does not delete rules from this store, so the findings below remain after it runs.\n"` with `policy.store_type_string`, matching the existing skip note's indentation. One note per store covers every finding (missing applications, owners, duplicates), not just duplicates; no per-section labels needed. Do not hide the counts — they are true and useful for diagnosis.

Secondary (recommended, separate step, Q2): in writable stores under `-clean-rules`, after `DeleteDuplicateRules`, print what is left, computed from the in-memory rules (not a re-enumeration) by calling `AnalyzeDuplicateRules(policy.normalizedRules)` again — it already excludes `is_rule_deleted` rules:

```
  * After cleanup: count of sets of duplicate rules remaining: 0 (rules in them: 0)
```

Only print when at least one duplicate set was found before cleanup. The counts are a stored fact: compute them once, right after `DeleteDuplicateRules` and **before** `WriteCleanupJson`, into `cleanup.remainingDuplicates` (see issue 3, "Stored facts in `StoreCleanup`"); the console line and the JSON keys are both rendered from that value. The second `AnalyzeDuplicateRules` call re-sorts `policy.normalizedRules`, which invalidates the iterators in the first result, so `duplicateRules` must not be used after it [I: `WriteCleanupJson` reads only `cleanup`, which holds copies; verify before coding]. Coordinate with issue 2 (stop printing filter rankings under `-clean-rules`, [02](02-console-json-fixes.md), done earlier in the order), which edits the same function.

Rejected alternatives: omit the duplicate summary for read-only stores (hides real diagnostic data); re-enumerate the store after cleanup (extra I/O and a new JSON shape; JSON-OUTPUT.md says the tool does not re-enumerate).

### Steps

1. `FirewallRules.cpp` `ProcessFirewallRules`: after the empty/failed-store `continue` (about line 1302) and before `SortRulesByName`, add `if (!CleanBrokenRulesEnabled() && StoreAllowsOnlyReadAccess(policy.store_type)) { std::printf(<format above>, policy.store_type_string); }`. (Under `-clean-rules` those stores never get here.) Better for testability: put the text in a function `std::wstring GetReadOnlyStoreNote(PCSTR storeTypeString)` (e.g. in `RuleStatusAnalysis.cpp`, next to `StoreAllowsOnlyReadAccess`) and print its result.
2. (Secondary, if approved) between `DeleteDuplicateRules(...)` and `WriteCleanupJson(...)` (about lines 1393-1410): `if (!duplicateRules.duplicateSets.empty()) { const auto remaining = AnalyzeDuplicateRules(policy.normalizedRules); cleanup.remainingDuplicates = RemainingDuplicateCounts{remaining.duplicateSets.size(), remaining.duplicateRuleCount}; }`, with no use of `duplicateRules` after it. Print `"  * After cleanup: count of sets of duplicate rules remaining: %zu (rules in them: %zu)\n"` from `cleanup.remainingDuplicates`; `WriteCleanupJson` writes the matching keys in the `cleanup` section from the same value (5Q2).
3. Docs: `COMMAND-LINE.md` line 16 (`-analyze-rules` row: read-only stores carry the note); fix ARCHITECTURE.md about line 118 (the stale "to report issues" sentence) and remove/close the known-gap row at about line 225 if the note resolves it; the step status in `WORK-PLAN.md` → done.

### Tests

- `FirewallRulePrintTests.cpp`: `TestReadOnlyStoreNote` — for each of the five read-only types (mirror the loop at about lines 8645-8658 that checks `StoreAllowsOnlyReadAccess`), `GetReadOnlyStoreNote` contains the store name and "-clean-rules does not delete rules from this store"; for Local/Dynamic/AppIso the production condition is false.
- Secondary: extend `TestDuplicateAnalysisSkipsDeletedRules` (about line 2376) — after a scripted `DeleteDuplicateRules` with `a`, a second `AnalyzeDuplicateRules` reports 0 sets; with `n`, it reports the original sets. In `ProfileJsonReportTests`: the console line and the `cleanup` keys agree (both from `remainingDuplicates`), and a store interrupted before the counts are stored (a throwing fake `deleteRule` in the duplicate phase) has neither the line nor the keys.
- Console comparison gate (RESUME.md gate 5): `-analyze-rules` base vs head differs only by the note lines in the read-only stores that have rules (in g5: WSH Static, WSH Configurable, MDM).

### JSON / schema / docs impact

- Primary: **none** [R]. The JSON already identifies the store type; the read-only fact is a property of the type, documented in JSON-OUTPUT.md ("skippedStores … `store_cannot_be_modified_locally`") and COMMAND-LINE.md. If the user wants it in `analyze_rules` JSON (Q1), add a boolean store property `modifiableLocally` to the store object in `schemas\common.schema.json`/`analyze-rules.schema.json`, `c_jsonObjectKinds`, `schema-coverage.json`, and a conformance capture.
- Secondary: console-only would break "console and JSON agree". If approved, add `remainingDuplicateSetCount` and `remainingDuplicateRuleCount` to the `clean_rules` `cleanup` section, written from `StoreCleanup::remainingDuplicates` and absent when it is unset (`WriteCleanupJson`; schema `clean-rules.schema.json` cleanup section, both keys optional but present together; coverage; conformance in `TestCleanRulesProductionOrderJson`).

### Risks

- No deletion behavior changes; risk is limited to console text and capture diffs.
- Secondary: re-sorting `normalizedRules` after deletion while `duplicateRules` iterators are alive: compute the counts only after the last use of `duplicateRules`, store them, and never use `duplicateRules` again (see above).

### Open questions (with recommended answers)

IDs 5Q1-5Q3 in WORK-PLAN.md.

1. Add the read-only fact to the `analyze_rules` JSON? **Recommended: no** (derivable from store type; avoids a schema change). Say yes if a JSON consumer needs it without a lookup table.
2. Add the "After cleanup … remaining" line in writable stores? **Recommended: yes**, as a separate step after the primary fix, with the JSON keys in the `cleanup` section.
3. Also tell users that `MDEServer-1`-style WSH duplicates come from Defender/OS policy? **Recommended: no** — the store note is enough; naming the source would be a guess.

### Acceptance checklist

- [ ] `-analyze-rules` prints the note once, directly under the banner, for each read-only store with rules (Group Policy, RSOP, WSH Static, WSH Configurable, MDM); never for Local, Interface-Isolation (both), Application-Isolation, Tenant Restrictions; never under `-clean-rules` (those stores still print only the existing "Skipping" block).
- [ ] Empty or failed read-only stores print no note.
- [ ] No JSON or capture change for the primary fix (Compare-JsonCaptures: 0 differences).
- [ ] (Secondary) after answering `a` to every duplicate prompt in tests, the remaining counts are 0; console and JSON agree.
- [ ] All gates in RESUME.md pass.
