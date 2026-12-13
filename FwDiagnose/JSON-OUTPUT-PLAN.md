# FwDiagnose JSON Output Plan

## Current status and next steps

Last updated 2026-12-12: Batch A, the JSON writer refactor (passes 1-2) and Batch B are committed and pushed (`15c262d`). Pass 4 (R8 + Batch C, see [BATCH-C-DESIGN.md](BATCH-C-DESIGN.md)) is implemented and passed its gates, and is being committed; item 12 is decided (option (c): no JSON file until every argument is validated) and comes next, then the manual-test issues listed in [RESUME.md](RESUME.md). Older status: Batch A was implemented on top of `a2fdee0`, reviewed and validated; uncommitted, awaiting the user's commit: Review 14d), on branch `khorton/FirewallRuleAnalysis`. Item 14.0 is committed as `ede704e` (Review 14b). Before it, the latest code commit is `9865e15`, JSON Schema batch 4a and the `RuleStatusAnalysis` module (Review 14a), committed after its full review passed. It follows `2e24b04`, which creates the Shields Up policy object with `wil::CoCreateInstance`, and `96dda2b`, which adds the Shields Up change JSON output (Review 13). Earlier history is in [JSON-OUTPUT-PLAN-ARCHIVE.md](JSON-OUTPUT-PLAN-ARCHIVE.md).

### Where we left off

- Reviews 1-7 ([JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md)) are implemented, tested, documented, and pushed. Every per-store analysis that `-analyze-rules` prints is now in the JSON report: `firewallProfiles`, and per store `ruleDetails`, `applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis`, `filterRankings`, and `duplicateAnalysis`.
- Each analysis lives in its own module (`ApplicationAnalysis`, `PackageAnalysis`, `UserOwnerAnalysis`, `FilterRanking`, `DuplicateAnalysis`) and returns one result that both the console text and the JSON are written from.
- All three `-clean-rules` deletions take the input stream and delete function as parameters and are tested with scripted answers and a fake delete function: `DeleteMissingAppRules` (`ApplicationAnalysis.cpp`), `DeleteUnresolvedUserAccountRules` (`UserOwnerAnalysis.cpp`), and `DeleteDuplicateRules` (`DuplicateAnalysis.cpp`). The shared `DeleteFirewallRuleFunction` type is in `RuleDeletion.h`.
- `-analyze-rules` and `-clean-rules` are fully exported (Review 9). Their results and the run can now be `completed`. A Shields Up change is exported too (Review 13), so no command has the `json_export_incomplete` warning or the console NOTE.
- Tests: `NormalizedStringTests`, `FirewallRulePrintTests`, `ProfileJsonReportTests`, and `WfpEventPrintTests` all pass.
- Callout removal and restore signaling are explicitly out of scope for JSON output. Do not change their command behavior, parsing, console output, or restoration paths as part of this plan.
- `-analyze-wfp` JSON (2026-12-05, item 3 below; Review 12 in [JSON-REVIEWS.md](JSON-REVIEWS.md)): implemented against `3bbf85e` and committed as `86badaf` after the full review passed. The new stateless `WfpAnalysis` module (`AnalyzeWfp`, `GetWfpAnalysisConsoleLines`) builds one result from copies of the loaded WFP objects; the console and the `analyze_wfp` JSON result are both written from it. The `Write*`/`Print*FilterDetails` printers in the WFP loader modules are removed. The loaders record the step at which they failed (`WfpObjectLoadResult`), and callouts are classified per key (`IsBuiltInCalloutKey`). The Debug/x64 build, all four test executables, and the byte-level console comparison against a `3bbf85e` binary passed: the console is byte-identical except for the three documented changes (filter-ID order under each callout and of the unresolved-callout warnings when combined with `-analyze-rules` or `-clean-rules`, the `-?` lines, and per-key callout classification after a failed callout enumeration). The tester-owned tests (T1-T17 and T3b, [TESTING-PLAN.md](TESTING-PLAN.md#wfp-analysis)) are written and pass.
- Shields Up change JSON (2026-12-06, item 3 below; Review 13 in [JSON-REVIEWS.md](JSON-REVIEWS.md)): implemented against `2bd5781` and committed as `96dda2b` after the full review passed. The new stateless `ShieldsUpChange` module (`ApplyShieldsUpChange`, `GetShieldsUpChangeConsoleLines`, `GetShieldsUpChangeResult`) builds one result that the console lines and the `shields_up_change` JSON result are both written from. The Debug/x64 build, all four test executables, and the byte-level console comparison against a `2bd5781` binary passed; the console is byte-identical except for the three documented changes. The tester-owned tests ([TESTING-PLAN.md](TESTING-PLAN.md)) are written and pass. `2e24b04` then replaced the direct `CoCreateInstance` call with `wil::CoCreateInstance`, with no change in behavior (targeted security-sdl and bug-hunter review passed). No Shields Up change was run on the development machine; that needs a dedicated VM.
- Earlier entries (the `450c7e2` Resume baseline, the duplicate-deletion fix, Reviews 8-11, the package reports, the `e0917a9` cleanup, and items 6-8 at `4e4b40b`) are in [JSON-OUTPUT-PLAN-ARCHIVE.md](JSON-OUTPUT-PLAN-ARCHIVE.md#where-we-left-off-earlier-entries).
- JSON Schema files, batch 4a (2026-12-06, item 10 below; Review 14a in [JSON-REVIEWS.md](JSON-REVIEWS.md)): implemented against `e023785` and committed as `9865e15` after the full review passed. `schemas\` holds the Draft 2020-12 root `fwdiagnose-report.schema.json`, `common.schema.json`, and full `data` schemas for `analyze_rules`, `clean_rules`, and `analyze_inbound_rules`; the other four commands are envelope-only until batch 4b. `tests\Test-FwDiagnoseJsonSchemas.ps1` lints the schemas, validates the `ProfileJsonReportTests` captures and real reports, runs the mutation checks, and checks coverage against `tests\schema-coverage.json`.
  - **Tests.** The tester's production-faithful `Conformance` tests are written: a second loop in `TestProfileDiagnosticsProductionOrderJson` (a profile whose name could not be read), and `TestAnalyzeRulesAllStoresProductionOrderJson` and `TestCleanRulesPromptsProductionOrderJson`, which write all ten stores in production order with the analysis and deletion modules production calls. G2 (`TestCleanRulesProductionOrderJson`) no longer writes a keep choice for a duplicate set with one name, because production asks only when the rule names differ.
  - The new tests meet 32 known gaps, which are removed from the manifest; the `conformance` capture floor is now 93 (`helper` stays 30). The validator now counts only `conformance` captures toward coverage, as decided: coverage counts only test captures, never real reports. Before, it also counted real reports passed with `-ReportPath`; they are still validated. The validator exits 0 with and without `-ReportPath` (198 of 224 predicates met), and the self-test (`-SelfTest`, `tests\Test-FwDiagnoseJsonSchemas.SelfTest.ps1`) passes 17 of 17, including the new `coverage-real-report-only` case. The manifest lists 26 `knownGaps`, down from 58; they are listed in [TESTING-PLAN.md](TESTING-PLAN.md#json-schemas).
  - **Full review passed** (2026-12-06, on the frozen snapshot): Vault, bug-hunter, security-sdl and the code-structure review, with an independent Debug/x64 build, all four test executables, the validator and the self-test. Vault's one finding (Low): the new conformance tests copied the rule-status classifier, `StoreAllowsOnlyReadAccess`, `StoreFailedToLoad` and `SortRulesByName` from `FirewallRules.cpp`, so their captures could drift from production. At the user's decision (2026-12-06 22:37) it is fixed in this batch: the new `RuleStatusAnalysis` module (`AnalyzeRuleStatus`, `GetRuleStatusConsoleLines`, and the three moved functions) is used by `FirewallRules.cpp` and both test executables, and the tester's `TestRuleStatus*` and `TestRuleStoreAccessAndLoadChecks` tests in `FirewallRulePrintTests.cpp` cover it. The targeted re-review (Vault, bug-hunter, security-sdl) passed; an independent Debug and Release x64 rebuild, all four test executables in both, the validator with and without `-ReportPath` (same totals) and the self-test passed; the `-analyze-rules` console, with and without `-verbose`, is byte-identical to the pre-change binary.
  - **Next (paused 2026-12-07 21:38 for a reboot; the user made the decisions below on 2026-12-08; no code changed since `9865e15`):**
    1. Done (2026-12-08 20:34): the user agreed the 26 known gaps in Review 14a (D5 in [JSON-REVIEWS.md](JSON-REVIEWS.md)): the 25 WFP and app-package gaps are deferred to batch 4b, and the unreachable `ruleCount` on a `partial` store stays a known gap.
    2. Item 14 design: written and plan-gated, in [ITEM14-DESIGN.md](ITEM14-DESIGN.md) (revision 3). rubber-duck's first review found 5 blocking issues; its second found 4 of them resolved and the 14.0 fix correct, and revision 3 addresses the rest (sections lowered by derivation failures, the run-level rule made mandatory, the 14.0 console example corrected); revision 3 has not had a third rubber-duck check. It splits item 14 into 14.0 (bug fix: `-clean-rules` can offer to delete a live user's App-Isolation or Interface-Isolation rules when a profile name lookup fails transiently; design section 8), 14.1 (store, result and run status rollup), 14.2 (raw value plus failed step for failed derivations) and 14.3 (operational file or owner lookup errors become unchecked, not deleted; changes the console).
    3. The user chose (2026-12-07 21:00) to implement 14.0 and 14.3 first, then paused to review the open questions, design section 7 (Q1-Q12). 14.1 and 14.2 wait for the user's review. On 2026-12-08 the user decided Q1 and Q10 (recorded in design section 7):
       - Q1: operational lookup failures write the literal API name (`operation`) and the error code to the JSON. Summary as well as verbose output was proposed by the coordinator and confirmed by the user at 21:06. This applies to the owner lookup too, which is never offered for deletion on an operational error.
       - Q10: the proposed "absent" list, backed by a `FindFirstFileExW` probe; UNC errors are "not checked". A rule whose application is a folder with a trailing `\` stays reported as missing, as today (21:06).
       - Item 15 was added for API names in the existing error reports.
       - Q12 (2026-12-08 20:59): the order is 14.0, 14.3, 14.1, 14.2. 14.3 builds the error classifiers first and adds a "not checked" list for owner lookups.
    4. Decided 2026-12-08 21:45-21:57 for the 14.0 + 14.3 plan (forge's plan questions OQ-2, OQ-3, OQ-4, OQ-7 and OQ-8):
       - A file-lookup failure uses one reason, `file_lookup_failed`, in both `missingApplicationRules` and `uncheckedApplicationRules`. Every such entry has `operation` (`FindFirstFileExW`) and `error`; entries with other reasons have no `operation`.
       - The owner list is `uncheckedSidRules` / `uncheckedSidRuleCount`, always written, in summary and verbose. Its entries have `operation` and `error` and no `reason`.
       - Profile-name diagnostics are in registry order.
       - The rule for keys that are always empty was added to [Agreed behavior](#agreed-behavior); items 16 (WOW64) and 17 (audit) were added.
       - Under WOW64, where the check is skipped (`NormalizedFirewallRule.cpp:1463-1467`), `uncheckedApplicationRules` and `uncheckedApplicationRuleCount` are still written, because item 16 will make them fillable. This is the coordinator's application of the rule (21:56), accepted with the WOW64 decision; item 17 does not reopen it.
    5. The 14.0 + 14.3 implementation plan is written (a session artifact, not in the repo). rubber-duck reviewed it and found 2 blocking, 3 important and 2 minor issues, all accepted and fixed by forge, and the user approved the plan on 2026-12-08 at 22:05. Design questions Q2-Q9 and Q11 stay open; they belong to 14.1 and 14.2 and do not block 14.0 or 14.3. The base binary of `071333b` is built (Debug x64; all four test executables pass) in the git-ignored `x64\Debug\review-071333b\`. Next: forge implements 14.0 while tester writes its tests, then the targeted review (Vault, bug-hunter, security-sdl), an independent build with the console comparison, the Review section and docs, and the user's commit; then 14.3 the same way. Delete ITEM14-DESIGN.md, or move its decisions into JSON-REVIEWS.md, once item 14 is done.
    6. Done (2026-12-09), except the commit: item 14.0 is implemented on top of `071333b` and reviewed (Review 14b in [JSON-REVIEWS.md](JSON-REVIEWS.md)). Every `ProfileList` key now counts as a local profile, and a `<SID>.bak` key counts for `<SID>` (user decision 2026-12-09 07:11). A profile name that does not resolve writes a `local_profile_name_not_resolved` info diagnostic and changes no status. The review passed after two targeted re-reviews, and the independent build passed (97 `conformance` and 32 `helper` captures, 1168 mutations, 202 of 228 predicates; the console is byte-identical to `071333b` on this machine). Committed as `ede704e`.
    7. Done (2026-12-10), except committing the review's test case and these docs: item 14.3 is implemented on top of `ede704e`, committed as `11be9db`, and reviewed (Review 14c in [JSON-REVIEWS.md](JSON-REVIEWS.md)). Operational `FindFirstFileExW` errors go to `uncheckedApplicationRules` with `operation`; operational owner-lookup errors go to the new `uncheckedSidRules`; neither is offered for deletion. To save time, one combined review (correctness, contract, security) replaced the three separate reviewers, and the build, tests, validator, self-test and console comparison ran in parallel with it. Everything passed (103 `conformance` captures, 1209 mutations, 210 of 236 predicates; the console is byte-identical to `ede704e` on this machine). Next: 14.1 and 14.2, as Batch A below.
    8. **Batch order (user decision 2026-12-10 13:25).** The rest of the planned work is grouped so that each schema, capture set and `operation` enum is rewritten once:
       - **Batch A** (rule commands, no console change): 14.1 + 14.2 + item 18 + item 17's audit of `analyze_rules`, `clean_rules` and `analyze_inbound_rules`. Every item 14 question is decided (ITEM14-DESIGN.md section 7; Q2, Q3, Q6, Q7, Q9, Q11 on 2026-12-10; Q9: `packageIdError` is removed). One design update with a worked example, one approval, one implementation, one capture regeneration, one review.
       - **Batch B** (console changes): item 15, literal API names, across every command. Before Batch C, so the `operation` enums of the other commands are final when their schemas are written.
       - **Batch C** (the other four commands): schema batch 4b (its 25 known gaps), Q8 (the same status rule for `list_app_packages`, `analyze_app_package_rules`, `analyze_wfp` and `shields_up_change`), items 11, 12 and 13, and item 17's audit of these commands.
       - **Later, independent:** item 16 (WOW64) and `-jsonl` (item 10).
    10. Done (2026-12-12), except the commit: R8 and Batch C are implemented on top of `15c262d` ([BATCH-C-DESIGN.md](BATCH-C-DESIGN.md)). All gates passed (`x64\Debug\review-batchc`): builds warning-free, the four test exes pass (143 `conformance` and 35 `helper` captures), the validator reports 1713 mutations, 379 of 380 predicates met (the unmet one is the `ruleCount` on a `partial` store known gap) and 58 known gaps, and the console is unchanged. User decisions 2026-12-12: `schemaVersion` stays `"1.0"`; item 12 is option (c), implemented next.
    9. Done (2026-12-11), except the commit: Batch A is implemented on top of `a2fdee0` and reviewed (Review 14d in [JSON-REVIEWS.md](JSON-REVIEWS.md)), from [ITEM14-DESIGN.md](ITEM14-DESIGN.md) Revision 4, which the user approved on 2026-12-10. It covers 14.1, 14.2, the section rule, item 18, item 17 for the rule commands and the deferred capture fixes. Everything passed (116 `conformance` and 35 `helper` captures, 1338 mutations, 245 of 271 predicates; the console is byte-identical to `a2fdee0` on this machine). Next: the user's commit, then Batch B (item 15, which changes the console), then Batch C.
  - **Deferred follow-up: validator work-folder race** (non-blocking note from the security review). `Initialize-WorkPath` in `tests\Test-FwDiagnoseJsonSchemas.ps1` checks the marker and the top-level entries of `-WorkPath`, then deletes it recursively; a process that changes the folder between the check and the delete, or a junction nested inside `synthetic\`, is not detected. Only a process running as the same user can do this with the default path (`x64\Debug\schema-validation`), so no privilege boundary is crossed. Do not point `-WorkPath` at a folder that other users can write.
  - The remaining gaps are the 25 batch 4b data gaps (WFP and app-package codes, operation enums and `wfpLoadSubject`), and a `ruleCount` on a `partial` store, which production cannot write. The null `profileName` gap was an error in the manifest: its predicate looked in result-level diagnostics, which never have a profile. At the user's decision (2026-12-06 18:57), the predicate now looks in the diagnostics of a `firewallProfiles` entry, where `TestProfileDiagnosticsProductionOrderJson` (second loop) writes a null profile, and the gap is removed.
  - **Done in Batch A (Review 14d): existing captures that break the classification rule** ([TESTING-PLAN.md](TESTING-PLAN.md#json-schemas)). The tests now write all ten stores and the summary `limit` of 3, and the G2 backing rules are repaired. The problems were:
    - Their stores are a subset in production's relative order, not production order or a prefix of it: for example, RSOP then Application-Isolation, Group Policy then Application-Isolation, and Local, Group Policy, Application-Isolation, in `TestAnalyzeRulesProductionOrderJson` and `TestCleanRulesProductionOrderJson`. Production writes all ten stores. Either the rule is reworded to allow a subset in production's order, or the tests write all ten stores, as the new tests do.
    - The summary captures write a filter-ranking `limit` of 10; production writes 3 without `-verbose` (`FilterRanking.cpp:137`). Affected: `analyze-rules-production-{complete,degraded,profile-failure}-summary` and `clean-rules-production-summary`.
    - `TestAnalyzeRulesProductionOrderJson` (a) writes findings that do not match its rules: package findings on rules with no package ID or family name, owner findings on rules with no owner, and two duplicate sets where `AnalyzeDuplicateRules` would make one, because the rules' fields are identical. It also labels `%LOCALUSERPROFILE%\app.exe` per-user, but production's per-user variables are `%HOMEPATH%`, `%USERNAME%` and `%ONEDRIVE%` (`NormalizedFirewallRule.cpp:682`).
    - The G2 capture still has owner findings on "Owner rule" and "Profile rule", which have no local user owner, and the summary `limit` of 10.
  - Done in Batch A (item 14.1): a store whose `packageAnalysis` (or any other section) is `partial` or `failed`, or whose failure lists are not empty, is now `partial`. Before, it stayed `completed`, and only the result and run were `partial`.

### What to do next, in order

Finished items keep their numbers; their full text is in [JSON-OUTPUT-PLAN-ARCHIVE.md](JSON-OUTPUT-PLAN-ARCHIVE.md#what-to-do-next-finished-items).

1. **Review 10 commit**: done, `c1d4855`.
2. **Resolved rule names in the JSON**: done, `95acc5b` (Review 11).
3. **Remaining command reports**, consolidating related work when it reduces repeated collection, testing, and review without merging command semantics:
   - Done: the package commands (`085ff8e`), `-analyze-wfp` (`86badaf`) and Shields Up outcomes (`96dda2b`, Review 13 in [JSON-REVIEWS.md](JSON-REVIEWS.md)); see [JSON-OUTPUT-PLAN-ARCHIVE.md](JSON-OUTPUT-PLAN-ARCHIVE.md#item-3-finished-parts).
4. **Rename `Return` functions to `Get`**: done, in `e0917a9`.
5. **Exception-safety and test follow-ups**: done, in `e0917a9`.
6. **Restrict string-resource loading to local paths**: dropped by the user's decision on 2026-12-05; the accepted risk: `LoadStringResourceModule` (`NormalizedFirewallRule.cpp`) loads the path a rule names, so a UNC path makes the elevated process connect to that host; writing such a rule normally needs administrator rights.
7. **Normalize package names once in the inventory snapshot**: done, in `4e4b40b`.
8. **Stable order for rules with the same name in `-analyze-rules`**: done, in `4e4b40b`.
9. **Lambda-capture convention in `.github/copilot-instructions.md`**: done, in `e0917a9`.
10. **Later:** `-jsonl` for `-wfp-events` and `-tcpip-events` (sections 4-6). Formal JSON Schema files (section 7, step 1): batch 4a (done, `9865e15`, Review 14a; see "Where we left off") covers the envelope and `analyze_rules`, `clean_rules`, and `analyze_inbound_rules`; batch 4b adds the `data` schemas of the other four commands.
11. **Follow-up:** keep an empty callout name in the WFP loader instead of substituting `(no name)`, so the JSON can tell the two apart (see the `-analyze-wfp` callout entry text under "name is the name as loaded" in the schema section).
12. **Follow-up (Review 13, D3):** reject conflicting Shields Up options (for example, enable and disable together) before the `-json` file is created. Today the file is created and the run is `failed`. Moving the check earlier changes the console and needs its own decision.
13. **Follow-up (Review 13, D5):** add `observedMatchesRequest` to each Shields Up profile entry, so a succeeded set whose readback differs from the request can be found without comparing fields.
14. **Done for the rule commands (Batch A, Review 14d; uncommitted): store status follows its sections, and failed derivations keep the literal value** (user decision 2026-12-06 19:16). The status rule at every level is: `completed` when nothing failed; `partial` when something failed but some data was collected; `failed` when nothing was collected.
    - 14.1, done: a store whose rules were read is `partial` when any of its sections is `partial` or `failed`, or when `ruleTextResolutionFailures` or `propertyFailures` is not empty; the failed section itself stays `failed`. A store that could not be read, or was interrupted before any data was recorded, stays `failed`; `not_present` and `skipped` are unchanged. A rule result with no profile and no collected store is `failed`. The run-level rule applies to runs with only rule-command results (option B); the other commands are Batch C.
    - 14.2, done: when deriving a property fails, the JSON writes the property's literal (raw) value, and next to it exactly what failed and its error code. Entries write `packageIdFailures` (replacing `packageIdError`; `schemaVersion` stays `1.0`), and inbound entries write `localUserOwnerSid` and `userResolution`; each store writes `propertyFailures`. Every section that writes an entry with a failed derivation is `partial`, including `duplicateAnalysis`.
    - Design: [ITEM14-DESIGN.md](ITEM14-DESIGN.md) Revision 4, approved 2026-12-10; implemented as Review 14d.
    - 14.0 (a live user's rules offered for deletion when a profile name does not resolve) is committed as `ede704e`: Review 14b in [JSON-REVIEWS.md](JSON-REVIEWS.md). 14.3 (operational lookup errors are not checked, not deleted) is committed as `11be9db`: Review 14c. 14.1 and 14.2 are Batch A: Review 14d.
    - Follow "How each review is done": propose the design with a worked example and get the user's approval before coding; update the writer, the schemas, `tests\schema-coverage.json`, the conformance tests and the docs together.
15. **Literal API names in error reports** (user decision 2026-12-08 20:51; separate from item 14). Every error the tool reports names the API that failed, exactly as called (for example `FwpmEngineOpen0`, `LoadLibraryExW`, `LookupAccountSidW`).
    - **Implemented (Batch B, not yet reviewed).** The rules as built; the planning notes below are kept for history.
      - `operation` is the API whose failure produced the diagnostic, recorded by the code that made the call and written as called: `FwpmFilterEnum0`, `ConvertStringSidToSidW`, `RegEnumKeyExW`; FirewallAPI exports as exported (`FWOpenPolicyStore`, `FWEnumFirewallRules`, `FWDeleteFirewallRule`); COM methods as `Interface::Method` and object creation as `CoCreateInstance(Class)` or `RoActivateInstance(Class)`. A call made through `ctl` names the COM method `ctl` invoked, for example `IWbemServices::ExecQuery`.
      - A failure that no single API reported (a processing step, or an exception such as `std::bad_alloc` inside a step) keeps a snake_case step name, for example `load_firewall_rules`, `read_profile_list` or `enumerate_wfp_objects`. Each code's allowed values are the `operation` enum in `schemas\common.schema.json`.
      - The console failure text prints the same string as the JSON, as "`<API>` failed (0x........)", so the two cannot disagree.
      - Store interruptions name the step that was running. The inbound analysis steps are `analyze_inbound_profiles`, `print_inbound_analysis`, `write_inbound_analysis` and `report_rule_text_failures` (it used to write `analyze_inbound_rules` for every step).
      - An exception that ends the whole run is the report-level code `run_interrupted` (an `error`; `subject.property` `run`; `operation` is the command step that was running, for example `analyze_rules`), no longer `firewall_profile_collection_failed` with `collect_firewall_profiles`.
      - A Shields-Up read names the call that failed (`CoCreateInstance(NetFwPolicy2)` or `INetFwPolicy2::get_BlockAllInboundTraffic`, or the step `resolve_firewall_profile_type`). `-clean-rules` deletion entries have `operation`: `FWDeleteFirewallRule` when the deletion failed, otherwise `null`.
      - An unresolved callout reference says the callout is not present only when the callout inventory is complete; otherwise it says presence could not be determined, matching `referenced_callout_not_collected`.
    - **JSON:** every existing `operation` value that is a step name is replaced by the API name. Most are step names today; a few are already API names: `IWbemClassObject::Get` (`FirewallRules.cpp:936`, `958`), `INetFwPolicy2::get_BlockAllInboundTraffic` (`FirewallRules.cpp:992`), and `CoCreateInstance(NetFwPolicy2)` and `INetFwPolicy2::put_BlockAllInboundTraffic` (`ShieldsUpSetOperationName`, `ProfileJsonReport.cpp:3341-3348`).
      - **Decided (user, 2026-12-08 21:06):** a COM method keeps the `Interface::Method` form, and these existing values are kept as written. A flat Win32 or WFP function uses its plain name as called, for example `FindFirstFileExW` or `FwpmEngineOpen0`.
      - Single-API steps are renamed, for example `open_wfp_engine` becomes `FwpmEngineOpen0`.
      - Steps that cover several APIs carry the exact failed API through the code, as Batch A does for the package SID ([ITEM14-DESIGN.md](ITEM14-DESIGN.md) section 3.6). These steps are `load_firewall_rules`, `collect_firewall_profiles`, `load_app_packages`, `read_profile_list`, `enumerate_wfp_filters`, `read_callout_driver_names`, `check_firewall_admin_access`, `clean_rules`, and the per-object-type `create_wfp_enum_handle` and `enumerate_wfp_objects`.
      - `parse_string_resource_reference` and `resolve_callout` call no API. The design must say what they report.
      - The store-interruption diagnostic (`WriteStoreInterruptedJson`) writes the step that was running when an exception stopped the store: `check_rule_status`, `check_missing_applications`, `check_missing_packages`, `delete_missing_application_rules`, `check_user_owners`, `delete_user_owner_rules`, `rank_filters`, `check_duplicates`, `delete_duplicates`, `write_cleanup` (`FirewallRules.cpp:1170-1346`) and `analyze_inbound_rules` (`1377`). Some of these are processing steps that may call no single API; the design must say what each reports.
      - `derive_app_container_sid` (`AppPackageReferenceAnalysis.cpp:114`, `ProfileJsonReport.cpp:2129`) also needs a decision. Since Batch A, a `ConvertSidToStringSidW` failure writes that name; `derive_app_container_sid` is still written for a `DeriveAppContainerSidFromAppContainerName` failure and for a missing SID with no recorded error ([ITEM14-DESIGN.md](ITEM14-DESIGN.md) sections 3.6 and 3.7).
    - **Console:** failure text changes to name the API. For example, today's "Failed to lookup account SID" names `LookupAccountSidW`, and "Failed to enumerate firewall rules" names `FWEnumFirewallRules` (`FirewallRules.cpp:197-207`). `-debug` lines use the exact name, for example `LookupAccountSidW`, not `LookupAccountSid`.
    - This changes the JSON values, the schemas, `tests\schema-coverage.json`, the tests and the console. Follow "How each review is done", with the user's approval of the design first.
16. **Later: check application files natively under WOW64** (planned after 14.3). The user decided (2026-12-08 21:56) that this is a separate item for later, and that it must be supported natively, using `Wow64DisableWow64FsRedirection` / `Wow64RevertWow64FsRedirection`. Today a 32-bit build on 64-bit Windows skips the expansion and the `FindFirstFileExW` check (`NormalizedFirewallRule.cpp:1463-1467`) and tells the user to run the 64-bit build. Instead, check the file the way the 64-bit Firewall service sees it.
    - The coordinator proposed the following (21:54); the item's design confirms or changes it:
      - Turn off file system redirection only around the `FindFirstFileExW` call, and restore it immediately after, on the same thread, with nothing in between that could load a DLL.
      - Expand environment variables with the 64-bit values, using the tool's own expansion; do not change the process environment, which is shared by every thread. The mapping, to be confirmed by the probe: `%ProgramFiles%` from `%ProgramW6432%`, `%CommonProgramFiles%` from `%CommonProgramW6432%`, and `%PROCESSOR_ARCHITECTURE%` from `%PROCESSOR_ARCHITEW6432%`.
      - Before designing, run a 32-bit probe (like the Q10 probe in ITEM14-DESIGN.md section 7) to confirm the behavior, including a rule path that names `Sysnative`, an x86 build on ARM64 Windows, and any other variable whose value differs under WOW64.
    - After this item, `applicationAnalysis` under WOW64 is no longer `skipped`, and its unchecked list can be filled.
17. **Audit every JSON section for keys that are always empty** (user decision 2026-12-08 21:57; after 14.3). Apply the rule in [Agreed behavior](#agreed-behavior) ("Keys that are always empty") to every section of every command, list the keys that break it, and propose the changes, with the schema updates, for the user's approval. Keys written only with `-verbose` follow the verbose rule, not this one.
    - Done for the rule commands (Batch A, Review 14d): a `skipped` store or a store with `ruleCount` writes no `diagnostics`, and a `not_present` inbound store writes neither failure list ([ITEM14-DESIGN.md](ITEM14-DESIGN.md) section 5). The other four commands are Batch C.
18. **Done (Batch A, Review 14d):** the SID that `ConvertStringSidToSid` returns is freed with `LocalFree`, as its documentation requires. Before, `wil::unique_sid` held it and freed it with `FreeSid`. WIL's `wil::unique_any_psid`, which frees with `LocalFree`, is used at `FirewallRules.cpp:383`, `NormalizedFirewallRule.cpp:1598` and `tests\ProfileJsonReportTests.cpp:5065`. (`tests\FirewallRulePrintTests.cpp` still uses `wil::unique_sid` for `DeriveAppContainerSidFromAppContainerName`, whose SID is freed with `FreeSid`, so it is correct.) A low-severity finding from the 14.0 review.

### How each review is done

1. Propose the console and JSON design (a worked example like Reviews 1-7), and get the user's approval before coding.
2. Put the analysis in its own module that returns a result. Write both the console text and the JSON from that result, never by querying again. The two outputs must agree (see [Console and JSON agreement](#console-and-json-agreement)).
3. Add console tests to `tests\FirewallRulePrintTests.cpp` and JSON tests to `tests\ProfileJsonReportTests.cpp`. Unit tests use synthetic rules only and never change firewall/WFP state. Separately, follow the dedicated-VM end-to-end plan in [TESTING-PLAN.md](TESTING-PLAN.md#phase-5---end-to-end-command-and-output-validation-dedicated-test-vm). Check that console and JSON report the same counts, classifications, and rules.
   - A change to the JSON writer updates `schemas\` and `tests\schema-coverage.json` in the same commit, adds or extends a `Conformance` test in `ProfileJsonReportTests` that writes the new shape, and runs the validator. A new test that finishes a report picks a scenario ID and a class by the rule in [TESTING-PLAN.md](TESTING-PLAN.md).
4. Build the solution, run every test executable, run `tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportPath` on the saved reports, and compare live read-only output before and after the change. Run every baseline command in README.md, [Resuming development](README.md#resuming-development), plus the command the review changes, each with and without `-verbose`, and save the output under a git-ignored folder such as `x64\Debug\review-<short hash>\`. The independent build-and-test check in the review round runs the same list of commands. Commands that change firewall state (`-clean-rules`, Shields Up) run only on a dedicated test VM, with the user's approval.
   - Before changing code, build the base commit and save its `FwDiagnose.exe`; compare against that binary run back to back, not against older saved output.
   - Treat the comparison as a proof statement: reuse one saved comparison script, change only its command list, run it once, and record PASS or FAIL with the SHA-256 of each compared file. Compare bytes only for commands whose console output must not change; a hash check is enough for the rest. Do not loop on retries: if third-party WFP state changes mid-run, rerun only the affected command once and record it.
5. Add a Review section to [JSON-REVIEWS.md](JSON-REVIEWS.md) and update COMMAND-LINE.md, ARCHITECTURE.md, and TESTING-PLAN.md. Docs that the change makes wrong are updated in the review commit; routine status and cross-reference updates can wait for the docs-only follow-up in step 6.
   - Keep each batch small enough for one plan and one review: split a large item (for example, code first, then its docs) rather than growing the batch.
   - Plans and worker briefs cite exact `file:line` ranges, so workers do not rediscover the code. The tester writes tests from the reviewed plan while the implementation is written; the two meet at the first full build.
6. In the review commit, update "Where we left off" and "What to do next" above and the TESTING-PLAN.md status, so the next session does not start from stale status. A commit cannot contain its own hash, so record the new commit hash (in "Where we left off" and in the README.md "Documentation" paragraph) in a docs-only follow-up commit right after it.
7. Commit only when the user asks. The user pushes.

Every code review also includes an explicit code-structure review, independent
of the implementation author and design author. Check existing helpers and
callers for reusable logic before adding code; identify duplicated behavior;
assess whether each responsibility belongs at its current module/class
boundary; and challenge stateful encapsulation where a stateless free function
would be clearer. Record the evidence and any accepted or deferred findings.
Assign this lens to Cipher when Cipher did not author the design; otherwise
assign it to Vault or another independent qualified reviewer. It supplements,
and does not replace, the Vault, bug-hunter, and security-sdl review gates.
Do not broaden a feature review into unrelated cleanup.

### Squad agents for each step

Every round that changes code ends with an independent review by **vault** and **bug-hunter**, plus the mandatory **security-sdl** gate. No agent reviews its own work.

| Step | Agents |
|---|---|
| Earlier steps (done) | Resume, deletion bug, testable deletions, Reviews 8, 9 and 11, and the package reports: [JSON-OUTPUT-PLAN-ARCHIVE.md](JSON-OUTPUT-PLAN-ARCHIVE.md#squad-agents-for-finished-steps). |
| Remaining reports | **forge** and **tester** for Shields Up outcomes; include the independent code-structure/reuse review described above. |
| Later | **sal-contracts** for thread-safe `-jsonl` event recording; **vm-deployer**, only with approval, for the firewall-changing tests (TESTING-PLAN Phases 3-5). |

Follow `.github/copilot-instructions.md`: tabs, CRLF, no BOM; format only the changed lines with clang-format; `.has_value()`; `enum class` rather than bool parameters; `NormalizedString::AlphabeticalCompare` for any sort a user sees. Every new function gets a comment banner with its purpose, its `[in]`/`[out]` parameters, and its return value, and unusual C++ constructs are explained. A function whose purpose is to return a value is named with the `Get` prefix, not `Return` (for example `GetInboundProfileCategory`, not `ReturnInboundProfileCategory`; added 2026-11-29 at the user's request). Existing `Return` names were renamed in a separate cleanup (What to do next, item 4). Source files, tests and documentation are plain ASCII (added 2026-11-29 at the user's request): non-ASCII test data is written as `\uXXXX` escapes, and prose uses ASCII punctuation (no em dashes or curly quotes).

## Agreed behavior

Add structured reporting alongside the existing console output. Do not redirect or parse console text.

- `-json <path>` writes an indented, standard JSON report and overwrites that path.
- `-jsonl <path>` optionally writes JSON Lines for live event captures.
- `-verbose` controls additional information in both the console and the file.
- Existing console output, command execution order, prompts, and event filtering remain unchanged, except where a review explicitly changes them.
- Keys that are always empty (user decision 2026-12-08 21:51): leave out a key that is guaranteed to be empty for that object. Write a key the object could fill, even when it is empty in this run. Keys written only with `-verbose` follow the verbose rule. Existing output is checked against this rule in item 17 (done for the rule commands in Batch A; the other commands in Batch C).

### Console and JSON agreement

The console output and the JSON report must match semantically. They must never report different or contrary data.

- Both are written from the same analysis result. Every count, classification, status, finding, and rule list the console prints has the same value and meaning in the JSON, and nothing in the JSON contradicts the console.
- The JSON may add detail the console does not print, such as rule IDs, raw codes, error domains, and diagnostics. Added detail must not contradict anything the console says.
- The JSON must not leave out anything the console reports. The exceptions are a section marked with a `json_export_incomplete` warning (no command produces one now), and the console-only debug trace (Review 9, "Not exported").
- Representation may differ without changing meaning: the console prints normalized (lowercased) rule names, and the `ruleId` and `name` of JSON rule entries keep the original spelling. Some JSON fields carry the normalized text the console prints, such as `filterRankings.ruleName`.
  - Rule text on the console is escaped. Every command passes firewall-rule text it prints (names, descriptions, application and service paths, users, owner SIDs, package names, rule IDs, and the other rule fields) through `GetEscapedConsoleText` (`NormalizedFirewallRule.*`), so a rule cannot forge console lines. The same applies to other externally supplied text: WFP object names, descriptions, and driver names (`-analyze-wfp`, `-remove-callouts`), WFP event fields (`-wfp-events`), installed-package names (`-list-app-packages` and the package analysis), interface names, and registry profile SIDs. The `-tcpip-events` fields are numbers, addresses, and codes and are printed as they are. Line feed, carriage return, and tab print as `\n`, `\r`, and `\t`; other C0 and C1 control characters, DEL, and U+2028/U+2029 print as `\uXXXX` with uppercase hex, the same form the JSON uses. Text with none of these prints unchanged. Backslashes are not escaped, because rule paths are full of them, so a literal `\n` in a rule prints the same as an escaped line feed; the JSON is the unambiguous record. Unicode format characters, such as bidirectional marks, are not escaped, because localized rule names use them. The JSON writes the original text, escaped by the JSON serializer.
  - Rule names and descriptions that are indirect strings such as `@FirewallAPI.dll,-28502` are resolved once, when the rule is loaded. The console prints the resolved text (rule names normalized, as above), and the JSON writes the raw `name` and `description` and the `resolvedName` and `resolvedDescription` in their original case. When a string resource cannot be resolved, the console prints the raw text followed by ` (string resource resolution failed: <code>)`, and the JSON has a null resolved value, a `nameResolution` or `descriptionResolution` diagnostic with the same code, and a store-level `ruleTextResolutionFailures` entry (Review 11). The comparison and grouping keys, and `filterRankings.ruleName`, use the resolved text, or the raw text when the resolution failed, never the marker.
- Wording counts too. Console explanations, notes, and headings must not claim more than the analysis computes, and they use the same terms as the JSON. For example, `-analyze-inbound-rules` uses `equivalent_to_public` in the JSON and "Equivalent to Public" in the console.
- Order a user sees must not depend on rule enumeration order, or on whether another command reordered the rules earlier in the run. Sort with `NormalizedString::AlphabeticalCompare`, and use the rule ID to break ties, in both outputs.

This plan covers the in-scope commands, shared policy summaries, interactive prompts and outcomes, and all currently handled event variants. `-remove-callouts` and `-signal-restore-callouts` are explicitly excluded; their behavior and outputs are not to be changed. The schemas below are proposed field-level contracts; formal JSON Schema definitions are the first implementation deliverable.

## 1. Common report structure

Use one versioned envelope, with an ordered `results` array so commands that run together can share one report.

```json
{
  "schemaVersion": "1.0",
  "tool": "FwDiagnose",
  "run": {
    "id": "a-generated-guid",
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
      "data": {
        "firewallProfiles": [],
        "stores": []
      },
      "diagnostics": []
    }
  ],
  "diagnostics": []
}
```

Important distinctions:

- `run.status` describes execution: `completed`, `partial`, `failed`, or `interrupted`. It does not mean that the firewall configuration is healthy.
- Per-command and per-store statuses distinguish successful empty results from inaccessible, unsupported, missing, or partially enumerated data.
- `exitCode` records the actual process result separately. Some current functions print errors and return without propagating failure.
- Requested commands and actually executed results remain distinct. Several commands currently return early; JSON must not claim other requested commands ran.
- The package commands are early-exit commands. With `-json`, preflight accepts exactly one report-producing command for either package command (plus `-verbose`) and rejects combinations before creating/truncating the report or collecting data. `-analyze-wfp` is accepted the same way: alone, plus `-verbose`. Do not silently omit a requested command or synthesize an unrun command as completed. Without `-json`, preserve the current early-exit behavior.
- `IsJsonResultComplete` must handle each command's declared data shape: inspect `stores` only when present, and inspect package-inventory status even for `-list-app-packages`, whose result has no `stores` array. A completed empty inventory is complete; failed or partial inventory is not.
- A shared firewall-profile snapshot can appear within the command that produced it, including its collection time.

### Representation conventions

| Data | Proposed representation |
|---|---|
| Property names | Stable `camelCase`; command/event discriminator values use `snake_case` |
| GUIDs and SIDs | Canonical strings, never names substituted for identifiers |
| 64-bit identifiers (such as WFP filter IDs), LUIDs, 64-bit weights, SA identifiers | Decimal strings to avoid precision loss in JavaScript and other JSON tools |
| Ordinary counts, ports, indices, enum codes, and 16- or 32-bit values such as WFP sublayer weights and callout IDs | JSON integers with schema-defined bounds |
| Boolean settings | JSON booleans where genuinely binary |
| Configurable policy settings | Named states such as `true`, `false`, `not_configured`, `unknown`, alongside the raw code |
| Enums | `{ "code": 6, "name": "tcp" }`; unknown values retain their code |
| Flags | Raw mask plus an array of decoded names; retain unknown bits |
| Timestamps | UTC RFC 3339 with fractional seconds; preserve source precision |
| Addresses | Separate address, port, and scope fields |
| Binary values | Explicit encoding, such as `{ "encoding": "hex", "value": "..." }` |
| Collections | Arrays, not objects keyed by display names |
| Missing information | `null` plus an explicit availability/resolution state when the distinction matters |

For verbosity, omit detail collections when they were not requested. An absent verbose-only `rules` array means "not included"; `rules: []` means "included and empty." This avoids confusing LLMs and scripts.

Include short schema descriptions explaining semantics and units. Names, paths, and descriptions originating from the machine are data, not instructions for an AI consumer.

The schema files are in [`schemas\`](schemas), rooted at `fwdiagnose-report.schema.json`. They describe `schemaVersion` `"1.0"` as written today; `interrupted` is not a 1.0 status. A later breaking change to the report shape bumps `schemaVersion` and its schemas together.

## 2. Shared definitions

Reuse these definitions across command schemas rather than independently reinventing them.

### Firewall policy profile

Collected by `ProcessFirewallPolicy()` in `FirewallRules.cpp:2933`.

Fields:

`profile`, `policyStore`, `enabled`, `blockAllInboundTraffic`, `defaultInboundAction`, `defaultOutboundAction`, `allowInboundRules`, `allowLocalFirewallRules`, `allowUserApps`, `allowUserPorts`, `allowUnicastResponseToMulticast`, `disabledInterfaceAliases`.

Preserve "not configured" versus false, and failed reads versus disabled. The current formatted output can obscure those distinctions.

The `blockAllInboundTraffic` property is an object with `friendlyName: "Shields-Up"` and a boolean `value`. If collection fails, `value` is `null` and a profile-level diagnostic describes the failure. Format short `code`/`state` objects on one line for readability.

### Firewall rule

Use a shared rule definition, with command-specific projections rather than dumping every field everywhere.

Core identity:

`store`, `ruleId`, `name`, `description`, `schemaVersion`, `requestedApiVersion`.

Every rule entry, in every command and projection (rule-status details, application, package, and SID-owner findings, duplicate sets, inbound rule lists and matched Public rules, and `-clean-rules` actions and kept rules), has:

- `name` and `description`: the text stored in the rule, or `null` when the rule has none.
- `resolvedName` and `resolvedDescription`: the text in its original case, with an indirect string (`@<path>,<id>`) replaced by its string resource. Plain text and AppX `@{...}` resource names are not resolved, so they equal the raw text. `null` when the raw text is `null` or the resolution failed.
- `nameResolution` and `descriptionResolution`, only when the resolution failed: `{ "status": "failed", "diagnostic": {...} }`. The diagnostic is a `warning` with `subject.property` `name` or `description`, an `operation`, an `error` when a call failed, and one of these codes:
  - `string_resource_invalid_reference` (`parse_string_resource_reference`): no comma, an empty path or ID, or an ID that is not an optional `-` followed by ASCII digits up to 65535. Checked before anything is loaded; no `error`.
  - `string_resource_path_expansion_failed` (`expand_string_resource_path`).
  - `string_resource_dll_load_failed` (`load_string_resource_module`).
  - `string_resource_not_found` (`load_string_resource`): `LoadStringW` returned 0.

The first failure in that order is reported. Each analyzed store also has `ruleTextResolutionFailures`, written with and without `-verbose`: one `{ ruleId, field, raw, diagnostic }` entry per failed name or description, sorted by rule ID. The inbound `contents.description` stays the console presentation value.

Other failed derivations follow the same pattern (Batch A, Review 14d):

- A rule entry whose package ID could not be derived has `packageId: null` and `packageIdFailures`: `{ "status": "failed", "diagnostic": {...} }` with code `package_id_not_derived`, an `operation` naming the failed API, and `error`. It replaces `packageIdError`; `schemaVersion` stays `1.0`.
- Each analyzed store also has `propertyFailures`, written with and without `-verbose`: one `{ ruleId, property, raw, diagnostic }` entry per rule and failed property (`packageId`, or `localUserOwner` after an operational owner-lookup failure), sorted by rule name, then rule ID. It keeps failures in rules that no written section lists.
- Status: a non-empty `ruleTextResolutionFailures` or `propertyFailures` makes a `completed` store `partial`, and every section that writes an entry with a failed derivation is `partial`.

When the corresponding details are presented:

- Classification: `direction`, `action`, `profiles`, `enabled`, `origin`, `status`.
- Targets: `applicationPath`, `serviceName`, `packageSid`, `packageFamilyName`, `localUserOwnerSid`, resolved user/domain.
- Constraints: protocol, address keywords, address ranges/subnets, port keywords/ranges, ICMP type/code lists, interface constraints, authorization lists.
- Extended fields: flags, platform validity, GPO name, metadata counts, network names, security realm, remote server names, FQBN, compartment, provider context, dynamic keyword address IDs.

Version-dependent fields must respect both the negotiated API version and the rule version, as the existing code does.

Use original display strings for export where available. `NormalizedString` is an internal comparison representation; it should not become the authoritative exported spelling.

### Diagnostic

```json
{
  "severity": "warning",
  "code": "referenced_callout_not_found",
  "message": "A filter references a callout not found in the collected inventory.",
  "operation": "resolve_callout",
  "subject": {
    "filterId": "12345",
    "filterKey": "a-guid",
    "filterName": "a filter name",
    "calloutKey": "a-guid",
    "enabled": true
  },
  "error": null
}
```

Errors include the originating API, raw code, formatted code, and error domain when known. Format all codes as base-16 with a `0x` prefix. Convert Win32 (`DWORD`) codes with `HRESULT_FROM_WIN32` and leave `NTSTATUS` codes unconverted. WFP APIs can return both Win32 errors and HRESULT-style values, so convert every error from `Fwpm*` and `Fwps*` functions the same way; `HRESULT_FROM_WIN32` leaves an existing `HRESULT` unchanged.

## 3. Command-specific schemas

### `-analyze-rules`

This command produces active firewall-profile configuration plus several analyses for each policy store.

Proposed `data`:

| Section | Contents |
|---|---|
| `firewallProfiles` | Shared policy-profile records |
| `stores` | Store identity, negotiated API version, collection/analysis status |
| `ruleDetails` | Total/error rule counts and nonzero partially ignored, ignored, parsing, semantic, runtime, and unknown status categories |
| `applicationAnalysis` | Counts of application-targeted rules, rules whose executable was reported missing, and rules using service-profile variables (implemented; see Review 3) |
| `packageAnalysis` | Package-SID/PFN reference counts and unresolved references (implemented; see Review 4) |
| `userOwnerAnalysis` | SID-owner counts, unresolved owners, and missing local-profile findings (implemented; see Review 5). Every `ProfileList` key is a local profile; a profile name that does not resolve adds a `local_profile_name_not_resolved` info diagnostic, and `localProfileCheck` stays `completed` (item 14.0, Review 14b) |
| `filterRankings` | Top rule names by WFP filter count and filter-condition count (implemented; see Review 6) |
| `duplicateAnalysis` | Number of duplicate sets and number of rules in those sets (implemented; see Review 7) |

Under `-verbose`, include the corresponding finding records and rule details, not merely their formatted names.

Two particularly important semantics:

- Duplicate membership is not the same as redundant copies. The current duplicate total includes all members of each duplicate group.
- Rule-to-filter correlation is by name, not a unique rule identifier. Export `correlationMethod: "rule_name"` and the number of rules sharing that name; do not imply an exact one-to-one mapping.

Rankings retain the current top 3 versus top 10 behavior controlled by `-verbose`.

Store identities cover all ten configured stores: Local, Group Policy, RSOP, static/configurable service hardening, static/dynamic interface isolation, application isolation, MDM, and tenant restrictions.

### `-clean-rules`

Use the analysis sections above, plus an ordered action history per store and a summary. Implemented as Review 8 in [JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md#review-8--clean-rules---deletion-history-per-policy-store), which has the field-level contract.

Record:

- Duplicate deletion and which rule was selected to keep.
- Missing-executable deletion.
- Unresolved-owner and missing-local-profile deletion.
- User decisions: yes, no, skip remaining, and approve all.
- Stores skipped because they cannot be modified locally.
- Attempted, successful, failed, and skipped action counts.

Keep findings observed before an action separate from the action outcome. Do not describe a successful API return as a fresh post-cleanup inventory unless the tool actually re-enumerates.

### `-analyze-inbound-rules`

Implemented in Review 10 in [JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md#review-10--analyze-inbound-rules), which has the worked example. The result command is `analyze_inbound_rules`; its `data` has `stores` and no `firewallProfiles`. Each store record has an `inboundRuleAnalysis` section with the comparison policy, `totalRuleCount`, `excludedDeletedRuleCount`, and `groups`: four classifications, in console order:

`private_only`, `includes_domain`, `includes_public`, `equivalent_to_public`.

The console names the fourth group "Equivalent to Public". Each group contains:

- Total, enabled, disabled, allow, and allow-bypass counts. There is no block count: only inbound Allow and Allow-bypass rules are analyzed, so it is always 0, and the console stops printing it.
- Counts targeting applications, System, services, neither application nor service, and individual users.
- For `equivalent_to_public`, `onlyMatchesIgnoredLocalSubnetCount`: the rules none of whose matches is exact, so they are equivalent only because the Local Subnet keyword was ignored.
- Verbose-only rule lists (`ruleLists`) grouped by target category. Each rule entry has `ruleId`, `name`, package identity, `enabled`, `action`, `targetsLocalUser`, and `contents`: the same fields, with the same values, as the console's verbose rule lines. A rule with a local user owner also has `localUserOwnerSid`, and, after an operational owner-lookup failure, `userResolution` (`{ "status": "failed", "diagnostic": {...} }`, code `local_user_owner_not_resolved`) (Batch A, Review 14d). Each `equivalent_to_public` entry lists every Public rule it matches (`matchedPublicRules`), with the matching rule's `ruleId`, `name`, `enabled`, and `matchIgnoredLocalSubnet`. The console `-verbose` output prints the same matches.

`inboundRuleAnalysis.status` is `partial` when any rule it examined has a failed derivation (rule text, package ID or an operational owner lookup), and `completed` otherwise. A `not_present` inbound store writes neither `ruleTextResolutionFailures` nor `propertyFailures`.

The schema must describe that this is an analysis classification, not a rewrite of the rule's configured profiles. Equivalence is a content heuristic: it ignores profiles and the enabled state of both rules, and for Private-only rules also the Local Subnet keyword. A rule can be `equivalent_to_public` while every Public rule it matches is disabled. Export the comparison policy as structured metadata, and word the console note the same way. Disabled inbound-allow rules are included and counted separately.

### `-list-app-packages`

A `list_app_packages` result has `data.inventory`, with:

- `status`: `completed`, `partial`, or `failed`.
- `packageCount` and `packages`: records containing `name`, structured `version` (`major`, `minor`, `build`, `revision`), `architecture`, `resourceId`, `publisher`, `publisherId`, `fullName`, `fullNameSid`, `familyName`, and `familyNameSid`.

The command result status mirrors the inventory status. A completed enumeration with no packages is `completed` and has `packages: []`. Enumeration failure before yielding a package is `failed`; failure after yielding at least one package is `partial` and retains the collected records. A completed enumeration with any family-name SID derivation failure is `partial`. A full-name SID derivation failure does not change the status, as in `-analyze-rules`: a full name longer than 64 characters is never a valid app-container name, so most machines have many of these. A failed SID derivation is represented as JSON `null`; it is never represented as an empty string. Reuse the existing `app_container_sid_not_derived` diagnostic code. Its `operation` names the failed step: `ConvertSidToStringSidW` when the SID was derived but could not be converted to a string (Batch A, Review 14d), and `derive_app_container_sid` otherwise (until item 15). Distinguish the kind with `subject.packageFullName` or `subject.packageFamilyName`; preserve the existing `info` severity for full-name failure and `error` severity for family-name failure. Include package identity and HRESULT. Enumeration failure uses `app_package_enumeration_failed`. An empty SID string is not a failure sentinel. Preserve the current console diagnostic and exit-code behavior for enumeration failure; JSON makes the empty-versus-failed and partial distinctions explicit.

The inventory is a plain-data snapshot, not an exposed `AppContainerPackage`/WinRT object. `LoadAllAppPackages` builds each new snapshot locally and replaces the published snapshot on every load, including an empty or failed load; it does not append to or retain stale package rows. Preserve collection order in the shared snapshot so existing package-analysis consumers do not change output order. Sort a copy for the package command's console and JSON projections through the same display-order helper. Tests use `GetAppPackageInventoryResult` with synthetic records, without PackageManager; the `LoadAllAppPackages` publication path is source-reviewed, not unit-tested (see TESTING-PLAN.md).

All package details are printed without requiring `-verbose`. Sort both console and JSON package rows by family name with `NormalizedString::AlphabeticalCompare`, then full name, version tuple, architecture, and publisher ID as deterministic tie-breaks. This is an intentional change from PackageManager enumeration order.

### `-analyze-app-package-rules`

This is a package-reference classification, not the missing-installed-package analysis from `-analyze-rules`; it is not the existing `packageAnalysis` section. Implement it in stateless `AppPackageReferenceAnalysis.{h,cpp}` free functions with plain-data rule inputs and a result value. It does not use installed-package inventory to classify a rule.

`analyze_app_package_rules` has `data.appPackageInventory` (the separate inventory status and diagnostics) and a `data.stores` array. The existing `LoadAllAppPackages()` call is currently ignored by the classifier; keep it in this batch to preserve its current diagnostic behavior, but capture its outcome under `appPackageInventory`, never `packageAnalysis`. Inventory failure does not skip or alter reference classification. The classification result is still emitted; the command result is `partial` when the separately reported inventory is partial or failed, and the run cannot be marked completed in that case.

Each configured store has its collection status and, when rules were collected, a `packageReferenceAnalysis` containing three categories in fixed order with a count and verbose-only `ruleIds`:

1. `package_family_name`: nonempty PFN.
2. `package_id_without_family_name`: no PFN and nonempty package ID/SID.
3. `package_like_name`: no PFN or package ID/SID and the classification name begins with `@`.

The classifier input preserves current source semantics: use `rule.rule_name.value`, which is the resolved key on successful resource resolution and the raw text on resolution failure. Do not parse the resource-reference syntax or append the console resolution-failure marker to the key. Classification precedence is mutually exclusive: PFN, then package ID, then package-like name. A rule whose schema predates the PFN field has no PFN and proceeds to the next category. Use `packageLikeName` terminology for the heuristic; do not assert that the name proves package ownership.

Keep all configured stores in JSON. A successfully collected zero-match store has all three categories with count zero; if `-verbose` is set, each category has `ruleIds: []`. The console retains its current behavior of omitting stores with no matching rules. A failed or not-collected store includes its status and diagnostic but no invented zero counts or category lists.

Sort matching rule references by `NormalizedString::AlphabeticalCompare` on the classification name, then by rule ID as the stable tie-break. Console and JSON must use the same result and order. The categories, per-store counts, and rule IDs must agree across both outputs.

#### Package batch implementation and test boundary

- Add `list_app_packages` and `analyze_app_package_rules` to JSON command recognition, `run.requestedCommands`, command-result creation, usage/help text, and option validation. Accept each command individually with optional `-verbose` and `-json <path>`. Reject either command combined with another report-producing command before the destination is opened/truncated; test both package commands combined with each other and with an existing report command. Preserve legacy non-JSON early-exit behavior.
- `IsJsonResultComplete` must not require `data.stores`. For an inventory result, check the inventory's status; for reference results, check the inventory status plus every present store and section status/diagnostic. Thus a zero-row completed inventory is completed, a failed empty inventory is failed at the result level, and partial inventory makes the result partial. `FinishProfileJsonReport` must still run after the package command's early return so it writes `finishedAt`, `exitCode`, result status, and `run.status`. A run stopped by exception is failed; a run reaching the end with an incomplete/failed operation is not completed.
- Keep WinRT enumeration inside `AppContainers`; pass value snapshots/results to the stateless package-reference analysis and JSON writers. `AppPackageReferenceAnalysis.{h,cpp}` holds the plain-data inventory types (`AppPackageRecord`, `AppPackageInventoryResult`, and their status/diagnostic types), `GetAppPackageInventoryResult`, `GetAppPackageRecordsInDisplayOrder`, and the stateless rule classifier. It has no WinRT dependency and no state.
- `LoadAllAppPackages` keeps the existing `winrt::hresult_error` and `std::exception` HRESULT mapping and stderr messages, collects records locally, and publishes the result through `GetAppPackageInventoryResult`; if building the result throws, it publishes an empty `Failed` inventory with the caught HRESULT. With the snapshot it builds and replaces, from the same result, the normalized family and full names that `FindPackageFamilyName` compares, index-aligned with the snapshot's packages; on failure both are emptied. `GetAppPackagesLoadResult()` and `GetAppPackageInventorySnapshot()` read the published snapshot. Use is single-threaded: readers run after the load returns or its thread is joined, and do not keep references across a reload.
- Add `AppPackageReferenceAnalysis.{h,cpp}` to `FwDiagnose\FwDiagnose.vcxproj` and the two existing test projects. Add no solution project. Tester owns test source and test-project edits.
- Tester independently authors focused tests for package inventory and classification values in `FirewallRulePrintTests`, and schema/status/CLI-finalization tests in `ProfileJsonReportTests`. The test matrix is in [TESTING-PLAN.md](TESTING-PLAN.md). No dedicated-VM real firewall/WFP test runs in this batch; Phase 5 remains a later, separately authorized activity.

### `-enable-shields-up[:profile]` / `-disable-shields-up[:profile]`

Implemented in Review 13 in [JSON-REVIEWS.md](JSON-REVIEWS.md), which has the worked example, the key order, and the decisions. Shared `shields_up_change` result, written from the `ShieldsUpChangeResult` that the `ShieldsUpChange` module builds; the console set lines come from the same result. `data` has no `stores` key:

- `firewallProfiles`: the firewall-profile configuration that `ProcessFirewallPolicy()` prints after the sets, unchanged.
- `change`: `status`, `setting` (`blockAllInboundTraffic`), `friendlyName` (`Shields-Up`), `requestedState`, `targetProfiles`, and per target profile its `setOutcome` (`status`, `operation`, `error`), `observedState` and `observedStateStatus` (`observed`, `unavailable` or `not_collected`).

Distinguish `requestedState`, `setOutcome`, and `observedState`. A failed readback is unknown (`null`), not false. `change.status` is `failed` when no set succeeded, `completed` when every set succeeded and every target was observed, and otherwise `partial`. The result is `failed` when `change` is failed; otherwise it is `completed` only when `change` and every profile record are completed and it has no diagnostics, and otherwise `partial`.

### `-analyze-wfp`

Implemented in Review 12 in [JSON-REVIEWS.md](JSON-REVIEWS.md), which has the worked example. The result command is `analyze_wfp`. It is written from the `WfpAnalysisResult` that `AnalyzeWfp` (`WfpAnalysis.*`) builds from copies of the loaded WFP objects; the console text comes from the same result through `GetWfpAnalysisConsoleLines`. With `-json`, `-analyze-wfp` must be the only report-producing command (plus `-verbose`); any other combination, including `-analyze-wfp` twice, is rejected with `E_INVALIDARG` before the file is created or truncated.

`data` always has:

- `collection`: `status` (`completed`, `partial`, or `failed`) and `diagnostics`. The diagnostics are one `error` per WFP object type whose load failed, in the order callouts, sublayers, providers, filters, then one `warning` per filter that references a callout not in the collected inventory, in filter-ID order.
  - Load errors: `wfp_access_denied` (access denied while opening the WFP engine or creating the enumeration handle), `wfp_callout_driver_names_unavailable` (every callout was collected, but the driver-name rundown failed), or `wfp_object_enumeration_failed`. `operation` is the failing step (`open_wfp_engine`, `create_wfp_enum_handle`, `enumerate_wfp_objects`, or `read_callout_driver_names`), and `subject` is `{ objectType, inventory }`, where `inventory` is `unavailable` (nothing of that type was collected) or `incomplete` (enumeration stopped early, or the driver names are missing).
  - Unresolved references: `referenced_callout_not_found`, or `referenced_callout_not_collected` when the callout inventory is incomplete, so the callout may exist. `operation` is `resolve_callout`, and `subject` has `filterId`, `filterKey`, `filterName`, `calloutKey`, and `enabled`. The console prints the same `** WARNING` line for both. A warning does not change the status.
  - Status: `failed` when no WFP inventory was collected, that is, every object type failed at collection start (opening the engine or creating the enumeration handle), whatever the error; otherwise `partial` when any load failed (so `partial` requires some collected data); otherwise `completed`. Each unavailable or incomplete inventory has its own diagnostic. When the status is not `completed`, the counts and lists describe what was collected and are lower bounds.
  - The result status is `failed` when `collection.status` is `failed`, and otherwise follows the collection status. The firewall-policy access check (`HasFirewallAdminAccess`), made after the WFP objects were read, is reported separately: when it fails, the result is `failed` with a `firewall_admin_access_denied` diagnostic and has no `collection` or `summary`. An exception after the result was registered leaves it `partial`; `data` is built completely and published once, so a result is never `completed` with incomplete data.
- `summary`: `calloutCount`, `thirdPartyCalloutCount`, `sublayerCount`, `thirdPartySublayerCount`, `providerCount`, `thirdPartyProviderCount`, `filterCount`, `disabledFilterCount`, `persistentFilterCount`, `enabledCalloutFilterCount`, `thirdPartyEnabledCalloutFilterCount`, `disabledCalloutFilterCount`, `thirdPartyDisabledCalloutFilterCount`, then the lists the console prints without `-verbose`:
  - `thirdPartyCallouts`: callout entries (below), in console order.
  - `thirdPartySublayers`: `sublayerKey`, `displayName`, `weight`.
  - `thirdPartyProviders`: `providerKey`, `displayName`, `serviceName`.
  - `filters`: every filter, enabled or disabled, that invokes a third-party callout, ordered by filter ID, then filter key: `filterId` (decimal string), `filterKey`, `name`, `layerKey`, `layerName`, `sublayerKey`, `sublayerName` (`null` when no collected sublayer has that key; the console prints an empty string), `calloutKey`, and `enabled`. The console nests the same filters under each callout; `calloutKey` groups them.

With `-verbose`, `data` also has `callouts` (every callout, in console order), `sublayers` (with `description`, `symbolicName`, `toolClassification`, `filterCount`, `disabledFilterCount`, and `persistentFilterCount`), `providers` (with `symbolicName`, `toolClassification`, and the three filter counts), and `filtersWithoutProviderCount`. Without `-verbose` these keys are absent, not empty. The console's verbose "Filters per Callout", "Filter counts per sublayer", and "Filter counts per provider" sections are the counts on these entries; they are not repeated as separate arrays (a consumer can select the nonzero entries and sort by count, as the console does).

Callout entries have `calloutKey`, `calloutId` (integer), `name`, `symbolicName` (`null` when none), `driverName`, `layerKey`, `layerName`, `toolClassification`, `enabledFilterCount`, and `disabledFilterCount`. When the rundown reported no driver name, `driverName` is `null` and the entry has `driverNameResolution` (`status: "unavailable"` and an `info` diagnostic, `wfp_callout_driver_name_unavailable`); the console prints `(hidden)`. `name` is the name as loaded: the loader substitutes `(no name)` for a callout without a name, so the JSON cannot tell the two apart (keeping an empty name in the loader is a follow-up). The console's "callout name" is `symbolicName` when there is one, else `name`.

Representation:

- GUIDs are canonical strings, the same text the console prints. `filterId` is a decimal string (64-bit); `calloutId`, sublayer `weight` (16-bit), and counts are JSON integers.
- `displayName` is the raw string, `""` when empty (the console prints `(no display name)`); `serviceName` is `null` when empty.
- `toolClassification` is `third_party` or `built_in`: the tool's classification, not verified publisher attribution. A callout is built in when its key is in the built-in callout table or has a firewall-plumber name (`IsBuiltInCalloutKey`). It is evaluated per callout, so it is valid for every collected callout even when callout enumeration stopped early; the console uses the same classification. Sublayers and providers are built in when they are in their built-in tables.
- Order: `callouts` and `thirdPartyCallouts` by enabled filter count descending, then key text (the console order); `sublayers` and `thirdPartySublayers` by weight descending, then key; `providers` and `thirdPartyProviders` built-in first, then display name, then key. The tie-breaks make the JSON independent of enumeration order. The console keeps its existing order.

Full WFP filter-condition export would be a separate extension, because it is not currently printed. It also cannot safely serialize the current shallow-copied condition values after their enumeration buffers are freed. Any such extension must create owning, typed condition records while the native data is valid.
### `-?`

A `help` result with usage, command descriptions, modifiers, privilege notes, and interaction notes. Generate console help and JSON help from shared definitions to keep them consistent.

Argument-validation failures use structured diagnostics, including the offending arguments and applicable usage information.

## 4. WFP event schema: `-wfp-events`

Use a discriminated event record:

```json
{
  "type": "classify_drop",
  "timestamp": "2026-10-11T01:30:02.123Z",
  "header": {
    "ipVersion": "ipv4",
    "protocol": { "code": 6, "name": "tcp" },
    "localEndpoint": {
      "address": "192.0.2.10",
      "port": 443,
      "scopeId": null
    },
    "remoteEndpoint": {
      "address": "198.51.100.20",
      "port": 50000,
      "scopeId": null
    }
  },
  "details": {
    "direction": "inbound",
    "filterId": "12345",
    "layerId": 44,
    "isLoopback": false
  },
  "context": {},
  "diagnostics": []
}
```

The shared header additionally supports:

Header flags/presence, reauthorization indication, address family, ICMP type/code, application ID, user SID and resolution, package SID, enterprise ID, policy flags, effective name, and local-interface information.

ICMP type/code must not be mislabeled as TCP/UDP ports. Header presence flags remain authoritative; any displayed value without its flag must be marked as unconfirmed.

Every variant currently handled in `WfpEvents.h` gets its own `details` schema:

| Event type | Additional payload |
|---|---|
| `ike_mm_failure` | Error, failure point, flags, keying module, MM state, SA role, authentication method, certificate hash, MM/filter IDs, principal names/group SIDs, provider context |
| `ike_qm_failure` | Error, failure point, keying module, QM state, SA role/traffic type, QM filter ID, MM SA LUID, provider context |
| `ike_em_failure` | Error, failure point, flags, EM state/authentication, certificate hash, identities/group SIDs, MM ID, SA traffic type |
| `classify_drop` / `classify_allow` | Direction, filter/layer IDs, reauthorization reasons, original/current profiles, loopback; drop-specific virtual-switch fields |
| `ipsec_kernel_drop` | Failure status, direction, SPI, filter/layer IDs |
| `ipsec_dos_drop` | IP version, public/internal host addresses, failure status, direction |
| `capability_drop` / `capability_allow` | Capability code/name, filter ID, loopback |
| `classify_drop_mac` | MAC addresses, direction, media/interface/EtherType, NDIS port, VLAN, LUID, classification and virtual-switch fields |
| `lpm_packet_arrival` | SPI |
| `unknown` | Raw event-type code and explicit unsupported-payload status |

Classify-drop context contains the filter name/description, invoked callout, layer, and sublayer currently printed. Local-interface context contains alias, description, LUID, index, GUID, interface type, and tunnel type where available.

Record context-resolution status and collection time: the inventory is collected earlier, so it is not necessarily current at the moment an event arrives.

## 5. TCP/IP event schema: `-tcpip-events`

Use the same event envelope, with ETW provider identity, event ID/version, source timestamp, and a typed payload.

| Currently subscribed event | Fields |
|---|---|
| Transport drop, ID 1214 | Protocol, address family, inbound direction, local/remote endpoints, discard reason |
| Network drop, ID 1215 | Protocol, address family, direction, source/destination addresses, discard reason, interface index |
| Framing drop, ID 1478 | Address family, direction, interface, discard reason |

Reason codes retain both numeric values and symbolic names, with a reason domain distinguishing transport, network, and framing.

The callback also has cases for IDs 1025, 1055-1058, and 1063, but the session does not subscribe to them, so they are never received. Define their payload (SYN attacks, reassembly violations, connection-rate backlog/violations/depth, and land-attack drops), but do not broaden the subscription as part of JSON support.

Preserve existing noise filtering in both outputs. Capture metadata should describe those exclusions so consumers do not mistake the file for all TCP/IP drops. Missing or malformed ETW properties become diagnostics, not strings such as `"<etw-field-not-set>"`.

## 6. Standard JSON and JSON Lines lifecycle

For `-json`, live events are spooled to disk, then assembled into the normal indented report on graceful shutdown. This bounds memory use. Interrupted or failed finalization must be reported explicitly, with recoverable spool data retained.

For `-jsonl`, each line is a complete record:

```jsonl
{"schemaVersion":"1.0","runId":"a-guid","sequence":1,"kind":"capture_started","command":"wfp_events","data":{}}
{"schemaVersion":"1.0","runId":"a-guid","sequence":2,"kind":"event","command":"wfp_events","data":{"type":"classify_drop"}}
{"schemaVersion":"1.0","runId":"a-guid","sequence":3,"kind":"capture_finished","command":"wfp_events","data":{"status":"interrupted"}}
```

Include start, event, diagnostic, and finish records. Complete flushed lines survive abrupt termination; a missing finish record indicates an incomplete capture. Sequence numbers describe recording order, not guaranteed chronological source-event order.

Open the requested destination before executing operations. File failures must be explicit.

## 7. Implementation sequence

1. Define the contracts: formal JSON Schema Draft 2020-12 definitions (in [`schemas\`](schemas); batch 4a covers the envelope and three commands), representative fixtures, shared types, and a command/output/verbosity coverage matrix that also maps each in-scope CLI option to end-to-end VM scenarios.
2. Add reporting infrastructure: option parsing, UTF-16-to-UTF-8 serialization, structured diagnostics, lifecycle management, and a JSON library suitable for the native build.
3. Implement finite read-only reports: packages, package-rule classification, profile configuration, rule analysis, inbound analysis, and WFP summaries.
4. Implement mutation reporting: cleanup decisions and Shields Up outcomes.
5. Implement live captures: owned event records, thread-safe recording, disk spooling, JSON Lines, graceful stop, and explicit callback/write failures.
6. Close coverage gaps: early returns, loader failures, cleanup prompts, warnings, unsupported values, and live-capture termination paths; update command help and documentation. For the package batch, update `PrintUsage()`, JSON command recognition/validation, and `COMMAND-LINE.md` together.

Keep collection/analysis, structured reporting, and console rendering separate. Extend the existing collection and analysis paths to pass their already-retrieved values and failures to both renderers; JSON writers must not query WMI/COM, enumerate again, or independently repeat classification. For each output section, produce one semantic record and apply the same verbosity decision to both renderers. Avoid broad reformatting or unrelated changes to analysis behavior.

## 8. Acceptance criteria

The implementation should demonstrate:

- Every in-scope command works with `-json`; live event commands additionally support `-jsonl`. Callout removal and restore signaling are excluded and their existing behavior is unchanged.
- Both verbosity levels preserve console behavior and equivalent file detail.
- Console and JSON never report different or contrary data; the JSON may add detail ([Console and JSON agreement](#console-and-json-agreement)).
- Output order a user sees does not depend on rule enumeration order.
- The package commands have one JSON result per requested command, reject unsupported report-command combinations before file creation or data collection, distinguish complete-empty from failed/partial inventory, and always finalize JSON after their early-exit path.
- Package inventory and rule-reference categories/counts agree between console and JSON, including the intentional deterministic-order change; callout removal and restore signaling remain unchanged.
- `-analyze-wfp` writes one `analyze_wfp` result whose counts, third-party lists, per-callout filters, driver names, and unresolved references agree with the console of the same run; the console is unchanged apart from the documented combined-run order, the `-?` lines, and the Q6 classification after a failed callout enumeration; the result is `failed` when no WFP inventory was collected (for any reason) and `partial` when some WFP inventory was collected but a load failed, never a completed empty inventory.
- Files parse with PowerShell `ConvertFrom-Json` and `Test-Json`, and validate against the schemas.
- Unicode, escaping, unknown enums, absent fields, and 64-bit values round-trip correctly.
- Counts, duplicate membership, top-3/top-10 rankings, and inbound classifications retain their current meaning.
- Access denial and partial enumeration never appear as successful empty inventories.
- Mutation reports distinguish cleanup and Shields Up decisions, attempts, successes, and failures.
- Ctrl-C and live event-capture termination paths finalize reports where possible.
- Live captures stay bounded in memory and never silently discard records.
- Every implementation review records whether existing logic was reused, whether new code duplicates existing behavior, whether responsibilities are encapsulated at the right boundary, and whether stateless logic should be a free function.

This document is a plan, not an implementation of the feature. The design uses shared typed schemas, command-specific detail projections, matching verbosity, and separate standard-JSON versus streaming lifecycles. Callout removal and restore signaling are not JSON goals and must not be changed by this work.

## 9. Worked output reviews

The worked examples for Reviews 1-11 (console output, JSON, and the decisions each review settled) are in [JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md), and for Reviews 12, 13 and 14a in [JSON-REVIEWS.md](JSON-REVIEWS.md), which also indexes the archived ones. References to "Review N" in this plan point there.
