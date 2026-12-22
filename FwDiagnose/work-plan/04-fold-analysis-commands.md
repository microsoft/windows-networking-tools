# 04: fold -analyze-inbound-rules and -analyze-app-package-rules into -analyze-rules (manual-test issues 7, 8, 9)

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools` (paths are relative to its root), branch `khorton/FirewallRuleAnalysis`, folder `FwDiagnose\`.
Markers: **[F]** fact read from source or real-run output, **[I]** inference, **[R]** recommendation.
Line numbers are approximate (±10); search for the named function.

Issues (the user's list in [RESUME.md](../RESUME.md#the-users-manual-test-issues-verbatim)):

- **7.** `-analyze-rules`: add a "Summary of user analysis of firewall rules", like the application and app-package summaries, with the same "- Targeting ..." counts as `-analyze-inbound-rules`, including "- Targeting an individual user".
- **8.** Fold the unique information from `-analyze-inbound-rules` into `-analyze-rules`, so one command produces it.
- **9.** Fold `-analyze-app-package-rules` into the app-package analysis of `-analyze-rules`, and remove the separate command.

## Cross-workstream notes

- Lands after item 12 ([01](01-item12-command-line.md)), issues 1, 4, 6, 11 and 2 ([02](02-console-json-fixes.md)) and issues 5 and 3 ([03](03-clean-rules.md)). Section 9 has the reasons.
- Issue 6 is already done in 02: `PrintInboundEquivalenceNote()` exists and the note prints once per run. This workstream keeps that behavior; Q5 only decides where the note goes once `ProcessInboundRules` is gone.
- After 01 the option parsing is in `CommandLine.cpp` (`ParseCommandLine`), not `RunFwDiagnose`. The FwDiagnose.cpp parse line numbers in section 4 refer to the code before 01; apply those edits to `CommandLine.cpp`.
- `filterRankings` in `clean_rules` stores follows 02 question 2a (recommended: dropped). The order below assumes that answer.
- 03 adds steps to the per-store order; they are marked in 3.1.

---

## 0. Decisions for the user (open questions, with recommendations)

| # | Question | Recommended answer |
|---|----------|--------------------|
| Q1 | Does the new "Summary of user analysis" count **all rules in the store** (every direction and action), or only inbound Allow rules? | **[R] All rules.** It sits beside the application and app-package summaries, which count every rule in the store. An inbound-only version would just repeat the per-group target lines of the inbound section (Q2), which is printed too. |
| Q2 | Where does the inbound per-profile classification go in each store section? | **[R] Last in the store section, after the duplicate summary, under a new heading `  * Summary of inbound analysis of firewall rules:`.** Under `-clean-rules` this point is after every deletion, so rules deleted in this run are excluded and counted. That keeps today's `-clean-rules -analyze-inbound-rules` behaviour. |
| Q3 | Where does the user summary go? | **[R] Directly after the app-package summary, before the SID-owner summary.** Under `-clean-rules` that is before `DeleteMissingAppRules`, so the summary counts every loaded rule, on the same basis as the application and app-package summaries. |
| Q4 | Old flags `-analyze-inbound-rules` and `-analyze-app-package-rules`: remove, or keep as deprecated aliases? | **[R] Remove them as commands, but keep recognizing the two strings.** Each prints `-analyze-inbound-rules has been removed: its analysis is now part of -analyze-rules.` (and the same for the other flag), prints the usage, and returns `ERROR_BAD_ARGUMENTS`. With `-json`, `ParseJsonCommand` no longer knows the flags. Item 12 makes such a run write no JSON file; until item 12 lands, today's unrecognized-argument behaviour applies. Precedence (section 4): `-?` first, then the removed flags, before every other check, so `-json r.json -analyze-inbound-rules` and `-list-app-packages -analyze-app-package-rules` also get the specific message and exit code 160 (Q11). Reasons: `-json` is unreleased; aliases would need alias handling in `ParseJsonCommand`, tests, and a later removal; and a specific message tells script owners what to run instead. Alternative, if the user wants it: treat each as an alias that prints the notice to stderr and sets `g_analyzeRules`. In JSON the run then records `analyze_rules`. |
| Q5 | Where does the inbound "Note that if a Private or Domain rule is equivalent…" banner go? (Issue 6, done in 02, already prints it once per run; keep that.) | **[R] Once per run, inside the first store's inbound section whose total is greater than 0.** `ProcessFirewallRules` keeps a `bool` across stores and prints `PrintInboundEquivalenceNote()` (from issue 6) there. |
| Q6 | Does `-clean-rules` print the new user summary and the inbound section? | **[R] Yes, for each store it modifies.** It uses the same `ProcessFirewallRules`. Read-only stores (GP, RSOP, WSH static and configurable, MDM) are skipped by `-clean-rules` [F], so they get neither section there. Use `-analyze-rules` to see them. |
| Q7 | Under `-verbose`, should the inbound per-rule lists (rule contents and matched Public rules) be printed, given that `-analyze-rules -verbose` is already about 90 KB? | **[R] Yes, as `-analyze-inbound-rules -verbose` does today.** No new switch. |
| Q8 | Does the user analysis add JSON lists of rules under verbose? | **[R] No. Counts only** (`userAnalysis`). The verbose inbound lists already carry `targetsLocalUser` per rule. |
| Q9 | Keep `excludedDeletedRuleCount` in `inboundRuleAnalysis`? | **[R] Keep it.** It is always 0 for `analyze_rules` and meaningful for `clean_rules`. |
| Q10 | `-list-app-packages`: does it stay? | **[R] Yes, unchanged.** It is the installed-package inventory, not a rule analysis. After this change it is the only command that writes the inventory (`appPackageInventory` disappears with `analyze_app_package_rules`). |
| Q11 | `-?` together with a removed flag (for example `-analyze-inbound-rules -?`): usage or the removed-flag message? | **[R] Usage and exit 0**, because `-?` wins wherever it appears (item 12). The removed-flag check comes next, ahead of everything else (section 4). |

---

## 1. Inventory: `-analyze-inbound-rules` vs `-analyze-rules` [F]

### 1.1 Code paths

- `-analyze-inbound-rules`:
  - Flag parsed at FwDiagnose.cpp:`RunFwDiagnose` about lines 385–400 and stored in `g_analyzeInboundRules`, which `AnalyzeInboundRulesEnabled()` (about line 86) returns.
  - Run at about line 740: `ProcessInboundRules()`. This happens after `ProcessFirewallRules` when both are requested.
  - FirewallRules.cpp:`ProcessInboundRules` about lines 1432–1520. For each store:
    1. Banner `Analyzing rules allowing Inbound connectivity in the %hs Firewall Policy Store`.
    2. On load failure: `PrintStoreLoadFailure` and `WriteInboundStoreUnavailableJson`.
    3. Otherwise: `AnalyzeInboundProfiles(policy.normalizedRules)`, then `PrintInboundProfileAnalysis`, then `WriteInboundProfileAnalysisJson`, then `ReportRuleTextResolutionFailures(policy, cmd, PropertyFailureScope::PackageIdAndLocalUserOwner)` (about line 1505).
    4. Exceptions call `WriteStoreInterruptedJson(..., JsonCommand::AnalyzeInboundRules, step, ...)`. The steps are `analyze_inbound_profiles`, `print_inbound_analysis`, `write_inbound_analysis` and `report_rule_text_failures`.
  - It runs for every store, including read-only ones and empty ones (which print "Total…: 0"). A not-present store is written as `not_present` with zero counts.
- Module: InboundProfileAnalysis.h/.cpp.
  - `IsInboundAllowRule` (about line 238): Direction IN and Action ALLOW or ALLOW_BYPASS.
  - `GetInboundProfileCategory` (about line 255).
  - `GetInboundRuleTarget` (about line 279): Service first, then System, then Application (includes package rules), then NoApplicationOrService. It is cheap and has no lookups.
  - `AnalyzeInboundProfiles` (about lines 314–410) skips rules with `is_rule_deleted` and counts them in `excludedDeletedRuleCount`. Equivalence is `RuleDetailsComparison` of each Private-only/Domain candidate against every Public rule with the same target, using `GetComparisonPolicy`. `GetRuleContentFields` is computed for **every** inbound rule (about line 333), even in summary mode.
  - `PrintInboundProfileAnalysis` (about line 417) and `PrintInboundRuleGroup` (about line 162).
- "Targeting an individual user" is `NormalizedFirewallRule::RuleTargetsLocalUser()` (NormalizedFirewallRule.cpp about line 1381). It means **`wszLocalUserAuthorizationList` is non-empty**. This is **not** the `wszLocalUserOwner` SID that `-analyze-rules`' SID-owner summary checks. The docs and the console wording must keep the two apart.

### 1.2 What each command prints, per store

| Information | `-analyze-inbound-rules` | `-analyze-rules` today | Status |
|---|---|---|---|
| Store banner and load failure | yes (own banner) | yes | overlap; drop the inbound banner |
| Rule status summary | no | `* Summary of status analysis…` | analyze only |
| Application exe counts and missing files | no | `* Summary of application analysis…` | analyze only |
| Package ID / family name counts and missing packages | no | `* Summary of app-package analysis…` | analyze only |
| LocalUserOwner SID: unresolved, missing profile, not checked | no (a per-rule `localUserOwnerSid` and `userResolution` in verbose JSON) | `* Summary of SID owner analysis…` (only with `-verbose` or findings) | analyze; inbound verbose JSON adds per-rule detail |
| Filter rankings | no | `* Top 3 rule names by WFP filter…` | analyze only (issue 2 removes them from clean) |
| Duplicates | no | `* Summary of duplicate analysis…` | analyze only |
| **Total inbound Allow rules; excluded deleted count** | yes | no | **unique** |
| **Per-profile groups: Private only, Domain (not Public), Public (any), Equivalent to Public, and Local-Subnet-only equivalents** | yes | no | **unique** |
| **Per group: enabled, disabled, allow, allow-bypass counts** | yes | no | **unique** |
| **Per group: Targeting applications / System / NT Service / neither / an individual user** | yes | no | **unique** (issue 7 asks for these) |
| **Verbose: per-target rule lists with `FormatRuleContents`, action, state, matched Public rules** | yes | no | **unique** |
| Rule-text resolution failures | console and JSON (scope PackageIdAndLocalUserOwner) | console and JSON (scope PackageId) | overlap; scopes differ (see 5.4) |

### 1.3 Real-run figures (x64\Debug\review-batchc\g5\analyze-inbound-rules.head.txt and g5j)

| Store | Inbound | Private only | Domain | Public | Equivalent | Public: individual user |
|---|---|---|---|---|---|---|
| Local | 489 | 4 | 191 | 277 | 17 | 2 |
| Application Isolation | 393 | 0 | 0 | 393 | 0 | 393 (all 393 target an application) |
| WSH Static | 24 | | | | | |
| WSH Configurable | 1 | | | | | |
| GP, RSOP | 0 | | | | | |

Under `-analyze-rules`, the Local store has 1132 rules, 493 with an application exe, and 638 with a package family name.

---

## 2. Inventory: `-analyze-app-package-rules` vs `-analyze-rules` packageAnalysis [F]

- Flag: FwDiagnose.cpp about lines 657–676. It is an early-exit branch: `LoadAllAppPackages(); LoadFirewallRules(); AnalyzeFirewallRulesReferencingAppPackages(); return`. It ignores other commands and unrecognized arguments.
- FirewallRules.cpp:`AnalyzeFirewallRulesReferencingAppPackages` about lines 805–880:
  - Writes `WriteAppPackageInventoryJson(GetAppPackageInventorySnapshot(), AnalyzeAppPackageRules)` to `data.appPackageInventory`. This is the same inventory `-list-app-packages` writes to `data.inventory`.
  - For each store, `GetAppPackageReferenceAnalysis` (AppPackageReferenceAnalysis.cpp about line 230) sorts rules into three exclusive categories, in this precedence:
    1. `package_family_name`: `PackageFamilyName()` is non-empty.
    2. `package_id_without_family_name`.
    3. `package_like_name`: the rule name, resolved or raw, starts with '@'.
  - It does not need the installed-package inventory, and it does not exclude deleted rules.
  - Console (wprintf): stores with zero matches are skipped. Otherwise it prints `\n\n` and three lines `*** Firewall Rules in <Store> Store <desc> [N rules] ***`. Verbose adds `  RuleId: <id>` per rule.
- Real run: Local 638/0/0; Application Isolation 2640/0/0.

| Information | `-analyze-app-package-rules` | `-analyze-rules` packageAnalysis | Status |
|---|---|---|---|
| Rules with a package family name | `package_family_name` count | `count of rules with a package family name` (`packageFamilyNameRuleCount`) | **overlap**: the same predicate `PackageFamilyName()`. Real run: 638 = 638. |
| Rules with a package ID | only those without a family name | `count of rules with a package ID` (all of them) | partial overlap |
| **Package ID and no family name** | yes | no | **unique** |
| **No package ID or family name but a '@' package-like name** | yes | no | **unique** |
| **Verbose rule IDs per category** | yes | verbose lists only the *missing*-package rules | **unique** |
| Missing (not installed) package ID or family name | no | yes | analyze only |
| `app_container_sid_not_derived` diagnostics | no | yes (issue 11 removes them) | analyze only |
| Installed-package inventory (`appPackageInventory`) | yes | no | duplicates `-list-app-packages`; **drop** |

---

## 3. Target design: one `-analyze-rules`

### 3.1 Per-store section order (console and JSON) [R]

`ProcessFirewallRules` (FirewallRules.cpp about lines 1211–1429), per store. **NEW** marks a new step.

1. Banner `Analyzing the <Store> Firewall Policy Store` (unchanged).
2. Load failure, or `  * No Rules in this store` (unchanged; no new sections for these stores).
   - Then, from issue 5 ([03](03-clean-rules.md)): the read-only store note, `-analyze-rules` only.
3. `SortRulesByName`.
4. `CheckForRulesWithErrorStatus`: `  * Summary of status analysis of firewall rules:`.
5. `ReportRuleTextResolutionFailures(PackageId)`.
6. `CheckForMissingAppRules`: `  * Summary of application analysis of firewall rules:`.
7. `CheckForMissingAppPackage`: `  * Summary of app-package analysis of firewall rules:` plus **NEW** two package-reference lines (3.3). If 03 question 3Q3 is yes, issue 3's package-family-name-shape sub-line is already in this summary; the two new lines follow it.
8. **NEW** `CheckRuleTargets`: `  * Summary of user analysis of firewall rules:` (3.2).
9. Clean only: `DeleteMissingAppRules`, then issue 3's `DeleteMissingPackageRules` ([03](03-clean-rules.md)).
10. `CheckUnresolvedUserAccountRules`: `  * Summary of SID owner analysis…` (unchanged, conditional).
11. Clean only: `WritePropertyFailuresJson(DeletedRuleLocalUserOwner)` and `DeleteUnresolvedUserAccountRules`.
12. `RankRulesByFilterCounts`. Issue 2 makes this analyze-only (contingent on 02 question 2a; recommended).
13. `CheckForDuplicateRules`, preceded by a blank line (issue 4); clean only: `DeleteDuplicateRules` and `WriteCleanupJson`, then, if 03 question 5Q2 is yes, the "After cleanup … remaining" line.
14. **NEW** `CheckInboundProfiles`: `  * Summary of inbound analysis of firewall rules:` (3.4). It always runs after every deletion.

Each new step gets its own `step` name for `WriteStoreInterruptedJson`: `check_rule_targets` and `check_inbound_profiles`. Add both to whatever schema enum or description lists the steps; search `check_duplicates` in schemas\ and JSON-OUTPUT.md.

### 3.2 NEW "Summary of user analysis" (issue 7)

- Scope (Q1): every rule in the store. In `-clean-rules` it is computed before any deletion, so `is_rule_deleted` is false for all rules at this point.
- The target lines use `GetInboundRuleTarget` precedence and are exclusive, so they sum to the rule count. "Targeting an individual user" overlaps with them, which is why it is printed last.
- Wording reuses the inbound lines exactly (`PrintInboundRuleGroup`), so the two sections read the same.
- Console layout:

```
  * Summary of user analysis of firewall rules:
   - count of rules: <ruleCount>
   - Targeting specific applications: <n>
   - Targeting System (drivers): <n>
   - Targeting an NT Service: <n>
   - Targeting neither an application nor an NT Service: <n>
   - Targeting an individual user: <n>
```

- All lines are always printed, including zeros, because this summary is the user's requested inventory. This differs from the inbound group, which hides "neither" and "individual user" when they are 0. [R]
- Verbose adds nothing (Q8).
- Note for the docs: "Targeting an individual user" counts rules with a **Local user authorization list** (`LocalUserAuthorizedList`). Rules with a **LocalUserOwner** SID are counted in the SID owner summary.

### 3.3 Package-reference lines in the app-package summary (issue 9)

- Append to the output of `PrintPackageAnalysis`, or print right after it from `CheckForMissingAppPackage`:

```
   - count of rules with a package ID and no package family name: <n>
   - count of rules with no package ID or package family name but a package-like name: <n>
```

- The family-name **count** is not printed again; it equals `count of rules with a package family name`. Its **verbose rule-ID list is kept**, because today only `-analyze-app-package-rules -verbose` prints it (section 2: the `-analyze-rules` verbose list covers only missing-package rules). Under `-verbose`, print one line per rule with a package family name (installed or not), in the format below, directly under the existing `count of rules with a package family name` line, with no extra count line. The JSON already keeps the `package_family_name` category's `ruleIds` under verbose (5.1), so console and JSON agree.
- These two lines are printed even when the installed-package load failed, because they do not need the inventory. Today the failure path prints "Skipping the app-package analysis…" and returns; print the two lines after that message. [R]
- Verbose: under each of the two lines, one line per rule, `     <rule name> (RuleId: <id>)`, in `IsOrderedByNameThenId` order. Use the same escaping helper the other verbose rule lines use, for example `PrintApplicationAnalysis`'s verbose list. Copy its format exactly.

### 3.4 Inbound section (issue 8)

- The body is today's `PrintInboundProfileAnalysis` text with three changes:
  - The first line `\nAnalysis of Firewall rules allowing inbound connectivity\n` becomes `\n  * Summary of inbound analysis of firewall rules:\n`.
  - The 7-line "Note that if a Private or Domain rule is equivalent…" block is no longer part of this text (issue 6 moved it to `PrintInboundEquivalenceNote()`); the caller prints it once per run (Q5).
  - Nothing else changes: same lines, same indentation, same verbose lists. This keeps the `FirewallRulePrintTests` console expectations close to today's.
- Scope: inbound Allow and Allow-bypass rules only, as today. Other directions are not classified by profile. The user summary (3.2) covers all rules. [R]
- Under `-clean-rules`, the optional `  Not analyzed because they were deleted earlier in this run: N` line appears when rules were deleted (unchanged logic).

### 3.5 Worked example: Local store, `-analyze-rules` (no `-verbose`)

`<a>`…`<e>` and `<u>` are not known from the existing runs; the implementer fills them in from a head run. The inbound numbers are real (g5).

```
**************************************************************************************
                      Analyzing the Local Firewall Policy Store
**************************************************************************************
  * Summary of status analysis of firewall rules:
   - count of rules with no errors: 1132 (out of a total of 1132 rules)
  * Summary of application analysis of firewall rules:
   - count of rules with an application exe: 493
   - count of rules with an application exe referencing non-existing file: 47
  * Summary of app-package analysis of firewall rules:
   - count of rules with a package ID: 0
   - count of rules with a package ID referencing a non-existing package: 0
   - count of rules with a package family name: 638
   - count of rules with a package family name referencing a non-existing package: 3
   - count of rules with a package ID and no package family name: 0
   - count of rules with no package ID or package family name but a package-like name: 0
  * Summary of user analysis of firewall rules:
   - count of rules: 1132
   - Targeting specific applications: <a>
   - Targeting System (drivers): <b>
   - Targeting an NT Service: <c>
   - Targeting neither an application nor an NT Service: <d>
   - Targeting an individual user: <u>

  * Top 3 rule names by WFP filter count:
    [396 filters] 'microsoft edge (mdns-in)'  [33 rules match this name]
    ...

  * Top 3 rule names by WFP filter-condition count:
    ...

  * Summary of duplicate analysis of firewall rules:      <- only when there are duplicates; blank line before it (issue 4)

  * Summary of inbound analysis of firewall rules:
Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public
- Equivalent means the rules match on every setting except rule ID, name, description, schema version,
  profiles, and enabled state; text settings are compared without regard to case, and only rules with the
  same target (application, System, NT Service, or neither) are compared
- Either rule may be disabled, so an equivalent rule is not necessarily allowed on the Public profile
- When considering equivalency, Private profile comparisons also ignore the Local Subnet address keyword
  (the security profile is not significantly different on-network or routed with > 1 hops in today's deployments)

Total Firewall rules allowing inbound connectivity: 489
  Private profile only: 4
  Domain profile (exclusive of the Public profile): 191
  Public profiles (in combination with any other profile): 277
  Equivalent to Public (Private or Domain rules that match a Public rule): 17

Private profile only inbound allow rules: 4
  Enabled rule count: 4
  Disabled rule count: 0
  Allow rule count: 4
   - Targeting specific applications: 2
   - Targeting System (drivers): 2
   - Targeting an NT Service: 0

Domain profile (exclusive of the Public profile) inbound allow rules: 191
  ... (unchanged from today)

Public profiles (in combination with any other profile) inbound allow rules: 277
  Enabled rule count: 165
  Disabled rule count: 112
  Allow rule count: 277
   - Targeting specific applications: 144
   - Targeting System (drivers): 62
   - Targeting an NT Service: 70
   - Targeting neither an application nor an NT Service: 1
   - Targeting an individual user: 2

Equivalent to Public (Private or Domain rules that match a Public rule) inbound allow rules: 17
  ... (unchanged from today)
```

In later stores (Application Isolation, WSH…), the Note block is omitted. A store with 0 inbound rules prints only the heading and `Total Firewall rules allowing inbound connectivity: 0`.

After 03: if 3Q3 is yes, the app-package summary also has issue 3's renamed count line and shape sub-line; the Local store is writable, so it gets no issue 5 note.

### 3.6 Performance [I]

- User summary: one pass with `GetInboundRuleTarget` and `RuleTargetsLocalUser`. These are flag and string-emptiness checks with no lookups, so the cost is negligible.
- Inbound section: the equivalence step is O(candidates × Public rules with the same target). Local: 195 candidates against at most 277 Public rules, about 54k comparisons. Application Isolation: 0 candidates. This was already paid by anyone running `-analyze-inbound-rules`, and is milliseconds to low seconds.
- `GetRuleContentFields` runs for every inbound rule even without verbose (InboundProfileAnalysis.cpp about line 333).
  - Optional optimization: add an `AnalysisOutput` parameter to `AnalyzeInboundProfiles` and compute `contents` only for Verbose. In summary mode, `contents` is used only by the verbose print and JSON lists [I: verify that `PrintInboundRuleGroup` summary mode and the JSON writer without verbose never read `entry.contents`].
  - Do this only if a timing of a head run shows a measurable difference. Otherwise skip it.
- Package-reference step: one pass, no lookups.
- No new system calls. `-analyze-rules` already loads app packages [I: verify `LoadAllAppPackages` is in the `load_configuration` step for analyze].

---

## 4. Fate of the flags [R]

- Remove the `-analyze-inbound-rules` command:
  - In FwDiagnose.cpp, delete `g_analyzeInboundRules`, `AnalyzeInboundRulesEnabled()` (about line 86), the parse block (about lines 385–400) and the `ProcessInboundRules()` call (about line 740).
  - In FirewallRules.cpp, delete `ProcessInboundRules` (about lines 1432–1520) and its declaration.
- Remove the `-analyze-app-package-rules` command:
  - In FwDiagnose.cpp, delete the early-exit block (about lines 657–676).
  - In FirewallRules.cpp, delete `AnalyzeFirewallRulesReferencingAppPackages` (about lines 805–880) and its declaration.
- Q4: in `ParseCommandLine` (`CommandLine.cpp`, after 01), add a check that recognizes either removed flag (case-insensitive `_wcsicmp`) in any position `argv[1..]`, including the token after `-json`. **Precedence:** it runs as step 0b, right after the `-?` check (01 step 0) and **before** the `-json` token loop and `ValidateProfileJsonArguments` (steps 1-2), `-signal-restore-callouts` (step 5), the package-command takeover (steps 9-10) and the unrecognized-argument check (step 11). Otherwise `-json r.json -analyze-inbound-rules` would get the generic `-json` message from `JsonReport::Open` (`ParseJsonCommand` no longer knows the flag), and `-list-app-packages -analyze-app-package-rules` would run the takeover and ignore the flag. It prints `<flag> has been removed: its analysis is now part of -analyze-rules.\n`, then `PrintUsage()`, and returns `ERROR_BAD_ARGUMENTS`. Put the two strings in one small `constexpr` table, and return the case as a new `CommandLineRejection::RemovedCommand` value (with the matched flag) so the message is printed by `GetWmainExitCode` like the other rejections; the exit code is `ERROR_BAD_ARGUMENTS` (160) and no file is created. Remove `analyzeInboundRules` and `analyzeAppPackageRules` from `CommandLineOptions`, and update 01's `TestCommandLineParsing` cases that use the two flags.
- `PrintUsage` (about lines 164–225):
  - Delete the `-analyze-inbound-rules` (about line 191) and `-analyze-app-package-rules` (about line 204) entries.
  - Extend the `-analyze-rules` text to mention the user, app-package-reference and inbound summaries.
  - Fix the `-json` "Supports …" list (about lines 222–223).
- `-list-app-packages` stays unchanged (Q10).

---

## 5. JSON changes

### 5.1 New and moved store sections in `analyze_rules` and `clean_rules`

All three go into the existing store record. Write them with `SectionWriter … WriteTo(command, policy.store_type, L"<key>")`, the pattern of `WriteDuplicateAnalysisJson` (ProfileJsonReportRules.cpp about lines 644–680). They do **not** use `NewJsonStoreRecord` + `AppendStore`, because the store record already exists from `WriteFirewallRuleStatusJson`.

1. **`packageReferenceAnalysis`** (moved from `analyze_app_package_rules`):
   - Shape `{ "status", "categories": [ { "category", "count", "ruleIds"(verbose only) } ×3 ] }`. All three categories are kept, family name included, so the shape stays identical to today's apart from the added `status`. That makes it a SectionWriter section like the others, so the completed-rollup rule applies.
   - Rewrite `WriteAppPackageReferenceStoreJson` (ProfileJsonReportAppPackages.cpp about lines 80–147) as `WritePackageReferenceAnalysisJson(policy, const AppPackageReferenceAnalysisResult&, command)`. Delete the not-present and load-failure branches, because the store record handles those.
   - Key order: already present in `c_storeOrder` after `packageAnalysis` (ProfileJsonReportCore.cpp about line 57) [F]. Verify the `c_jsonObjectKinds` entries for the categories object and the category entry still map, and add a `status` entry if the kind's key list needs it.
2. **`userAnalysis`** (NEW): `{ "status", "ruleCount", "applicationRuleCount", "systemRuleCount", "serviceRuleCount", "noApplicationOrServiceRuleCount", "localUserRuleCount" }`. The field names reuse the inbound group names [F, ProfileJsonReportRules.cpp about lines 820–833].
   - Add `L"userAnalysis"` to `c_storeOrder` between `packageReferenceAnalysis` and `userOwnerAnalysis`.
   - Add a `c_jsonObjectKinds` entry with its own key-order array: status, ruleCount, then the five counts in the order above.
3. **`inboundRuleAnalysis`** (moved from `analyze_inbound_rules`): exactly today's section. That is status, `comparisonPolicy`, `totalRuleCount`, `excludedDeletedRuleCount` and `groups[]` (with `ruleLists` only in verbose).
   - Rewrite `WriteInboundProfileAnalysisJson` (ProfileJsonReportRules.cpp about lines 703–877). Keep the `section` building. Replace the last block (`NewJsonStoreRecord`, `SetJsonStatus(...NotPresent...)`, `diagnostics`, `RollUpJsonStoreStatus`, `AppendStore`) with `section.WriteTo(command, policy.store_type, L"inboundRuleAnalysis")`. Check that `WriteTo` rolls up the store status, as the other sections do.
   - Delete `WriteInboundStoreUnavailableJson` (about lines 683–700) and its declaration in ProfileJsonReport.h.
   - Key order: `inboundRuleAnalysis` is already in `c_storeOrder` after `duplicateAnalysis` [F]. The inbound kinds are already in `c_jsonObjectKinds`.
- `clean_rules` stores have no `filterRankings` if 02 question 2a is answered as recommended; the three new sections are unaffected.
- Stores that print "No Rules in this store", fail to load, are not present, or are skipped by clean get **none** of the three sections. This matches the existing sections. It differs from `analyze_inbound_rules`, which wrote zero-count sections for empty and not-present stores. Call this out in JSON-OUTPUT.md.
- `propertyFailures` and `ruleTextResolutionFailures` keep the `analyze_rules` scope `PackageId`. Operational owner-lookup failures keep their place in `userOwnerAnalysis` (not checked), and the verbose inbound entries keep `userResolution`. Delete `PropertyFailureScope::PackageIdAndLocalUserOwner` (NormalizedFirewallRule.h about line 483) and its branch in `GetPropertyFailures` (NormalizedFirewallRule.cpp about lines 2650–2675). Clean up the comment of `DerivedProperty`/scope.

### 5.2 Removed commands

- `JsonCommand` (ProfileJsonReport.h about line 30): delete `AnalyzeInboundRules` and `AnalyzeAppPackageRules`.
- `c_jsonCommands` (ProfileJsonReportInternal.h about lines 211–256): delete the two rows. The `static_assert` still uses `ShieldsUpChange` as the last value.
- Change `c_packageCommandExclusive` (about line 207) to `"-list-app-packages JSON cannot be combined with another report command."`, and update the test that checks the message text, if any.
- `JsonResultCollectedData` (about line 1388): delete `case JsonCommand::AnalyzeAppPackageRules`.
- `inventoryKey`: only `list_app_packages` uses it now. Keep the field, or simplify `WriteAppPackageInventoryJson` to write `inventory` (the comment in ProfileJsonReport.h about line 112 changes).
- `ParseJsonCommand` and the `JsonReport::Open` "supported commands" error text (ProfileJsonReportCore.cpp about line 558): remove both flags.
- `c_dataOrder`: delete `appPackageInventory`. In `c_jsonObjectKinds`, delete the `{appPackageInventory}` kind, but keep the inventory object kind, because `list_app_packages` `inventory` uses it.
- Write sites to delete: FirewallRules.cpp about lines 807–843 and 1443–1505 (with the functions in section 4).

### 5.3 Schemas (FwDiagnose\schemas)

- **Delete** `analyze-inbound-rules.schema.json` (607 lines) and `analyze-app-package-rules.schema.json` (504 lines), after moving these `$defs`:
  - From inbound to analyze-rules.schema.json: `inboundRuleAnalysis` (about line 144), the groups, `inboundRule`, `ruleContents` (about line 459), `matchedPublicRule`, and the verbose/summary conditionals that require or forbid `ruleLists`.
  - From app-package to **list-app-packages.schema.json**: `inventory` (about line 79) and `package`, because list-app-packages.schema.json line 50 `$ref`s `analyze-app-package-rules.schema.json#/$defs/inventory` [F]. Change that `$ref` to `#/$defs/inventory`.
  - From app-package to analyze-rules.schema.json: `packageReferenceAnalysis` (about line 351), the categories, and the verbose/summary conditionals that require or forbid `ruleIds`. Add `status`.
- analyze-rules.schema.json `ruleStoreBase` (about lines 39–265):
  - Add properties `packageReferenceAnalysis`, `userAnalysis` and `inboundRuleAnalysis`.
  - In the "A completed store has no partial or failed section" `allOf` clause (about line 180), add the three with `status not in [partial, failed]`.
  - In `$defs/verbose` and `$defs/summary` (about lines 1391–1586), add the `ruleLists` and `ruleIds` require/forbid rules. clean-rules.schema.json reuses these and `ruleStoreBase` via `$ref` [F lines 35, 633, 636], so no clean edit is needed beyond checking.
  - Add the `userAnalysis` `$def` (all counts `common.schema.json#/$defs/count`, `additionalProperties: false`).
- fwdiagnose-report.schema.json: delete the two values from `$defs/commandName` (about lines 384–392). Delete the per-command result branches for `analyze_inbound_rules` and `analyze_app_package_rules` (about lines 16–80; find them by the command names).
- `schemaVersion` stays **"1.0"** [R]. JSON-OUTPUT.md "Schema version" changes the version only for a breaking change to a *released* shape, and `-json` is not released. Say so in the change description.

### 5.4 Coverage manifest (FwDiagnose\tests\schema-coverage.json, 4469 lines) [F]

- `fullyValidated`: delete `analyze_inbound_rules` and `analyze_app_package_rules`.
- `requiredConformance`: delete their four entries.
- `verboseOnly`:
  - Retarget `/data/stores/*/inboundRuleAnalysis/groups/*/ruleLists` and `/data/stores/*/packageReferenceAnalysis/categories/*/ruleIds` to `["analyze_rules","clean_rules"]`.
  - Add `/data/stores/*/packageAnalysis/...` lines for the new verbose package-reference rule lists only if 3.3's verbose console lines get JSON lists. They do not: `ruleIds` already covers them.
- `predicates` (380):
  - 58 entries mention the removed commands or keys. Delete `fwdiagnose-report:commandName=analyze_inbound_rules` and `=analyze_app_package_rules`.
  - For predicates with `"command":"analyze_inbound_rules"` or `"analyze_app_package_rules"` on store sections, change the command to `analyze_rules` and update `schemaLocation` to the new `$def` path in analyze-rules.schema.json.
  - Delete predicates on `appPackageInventory` of `analyze_app_package_rules` when `list_app_packages` already has the same predicate on `inventory`. Otherwise retarget them to `list_app_packages` and `/data/inventory/...`.
  - Add predicates for `userAnalysis` statuses, if the validator requires each enum or const value to be observed.
- `knownGaps`: 11 entries mention them. Retarget them the same way, and delete the ones about `not_present` or empty-store inbound sections, which no longer exist.
- `captureFloors.conformance` (143): recount after the test changes and set it to the new number, which will be lower. Record the old and new counts in the PR description.

### 5.5 Validator (tests\Test-FwDiagnoseJsonSchemas.ps1) [F]

- Line 1668: the inboundRuleAnalysis `userResolution` sample. Retarget it to `analyze_rules` captures; the `Find-FirstNode` stays.
- Lines 1714–1719: the completed-inbound rollup mutation. Keep it; it now finds an `analyze_rules` store.
- Lines 1726–1734: the `not_present` inbound store mutations. **Delete** them, because analyze stores that are not present have no `inboundRuleAnalysis`.
- Line 1777: `analyze_app_package_rules` package-store check. Retarget it to `analyze_rules` and `packageReferenceAnalysis`, or delete it.
- Lines 1830–1831: the `/inboundRuleAnalysis/` null exception. Keep it.
- Run `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` afterward. It has no direct references, but it must still pass.

---

## 6. Code changes per module (checklist for the implementer)

| File | Change |
|---|---|
| InboundProfileAnalysis.h/.cpp | `PrintInboundProfileAnalysis(analysis, output)`: no new parameter for the note. Issue 6 (02) already removed the note from it and added the caller-controlled `PrintInboundEquivalenceNote()`; `ProcessFirewallRules` prints it once per run (Q5). Change the heading text (3.4). Optionally add the `AnalysisOutput` parameter to `AnalyzeInboundProfiles` (3.6). Update the header comments that mention `-analyze-inbound-rules`. |
| **NEW** RuleTargetAnalysis.h/.cpp | `struct RuleTargetAnalysis { size_t ruleCount; std::array<size_t, InboundRuleTargetCount> targetRuleCounts; size_t localUserRuleCount; };`, `AnalyzeRuleTargets(const std::vector<NormalizedFirewallRule>&)` and `PrintRuleTargetAnalysis(const RuleTargetAnalysis&) -> std::wstring` (3.2 text). It reuses `GetInboundRuleTarget` and `InboundRuleTarget`. One module, one result, so the console and JSON come from the same data (RESUME.md working rule). Add it to FwDiagnose.vcxproj (+ .filters) and to the test projects that compile the analysis modules (ProfileJsonReportTests, FirewallRulePrintTests; find them in their .vcxproj files with the `InboundProfileAnalysis.cpp` entry). |
| AppPackageReferenceAnalysis.h/.cpp | Keep `GetAppPackageReferenceAnalysis`. Add `PrintAppPackageReferenceLines(const AppPackageReferenceAnalysisResult&, AnalysisOutput) -> std::wstring` (3.3 text). Remove the inventory-status helpers only if nothing else uses them; `-list-app-packages` probably does [I: check `GetAppPackageInventoryStatusName` users]. Update the comments. |
| FirewallRules.cpp | Add `CheckRuleTargets(policy, command)` and `CheckInboundProfiles(policy, command, bool& equivalenceNotePrinted)` as static helpers next to `CheckForDuplicateRules` (about line 300). Call them from `ProcessFirewallRules` at steps 8 and 14, each in the existing per-step `try` pattern with steps `check_rule_targets` and `check_inbound_profiles`. Extend `CheckForMissingAppPackage` (about line 328) with the package-reference analysis: build the `AppPackageRuleInput`s the way `AnalyzeFirewallRulesReferencingAppPackages` does (copy that code before deleting the function), then call `WritePackageReferenceAnalysisJson` and print the lines. Delete `ProcessInboundRules` and `AnalyzeFirewallRulesReferencingAppPackages`. `CheckInboundProfiles` must run `AnalyzeInboundProfiles` on `policy.normalizedRules` **after** `SortRulesByName` and after the deletions. |
| FirewallRules.h (or wherever they are declared) | Remove the two deleted functions. |
| FwDiagnose.cpp | Section 4. |
| ProfileJsonReport.h / Internal.h / Core.cpp / Rules.cpp / AppPackages.cpp | Section 5. Add `WriteUserAnalysisJson(policy, const RuleTargetAnalysis&, command)` to ProfileJsonReportRules.cpp, modelled on `WriteDuplicateAnalysisJson`. |
| NormalizedFirewallRule.h/.cpp | Remove `PropertyFailureScope::PackageIdAndLocalUserOwner` (5.1). |

---

## 7. Tests

`FirewallRulePrintTests` (console and analysis):

- `TestInboundClassification` (about line 4457), `TestInboundEquivalence` (4549), `TestInboundMatchesAreAllRecordedAndSorted` (4741), `TestInboundLocalSubnetCount` (4795) and `TestInboundDeletedRules` (4849) test the module. Keep them.
- `TestInboundConsoleText` (4926), `TestInboundRuleTextCannotForgeConsoleLines` (5466) and `TestRuleTextInInboundConsole` (6348): update the expected heading. The Note block is already out of `PrintInboundProfileAnalysis` (issue 6); add a test that the note prints once per run, in the first store with inbound rules (Q5), if the caller logic moves into a testable module.
- `TestAppPackageReferenceClassificationAndOrdering` (6991): keep it. Add a test of `PrintAppPackageReferenceLines`, in summary and verbose, including a rule name with control characters (escaping).
- **NEW** `TestPackageFamilyNameVerboseListKept`: a rule with the family name of an **installed** package that is outside the inbound Allow population (an outbound Block rule) appears in the verbose family-name list and in the JSON `package_family_name` `ruleIds`, and in no inbound list; summary output has no such list and no repeated count.
- **NEW** `TestRuleTargetAnalysis`: a few synthetic rules, one per target, plus one with a LocalUserAuthorizationList that is also an application rule, and rules of every direction. Check the counts sum to `ruleCount`, that individual-user overlaps, and the exact console text including zero lines.
- A test around line 4921 refers to the inbound command in a comment or string; update it.

`ProfileJsonReportTests` (JSON writers, conformance captures):

- Change the inbound tests from `AnalyzeInboundRules` to `AnalyzeRules`, writing `WriteFirewallRuleStatusJson` first so a store record exists:
  - `AddInboundFixture` (379), `CheckInboundListsAgreeWithCounts` (623), `TestInboundConsoleAndJsonAgree` (736), `TestInboundOutputIsIndependentOfRuleOrder` (878), `TestInboundRuleTextIsEscapedOnlyOnTheConsole` (1136) and `TestInboundUserResolutionJson` (6757).
  - The `InitializeProfileJsonReport` argument lists at lines 747, 887, 989–990, 1165, 1643 and 6798–6799 change to `-analyze-rules`.
- `TestInboundStoreRecords` (962–1130) covers unavailable, not-present and interrupted stores for the removed command. Rewrite it for `analyze_rules`:
  - An interrupted `check_inbound_profiles` step leaves the store partial with the earlier sections.
  - A store with no rules has no `inboundRuleAnalysis`.
  - Delete the `WriteInboundStoreUnavailableJson` cases. Line 1107 (`-analyze-rules -analyze-inbound-rules` combined) is deleted.
- App-package:
  - `TestAppPackageReferenceJsonStores` (1984–2140): rewrite it for `analyze_rules` `packageReferenceAnalysis` (verbose `ruleIds` present, summary absent).
  - `TestAppPackageJsonOptionsAndPreflight` (2143–2190): keep the `-list-app-packages` tuples, delete the `-analyze-app-package-rules` tuples (2149–2150) and the invalid-combination rows using it (2169–2172). Keep `{-list-app-packages, -analyze-rules}`.
  - `TestAppPackageInventoryJsonStatuses` (1769) and the tests around 3611–3648: delete the `AnalyzeAppPackageRules` variants and keep the `ListAppPackages` ones.
- The WFP exclusivity list (about lines 2888–2895): delete the two removed flags.
- **NEW**: a `userAnalysis` JSON writer test whose console and JSON agree (same counts), one conformance capture each for summary and verbose.
- **NEW**: one conformance capture of an `analyze_rules` store carrying all three new sections in verbose, and one for `clean_rules` with `excludedDeletedRuleCount > 0`.
- **NEW** parser tests in 01's `TestCommandLineParsing` (Q4, Q11): each removed flag alone, in upper case, and as the token after `-json` → `RemovedCommand`, exit 160; `-json r.json -analyze-inbound-rules`, `-json r.json -analyze-rules -analyze-app-package-rules`, `-list-app-packages -analyze-app-package-rules`, `-signal-restore-callouts -analyze-inbound-rules` and `-analyze-rules -analyze-inbound-rules -bogus` → `RemovedCommand` (not the JSON, signal, takeover or unrecognized rejection); `-analyze-inbound-rules -?` → usage, exit 0. In every case no JSON file is created.
- Tests of `PropertyFailureScope::PackageIdAndLocalUserOwner` (lines 1002, 6393, 6805) are deleted or changed to `PackageId`.

Self-test and validator: section 5.5. Capture diff: `Compare-JsonCaptures.ps1` against x64\Debug\review-batchc\captures. Expect:

- removed `analyze_inbound_rules` and `analyze_app_package_rules` captures, and new capture names;
- every `analyze_rules`/`clean_rules` store with rules gains `packageReferenceAnalysis`, `userAnalysis` and `inboundRuleAnalysis`;
- no other differences.

---

## 8. Docs

- **COMMAND-LINE.md**: delete the two flag entries (10 references). Extend `-analyze-rules`/`-clean-rules` with the three new summaries and the "individual user" vs LocalUserOwner distinction. Add a "Removed commands" note naming the replacement.
- **JSON-OUTPUT.md** (11 references): delete the two command sections. Add `packageReferenceAnalysis`, `userAnalysis` and `inboundRuleAnalysis` to the store section list of `analyze_rules`/`clean_rules`. Note that empty and not-present stores have no such sections. Keep the console/JSON agreement statement. `schemaVersion` stays 1.0 (unreleased).
- **ARCHITECTURE.md** (7):
  - The modules table at about lines 18–20: remove "(`-analyze-inbound-rules`)" and the `-analyze-app-package-rules` description, and add RuleTargetAnalysis.
  - The schemas list at about line 40.
  - The run-flow line at about line 64 ("policy + rules -> inbound -> …").
  - About line 112 (`-analyze-inbound-rules prints the same fields…`).
  - About line 222 (the order-independence row).
- **TESTING-PLAN.md** (18): the gate-5 command list and every capture or command name.
- **README.md** (4): the command list.
- **RESUME.md**: the gate-5 command list drops the two commands. Mark the step (issues 7, 8 and 9) done in WORK-PLAN.md when implemented; issue 6 was done in 02.
- PrintUsage (section 4).

---

## 9. Interactions and ordering

- **Issue 6** (Note banner once) is implemented earlier, in 02 batch B1 (decided in WORK-PLAN.md). This workstream keeps the behavior; only the one-line call site in `ProcessInboundRules` is thrown away, and Q5 places the note.
- **Issue 11** (drop `app_container_sid_not_derived` from `packageAnalysis`) touches `PrintPackageAnalysis`/`WritePackageAnalysisJson` and the same schema area (`packageAnalysis`). It is independent in logic. **[R] Land issue 11 first** (small), then this work, so the capture diffs are separated.
- **Issue 2** (no filter rankings under clean) and **issue 4** (blank line before the duplicate summary) edit `ProcessFirewallRules` near the new steps. **[R] Land them first**; they are small text changes.
- **Issue 10** (WFP callout listing) is independent.
- **Item 12** (validate arguments before creating the JSON file) edits the same parse code in `RunFwDiagnose` and `GetWmainExitCode` (about line 790). **[R] Land item 12 first**, or at least coordinate. The removed-flag message (section 4) must happen before the JSON file is created, and `ParseJsonCommand` must not know the removed flags.
- Issues 3 and 5 (clean behaviour, [03](03-clean-rules.md)) are independent in logic but edit `ProcessFirewallRules` too; WORK-PLAN.md orders them before this workstream, and 3.1 shows where their steps go. Issue 5's duplicate fix could change the `excludedDeletedRuleCount` seen in the inbound section under clean, but not the logic. Issue 3's deletion phase can also raise that count.

---

## 10. Phased sequence with gates

**Phase 0: design approval (no code).**
- Present to the user: Q1–Q10, the 3.5 worked example, and a JSON example for the Local store. The example is the current `analyze_rules` Local store record plus the three sections below.
- Gate: the user approves the answers.

```json
"packageReferenceAnalysis": { "status": "completed", "categories": [
  { "category": "package_family_name", "count": 638 },
  { "category": "package_id_without_family_name", "count": 0 },
  { "category": "package_like_name", "count": 0 } ] },
"userAnalysis": { "status": "completed", "ruleCount": 1132, "applicationRuleCount": "<a>", "systemRuleCount": "<b>",
  "serviceRuleCount": "<c>", "noApplicationOrServiceRuleCount": "<d>", "localUserRuleCount": "<u>" },
"inboundRuleAnalysis": { "status": "completed", "comparisonPolicy": { …unchanged… }, "totalRuleCount": 489,
  "excludedDeletedRuleCount": 0, "groups": [ …4 groups exactly as g5j\analyze-inbound-rules.head.json… ] }
```

In the stores object, the keys appear in `c_storeOrder` order: … `packageAnalysis`, `packageReferenceAnalysis`, `userAnalysis`, `userOwnerAnalysis`, `filterRankings`, `duplicateAnalysis`, `inboundRuleAnalysis`, …

**Phase 1: prerequisites.** Item 12 and issues 1, 4, 6, 11 and 2 are merged, and issues 5 and 3 per the WORK-PLAN.md order (section 9). Gate: their own gates passed.

**Phase 2: analysis modules (no wiring).**
- Add RuleTargetAnalysis and `PrintAppPackageReferenceLines`. The note needs no change here: the caller prints `PrintInboundEquivalenceNote()` from issue 6.
- Add the FirewallRulePrintTests for them.
- Gate: Debug x64 builds with no warnings, and FirewallRulePrintTests pass.

**Phase 3: wiring and command removal.**
- FirewallRules.cpp steps 7, 8 and 14, the deletions in section 4, and PrintUsage.
- Gate: Debug x64 build. Console run (read-only commands only, never `-clean-rules`): `-analyze-rules` and `-analyze-rules -verbose`. Compare them against base `-analyze-rules` + `-analyze-inbound-rules` + `-analyze-app-package-rules` outputs (g5\*.base.txt). Every inbound number and package-reference count must match the old outputs. The only differences allowed are the headings, the single Note block, and the new lines.

**Phase 4: JSON.**
- Writers, enum and table removal, schemas, coverage manifest and validator (section 5), together in one commit (RESUME.md working rule: writer, schema, manifest and conformance test change together).
- Gate: ProfileJsonReportTests pass. The schema validator and its SelfTest pass. Compare-JsonCaptures shows only the expected differences (section 7). `captureFloors` is updated.

**Phase 5: docs.** Section 8. Gate: a grep of the repo for `analyze-inbound-rules|analyze-app-package-rules|analyze_inbound_rules|analyze_app_package_rules|AnalyzeInboundRules|AnalyzeAppPackageRules|PackageIdAndLocalUserOwner|appPackageInventory` returns only the removed-flag table, the "Removed commands" docs note, and the RESUME/CHANGES history.

**Phase 6: full gate** (RESUME.md):
- Debug x64 solution build, plus Release x64, ARM64 and Win32, all with no warnings.
- All 4 test executables pass.
- Capture diff.
- Schema validator.
- Console comparison (gate 5, with the new command list).
- clang-format on changed lines; CRLF line endings.
- No `-clean-rules` smoke test.

---

## 11. Risks

- **R1 [I]**: The meaning of "individual user" is easy to confuse. LocalUserAuthorizationList and LocalUserOwner are different properties; the App-Isolation store shows 393 of 393 with an authorization list. Mitigation: the exact wording in 3.2 and the docs note.
- **R2 [I]**: Under `-clean-rules`, the inbound section reads rules that earlier steps marked deleted. It must see `is_rule_deleted` and never erased vector entries. The analysis holds pointers into `policy.normalizedRules` (InboundProfileAnalysis.cpp comment, about line 305), so nothing may resize or reorder that vector between `AnalyzeInboundProfiles` and the print/JSON write. Verify that `DeleteDuplicateRules` does not erase.
- **R3 [F]**: Read-only stores lose inbound analysis under `-clean-rules`, which `-clean-rules -analyze-inbound-rules` gave before. This is accepted (Q6); document it.
- **R4 [F]**: Empty and not-present stores no longer get a zero-count inbound record. Any consumer of the unreleased JSON that relied on it must change. The impact is low because the JSON is unreleased.
- **R5 [I]**: `-analyze-rules -verbose` output grows a lot, because the inbound lists contain the contents of every inbound rule.
- **R6 [I]**: A big diff in tests and coverage (58 predicates, 11 known gaps). Do the manifest edits mechanically, and run the validator after each batch.
- **R7 [F]**: Scripts that call the removed flags now fail with `ERROR_BAD_ARGUMENTS` and a specific message (Q4).
- **R8 [I]**: The package-reference analysis does not exclude deleted rules today. In the folded step 7 (before any deletion) this does not matter.

## 12. Acceptance checks

1. `FwDiagnose.exe -analyze-rules` prints, for each store with rules, the status, application, app-package (+2 lines), user, [SID owner], rankings, [duplicates] and inbound summaries, in that order. The Note block appears exactly once per run.
2. For each store, the inbound numbers equal those of base `-analyze-inbound-rules` (g5 base). The two package-reference counts equal base `-analyze-app-package-rules` (Local 0/0, App-Iso 0/0). The family-name count equals the existing line (638 and 2640).
3. In "Summary of user analysis", the four Targeting lines sum to "count of rules", and every line is present.
4. `-analyze-inbound-rules` and `-analyze-app-package-rules` print the removed-flag message and usage and return `ERROR_BAD_ARGUMENTS` (160) in every combination (with `-json`, with other commands, with `-list-app-packages`), and create no file; only `-?` takes precedence (Q11).
5. `-list-app-packages` output and its JSON are byte-identical to base (except that `analyze_app_package_rules` no longer exists alongside it).
6. With `-json`, `analyze_rules` stores contain `packageReferenceAnalysis`, `userAnalysis` and `inboundRuleAnalysis`, and `schemaVersion` is "1.0". The validator passes with the two schema files deleted, and `commandName` has 5 values.
7. All gates in Phase 6 pass. The repo-wide grep in Phase 5 is clean.
