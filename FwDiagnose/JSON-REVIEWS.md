# FwDiagnose JSON output reviews

The worked console and JSON examples for each implemented review, in order. Each review was proposed, approved, implemented, and tested as described in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md), "How each review is done". The plan has the current status, the next steps, the agreed behavior, and the per-command schemas; this file has the detailed history and field-level contracts each review settled.

## Review 1: `-analyze-rules` - firewall-profile configuration

Status: approved and implemented for firewall-profile configuration.

The current `-json <path>` implementation exports firewall-profile configuration, per-store rule-status analysis, per-store application analysis, per-store app-package analysis, per-store SID-owner analysis, per-store filter rankings, and per-store duplicate analysis for `-analyze-rules` and `-clean-rules`, and firewall-profile configuration for Shields Up commands, with optional `-verbose`. A Shields Up change exports only the firewall-profile configuration, so its result is `partial` with a `json_export_incomplete` warning; `-analyze-rules` and `-clean-rules` results are `completed` when every section completed (Review 9). Other command combinations and `-jsonl` are not yet supported. Example:

```powershell
.\FwDiagnose\x64\Debug\FwDiagnose.exe -analyze-rules -json .\firewall-profiles.json
```

`ProcessFirewallPolicy()` reads each property once and retains its value or diagnostic in a `FirewallProfileData` record. Its existing console rendering and the JSON writer consume that same record, whether or not `-json` is enabled. `ReadShieldsUp()` remains the single COM read of that setting; the JSON module performs no WMI or COM policy reads. Successful console output is preserved; property failures are displayed as unavailable and collection continues, consistently in both output modes.

The implementation uses the existing C++/WinRT dependency's `Windows.Data.Json` serializer for JSON escaping and a formatting pass to keep `code`/`state` objects on one line. The file is UTF-8 without a BOM.

Focused checks are in `tests\ProfileJsonReportTests.cpp`, built by the `ProfileJsonReportTests` project in the solution. They serialize synthetic collected records, including supplied failures, without reading or writing system firewall configuration. After building the solution, run them from the repository root. The optional argument keeps the generated report; without it, a temporary file is used and deleted:

```powershell
.\x64\Debug\ProfileJsonReportTests.exe .\x64\Debug\profile-failures.json
```

This is the first section of `-analyze-rules`, collected by `ProcessFirewallPolicy()`. Its content is identical with and without `-verbose`. The values below are illustrative, not captured from a running executable.

### Console output

```text
Firewall Policies for profile: Public
    Enabled: 1
    Shield's Up (block all inbound traffic): Disabled
    Default Inbound Action: Block
    Default Outbound Action: Allow
    Allow Inbound Rules: True
    Allow Local Firewall Rules: Not Configured
    Allow User Apps: False
    Allow User Ports: Not Configured
    Allow Unicast Response To Multicast: True
    Disabled Interface Aliases:
    Test Adapter
```

### Proposed JSON

The following is one element of `results[].data.firewallProfiles`.

```json
{
  "profile": "public",
  "displayName": "Public",
  "policyStore": "ActiveStore",
  "enabled": { "code": 1, "state": "true" },
  "defaultInboundAction": { "code": 4, "state": "block" },
  "defaultOutboundAction": { "code": 2, "state": "allow" },
  "blockAllInboundTraffic": {
    "friendlyName": "Shields-Up",
    "value": false
  },
  "allowUserApps": { "code": 0, "state": "false" },
  "allowUnicastResponseToMulticast": { "code": 1, "state": "true" },
  "allowLocalFirewallRules": { "code": 2, "state": "not_configured" },
  "allowInboundRules": { "code": 1, "state": "true" },
  "allowUserPorts": { "code": 2, "state": "not_configured" },
  "disabledInterfaceAliases": ["Test Adapter"],
  "status": "completed",
  "diagnostics": []
}
```

JSON permits whitespace and newlines between tokens. Keeping `code` and `state` on the same line preserves valid JSON and makes short value objects easier to scan. The JSON renderer explicitly emits firewall-profile properties in the order above, rather than relying on the JSON library's object iteration order. Additional future properties are retained after these fields; consumers should still treat JSON objects as unordered.

### Mapping and interpretation

- Every console field has a corresponding JSON property.
- Configurable booleans preserve `not_configured`; they cannot safely become plain booleans.
- Named states are readable without Windows API knowledge; raw codes preserve unknown future values.
- `blockAllInboundTraffic.friendlyName` gives the setting the recognizable label `Shields-Up`, while `value` remains a real JSON boolean.
- Disabled interfaces are an array. A successfully read empty collection is `[]`, not `"None"`.
- `ActiveStore` identifies the policy source. It does not mean Public is the currently connected network's profile; the command enumerates profile configurations.

### Purpose of diagnostics

Profile-level `diagnostics` records problems collecting that profile's values, not findings about firewall-rule configuration. Examples include a failed COM property read, an unrecognized policy value, or an interface-alias read failure. `[]` means no such problems were recorded.

Any property-read failure is recorded, and collection continues with the remaining properties. Failed coded values use `{ "code": null, "state": "unavailable" }`; failed string, boolean, and array values use `null`. A successful null/empty `DisabledInterfaceAliases` value is the documented no-disabled-interfaces case and becomes `[]`, not a failure. Successfully read `not_configured` values do not produce diagnostics. Unknown numeric values retain their code and produce a warning. The profile's `status` is `partial` if it has diagnostics, otherwise `completed`.

Diagnostics belong at the narrowest relevant scope. A property-read problem belongs on its profile; a whole-command failure belongs on its command result. Avoid repeating the same diagnostic at every scope.

For example, if the Shields Up read fails, export an unknown value instead of falsely reporting that the setting is disabled:

```json
{
  "blockAllInboundTraffic": {
    "friendlyName": "Shields-Up",
    "value": null
  },
  "diagnostics": [
    {
      "severity": "error",
      "code": "policy_property_read_failed",
      "message": "Could not read the Shields-Up setting.",
      "operation": "INetFwPolicy2::get_BlockAllInboundTraffic",
      "subject": {
        "profile": "public",
        "property": "blockAllInboundTraffic"
      },
      "error": {
        "domain": "hresult",
        "code": 2147942405,
        "hex": "0x80070005"
      }
    }
  ]
}
```

This error example is illustrative. The implementation must capture the actual API error rather than substituting a fixed code.

## Review 2: `-analyze-rules` - rule-status analysis per policy store

Status: approved and implemented.

`CheckForRulesWithErrorStatus()` reports rule-status categories independently for each store. The following values are illustrative.

### Console without `-verbose`

```text
  * Summary of status analysis of firewall rules:
   - count of rules with no errors: 4 (out of a total of 5 rules)
   - count of rules with parsing errors: 1
```

### Proposed JSON without `-verbose`

The following is a store record within `results[].data.stores`:

```json
{
  "store": "local",
  "displayName": "Local",
  "ruleDetails": {
    "totalRuleCount": 5,
    "errorRuleCount": 1,
    "categories": [
      { "category": "parsing_error", "count": 1 }
    ]
  },
  "status": "completed",
  "diagnostics": []
}
```

The store's `status` describes collection/processing, not whether its rules have error statuses. Rule-status findings belong in `ruleDetails`; collection failures belong in `diagnostics`. Format analyzed stores as `store`, `displayName`, `ruleDetails`, `status`, then `diagnostics`.

### Console with `-verbose`

```text
  * Summary of status analysis of firewall rules:
   - count of rules with no errors: 4 (out of a total of 5 rules)
   - count of rules with partially ignored (some fields not understood): 0
   - count of rules with completely ignored (newer schema with unknown fields): 0
   - count of rules with parsing errors: 1
       A rule has parsing error (0x00080003):  Rule Name:  Example App
   - count of rules with semantic errors: 0
   - count of rules with runtime errors: 0
   - count of rules with unknown errors: 0
```

### Proposed JSON with `-verbose`

```json
{
  "store": "local",
  "displayName": "Local",
  "ruleDetails": {
    "totalRuleCount": 5,
    "errorRuleCount": 1,
    "categories": [
      {
        "category": "parsing_error",
        "count": 1,
        "rules": [
          {
            "ruleId": "example-rule-id",
            "name": "Example App",
            "status": { "code": 524291, "state": "parsing_error" },
            "statusHex": "0x00080003"
          }
        ]
      }
    ]
  },
  "status": "completed",
  "diagnostics": []
}
```

The example status code is `FW_RULE_STATUS_PARSING_ERROR_APP`, retaining the specific raw status while classifying it under the same broad parsing-error category as the console.

- Without `-verbose`, include only nonzero error categories and omit their `rules` arrays, matching the console's compact summary.
- When `errorRuleCount` is zero, write `categories: []` at both verbosity levels rather than six zero-count entries. Keep the array present for a consistent structure; schemas must allow it to be empty.
- With `-verbose`, also include only nonzero error categories, adding their affected-rule arrays. Format category properties as `category`, `count`, then `rules`; do not add an inventory of error-free rules. Console output retains its existing verbose zero-count summaries.
- Preserve the existing status classification order. Each rule is assigned to one category.
- Each named category owns its JSON name and collected rule pointers together. Classification uses named members; serialization iterates those records without parallel name arrays or numeric category indices.
- `errorRuleCount` is the total minus the existing analysis's no-error count, equal to the sum of all six error-category counts, including partially and completely ignored rules. Console output retains its existing no-error summary.
- Format `ruleDetails` properties as `totalRuleCount`, `errorRuleCount`, then `categories`.
- Include the rule ID as stable identity even when the console uses its name; names need not be unique.
- A successfully empty store has zero rules, not a collection failure. The existing "No Rules in this store" output is represented at store scope rather than inventing an analysis that did not run.

Store collection outcomes are retained during firewall enumeration. Successfully empty stores contain `status: "completed"` and `ruleCount: 0`, without `ruleDetails`. Missing stores use `not_present`; unattempted stores use `not_collected`; Other collection errors use `failed`. These unavailable-store records include the collection error in `diagnostics`, rather than reporting zero rules, except that `ERROR_FILE_NOT_FOUND` for `group_policy_rsop` is expected: retain its identity and `status: "not_present"` without `diagnostics`, `ruleCount`, or `ruleDetails`, at both verbosity levels. Other RSOP failures still include diagnostics. Under `-clean-rules`, a read-only store that loaded with rules uses `skipped` with `reason: "store_cannot_be_modified_locally"`; a read-only store that loaded empty is `completed` with `ruleCount: 0`, and one that failed to load keeps its load status.

## Review 3: `-analyze-rules` - application analysis per policy store

Status: approved and implemented.

`CheckForMissingAppRules()` builds one analysis per store; the console and JSON are both written from it. The following values are illustrative.

### Console with `-verbose`

```text
  * Summary of application analysis of firewall rules:
   - count of rules with an application exe: 479
   - count of rules with an application exe referencing non-existing file: 2
     - of those, using a per-user environment variable (the Firewall service resolves it as LocalService): 1
   - WARNING: count of rules with an application exe using %USERPROFILE%, %APPDATA%, %LOCALAPPDATA%, %TEMP%, or %TMP% (resolves within the profile of the Firewall service account): 1
     WARNING: Application-exe:  '%APPDATA%\app.exe'  [Rule Name:  Service rule]
   - rules with an application exe referencing non-existing file:
     Application-exe:  '%HOMEPATH%\app.exe' (per-user environment variable)  (Contains per-user environment variable) [Rule Name:  Per-user rule]
     Application-exe:  'C:\missing\app.exe'  (Failed to find the file (0x80070003)) [(no Rule Name) RuleId:  missing-rule]
```

The last heading previously read "unique rule names of rules with ..."; it lists every rule, so "unique rule names" was removed.

### JSON with `-verbose`

`applicationAnalysis` is added to the store record after `ruleDetails`:

```json
"applicationAnalysis": {
  "status": "completed",
  "applicationRuleCount": 479,
  "missingApplicationRuleCount": 2,
  "perUserVariableRuleCount": 1,
  "serviceProfileVariableRuleCount": 1,
  "serviceProfileVariableRules": [
    { "ruleId": "service-rule", "name": "Service rule", "application": "%APPDATA%\\app.exe" }
  ],
  "missingApplicationRules": [
    {
      "ruleId": "per-user-rule",
      "name": "Per-user rule",
      "application": "%HOMEPATH%\\app.exe",
      "reason": "per_user_environment_variable"
    },
    {
      "ruleId": "missing-rule",
      "name": null,
      "application": "C:\\missing\\app.exe",
      "reason": "file_lookup_failed",
      "error": { "domain": "hresult", "code": 2147942403, "hex": "0x80070003" }
    }
  ]
}
```

- `applicationAnalysis` is present for every store whose rules were analyzed, even when all counts are zero. Empty, absent, failed, and skipped stores do not have it.
- Without `-verbose`, `missingApplicationRules` is omitted. `serviceProfileVariableRules` is present at both verbosity levels, matching the console's warnings, which always print.
- `missingApplicationRuleCount` counts every rule whose file was reported missing: a per-user environment variable, or any `FindFirstFileExW` failure. `perUserVariableRuleCount` is the subset with a per-user variable.
- `reason` is `per_user_environment_variable` (no file lookup, so no `error`) or `file_lookup_failed` with the lookup's `error`, converted with `HRESULT_FROM_WIN32`.
- Service-profile-variable rules (`%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`) are warnings: they are not looked up and are never counted as missing.
- Every rule is listed; nothing is de-duplicated. `ruleId` and `name` are `null` when absent.
- A 32-bit build on 64-bit Windows does not look up files: `status` is `skipped` with `reason: "wow64_redirection"`. Rules with a per-user variable are still counted as missing because that check needs no lookup.
- Field order: `status`, `reason`, `applicationRuleCount`, `missingApplicationRuleCount`, `perUserVariableRuleCount`, `serviceProfileVariableRuleCount`, `serviceProfileVariableRules`, `missingApplicationRules`. Rule entries: `ruleId`, `name`, `application`, `reason`, `error`. Error objects everywhere: `domain`, `code`, `hex`.

## Review 4: `-analyze-rules` - app-package analysis per policy store

Status: approved and implemented.

`CheckForMissingAppPackage()` builds one analysis per store with `AnalyzePackageRules()`; the console and JSON are both written from it. The following values are illustrative.

### Console with `-verbose`

```text
  * Summary of app-package analysis of firewall rules:
   - count of rules with a package ID: 2
   - count of rules with a package ID referencing a non-existing package: 1
   - count of rules with a package family name: 941
   - count of rules with a package family name referencing a non-existing package: 2
   - rules referencing a non-existing package:
     Package-ID:  'S-1-15-2-999'  [Rule Name:  both rule]
     Package-Family-Name:  'Missing.App_x'  [Rule Name:  both rule]
     Package-Family-Name:  'Missing.App_x'  [(no Rule Name) RuleId:  family-rule]
```

The list heading previously read "unique rule names of rules with a package ID referencing a non-existing package"; it lists every missing reference, including package family names, so it was renamed. If the installed packages could not be loaded, the console prints only `  * Skipping the app-package analysis: installed packages could not be loaded (0x80070005)`, with the code in 8-digit form.

### JSON with `-verbose`

`packageAnalysis` is added to the store record after `applicationAnalysis`:

```json
"packageAnalysis": {
  "status": "completed",
  "packageIdRuleCount": 2,
  "missingPackageIdRuleCount": 1,
  "packageFamilyNameRuleCount": 941,
  "missingPackageFamilyNameRuleCount": 2,
  "missingPackageIdRules": [
    { "ruleId": "both-rule", "name": "Both rule", "packageId": "S-1-15-2-999" }
  ],
  "missingPackageFamilyNameRules": [
    { "ruleId": "both-rule", "name": "Both rule", "packageFamilyName": "Missing.App_x" },
    { "ruleId": "family-rule", "name": null, "packageFamilyName": "Missing.App_x" }
  ]
}
```

- `packageAnalysis` is present for every store whose rules were analyzed, even when all counts are zero.
- Without `-verbose`, both lists are omitted.
- A rule missing both references appears in both lists. `ruleId`, `name`, and the package are `null` when absent.
- Only non-empty references are counted. A 2.27 rule cannot carry a package family name, so it is never counted as having one.
- If the installed packages could not be loaded, no rule is checked: `status` is `failed`, there are no counts or lists, and `diagnostics` has one entry with `code: "app_packages_not_loaded"`, `operation: "load_app_packages"`, and the load `error`.
- Field order: `status`, `packageIdRuleCount`, `missingPackageIdRuleCount`, `packageFamilyNameRuleCount`, `missingPackageFamilyNameRuleCount`, `missingPackageIdRules`, `missingPackageFamilyNameRules`, `diagnostics`. Rule entries in every analysis: `ruleId`, `name`, `application`, `packageId`, `packageFamilyName`, `reason`, `status`, `statusHex`, `error`. This also fixes the order of rule-status entries, which was previously arbitrary.

## Review 5: `-analyze-rules` - SID-owner analysis per policy store

Status: approved and implemented.

`CheckUnresolvedUserAccountRules()` builds one analysis per store with `AnalyzeUserOwnerRules()`; the console and JSON are both written from it. The following values are illustrative.

### Console with `-verbose`

```text
  * Summary of SID owner analysis of firewall rules:
   - count of rules with LocalUserOwner SID: 3690
   - count of rules with LocalUserOwner SID referencing unresolved SID: 2
   - count of rules with LocalUserOwner SID referencing non-existing local profile: 2
   - rules with unresolved SIDs:
     Unresolved SID:  'not-a-sid'  (Failed to convert string SID to SID (0x80070539))  [Rule Name:  bad sid rule]
     Unresolved SID:  'S-1-5-21-1-2-3-1001'  (Failed to lookup account SID (0x80070534))  [(no Rule Name) RuleId:  unknown-rule]
   - rules with no local profile:
     SID:  'S-1-5-21-1-2-3-1002' (CONTOSO\alice)  [Rule Name:  no profile rule]
     SID:  'S-1-5-21-1-2-3-1003' (bob)  [(no Rule Name) RuleId:  no-domain-rule]
```

- Failure codes print in 8-digit form, and the failure text no longer has padding spaces. The `-clean-rules` deletion prompt uses the same text.
- List headings are indented like the counts, and each missing-profile finding is on one line. The domain is omitted when the account has none.
- The local-profile count prints only for stores where the check ran (Application-Isolation and Interface-Isolation).
- Without `-verbose`, the summary prints only when something was found.
- If the local profiles could not be read, the console prints `  * Skipping the local-profile check: local profiles could not be read (0x80070005)` and the run continues; previously the error ended the run. Unresolved owners are still reported.

### JSON with `-verbose`

`userOwnerAnalysis` is added to the store record after `packageAnalysis`:

```json
"userOwnerAnalysis": {
  "status": "completed",
  "localUserOwnerRuleCount": 3690,
  "unresolvedSidRuleCount": 2,
  "localProfileCheck": "completed",
  "missingLocalProfileRuleCount": 2,
  "unresolvedSidRules": [
    {
      "ruleId": "bad-sid-rule",
      "name": "Bad SID rule",
      "localUserOwnerSid": "not-a-sid",
      "reason": "invalid_sid_string",
      "error": { "domain": "hresult", "code": 2147943737, "hex": "0x80070539" }
    },
    {
      "ruleId": "unknown-rule",
      "name": null,
      "localUserOwnerSid": "S-1-5-21-1-2-3-1001",
      "reason": "account_lookup_failed",
      "error": { "domain": "hresult", "code": 2147943732, "hex": "0x80070534" }
    }
  ],
  "missingLocalProfileRules": [
    { "ruleId": "no-profile-rule", "name": "No profile rule", "localUserOwnerSid": "S-1-5-21-1-2-3-1002", "domain": "CONTOSO", "user": "alice" },
    { "ruleId": "no-domain-rule", "name": null, "localUserOwnerSid": "S-1-5-21-1-2-3-1003", "domain": "", "user": "bob" }
  ]
}
```

- `userOwnerAnalysis` is present for every store whose rules were analyzed, even when all counts are zero.
- Without `-verbose`, both lists are omitted.
- `localProfileCheck` is `completed`, `not_applicable` (stores other than Application-Isolation and Interface-Isolation), or `failed`. `missingLocalProfileRuleCount` is present only when it is `completed`.
- If the local profiles could not be read, `status` is `partial`, `localProfileCheck` is `failed`, and `diagnostics` has one entry with `code: "local_profiles_not_read"`, `operation: "read_profile_list"`, `subject.property: "localProfiles"`, and the read `error`. The unresolved-SID count and list are still present.
- `ruleId`, `name`, `localUserOwnerSid`, `domain`, and `user` are `null` when absent. An account without a domain has `domain: ""`.
- Field order: `status`, `localUserOwnerRuleCount`, `unresolvedSidRuleCount`, `localProfileCheck`, `missingLocalProfileRuleCount`, `unresolvedSidRules`, `missingLocalProfileRules`, `diagnostics`. Rule entries in every analysis: `ruleId`, `name`, `application`, `packageId`, `packageFamilyName`, `localUserOwnerSid`, `domain`, `user`, `reason`, `status`, `statusHex`, `error`.

## Review 6: `-analyze-rules` - filter rankings per policy store

Status: approved and implemented.

`RankRulesByFilterCounts()` builds one ranking per store with `AnalyzeFilterRankings()`; the console and JSON are both written from it. Rules are grouped by normalized (lowercase) name, and filters are counted once per name across every WFP filter on the machine, so the counts are not limited to the store being analyzed.

### Console

```text
  * Top 3 rule names by WFP filter count:
    [396 filters] 'microsoft edge (mdns-in)'  [33 rules match this name]
    [192 filters] 'microsoft teams'  [20 rules match this name]
    [108 filters] 'game bar'  [6 rules match this name]

  * Top 3 rule names by WFP filter-condition count:
    [2180 conditions] 'microsoft media foundation network source in [tcp 554]'
    [1527 conditions] 'cast to device streaming server (rtsp-streaming-in)'  [3 rules match this name]
    [1452 conditions] 'microsoft edge (mdns-in)'  [33 rules match this name]
```

- `-verbose` raises the limit from 3 to 10 rule names.
- Ties are ordered by name. Previously the order was arbitrary, and counts were computed twice; the second computation skipped the last name, which could list a name twice.
- Rule names without filters (or without filter conditions) are not ranked, and a ranking with no entries is not printed.
- `[N rules match this name]` prints only when more than one rule has the name.
- If the WFP filters could not be read, the console prints `  * Skipping the filter rankings: WFP filters could not be read (0x80070005)` instead of empty rankings, and the failure is recorded in the exit code.

### JSON with `-verbose`

`filterRankings` is added to the store record after `userOwnerAnalysis`:

```json
"filterRankings": {
  "status": "completed",
  "correlationMethod": "rule_name",
  "filterScope": "all_wfp_filters",
  "limit": 10,
  "byFilterCount": [
    {
      "ruleName": "microsoft edge (mdns-in)",
      "ruleCount": 33,
      "filterCount": 396,
      "filterConditionCount": 1452,
      "ruleIds": ["{AE310CFB-588A-46B6-8977-F3F2D55D82CC}", "..."]
    }
  ],
  "byFilterConditionCount": [
    {
      "ruleName": "microsoft media foundation network source in [tcp 554]",
      "ruleCount": 1,
      "filterCount": 30,
      "filterConditionCount": 2180,
      "ruleIds": ["..."]
    }
  ]
}
```

- `filterRankings` is present for every store whose rules were analyzed; the lists are empty when no rule name has filters.
- The lists hold the same entries as the console, up to `limit`. Each entry has both counts, whichever list it is in.
- `ruleName` is the normalized name that filters were matched on, as printed by the console.
- Without `-verbose`, `ruleIds` is omitted. A rule without an ID has a `null` entry.
- If the WFP filters could not be read, `status` is `failed`, `limit` and both lists are omitted, and `diagnostics` has one entry with `code: "wfp_filters_not_loaded"`, `operation: "enumerate_wfp_filters"`, `subject.property: "wfpFilters"`, and the read `error`.
- Field order: `status`, `correlationMethod`, `filterScope`, `limit`, `byFilterCount`, `byFilterConditionCount`, `diagnostics`. Entries: `ruleName`, `ruleCount`, `filterCount`, `filterConditionCount`, `ruleIds`.

## Review 7: `-analyze-rules` - duplicate analysis per policy store

Status: approved and implemented.

`AnalyzeDuplicateRules()` finds the sets of duplicate rules in one store; the console and JSON are both written from it, and `-clean-rules` deletes from the same sets. Rules are duplicates when they match on every setting except the rule ID, name, description, and schema version. Profiles and the active flag are compared, so rules differing only in either are not duplicates.

### Console

```text
  * Summary of duplicate analysis of firewall rules:
   - count of sets of duplicate rules: 3
   - count of rules in sets of duplicate rules: 6
   - sets of duplicate rules:
       [2 rules] (no Rule Name) RuleId:  {d5}  (Application-exe: '%SystemRoot%\System32\svchost.exe')
       [2 rules] Rule Name:  another  [2 different names]
       [2 rules] Rule Name:  zz
```

- Without `-verbose`, only the two counts print, and nothing prints when a store has no duplicates.
- Sets are ordered alphabetically by the name of their first rule; rules within a set are ordered by name, then by rule ID (rules without a name or ID first). Previously sets were in comparison order.
- A set's first rule is printed: its name, or its rule ID if it has no name, and its application if any.
- `[N different names]` prints when the rules of a set have more than one (case-insensitive) name.

### JSON with `-verbose`

`duplicateAnalysis` is added to the store record after `filterRankings`:

```json
"duplicateAnalysis": {
  "status": "completed",
  "ignoredFields": ["ruleId", "name", "description", "schemaVersion"],
  "duplicateSetCount": 1,
  "duplicateRuleCount": 2,
  "duplicateSets": [
    {
      "ruleCount": 2,
      "application": null,
      "rules": [
        { "ruleId": "MDEServer-1", "name": null },
        { "ruleId": "WMPNetworkSvc-2", "name": null }
      ]
    }
  ]
}
```

- `duplicateAnalysis` is present for every store whose rules were analyzed, with zero counts when there are no duplicates.
- `ignoredFields` lists the fields that are not compared, so a reader knows why rules in a set can have different names.
- `duplicateRuleCount` counts every rule in every set, including the one rule per set that `-clean-rules` keeps.
- Without `-verbose`, `duplicateSets` is omitted. With `-verbose`, it is present and empty when there are no duplicates.
- Sets and their rules are in console order. `name` keeps its original case, unlike the console. `application` is the set's shared application, or `null` when the rules have none. `ruleId` and `name` are `null` when absent.
- Field order: `status`, `ignoredFields`, `duplicateSetCount`, `duplicateRuleCount`, `duplicateSets`. Sets: `ruleCount`, `application`, `rules`. Rules: `ruleId`, `name`.

## Review 8: `-clean-rules` - deletion history per policy store

Status: approved and implemented.

The three deletion functions (`DeleteMissingAppRules`, `DeleteUnresolvedUserAccountRules`, `DeleteDuplicateRules`) append one `CleanupAction` (`RuleDeletion.h`) to the store's `StoreCleanup` for every rule or set of duplicates they propose, before deleting it. The JSON is written from those records after the duplicate phase, or from the store's error handler if an exception stopped it.

### Console

The prompts, answers, and messages are unchanged. `PromptForDeletion` now returns `EndOfInput` instead of `Skip` when redirected input runs out, so the two can be told apart; the callers print the same "Skipping the remainder" line for both. At the console, an end of input (Ctrl+Z) is not an answer: the stream is cleared and the question is asked again, for the y/n/s/a prompts, the name-to-keep prompt, and the `-remove-callouts` prompt. Only redirected input, which can never supply an answer, ends a prompt. The SID-owner summary under `-clean-rules` can show smaller counts than before, because it now leaves out rules the missing-application phase deleted (see below).

Each record copies the rule's ID, name, application, and owner SID when the action is recorded. The duplicate analysis sorts the store's rules in place after the first two phases, so a pointer into them would name the wrong rule.

### JSON

`cleanup` is added to the store record after `duplicateAnalysis` (values illustrative):

```json
"cleanup": {
  "status": "completed",
  "counts": { "candidateRuleCount": 5, "attemptedCount": 3, "succeededCount": 2, "failedCount": 1, "declinedCount": 0, "skippedCount": 2 },
  "actions": [
    { "action": "delete_rule", "reason": "missing_application", "ruleId": "{a1}", "name": "Old Tool", "application": "C:\\Tools\\old.exe",
      "decision": "yes", "approvalSource": "prompt", "outcome": "succeeded", "error": null },
    { "action": "delete_rule", "reason": "missing_application", "ruleId": "{a2}", "name": "Legacy Updater", "application": "C:\\Legacy\\upd.exe",
      "decision": "yes", "approvalSource": "prompt", "outcome": "failed",
      "error": { "domain": "hresult", "code": 2147942405, "hex": "0x80070005" } },
    { "action": "delete_rule", "reason": "missing_application", "ruleId": "{a3}", "name": "Gone", "application": "C:\\Gone\\a.exe",
      "decision": "skip_remaining", "approvalSource": null, "outcome": "not_attempted", "error": null },
    { "action": "delete_duplicates", "reason": "duplicate", "ruleCount": 2, "application": null,
      "decision": "yes", "approvalSource": "prompt",
      "keepChoice": { "choices": ["Contoso App", "Contoso App (old)"], "choiceRuleIds": ["{d1}", "{d2}"], "result": "chosen", "answer": 1 },
      "keptRule": { "ruleId": "{d1}", "name": "Contoso App" },
      "outcome": "succeeded",
      "rules": [
        { "ruleId": "{d1}", "name": "Contoso App", "outcome": "kept", "error": null },
        { "ruleId": "{d2}", "name": "Contoso App (old)", "outcome": "succeeded", "error": null }
      ] },
    { "action": "delete_duplicates", "reason": "duplicate", "ruleCount": 2, "application": null,
      "decision": "end_of_input", "approvalSource": null, "keepChoice": null, "keptRule": null, "outcome": "not_attempted",
      "rules": [
        { "ruleId": "{z1}", "name": "zz", "outcome": "not_attempted", "error": null },
        { "ruleId": "{z2}", "name": "zz", "outcome": "not_attempted", "error": null }
      ] }
  ]
}
```

`cleanupSummary` is added to `results[].data` after `stores`:

```json
"cleanupSummary": {
  "cleanedStoreCount": 5,
  "counts": { "candidateRuleCount": 5, "attemptedCount": 3, "succeededCount": 2, "failedCount": 1, "declinedCount": 0, "skippedCount": 2 },
  "skippedStores": [ { "store": "group_policy", "reason": "store_cannot_be_modified_locally" } ]
}
```

- `cleanup` is present for every store whose rules were analyzed under `-clean-rules`, with `actions: []` and zero counts when nothing was proposed. Empty, failed, and skipped stores have none. It is the same with and without `-verbose`.
- `status` is `partial` when an exception stopped the store; a `cleanup_interrupted` diagnostic carries the error, and the actions taken before it are kept.
- Actions are in the order they were taken. The store is implied by nesting.
- `reason`: `missing_application`, `unresolved_user_owner`, `missing_local_profile`, or `duplicate`. Single rules have `application` (missing application) or `localUserOwnerSid` (the other two).
- `decision`: `yes`, `no`, `skip_remaining`, `delete_all`, `end_of_input` (redirected input ran out; never at the console), or `not_prompted`. After `s` or the end of input, the rest of that category in that store is still listed, as `not_prompted` with `approvalSource: null` and `outcome: "not_attempted"`, so a reader sees which problem rules remain.
- `approvalSource`: `prompt` (this action's own `y` or `a`), `delete_all` (an earlier `a` in the same category and store), or `null` (not approved).
- `outcome`: `succeeded`, `failed`, or `not_attempted`; for duplicates also `partial` when some deletions of the set failed. Each rule of a set has `kept`, `succeeded`, `failed`, or `not_attempted`. `error` is the error object for a failed deletion, otherwise `null`.
- `keepChoice` is `null` when the rules of a set have one name (the first rule is kept). Otherwise it lists the choices offered and, in `choiceRuleIds` (same order and length as `choices`), the rule ID of the rule each choice keeps, or `null` when that rule has no rule ID; the console prints the same rule ID after each choice, so names that print alike can be told apart. `result` is `chosen` with the number entered, or `end_of_input` with `answer: null`, in which case every rule was kept.
- Counts are of rules proposed for deletion; the rule kept from a set is not counted. `candidateRuleCount = attemptedCount + declinedCount + skippedCount` and `attemptedCount = succeededCount + failedCount`. `declinedCount` is `n`; `skippedCount` is everything else not attempted.
- `cleanupSummary.counts` adds up the stores; `skippedStores` lists the read-only stores that had rules (store `status: "skipped"`).
- `ruleId` and `name` keep their original case and are `null` when absent.
- Field order: `cleanup`: `status`, `counts`, `actions`, `diagnostics`. Actions: `action`, `reason`, `ruleCount`, `ruleId`, `name`, `application`, `localUserOwnerSid`, `decision`, `approvalSource`, `keepChoice`, `keptRule`, `outcome`, `error`, `rules`. `keepChoice`: `choices`, `choiceRuleIds`, `result`, `answer`. `cleanupSummary`: `cleanedStoreCount`, `counts`, `skippedStores`.

### Analyses that run after a deletion phase

- `AnalyzeUserOwnerRules` leaves out rules the missing-application phase deleted, so its findings match what the unresolved-SID phase prompts. `-analyze-rules` output is unchanged.
- Filter rankings stay a snapshot from before the cleanup: the WFP filters are read once, before any deletion, so leaving deleted rules out of the rule side alone would mix the two.

## Review 9: finish `-analyze-rules` and `-clean-rules`

An audit found that every section the two commands print was exported, except for three gaps: an exception that stopped a store's analysis, a path whose environment variables could not be expanded, and the console-only debug trace. Review 9 closes the first two and the result and run status that depended on them, and adds the package each rule applies to.

### Result and run status

- `json_export_incomplete` is now written only for `shields_up_change`, whose change is not exported. The console NOTE prints only when a Shields Up command is requested.
- `FinishProfileJsonReport` sets each result's `status`. A result `RecordProfileJsonFailure` marked `failed` stays `failed`. Otherwise it is `completed` when the result has no diagnostics, every profile is `completed`, every store is `completed`, `not_present`, or `skipped`, no store section is `partial` or `failed`, and no store has an `error` diagnostic; else `partial`.
- `run.status` is `failed` when the run stopped early, `completed` when it ran to the end with exit code 0, no report-level diagnostic, and every result `completed`, and `partial` otherwise.

### Interrupted stores

When an exception stops a store's analysis, the store record gets a diagnostic, and the sections written before it are kept:

```json
{
  "severity": "error",
  "code": "store_analysis_interrupted",
  "message": "An error stopped the analysis of this store; the sections written before it are kept.",
  "operation": "check_duplicates",
  "subject": { "property": "store", "store": "local" },
  "error": { "domain": "hresult", "code": 2147942414, "hex": "0x8007000E" }
}
```

- A `completed` store becomes `partial`. If the store had no record yet, a record with `status: "failed"` is written.
- `operation` is the step that was running: `check_rule_status`, `check_missing_applications`, `check_missing_packages`, `delete_missing_application_rules`, `check_user_owners`, `delete_user_owner_rules`, `rank_filters`, `check_duplicates`, `delete_duplicates`, or `write_cleanup`. A non-HRESULT exception's text is appended to the message.
- Under `-clean-rules`, `cleanup` still gets its `cleanup_interrupted` diagnostic (Review 8).

### Package identity on rule entries

Every rule entry for a rule with a package ID or a package family name gets the package it applies to. This covers the rule-status `rules`, the application, app-package, and SID-owner lists, duplicate sets, and cleanup actions and their rules:

```json
{
  "ruleId": "{6A1E...}",
  "name": "Microsoft Edge (mDNS-In)",
  "packageId": "S-1-15-2-1255970798-2717750985-...",
  "packageIdSource": "derived_from_family_name",
  "packageFamilyName": "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe"
}
```

- `packageIdSource` is `rule` when the rule has a package ID, or `derived_from_family_name` when the SID was derived from the family name with `DeriveAppContainerSidFromAppContainerName`.
- If the derivation fails, `packageId` is `null` and `packageIdError` has the error. `packageFamilyName` is `null` when the rule has none.
- Rules with neither have none of these keys. `keptRule` and the filter rankings' `ruleIds` do not get them.
- Field order: after `application`: `packageId`, `packageIdSource`, `packageIdError`, `packageFamilyName`.

### Application paths that could not be checked

A rule whose application path could not be expanded (`ExpandEnvironmentStringsW` failed) was silently skipped. It is now listed:

- `uncheckedApplicationRuleCount` and `uncheckedApplicationRules` are written with and without `-verbose`. Each entry has `reason: "environment_expansion_failed"` and `error`. These rules are not counted as missing, and `-clean-rules` does not offer to delete them.
- `applicationAnalysis.status` is `partial` when the list is not empty.
- The console prints `count of rules with an application exe that could not be checked: N`, followed by the rules.
- Field order: `uncheckedApplicationRuleCount` follows `missingApplicationRuleCount`; `uncheckedApplicationRules` follows `serviceProfileVariableRules`.

### Installed packages whose SID could not be derived

FwDiagnose derives an app-container SID from each installed package's family name and from its full name. Each failure becomes a `packageAnalysis.diagnostics` entry with `code: "app_container_sid_not_derived"`, `operation: "derive_app_container_sid"`, `subject.property: "installedPackages"`, `subject.packageFamilyName` or `subject.packageFullName`, and the `error`.

- A family-name failure is an `error`: a rule naming that package by package ID cannot be matched to it. `packageAnalysis.status` is `partial`, and the console prints a WARNING count, with the packages under `-verbose`.
- A full-name failure is `info`: rules use the family-name SID, and a full name longer than 64 characters is never a valid app-container name (`E_INVALIDARG`). The status stays `completed`, and the console count prints only with `-verbose`. On a typical machine there are hundreds of these.

### Isolation stores

- `userOwnerAnalysis.missingLocalProfileRulesRecreated` is `true` for the Application-Isolation and Interface-Isolation stores, whose rules Windows re-creates for a profile that comes back, and `false` for the others. It follows `localProfileCheck`. The console prints this as a NOTE only with `-verbose`.

### Not exported

- The debug trace (`g_debugOutputEnabled` in `FwDiagnose.cpp`, off and with no switch) stays console-only. The errors it would print are exported above: owner lookups (`unresolvedSidRules`), file lookups (`file_lookup_failed`), path expansion, and package SID derivation.

## Review 10: `-analyze-inbound-rules`

Status: implemented and tested 2026-11-29 on top of `d1201f7`, committed as `c1d4855` (TESTING-PLAN.md). The command line is `-analyze-inbound-rules [-verbose] [-json <path>]`.

The analysis is `AnalyzeInboundProfiles` in `InboundProfileAnalysis.cpp`, which returns one `InboundProfileAnalysis` result. `PrintInboundProfileAnalysis` writes the console text from it and `WriteInboundProfileAnalysisJson` (`ProfileJsonReport.cpp`) writes the JSON from it. `ProcessInboundRules` in `FirewallRules.cpp` only loops over the stores.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| 1 | Debug output | Remove the `<<-->>` lines from the matching loops. |
| 2 | Block count | Always 0, because only inbound Allow and Allow-bypass rules are analyzed. Remove it from the console and leave it out of the JSON. |
| 3 | Code shape | Move the analysis into the `InboundProfileAnalysis` module (named so it does not collide with the old `InboundRuleAnalysis` struct) that returns one result. One matching loop replaces the four per-category loops. |
| 4 | Group name | The fourth group is `equivalent_to_public` in the JSON and "Equivalent to Public" in the console, in place of "Private or Domain rules that matched a Public rule". The C++ `duplicate_of_public_profile` becomes `InboundProfileClassification::EquivalentToPublic`, so it is not confused with the exact-match duplicates of Review 7. The other JSON classifications are `private_only`, `includes_domain`, and `includes_public`; `groups` is an array in console order. |
| 5 | Matched Public rules | Record every Public rule each `equivalent_to_public` rule matches, not only the first. Under `-verbose`, both outputs list the matches with name, rule ID, enabled state, and whether the match ignored Local Subnet. |
| 6 | User-targeted rules | No separate list. Keep the count; each verbose JSON rule entry has `targetsLocalUser`. |
| 7 | Help text | Say the command covers enabled and disabled rules, not "active" rules. |
| 8 | Console wording | "Analysis if" becomes "Analysis of"; the note is reworded (decision 10). |
| 9 | Store status | Reuse the Review 9 store records: a store that failed to load is not analyzed, and an exception is `store_analysis_interrupted` with `operation: "analyze_inbound_rules"`. The result command is `analyze_inbound_rules`. |
| 10 | Enabled state | Keep the classification, which ignores enabled state on both rules. Say so in the console note, which used to say such rules "would be allowed on the Public profile". Export the comparison policy, and each match's `enabled`, in the JSON. Counts do not change. |
| A | Local Subnet count | `onlyMatchesIgnoredLocalSubnetCount` (console: "Equivalent to Public only when the Local Subnet address keyword is ignored") counts a rule only when none of its matches is exact. Each match records `matchIgnoredLocalSubnet`. |
| B | Order independence | A tool-wide goal. Review 10 enforces it for this command; auditing the other commands is a known issue (ARCHITECTURE.md). |
| C | Deleted rules | Rules deleted earlier in the run (`is_rule_deleted`) are left out, both as rules to classify and as Public rules to match, so `-clean-rules -analyze-inbound-rules` reports the rules that are left. `excludedDeletedRuleCount` counts the deleted inbound Allow and Allow-bypass rules; the console prints it only when it is not 0, the JSON always. |
| D | Names and order | JSON fields `matchedPublicRules` and `matchIgnoredLocalSubnet`. Rule lists are sorted by target, then by name with `NormalizedString::AlphabeticalCompare`, then by rule ID; matches by name, then rule ID. |
| Q1 | Rule contents | The verbose rule lines come from one list of fields (`GetRuleContentFields`). The console prints each field's label and value; the JSON writes the same values in a `contents` object keyed by field. Other commands' output is unchanged. |
| Q2 | Not-installed line | The inbound verbose lists do not print "Inbound rule targeting an application that is not installed"; the missing-package analysis of `-analyze-rules` owns that finding. |
| Q4 | Absent stores | A store that is not present (`ERROR_FILE_NOT_FOUND`, for example Group Policy RSOP) is `not_present` with a zero-count `inboundRuleAnalysis` and no diagnostic, and does not make the result partial. `-analyze-rules` is unchanged. |
| Q5 | Separate result | `-analyze-rules -analyze-inbound-rules -json` writes two results, `analyze_rules` and `analyze_inbound_rules`, each with its own store records. |

### Order independence

The old loop stopped at the first matching Public rule in `normalizedRules` order. That order changes when `-analyze-rules` or `-clean-rules` runs earlier in the same invocation, because both reorder the rules (`CheckForDuplicateRules`). Group membership and every count except the Local Subnet count were already independent of that order. The Local Subnet count was not: it depended on whether the first match happened to ignore Local Subnet. Now:

- Matching continues past the first match to collect every match. The rule is still moved and counted once.
- The Local Subnet count uses all of a rule's matches (decision A).
- Matched Public rules and the verbose rule lists are sorted (decision D), in both outputs.

### Console without `-verbose`

The layout is the one the command printed before; only the heading, the note, the fourth group's name, and the removed Block count changed. A store with no inbound allow rules prints only the heading and `Total Firewall rules allowing inbound connectivity: 0`. Example (one store):

```text
Analysis of Firewall rules allowing inbound connectivity
Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public
- Equivalent means the rules match on every setting except rule ID, name, description, schema version,
  profiles, and enabled state; text settings are compared without regard to case, and only rules with the
  same target (application, System, NT Service, or neither) are compared
- Either rule may be disabled, so an equivalent rule is not necessarily allowed on the Public profile
- When considering equivalency, Private profile comparisons also ignore the Local Subnet address keyword
  (the security profile is not significantly different on-network or routed with > 1 hops in today's deployments)

Total Firewall rules allowing inbound connectivity: 529
  Private profile only: 4
  Domain profile (exclusive of the Public profile): 248
  Public profiles (in combination with any other profile): 260
  Equivalent to Public (Private or Domain rules that match a Public rule): 17

Private profile only inbound allow rules: 4
  Enabled rule count: 4
  Disabled rule count: 0
  Allow rule count: 4
   - Targeting specific applications: 2
   - Targeting System (drivers): 2
   - Targeting an NT Service: 0
...
Equivalent to Public (Private or Domain rules that match a Public rule) inbound allow rules: 17
  Enabled rule count: 17
  Disabled rule count: 0
  Allow rule count: 17
   - Targeting specific applications: 6
   - Targeting System (drivers): 5
   - Targeting an NT Service: 6
```

When rules were deleted earlier in the run, `  Not analyzed because they were deleted earlier in this run: N` follows the total. When rules are equivalent only because Local Subnet was ignored, `   - Equivalent to Public only when the Local Subnet address keyword is ignored: N` follows the fourth summary line. Allow-bypass, "neither an application nor an NT Service", and individual-user counts print only when they are not 0.

### JSON without `-verbose`

```json
{
  "command": "analyze_inbound_rules",
  "status": "completed",
  "diagnostics": [],
  "data": {
    "stores": [
      {
        "store": "local",
        "displayName": "Local",
        "inboundRuleAnalysis": {
          "status": "completed",
          "comparisonPolicy": {
            "matchedClassification": "includes_public",
            "ignoredFields": ["ruleId", "name", "description", "schemaVersion", "profiles", "enabled"],
            "sameTargetCategory": true,
            "additionallyIgnored": [
              { "classification": "private_only", "fields": ["localSubnetAddressKeyword"] }
            ]
          },
          "totalRuleCount": 529,
          "excludedDeletedRuleCount": 0,
          "groups": [
            {
              "classification": "private_only",
              "ruleCount": 4,
              "enabledRuleCount": 4,
              "disabledRuleCount": 0,
              "allowRuleCount": 4,
              "allowBypassRuleCount": 0,
              "applicationRuleCount": 2,
              "systemRuleCount": 2,
              "serviceRuleCount": 0,
              "noApplicationOrServiceRuleCount": 0,
              "localUserRuleCount": 0
            },
            "... includes_domain, includes_public ...",
            {
              "classification": "equivalent_to_public",
              "ruleCount": 17,
              "enabledRuleCount": 17,
              "disabledRuleCount": 0,
              "allowRuleCount": 17,
              "allowBypassRuleCount": 0,
              "applicationRuleCount": 6,
              "systemRuleCount": 5,
              "serviceRuleCount": 6,
              "noApplicationOrServiceRuleCount": 0,
              "localUserRuleCount": 0,
              "onlyMatchesIgnoredLocalSubnetCount": 0
            }
          ]
        },
        "status": "completed",
        "diagnostics": []
      },
      {
        "store": "group_policy_rsop",
        "displayName": "Group Policy (RSOP)",
        "inboundRuleAnalysis": { "status": "completed", "totalRuleCount": 0, "...": "zero counts" },
        "status": "not_present",
        "diagnostics": []
      }
    ]
  }
}
```

`comparisonPolicy.matchedClassification` is the classification the Private-only and Domain rules are compared with. Every count is always present; the console leaves out the zero ones listed above. A store that failed to load (other than not present) has status `failed` or `not_collected`, a `firewall_store_collection_unavailable` diagnostic, and no `inboundRuleAnalysis`; the console prints `* Could not load the rules ... - it was not analyzed`.

### Console with `-verbose`

After each group's counts, one list per target that has rules. The rule lines are the ones `-analyze-rules -verbose` prints, without the not-installed line (Q2). Each Equivalent to Public rule ends with its matches:

```text
    Rules targeting specific applications:
       1 : Rule Name: ms-resource:productpkgdisplayname
           Description: ms-resource:ProductPkgDisplayName
           Local Service: (not restricted - any service)
           Application: C:\Windows\SystemApps\MicrosoftWindows.Client.OOBE_cw5n1h2txyewy\OobeHostApp.exe
           Package Family Name: (not restricted - any package family)
           Package ID: (not restricted - any package)
           User: (not restricted - all users)
           Local User Authorization List: (not restricted - any local user)
           Local Addresses Constraints: (not restricted - any address)
           Remote Addresses Constraints: (not restricted - any address)
           Target Address Constraints: (not restricted by address subnets or ranges)
           Protocol: UDP
           Local Port Constraints: None
           Remote Port Constraints: None
           Local Ports: 7000
           Remote Ports: (not restricted - any port)
           ICMP Type/Code Constraints: (not applicable to UDP)
           Action: Allow (matching block rules take precedence)
           Status: Enabled
           Equivalent to Public rules: 1
             - Rule Name: ms-resource:productpkgdisplayname, RuleId: {79466DCF-7599-4FF3-8847-33518179555F}, Enabled
```

A match that ignored Local Subnet ends with `, matches only when the Local Subnet address keyword is ignored`; a disabled match says `Disabled`.

### JSON with `-verbose`

Each group adds `ruleLists`, one entry per target that has rules, in console order (`application`, `system`, `service`, `no_application_or_service`):

```json
"ruleLists": [
  {
    "target": "application",
    "rules": [
      {
        "ruleId": "{7AC84420-0820-4329-80D4-251BA45C20E8}",
        "name": "ms-resource:ProductPkgDisplayName",
        "enabled": true,
        "action": "allow",
        "targetsLocalUser": false,
        "contents": {
          "description": "ms-resource:ProductPkgDisplayName",
          "localService": "(not restricted - any service)",
          "application": "C:\\Windows\\SystemApps\\MicrosoftWindows.Client.OOBE_cw5n1h2txyewy\\OobeHostApp.exe",
          "packageFamilyName": "(not restricted - any package family)",
          "packageId": "(not restricted - any package)",
          "user": "(not restricted - all users)",
          "localUserAuthorizationList": "(not restricted - any local user)",
          "localAddressConstraints": "(not restricted - any address)",
          "remoteAddressConstraints": "(not restricted - any address)",
          "targetAddressConstraints": "(not restricted by address subnets or ranges)",
          "protocol": "UDP",
          "localPortConstraints": "None",
          "remotePortConstraints": "None",
          "localPorts": "7000",
          "remotePorts": "(not restricted - any port)",
          "icmpTypeCodeConstraints": "(not applicable to UDP)"
        },
        "matchedPublicRules": [
          {
            "ruleId": "{79466DCF-7599-4FF3-8847-33518179555F}",
            "name": "ms-resource:ProductPkgDisplayName",
            "enabled": true,
            "matchIgnoredLocalSubnet": false
          }
        ]
      }
    ]
  }
]
```

Rule entries also have the package identity fields of Review 9 when the rule names a package. `matchedPublicRules` is only on `equivalent_to_public` entries.

### Console and JSON agreement

Both outputs are written from the one `InboundProfileAnalysis` result, use the same group names and the same matched rules, and describe the comparison policy the same way. The console prints the normalized (lowercased) rule name; the JSON `name` keeps the original spelling. The JSON adds the rule IDs of the analyzed rules, `targetsLocalUser`, the `action` of each rule, zero counts, and the comparison policy as structured fields.

## Review 11: resolved rule names

Status: implemented and tested 2026-11-29 on top of `07ff146`, committed as `95acc5b` on 2026-11-30 (TESTING-PLAN.md). Requested as bug-hunter BH-1 in the Review 10 round.

Many built-in rules store their name or description as an indirect string such as `@FirewallAPI.dll,-28502`: a module path and a string-table resource ID. FwDiagnose already resolved these for the console, but silently kept the raw text when the resolution failed, and the JSON wrote only the raw text.

### Agreed decisions

| # | Topic | Decision |
|---|---|---|
| 1 | Resolution result | `GetResolvedRuleText` (`NormalizedFirewallRule.cpp`) returns an owned `RuleTextResolution`: the raw text, the resolved text in its original case, a status (`Absent`, `NotIndirect`, `AppxResource`, `Resolved`, `Failed`), the failure, and the error. Each `NormalizedFirewallRule` keeps one for its name and one for its description (`rule_text`). |
| 2 | What is not resolved | Plain text (resolved equals raw), AppX `@{...ms-resource://...}` names (skipped as before, resolved equals raw), and absent text (null raw and null resolved). None of these is a failure. |
| 3 | Syntax | `@<path>,<id>`, split at the last comma. The path must not be empty; the ID must be an optional `-` followed by ASCII digits, at most 65535, with nothing else (no `+`, whitespace, or trailing characters). The whole reference is checked before anything is loaded. |
| 4 | Failure codes, in precedence order | `string_resource_invalid_reference` (no error), `string_resource_path_expansion_failed`, `string_resource_dll_load_failed`, `string_resource_not_found` (`LoadStringW` returned 0). The first that applies is reported, with the failing call's error as an HRESULT. |
| 5 | Loading | Unchanged: `ExpandEnvironmentStringsW`, `LoadLibraryExW` with `LOAD_LIBRARY_AS_DATAFILE`, and `LoadStringW`, so the system's language and MUI handling apply. The string is copied by its length before the module is freed. Allocation failures and unexpected exceptions propagate; they are not reported as resolution failures. |
| 6 | JSON rule entries | Every rule entry keeps the raw `name` and adds `resolvedName`, `description`, `resolvedDescription`, and on failure `nameResolution` or `descriptionResolution` (`{ "status": "failed", "diagnostic": {...} }`). This covers the rule-status `rules`, the application, package, and SID-owner lists, duplicate sets, inbound rule lists and matched Public rules, and `-clean-rules` actions, their `rules`, and `keptRule`. |
| 7 | Always reported | Most rule lists are written only with `-verbose`, so each analyzed store also has `ruleTextResolutionFailures`, with and without `-verbose`, and the console prints the same list whenever it is not empty. |
| 8 | Console | A failed name or description prints as its raw text followed by ` (string resource resolution failed: <code>)`, escaped like all rule text. `NormalizedFirewallRule::PrintRule` prints the resolved name and description in their original case instead of the raw `FW_RULE` text. |
| 9 | Keys | The comparison and grouping key is the normalized resolved text, or the normalized raw text when the resolution failed; never escaped text or the marker. Duplicate sets, duplicate keep choices, `filterRankings.ruleName`, and the sort orders are unchanged for existing rules. |
| 10 | Inbound contents | `contents.description` of `-analyze-inbound-rules` stays the console presentation value (resolved, or raw on failure, or `(none)`); the raw and resolved fields are on the rule entry. The console adds the marker to the Description line. |
| 11 | Detached findings | Findings and cleanup records copy the resolution (`ruleText`), and the console name (`displayName`) is now an owned string, because the rules are reordered before some findings are written. |
| 12 | Keep choices | `keepChoice.choices` stay the console labels without the marker, so their values do not change; the failure is on the action's `rules[].nameResolution`, matched through `choiceRuleIds`. |

### Console

The failures are printed after the store's rule-status analysis (`-analyze-rules`, `-clean-rules`) or after its inbound analysis (`-analyze-inbound-rules`), with and without `-verbose`. Example with a rule whose name names a missing module and whose description names a missing string:

```text
  * Rule names or descriptions whose string resource could not be resolved: 2
   - RuleId: {6B1D3C2A-0000-4000-8000-000000000001}  Name: @missing.dll,-28502 (string resource resolution failed: string_resource_dll_load_failed) (0x8007007e)
   - RuleId: {6B1D3C2A-0000-4000-8000-000000000001}  Description: @FirewallAPI.dll,-65000 (string resource resolution failed: string_resource_not_found) (0x80070716)
```

Wherever the rule is named (rule labels, `PrintRule`, the application, SID-owner, duplicate, inbound, and deletion lines), the name is `@missing.dll,-28502 (string resource resolution failed: string_resource_dll_load_failed)`. Nothing is printed when every name and description resolved.

### JSON

The rule entry (field order: `ruleId`, `name`, `resolvedName`, `nameResolution`, `description`, `resolvedDescription`, `descriptionResolution`, then the existing fields):

```json
{
  "ruleId": "{6B1D3C2A-0000-4000-8000-000000000001}",
  "name": "@missing.dll,-28502",
  "resolvedName": null,
  "nameResolution": {
    "status": "failed",
    "diagnostic": {
      "severity": "warning",
      "code": "string_resource_dll_load_failed",
      "message": "The module named in the string resource reference could not be loaded.",
      "operation": "load_string_resource_module",
      "subject": { "property": "name" },
      "error": { "domain": "hresult", "code": 2147942526, "hex": "0x8007007E" }
    }
  },
  "description": "@FirewallAPI.dll,-65000",
  "resolvedDescription": null,
  "descriptionResolution": {
    "status": "failed",
    "diagnostic": {
      "severity": "warning",
      "code": "string_resource_not_found",
      "message": "The string resource could not be loaded from the module named in the reference.",
      "operation": "load_string_resource",
      "subject": { "property": "description" },
      "error": { "domain": "hresult", "code": 2147944214, "hex": "0x80070716" }
    }
  }
}
```

The store record, after `cleanup` and before `ruleCount`:

```json
"ruleTextResolutionFailures": [
  {
    "ruleId": "{6B1D3C2A-0000-4000-8000-000000000001}",
    "field": "name",
    "raw": "@missing.dll,-28502",
    "diagnostic": { "...": "as in nameResolution" }
  },
  {
    "ruleId": "{6B1D3C2A-0000-4000-8000-000000000001}",
    "field": "description",
    "raw": "@FirewallAPI.dll,-65000",
    "diagnostic": { "...": "as in descriptionResolution" }
  }
]
```

- Entries are sorted by rule ID with `NormalizedString::AlphabeticalCompare` (a null ID first), the name before the description. The list is empty (`[]`) when nothing failed.
- A `string_resource_invalid_reference` diagnostic has `operation: "parse_string_resource_reference"` and no `error`.
- As in the other diagnostics, the keys inside `diagnostic` are not in a fixed order.
- A resolution failure is a warning about the rule, not a failure of the tool: it does not make the store or the result `partial`.

### On a typical machine

`FWEnumFirewallRules` is called with `FW_ENUM_RULES_FLAG_RESOLVE_NAME` and `FW_ENUM_RULES_FLAG_RESOLVE_DESCRIPTION`, so the API resolves most indirect strings before FwDiagnose sees them. On the development machine (269 rule entries in the verbose `-analyze-rules` JSON) every name and description was plain text or an AppX resource name, none failed, and the console output was byte-for-byte unchanged. The JSON changed only by the added fields.

### Review round

- The build had no warnings, all three test executables passed, and the read-only `-analyze-rules -json` runs, with and without `-verbose`, completed. The verbose JSON had 269 rule entries, each with `resolvedName` and `resolvedDescription` and none with a resolution diagnostic, and every analyzed store's `ruleTextResolutionFailures` list was empty.
- V-1 (Low): the new `ReturnJsonRuleTextDiagnosticObject` uses the `Return` prefix. Accepted by the user and deferred to the `Return` to `Get` rename (JSON-OUTPUT-PLAN.md, What to do next, item 4).
- SR-1 (Low, predates this change): string-resource paths are not restricted to local files before `LoadLibraryExW`. Dropped by the user's decision on 2026-12-05: FwDiagnose does not check whether a referenced file is local or remote; it resolves whatever the rule specifies and reports the string or an error (JSON-OUTPUT-PLAN.md, What to do next, item 6).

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

Pending: the tester-owned tests and the review round are next.
