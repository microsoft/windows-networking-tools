# FwDiagnose JSON Output Plan

## Current status and next steps

Last updated 2026-11-30, on branch `khorton/FirewallRuleAnalysis`. Review 10 (`-analyze-inbound-rules`) is at commit `c1d4855` and Review 11 (resolved rule names) at commit `95acc5b`, both pushed.

### Where we left off

- Reviews 1-7 ([JSON-REVIEWS.md](JSON-REVIEWS.md)) are implemented, tested, documented, and pushed. Every per-store analysis that `-analyze-rules` prints is now in the JSON report: `firewallProfiles`, and per store `ruleDetails`, `applicationAnalysis`, `packageAnalysis`, `userOwnerAnalysis`, `filterRankings`, and `duplicateAnalysis`.
- Each analysis lives in its own module (`ApplicationAnalysis`, `PackageAnalysis`, `UserOwnerAnalysis`, `FilterRanking`, `DuplicateAnalysis`) and returns one result that both the console text and the JSON are written from.
- All three `-clean-rules` deletions take the input stream and delete function as parameters and are tested with scripted answers and a fake delete function: `DeleteMissingAppRules` (`ApplicationAnalysis.cpp`), `DeleteUnresolvedUserAccountRules` (`UserOwnerAnalysis.cpp`), and `DeleteDuplicateRules` (`DuplicateAnalysis.cpp`). The shared `DeleteFirewallRuleFunction` type is in `RuleDeletion.h`.
- `-analyze-rules` and `-clean-rules` are fully exported (Review 9). Their results and the run can now be `completed`; only a Shields Up change keeps the `json_export_incomplete` warning and the console NOTE.
- Tests: `NormalizedStringTests`, `FirewallRulePrintTests` (1736 checks), and `ProfileJsonReportTests` all pass.
- **Fixed after resuming:** under `-clean-rules`, duplicate deletion could delete rules the user chose to keep. The missing-application and unresolved-SID phases never set `is_rule_deleted`, and duplicate analysis did not check it; copies of a duplicate share every setting, so the duplicate phase could keep a copy an earlier phase had deleted and delete the copies the user kept. Now all three phases mark the rules they delete, and `AnalyzeDuplicateRules` leaves deleted rules out of the sets (a set with one rule left is not a duplicate). `TestDuplicateAnalysisSkipsDeletedRules` and `TestDeleteDuplicateRulesSkipsDeletedRules` cover the duplicate part; `-analyze-rules` output is unchanged.
- Review 8 (`19e22a3`): `-clean-rules` reports one action per rule or set of duplicates it proposed, with the decision, approval, and outcome, per-store and total counts, and the read-only stores it skipped. The SID-owner analysis now leaves out rules deleted earlier in the run; filter rankings stay a before-cleanup snapshot.
- Review 9 (`d1201f7`): computed result and run status, interrupted stores, package identity on every rule entry, path-expansion failures, installed-package SID failures, and `missingLocalProfileRulesRecreated` ([JSON-REVIEWS.md](JSON-REVIEWS.md)).
- Review 10 (`c1d4855`): `-analyze-inbound-rules` is fully exported. The analysis moved to the `InboundProfileAnalysis` module, records every matching Public rule, sorts its lists, and leaves out rules deleted earlier in the run. Six console tests in `FirewallRulePrintTests` and three JSON tests in `ProfileJsonReportTests` cover it.
- Review 10 security fix (`c1d4855`): every command escapes control characters in firewall-rule, WFP, app-package, and other externally supplied text it prints to the console, through `GetEscapedConsoleText` (see [Console and JSON agreement](#console-and-json-agreement)). Normal text prints unchanged. Tests: `TestEscapedConsoleText`, `TestRuleTextCannotForgeConsoleLines`, `TestInboundRuleTextCannotForgeConsoleLines`, and `TestInboundRuleTextIsEscapedOnlyOnTheConsole`.
- Review 11 (`95acc5b`): rule names and descriptions that are indirect strings are resolved, and every JSON rule entry carries `resolvedName` and `resolvedDescription`, plus `nameResolution` or `descriptionResolution` when resolution fails. Each analyzed store lists its failures in `ruleTextResolutionFailures` ([JSON-REVIEWS.md](JSON-REVIEWS.md)).

### What to do next, in order

1. **Review 10 commit** (done): committed and pushed as `c1d4855` on 2026-11-29 after review round 3 passed.
2. **Resolved rule names in the JSON** (requested 2026-11-29; bug-hunter BH-1 in the Review 10 round): done, committed and pushed as `95acc5b` on 2026-11-30 (Review 11 in [JSON-REVIEWS.md](JSON-REVIEWS.md)). Indirect names and descriptions such as `@FirewallAPI.dll,-28502` are resolved by `GetResolvedRuleText` (`NormalizedFirewallRule.cpp`), which returns the raw text, the resolved text in its original case, and a status with a stable failure code. Every JSON rule entry keeps the raw `name` and adds `resolvedName`, `description`, `resolvedDescription`, and, on failure, `nameResolution` or `descriptionResolution`. Every analyzed store has an always-written `ruleTextResolutionFailures` list, and the console prints the same failures with and without `-verbose`. The regression tests and the review round are done.
3. **The other commands**, one review each, in this order: `-list-app-packages`, `-analyze-app-package-rules`, `-analyze-wfp`, Shields Up outcomes, and callout removal and restoration.
4. **Rename `Return` functions to `Get`** (requested 2026-11-29). Functions that return a value use the `Get` prefix. Rename every existing `Return...` function in FwDiagnose and its tests, for example `ReturnJsonResultObject` in `ProfileJsonReport.cpp`, in one commit with no behavior change, and check that the build and all three test executables still pass. This includes `ReturnJsonRuleTextDiagnosticObject` (`ProfileJsonReport.cpp`), which Review 11 added with the old prefix; the user deferred its rename to this cleanup (Review 11 round, finding V-1).
5. **Exception-safety and test follow-ups** (Review 10, round 3, all Low or suggestions):
   - `WriteWfpFilters` is still `noexcept` (`WfpFilters.cpp` and `WfpCounters.h`), but with `-verbose` it calls `PrintSublayerFilterDetails` and `PrintProviderFilterDetails`, which allocate. Remove `noexcept` as was done for the other three `Write*` functions. Its only caller, `OutputWfpDetails`, runs inside the `wmain` handlers.
   - `RestoreDeletedFilters` (`WfpCallouts.cpp`) still calls `GuidToString(filter->providerContextKey)` without a guard in the `FWP_E_PROVIDER_CONTEXT_NOT_FOUND` prints. If that allocation throws, the restore stops partway through. Guard it the same way as the session-name print.
   - Add synthetic WFP event and object tests with CR, LF, and terminal escape sequences, so the WFP printers' escaping is tested directly.
   - Not yet checked (noticed 2026-11-30): the `-analyze-inbound-rules` console total line may count only the last store analyzed. Confirm it from the source before changing anything.
6. **Restrict string-resource loading to local paths** (Review 11 round, finding SR-1, Low; the behavior predates Review 11). FwDiagnose usually runs elevated, and `LoadStringResourceModule` (`NormalizedFirewallRule.cpp`) passes the expanded path from a rule's name or description to `LoadLibraryExW` without checking it. A UNC path would make the process connect and authenticate to a remote host (an NTLM relay risk). Writing such a rule normally needs administrator rights. As a separate hardening change, reject UNC and other remote paths before loading, report them with a stable failure code, and test with the injected loader. Consider adding `LOAD_LIBRARY_AS_IMAGE_RESOURCE` only after checking that language and MUI resolution are unchanged.
7. **Later:** `-jsonl` for `-wfp-events` and `-tcpip-events` (sections 4-6), and formal JSON Schema files (section 7, step 1).

### How each review is done

1. Propose the console and JSON design (a worked example like Reviews 1-7), and get the user's approval before coding.
2. Put the analysis in its own module that returns a result. Write both the console text and the JSON from that result, never by querying again. The two outputs must agree (see [Console and JSON agreement](#console-and-json-agreement)).
3. Add console tests to `tests\FirewallRulePrintTests.cpp` and JSON tests to `tests\ProfileJsonReportTests.cpp`. Use synthetic rules only; never change the machine's firewall state. Check that the console and the JSON written from the same result report the same counts, classifications, and rules.
4. Build the solution, run the three test executables, and compare live read-only output before and after the change. Run every baseline command in README.md, [Resuming development](README.md#resuming-development), plus the command the review changes, each with and without `-verbose`, and save the output under a git-ignored folder such as `x64\Debug\review-<short hash>\`. The independent build-and-test check in the review round runs the same list of commands. Commands that change firewall or WFP state (`-clean-rules`, Shields Up, callout removal) run only on a test machine, with the user's approval.
5. Add a Review section to [JSON-REVIEWS.md](JSON-REVIEWS.md) and update COMMAND-LINE.md, ARCHITECTURE.md, and TESTING-PLAN.md.
6. In the review commit, update "Where we left off" and "What to do next" above and the TESTING-PLAN.md status, so the next session does not start from stale status. A commit cannot contain its own hash, so record the new commit hash (in "Where we left off" and in the README.md "Documentation" paragraph) in a docs-only follow-up commit right after it.
7. Commit only when the user asks. The user pushes.

### Squad agents for each step

Every round that changes code ends with an independent review by **vault** and **bug-hunter**, plus the mandatory **security-sdl** gate. No agent reviews its own work.

| Step | Agents |
|---|---|
| Resume | No agent: run every command in README.md, [Resuming development](README.md#resuming-development): the build, the three test executables, and the read-only baseline commands with and without `-verbose`. |
| Deletion bug (done) | **forge** fixed it; **tester** wrote the duplicate-phase tests; reviewed by vault, bug-hunter, and security-sdl. |
| Testable deletions (done) | **forge** added the parameters and moved the functions; **tester** wrote the scripted-answer tests; reviewed by vault, bug-hunter, sal-contracts, and security-sdl. |
| Review 8 (done) | **cipher** proposed the design; **forge** implemented it; **tester** wrote the tests; reviewed by vault, bug-hunter, and security-sdl. |
| Review 9 | **forge** audited for unexported output and implemented the design; **tester** wrote the tests; reviewed by code-review and security-review. |
| Review 11 (done) | **cipher** proposed the design; **forge** implemented it; **tester** wrote the tests; reviewed by vault, bug-hunter, and security-sdl. |
| 3. Other commands | **forge** and **tester** for each; for callout removal, **sal-contracts** also checks the filter lock and the `TerminateProcess` exit path. |
| Later | **sal-contracts** for thread-safe `-jsonl` event recording; **vm-deployer**, only with approval, for the firewall-changing tests (TESTING-PLAN Phases 3-4). |

Follow `.github/copilot-instructions.md`: tabs, CRLF, no BOM; format only the changed lines with clang-format; `.has_value()`; `enum class` rather than bool parameters; `NormalizedString::AlphabeticalCompare` for any sort a user sees. Every new function gets a comment banner with its purpose, its `[in]`/`[out]` parameters, and its return value, and unusual C++ constructs are explained. A function whose purpose is to return a value is named with the `Get` prefix, not `Return` (for example `GetInboundProfileCategory`, not `ReturnInboundProfileCategory`; added 2026-11-29 at the user's request). Existing `Return` names are renamed in a separate cleanup (What to do next, item 4). Source files, tests and documentation are plain ASCII (added 2026-11-29 at the user's request): non-ASCII test data is written as `\uXXXX` escapes, and prose uses ASCII punctuation (no em dashes or curly quotes).

## Agreed behavior

Add structured reporting alongside the existing console output. Do not redirect or parse console text.

- `-json <path>` writes an indented, standard JSON report and overwrites that path.
- `-jsonl <path>` optionally writes JSON Lines for live event captures.
- `-verbose` controls additional information in both the console and the file.
- Existing console output, command execution order, prompts, and event filtering remain unchanged, except where a review explicitly changes them.

### Console and JSON agreement

The console output and the JSON report must match semantically. They must never report different or contrary data.

- Both are written from the same analysis result. Every count, classification, status, finding, and rule list the console prints has the same value and meaning in the JSON, and nothing in the JSON contradicts the console.
- The JSON may add detail the console does not print, such as rule IDs, raw codes, error domains, and diagnostics. Added detail must not contradict anything the console says.
- The JSON must not leave out anything the console reports. The exceptions are a section marked with a `json_export_incomplete` warning, and the console-only debug trace (Review 9, "Not exported").
- Representation may differ without changing meaning: the console prints normalized (lowercased) rule names, and the `ruleId` and `name` of JSON rule entries keep the original spelling. Some JSON fields carry the normalized text the console prints, such as `filterRankings.ruleName`.
  - Rule text on the console is escaped. Every command passes firewall-rule text it prints (names, descriptions, application and service paths, users, owner SIDs, package names, rule IDs, and the other rule fields) through `GetEscapedConsoleText` (`NormalizedFirewallRule.*`), so a rule cannot forge console lines. The same applies to other externally supplied text: WFP object names, descriptions, and driver names (`-analyze-wfp`, `-remove-callouts`), WFP event fields (`-wfp-events`), installed-package names (`-list-app-packages` and the package analysis), interface names, and registry profile SIDs. The `-tcpip-events` fields are numbers, addresses, and codes and are printed as they are. Line feed, carriage return, and tab print as `\n`, `\r`, and `\t`; other C0 and C1 control characters, DEL, and U+2028/U+2029 print as `\uXXXX` with uppercase hex, the same form the JSON uses. Text with none of these prints unchanged. Backslashes are not escaped, because rule paths are full of them, so a literal `\n` in a rule prints the same as an escaped line feed; the JSON is the unambiguous record. Unicode format characters, such as bidirectional marks, are not escaped, because localized rule names use them. The JSON writes the original text, escaped by the JSON serializer.
  - Rule names and descriptions that are indirect strings such as `@FirewallAPI.dll,-28502` are resolved once, when the rule is loaded. The console prints the resolved text (rule names normalized, as above), and the JSON writes the raw `name` and `description` and the `resolvedName` and `resolvedDescription` in their original case. When a string resource cannot be resolved, the console prints the raw text followed by ` (string resource resolution failed: <code>)`, and the JSON has a null resolved value, a `nameResolution` or `descriptionResolution` diagnostic with the same code, and a store-level `ruleTextResolutionFailures` entry (Review 11). The comparison and grouping keys, and `filterRankings.ruleName`, use the resolved text, or the raw text when the resolution failed, never the marker.
- Wording counts too. Console explanations, notes, and headings must not claim more than the analysis computes, and they use the same terms as the JSON. For example, `-analyze-inbound-rules` uses `equivalent_to_public` in the JSON and "Equivalent to Public" in the console.
- Order a user sees must not depend on rule enumeration order, or on whether another command reordered the rules earlier in the run. Sort with `NormalizedString::AlphabeticalCompare`, and use the rule ID to break ties, in both outputs.

This plan covers every command, shared policy summaries, interactive prompts and outcomes, and all currently handled event variants. The schemas below are proposed field-level contracts; formal JSON Schema definitions are the first implementation deliverable.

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
- A shared firewall-profile snapshot can appear within the command that produced it, including its collection time.

### Representation conventions

| Data | Proposed representation |
|---|---|
| Property names | Stable `camelCase`; command/event discriminator values use `snake_case` |
| GUIDs and SIDs | Canonical strings, never names substituted for identifiers |
| 64-bit identifiers, LUIDs, weights, SA identifiers | Decimal strings to avoid precision loss in JavaScript and other JSON tools |
| Ordinary counts, ports, indices, enum codes | JSON integers with schema-defined bounds |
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
    "calloutKey": "a-guid"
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
| `userOwnerAnalysis` | SID-owner counts, unresolved owners, and missing local-profile findings (implemented; see Review 5) |
| `filterRankings` | Top rule names by WFP filter count and filter-condition count (implemented; see Review 6) |
| `duplicateAnalysis` | Number of duplicate sets and number of rules in those sets (implemented; see Review 7) |

Under `-verbose`, include the corresponding finding records and rule details, not merely their formatted names.

Two particularly important semantics:

- Duplicate membership is not the same as redundant copies. The current duplicate total includes all members of each duplicate group.
- Rule-to-filter correlation is by name, not a unique rule identifier. Export `correlationMethod: "rule_name"` and the number of rules sharing that name; do not imply an exact one-to-one mapping.

Rankings retain the current top 3 versus top 10 behavior controlled by `-verbose`.

Store identities cover all ten configured stores: Local, Group Policy, RSOP, static/configurable service hardening, static/dynamic interface isolation, application isolation, MDM, and tenant restrictions.

### `-clean-rules`

Use the analysis sections above, plus an ordered action history per store and a summary. Implemented as Review 8 in [JSON-REVIEWS.md](JSON-REVIEWS.md), which has the field-level contract.

Record:

- Duplicate deletion and which rule was selected to keep.
- Missing-executable deletion.
- Unresolved-owner and missing-local-profile deletion.
- User decisions: yes, no, skip remaining, and approve all.
- Stores skipped because they cannot be modified locally.
- Attempted, successful, failed, and skipped action counts.

Keep findings observed before an action separate from the action outcome. Do not describe a successful API return as a fresh post-cleanup inventory unless the tool actually re-enumerates.

### `-analyze-inbound-rules`

Implemented in Review 10 in [JSON-REVIEWS.md](JSON-REVIEWS.md), which has the worked example. The result command is `analyze_inbound_rules`; its `data` has `stores` and no `firewallProfiles`. Each store record has an `inboundRuleAnalysis` section with the comparison policy, `totalRuleCount`, `excludedDeletedRuleCount`, and `groups`: four classifications, in console order:

`private_only`, `includes_domain`, `includes_public`, `equivalent_to_public`.

The console names the fourth group "Equivalent to Public". Each group contains:

- Total, enabled, disabled, allow, and allow-bypass counts. There is no block count: only inbound Allow and Allow-bypass rules are analyzed, so it is always 0, and the console stops printing it.
- Counts targeting applications, System, services, neither application nor service, and individual users.
- For `equivalent_to_public`, `onlyMatchesIgnoredLocalSubnetCount`: the rules none of whose matches is exact, so they are equivalent only because the Local Subnet keyword was ignored.
- Verbose-only rule lists (`ruleLists`) grouped by target category. Each rule entry has `ruleId`, `name`, package identity, `enabled`, `action`, `targetsLocalUser`, and `contents`: the same fields, with the same values, as the console's verbose rule lines. Each `equivalent_to_public` entry lists every Public rule it matches (`matchedPublicRules`), with the matching rule's `ruleId`, `name`, `enabled`, and `matchIgnoredLocalSubnet`. The console `-verbose` output prints the same matches.

The schema must describe that this is an analysis classification, not a rewrite of the rule's configured profiles. Equivalence is a content heuristic: it ignores profiles and the enabled state of both rules, and for Private-only rules also the Local Subnet keyword. A rule can be `equivalent_to_public` while every Public rule it matches is disabled. Export the comparison policy as structured metadata, and word the console note the same way. Disabled inbound-allow rules are included and counted separately.

### `-list-app-packages`

A `packages` array containing:

`name`, structured `version` (`major`, `minor`, `build`, `revision`), `architecture`, `resourceId`, `publisher`, `publisherId`, `fullName`, `fullNameSid`, `familyName`, `familyNameSid`.

All are currently printed without requiring `-verbose`.

SID derivation failures must be distinguishable from an empty identifier. Package enumeration failure must not produce a successful empty inventory.

### `-analyze-app-package-rules`

This is a package-reference classification, not the missing-package analysis from `-analyze-rules`. It does not group rules by schema version; a rule whose version predates the PFN field is classified as having no PFN.

For each store, export three named categories with counts and verbose-only rule IDs:

1. PFN present.
2. Package SID present without PFN.
3. Package-like rule name without SID/PFN.

Use `packageLikeName` terminology for the heuristic based on names beginning with `@`; do not assert that the name proves package ownership.

### `-enable-shields-up[:profile]` / `-disable-shields-up[:profile]`

Shared `shields_up_change` result:

- Requested enabled state and target profiles.
- Per-profile set attempt, outcome, and error.
- The subsequent firewall-profile configuration currently printed by `ProcessFirewallPolicy()`.

Distinguish `requestedState`, `setOutcome`, and `observedState`. A failed readback is unknown, not false.

### `-analyze-wfp`

The report has related collections and aggregate summaries.

| Collection | Principal fields |
|---|---|
| `callouts` | Key, runtime ID, name, symbolic name, driver name, layer, third-party classification, enabled/disabled referencing-filter counts |
| `sublayers` | Key, display name, weight, classification; verbose filter counts |
| `providers` | Key, display/service name, classification; verbose filter counts |
| `filters` | Selected third-party-callout filter listings: ID, name, layer, sublayer |
| `summary` | Total/third-party object counts; total/disabled/persistent filters; enabled/disabled callout-filter counts; third-party callout-filter counts |
| Verbose breakdowns | Filters per callout, sublayer, and provider; filters without a provider |

Nonverbose JSON contains the selected third-party listings currently printed. `-verbose` adds the broader inventories and breakdowns.

Two safeguards:

- Label third-party classification as the tool's classification, not verified publisher attribution.
- Preserve unresolved references and unavailable driver names explicitly.

Full WFP filter-condition export would be a separate extension, because it is not currently printed. It also cannot safely serialize the current shallow-copied condition values after their enumeration buffers are freed. Any such extension must create owning, typed condition records while the native data is valid.

### `-remove-callouts [-driver <name>]`

Treat this as a mutation-and-restoration report, not just an inventory.

Sections:

`driverSelection`, `candidateDrivers`, `decisions`, `filterActions`, `restoration`, `diagnostics`.

Record each significant stage:

- Driver matching and approval; the supplied driver option currently uses substring matching and bypasses the per-driver prompt.
- Filter lookup.
- Ownership/security operations.
- Deletion attempt and verification.
- Restoration attempt.
- Provider-context investigation.
- Alternative-session restoration attempts.
- Final restoration outcome and any reboot recommendation.

Identify filters by both key and runtime ID. Restoration may assign a different runtime ID; do not imply the original one is permanent.

Alternative-session details should include the session identity, mode, username/display name when reported, API attempted, and outcome, never raw handles.

This path explicitly calls `TerminateProcess`. Report finalization therefore cannot rely solely on destructors or reaching the end of `wmain`.

### `-signal-restore-callouts`

A small `restore_signal` result:

`eventName`, `signalOutcome`, `error`.

It records only the signal operation. It cannot assert that the other process restored its filters.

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

Open the requested destination before executing operations. File failures must be explicit; reporting failures must never prevent restoration of removed filters.

## 7. Implementation sequence

1. Define the contracts: formal JSON Schema Draft 2020-12 definitions, representative fixtures, shared types, and a command/output/verbosity coverage matrix.
2. Add reporting infrastructure: option parsing, UTF-16-to-UTF-8 serialization, structured diagnostics, lifecycle management, and a JSON library suitable for the native build.
3. Implement finite read-only reports: packages, package-rule classification, profile configuration, rule analysis, inbound analysis, and WFP summaries.
4. Implement mutation reporting: cleanup decisions, Shields Up outcomes, signaling, and callout deletion/restoration stages.
5. Implement live captures: owned event records, thread-safe recording, disk spooling, JSON Lines, graceful stop, and explicit callback/write failures.
6. Close coverage gaps: early returns, loader failures, prompts, warnings, unsupported values, and termination paths; update command help and documentation.

Keep collection/analysis, structured reporting, and console rendering separate. Extend the existing collection and analysis paths to pass their already-retrieved values and failures to both renderers; JSON writers must not query WMI/COM, enumerate again, or independently repeat classification. For each output section, produce one semantic record and apply the same verbosity decision to both renderers. Avoid broad reformatting or unrelated changes to analysis behavior.

## 8. Acceptance criteria

The implementation should demonstrate:

- Every command works with `-json`; live commands additionally support `-jsonl`.
- Both verbosity levels preserve console behavior and equivalent file detail.
- Console and JSON never report different or contrary data; the JSON may add detail ([Console and JSON agreement](#console-and-json-agreement)).
- Output order a user sees does not depend on rule enumeration order.
- Files parse with PowerShell `ConvertFrom-Json` and `jq`, and validate against the schemas.
- Unicode, escaping, unknown enums, absent fields, and 64-bit values round-trip correctly.
- Counts, duplicate membership, top-3/top-10 rankings, and inbound classifications retain their current meaning.
- Access denial and partial enumeration never appear as successful empty inventories.
- Mutation reports distinguish decisions, attempts, successes, failures, and restoration outcomes.
- Ctrl-C and existing termination paths finalize reports where possible.
- File-write failures cannot bypass filter restoration.
- Live captures stay bounded in memory and never silently discard records.

This document is a plan, not an implementation of the feature. The design uses shared typed schemas, command-specific detail projections, matching verbosity, and separate standard-JSON versus streaming lifecycles.

## 9. Worked output reviews

The worked examples for Reviews 1-11 (console output, JSON, and the decisions each review settled) are in [JSON-REVIEWS.md](JSON-REVIEWS.md). References to "Review N" in this plan point there.
