# FwDiagnose command line

```text
FwDiagnose.exe [options] [-verbose] [-json <path>]
```

Option names are case-insensitive and use a single leading `-`. With no arguments, the tool prints usage and returns `E_INVALIDARG`.

## Options

### Firewall rules

| Option | Effect |
|---|---|
| `-analyze-rules` | Prints the active configuration of each firewall profile, then analyzes each of the 10 policy stores: rule status (partially ignored, ignored, parsing, semantic, runtime, and unknown errors), missing application files, missing app packages, unresolved SID owners, the top rule names by WFP filter count and by filter-condition count (3, or 10 with `-verbose`), and duplicates. |
| `-clean-rules` | Runs the same analysis and prompts to delete problem rules. Opens stores read/write, except Group Policy, RSOP, static and configurable Windows Service Hardening, and MDM, which cannot be modified locally: those are opened read-only and skipped entirely, including their analysis. |
| `-analyze-inbound-rules` | Classifies inbound allow rules in each store by profile. |

`-clean-rules` deletes in this order within each store: rules with missing applications, rules with unresolved SIDs or no local profile, then duplicates.

On 64-bit Windows, the 32-bit build skips the check for missing application files and says so, because redirection would make existing files look missing. Use the 64-bit build for that check.

Prompts accept `y` (delete this one), `n` (keep it), `s` (skip the rest of this category in this store), and `a` (delete the rest of this category in this store without asking). For duplicates, `y` deletes all but one. If the duplicates have different names, a second prompt asks which name to keep; rules without a name are listed by the rule ID of the first of them. Each choice is followed by `[rule id: <ID>]`, the rule ID of the rule that choice keeps, so names that print alike on the console can be told apart. Every prompt asks again until it gets a valid answer. At the console that includes the end of input (Ctrl+Z): it is not an answer, so the question is asked again. When input is redirected from a file, a pipe, or `NUL` and runs out, no answer can come, so nothing further is deleted: that prompt counts as `s`, or leaves that group of duplicates alone. `-remove-callouts` prompts the same way, and redirected input that runs out answers `n`.

Under `-clean-rules`, the SID-owner analysis leaves out rules the missing-application phase already deleted, so it reports what is prompted next. Filter rankings come from the WFP filters read once before any deletion, so they still include rules deleted earlier in the run.

`-analyze-inbound-rules` details:

- It covers inbound Allow and Allow-bypass rules, enabled and disabled, and counts them separately.
- Rules are grouped as Private only, Domain (without Public), or Public (with any other profile).
- A Private or Domain rule equivalent to a Public rule moves to a fourth group, "Equivalent to Public". Equivalence compares rule content between rules with the same target (application, System, NT Service, or neither): it ignores rule ID, name, description, schema version, profiles, and enabled state, compares text without regard to case, and for Private rules also ignores the Local Subnet keyword. Because enabled state is ignored, the matching Public rule may be disabled, so the rule is not necessarily open on Public networks.
- `-verbose` lists the rules by target, sorted by name and then rule ID, and lists every Public rule each Equivalent to Public rule matches.
- Rules deleted earlier in the same run by `-clean-rules` are left out, and the console says how many.
- This is an analysis classification; the rules are not changed.
- The output does not depend on the order the rules were read in, or on `-analyze-rules` or `-clean-rules` running first. Review 10 in [JSON-REVIEWS-ARCHIVE.md](JSON-REVIEWS-ARCHIVE.md#review-10--analyze-inbound-rules) has examples of both outputs.

### Shields Up

| Option | Effect |
|---|---|
| `-enable-shields-up` | Blocks all inbound traffic on all three profiles. |
| `-enable-shields-up:<profile>` | Same, for one profile: `public`, `private`, or `domain`. |
| `-disable-shields-up` | Clears the setting on all three profiles. |
| `-disable-shields-up:<profile>` | Same, for one profile. |

After attempting the change, the tool prints each profile's configuration, whether or not the change succeeded.

- Only one form of each option is allowed per run. You cannot pass two profiles, as in `-enable-shields-up:public -enable-shields-up:private`; run the tool twice.
- Enable and disable cannot be combined in one run, even for different profiles. The combination is an error and nothing is changed. Run the tool twice.
- A failed change is printed for that profile, and the process exits with that error.

### App packages

| Option | Effect |
|---|---|
| `-list-app-packages` | Prints every package with version, architecture, publisher, full and family names, and their derived AppContainer SIDs. |
| `-analyze-app-package-rules` | Classifies, per store, how rules reference packages: package family name, package SID, or only a name beginning with `@`. Rules are not grouped by schema version. `-verbose` adds rule IDs. |

With `-json`, either package command can be used alone, optionally with `-verbose`. Package rows and matching references are sorted deterministically in both console and JSON output. This intentionally replaces PackageManager/store enumeration order for these package commands only; it does not change callout behavior or other commands.

### WFP

| Option | Effect |
|---|---|
| `-analyze-wfp` | Prints callouts, sublayers, providers, filter totals, and each third-party callout with its filters. `-verbose` adds per-layer callouts and per-sublayer, per-provider, and per-callout counts. |
| `-wfp-events` | Subscribes to WFP net events and prints them until a console control event such as Ctrl-C. Classify drops also show the filter, callout, layer, and sublayer. Local addresses are annotated with interface details from the snapshot taken at startup. |
| `-tcpip-events` | Prints TCP/IP packet-drop ETW events (IDs 1214 transport, 1215 network, 1478 framing) until a console control event such as Ctrl-C. |

`-tcpip-events` deliberately omits noise, so its output is not every drop. It ignores:

- Transport drops to broadcast or multicast addresses, or to port 0. When the unicast-address table can be read, transport drops to addresses not on this machine are also ignored.
- Network drops where the protocol is HOPOPT, TCP, or UDP.
- Framing drops with reason code 3 (invalid Ethernet type).

"Third-party" is the tool's classification: any callout not in its built-in list. It is not a verified publisher. Each callout is classified by its own key, so the classification is the same when callout enumeration stops early.

`-analyze-wfp` prints the filters under each third-party callout in filter-ID order, also when it runs after `-analyze-rules` or `-clean-rules`. Before Review 12 the combined run printed them, and the unresolved-callout `** WARNING` lines, in the name order the rule analysis left the shared filter list in; that order change, the `-?` text, and the classification of collected callouts after a failed callout enumeration are the only console differences from `3bbf85e` (Review 12 in [JSON-REVIEWS.md](JSON-REVIEWS.md)).

### Temporary callout removal

| Option | Effect |
|---|---|
| `-remove-callouts` | Lists third-party callout drivers, prompts `y`/`n` per driver, and deletes the filters that invoke the approved drivers' callouts. Waits, then restores them. |
| `-driver <name>` | Requires `-remove-callouts`. Selects drivers by case-insensitive **substring** and **skips the confirmation prompt**, so a short name can match several drivers. |
| `-signal-restore-callouts` | Tells a waiting `-remove-callouts` instance to restore its filters. Must be the only option besides `-verbose`. |

The usage text says `-driver` must follow `-remove-callouts`, but the parser accepts either order.

Filters are restored when any of these happens:

- Enter is pressed in the waiting console.
- Another instance runs `-signal-restore-callouts`.
- A console control event such as Ctrl-C or closing the console arrives, at any point once the driver list has been shown.

The signal is the named event `FwDiagnoseCalloutsLoadedEvent`, in the session's local namespace, so run the signaling instance in the same logon session and at the same elevation.

If restoration fails, the tool prints a recommendation to reboot. See [Known issues](ARCHITECTURE.md#known-issues) for cases where restoration does not run.

### Output modifiers

| Option | Effect |
|---|---|
| `-verbose` | Adds detail to analysis output. |
| `-json <path>` | Also writes a UTF-8 JSON report, overwriting `path`. |
| `-?` | Prints usage and exits `0`, wherever it appears. Cannot be combined with `-json`. |

`-json` rules:

- It supports `-analyze-rules`, `-clean-rules`, `-analyze-inbound-rules`, either app-package command, `-analyze-wfp`, Shields Up commands, and `-verbose`; it needs at least one supported command. `-analyze-wfp` and either app-package command must be the only report-producing command, optionally with `-verbose`. Any of them combined with another report command (including `-analyze-wfp` with `-wfp-events`, or `-analyze-wfp` twice) is rejected with `E_INVALIDARG` before the output file is created or truncated and before data is collected. Without `-json`, existing package-command early-exit behavior is unchanged.
- The path is the next argument and cannot begin with `-`. `-json` may appear only once.
- `-analyze-rules` and `-clean-rules` are fully exported: firewall-profile configuration, and per store the rule status, application, app-package, and SID-owner analyses, filter rankings, duplicate analysis, and, for `-clean-rules`, the deletion history (`cleanup`) and a `cleanupSummary`. Rule entries include the rule's package (`packageId`, `packageIdSource`, `packageFamilyName`). `-analyze-inbound-rules` is fully exported as its own result (`analyze_inbound_rules`), with an `inboundRuleAnalysis` section per store. A Shields Up change is fully exported as `shields_up_change`: the firewall-profile configuration read back after the change (`data.firewallProfiles`) and `data.change`, with the requested state, the target profiles, and per profile the set outcome and error and the observed state (`null` when it could not be read back). `change.status` is `failed` when no set succeeded, `completed` when every set succeeded and every target was read back, and otherwise `partial`; the result is `failed` when the change is failed. See [JSON-REVIEWS.md](JSON-REVIEWS.md), Review 13.
- `-list-app-packages` reports `data.inventory`, including inventory `status`, package rows, and diagnostics. An empty successful inventory is `completed`; failed enumeration is `failed` if no rows were collected or `partial` if some rows were collected. A failed SID is JSON `null`. A family-name SID failure makes the inventory partial; a full-name SID failure is an `info` diagnostic and does not, because a full name longer than 64 characters is never a valid app-container name.
- `-analyze-app-package-rules` reports inventory separately under `data.appPackageInventory` and the reference categories under each store's `packageReferenceAnalysis`. Inventory failure does not stop reference classification, but makes the JSON result and run partial. Every configured store is included; zero-match stores have zero counts and, with `-verbose`, empty `ruleIds` arrays. Console output continues to omit zero-match stores.
- `-analyze-wfp` reports one `analyze_wfp` result: `data.collection` (status and per-object-type load diagnostics), `data.summary` (the totals and the third-party callouts, sublayers, providers, and the filters that invoke a third-party callout), and with `-verbose` every callout, sublayer, and provider with its filter counts, and `filtersWithoutProviderCount`. A callout's unknown driver name is `null` with a diagnostic (the console prints `(hidden)`). The collection is `failed` when no WFP inventory was collected (every object type failed at the start, for any reason), `partial` when any WFP object type could not be read completely but some data was collected; the result follows it. Without firewall-policy access, the result is `failed` with a `firewall_admin_access_denied` diagnostic.
- JSON support does not include `-wfp-events`, `-tcpip-events`, `-remove-callouts` or `-signal-restore-callouts`; their existing behavior, option parsing, console output, and restoration paths are out of scope and must remain unchanged.
- Each result's `status` is `completed` when all reported inventories, profiles, stores, and store sections completed and every store completed, was not present, or was skipped; `failed` when explicitly failed; and `partial` otherwise. `run.status` is `completed` when the run reached the end with exit code `0` and every result completed, `partial` if it reached the end otherwise, and `failed` if it stopped early.
- The debug trace (`g_debugOutputEnabled`, which no switch enables) is console-only. The errors it prints are in the JSON report.
- The JSON report and the console output come from the same results and never report different or contrary data. The JSON may add detail the console does not print, such as rule IDs, raw codes, and diagnostics. Rule names print normalized (lowercase) in the console; the `ruleId` and `name` of JSON rule entries keep their original spelling, while some JSON fields, such as `filterRankings.ruleName`, carry the normalized name the console prints. A name or description that is an indirect string (`@<module>,-<id>`) is resolved; JSON rule entries keep the raw text in `name` and `description` and add `resolvedName` and `resolvedDescription`. When the string cannot be resolved, the console prints the raw text followed by `(string resource resolution failed: <code>)`, each store lists these failures with and without `-verbose` (JSON: `ruleTextResolutionFailures`), and the rule entry adds `nameResolution` or `descriptionResolution` with the diagnostic.
- Each profile and store record has its own `status` and `diagnostics`, separate from the findings. Store status is `completed`, `not_present`, `not_collected`, `failed`, or `skipped` (a read-only store with rules, under `-clean-rules`).
- The file is created and truncated at startup, held open exclusively, and written only at the end. If the process dies, the file is empty.
- `-jsonl` appears in the plan but is not implemented.
- The report conforms to the JSON Schema (Draft 2020-12) in [`schemas\fwdiagnose-report.schema.json`](schemas/fwdiagnose-report.schema.json), which describes `run` and `results`. The `data` of `analyze_rules`, `clean_rules`, and `analyze_inbound_rules` is described in full, with the keys present only with `-verbose`; for the other commands only the envelope is described so far.

The JSON `run.requestedCommands` tokens for the package commands are `list_app_packages` and `analyze_app_package_rules`, and for `-analyze-wfp` it is `analyze_wfp`. Field-level details are in [JSON-OUTPUT-PLAN.md](JSON-OUTPUT-PLAN.md).

## Combining options

Most commands can be combined and run in this fixed order, regardless of the order typed:

1. `-analyze-rules` / `-clean-rules` (if both are given, it cleans)
2. `-analyze-inbound-rules`
3. Shields Up change
4. `-analyze-wfp`
5. `-wfp-events` (blocks until Ctrl-C)
6. `-tcpip-events` (blocks until Ctrl-C)

These exceptions take over the run. Options are checked in this order:

| Condition | Result |
|---|---|
| `-?` present | Prints usage and exits `0`. |
| `-signal-restore-callouts` present | Signals and exits. Any other option except `-verbose` is an error. |
| `-list-app-packages` present | Lists packages and exits. Other commands **and unrecognized arguments are ignored**. |
| `-analyze-app-package-rules` present | Analyzes and exits, same as above. |
| Any argument left unrecognized | Error, `ERROR_BAD_ARGUMENTS`. |
| `-remove-callouts` present | Runs only callout removal. Other commands are ignored. |

For JSON package and WFP reports, preflight validation rejects a package command or `-analyze-wfp` combined with another report-producing command before these early-exit branches can ignore it. `PrintUsage()` lists the supported reports and explains the combination restriction.

Passing only `-verbose` loads all data, prints nothing, and exits `0`.

## Privileges

Run elevated. The code enforces this unevenly:

| Command | Behavior when not elevated |
|---|---|
| `-analyze-wfp`, `-wfp-events` | Explicit firewall-policy access check; fails with `ERROR_ACCESS_DENIED` and a message. For `-analyze-wfp` the check runs after the WFP objects were read at startup; with `-json`, the result is `failed` with a `firewall_admin_access_denied` diagnostic and empty `data` (no `collection` or `summary`). |
| `-clean-rules` | Store open is denied; a message is printed. |
| `-analyze-rules`, `-analyze-inbound-rules`, `-analyze-app-package-rules` | A store that is denied is reported as not analyzed, and the remaining stores are still loaded. |
| Shields Up | Printed per profile, and the exit code is the error. With `-json`, each failure is that profile's `setOutcome` in `data.change`. |
| `-remove-callouts`, `-tcpip-events` | No explicit check; the underlying API calls fail. |
| `-list-app-packages` | Uses `PackageManager.FindPackages()` for all users. A failure is printed to stderr; any packages collected before the failure remain in the console output. |

Every run other than the early-exit commands also starts an ETW session to get callout driver names, which takes at least one second. Without the rights for that, an error is printed, and third-party driver names will be missing.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran to the end with no recorded failures. WFP and IP load failures and unreadable firewall profile properties are printed but do not change the exit code. |
| `E_INVALIDARG` (`0x80070057`) | No arguments, conflicting shields options, a missing `-driver` value, or an invalid `-json` usage. |
| `ERROR_BAD_ARGUMENTS` (160) | Unrecognized argument. |
| `ERROR_INTERNAL_ERROR` (1359) | The restore event could not be opened, or an unexpected `std::exception`. |
| Other | The `HRESULT` from an uncaught WIL error, or the first failure recorded during the run: a Shields Up change, a rule deletion, a filter restoration, or a firewall store or app-package load that an analysis depended on. The run continues after a recorded failure. |

Declining a prompt in `-clean-rules` or `-remove-callouts` is not a failure. A `-clean-rules` run returns an error if any single deletion failed, even if others succeeded.

## Examples

```powershell
# Health check with full detail
FwDiagnose.exe -analyze-rules -verbose

# Rule analysis with a JSON report
FwDiagnose.exe -analyze-rules -json .\report.json

# Inbound exposure, with a JSON report
FwDiagnose.exe -analyze-inbound-rules -json .\inbound.json

# Installed packages with a JSON inventory
FwDiagnose.exe -list-app-packages -json .\packages.json

# Package-reference classifications with a JSON report
FwDiagnose.exe -analyze-app-package-rules -json .\package-rules.json -verbose

# WFP callouts, sublayers, providers, and third-party callout filters, with a JSON report
FwDiagnose.exe -analyze-wfp -json .\wfp.json

# Lock down the Public profile
FwDiagnose.exe -enable-shields-up:public

# Watch drops while reproducing a problem
FwDiagnose.exe -wfp-events

# Test without one callout driver, then restore from a second console
FwDiagnose.exe -remove-callouts -driver exampledrv
FwDiagnose.exe -signal-restore-callouts
```
