# FwDiagnose command line

```text
FwDiagnose.exe [options] [-verbose] [-json <path> | -jsonl <path>]
```

Option names are case-insensitive and use a single leading `-`. With no arguments, the tool prints usage and returns `E_INVALIDARG`.

## Options

### Firewall rules

| Option | Effect |
|---|---|
| `-analyze-rules` | Prints the active configuration of each firewall profile, then analyzes each of the 10 policy stores: rule status (partially ignored, ignored, parsing, semantic, runtime, and unknown errors), missing application files, missing app packages and package-reference counts (package family name, package ID without family name, and package-like `@` names), user/target analysis across all rules (application, System, NT Service, neither, and individual-user authorization), unresolved SID owners, the top rule names by WFP filter count and by filter-condition count (3, or 10 with `-verbose`), duplicates, and inbound allow-rule exposure by profile. Read-only stores with rules (Group Policy, RSOP, static and configurable Windows Service Hardening, and MDM) print a note explaining that `-clean-rules` cannot modify them locally. |
| `-clean-rules` | Runs the same analysis (except filter rankings) and prompts to delete problem rules. Opens stores read/write, except Group Policy, RSOP, static and configurable Windows Service Hardening, and MDM, which cannot be modified locally: those are opened read-only and skipped entirely, including their analysis (including user/target, package-reference, and inbound analyses). Requires the native 64-bit build on 64-bit Windows: a 32-bit WOW64 process rejects `-clean-rules` with `ERROR_NOT_SUPPORTED` (`50`), naming the native 64-bit build, before any `-json` or `-jsonl` file is created. |

`-clean-rules` deletes in this order within each store: rules with missing applications, rules with a package family name confirmed as a package that is not installed, rules with unresolved SIDs or no local profile, then duplicates. Rules that reference a package only by package ID (SID) are never offered for deletion. A package-family-name rule is offered only when its name has the MSIX `<Name>_<PublisherId>` shape, the run has verified complete system-wide AppContainer coverage, and targeted checks against installed packages (all users and package types), provisioned packages, and live AppContainers confirm it is not installed before both the prompt and the deletion; any flagged rules that cannot be confirmed are withheld and summarized once per store. On native `x64` (`AMD64`) systems, `GetAppContainerCoverage` returns `Complete` after VM fixture `F-AC` proved logged-off user AppContainer enumeration; on `ARM64` (including emulated `x64`), `GetAppContainerCoverage` remains `Unresolved` (report-only: flagged package-family-name rules are withheld with `missing_package_not_confirmed` and not offered for deletion) until probed there. In 32-bit WOW64 processes, `-clean-rules` is rejected before any store is opened, so `GetAppContainerCoverage` is not reached on WOW64 in production and `x86` `F-AC` probing is not needed.

For `-analyze-rules` on `x64` Windows, a 32-bit (`x86`) build resolves `%ProgramFiles%`, `%CommonProgramFiles%`, and `%PROCESSOR_ARCHITECTURE%` to their native 64-bit equivalents and temporarily disables WOW64 filesystem redirection per lookup so application-file checks match the 64-bit build. On `ARM64` Windows, a 32-bit build still skips the check for missing application files and says so until probed there.

Prompts accept `y` (delete this one), `n` (keep it), `s` (skip the rest of this category in this store), and `a` (delete the rest of this category in this store without asking). For duplicates, `y` deletes all but one. If the duplicates have different names, a second prompt asks which name to keep; rules without a name are listed by the rule ID of the first of them. Each choice is followed by `[rule id: <ID>]`, the rule ID of the rule that choice keeps, so names that print alike on the console can be told apart. Every prompt asks again until it gets a valid answer. At the console that includes the end of input (Ctrl+Z): it is not an answer, so the question is asked again. When input is redirected from a file, a pipe, or `NUL` and runs out, no answer can come, so nothing further is deleted: that prompt counts as `s`, or leaves that group of duplicates alone. `-remove-callouts` prompts the same way, and redirected input that runs out answers `n`.

Under `-clean-rules`, the SID-owner analysis leaves out rules the missing-application and missing-package phases already deleted, so it reports what is prompted next. `-clean-rules` does not print filter rankings. When a store had duplicate sets before cleanup, `-clean-rules` prints the count of duplicate sets and rules remaining after duplicate deletion (computed from the in-memory rules, without re-enumerating the store).

Per-store analysis details in `-analyze-rules` and `-clean-rules`:

- **App-package references**: During missing-package checks, each rule's `packageId` (`wszPackageId`) and `packageFamilyName` (`wszPackageFamilyName`) are evaluated per reference against `PackageManager` first and then against registered AppContainers from `NetworkIsolationEnumAppContainers`. Matched references on the same rule (for example non-packaged Win32/system AppContainers) are coalesced into one `matchedAppContainerRules` entry (counted once and, with `-verbose`, listed separately with their AppContainer name, SID, user SID, and binary paths), and any matched reference prevents `-clean-rules` from offering the rule; an unmatched sibling reference on that rule stays in `missingPackageRules`. If `NetworkIsolationEnumAppContainers` fails while `PackageManager` succeeded, a warning is printed and remaining unmatched rules are kept in the missing-package lists marked as not checked against registered AppContainers (`-clean-rules` still protects them). After missing-package checks, each store prints counts of rules with a package family name, rules with a package ID (SID) and no package family name, and rules with neither whose name begins with `@` (package-like names). The three categories are exclusive, in that precedence, and are still printed even when installed packages could not be loaded. Under `-verbose`, matching rules are listed under each count sorted by name and then rule ID.
- **User analysis of firewall rules**: Counts all rules in the store (inbound and outbound, allow and block) across four exclusive targets — specific applications, System (drivers), an NT Service, or neither — plus a separate count of rules targeting an individual user. "Targeting an individual user" checks `wszLocalUserAuthorizationList` (the local users authorized by the rule), which is distinct from `wszLocalUserOwner` (the SID owner checked by the SID-owner analysis).
- **Inbound analysis of firewall rules**: Runs last for each store and classifies inbound Allow and Allow-bypass rules (enabled and disabled, counted separately) by profile:
  - Rules are grouped as Private only, Domain (without Public), or Public (with any other profile).
  - A Private or Domain rule equivalent to a Public rule moves to a fourth group, "Equivalent to Public". Equivalence compares rule content between rules with the same target (application, System, NT Service, or neither): it ignores rule ID, name, description, schema version, profiles, and enabled state, compares text without regard to case, and for Private rules also ignores the Local Subnet keyword. Because enabled state is ignored, the matching Public rule may be disabled, so the rule is not necessarily open on Public networks. The equivalence note prints once per run, under the heading of the first store that has at least one inbound allow rule.
  - `-verbose` lists the rules by target, sorted by name and then rule ID, and lists every Public rule each Equivalent to Public rule matches.
  - Under `-clean-rules`, rules deleted earlier in the same store are left out, and the console says how many.
  - This is an analysis classification; the rules are not changed, and the output does not depend on rule enumeration order.

### Removed commands

`-analyze-inbound-rules` and `-analyze-app-package-rules` have been removed because their analyses are now part of `-analyze-rules` (and `-clean-rules` for writable stores). Passing either flag prints a message naming `-analyze-rules` as the replacement, prints usage, and exits with `ERROR_BAD_ARGUMENTS` (160) before any `-json` file is created (unless `-?` is also passed, which prints usage and exits `0`).

### Shields Up

| Option | Effect |
|---|---|
| `-enable-shields-up` | Blocks all inbound traffic on all three profiles. |
| `-enable-shields-up:<profile>` | Same, for one profile: `public`, `private`, or `domain`. |
| `-disable-shields-up` | Clears the setting on all three profiles. |
| `-disable-shields-up:<profile>` | Same, for one profile. |

After attempting the change, the tool prints each profile's configuration, whether or not the change succeeded.

- Shields Up (`-enable-shields-up`, `-disable-shields-up`) remains supported in 32-bit WOW64 processes as an explicit safe exception alongside `-signal-restore-callouts` and the read-only commands (`-analyze-rules`, `-analyze-wfp`, `-list-app-packages`, `-wfp-events`, `-tcpip-events`).
- Only one form of each option is allowed per run. You cannot pass two profiles, as in `-enable-shields-up:public -enable-shields-up:private`; run the tool twice.
- Enable and disable cannot be combined in one run, even for different profiles. The combination is an error and nothing is changed. Run the tool twice.
- A failed change is printed for that profile, and the process exits with that error.

### App packages

| Option | Effect |
|---|---|
| `-list-app-packages` | Prints installed packaged apps (`PackageManager`) with version, architecture, publisher, full and family names, and their derived AppContainer SIDs, followed by registered AppContainers (`NetworkIsolationEnumAppContainers` with `NETISO_FLAG_FORCE_COMPUTE_BINARIES`) labeled `[Packaged]` (with `PackageManager` registration state) or `[Non-packaged]`, showing AppContainer SID, user SID, package full name, display name, description, working directory, binary paths, and capabilities (without `-verbose`). |

With `-json`, `-list-app-packages` can be used alone, optionally with `-verbose`. Packaged-app and AppContainer rows are sorted deterministically in both console and JSON output. This intentionally replaces enumeration order for `-list-app-packages` only; it does not change callout behavior or other commands.

### WFP

| Option | Effect |
|---|---|
| `-analyze-wfp` | Prints callouts (with third-party callouts grouped by driver, showing each driver's SCM friendly name and distinct callout names), sublayers, providers, filter totals, and each third-party callout with its filters. `-verbose` adds each driver's image path and callout IDs (10 per line), per-layer callouts, and per-sublayer, per-provider, and per-callout counts. |
| `-wfp-events` | Subscribes to WFP net events and prints them until a console control event such as Ctrl-C. Classify drops also show the filter, callout, layer, and sublayer. Local addresses are annotated with interface details from the snapshot taken at startup. |
| `-tcpip-events` | Prints TCP/IP packet-drop ETW events (IDs 1214 transport, 1215 network, 1478 framing) until a console control event such as Ctrl-C. |

`-tcpip-events` deliberately omits noise, so its output is not every drop. It ignores:

- Transport drops to broadcast or multicast addresses, or to port 0. When the unicast-address table can be read, transport drops to addresses not on this machine are also ignored.
- Network drops where the protocol is HOPOPT, TCP, or UDP.
- Framing drops with reason code 3 (invalid Ethernet type).

"Third-party" is the tool's classification: any callout not in its built-in list. It is not a verified publisher. Each callout is classified by its own key, so the classification is the same when callout enumeration stops early.

`-analyze-wfp` prints the filters under each third-party callout in filter-ID order, also when it runs after `-analyze-rules` or `-clean-rules`.

### Temporary callout removal

| Option | Effect |
|---|---|
| `-remove-callouts` | Lists third-party callout drivers, prompts `y`/`n` per driver, and deletes the filters that invoke the approved drivers' callouts. Waits, then restores them. Requires the native 64-bit build on 64-bit Windows: a 32-bit WOW64 process rejects `-remove-callouts` with `ERROR_NOT_SUPPORTED` (`50`), naming the native 64-bit build, before any `-json` or `-jsonl` file is created. |
| `-driver <name>` | Requires `-remove-callouts`. Selects drivers by case-insensitive **substring** and **skips the confirmation prompt**, so a short name can match several drivers. |
| `-signal-restore-callouts` | Tells a waiting `-remove-callouts` instance to restore its filters. Must be the only option besides `-verbose`. Supported in 32-bit WOW64 processes. |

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
| `-json <path>` | Also writes a UTF-8 JSON report, overwriting `path` (for live events, spools to `<path>.spool.jsonl` and atomically replaces `path` on clean stop). |
| `-jsonl <path>` | Streams live event records (`-wfp-events`, `-tcpip-events`) as newline-delimited UTF-8 JSON Lines (cannot be combined with `-json`). |
| `-?` | Prints usage and exits `0`, wherever it appears, including with `-json` or `-jsonl`; no output file is written. |

`-json` and `-jsonl` rules:

- `-json` supports two disjoint command families:
  - **Report family**: `-analyze-rules`, `-clean-rules`, `-list-app-packages`, `-analyze-wfp`, and Shields Up commands (plus `-verbose`). `-analyze-wfp` and `-list-app-packages` must be the only report-producing command, optionally with `-verbose`.
  - **Live event family**: `-wfp-events` and `-tcpip-events` (individually or together for concurrent dual-source capture, plus `-verbose`). Repeated `-wfp-events` or `-tcpip-events` flags are deduplicated in first-seen order.
  - Mixing commands from the report family and the live event family (for example `-analyze-rules -wfp-events -json ...` or `-analyze-wfp -wfp-events -json ...`) is rejected with `E_INVALIDARG` before any file is created or truncated.
- `-jsonl` supports **only** `-wfp-events`, `-tcpip-events`, and `-verbose` (at least one event command required). Combining `-jsonl` with `-json` or with any non-event command is rejected with `E_INVALIDARG` before any file is created.
- Every other command-line error (including removed commands) is also reported before any file is created or truncated: a rejected command line never creates, truncates, or modifies an output file.
- For both `-json` and `-jsonl`, the path is the next argument, cannot be empty, and cannot begin with `-`. Each flag may appear at most once.
- `-remove-callouts` and `-signal-restore-callouts` do not support `-json` or `-jsonl`; their existing behavior, option parsing, console output, and restoration paths remain unchanged.
- **File lifecycle**:
  - Report-family `-json`: the file is created and truncated once the whole command line is validated, before data is collected, and written at the end.
  - Live-event `-jsonl`: opened with `FILE_SHARE_READ` (`CREATE_ALWAYS`), which truncates any existing file at `<path>` once the command line is validated; each compact JSON line is flushed immediately so completed lines survive abrupt termination. When running elevated, write `-jsonl` and `-json` outputs to a protected, administrator-owned directory rather than a shared or untrusted directory.
  - Live-event `-json`: validates target writability without truncating `<path>`, atomically creates `<path>.spool.jsonl` (`CREATE_NEW`, refusing to overwrite an existing spool file), streams JSONL records during capture, and on clean stop assembles `<path>.<runId>.tmp`, flushes, atomically replaces `<path>`, and deletes `<path>.spool.jsonl`. On urgent console close, write/assembly error, or rename failure, `<path>` is left untouched, `<path>.spool.jsonl` is preserved, and its path is printed for recovery.
- The JSON output and the console output come from the same captured results and never report different or contrary data ([JSON-OUTPUT.md](JSON-OUTPUT.md#console-and-json-agreement)).
- `-json` output conforms to [`schemas\fwdiagnose-report.schema.json`](schemas/fwdiagnose-report.schema.json); each `-jsonl` line conforms to [`schemas\fwdiagnose-events-line.schema.json`](schemas/fwdiagnose-events-line.schema.json).
- What each command exports, and how `completed`, `partial` and `failed` statuses are decided, are in [JSON-OUTPUT.md](JSON-OUTPUT.md).

The JSON `run.requestedCommands` tokens include `list_app_packages`, `analyze_wfp`, `wfp_events`, and `tcpip_events`. Field-level details are in [JSON-OUTPUT.md](JSON-OUTPUT.md#commands).

## Combining options

Most commands can be combined and run in this fixed order, regardless of the order typed:

1. `-analyze-rules` / `-clean-rules` (if both are given, it cleans)
2. Shields Up change
3. `-analyze-wfp`
4. `-wfp-events` and/or `-tcpip-events` (when both are passed, they run concurrently through one shared event capture session until a console control event such as Ctrl-C)

These exceptions take over the run. Removed commands are rejected right after `-?` and before `-json`/`-jsonl` argument checks. `-signal-restore-callouts` without `-json`/`-jsonl` runs next (requiring only optional `-verbose`). In a 32-bit WOW64 process, `-clean-rules` and `-remove-callouts` are rejected next with `ERROR_NOT_SUPPORTED` (`50`), before `-json`/`-jsonl` command-combination validation and before any output file is created. `-signal-restore-callouts` signals only after the whole command line is validated. Options are checked in this order:

| Condition | Result |
|---|---|
| `-?` present | Prints usage and exits `0`. |
| `-analyze-inbound-rules` or `-analyze-app-package-rules` present | Prints the removed-command message naming `-analyze-rules`, prints usage, and exits with `ERROR_BAD_ARGUMENTS` (160). |
| `-signal-restore-callouts` present (without `-json` or `-jsonl`) | Signals and exits. Any other option except `-verbose` is an error (`E_INVALIDARG`). |
| `-clean-rules` or `-remove-callouts` present in a 32-bit WOW64 process | Prints that the flag is not supported in a 32-bit WOW64 process (naming the native 64-bit build), prints usage, and exits with `ERROR_NOT_SUPPORTED` (`50`) before any `-json` or `-jsonl` file is created. |
| `-list-app-packages` present | Lists packages and exits. Other commands **and unrecognized arguments are ignored** (except `-?`, removed commands, WOW64-rejected commands, and `-json` combinations, which are checked earlier). |
| Any argument left unrecognized | Error, `ERROR_BAD_ARGUMENTS`. |
| `-remove-callouts` present | Runs only callout removal. Other commands are ignored. |

For JSON package and WFP reports, preflight validation rejects `-list-app-packages` or `-analyze-wfp` combined with another report-producing command before these early-exit branches can ignore it. `PrintUsage()` lists the supported reports and explains the combination restriction.

Passing only `-verbose` loads all data, prints nothing, and exits `0`.

## Privileges

Run elevated. The code enforces this unevenly:

| Command | Behavior when not elevated |
|---|---|
| `-analyze-wfp`, `-wfp-events` | Explicit firewall-policy access check; fails with `ERROR_ACCESS_DENIED` and a message. For `-analyze-wfp` the check runs after the WFP objects were read at startup; with `-json`, the result is `failed` with a `firewall_admin_access_denied` diagnostic and empty `data` (no `collection` or `summary`). |
| `-clean-rules` | Store open is denied; a message is printed. |
| `-analyze-rules` | A store that is denied is reported as not analyzed, and the remaining stores are still loaded. |
| Shields Up | Printed per profile, and the exit code is the error. With `-json`, each failure is that profile's `setOutcome` in `data.change`. |
| `-remove-callouts`, `-tcpip-events` | No explicit check; the underlying API calls fail. |
| `-list-app-packages` | Uses `PackageManager.FindPackages()` for all users and `NetworkIsolationEnumAppContainers` for registered AppContainers. Failures are reported per section; any data collected by the other enumeration or before a failure remains in the console and JSON output. |

Every run other than the early-exit commands also starts an ETW session to get callout driver names, which takes at least one second. Without the rights for that, an error is printed, and third-party driver names will be missing.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran to the end with no recorded failures. WFP and IP load failures and unreadable firewall profile properties are printed but do not change the exit code. |
| `E_INVALIDARG` (`0x80070057`) | No arguments, conflicting shields options, a missing `-driver` value, or an invalid `-json` / `-jsonl` usage. |
| `ERROR_NOT_SUPPORTED` (`50`) | `-clean-rules` or `-remove-callouts` invoked in a 32-bit WOW64 process. |
| `ERROR_BAD_ARGUMENTS` (160) | Unrecognized argument or removed command (`-analyze-inbound-rules`, `-analyze-app-package-rules`). |
| `ERROR_INTERNAL_ERROR` (1359) | The restore event could not be opened, or an unexpected `std::exception`. |
| Other | The `HRESULT` from an uncaught WIL error, or the first failure recorded during the run: a Shields Up change, a rule deletion, a filter restoration, or a firewall store, app-package, or AppContainer load that an analysis depended on. The run continues after a recorded failure. |

Declining a prompt in `-clean-rules` or `-remove-callouts` is not a failure. A `-clean-rules` run returns an error if any single deletion failed, even if others succeeded.

## Examples

```powershell
# Health check with full detail (includes app-package references, user/target counts, and inbound exposure)
FwDiagnose.exe -analyze-rules -verbose

# Rule analysis with a JSON report
FwDiagnose.exe -analyze-rules -json .\report.json

# Installed packages with a JSON inventory
FwDiagnose.exe -list-app-packages -json .\packages.json

# WFP callouts, sublayers, providers, and third-party callout filters, with a JSON report
FwDiagnose.exe -analyze-wfp -json .\wfp.json

# Lock down the Public profile
FwDiagnose.exe -enable-shields-up:public

# Watch drops while reproducing a problem (console only, streaming JSON Lines, or assembled JSON)
FwDiagnose.exe -wfp-events
FwDiagnose.exe -wfp-events -tcpip-events -jsonl .\events.jsonl
FwDiagnose.exe -wfp-events -json .\wfp-events.json

# Test without one callout driver, then restore from a second console
FwDiagnose.exe -remove-callouts -driver exampledrv
FwDiagnose.exe -signal-restore-callouts
```
