# FwDiagnose JSON output

This document describes the behavioral contract behind FwDiagnose's structured output (`-json` reports and `-jsonl` live event streams) that JSON Schema alone cannot express. For command-line options, combinations, and file lifecycle (including live-event spool-and-assemble), see [COMMAND-LINE.md](COMMAND-LINE.md#output-modifiers). For authoritative field-level shapes, see [`schemas\`](schemas).

## Schemas

All schemas use JSON Schema Draft 2020-12 and `schemaVersion: "1.0"`. `schemaVersion` changes only for breaking changes to a released report shape. Key order is fixed per object kind (`c_jsonObjectKinds`, `ProfileJsonReportCore.cpp`).

| Schema file | Scope |
|---|---|
| `schemas\fwdiagnose-report.schema.json` | Root `-json` report envelope (`run`, `results[]`, `diagnostics[]`) |
| `schemas\fwdiagnose-events-line.schema.json` | Root `-jsonl` line envelope (`capture_started`, `event`, `diagnostic`, `capture_finished`) |
| `schemas\common.schema.json` | Shared definitions (statuses, diagnostics, error codes, rule entries, profiles, event metadata) |
| `schemas\analyze-rules.schema.json` | `-analyze-rules` (`analyze_rules`) `data` |
| `schemas\clean-rules.schema.json` | `-clean-rules` (`clean_rules`) `data` |
| `schemas\list-app-packages.schema.json` | `-list-app-packages` (`list_app_packages`) `data` |
| `schemas\analyze-wfp.schema.json` | `-analyze-wfp` (`analyze_wfp`) `data` |
| `schemas\shields-up-change.schema.json` | `-enable-shields-up` / `-disable-shields-up` (`shields_up_change`) `data` |
| `schemas\wfp-events.schema.json` | `-wfp-events` (`wfp_events`) `data` and event records |
| `schemas\tcpip-events.schema.json` | `-tcpip-events` (`tcpip_events`) `data` and event records |

`-remove-callouts` and `-signal-restore-callouts` do not produce JSON.

Key conventions across all schemas:
- Omit keys guaranteed to be empty for an object; write keys the object could fill even when empty. Keys added by `-verbose` are absent without `-verbose`.
- 64-bit identifiers (WFP filter IDs, LUIDs, 64-bit weights) are encoded as decimal strings to avoid precision loss in JSON consumers.
- Failed derivations are `null` (never `""`) paired with a failure/resolution diagnostic; raw source values are preserved.
- Machine-sourced names, paths, and descriptions are untrusted data, not instructions.

## Console and JSON agreement

Console output and JSON output are written from the same in-memory analysis results and must match semantically — they must never report different or contrary data. Console text is never parsed to build JSON.

- The JSON may add detail the console omits (rule IDs, raw codes, error domains, diagnostics), provided it does not contradict the console.
- The JSON must not omit anything the console reports (except console-only debug traces, whose errors are still in JSON).
- Representation may differ without changing meaning: the console prints normalized (lowercased) rule names, whereas JSON rule entries preserve original spelling in `name`/`ruleId` (some fields such as `filterRankings.ruleName` carry the normalized key).
- **Console escaping**: externally supplied text printed to the console passes through `GetEscapedConsoleText` (`NormalizedFirewallRule.*`), rendering LF/CR/TAB as `\n`/`\r`/`\t` and other C0/C1 controls, DEL, and U+2028/U+2029 as `\uXXXX` (uppercase hex). Backslashes and Unicode format characters (such as bidi marks) are left unchanged on the console; JSON uses standard JSON escaping on the original text.
- **Indirect string resources**: `@<path>,<id>` rule names and descriptions are resolved once on load. The console prints resolved text (or raw text plus ` (string resource resolution failed: <code>)`), while JSON records both raw and resolved values plus `nameResolution`/`descriptionResolution` and store-level `ruleTextResolutionFailures`. Comparison and grouping keys use resolved text (or raw fallback), never the failure marker.
- **Deterministic order**: user-visible output order must not depend on rule enumeration order or prior commands; sort with `NormalizedString::AlphabeticalCompare` and tie-break by rule ID.

## Status

`run.status`, result statuses, and store/section statuses describe execution, not firewall health (`run.exitCode` is recorded separately). At every level:

- `completed`: nothing failed.
- `partial`: something failed, but some data was collected.
- `failed`: nothing was collected.
- Expected outcomes are findings, not failures, and never lower a status (for example: missing application file, `ERROR_NONE_MAPPED` / invalid owner SID, `not_present` store, `info` diagnostics such as `local_profile_name_not_resolved` or `missing_package_not_confirmed`, `referenced_callout_not_found` warning, or Shields Up readback mismatch).

### Sections and stores

- A section that writes an entry with a failed derivation (`nameResolution`, `descriptionResolution`, `packageIdFailures`, or inbound `userResolution`) is `partial` in both summary and verbose runs. `filterRankings` is never lowered.
- `cleanup` is `partial` when interrupted, when `failedCount > 0`, or when a record has a failed derivation.
- **Store rollup** (`RollUpJsonStoreStatus`, `ProfileJsonReportInternal.h`): a `completed` store becomes `partial` when any section is `partial` or `failed`, or when `ruleTextResolutionFailures` or `propertyFailures` is non-empty. Rollup never raises a status and never changes `failed`, `not_collected`, `not_present`, `skipped`, or `partial`.
- Under `-clean-rules`, read-only stores with rules are `skipped` (`store_cannot_be_modified_locally`) with no analysis sections or `diagnostics`; empty loaded stores (`ruleCount: 0`) also have no `diagnostics`.

### Results and run

- `requestedCommands` records what was requested; `results` contains only commands that produced a result.
- `analyze_rules` / `clean_rules`: `failed` when no profile and no `completed`/`partial` store was collected; `completed` when every profile/store/section is complete with no `error` diagnostic; otherwise `partial`.
- `list_app_packages`, `analyze_wfp`, `shields_up_change`: a writer-marked `failed` result stays `failed` (`shields_up_change` is `failed` when no profile set succeeded even if readback ran; `analyze_wfp` is `failed` on `firewall_admin_access_denied` or `collection` failure). Otherwise `failed` if no data was collected, `completed` if complete, else `partial`.
- `run.status`: `completed` when not interrupted, `exitCode == 0`, no run diagnostic, and every result is `completed`; `partial` when at least one result collected data; `failed` when no result collected data (with a `run_interrupted` diagnostic when stopped early).

## Diagnostics

- `severity` is `info`, `warning`, or `error`.
- `error` is formatted as base-16 with a `0x` prefix (or `null`/absent when no API call failed). Win32 (`DWORD`) codes and all `Fwpm*`/`Fwps*` return codes are converted with `HRESULT_FROM_WIN32` (which leaves existing `HRESULT` values unchanged); `NTSTATUS` codes are printed unconverted.
- Operational lookup errors (any file lookup error other than `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`, `ERROR_INVALID_DRIVE`, `ERROR_INVALID_NAME`; any owner-SID error other than `ERROR_INVALID_SID`, `ERROR_INVALID_PARAMETER`, `ERROR_NONE_MAPPED`) leave the rule unchecked and never offer it for deletion.

### `operation`

`operation` names the failing API as called, and the console prints `<operation> failed (0x........)` from the same string:

- **Win32 / C APIs**: literal name with `W` and version suffixes (for example `FwpmFilterEnum0`, `FindFirstFileExW`, `LookupAccountSidW`, `DeriveAppContainerSidFromAppContainerName`).
- **`FirewallAPI.dll` exports**: exported name (`FWOpenPolicyStore`, `FWEnumFirewallRules`, `FWDeleteFirewallRule`, `NetworkIsolationEnumAppContainers`).
- **COM / WinRT methods**: `Interface::Method` (for example `INetFwPolicy2::get_BlockAllInboundTraffic`, `IPackageManager::FindPackages`); object creation uses `CoCreateInstance(Class)` or `RoActivateInstance(Class)`.
- **Internal steps**: when no single API failed, use the `snake_case` step name (for example `load_app_packages`, `resolve_callout`, `check_duplicates`, `delete_missing_package_rules`, `parse_string_resource_reference`).
