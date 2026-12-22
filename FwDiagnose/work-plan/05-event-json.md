# 05: JSON for the live event commands (`-wfp-events`, `-tcpip-events`; `-json` and `-jsonl`)

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools` (paths are relative to its root), branch `khorton/FirewallRuleAnalysis`, folder `FwDiagnose\`.
Written by a read-only planning investigator on 2026-12-12; nothing in the repository was changed, built, or run. Section numbers are kept from the combined plan this file was split from (1.x events, 2.x VM, 3.x WOW64).

Cross-workstream notes: E0 (item 12) is owned by [01](01-item12-command-line.md). Live event scenarios on the VM (S-EV1..4) are in [06-vm-e2e.md](06-vm-e2e.md). The implemented event JSON and JSONL contract this file builds on is in [JSON-OUTPUT.md (`wfp_events`, `tcpip_events`, and live event JSON lifecycle)](../JSON-OUTPUT.md#live-event-json-and-json-lines-lifecycle).

Tags: **[F]** is a fact read from source or docs (file and approximate line given). **[I]** is an inference. **[R]** is a recommendation.
Line numbers are approximate as of this branch; re-locate them by the function name before editing.

## Executor rules

These apply to every increment in this file, [06-vm-e2e.md](06-vm-e2e.md) and [07-wow64.md](07-wow64.md) ([F] `.github\copilot-instructions.md`, `RESUME.md` gates). The full [RESUME.md gates](../RESUME.md#gates-run-all-before-committing-a-pass) (all four build configurations) still apply before each commit; the x64/x86 builds below are the minimum per increment:
- Tabs, 120 columns, Allman braces, CRLF, `clang-format -i` on changed files. Use `enum class` for flags, `.has_value()` for optionals, designated initializers (`.member = value`) for aggregate/struct initialization, `static` or an anonymous namespace for file-local helpers, and `%u`/`%llu`/`%zu`/`%ls` specifiers. Print errors as `0x` hex.
- Callbacks from Windows are `noexcept` or catch at their boundary. Exceptions must never leave a WFP or ETW callback.
- The console text and the JSON are written from the same data and must agree (`JSON-OUTPUT.md`, "Console and JSON agreement").
- Every increment builds x64 Debug and x86 Debug warning-clean, and passes all four test exes plus `pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1` (and `-SelfTest` when the validator changes).
- Never change `-remove-callouts` or `-signal-restore-callouts`.

---

## Plan

### 1.1 Current state

- [F] `FwDiagnose.cpp` `RunFwDiagnose` (~228-794) runs the event commands last, in a fixed order: `ListenForWfpNetEvents` (~761, `g_runningStep` "listen_wfp_events"), then `ListenForTcpipEvents` (~767, "listen_tcpip_events"). Each blocks until Ctrl-C. If both are given, TCP/IP starts only after the WFP listener stops.
- [F] `GetWmainExitCode` (~806-857) removes `-json <path>` from the arguments and calls `InitializeProfileJsonReport` *before* `RunFwDiagnose`. It calls `FinishProfileJsonReport(exitCode, outcome)` afterwards, and `wmain` closes the report in a `scope_exit`. Item 12 (validate arguments before opening the file, [01-item12-command-line.md](01-item12-command-line.md)) was open when this was written; it is step 1 of the work order, so this workstream starts after it and the parse code is then in `CommandLine.cpp`.
- [F] `WfpEvents.cpp` `ListenForWfpNetEvents` (~1650-1740):
  - Checks `HasFirewallAdminAccess` and calls `SortFilterDetailsByFilterId`.
  - Subscribes with `FwpmNetEventSubscribe4`. The callback runs on a WFP thread and receives a `const FWPM_NET_EVENT5*` that is valid only for the duration of the callback.
  - The callback `printf`s the output of `PrintNetEventType` + `PrintNetEventHeader` + `PrintNetEventDetailedStruct` (`WfpEvents.h`, inline switch).
  - For CLASSIFY_DROP it also prints the filter (`FindFilterByFilterId`, which reloads filters once and then throws `ERROR_NOT_FOUND`, `WfpFilters.cpp` ~298), the callout (`PrintCallout`), the layer (`FwpmLayerToString`), and the sublayer (`FindSublayer`, which throws `ERROR_NOT_FOUND`, `WfpSublayers.cpp` ~397).
  - It catches `std::exception` and prints "*** An error occurred processing a NetEvent".
- [F] `PrintNetEventHeader` (`WfpEvents.cpp` ~753-1158):
  - Formats LOCAL time, not zero-padded, to whole seconds, and uses `FAIL_FAST` on a conversion failure.
  - Calls `LookupAccountSidW` live on the callback thread.
  - Calls `PrintIPInterfaceInfo(15, addr)` (`IpProperties.cpp` ~257/320, `noexcept`, built from the startup snapshot) for the local address.
- [F] The detail printers start at about these lines: MM 1161, QM 1234, EM 1257, ClassifyDrop 1324, IpSecKernelDrop 1378, IpSecDosDrop 1393, ClassifyAllow 1455, CapabilityDrop 1487, CapabilityAllow 1520, ClassifyDropMac 1553, LpmPacketArrival 1640.
- [F] `TcpipEvents.cpp` `ListenForTcpipEvents` (~506-942):
  - `StartTraceSession(L"FwDiagnose-TCPIP")` and `EnableTraceProvidersPerEventId` subscribe to provider {2F07E2EE-15DB-40F1-90EF-9D7BA282188A} for event IDs 1214 (transport), 1215 (network) and 1478 (framing) only.
  - The callback runs on ctEtwReader's `ProcessTrace` thread (`..\ctl\ctEtwReader.hpp`), reads properties with `readEventProperty`, and `printf`s directly.
  - Noise filters:
    - 1214: drops broadcast/multicast addresses, port 0, and a local address not in `GetUnicastIpAddressTable` (the table is queried on every event).
    - 1215: drops protocols 0, 6 and 17.
    - 1478: drops reason 3.
  - Missing properties print "<Failed to read 'X' from event record>". Unset optional fields print "<etw-field-not-set>".
  - `std::stoi` can throw, and `CATCH_LOG` swallows it. 1478 reads PathDirection twice.
- [F] The ctrl handlers (`WfpEvents.cpp` ~1727-1735, `TcpipEvents.cpp` ~930) both work the same way:
  - A static manual-reset event, and a `SetConsoleCtrlHandler` lambda that sets the event and returns TRUE for *every* control type.
  - The handler is never removed.
  - After the wait: WFP calls `FwpmNetEventUnsubscribe0`; TCP/IP calls `FlushTraceSession`, then `StopTraceSession` (which waits INFINITE for the trace thread), then prints "**  Exiting  **".
- [F] The JSON infrastructure:
  - It uses WinRT `Windows.Data.Json`. `JsonReport::Active()` is a singleton (`ProfileJsonReportInternal.h` ~271-362).
  - `JsonReport::Open` (`ProfileJsonReportCore.cpp` ~544) parses `c_jsonCommands` (Internal.h ~211-255), enforces exclusivity, opens the file with `CreateFileW(GENERIC_WRITE, share 0, CREATE_ALWAYS)`, and sets `schemaVersion` "1.0".
  - `Finish` (~615) computes the statuses and writes `PrettifyJson` output (~447) with the key order from `c_jsonObjectKinds` (~317-383).
  - `Timestamp()` (Internal.h ~157) returns UTC with milliseconds.
  - `JsonStatus` has no `interrupted` value. The root schema `completionStatus` (`schemas\fwdiagnose-report.schema.json` ~394) is completed|partial|failed and notes "interrupted is not written by schemaVersion 1.0".
  - `JsonCommand` (ProfileJsonReport.h) has 7 values, tied to the table by `static_assert`.
- [F] `COMMAND-LINE.md` documents `-json` and `-jsonl` for live event commands; `JSON-OUTPUT.md` and `schemas\fwdiagnose-events-line.schema.json` define the implemented `schemaVersion: "1.0"` contract:
  - the WFP event envelope (`sequence`, `eventType`, `rawEventType`, `timestamp`, `header`, `details`, `classifyDropContext`, `diagnostics`);
  - the TCP/IP event envelope (`sequence`, `eventKind`, `providerGuid`, `eventId`, `eventVersion`, `timestamp`, `clockType`, `processId`, `threadId`, `fields`, `diagnostics`);
  - JSONL records discriminated by `recordType` (`capture_started` | `event` | `diagnostic` | `capture_finished`) with top-level `schemaVersion: "1.0"`, run-global 1-based `sequence`, and UTC `timestamp`;
  - spool-then-assemble for `-json`;
  - validating the command line before creating or truncating any destination file.

### 1.2 Design decisions

#### (a) Event record model

- [R] Add `FwDiagnose\EventRecords.h` (header only, plain data, no Windows callbacks) with:
  - `struct WfpEventRecord`. Owned copies of everything printed:
    - Header fields: `FWPM_NET_EVENT_TYPE`, header flags, the raw `FILETIME`, IP version, protocol, local/remote address (16 bytes plus version), ports, scope ID, `std::vector<UINT8>` app ID blob, user SID string, `std::optional<std::wstring>` user and domain names (plus the lookup HRESULT), package SID string, enterprise ID, policy flags, effective name, and the local-interface annotation (see below).
    - A `std::variant` of per-type detail structs, one per printer listed in 1.1. Each holds integers, GUIDs, strings and byte vectors copied out of the union, never pointers.
    - `ClassifyDropContext`: filter ID, `std::optional` filter name/description, callout text, layer text, sublayer text, and the `HRESULT` for each lookup that failed.
  - `struct TcpipEventRecord`. Provider GUID, event ID, version, `EVENT_HEADER.TimeStamp` (a raw FILETIME), process/thread ID, and a kind discriminator (transport/network/framing). Typed fields each stored as `std::optional<T>` with a separate "read failed: HRESULT" or "not set" state, so the renderer can reproduce "<Failed to read...>" and "<etw-field-not-set>" exactly.
  - `struct EventDiagnostic { code (enum class), message, hresult, count }`.
- [R] Capture functions run on the callback thread, are `noexcept`, and catch internally:
  - `WfpEventRecord CaptureWfpEvent(const FWPM_NET_EVENT5&)` in `WfpEvents.cpp`. The header lookups (`LookupAccountSidW`, `PrintIPInterfaceInfo`'s interface lookup, the classify-drop filter/sublayer lookups) move here, so the record is self-contained.
  - `TcpipEventRecord CaptureTcpipEvent(const EVENT_RECORD&)` in `TcpipEvents.cpp`. The noise filters run before capture, unchanged.
- [R] Interface annotation: split `PrintIPInterfaceInfo` (`IpProperties.cpp` ~257/320) into:
  - `std::optional<InterfaceAnnotation> FindInterfaceAnnotation(addr) noexcept`, returning L2 alias/description/LUID/index/GUID/type/tunnel type, or L3 LUID/index, or "not local";
  - `std::wstring FormatInterfaceAnnotation(int spaces, const InterfaceAnnotation&)`.
  `PrintIPInterfaceInfo` becomes a wrapper with byte-identical output.
- [R] Rendering: `std::wstring RenderWfpEventConsole(const WfpEventRecord&)` and `std::wstring RenderTcpipEventConsole(const TcpipEventRecord&)` produce today's text exactly. The JSON writer builds `JsonObject`s from the same record (`WfpEventToJson`, `TcpipEventToJson` in a new `ProfileJsonReportEvents.cpp`). Both work from one record, which is how they agree.
- [I] Keep the local-time console timestamp. The JSON uses `Timestamp()`-style UTC with milliseconds from the same FILETIME. Both come from one value, so they agree in meaning.

#### (b) Thread-safe queue and writer thread

- [R] `FwDiagnose\EventSink.h/.cpp` provides `class EventSink`:
  - A bounded `std::deque<EventItem>` (`EventItem` = variant of WFP record, TCP/IP record, or diagnostic) protected by `wil::srwlock`, with `std::condition_variable_any` / `wil::unique_event` for not-empty and not-full.
  - One writer thread created with `std::thread`. It calls `wil::CoInitializeEx(COINIT_MULTITHREADED)` before any WinRT use ([F] ARCHITECTURE.md ~68: workers use the process MTA; a thread joining the MTA explicitly is harmless).
  - The writer pops items, renders the console text (`printf("%ls")`), then calls the JSON writer if one is active. Console printing therefore moves off the callback thread too, which keeps the console and the JSON in the same order.
  - Every record gets a `sequence` (uint64) at enqueue, assigned under the lock, so the order is the enqueue order.
- [R] Capacity is 10,000 items by default (`c_eventQueueCapacity`), with no CLI option in E2. A plain-data record is roughly 1-2 KB, so this is 10-20 MB at most [I].
- [R] Writer failure channel: if the writer cannot write (console or file; for example `ERROR_DISK_FULL`), it stores the first failure HRESULT, sets a `failed` state under the lock, signals the not-full and not-empty conditions and the stop event, and leaves its loop. Producers blocked on a full queue wake at once, see `failed` or `stopping`, and return without enqueuing (counted as dropped). The main thread wakes on the stop event, stops the subscription or trace, then joins the writer; the join cannot hang because the writer has already left its loop. `Stop()` returns the failure: the capture ends `failed` (written if the destination is still writable), a console error is printed, and the exit code is nonzero.

#### (c) Bounded memory and never dropping silently (f)

- [R] When the queue is full, the callback thread blocks for up to 250 ms waiting for space.
  - On timeout it does not enqueue. It increments `m_droppedSinceLastReport` and `m_droppedTotal` under the lock.
  - Before the next accepted record, the sink enqueues a `diagnostic` item `{code:"events_dropped", count:N, firstDroppedSequenceGap: <sequence the drop would have had>}`, and sequence numbers are not consumed by dropped events [R].
  - The console prints `*** N event(s) were dropped because output could not keep up`. `capture_finished.droppedCount` holds the total.
  - Shutdown drains pending loss counters: at stop, a nonzero `m_droppedSinceLastReport` (drops after the last accepted record) is emitted as a final `events_dropped` diagnostic and console warning before `capture_finished`.
  - Once stop is requested or the writer failed, a producer never waits the 250 ms: it returns at once and its event counts as dropped.
- [I] Blocking a WFP callback thread delays the BFE's delivery of other events but does not deadlock, because the writer never takes a lock the callback holds. Blocking the ETW `ProcessTrace` thread makes ETW drop events in its own buffers (EventsLost). [R] Read `EVENT_TRACE_PROPERTIES.EventsLost` with `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)` at stop, if ctEtwReader exposes the session handle, and report it as an `etw_events_lost` diagnostic. If ctEtwReader does not expose it, record a knownGap; do not modify `ctl\`, which is shared.

#### (d) `-jsonl <path>` (JSON Lines)

- [R] `-jsonl` is validated in `ParseCommandLine` (01) and the file is opened right after the whole command line is validated, before work starts (item 12's rule: no file for a rejected command line), with `CreateFileW` (`GENERIC_WRITE`, `FILE_SHARE_READ`, `CREATE_ALWAYS`, which truncates any existing file). It is UTF-8 without a BOM, with `\n` line endings, one compact JSON object per line.
- [R] Every line conforms to `schemas\fwdiagnose-events-line.schema.json` (`schemaVersion: "1.0"`) with run-global 1-based `sequence` (`1, 2, 3, ...`, no gaps), top-level UTC ISO-8601 `timestamp` (milliseconds), and `recordType` discriminator:
  - `capture_started` (single record at the start of the run): `{schemaVersion, recordType, sequence, timestamp, tool, runId, requestedCommands, verbose, contextCollectedAt}`, where `requestedCommands` is deduplicated in first-seen order.
  - `event`: `{schemaVersion, recordType, sequence, timestamp, source, event}`, where `source` is `"wfp_events"` or `"tcpip_events"` and `event` conforms to `wfp-events.schema.json#/$defs/event` or `tcpip-events.schema.json#/$defs/event`.
  - `diagnostic`: `{schemaVersion, recordType, sequence, timestamp, source, diagnostic}`, where `source` is `"wfp_events"`, `"tcpip_events"`, or `"capture"` and `diagnostic` conforms to `common.schema.json#/$defs/diagnostic`.
  - `capture_finished` (single record at the end of the run): `{schemaVersion, recordType, sequence, timestamp, status, stopReason, exitCode, eventCount, droppedCount, etwLostCount, diagnosticCount, abandonedOnCloseCount}`, where `status` is `completed|partial|failed` and `stopReason` is `ctrl_c|ctrl_break|console_close|logoff|shutdown|error`. Urgent console close (`console_close` | `logoff` | `shutdown`) writes `status: "partial"` with `abandonedOnCloseCount`.
- [R] Flush policy: `WriteFile` and `FlushFileBuffers` after every line so completed lines survive abrupt termination. The file is opened with `FILE_SHARE_READ` (`CREATE_ALWAYS`) so tailers can read while the capture runs [R — open question Q3].
- [R] Compact serializer: add `std::wstring SerializeCompactJson(const JsonValue&, JsonObjectKind)` next to `PrettifyJson` (`ProfileJsonReportCore.cpp` ~447). It walks the same `c_jsonObjectKinds` table, so the key order is identical, and emits no whitespace. Then convert to UTF-8 (the existing `-json` UTF-8 path). Add a test that `Parse(SerializeCompactJson(x))` and `Parse(PrettifyJson(x))` are equal for each conformance object.

#### (e) `-json <path>` for event commands (spool and assemble)

- [R] Opening, in one acquisition order, after the whole command line is validated (item 12):
  1. **Check the target without truncating it:** if it exists, verify it is not a directory/read-only and open with `GENERIC_WRITE` (`OPEN_EXISTING`) and close; if it does not exist, verify parent directory writability with a `FILE_FLAG_DELETE_ON_CLOSE` probe file (`CREATE_NEW`) so no stray probe file survives a crash.
  2. **Reserve the spool atomically:** `CreateFileW(<path>.spool.jsonl, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)` next to the target (same directory, so the same volume). `ERROR_FILE_EXISTS` → a clear message naming the spool, nonzero exit, and nothing else is created or truncated: a pre-existing target survives a spool collision. Holding `GENERIC_READ | GENERIC_WRITE` with `FILE_SHARE_READ` keeps exclusive write/rename/delete protection across capture and both assembly passes without a close-and-reopen TOCTOU window.
  3. The target is not held open during the capture; it is replaced by a rename at the end (see the contract below). This differs on purpose from the report commands, which open the target at start.
  - The spool holds exactly the JSONL lines from (d).
- [R] At graceful stop the writer:
  1. writes `capture_finished` to the spool and flushes while keeping the spool handle open;
  2. builds the standard report: envelope `run` as today; `results[]` gets one entry per event command, `{command:"wfp_events"|"tcpip_events", status, data:{capture:{startedAt, finishedAt, stopReason, eventCount, droppedCount, etwLostCount, diagnosticCount, abandonedOnCloseCount, contextCollectedAt}, events:[...]}, diagnostics:[...]}`;
  3. streams Pass 1 (counts & diagnostics) and Pass 2 (`events`) directly from the open spool handle (rewinding via `SetFilePointerEx`), verifying Pass-1/Pass-2 event, diagnostic, and line count parity before committing;
  4. writes to a temporary file `<path>.<runId>.tmp` in the target's directory (`CREATE_NEW`), calls `FlushFileBuffers`, closes `.tmp`, calls `MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, then closes and deletes the spool (logging a non-fatal warning to `stderr` if spool deletion fails after a successful rename).
- [R] **Target contract (Q13):** the target is either the complete report or untouched (absent, or its previous bytes). On any failure during assembly or the rename: delete the temporary file, leave the target untouched, keep the spool, print `*** JSON report could not be assembled (0x...); the events are kept in <spool>`, and exit nonzero. No failure state is written into the target (`RecordReportJsonFailure`, [F] Core, is not used on this path).
- [I] The assembly time is proportional to the number of events. A Ctrl-C handler cannot wait for an unbounded time (see (e2)). So assembly happens on the main thread after the handler returns TRUE for CTRL_C/CTRL_BREAK, and never inside the handler.

#### (e2) Termination paths

- [F] Windows rules, from the Win32 console docs:
  - For CTRL_C_EVENT and CTRL_BREAK_EVENT, a handler returning TRUE lets the process continue.
  - For CTRL_CLOSE_EVENT, the process is terminated when the handler returns, or about 5 s after the event if it has not.
  - For CTRL_LOGOFF_EVENT and CTRL_SHUTDOWN_EVENT, the process is terminated when the handler returns or after the system timeout. A process that loads user32/gdi32 may not receive these (it gets WM_QUERYENDSESSION instead).
  - [I] FwDiagnose links WinRT/COM, which may load user32 indirectly, so logoff and shutdown are best-effort.
- [R] Replace the two static handlers with one shared `EventCaptureStopper` (in `EventSink.cpp`), registered once and removed with `SetConsoleCtrlHandler(handler, FALSE)` when the capture ends:
  - CTRL_C or CTRL_BREAK: record `stopReason`, set the stop event, return TRUE. The main thread unsubscribes, drains the queue, and finalizes (`-jsonl` writes `capture_finished` status `completed`; `-json` assembles). [R] A user Ctrl-C is the *normal* way to end a capture, so it is `completed`, not `partial` (Q1).
  - CTRL_CLOSE, LOGOFF or SHUTDOWN: store `stopReason` and a deadline (now + 4000 ms) in atomics, set the stop event, wait in the handler for the "finalized" event until the deadline at most, and return TRUE.
    - **The handler does only signaling, atomics and one bounded wait**: no locks shared with the sink, no `printf`, no allocation, no file I/O.
    - The main thread does a **deadline-aware, best-effort** fast path: unsubscribe; let the writer flush queued items only while time remains (keeping a 500 ms margin); the writer then writes `capture_finished` with `status: "partial"`, `stopReason: "console_close" | "logoff" | "shutdown"`, and `abandonedOnCloseCount` for `-jsonl` (and the `-json` spool) and flushes; then main sets "finalized". If the deadline passes first (for example the writer is blocked in `WriteFile`), main detaches/abandons the writer lock-free (keeping it alive via `std::shared_ptr` without calling `Flush`/`Close`) and nothing writes concurrently with the blocked writer.
    - Two documented outcomes: **finish marker written** (the file ends with `capture_finished` `status: "partial"`), or **recoverable truncated capture** (no `capture_finished`; every complete line is valid; a last line without `\n` may be partial and is ignored by consumers and the validator, which reports `NOTE truncated capture`).
    - `-json` does NOT assemble on this path. The target is untouched (1.2(e) contract), the spool is kept, and the console prints the spool path if it can.
    - [R] A later `FwDiagnose.exe -assemble-event-spool <spool> <path>` is out of scope; note it as a follow-up (Q5).
  - A second Ctrl-C while finalizing is ignored (return TRUE), so a stuck finalization can still be killed by closing the window.
- [R] Status model:
  - For `-jsonl`, `capture_finished.status` is `completed|partial|failed` (`partial` on urgent close, drops, ETW loss, or status-lowering diagnostics). A `-jsonl` file with no `capture_finished` line was killed (TerminateProcess, crash, power loss); consumers detect this by its absence. Document that.
  - For `-json`, `results[].status` is `completed` on a graceful stop, `partial` when events were dropped, `abandonedOnCloseCount > 0`, `etwLostCount > 0`, or status-lowering diagnostics occurred (the data is incomplete), and `failed` when the subscription failed.
  - Both the report schema (`fwdiagnose-report.schema.json`) and the JSONL line schema (`fwdiagnose-events-line.schema.json`) use `schemaVersion: "1.0"` and the same `completed|partial|failed` status vocabulary (no `interrupted` status value) (Q2).
- [F] Today's handlers swallow CLOSE/LOGOFF/SHUTDOWN by returning TRUE and then let the process die. [I] So the E1 console refactor must keep console behavior identical: the same handler semantics, with the shared stopper returning TRUE.

#### (g) CLI rules

- [R] `-jsonl <path>` is accepted only with `-wfp-events` and/or `-tcpip-events`. Any other command with `-jsonl` is an argument error.
- [R] `-json` and `-jsonl` together are an argument error.
- [R] `-json` with an event command: the event commands are exclusive with every report command under `-json`, but **not with each other** (Q4). A combined report of analysis and live events adds risk with little value. The existing `exclusiveMessage` check cannot express this [F, `JsonReport::Open`, `ProfileJsonReportCore.cpp` ~569-575: a command with an `exclusiveMessage` is rejected whenever `requested.size() != 1`], so it would reject the allowed `-wfp-events -tcpip-events` pair. Define it explicitly:
  - Add a `JsonCommandFamily { Report, EventCapture }` field to the `c_jsonCommands` traits and two rows, `wfp_events` and `tcpip_events` (family `EventCapture`, `ResultStatusRule` = event, `inventoryKey` none, no `exclusiveMessage`).
  - In `Open` (and in 01's `ValidateProfileJsonArguments`, which runs the same checks), first reject a request that mixes families: `-wfp-events and -tcpip-events cannot be combined with a report command under -json.` Then run the existing `exclusiveMessage` loop over the report-family commands only, comparing against the number of report-family commands instead of `requested.size()`.
  - Do not hard-code command counts: the `static_assert` ties the table to the last `JsonCommand` value, and tests iterate the table. (After 04 there are 5 report commands; with the two event commands, 7.)
  - Without `-json`/`-jsonl`, today's combinations are unchanged. [F] `-analyze-wfp` with `-wfp-events` is already rejected (COMMAND-LINE.md).
- [R] `-wfp-events` with `-tcpip-events` together under `-json`/`-jsonl`: allowed. Both subscriptions run concurrently through one shared `RunEventCapture` coordinator and bounded `EventSink` queue. The JSONL has a single `capture_started` line (listing deduplicated `requestedCommands[]`), interleaved `event`/`diagnostic` lines tagged with `source` (`"wfp_events"` | `"tcpip_events"` | `"capture"`), and a single `capture_finished` line. `-json` assembles two `results[]` entries (one per command).
- [R] `-verbose` changes nothing in event JSON for E3/E4 (all fields always written). Document "no verbose-only event keys" so `verboseOnly` in coverage stays unchanged.
- [R] Help text (`FwDiagnose.cpp` ~200-215) and COMMAND-LINE.md gain `-jsonl <path>`.

#### (h) Schemas, coverage and validator

- [R] New schema files in `FwDiagnose\schemas\`:
  - `wfp-events.schema.json`: `$defs/data` (capture + events[]), `$defs/event` (envelope), `$defs/header`, `$defs/details` (a oneOf discriminated by `eventType`, one `$def` per variant: ike_mm_failure, ike_qm_failure, ike_em_failure, classify_drop, ipsec_kernel_drop, ipsec_dosp_drop, classify_allow, capability_drop, capability_allow, classify_drop_mac, lpm_packet_arrival, unknown), `$defs/classifyDropContext`, and `$defs/resultStatus`.
  - `tcpip-events.schema.json`: `$defs/data`, `$defs/event` with `eventKind` transport_drop|network_drop|framing_drop|security_event|unknown, plus payload `$defs` for 1025/1055-1058/1063 (defined but not subscribed, `$comment` "not emitted"), and `$defs/resultStatus`.
  - `fwdiagnose-events-line.schema.json`: one line. An if/then on `recordType` and `source` references the two command schemas' `$defs/event`, plus defs for `capture_started`, `diagnostic`, and `capture_finished`.
  - Root `fwdiagnose-report.schema.json`: add `wfp_events` and `tcpip_events` to the command enum (~384), plus if/then branches like the existing seven.
  - Use only keywords on the validator's `$AllowedKeywords` list ([F] Test-FwDiagnoseJsonSchemas.ps1 ~76).
- [R] Validator (`tests\Test-FwDiagnoseJsonSchemas.ps1`):
  - Add `-JsonLinesPath <files|folders>`. Each `*.jsonl` is read line by line, and each line is validated against a bundle rooted at `fwdiagnose-events-line.schema.json` (`New-Bundle` ~1183 takes a root ref).
  - Add file-level checks the schema cannot express:
    - run-global 1-based `sequence` (`1..n`) without gaps;
    - exactly one `capture_started` as the first line (with `runId` and deduplicated `requestedCommands[]`) before any events or diagnostics, and at most one `capture_finished` as the final line;
    - a missing `capture_finished` gives `NOTE killed capture`, not a FAIL; a last line without `\n` is ignored with `NOTE truncated capture`.
  - Captures from the test exe named `NNNN-conformance-<id>.jsonl` are validated the same way.
  - Mutation tests (step 5) also apply to JSONL captures.
  - Extend `Test-FwDiagnoseJsonSchemas.SelfTest.ps1` with a good file, a gap in `sequence`, a bad `recordType`, and a missing `capture_started`.
- [R] Coverage (`tests\schema-coverage.json`):
  - Add `wfp_events` and `tcpip_events` to `fullyValidated`.
  - Add `requiredConformance` ids for each WFP detail variant, each TCP/IP type, classify-drop context with lookup failures, events_dropped, and each `capture_finished.status`/`stopReason`.
  - Raise `captureFloors` by the new count.
  - Add `knownGaps` for: logoff/shutdown delivery, ETW EventsLost if it is not readable, and the 1025/1055-1058/1063 payloads that are not emitted.
- [R] Conformance tests: a new `tests\EventJsonTests.cpp` + `.vcxproj` (or a section in `ProfileJsonReportTests.cpp` (Q6)). It builds synthetic `WfpEventRecord`/`TcpipEventRecord`s (no live ETW/WFP), runs them through the sink with an in-memory writer, and writes captures through `FWDIAGNOSE_JSON_CAPTURE_DIR`. It checks:
  - the console render equals the expected strings;
  - the JSON fields equal the record;
  - the queue-full path emits `events_dropped`;
  - the spool assembly produces a report that equals the in-memory builder output;
  - an assembly failure keeps the spool.

### 1.3 Increments

Each increment is a separate commit with its own review and gates.

**E0 — prerequisite: item 12.** Owned by [01-item12-command-line.md](01-item12-command-line.md) (step 1 of the work order); not repeated here.

**E1 — event record model and console refactor (byte-identical output)**
1. Add `EventRecords.h` (1.2a).
2. In `WfpEvents.cpp`, add `CaptureWfpEvent`, and split every `Print*` printer (~753-1640) into "fill record part" and "render record part". Keep the existing `Print*` signatures as thin wrappers (capture, then render) so `WfpEventPrintTests` compiles unchanged.
3. In `IpProperties.cpp`, add `FindInterfaceAnnotation` / `FormatInterfaceAnnotation` and rebuild `PrintIPInterfaceInfo` on top of them.
4. In `TcpipEvents.cpp`, move the field reads into `CaptureTcpipEvent` and the `printf`s into `RenderTcpipEventConsole`. Keep the noise filters, the "<Failed to read ...>"/"<etw-field-not-set>" strings, and the double PathDirection read as they are.
5. The callbacks still print synchronously in E1. No queue yet.
- Preserve every quirk listed in Q7 byte for byte.
- Tests:
  - Extend `WfpEventPrintTests.cpp`: for every detail type, a synthetic `FWPM_NET_EVENT5` gives `old printer text == RenderWfpEventConsole(CaptureWfpEvent(e))`. Capture the "old" expected strings from the pre-change build, into a header of literal strings, before the refactor.
  - Add `tests\TcpipEventPrintTests.cpp`/`.vcxproj`, or put it in WfpEventPrintTests (Q6). Build synthetic `TcpipEventRecord`s for each type, and a missing/unset field, and compare against literal expected text.
- Gates:
  - Every pre-existing test is unchanged and passes.
  - The new golden tests pass.
  - A manual diff of `-wfp-events` console output before and after on a test VM ([06-vm-e2e.md](06-vm-e2e.md), S-EV1) if one is available, else a documented gap.

**E2 — event sink and writer thread (console only)**
- Steps:
  - Add `EventSink` (1.2b/c) and `EventCaptureStopper` (1.2e2, CTRL_C/BREAK behavior only).
  - Callbacks call `sink.Enqueue(CaptureX(...))`. The writer renders the console text.
  - At stop: unsubscribe/stop the trace, then `sink.Drain()`, then join.
- Tests (synthetic): the order is preserved across 2 producer threads; the full queue emits one `events_dropped` with the right count; `Drain` after stop prints everything; drops after the last accepted record are reported at stop (diagnostic and console) and in the total; with the queue full and a producer blocked, a stop request releases the producer at once (well under 250 ms) and counts its event; a fake writer that fails with `ERROR_DISK_FULL` while producers are blocked wakes them, the main thread joins without hanging, and `Stop()` returns the failure; the handler is removed afterwards (call `SetConsoleCtrlHandler` lookup indirectly via a test hook).
- Gate: the console text for a synthetic sequence is identical to E1's.

**E3 — `-jsonl` for `-tcpip-events`**
- Steps:
  - Parse `-jsonl` (CLI rules in g).
  - Add the `JsonLinesWriter` (opened in validation, compact serializer, flush policy) and `TcpipEventToJson`.
  - Add kinds-table entries for every new object.
  - Write `capture_started`/`capture_finished`.
- Schemas: `tcpip-events.schema.json` and `fwdiagnose-events-line.schema.json` (TCP/IP part). Validator `-JsonLinesPath`.
- Tests: conformance captures for each TCP/IP type, each diagnostic, and each finish status; key-order drift check; compact vs pretty equality.
- Gate: the validator passes on captures; the SelfTest passes.

**E4 — `-jsonl` for `-wfp-events`**
- Steps: `WfpEventToJson` for every variant, the classify context, and the lookup-failure diagnostics.
- Schemas: `wfp-events.schema.json`, and the WFP part of the line schema.
- Tests: one conformance capture per variant; escaped/control-character text round-trips (the JSON holds the raw text, the console holds the escaped text).
- Gate: same as E3, plus coverage predicates for every variant.

**E5 — `-json` for event commands (spool and assemble)**
- Steps:
  - Add the two `c_jsonCommands` rows and the family field (1.2(g)); keep the `static_assert` on the last enum value; no hard-coded counts.
  - Root schema branches.
  - Spool reservation right after validation (item 12 rule) in the 1.2(e) order, streaming assembly into the temporary file and rename, an indent parameter for `PrettifyJson`, and spool kept on failure.
- Tests:
  - The full `-json` combination matrix, generated from `c_jsonCommands`: every single command, every pair, both event commands together, each event command with each report command, each with `-verbose`. Accepted exactly when the request is one family and the report-family rules allow it; every rejection has the right message and exit code and creates no file and no spool.
  - Synthetic capture of N=0, 1 and 1000 events, assembled; the report validates and equals the in-memory build.
  - Spool collision: a pre-existing `<path>.spool.jsonl` → a clear error before anything else is created; a pre-existing target is byte-identical afterwards.
  - Failure injection at the start, middle and end of assembly and at the rename (test hook): the target is untouched (absent, or its original bytes), the temporary file is removed, the spool is kept, the exit code is nonzero.
- Gate: validator `-ReportPath` passes on the assembled captures.

**E6 — termination paths**
- Steps: implement CLOSE/LOGOFF/SHUTDOWN in `EventCaptureStopper` as in 1.2(e2): a handler that only signals and waits until the deadline, the deadline-aware finalization, `status: "partial"` with `stopReason: "console_close" | "logoff" | "shutdown"` and `abandonedOnCloseCount` in JSONL (or a recoverable truncated capture if the writer does not quiesce), and the spool kept for `-json`.
- Tests: synthetic, by calling the handler function directly with each control type and a fake finalizer that takes 0 ms or 10 s; check that the return value and timing are within 4.5 s. Also: a fake writer blocked in a write and a blocked unsubscribe → the handler still returns by the deadline, no finish line is written concurrently, and the file is a valid truncated capture; a fake writer that finishes in time → the file ends with `capture_finished` `status: "partial"`. Validator SelfTest: a file whose last line is partial gives `NOTE truncated capture`, not FAIL.
- Manual on the VM ([06-vm-e2e.md](06-vm-e2e.md)): close the console window during a capture → the JSONL ends with `capture_finished` `status: "partial"` `stopReason: "console_close"`.
- Gate: tests pass. Docs list logoff/shutdown as best-effort.

**E7 — documentation and coverage closure**
- Update:
  - JSON-OUTPUT.md: move "Planned" to implemented, plus the schemas table.
  - COMMAND-LINE.md (`-jsonl`, rules, spool name, exit codes).
  - ARCHITECTURE.md (modules `EventRecords`, `EventSink`, the threading diagram, the handler).
  - TESTING-PLAN.md (event conformance, Phase 5 event scenarios).
  - RESUME.md "Current state", and the step status in WORK-PLAN.md.
- Coverage manifest final, knownGaps.
- Gate: the full gates, plus a Vault review.

### 1.4 Risks

- [I] Moving `LookupAccountSidW` and the filter lookups into capture keeps them on the callback thread as today. Today, `FindFilterByFilterId` calling `LoadWfpFilters` on the WFP callback thread mutates a global that the main thread does not read during capture; moving it to the writer would be equally safe. Keep it in capture.
- [I] `FAIL_FAST` in the header time conversion stays as it is (E1 preserves behavior). Flag it as Q8.
- [I] The WFP callback must not block on the console. Today it does (printf). After E2 only the writer prints, which lowers drop risk.
- [I] JsonObject iteration is not insertion order. Every new object kind must be in `c_jsonObjectKinds`, or the drift test fails. Plan for it.
- [I] Large captures: `-json` assembly reads the same open spool handle twice (Pass 1 metadata/diagnostics, Pass 2 events, verifying count parity) and never holds every event in memory.
- [I] Two event commands in one run: both subscriptions run concurrently through one shared `RunEventCapture` coordinator and bounded `EventSink` queue until a console control event stops the capture.

### 1.5 Acceptance checks

1. The console output for synthetic events is byte-identical to the pre-E1 build for every WFP variant and TCP/IP type.
2. Every `.jsonl` capture validates line by line, with gapless 1-based sequences, a single `capture_started` header, and at most one `capture_finished` trailer.
3. Every assembled `-json` report validates against the root schema with the new branches, and its event count equals the console event count.
4. The full-queue path reports `events_dropped` with the exact count. Nothing is lost silently.
5. An assembly failure keeps the spool, leaves the target complete-or-untouched (Q13), and returns nonzero. A CLOSE event returns from the handler within 5 s and leaves either a finish marker (`capture_finished` `status: "partial"`) or a recoverable truncated capture; never a corrupt complete line.
6. Invalid combinations fail before any file is created.

---

## Open questions for the user (each with a recommended answer)

IDs 05-Q1 ... 05-Q12 in WORK-PLAN.md (Q9-Q11 are in [07-wow64.md](07-wow64.md)).

| # | Question | Recommended |
|---|---|---|
| Q1 | Is a user Ctrl-C ending a capture `completed` or `partial`? | `completed`: Ctrl-C is the documented way to stop. Use `stopReason` to tell the cases apart. |
| Q2 | `schemaVersion` for event output: keep "1.0" (`completed\|partial\|failed` in both report and JSONL) or introduce a separate `interrupted` status? | Keep "1.0" with `completed\|partial\|failed` in both schemas; urgent close uses `status: "partial"` with `stopReason: "console_close" \| "logoff" \| "shutdown"` and `abandonedOnCloseCount`. |
| Q3 | Should the `-jsonl` file be readable (share-read) while the capture runs? | Yes. Live tailing is the main use of JSONL. |
| Q4 | May event commands be combined with report commands under `-json`? | No, exclusive. `-wfp-events` + `-tcpip-events` together allowed. |
| Q5 | After close/logoff/shutdown, `-json` leaves only the spool. Add a later `-assemble-event-spool`? | Not now. Document that the spool is JSONL and validates by itself. |
| Q6 | Where do the TCP/IP and event JSON tests live: new test projects or existing ones? | Rename `WfpEventPrintTests` to `EventPrintTests` (the TCP/IP console goldens), and add the event JSON conformance to `ProfileJsonReportTests` (it already owns the captures). |
| Q7 | Fix the WFP console quirks: ICMP Code printed twice, "ICMP Type (event flag not set)", `0x`+decimal for PolicyFlags/MM-EM flags/EtherType, the direct `printf` in one `LookupAccountSidW` failure path, unswapped IPSEC_DOSP V4 addresses; TCP/IP double PathDirection read? | Keep them byte-identical in E1, then fix in a separate later commit. The JSON uses correct raw values from the start. |
| Q8 | Replace `FAIL_FAST` on the event time conversion with a recorded diagnostic? | Yes, in that later fix commit. |
| Q12 | Queue capacity and block timeout (10,000 items / 250 ms) as constants, or a CLI option? | Constants. Revisit if drops are seen on the VM. |
| Q13 | `-json` event target after a failed assembly: complete-or-untouched (temporary file + rename), or truncated with a failure state written into it? | Complete-or-untouched: write `<path>.<runId>.tmp` and rename; on failure the target is unchanged and the spool is kept (1.2(e)). |
