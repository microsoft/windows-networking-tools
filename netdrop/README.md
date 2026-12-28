# NetDrop

`NetDrop` is a Windows console tool for capturing live network packet-drop and security events from the Windows Filtering Platform (WFP) and the Windows TCPIP ETW provider (`Microsoft-Windows-TCPIP`).

## Usage

```powershell
NetDrop.exe [-wfp] [-tcpip] [-verbose] [-json <path> | -jsonl <path>] [-?]
```

- `-wfp`: Subscribe to live WFP NetEvents (`FwpmNetEventSubscribe4`). Enriches `CLASSIFY_DROP` events on demand with filter, callout, layer, and sublayer details (`Fwpm*GetBy*0`) plus local IP interface metadata. Requires an elevated Administrator command prompt.
- `-tcpip`: Subscribe to live `Microsoft-Windows-TCPIP` ETW packet-drop (transport, network, framing) and security events via a real-time trace session (`NetDrop-TCPIP`). Requires Administrator or Performance Log Users privileges.
- `-verbose`: Include additional detail when available.
- `-json <path>`: Write a complete JSON report (`schemas/netdrop-report.schema.json`) on clean shutdown. Streams compact JSONL records to `<path>.spool.jsonl` during capture and atomically replaces `<path>` on exit; if capture exits abnormally or urgently, `<path>` is left untouched and the spool file is preserved.
- `-jsonl <path>`: Stream newline-delimited UTF-8 JSON records (`schemas/netdrop-events-line.schema.json`) directly to `<path>`. Cannot be combined with `-json`.
- `-?`: Print usage and exit.

Press `Ctrl-C` to stop capturing and finalize structured output.

## Schemas

`schemas/` contains Draft 2020-12 JSON Schemas for both output formats:

- `schemas/netdrop-report.schema.json` — envelope and command dispatch for `-json <path>`
- `schemas/netdrop-events-line.schema.json` — per-line record schema for `-jsonl <path>` and `-json` spool files
- `schemas/wfp-events.schema.json` — WFP NetEvent payload schema
- `schemas/tcpip-events.schema.json` — TCPIP ETW event payload schema
- `schemas/common.schema.json` — shared primitives, capture metadata, and event diagnostic codes

## Tests

Build `EventPrintTests` and `NetDropJsonReportTests` from `WindowsNetworkingTools.sln` and run:

```powershell
.\x64\Debug\EventPrintTests.exe
.\x64\Debug\NetDropJsonReportTests.exe
pwsh -NoProfile -File .\NetDrop\tests\Test-NetDropJsonSchemas.ps1
```

## Planned Improvements

- **Owning-process correlation for TCPIP drop tuples**: Track the process (PID / image) that owns a `(Protocol, Local Address, Remote Address)` tuple by subscribing to connection/endpoint establishment events from AFD (`Microsoft-Windows-Winsock-AFD`) or `Microsoft-Windows-TCPIP` ETW. This allows attributing drops—such as inbound `TcpipTransportPacketDrops` with `Reason InetDiscardEndpointNotFound` arriving after a socket closes—back to the process that initiated or owned the connection.

