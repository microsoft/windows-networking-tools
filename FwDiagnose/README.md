# FwDiagnose

FwDiagnose is a native Windows console tool for diagnosing Windows Firewall rules and the Windows Filtering Platform (WFP) state beneath them. It answers questions that are hard to answer from `netsh` or the Firewall UI:

- Which rules are broken, duplicated, or left over from uninstalled apps and deleted users?
- Which rules actually allow inbound traffic, and on which profiles?
- Which firewall rules generate the most WFP filters?
- Which third-party callout drivers are in the network path?
- Is a third-party callout causing this problem? (Remove its filters temporarily, test, restore.)
- Why was this packet dropped, live?

## What it does

| Area | Commands | Changes the system? |
|---|---|---|
| Rule health, package references, user targets, and inbound exposure across 10 policy stores | `-analyze-rules` | No |
| Rule cleanup, with prompts | `-clean-rules` | **Yes** - deletes rules |
| Shields Up (block all inbound) | `-enable-shields-up`, `-disable-shields-up` | **Yes** |
| App-package inventory | `-list-app-packages` | No |
| WFP inventory | `-analyze-wfp` | No |
| Live drop events | `-wfp-events`, `-tcpip-events` | No |
| Temporary callout filter removal | `-remove-callouts`, `-signal-restore-callouts` | **Yes** - deletes, then restores, WFP filters |
| Structured output | `-json <path>` | Writes a file |

See [COMMAND-LINE.md](COMMAND-LINE.md) for every option, how options combine, privileges, and exit codes.
`-clean-rules` and `-remove-callouts` require the native 64-bit build on 64-bit Windows (`ERROR_NOT_SUPPORTED` in 32-bit WOW64 processes); `-enable-shields-up`, `-disable-shields-up`, `-signal-restore-callouts`, and all read-only commands (`-analyze-rules`, `-analyze-wfp`, `-list-app-packages`, `-wfp-events`, `-tcpip-events`) remain supported on WOW64.
`-json` covers all seven report and live-event commands (plus `-jsonl` for live events); `-remove-callouts` and `-signal-restore-callouts` do not produce JSON.

## Quick start

From an elevated Visual Studio Developer PowerShell at the repository root:

```powershell
nuget restore WindowsNetworkingTools.sln -NonInteractive
msbuild FwDiagnose\FwDiagnose.vcxproj /m /p:Configuration=Debug /p:Platform=x64 /p:SolutionDir=$PWD\

.\x64\Debug\FwDiagnose.exe -analyze-rules
.\x64\Debug\FwDiagnose.exe -analyze-rules -verbose
.\x64\Debug\FwDiagnose.exe -analyze-wfp
```

Run `nuget restore` first: `FwDiagnose.vcxproj` needs C++/WinRT 3.0.260818.1 and WIL 1.0.260126.7, and a `packages\` folder from an earlier restore may only hold older versions.

Use the published binaries in `LatestBuilds\` to run the tool, and a fresh build to validate source changes.

> **Before using a mutating command:** read [Known issues](ARCHITECTURE.md#known-issues). A crash or forced kill during `-remove-callouts` strands the removed filters until reboot. Use a test machine.

## Resuming development

To check a checkout before changing it, build everything, run the four test executables, and save read-only output to compare against after the change. From an elevated Visual Studio Developer PowerShell at the repository root:

```powershell
nuget restore WindowsNetworkingTools.sln -NonInteractive
msbuild WindowsNetworkingTools.sln /m /p:Configuration=Debug /p:Platform=x64

.\x64\Debug\NormalizedStringTests.exe
.\x64\Debug\FirewallRulePrintTests.exe
.\x64\Debug\ProfileJsonReportTests.exe
.\x64\Debug\WfpEventPrintTests.exe

$o = "x64\Debug\baseline-$(git rev-parse --short HEAD)"
New-Item -ItemType Directory -Force $o | Out-Null
.\x64\Debug\FwDiagnose.exe -analyze-rules -json "$o\analyze-rules.json" *> "$o\analyze-rules.txt"
.\x64\Debug\FwDiagnose.exe -analyze-rules -verbose -json "$o\analyze-rules-verbose.json" *> "$o\analyze-rules-verbose.txt"
.\x64\Debug\FwDiagnose.exe -analyze-wfp -json "$o\analyze-wfp.json" *> "$o\analyze-wfp.txt"
.\x64\Debug\FwDiagnose.exe -analyze-wfp -verbose -json "$o\analyze-wfp-verbose.json" *> "$o\analyze-wfp-verbose.txt"

pwsh -NoProfile -File FwDiagnose\tests\Test-FwDiagnoseJsonSchemas.ps1 -ReportPath $o
```

- Each test executable exits 0 when every check passes. Note each FwDiagnose command's exit code and each JSON file's `run.status`; on a live machine a failed lookup can make a command exit non-zero or a run `partial`, so compare them with the same commands run after the change rather than expecting `completed`.
- The last line validates the JSON against the schemas in `schemas\`. It needs PowerShell 7.4 or later and exits 0 when every check passes. It lints the schemas, runs `ProfileJsonReportTests.exe` to capture its reports, validates those captures and the baseline reports, checks that broken copies are rejected, and checks schema coverage against `tests\schema-coverage.json`. It writes only under `x64\Debug\schema-validation`, which it deletes and recreates each run; it refuses that folder if it holds anything the validator did not create.
- The baseline folder is under `x64\`, which git ignores. Diff it against the same commands run after the change. The console `.txt` output should be identical unless the change is meant to alter it. The JSON should be identical apart from `run.id`, `run.startedAt`, and `run.finishedAt`, which change on every run.
- PowerShell `*>` re-encodes the output, which is enough for a diff. For a byte-for-byte comparison, run the commands through `cmd.exe` (for example `cmd /c "x64\Debug\FwDiagnose.exe -analyze-wfp > out.txt 2> err.txt"`), with stdout and stderr in separate files.
- Firewall and WFP state changes on a live machine: security products in particular add and re-create WFP filters, with new filter IDs. Run the old and new builds back to back, and rerun both when they differ, before treating a difference as a code change.
- Building the solution sets `SolutionDir` itself. When building a single project from `cmd.exe`, do not quote a `SolutionDir` that ends in a backslash: `"C:\path\"` escapes the closing quote and msbuild fails with MSB4184.
- These commands only read firewall and WFP state. Do not add `-clean-rules`, Shields Up, or callout removal to a baseline.
- The current status is in [RESUME.md](RESUME.md); the remaining work is planned in [WORK-PLAN.md](WORK-PLAN.md).

## Documentation

| File | Contents |
|---|---|
| [RESUME.md](RESUME.md) | Current status, the order of remaining work, gates, and working rules. Read first when resuming |
| [WORK-PLAN.md](WORK-PLAN.md) | The plan of remaining work: order and dependencies, overlaps resolved, decisions needed from the user, definition of done |
| [work-plan\\](work-plan/01-item12-command-line.md) | One detailed, source-anchored design per workstream, numbered in work order (`01-` to `07-`) |
| [COMMAND-LINE.md](COMMAND-LINE.md) | Options, combinations, privileges, exit codes |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Modules, execution flow, data model, design rules, known issues |
| [JSON-OUTPUT.md](JSON-OUTPUT.md) | The `-json` report: structure, status and diagnostic rules, per-command contents, and the planned event JSON |
| [schemas\\](schemas) | JSON Schema (Draft 2020-12) files for the `-json` report: `fwdiagnose-report.schema.json` (the root), `common.schema.json`, and one file per command |
| [TESTING-PLAN.md](TESTING-PLAN.md) | Tests, how to run them, coverage and known gaps, and the planned test phases |

Coding conventions and build details for the whole repository are in [`.github/copilot-instructions.md`](../.github/copilot-instructions.md).

These documents describe the current source and were written by reading the code.
