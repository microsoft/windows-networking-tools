# 01: item 12 (no JSON file for a rejected command line) and the comment fixes

Part of the FwDiagnose work plan: read [WORK-PLAN.md](../WORK-PLAN.md) first, and the gates and working rules in [RESUME.md](../RESUME.md).

Repository `windows-networking-tools` (paths are relative to its root), branch `khorton/FirewallRuleAnalysis`, folder `FwDiagnose\`.
Legend: [F] read from code or docs (file:line), [I] inference, [R] recommendation. Line numbers are approximate (as of this reading).

## Cross-workstream notes

- This is step 1 of the work order. It is also the prerequisite "E0" of [05-event-json.md](05-event-json.md), which points here.
- After this step the option parsing lives in `CommandLine.cpp`. [04-fold-analysis-commands.md](04-fold-analysis-commands.md) section 4 then removes `-analyze-inbound-rules` and `-analyze-app-package-rules` from `CommandLineOptions` and `ParseCommandLine`, and changes the parse tests below that use those flags.
- The test comment at `tests\ProfileJsonReportTests.cpp` ~8104 points to JSON-OUTPUT.md "Run" (Q3 below), not "Sections and stores" as an earlier RESUME.md draft said.

## Summary

- [R] Add a new module `CommandLine.h/.cpp` with a pure `ParseCommandLine(argc, argv)` that returns a `ParsedCommandLine` (action, exit code, rejection, options). It does all checks that today happen in `GetWmainExitCode` (the `-json` token) and `RunFwDiagnose` (everything else), in the same order, with one intended change: `-?` is checked first, on the raw command line. It sets no globals, prints nothing, opens nothing, signals nothing.
- [R] `GetWmainExitCode` becomes: parse → print the rejection or usage and return (no file) → apply options to globals → `InitializeProfileJsonReport` → `RunFwDiagnose()` (execution only) → `FinishProfileJsonReport`.
- [R] `InitializeProfileJsonReport` keeps its validation, moved into one helper `ParseJsonRequest` that both `JsonReport::Open` and a new exported `ValidateProfileJsonArguments` call; `ParseCommandLine` calls `ValidateProfileJsonArguments` so every rejection happens before the file is created. Open's own check stays as defense in depth and keeps the existing preflight tests valid.
- [R] Tests (tester): new parse tests in `ProfileJsonReportTests` (which already compiles the JSON core, so `CommandLine.cpp` links with no seams). No capture changes.
- Comment fixes: `ProfileJsonReportWfp.cpp` ~418-420 (exact text below) and 7 doc-reference comments in tests/scripts (exact text below).

## Current behavior [F]

### Flow
- `wmain` (`FwDiagnose.cpp` ~858-876): `CoInitializeEx`, scope-exit `CloseProfileJsonReport`, calls `GetWmainExitCode`.
- `GetWmainExitCode` (~810-856): strips `-json <path>` from `argv[1..]` (case-insensitive), throwing `THROW_HR_IF_MSG(E_INVALIDARG, ...)` for "-json cannot be specified more than once." and "-json requires an output path." (path missing, empty, or starts with `-`). If a path was found, calls `InitializeProfileJsonReport(jsonPath, remaining args without argv[0])` (~830), then `RunFwDiagnose` (~832), then `FinishProfileJsonReport(exitCode, outcome)` (~838). Its catch prints `"\n*** An error occurred (0x%lx): %hs\n"` with `ex.what()` and returns `ex.GetErrorCode()`.
- `JsonReport::Open` (`ProfileJsonReportCore.cpp` ~544-611): for each argument, `-verbose` sets verbose; anything else must be a JSON command (`ParseJsonCommand` ~522: `c_jsonCommands[].argument` or `IsShieldsCommand` for enable/disable with optional `:public|:private|:domain`), else throws "-json supports -analyze-rules, -clean-rules, -analyze-inbound-rules, -analyze-wfp, either app-package command, and Shields Up commands (plus -verbose)."; empty → "-json requires a supported report command." (~565); then for each command with `exclusiveMessage` (`ProfileJsonReportInternal.h` ~211-254: list/analyze app packages → "App-package JSON commands cannot be combined with another report command."; analyze-wfp → "-analyze-wfp JSON cannot be combined with another report command."), throws when `requested.size() != 1` and it is requested (so `-analyze-wfp -analyze-wfp` is rejected). Only then `CreateFileW(... CREATE_ALWAYS ...)` (~578). So every Open validation error already leaves no file.
- `RunFwDiagnose` (~227-770), step `g_runningStep = L"parse_arguments"` (~231), `wil::network::WSAStartup()` (~232) **before any check**, then in order:
  1. `argc < 2` → `PrintUsage()`, return `E_INVALIDARG` (~234-238).
  2. `-?` anywhere (after `-json` removal) → `PrintUsage()`, return `0` (~241-250).
  3. remove all `-verbose`, set `g_verboseOutput` (~252-266).
  4. `-signal-restore-callouts` present: if any other arg remains → "The -signal-restore-callouts option cannot be specified with any other options\n" + usage, `E_INVALIDARG` (~276-281); else **side effect during parse**: `OpenEventW`/`SetEvent`, prints "Signaled another instance of FwDiagnose to restore filters to callouts (named event: FwDiagnoseCalloutsLoadedEvent)\n", returns 0; on open failure "Failed to open event to signal restore of callouts. Error: 0x%lx\n", returns `ERROR_INTERNAL_ERROR` (~283-297).
  5. remove-and-set, in this order: `-analyze-rules`, `-clean-rules`, `-analyze-wfp`, `-wfp-events`, `-tcpip-events`, `-analyze-inbound-rules` (~300-402) — each removes *all* case-insensitive occurrences.
  6. Shields Up (~404-585): `-disable-shields-up` (all three profiles), then `:private`, `:public`, `:domain`, each erroring "-disable-shields-up was already specified - cannot specify this more than once\n" + usage, `E_INVALIDARG` if any disable form was already taken; then the same for `-enable-shields-up` with "-enable-shields-up was already specified - cannot specify this more than once\n"; then both set → "-enable-shields-up and -disable-shields-up cannot be specified together\n" + usage, `E_INVALIDARG` (~580-585).
  7. `-remove-callouts` (~587-634): sets the flag; if a `-driver` token remains: next token missing → "A driver name must be specified after -driver\n" + usage, `E_INVALIDARG`; else takes the next token as the name, **prints during parse** "* Temporarily removing filters for callout driver: %ws\n", removes the name and all `-driver` tokens. `-driver` before `-remove-callouts` works (COMMAND-LINE.md ~95 documents this).
  8. `-list-app-packages` (~636-653): **executes during parse**: `LoadAllAppPackages`, prints, writes JSON, returns. Unrecognized args are not checked.
  9. `-analyze-app-package-rules` (~655-671): **executes during parse**, same.
  10. leftovers → "Unrecognized arguments: " then `" %ws "` per arg, "\n", usage, `ERROR_BAD_ARGUMENTS` (160) (~673-683).
  11. Execution: load threads (`load_configuration`), `-remove-callouts` early return, then commands in fixed order (~686-768).
- Catch handlers (~770-792): print "*** The run stopped: %ls failed ..." and `RecordReportJsonFailure(..., g_runningStep, ...)` (diagnostic `run_interrupted`, operation = step).

### Which rejections create a JSON file today [F]/[I]
With `-json`, Open rejects every argument that is not a JSON command or `-verbose` **before** the file is created. So the only `RunFwDiagnose` rejections reachable with `-json` are the Shields Up ones (step 6): e.g. `-json r.json -enable-shields-up -disable-shields-up`, `-json r.json -enable-shields-up -enable-shields-up:public`, `-json r.json -enable-shields-up:public -enable-shields-up:private`. Each truncates `r.json` and writes a report with `results: []`, `run.status` `failed`, `run.exitCode` -2147024809, no diagnostics (`JsonReport::Finish` ~615-660: no result collected → failed). [I] Also an exception from `WSAStartup` (step `parse_arguments`) writes a `run_interrupted`/`parse_arguments` report. `-json x -?` today prints "*** An error occurred (0x80070057): ... -json supports ..." (Open rejects `-?`), exit `E_INVALIDARG`, no file.

### Tests or captures depending on a file for a rejected command line [F]
- None. `ProfileJsonReportTests` never drives `GetWmainExitCode`/`RunFwDiagnose` (FwDiagnose.cpp is in no test project; TESTING-PLAN.md ~134). No `InitializeProfileJsonReport` call in tests uses a Shields Up conflict or repeat (grep: only `{-enable-shields-up}`, `{-disable-shields-up}`, `{-analyze-rules,-enable-shields-up:public}`, and `-analyze-wfp` pairs that Open rejects).
- `parse_arguments` appears only as an enum value in `schemas\common.schema.json` ~1072 (`run_interrupted` operation) and as a `knownGaps` entry in `tests\schema-coverage.json` ~4336-4339, and as an example in JSON-OUTPUT.md ~154. After item 12 it is unreachable (see Open question Q1).

## Design

### New module `CommandLine.h` / `CommandLine.cpp` [R]
Production, implementer-owned. No globals, no printing, no file or event access; throws only the `-json` `wil::ResultException`s (same messages as today) and `std::bad_alloc`.

```cpp
// CommandLine.h
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <Windows.h>

enum class CommandLineAction : uint8_t
{
	Run,                    // validated; run the commands in options
	ShowUsage,              // print the usage; exitCode is 0 for -?, E_INVALIDARG for no arguments
	Reject,                 // print GetCommandLineRejectionMessage (or the unrecognized list), then the usage
	SignalRestoreCallouts   // validated -signal-restore-callouts (optionally with -verbose)
};

enum class CommandLineRejection : uint8_t
{
	None,
	SignalWithOtherOptions,
	DisableShieldsUpRepeated,
	EnableShieldsUpRepeated,
	EnableAndDisableShieldsUp,
	DriverNameMissing,
	UnrecognizedArguments
};

struct CommandLineOptions
{
	PCWSTR jsonPath = nullptr;                // -json <path>, or nullptr
	std::vector<PCWSTR> jsonArguments;        // argv[1..] without -json <path>; what InitializeProfileJsonReport gets
	bool verbose = false;
	bool analyzeRules = false;
	bool cleanRules = false;
	bool analyzeInboundRules = false;
	bool analyzeWfp = false;
	bool wfpEvents = false;
	bool tcpipEvents = false;
	bool enableShieldsUp = false;
	bool disableShieldsUp = false;
	bool shieldsUpPublic = false;
	bool shieldsUpPrivate = false;
	bool shieldsUpDomain = false;
	bool removeCallouts = false;
	std::wstring removeCalloutDriverName;     // empty when -driver was not given
	bool driverSpecified = false;             // -driver <name> was consumed (the name may be empty)
	bool listAppPackages = false;             // takes over the run (checked first)
	bool analyzeAppPackageRules = false;      // takes over the run (checked second)
};

struct ParsedCommandLine
{
	CommandLineAction action = CommandLineAction::Run;
	int exitCode = 0;                                  // the process exit code for ShowUsage and Reject
	CommandLineRejection rejection = CommandLineRejection::None;
	std::vector<PCWSTR> unrecognizedArguments;         // in command-line order, for UnrecognizedArguments
	CommandLineOptions options;
};

// the console line for a rejection, including its trailing "\n"; nullptr for None and UnrecognizedArguments
PCSTR
GetCommandLineRejectionMessage(CommandLineRejection rejection) noexcept;

ParsedCommandLine
ParseCommandLine(int argc, const wchar_t* const argv[]);
```

`ParseCommandLine` order (each step is today's code moved verbatim, writing to `result.options` instead of globals and returning instead of printing):
0. **New, intended:** if any `argv[i]` (i ≥ 1) equals `-?` (`_wcsicmp`) → `{ShowUsage, 0}`. Runs before the `-json` checks so `-?` wins everywhere, including as the would-be `-json` path (`-json -?`).
0b. **Added later by [04](04-fold-analysis-commands.md#4-fate-of-the-flags-r), not part of item 12:** if any `argv[i]` (i ≥ 1) equals `-analyze-inbound-rules` or `-analyze-app-package-rules` (`_wcsicmp`) → `{Reject, ERROR_BAD_ARGUMENTS, RemovedCommand}`. It runs before steps 1-11, so it wins over the `-json` checks, `-signal-restore-callouts` and the package takeover. Keep step 0 a separate pre-scan so 0b can follow it.
1. `-json` token loop moved from `GetWmainExitCode` ~814-828, unchanged (`THROW_HR_IF_MSG`, same two messages). Store `jsonPath`; `jsonArguments` = remaining `argv[1..]`.
2. If `jsonPath` → `ValidateProfileJsonArguments(jsonArguments)` (throws Open's messages; see below).
3. `remaining.size() < 1` (i.e. today's `argc < 2` after `-json` removal) → `{ShowUsage, E_INVALIDARG}`. [I] With `-json` this is unreachable because step 2 throws "-json requires a supported report command." first, exactly as today.
4. `-verbose` removal; 5. `-signal-restore-callouts` → `Reject SignalWithOtherOptions` / `E_INVALIDARG` if other args remain, else `{SignalRestoreCallouts, 0}`; 6. command flags in today's order; 7. Shields Up block in today's order with the three rejections; 8. `-remove-callouts`/`-driver` (no printing; `DriverNameMissing`); 9. if `-list-app-packages` present → `listAppPackages = true`, return `Run` **without** the unrecognized check (today's behavior); 10. same for `-analyze-app-package-rules`; 11. leftovers → `{Reject, ERROR_BAD_ARGUMENTS, UnrecognizedArguments, unrecognizedArguments = leftovers}`; else `Run`.

Note: `exitCode` for rejections is `E_INVALIDARG` stored in an `int` (as `RunFwDiagnose` returns today).

### JSON validation [R]
In `ProfileJsonReportCore.cpp`, move the validation part of `JsonReport::Open` (~546-576: the argument loop, the empty check and the exclusive loop) into an anonymous-namespace `static` helper:

```cpp
struct JsonRequest { std::vector<JsonCommand> requested; bool verbose = false; };
static JsonRequest ParseJsonRequest(const std::vector<PCWSTR>& arguments);   // same THROW_HR_IF_MSG lines, same order
```
`Open` calls `auto [requested, verbose] = ParseJsonRequest(arguments);` then continues at `CreateFileW` unchanged. Add to `ProfileJsonReport.h` next to `InitializeProfileJsonReport`:
```cpp
// throws E_INVALIDARG, with the message InitializeProfileJsonReport would give, when -json cannot report these
// arguments; opens nothing
void
ValidateProfileJsonArguments(const std::vector<PCWSTR>& arguments);
```
defined after `InitializeProfileJsonReport` as `static_cast<void>(ParseJsonRequest(arguments));`. Keep Open's check (decided: keep, not fold) because tests call `InitializeProfileJsonReport` directly with invalid combinations (`TestAppPackageJsonOptionsAndPreflight` ~2143, `TestWfpJsonPreflight` ~2867) and it costs nothing.

### Execution in `FwDiagnose.cpp` [R]
- Replace the option globals (~56-160: `g_verboseOutput`, `g_analyzeRules`, `g_cleanBrokenRules`, `g_analyzeInboundRules`, `g_shieldsUp*Profile`, `g_disableShieldsEnabled`, `g_enableShieldsUpEnabled`, `g_wfpOutput`, `g_wfpEventEnumeration`, `g_tcpipEventEnumeration`, `g_removeWfpCalloutFilters`, `g_removeCalloutDriverName`) with one `static CommandLineOptions g_options;`. Keep every accessor name and signature (`FwDiagnose.h` is used by other modules); each returns the matching field (`GetShieldsUpProfiles` reads `g_options.shieldsUpPublic/Private/Domain` in the same order; `RemoveCalloutDriverName` returns `g_options.removeCalloutDriverName`). `g_debugOutputEnabled` stays as is (no switch sets it).
- `RunFwDiagnose(int, PCWSTR[])` → `static int RunFwDiagnose()` (still a function-try-block with today's two catch handlers). Body:
  1. `g_runningStep = L"load_configuration";` (see Q1) and `const auto wsa_startup = wil::network::WSAStartup();`
  2. `if (g_options.listAppPackages)` → today's ~646-652 body (step `list_app_packages`); `else if (g_options.analyzeAppPackageRules)` → ~665-670.
  3. `if (RemoveWfpCalloutFiltersEnabled() && !g_options.removeCalloutDriverName.empty() ...)` — see Q2: print `"* Temporarily removing filters for callout driver: %ws\n"` here, before the WFP thread starts. Condition must match today's: printed whenever `-driver <name>` was consumed (an empty-string name `""` is possible today and prints `* Temporarily removing filters for callout driver: `), so track it with a `bool driverSpecified` in `CommandLineOptions` rather than `!empty()`.
  4. today's ~686-768 unchanged.
- New `static int SignalRestoreCallouts()` containing today's ~283-297 body verbatim (OpenEventW/SetEvent/messages/return codes).
- `GetWmainExitCode` (~810-856) becomes:
```cpp
	const auto parsed = ParseCommandLine(argc, argv);
	switch (parsed.action)
	{
	case CommandLineAction::ShowUsage:
	{
		PrintUsage();
		return parsed.exitCode;
	}
	case CommandLineAction::Reject:
	{
		if (parsed.rejection == CommandLineRejection::UnrecognizedArguments)
		{
			std::printf("Unrecognized arguments: ");
			for (const auto* argument : parsed.unrecognizedArguments) { std::printf(" %ws ", argument); }
			std::printf("\n");
		}
		else
		{
			std::printf("%s", GetCommandLineRejectionMessage(parsed.rejection));
		}
		PrintUsage();
		return parsed.exitCode;
	}
	case CommandLineAction::SignalRestoreCallouts:
	{
		return SignalRestoreCallouts();
	}
	case CommandLineAction::Run:
	{
		break;
	}
	}
	g_options = parsed.options;
	if (g_options.jsonPath)
	{
		InitializeProfileJsonReport(g_options.jsonPath, g_options.jsonArguments);
	}
	const auto exitCode = RunFwDiagnose();
	... outcome and FinishProfileJsonReport unchanged ...
```
  (format per clang-format: braces on own lines, `BreakAfterReturnType`; `%ws` kept to preserve bytes.) The `ParseCommandLine` `-json` exceptions land in this function's existing catch → same "*** An error occurred (0x80070057): ..." text and exit code. `-verbose` with `-signal-restore-callouts` sets nothing (it is not applied before signaling; nothing reads it there).
- Delete the `static PCWSTR g_runningStep = L"parse_arguments";` initializer value per Q1 (initialize to `L"load_configuration"`), and the `g_runningStep = L"parse_arguments";` at ~231.
- `wmain` unchanged. `#include "CommandLine.h"`.
- Project files: add `<ClCompile Include="CommandLine.cpp" />` and `<ClInclude Include="CommandLine.h" />` to `FwDiagnose.vcxproj` (~252/~279, alphabetical neighbours; there is no `.filters` file [F]).

### Rejection paths: message, exit code, preserved? [F]/[I]

| # | Command line (example) | Console | Exit code | After item 12 |
|---|---|---|---|---|
| 1 | (none) | usage | `E_INVALIDARG` | same |
| 2 | `-?` anywhere, no `-json` | usage | 0 | same |
| 3 | `-?` with `-json` (`-json r -analyze-rules -?`, `-json -?`, `-json a -json b -?`) | "*** An error occurred (0x80070057): ...-json supports..." / "requires an output path" / "more than once" | `E_INVALIDARG` | **intended change**: usage, 0, no file |
| 4 | `-json` twice | "\n*** An error occurred (0x80070057): <WIL text with Msg:[-json cannot be specified more than once.]>" | `E_INVALIDARG` | same message, file/line inside WIL text changes (moved code) |
| 5 | `-json` without path / path starts with `-` / empty path | same form, "-json requires an output path." | `E_INVALIDARG` | same |
| 6 | `-json r` + unsupported arg (incl. `-signal-restore-callouts`, `-remove-callouts`, `-driver`, `-wfp-events`, `-tcpip-events`, unknown) | "...-json supports -analyze-rules, ... (plus -verbose)." | `E_INVALIDARG` | same (message still wins over the signal/unrecognized messages, as today) |
| 7 | `-json r` alone or with only `-verbose` | "...-json requires a supported report command." | `E_INVALIDARG` | same |
| 8 | `-json r` with an exclusive combination | "...App-package JSON commands cannot be combined..." / "-analyze-wfp JSON cannot be combined..." | `E_INVALIDARG` | same, no file (as today) |
| 9 | `-signal-restore-callouts` + other (no `-json`) | "The -signal-restore-callouts option cannot be specified with any other options" + usage | `E_INVALIDARG` | same |
| 10 | disable repeated | "-disable-shields-up was already specified - cannot specify this more than once" + usage | `E_INVALIDARG` | same; **with `-json`: no file any more** |
| 11 | enable repeated | "-enable-shields-up was already specified - ..." + usage | `E_INVALIDARG` | same; with `-json`: no file |
| 12 | enable + disable | "-enable-shields-up and -disable-shields-up cannot be specified together" + usage | `E_INVALIDARG` | same; with `-json`: no file |
| 13 | `-remove-callouts -driver` (no name) | "A driver name must be specified after -driver" + usage | `E_INVALIDARG` | same |
| 14 | leftovers (no package command) | "Unrecognized arguments:  a  b " + usage | 160 | same, except the "* Temporarily removing..." line no longer precedes it (Q2) |
| 15 | signal: event cannot be opened | "Failed to open event to signal restore of callouts. Error: 0x..." | 1359 | same (now in execution) |
| 16 | `-json` output cannot be opened | "...Could not open JSON output file: <path>" | the Win32 HRESULT | same (I/O, not validation; at work start) |

Order when several errors are present: identical to today for rows 4-14 because the steps keep their order; the only reordering is `-?` (row 3). Examples the tester should pin: `-disable-shields-up:private -disable-shields-up:public -enable-shields-up` → row 10 (disable checks run before the conflict check); `-enable-shields-up -enable-shields-up:public -disable-shields-up` → row 11; `-enable-shields-up -disable-shields-up -remove-callouts -driver` → row 12 (shields before driver); `-list-app-packages -remove-callouts -driver` → row 13 (driver check before the package early exit); `-signal-restore-callouts -bogus` → row 9 (not row 14); `-json r -signal-restore-callouts` → row 6.

[I] Unavoidable text drift: WIL's `what()` embeds source file, line and function (Debug), so rows 4-8 differ in that part only; gate 5 does not exercise them, and `Compare-JsonCaptures.ps1` already normalizes WIL text. A non-WIL exception inside parsing (only `std::bad_alloc`) now prints "*** An error occurred: bad allocation" instead of "*** The run stopped: parse_arguments failed ..." — accepted.

## Step-by-step implementation (forge; production only)
1. `ProfileJsonReportCore.cpp`: extract `ParseJsonRequest` from `JsonReport::Open` (~546-576), make `Open` call it; add `ValidateProfileJsonArguments` after `InitializeProfileJsonReport` (~686-690). Declare it in `ProfileJsonReport.h` after `InitializeProfileJsonReport` (~82).
2. Create `CommandLine.h` (as above, with header comment blocks in the repo's style) and `CommandLine.cpp`: `#include "CommandLine.h"`, `<algorithm>`, `<cstdint>`, `<string>`, `<vector>`, `<wil/result_macros.h>`, `"ProfileJsonReport.h"`. Anonymous-namespace `static` helpers `Contains(args, PCWSTR)` and `RemoveAll(args, PCWSTR)` replace the repeated find_if/remove_if pairs (same semantics: `_wcsicmp`, remove every occurrence). Implement steps 0-11 above. CRLF, tabs, braces everywhere, `BreakAfterReturnType`.
3. `FwDiagnose.cpp`: `#include "CommandLine.h"`; replace globals with `g_options`; rewrite accessors; split `SignalRestoreCallouts`; reduce `RunFwDiagnose` to execution; rewrite `GetWmainExitCode` (update its header comment: "Parses and validates the whole command line, then opens the JSON report, runs the requested commands, and writes the report. A rejected command line, and -?, print and return before any file is created. ..."). Move the "* Temporarily removing filters..." print per Q2. Remove `parse_arguments` per Q1.
4. `FwDiagnose.vcxproj`: add the two items.
5. Q1 (if accepted): `schemas\common.schema.json` ~1072 remove `"parse_arguments",`; `tests\schema-coverage.json` ~4335-4339 remove that `knownGaps` object (tester-owned file — hand to tester); JSON-OUTPUT.md ~154 "such as `analyze_rules` or `parse_arguments`" → "such as `analyze_rules` or `load_configuration`".
6. Comment fix in `ProfileJsonReportWfp.cpp` (below).
7. Docs (below). `clang-format -i --lines=...` on changed ranges; whole new files formatted.

## Tests (tester; never the implementer)

Host: `tests\ProfileJsonReportTests.cpp`. [F] It textually includes `ProfileJsonReportCore.cpp` (~28), so `ValidateProfileJsonArguments` is defined in the test TU; `FirewallRulePrintTests` does not compile the JSON core, so it cannot link `CommandLine.cpp` without a stub. Add `<ClCompile Include="..\CommandLine.cpp" />` to `tests\ProfileJsonReportTests.vcxproj` (next to the other `..\*.cpp`). No production seam needed: `ParseCommandLine` has no globals or I/O. These tests write **no captures** (no `FinishTestReport`), so capture numbering is unchanged; call them after `TestBatchCPackageAndShieldsUpScenarios` (~9358) anyway.

1. `TestCommandLineParsing()` — table-driven; each case: argv (with `L"FwDiagnose.exe"` first), expected action, exitCode, rejection, `unrecognizedArguments`, and the option fields. Mirror the `Check(...)` style of `TestWfpJsonPreflight` (~2867). Cases:
   - `{}` → ShowUsage, `E_INVALIDARG`. `{-verbose}` → Run, verbose only, exit 0.
   - `-?`: `{-?}`, `{-analyze-rules,-?}`, `{-json,r,-?}`, `{-json,-?}`, `{-?,-json}`, `{-json,a,-json,b,-?}`, `{-signal-restore-callouts,-?}`, `{-bogus,-?}`, `{-enable-shields-up,-disable-shields-up,-?}` → ShowUsage, 0, no throw.
   - Signal: `{-signal-restore-callouts}` and `{-signal-restore-callouts,-verbose}` → SignalRestoreCallouts; `{-signal-restore-callouts,-analyze-rules}` and `{-signal-restore-callouts,-bogus}` → Reject `SignalWithOtherOptions`, `E_INVALIDARG`.
   - Shields: `{-enable-shields-up}` → all three profiles; `{-disable-shields-up:PUBLIC}` → public only; `{-enable-shields-up:public,-enable-shields-up:public}` → accepted, public only; `{-enable-shields-up,-enable-shields-up:public}`, `{-enable-shields-up:public,-enable-shields-up:private}` → `EnableShieldsUpRepeated`; `{-disable-shields-up:domain,-disable-shields-up}` → `DisableShieldsUpRepeated`; `{-enable-shields-up,-disable-shields-up:public}` → `EnableAndDisableShieldsUp`; the multi-error order cases from the table above.
   - Driver: `{-remove-callouts,-driver}` and `{-remove-callouts,-driver,-verbose}` → `DriverNameMissing`; `{-remove-callouts,-driver,abc}` and `{-driver,abc,-remove-callouts}` → Run, removeCallouts, name `abc`; `{-driver,abc}` → Unrecognized `[-driver, abc]`, 160.
   - Packages: `{-list-app-packages,-bogus}` → Run, listAppPackages (no rejection); `{-list-app-packages,-remove-callouts,-driver}` → `DriverNameMissing`; `{-analyze-app-package-rules,-bogus}` → Run.
   - Unrecognized: `{-analyze-rules,-bogus,-Other}` → `[-bogus, -Other]` in order, 160.
   - `-json`: `{-analyze-rules,-JSON,r,-verbose}` → Run, `jsonPath` `r`, `jsonArguments` `{-analyze-rules,-verbose}`, verbose. Throws `E_INVALIDARG` (catch `wil::ResultException`, check `GetErrorCode()` and that `what()` contains the Msg text): `{-json}`, `{-json,-analyze-rules}`, `{-json,"",-analyze-rules}`, `{-json,a,-json,b,-analyze-rules}`, `{-json,a}`, `{-json,a,-verbose}`, `{-json,a,-analyze-rules,-wfp-events}`, `{-json,a,-signal-restore-callouts}`, `{-json,a,-analyze-wfp,-analyze-rules}`, `{-json,a,-list-app-packages,-analyze-rules}`. Returns Reject (no throw) for `{-json,a,-enable-shields-up,-disable-shields-up}` → `EnableAndDisableShieldsUp`.
   - Messages: `GetCommandLineRejectionMessage` returns exactly the six strings in the table (with `\n`), nullptr for None/Unrecognized.
   - Purity: parsing the same argv twice gives equal results; argv array unchanged.
2. `TestCommandLineCreatesNoFile(outputPath)` — mirror the sentinel pattern of `TestAppPackageJsonOptionsAndPreflight` (~2163-2190): write the sentinel to `outputPath`, then for each rejecting or `-?` command line that names `outputPath` after `-json` (shields conflict, shields repeat, `-?`, unsupported, exclusive, `-json` twice) call `ParseCommandLine`, and check the sentinel is unchanged and `IsProfileJsonReportClosed()`.
3. Existing tests: no change needed (`TestAppPackageJsonOptionsAndPreflight`, `TestWfpJsonPreflight`, `TestFailedInitializeLeavesNoReportOpen` keep passing through `Open`'s retained validation).
4. Live smoke (tester, read-only, safe even if the refactor were wrong): `FwDiagnose.exe -?`; `-json r.json -analyze-rules -?` (usage, exit 0, `r.json` absent; and with a pre-existing `r.json`, unchanged); `-json r.json`; `-json r.json -bogus`; `-json r.json -analyze-wfp -analyze-rules`; `-signal-restore-callouts -bogus`; `-bogus`; `-driver x`. **Do not** run any Shields Up, `-clean-rules` or `-remove-callouts` line live, even rejected ones (RESUME.md "Never run"); the unit tests cover them.

## Docs, schemas, captures impact
- Captures: none change (gate 3 must be 0 failures). Schemas: only Q1 (enum value removal; `schemaVersion` stays `1.0`, unreleased). Validator: re-run; known-gap count drops by 1 if Q1.
- `COMMAND-LINE.md`
  - ~105 `-?` row: delete the sentence that starts " Until item 12 is implemented (see RESUME.md)" and ends "`-?` together with `-json` is rejected instead."
  - ~109: after "...before the output file is created or truncated and before data is collected." add: "Every other command-line error is also reported before the file is created or truncated: a rejected command line never creates, truncates or writes the file."
  - ~112: "The file is created and truncated at startup, held open exclusively..." → "The file is created and truncated once the whole command line is validated, before any data is collected; it is held open exclusively and written only at the end. If the process dies, the file is empty."
  - ~130-139 "Options are checked in this order": add a first sentence/row: with `-json`, the `-json` checks (path, once, supported commands, combinations) run after `-?` and before the rows below; `-signal-restore-callouts` signals only after the whole command line is validated.
- `ARCHITECTURE.md`: modules table ~9 (`FwDiagnose.cpp`: "`wmain`, loader threads, command dispatch; option flags as globals...") and add a row `CommandLine.*` ("`ParseCommandLine`: parses and validates the whole command line into `CommandLineOptions`; pure, tested in `ProfileJsonReportTests`"); execution flow ~47-67 (parse+validate → rejections/usage exit → init report → RunFwDiagnose execution with the package early exits); replace ~72 with: "The JSON file is created by `InitializeProfileJsonReport` (`GetWmainExitCode`, `FwDiagnose.cpp`) only after `ParseCommandLine` (`CommandLine.cpp`) has validated the whole command line, so a rejected command line, and `-?`, create no file."
- `TESTING-PLAN.md`: ~204 replace "Item 12 ... is not implemented and has no tests." with "Command-line parsing and validation (item 12): `TestCommandLineParsing`, `TestCommandLineCreatesNoFile` (`ProfileJsonReportTests`); the wiring in `GetWmainExitCode` is checked by the live smoke runs."; ~134 keep; ~176/182/184 counts (58→57, 57→56) only if Q1, using the validator's actual output.
- `JSON-OUTPUT.md` ~154 (Q1).
- `RESUME.md`: update "Current state" ~9, and mark step 1 done in the work list of `WORK-PLAN.md` (coordinator/implementer at the end).
- `.github\copilot-instructions.md` line 3: "`FwDiagnose.cpp` parses options and coordinates..." → "`CommandLine.cpp` parses and validates options; `FwDiagnose.cpp` coordinates...".

## Comment fix: `ProfileJsonReportWfp.cpp` ~415-424 (forge)
[F] `JsonReport::Finish` (`ProfileJsonReportCore.cpp` ~615-640): `analyze_wfp` has `ResultStatusRule::Recorded`; a result not already failed becomes `Failed` when `!JsonResultCollectedData` (`ProfileJsonReportInternal.h` ~1394: `collected(L"collection")`), so empty data → `failed`. Confirmed by `TestWfpJsonEarlyFailure` (~2978: "a throw after StartWfpAnalysisJson collected nothing, so the WFP result is failed (scenario W8)").
Old:
```
// Writes the analyze_wfp result's data from the analysis the console also prints from. The data object is
// built completely before it replaces the result's empty data, so an exception leaves the result partial
// (IsJsonResultComplete) rather than completed with half the data.
```
New:
```
// Writes the analyze_wfp result's data from the analysis the console also prints from. The data object is
// built completely before it replaces the result's empty data, so an exception leaves the data empty, and
// JsonReport::Finish makes the result failed (JsonResultCollectedData) rather than completed with half the data.
```

## Comment retargets (tester; comment-only) — targets verified [F]
Targets exist: JSON-OUTPUT.md `### Console and JSON agreement` (~17, contains the escape set), `### Sections and stores` (~94, first bullet is the failed-derivation→`partial` section rule), `### Run` (~121, "failed: no result collected data"); TESTING-PLAN.md `### JSON schemas` (~142, table "Behavior (numbered as in the validator self-test)"); COMMAND-LINE.md "`-analyze-inbound-rules` details" (~25-35).

1. `tests\FirewallRulePrintTests.cpp` ~4921:
   - Old: `// Checks the console text against JSON-REVIEWS.md, Review 10: the heading, note, summary, and group counts`
   - New: `// Checks the console text against the -analyze-inbound-rules details in COMMAND-LINE.md: the heading, note, summary, and group counts`
   - (Line exceeds 120 columns? 121 chars — wrap: put "summary, and group counts" onto the next line and reflow the following two comment lines.) [R] Exact reflowed block:
```
// Checks the console text against the -analyze-inbound-rules details in COMMAND-LINE.md: the heading, note,
// summary, and group counts without -verbose (no Block count, no debug lines, zero counts left out where
// documented), the lists by target with -verbose, and that the not-installed line is never printed.
```
2. `tests\FirewallRulePrintTests.cpp` ~5092: `JSON-OUTPUT-PLAN.md, "Console and JSON agreement"` → `JSON-OUTPUT.md, "Console and JSON agreement"` (line gets shorter; no reflow needed).
3. `tests\WfpEventPrintTests.cpp` line 6: same replacement `JSON-OUTPUT-PLAN.md` → `JSON-OUTPUT.md`.
4. `tests\ProfileJsonReportTests.cpp` ~8103-8104:
   - Old: `// Batch C section 1.2: the run rule applies to every run, so a run with no results collected nothing and is failed` / `// (it was partial under the pre-Batch C rule, ITEM14-DESIGN.md section 2.6)`
   - New (one line, drops the history; the rule is in JSON-OUTPUT.md "Run", not "Sections and stores"): `// the run rule (JSON-OUTPUT.md, "Run"): a run with no results collected nothing and is failed`
   - Note: an earlier RESUME.md draft suggested "Sections and stores"; the run-status rule actually lives in `### Run` — see Q3.
5. `tests\Test-FwDiagnoseJsonSchemas.ps1` line 7: `Runs the steps of JSON-OUTPUT-PLAN batch 4 (schemas):` → `Runs these steps (TESTING-PLAN.md, "JSON schemas"):`
6. `tests\Test-FwDiagnoseJsonSchemas.ps1` ~1656: `# Batch A section rule (ITEM14-DESIGN.md section 3.8.2): a section that writes an entry with a failed derivation is partial` → `# section rule (JSON-OUTPUT.md, "Sections and stores"): a section that writes an entry with a failed derivation is partial`
7. `tests\Test-FwDiagnoseJsonSchemas.SelfTest.ps1` line 9: `(JSON-schema plan, section 8):` → `(numbered as in the table in TESTING-PLAN.md, "JSON schemas"):`

Gate: `git grep -n -E "JSON-REVIEWS|JSON-OUTPUT-PLAN|ITEM14-DESIGN|JSON-schema plan" -- FwDiagnose ":(exclude)FwDiagnose/work-plan"` returns nothing (normal git repo; `git grep` is fine here).

## Risks
- [I] Re-implementing the parse loop could change subtle semantics (remove-all-occurrences, case-insensitivity, `-driver` consuming a token only after earlier flags were removed, package commands skipping the unrecognized check). Mitigation: move code verbatim; the tester's table covers each.
- [I] Forgetting to apply options before `InitializeProfileJsonReport`/`RunFwDiagnose`, or reading `VerboseOutputEnabled()` before assignment: assign `g_options` immediately after a `Run` parse.
- [I] `-signal-restore-callouts` previously ran after `WSAStartup`; now it does not need it (OpenEventW/SetEvent only). No behavior change.
- [I] `PrintUsage` bytes must not change; it stays in `FwDiagnose.cpp`.
- [I] WIL message location text changes for `-json` errors (row 4-8); not compared by any gate.
- [I] Behavior that some users may notice: `-json r.json` with a Shields Up conflict no longer truncates `r.json` (intended).

## Open questions (with recommendations)
- **Q1. `parse_arguments` run step.** After item 12 no JSON report exists while arguments are parsed, so `run_interrupted` with `operation` `parse_arguments` is unreachable; `WSAStartup` still runs first. **Recommend:** start the execution step as `load_configuration` (before `WSAStartup`), remove `parse_arguments` from `common.schema.json` and its `knownGaps` entry, and change the JSON-OUTPUT.md example; `schemaVersion` stays `1.0`. Alternative: keep the enum value and name the startup step `parse_arguments` (misleading).
- **Q2. "* Temporarily removing filters for callout driver: <name>" is printed during parsing today**, so it also appears before "Unrecognized arguments" and before a `-list-app-packages` takeover. **Recommend:** print it at the start of execution, only when callout removal will run; output of every valid `-remove-callouts -driver <name>` run is unchanged. Alternative: keep printing it for every command line that has `-remove-callouts -driver <name>` (needs a flag and a print before the rejection path — not pure).
- **Q3. ProfileJsonReportTests ~8104 retarget.** An earlier RESUME.md draft suggested "Sections and stores", but the rule the comment states is the run rule in JSON-OUTPUT.md "Run". **Resolved:** point to "Run" (a fact, not a preference; RESUME.md no longer names a target).
- **Q4. Package commands ignore unrecognized arguments** (`-list-app-packages -bogus` runs; documented in COMMAND-LINE.md ~136). "Every argument validated" could be read as rejecting this. **Recommend:** keep (item 12 says console and exit codes do not otherwise change; issue 9 will remove `-analyze-app-package-rules` anyway). Revisit with manual-test issues 8-9 ([04-fold-analysis-commands.md](04-fold-analysis-commands.md)).
- **Q5. `-?` as the `-json` path** (`-json -?`). **Recommend:** usage, 0 ("wherever it appears").

## Acceptance checklist

Maps to the [RESUME.md gates](../RESUME.md#gates-run-all-before-committing-a-pass).

- [x] Gate 1: Debug x64 solution, Release x64, Debug ARM64, Debug Win32 build with no warnings (new files in both vcxproj files).
- [x] Gate 2: all four test exes exit 0, including the new `TestCommandLineParsing`, `TestCommandLineCreatesNoFile`.
- [x] Gate 3: 178/178 normalized captures match `x64\Debug\review-batchc\captures`, with Item 12 and B1 tested together.
- [x] Gate 4: schema validator "no failures", 57 known gaps (one fewer after Q1), and self-test passes.
- [ ] Gate 5: run the full base/head console comparison on an authorized, isolated test machine and account for only the intended B1 deltas. The non-elevated package inventory attempt returned access denied in both builds.
- [x] Gate 6: clang-format on changed lines; CRLF, no bare LF, in every changed C++ file and the new files.
- [x] Live smoke (read-only lines only): `-?` → 0; `-json r.json -analyze-rules -?` → usage, 0, file absent / pre-existing file unchanged; `-json r.json -bogus`, `-json r.json`, `-json r.json -analyze-wfp -analyze-rules` → same messages and `E_INVALIDARG` as base, file absent; `-signal-restore-callouts -bogus` → row 9; `-bogus` → 160.
- [x] COMMAND-LINE.md "Until item 12" sentence gone; ARCHITECTURE.md flow and TESTING-PLAN.md updated; `WORK-PLAN.md` records implementation and the remaining gates separately.
- [x] `ProfileJsonReportWfp.cpp` comment replaced; no reference to deleted docs remains (grep above).

## Ownership
- forge (implementer): `CommandLine.h/.cpp`, `FwDiagnose.cpp`, `ProfileJsonReportCore.cpp`, `ProfileJsonReport.h`, `FwDiagnose.vcxproj`, `ProfileJsonReportWfp.cpp` comment, `schemas\common.schema.json` (Q1), production docs (COMMAND-LINE, ARCHITECTURE, JSON-OUTPUT, copilot-instructions, RESUME, WORK-PLAN status).
- tester: `tests\ProfileJsonReportTests.cpp` (new tests and the ~8104 comment), `tests\ProfileJsonReportTests.vcxproj`, `tests\schema-coverage.json` (Q1), comment-only edits in `FirewallRulePrintTests.cpp`, `WfpEventPrintTests.cpp`, `Test-FwDiagnoseJsonSchemas*.ps1`, and TESTING-PLAN.md test rows; live smoke runs.
