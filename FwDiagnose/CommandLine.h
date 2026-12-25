// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <Windows.h>

//
// What the caller does with a parsed command line.
//
enum class CommandLineAction : uint8_t
{
	// validated: run the commands in options
	Run,
	// print the usage; exitCode is 0 for -? and E_INVALIDARG for no arguments
	ShowUsage,
	// print GetCommandLineRejectionMessage (or the unrecognized arguments), then the usage
	Reject,
	// validated -signal-restore-callouts (optionally with -verbose)
	SignalRestoreCallouts
};

enum class CommandLineRejection : uint8_t
{
	None,
	RemovedCommand,
	UnsupportedOnWow64,
	SignalWithOtherOptions,
	DisableShieldsUpRepeated,
	EnableShieldsUpRepeated,
	EnableAndDisableShieldsUp,
	DriverNameMissing,
	UnrecognizedArguments
};

struct CommandLineOptions
{
	// -json <path>, or nullptr
	PCWSTR jsonPath = nullptr;
	// argv[1..] without -json <path>: what InitializeProfileJsonReport or EventJsonSpoolSession gets
	std::vector<PCWSTR> jsonArguments;
	// -jsonl <path>, or nullptr
	PCWSTR jsonlPath = nullptr;
	// argv[1..] without -jsonl <path>: what EventJsonLinesWriter gets
	std::vector<PCWSTR> jsonlArguments;
	// empty when -driver was not given
	std::wstring removeCalloutDriverName;

	bool verbose = false;
	bool analyzeRules = false;
	bool cleanRules = false;
	bool analyzeWfp = false;
	bool wfpEvents = false;
	bool tcpipEvents = false;
	bool enableShieldsUp = false;
	bool disableShieldsUp = false;
	bool shieldsUpPublic = false;
	bool shieldsUpPrivate = false;
	bool shieldsUpDomain = false;
	bool removeCallouts = false;
	// -driver <name> was consumed (the name may be empty)
	bool driverSpecified = false;
	// takes over the run
	bool listAppPackages = false;
};

struct ParsedCommandLine
{
	// canonical lowercase flag literal, for RemovedCommand
	PCWSTR removedCommand = nullptr;
	// canonical lowercase flag literal, for UnsupportedOnWow64
	PCWSTR unsupportedWow64Command = nullptr;
	// in command-line order, for UnrecognizedArguments
	std::vector<PCWSTR> unrecognizedArguments;

	CommandLineAction action = CommandLineAction::Run;
	CommandLineRejection rejection = CommandLineRejection::None;
	CommandLineOptions options;
	// the process exit code for ShowUsage and Reject
	int exitCode = 0;
};

// the console line for a rejection, including its trailing "\n"; nullptr for None, RemovedCommand,
// UnsupportedOnWow64, and UnrecognizedArguments
PCSTR
GetCommandLineRejectionMessage(CommandLineRejection rejection) noexcept;

//
// ParseCommandLine
//
// Parses and validates the whole command line, in one place, before anything is created, printed, signaled or run:
// it sets no globals, prints nothing and opens nothing. The returned strings point into argv.
//
// Throws:
//   wil::ResultException (E_INVALIDARG) when -json is repeated, has no path, or cannot report the other arguments;
//   std::bad_alloc.
//
ParsedCommandLine
ParseCommandLine(int argc, const wchar_t* const argv[]);

ParsedCommandLine
ParseCommandLine(int argc, const wchar_t* const argv[], bool runningUnderWow64);
