// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <vector>

#include <Windows.h>

enum class CommandLineAction : uint8_t
{
	// validated: run the event capture commands in options
	Run,
	// print the usage; exitCode is 0 for -? and E_INVALIDARG for no arguments
	ShowUsage,
	// print GetCommandLineRejectionMessage (or the unrecognized arguments), then the usage
	Reject
};

enum class CommandLineRejection : uint8_t
{
	None,
	NoEventCommand,
	UnrecognizedArguments
};

struct CommandLineOptions
{
	// -json <path>, or nullptr
	PCWSTR jsonPath = nullptr;
	// argv[1..] without -json <path>: what EventJsonSpoolSession gets
	std::vector<PCWSTR> jsonArguments;
	// -jsonl <path>, or nullptr
	PCWSTR jsonlPath = nullptr;
	// argv[1..] without -jsonl <path>: what EventJsonLinesWriter gets
	std::vector<PCWSTR> jsonlArguments;

	bool verbose = false;
	bool wfpEvents = false;
	bool tcpipEvents = false;
};

struct ParsedCommandLine
{
	// in command-line order, for UnrecognizedArguments
	std::vector<PCWSTR> unrecognizedArguments;

	CommandLineAction action = CommandLineAction::Run;
	CommandLineRejection rejection = CommandLineRejection::None;
	CommandLineOptions options;
	// the process exit code for ShowUsage and Reject
	int exitCode = 0;
};

// the console line for a rejection, including its trailing "\n"; nullptr for None and UnrecognizedArguments
PCSTR
GetCommandLineRejectionMessage(CommandLineRejection rejection) noexcept;

//
// ParseCommandLine
//
// Parses and validates the whole command line, in one place, before anything is created, printed, or run:
// it sets no globals, prints nothing and opens nothing. The returned strings point into argv.
//
// Throws:
//   wil::ResultException (E_INVALIDARG) when -json or -jsonl is repeated, combined, has no path, or has no
//   event command to report;
//   std::bad_alloc.
//
ParsedCommandLine
ParseCommandLine(int argc, const wchar_t* const argv[]);
