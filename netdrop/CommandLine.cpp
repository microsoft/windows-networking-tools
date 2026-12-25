// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "CommandLine.h"

#include <cwchar>
#include <utility>

#include <wil/result.h>

#include "EventJsonReport.h"

PCSTR
GetCommandLineRejectionMessage(CommandLineRejection rejection) noexcept
{
	switch (rejection)
	{
	case CommandLineRejection::NoEventCommand:
		return "Specify at least one event source: -wfp and/or -tcpip.\n";
	case CommandLineRejection::None:
	case CommandLineRejection::UnrecognizedArguments:
		return nullptr;
	}
	return nullptr;
}

ParsedCommandLine
ParseCommandLine(int argc, const wchar_t* const argv[])
{
	ParsedCommandLine parsed;
	if (argc < 2)
	{
		parsed.action = CommandLineAction::ShowUsage;
		parsed.exitCode = static_cast<int>(E_INVALIDARG);
		return parsed;
	}

	auto& options = parsed.options;
	bool helpRequested = false;

	for (int i = 1; i < argc; ++i)
	{
		const PCWSTR arg = argv[i];
		if (_wcsicmp(arg, L"-?") == 0 || _wcsicmp(arg, L"/?") == 0 || _wcsicmp(arg, L"-h") == 0 ||
		    _wcsicmp(arg, L"--help") == 0)
		{
			helpRequested = true;
			continue;
		}
		if (_wcsicmp(arg, L"-json") == 0)
		{
			THROW_HR_IF_MSG(E_INVALIDARG, options.jsonPath != nullptr, "-json cannot be specified more than once.");
			THROW_HR_IF_MSG(
			    E_INVALIDARG,
			    i + 1 >= argc || argv[i + 1][0] == L'\0' || argv[i + 1][0] == L'-',
			    "-json requires an output path.");
			options.jsonPath = argv[++i];
			continue;
		}
		if (_wcsicmp(arg, L"-jsonl") == 0)
		{
			THROW_HR_IF_MSG(E_INVALIDARG, options.jsonlPath != nullptr, "-jsonl cannot be specified more than once.");
			THROW_HR_IF_MSG(
			    E_INVALIDARG,
			    i + 1 >= argc || argv[i + 1][0] == L'\0' || argv[i + 1][0] == L'-',
			    "-jsonl requires an output path.");
			options.jsonlPath = argv[++i];
			continue;
		}

		options.jsonArguments.push_back(arg);
		options.jsonlArguments.push_back(arg);

		if (_wcsicmp(arg, L"-verbose") == 0)
		{
			options.verbose = true;
		}
		else if (_wcsicmp(arg, L"-wfp") == 0)
		{
			options.wfpEvents = true;
		}
		else if (_wcsicmp(arg, L"-tcpip") == 0)
		{
			options.tcpipEvents = true;
		}
		else
		{
			parsed.unrecognizedArguments.push_back(arg);
		}
	}

	if (helpRequested)
	{
		parsed.action = CommandLineAction::ShowUsage;
		parsed.exitCode = 0;
		return parsed;
	}

	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    options.jsonPath != nullptr && options.jsonlPath != nullptr,
	    "-json and -jsonl cannot be specified together.");

	if (options.jsonPath != nullptr)
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !parsed.unrecognizedArguments.empty(),
		    "-json supports only -wfp and -tcpip (plus -verbose).");
		THROW_HR_IF_MSG(E_INVALIDARG, !options.wfpEvents && !options.tcpipEvents, "-json requires -wfp and/or -tcpip.");
		ValidateEventJsonLinesArguments(options.jsonArguments);
	}
	if (options.jsonlPath != nullptr)
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !parsed.unrecognizedArguments.empty(),
		    "-jsonl supports only -wfp and -tcpip (plus -verbose).");
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !options.wfpEvents && !options.tcpipEvents,
		    "-jsonl requires -wfp and/or -tcpip.");
		ValidateEventJsonLinesArguments(options.jsonlArguments);
	}

	if (!parsed.unrecognizedArguments.empty())
	{
		parsed.action = CommandLineAction::Reject;
		parsed.rejection = CommandLineRejection::UnrecognizedArguments;
		parsed.exitCode = static_cast<int>(E_INVALIDARG);
		return parsed;
	}

	if (!options.wfpEvents && !options.tcpipEvents)
	{
		parsed.action = CommandLineAction::Reject;
		parsed.rejection = CommandLineRejection::NoEventCommand;
		parsed.exitCode = static_cast<int>(E_INVALIDARG);
		return parsed;
	}

	parsed.action = CommandLineAction::Run;
	parsed.exitCode = 0;
	return parsed;
}
