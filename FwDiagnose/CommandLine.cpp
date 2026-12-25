// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "CommandLine.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <string>
#include <vector>

#include <wil/result_macros.h>

#include "NormalizedFirewallRule.h"
#include "ProfileJsonReport.h"

namespace
{
bool
Matches(const PCWSTR argument, const PCWSTR name) noexcept
{
	return _wcsicmp(argument, name) == 0;
}

bool
Contains(const std::vector<PCWSTR>& args, const PCWSTR name) noexcept
{
	return std::ranges::any_of(
	    args,
	    [name](const auto* argument)
	    {
		    return Matches(argument, name);
	    });
}

// removes every occurrence, as each option may be repeated
void
RemoveAll(std::vector<PCWSTR>& args, const PCWSTR name)
{
	const auto removed = std::ranges::remove_if(
	    args,
	    [name](const auto* argument)
	    {
		    return Matches(argument, name);
	    });
	args.erase(removed.begin(), args.end());
}

// removes every occurrence of the flag and reports whether there was one
bool
TakeFlag(std::vector<PCWSTR>& args, const PCWSTR name)
{
	if (!Contains(args, name))
	{
		return false;
	}
	RemoveAll(args, name);
	return true;
}

ParsedCommandLine&&
Rejected(ParsedCommandLine& result, const CommandLineRejection rejection, const int exitCode) noexcept
{
	result.action = CommandLineAction::Reject;
	result.rejection = rejection;
	result.exitCode = exitCode;
	return std::move(result);
}

// the profile forms of -enable-shields-up and -disable-shields-up share their checks
struct ShieldsUpProfileForm
{
	PCWSTR disableName;
	PCWSTR enableName;
	bool CommandLineOptions::* profile;
};

} // namespace

PCSTR
GetCommandLineRejectionMessage(const CommandLineRejection rejection) noexcept
{
	switch (rejection)
	{
	case CommandLineRejection::SignalWithOtherOptions:
	{
		return "The -signal-restore-callouts option cannot be specified with any other options\n";
	}
	case CommandLineRejection::DisableShieldsUpRepeated:
	{
		return "-disable-shields-up was already specified - cannot specify this more than once\n";
	}
	case CommandLineRejection::EnableShieldsUpRepeated:
	{
		return "-enable-shields-up was already specified - cannot specify this more than once\n";
	}
	case CommandLineRejection::EnableAndDisableShieldsUp:
	{
		return "-enable-shields-up and -disable-shields-up cannot be specified together\n";
	}
	case CommandLineRejection::DriverNameMissing:
	{
		return "A driver name must be specified after -driver\n";
	}
	case CommandLineRejection::None:
	case CommandLineRejection::RemovedCommand:
	case CommandLineRejection::UnsupportedOnWow64:
	case CommandLineRejection::UnrecognizedArguments:
	{
		break;
	}
	}
	return nullptr;
}

ParsedCommandLine
ParseCommandLine(const int argc, const wchar_t* const argv[])
{
	return ParseCommandLine(argc, argv, RunningUnderWow64());
}

ParsedCommandLine
ParseCommandLine(const int argc, const wchar_t* const argv[], const bool runningUnderWow64)
{
	ParsedCommandLine result;
	auto& options = result.options;

	// -? wins everywhere, including as the would-be -json path, so it is checked on the raw command line
	for (int index = 1; index < argc; ++index)
	{
		if (Matches(argv[index], L"-?"))
		{
			result.action = CommandLineAction::ShowUsage;
			result.exitCode = 0;
			return result;
		}
	}

	// removed commands take precedence over every check except -? (so -json and package takeover also report
	// the removal and never create an output file)
	for (int index = 1; index < argc; ++index)
	{
		constexpr std::array<PCWSTR, 2> c_removedCommands{
		    L"-analyze-inbound-rules",
		    L"-analyze-app-package-rules",
		};
		for (const auto* removed : c_removedCommands)
		{
			if (Matches(argv[index], removed))
			{
				result.removedCommand = removed;
				return Rejected(result, CommandLineRejection::RemovedCommand, static_cast<int>(ERROR_BAD_ARGUMENTS));
			}
		}
	}

	std::vector<PCWSTR> arguments(argv, argv + argc);
	for (size_t index = 1; index < arguments.size();)
	{
		if (Matches(arguments[index], L"-json"))
		{
			THROW_HR_IF_MSG(E_INVALIDARG, options.jsonPath != nullptr, "-json cannot be specified more than once.");
			THROW_HR_IF_MSG(
			    E_INVALIDARG,
			    index + 1 == arguments.size() || arguments[index + 1][0] == L'\0' || arguments[index + 1][0] == L'-',
			    "-json requires an output path.");
			options.jsonPath = arguments[index + 1];
			arguments.erase(
			    arguments.begin() + static_cast<ptrdiff_t>(index),
			    arguments.begin() + static_cast<ptrdiff_t>(index + 2));
			continue;
		}
		if (Matches(arguments[index], L"-jsonl"))
		{
			THROW_HR_IF_MSG(E_INVALIDARG, options.jsonlPath != nullptr, "-jsonl cannot be specified more than once.");
			THROW_HR_IF_MSG(
			    E_INVALIDARG,
			    index + 1 == arguments.size() || arguments[index + 1][0] == L'\0' || arguments[index + 1][0] == L'-',
			    "-jsonl requires an output path.");
			options.jsonlPath = arguments[index + 1];
			arguments.erase(
			    arguments.begin() + static_cast<ptrdiff_t>(index),
			    arguments.begin() + static_cast<ptrdiff_t>(index + 2));
			continue;
		}
		++index;
	}

	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    options.jsonPath != nullptr && options.jsonlPath != nullptr,
	    "-json and -jsonl cannot be specified together.");

	std::vector<PCWSTR> args;
	if (arguments.size() > 1)
	{
		args.assign(arguments.begin() + 1, arguments.end());
	}
	if (options.jsonPath)
	{
		options.jsonArguments = args;
	}
	if (options.jsonlPath)
	{
		options.jsonlArguments = args;
	}

	if (!options.jsonPath && !options.jsonlPath && args.empty())
	{
		result.action = CommandLineAction::ShowUsage;
		result.exitCode = static_cast<int>(E_INVALIDARG);
		return result;
	}

	options.verbose = TakeFlag(args, L"-verbose");

	if (!options.jsonPath && !options.jsonlPath && Contains(args, L"-signal-restore-callouts"))
	{
		if (args.size() != 1)
		{
			return Rejected(result, CommandLineRejection::SignalWithOtherOptions, static_cast<int>(E_INVALIDARG));
		}
		result.action = CommandLineAction::SignalRestoreCallouts;
		result.exitCode = 0;
		return result;
	}

	if (runningUnderWow64)
	{
		constexpr std::array<PCWSTR, 2> c_unsupportedWow64Commands{
		    L"-clean-rules",
		    L"-remove-callouts",
		};
		for (const auto* argument : args)
		{
			for (const auto* unsupported : c_unsupportedWow64Commands)
			{
				if (Matches(argument, unsupported))
				{
					result.unsupportedWow64Command = unsupported;
					return Rejected(
					    result,
					    CommandLineRejection::UnsupportedOnWow64,
					    static_cast<int>(ERROR_NOT_SUPPORTED));
				}
			}
		}
	}

	if (options.jsonPath)
	{
		ValidateProfileJsonArguments(options.jsonArguments);
	}
	if (options.jsonlPath)
	{
		ValidateEventJsonLinesArguments(options.jsonlArguments);
	}

	options.analyzeRules = TakeFlag(args, L"-analyze-rules");
	options.cleanRules = TakeFlag(args, L"-clean-rules");
	options.analyzeWfp = TakeFlag(args, L"-analyze-wfp");
	options.wfpEvents = TakeFlag(args, L"-wfp-events");
	options.tcpipEvents = TakeFlag(args, L"-tcpip-events");

	static const ShieldsUpProfileForm c_profileForms[] = {
	    {.disableName = L"-disable-shields-up:private",
	     .enableName = L"-enable-shields-up:private",
	     .profile = &CommandLineOptions::shieldsUpPrivate},
	    {.disableName = L"-disable-shields-up:public",
	     .enableName = L"-enable-shields-up:public",
	     .profile = &CommandLineOptions::shieldsUpPublic},
	    {.disableName = L"-disable-shields-up:domain",
	     .enableName = L"-enable-shields-up:domain",
	     .profile = &CommandLineOptions::shieldsUpDomain},
	};

	// the disable checks run before the enable checks, and both before the conflict check
	if (TakeFlag(args, L"-disable-shields-up"))
	{
		options.disableShieldsUp = true;
		options.shieldsUpPublic = true;
		options.shieldsUpPrivate = true;
		options.shieldsUpDomain = true;
	}
	for (const auto& form : c_profileForms)
	{
		if (Contains(args, form.disableName))
		{
			if (options.disableShieldsUp)
			{
				return Rejected(result, CommandLineRejection::DisableShieldsUpRepeated, static_cast<int>(E_INVALIDARG));
			}
			RemoveAll(args, form.disableName);
			options.*(form.profile) = true;
			options.disableShieldsUp = true;
		}
	}

	if (TakeFlag(args, L"-enable-shields-up"))
	{
		options.enableShieldsUp = true;
		options.shieldsUpPublic = true;
		options.shieldsUpPrivate = true;
		options.shieldsUpDomain = true;
	}
	for (const auto& form : c_profileForms)
	{
		if (Contains(args, form.enableName))
		{
			if (options.enableShieldsUp)
			{
				return Rejected(result, CommandLineRejection::EnableShieldsUpRepeated, static_cast<int>(E_INVALIDARG));
			}
			RemoveAll(args, form.enableName);
			options.*(form.profile) = true;
			options.enableShieldsUp = true;
		}
	}

	if (options.enableShieldsUp && options.disableShieldsUp)
	{
		return Rejected(result, CommandLineRejection::EnableAndDisableShieldsUp, static_cast<int>(E_INVALIDARG));
	}

	if (TakeFlag(args, L"-remove-callouts"))
	{
		options.removeCallouts = true;

		const auto foundDriver = std::ranges::find_if(
		    args,
		    [](const auto* argument)
		    {
			    return Matches(argument, L"-driver");
		    });
		if (foundDriver != args.end())
		{
			const auto driverName = std::next(foundDriver);
			if (driverName == args.end())
			{
				return Rejected(result, CommandLineRejection::DriverNameMissing, static_cast<int>(E_INVALIDARG));
			}
			options.removeCalloutDriverName = *driverName;
			options.driverSpecified = true;
			// remove the driver name as well so that it is not an unrecognized argument
			args.erase(driverName);
			RemoveAll(args, L"-driver");
		}
	}

	// a package command takes over the run and, as before, does not check for unrecognized arguments
	if (TakeFlag(args, L"-list-app-packages"))
	{
		options.listAppPackages = true;
		return result;
	}

	if (!args.empty())
	{
		result.unrecognizedArguments = std::move(args);
		return Rejected(result, CommandLineRejection::UnrecognizedArguments, static_cast<int>(ERROR_BAD_ARGUMENTS));
	}

	return result;
}
