// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <numeric>
#include <thread>
#include <vector>

#include <Windows.h>
#include <combaseapi.h>
#include <netfw.h>

#include "FwDiagnose.h"

#include "FirewallRules.h"
#include "WfpCounters.h"

#include <wil/network.h>
#include <wil/registry.h>
#include <wil/resource.h>
#include <winrt/base.h>

#include "AppContainers.h"
#include "CommandLine.h"
#include "ProfileJsonReport.h"

// set when an exception ended the run, rather than a failure that was reported and recorded
static bool g_runStoppedByException = false;
// the step RunFwDiagnose is running, a static literal: an exception that ends the run is reported against it
static PCWSTR g_runningStep = L"load_configuration";

// atomic because filters can be restored from the console control handler's thread
static std::atomic<HRESULT> g_firstOperationFailure{S_OK};
void
RecordOperationFailure(HRESULT error) noexcept
{
	if (FAILED(error))
	{
		HRESULT expected = S_OK;
		g_firstOperationFailure.compare_exchange_strong(expected, error);
	}
}

HRESULT
FirstOperationFailure() noexcept
{
	return g_firstOperationFailure.load();
}

// manually turn on debug output for lower-level debugging
static bool g_debugOutputEnabled = false;
bool
DebugOutputEnabled() noexcept
{
	return g_debugOutputEnabled;
}

// the validated command line: ParseCommandLine's options, applied once before anything runs
static CommandLineOptions g_options;

bool
VerboseOutputEnabled() noexcept
{
	return g_options.verbose;
}

bool
AnalyzeRulesEnabled() noexcept
{
	return g_options.analyzeRules;
}

bool
CleanBrokenRulesEnabled() noexcept
{
	return g_options.cleanRules;
}

DEFINE_ENUM_FLAG_OPERATORS(NET_FW_PROFILE_TYPE2)

std::vector<NET_FW_PROFILE_TYPE2>
GetShieldsUpProfiles() noexcept
{
	std::vector<NET_FW_PROFILE_TYPE2> enabledProfiles{};
	if (g_options.shieldsUpPublic)
	{
		enabledProfiles.push_back(NET_FW_PROFILE2_PUBLIC);
	}
	if (g_options.shieldsUpPrivate)
	{
		enabledProfiles.push_back(NET_FW_PROFILE2_PRIVATE);
	}
	if (g_options.shieldsUpDomain)
	{
		enabledProfiles.push_back(NET_FW_PROFILE2_DOMAIN);
	}
	return enabledProfiles;
}

bool
TurnOffShieldsUpSet() noexcept
{
	return g_options.disableShieldsUp;
}
bool
TurnOnShieldsUpSet() noexcept
{
	return g_options.enableShieldsUp;
}

bool
WfpOutputEnabled() noexcept
{
	return g_options.analyzeWfp;
}

bool
RemoveWfpCalloutFiltersEnabled() noexcept
{
	return g_options.removeCallouts;
}
const std::wstring&
RemoveCalloutDriverName() noexcept
{
	return g_options.removeCalloutDriverName;
}
PCWSTR
GetNamedEventForRestoringFilters() noexcept
{
	return L"FwDiagnoseCalloutsLoadedEvent";
}

static void
PrintUsage() noexcept
{
	std::printf(
	    "\n"
	    "FwDiagnose.exe [options] [-verbose]\n"
	    "\n"
	    "  This utility provides options to analyze Windows Firewall rules and Windows Filter Platform filters.\n"
	    "  It also has utility functions for:\n"
	    "     - toggling the Shield's Up Windows Firewall setting (blocking all inbound connections)\n"
	    "     - listing installed App-Packages\n"
	    "     - temporarily removing filters for 3rd party WFP callout drivers\n"
	    "\n"
	    "  -? : Show this help message.\n"
	    "\n"
	    "  -analyze-rules : Analyzes firewall rules for potential issues (status, applications, app packages and\n"
	    "                   package references, user targets, SID owners, WFP filter rankings, duplicates, and\n"
	    "                   inbound allow rules across Firewall profiles)\n"
	    "  -clean-rules   : Prompts to delete duplicate rules\n"
	    "                 : Prompts to delete rules with application exes referencing non-existing files\n"
	    "                 : Prompts to delete rules with a package family name referencing a package confirmed not "
	    "installed\n"
	    "                 : Prompts to delete rules referencing unknown SIDs\n"
	    "                 : Prompts to delete isolation rules with a SIDs referencing non-existing profiles\n"
	    "                 : Requires the native 64-bit build on 64-bit Windows\n"
	    "\n"
	    "  -enable-shields-up  : Enables the Windows Firewall 'Shields Up' feature which blocks all inbound "
	    "connections\n"
	    "                        By default, enables Shields Up for all profiles\n"
	    "                        Optionally, specify the profile name - e.g. -enable-shields-up:Public\n"
	    "  -disable-shields-up : Disables the Windows Firewall 'Shields Up' feature which blocks all inbound "
	    "connections\n"
	    "                        By default, disables Shields Up for all profiles\n"
	    "                        Optionally, specify the profile name - e.g. -disable-shields-up:Public\n"
	    "\n"
	    "  -list-app-packages : Output details of all installed app packages and registered AppContainers\n"
	    "\n"
	    "  -analyze-wfp  : Output details of WFP objects (callouts, sublayers, and filters)\n"
	    "                : This requires Administrator privileges\n"
	    "\n"
	    "  -remove-callouts      : Prompt to temporarily remove filters for 3rd party WFP callout drivers\n"
	    "                        : By default will prompt for all drivers to be temporarily removed (unless -driver is "
	    "specified)\n"
	    "                        : Will restore any removed filters before this program exits\n"
	    "                        : Requires the native 64-bit build on 64-bit Windows\n"
	    "  -driver <driver_name> : Specify the driver name for the callout removal\n"
	    "                        : Can only be specified after -remove-callouts\n"
	    "  -signal-restore-callouts : automatically unblocks another instance of FwDiagnose -remove-callouts\n"
	    "                             that is waiting to be signaled to restore the removed callout\n"
	    "\n"
	    "  -verbose : Output additional verbose details of rules and WFP objects\n"
	    "  -json <path> : Also write the results to UTF-8 JSON (overwrites path)\n"
	    "                 Supports -analyze-rules, -clean-rules, -list-app-packages, -analyze-wfp, and Shields Up "
	    "commands.\n"
	    "                 -analyze-wfp and -list-app-packages must be used alone (apart from -verbose).\n");
}

// Acts on the signal-restore-callouts command: unblocks another FwDiagnose instance waiting to restore filters
static int
SignalRestoreCallouts()
{
	const auto restore_filters_event{OpenEventW(EVENT_MODIFY_STATE, FALSE, GetNamedEventForRestoringFilters())};
	if (!restore_filters_event)
	{
		std::printf(
		    "Failed to open event to signal restore of callouts. Error: 0x%lx\n",
		    HRESULT_FROM_WIN32(GetLastError()));
		return ERROR_INTERNAL_ERROR;
	}

	SetEvent(restore_filters_event);
	std::printf(
	    "Signaled another instance of FwDiagnose to restore filters to callouts (named event: %ws)\n",
	    GetNamedEventForRestoringFilters());
	CloseHandle(restore_filters_event);
	return 0;
}

// Runs the commands in g_options, which ParseCommandLine has already validated
static int
RunFwDiagnose()
try
{
	g_runningStep = L"load_configuration";
	const auto wsa_startup = wil::network::WSAStartup();

	if (g_options.listAppPackages)
	{
		g_runningStep = L"list_app_packages";
		LoadAllAppPackages();
		LoadAllAppContainers();
		PrintAllAppPackages();
		WriteListAppPackagesJson(
		    GetAppPackageInventorySnapshot(),
		    GetAppContainerInventorySnapshot(),
		    JsonCommand::ListAppPackages);
		RecordOperationFailure(GetAppPackagesLoadResult());
		RecordOperationFailure(GetAppContainersLoadResult());
		return FirstOperationFailure();
	}

	if (RemoveWfpCalloutFiltersEnabled() && g_options.driverSpecified)
	{
		std::printf("* Temporarily removing filters for callout driver: %ws\n", RemoveCalloutDriverName().c_str());
	}

	// load Firewall, WFP, and AppContainer details
	auto wfp_thread = std::thread{[]
	                              {
		                              LoadWfpCallouts();
		                              LoadWfpSubLayers();
		                              LoadWfpProviders();
		                              LoadWfpFilters();
		                              UpdateCalloutsByFilterCounts();
		                              SortCalloutsByFilterCounts();
		                              SortFilterDetailsByFilterId();
	                              }};

	if (RemoveWfpCalloutFiltersEnabled())
	{
		wfp_thread.join();
		g_runningStep = L"remove_wfp_callout_filters";
		TemporarilyRemoveWfpCalloutFilters();
		return FirstOperationFailure();
	}

	auto firewall_thread = std::thread{[]
	                                   {
		                                   LoadFirewallRules();
	                                   }};
	auto app_package_thread = std::thread{[]
	                                      {
		                                      LoadAllAppPackages();
		                                      LoadAllAppContainers();
	                                      }};

	// joining in the order of expected time-to-complete
	// (WFP often taking a while)
	app_package_thread.join();
	firewall_thread.join();
	wfp_thread.join();

	if (AnalyzeRulesEnabled() || CleanBrokenRulesEnabled())
	{
		g_runningStep = CleanBrokenRulesEnabled() ? L"clean_rules" : L"analyze_rules";
		ProcessFirewallPolicy(CleanBrokenRulesEnabled() ? JsonCommand::CleanRules : JsonCommand::AnalyzeRules);
		ProcessFirewallRules();
	}

	if (TurnOnShieldsUpSet() || TurnOffShieldsUpSet())
	{
		g_runningStep = L"change_shields_up";
		ProcessShieldsUp();
	}

	if (WfpOutputEnabled())
	{
		g_runningStep = L"analyze_wfp";
		OutputWfpDetails();
	}

	return FirstOperationFailure();
}
catch (const wil::ResultException& ex)
{
	std::printf(
	    "\n*** The run stopped: %ls failed (0x%08X): %hs\n",
	    g_runningStep,
	    static_cast<uint32_t>(ex.GetErrorCode()),
	    ex.what()); // NOLINT(clang-diagnostic-format)
	RecordReportJsonFailure(ex.GetErrorCode(), g_runningStep, ex.what());
	g_runStoppedByException = true;
	return ex.GetErrorCode();
}
catch (const std::exception& ex)
{
	std::printf(
	    "\n*** The run stopped: %ls failed (0x%08X): %hs\n",
	    g_runningStep,
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR)),
	    ex.what());
	RecordReportJsonFailure(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR), g_runningStep, ex.what());
	g_runStoppedByException = true;
	return ERROR_INTERNAL_ERROR;
}

//
// GetWmainExitCode
//
// Parses and validates the whole command line, then opens the JSON report, runs the requested commands, and writes
// the report. A rejected command line, and -?, print and return before any file is created, and
// -signal-restore-callouts signals only after the whole command line is validated. wmain calls this while COM is
// initialized, so these handlers, and the destruction of the exceptions they catch, happen before COM is
// uninitialized.
//
// Returns:
//   The process exit code: the run's result, or the error code of an exception that stopped it.
//
static int
GetWmainExitCode(int argc, wchar_t* argv[])
try
{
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
		if (parsed.rejection == CommandLineRejection::RemovedCommand)
		{
			std::printf("%ls has been removed: its analysis is now part of -analyze-rules.\n", parsed.removedCommand);
		}
		else if (parsed.rejection == CommandLineRejection::UnsupportedOnWow64)
		{
			std::printf(
			    "%ls is not supported in a 32-bit WOW64 process: use the native 64-bit build.\n",
			    parsed.unsupportedWow64Command);
		}
		else if (parsed.rejection == CommandLineRejection::UnrecognizedArguments)
		{
			std::printf("Unrecognized arguments: ");
			for (const auto* argument : parsed.unrecognizedArguments)
			{
				std::printf(" %ws ", argument);
			}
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

	// the exit code only matches the first recorded failure if the run continued to the end
	const auto outcome = !g_runStoppedByException && exitCode == FirstOperationFailure()
	                         ? ReportRunOutcome::RanToEnd
	                         : ReportRunOutcome::StoppedEarly;
	FinishProfileJsonReport(exitCode, outcome);
	return exitCode;
}
catch (const wil::ResultException& ex)
{
	std::printf("\n*** An error occurred (0x%lx): %hs\n", ex.GetErrorCode(), ex.what());
	return ex.GetErrorCode();
}
catch (const std::exception& ex)
{
	std::printf("\n*** An error occurred: %hs\n", ex.what());
	return ERROR_INTERNAL_ERROR;
}
// winrt::hresult_error does not derive from std::exception
catch (const winrt::hresult_error& ex)
{
	std::printf("\n*** An error occurred (0x%lx): %ls\n", ex.code().value, ex.message().c_str());
	return ex.code();
}

int __cdecl
wmain(int argc, wchar_t* argv[])
try
{
	const auto coInit = wil::CoInitializeEx();
	// declared after coInit so the JSON report's WinRT objects are released before COM is uninitialized
	const auto closeReport = wil::scope_exit(
	    []() noexcept
	    {
		    CloseProfileJsonReport();
	    });
	return GetWmainExitCode(argc, argv);
}
catch (const wil::ResultException& ex)
{
	// only CoInitializeEx can throw here; GetWmainExitCode handles the run's exceptions
	std::printf("\n*** An error occurred (0x%lx): %hs\n", ex.GetErrorCode(), ex.what());
	return ex.GetErrorCode();
}
