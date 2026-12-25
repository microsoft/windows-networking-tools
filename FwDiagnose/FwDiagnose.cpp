// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <format>
#include <memory>
#include <numeric>
#include <thread>
#include <vector>

#include <Windows.h>
#include <combaseapi.h>
#include <netfw.h>

#include "FwDiagnose.h"

#include "EventRecords.h"
#include "EventSink.h"
#include "FirewallRules.h"
#include "TcpipEvents.h"
#include "WfpCounters.h"
#include "WfpEvents.h"

#include <ctEtwReader.hpp>
#include <wil/network.h>
#include <wil/registry.h>
#include <wil/resource.h>
#include <winrt/base.h>

#include "AppContainers.h"
#include "CommandLine.h"
#include "IpProperties.h"
#include "ProfileJsonReport.h"

// set when an exception ended the run, rather than a failure that was reported and recorded
static bool g_runStoppedByException = false;
// the step RunFwDiagnose is running, a static literal: an exception that ends the run is reported against it
static PCWSTR g_runningStep = L"load_configuration";

// active live-event structured output sessions, owned by GetWmainExitCode
static std::shared_ptr<EventJsonLinesWriter> g_activeEventJsonlWriter;
static EventJsonSpoolSession* g_activeEventSpoolSession = nullptr;
static std::wstring g_activeEventJsonlRunId;
static std::vector<JsonCommand> g_activeEventJsonlCommands;
static bool g_activeEventJsonlStartedWritten = false;
static bool g_activeEventJsonlFinishedWritten = false;

static std::wstring
UtcTimestampNow()
{
	SYSTEMTIME time{};
	::GetSystemTime(&time);
	return std::format(
	    L"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
	    time.wYear,
	    time.wMonth,
	    time.wDay,
	    time.wHour,
	    time.wMinute,
	    time.wSecond,
	    time.wMilliseconds);
}

static std::wstring
CreateGuidStringUpper()
{
	GUID id{};
	THROW_IF_FAILED(::CoCreateGuid(&id));
	return std::format(
	    L"{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
	    id.Data1,
	    id.Data2,
	    id.Data3,
	    id.Data4[0],
	    id.Data4[1],
	    id.Data4[2],
	    id.Data4[3],
	    id.Data4[4],
	    id.Data4[5],
	    id.Data4[6],
	    id.Data4[7]);
}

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
WfpEventEnumerationEnabled() noexcept
{
	return g_options.wfpEvents;
}

static bool
TcpipEventEnumerationEnabled() noexcept
{
	return g_options.tcpipEvents;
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
	    "     - listening for and writing NetEvents from WFP\n"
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
	    "  -wfp-events   : Listen for and print all NetEvents from WFP\n"
	    "  -tcpip-events : Listen for and print TCPIP packet drop events from ETW\n"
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
	    "                 Supports -analyze-rules, -clean-rules, -list-app-packages, -analyze-wfp, Shields Up,\n"
	    "                 -wfp-events, and -tcpip-events commands.\n"
	    "                 -analyze-wfp and -list-app-packages must be used alone (apart from -verbose).\n"
	    "                 Live event commands (-wfp-events, -tcpip-events) cannot be combined with report commands\n"
	    "                 and spool to <path>.spool.jsonl before assembling <path> on clean stop.\n"
	    "  -jsonl <path> : Stream live event records as UTF-8 JSON Lines (cannot be combined with -json)\n"
	    "                  Supports -wfp-events and -tcpip-events (plus -verbose).\n");
}

static HRESULT
RunLiveEventCapture(std::wstring_view contextCollectedAt)
{
	const bool captureWfp = WfpEventEnumerationEnabled();
	const bool captureTcpip = TcpipEventEnumerationEnabled();
	if (!captureWfp && !captureTcpip)
	{
		return S_OK;
	}

	g_runningStep = (captureWfp && captureTcpip) ? L"listen_events"
	                : captureWfp                 ? L"listen_wfp_events"
	                                             : L"listen_tcpip_events";

	const std::wstring startedAt =
	    g_activeEventSpoolSession ? g_activeEventSpoolSession->StartedAt() : UtcTimestampNow();
	if (g_activeEventSpoolSession)
	{
		g_activeEventSpoolSession->SetContextCollectedAt(contextCollectedAt);
	}

	std::shared_ptr<EventJsonLinesWriter> activeWriter =
	    g_activeEventJsonlWriter                                             ? g_activeEventJsonlWriter
	    : (g_activeEventSpoolSession && g_activeEventSpoolSession->IsOpen()) ? g_activeEventSpoolSession->SharedWriter()
	                                                                         : nullptr;

	if (g_activeEventJsonlWriter && !g_activeEventJsonlStartedWritten)
	{
		const HRESULT startLineHr = g_activeEventJsonlWriter->WriteCaptureStarted(
		    g_activeEventJsonlRunId,
		    g_activeEventJsonlCommands,
		    VerboseOutputEnabled(),
		    contextCollectedAt);
		if (FAILED(startLineHr))
		{
			return startLineHr;
		}
		g_activeEventJsonlStartedWritten = true;
	}

	// Route WFP admin-privilege check through structured output so -jsonl / -json record a valid failed capture.
	if (captureWfp && !HasFirewallAdminAccess())
	{
		constexpr HRESULT accessDeniedHr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		const std::wstring message =
		    L"Administrative privileges required to subscribe to WFP NetEvents; try running from an elevated "
		    L"Administrator command prompt.";
		std::printf(
		    "  %ls failed (0x%08X): administrative privileges required - try running from an elevated Administrator "
		    "command prompt.\n",
		    c_firewallAdminAccessOperation,
		    static_cast<uint32_t>(accessDeniedHr));

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Failed;
		summary.stopReason = EventStopReason::Error;
		summary.exitCode = static_cast<int>(accessDeniedHr);
		summary.startedAt = startedAt;
		summary.finishedAt = UtcTimestampNow();
		summary.contextCollectedAt = std::wstring(contextCollectedAt);

		if (g_activeEventJsonlWriter)
		{
			(void)g_activeEventJsonlWriter->WriteAdminAccessDeniedDiagnostic(
			    L"wfp_events",
			    accessDeniedHr,
			    c_firewallAdminAccessOperation,
			    message);
			if (captureTcpip)
			{
				(void)g_activeEventJsonlWriter->WriteCaptureCallbackFailedDiagnostic(
				    L"tcpip_events",
				    accessDeniedHr,
				    L"subscribe_tcpip_events",
				    L"TCPIP event capture did not start because WFP event capture failed its privilege check.");
			}
			summary.diagnosticCount = g_activeEventJsonlWriter->DiagnosticsWritten();
			(void)g_activeEventJsonlWriter->WriteCaptureFinished(summary);
			(void)g_activeEventJsonlWriter->Flush();
			g_activeEventJsonlWriter->Close();
			g_activeEventJsonlFinishedWritten = true;
		}
		else if (g_activeEventSpoolSession)
		{
			(void)g_activeEventSpoolSession->RecordSourceStartupFailure(
			    JsonCommand::WfpEvents,
			    true,
			    accessDeniedHr,
			    c_firewallAdminAccessOperation,
			    message);
			if (captureTcpip)
			{
				(void)g_activeEventSpoolSession->RecordSourceStartupFailure(
				    JsonCommand::TcpipEvents,
				    false,
				    accessDeniedHr,
				    L"subscribe_tcpip_events",
				    L"TCPIP event capture did not start because WFP event capture failed its privilege check.");
			}
			summary.diagnosticCount = activeWriter ? activeWriter->DiagnosticsWritten() : 0;
			(void)g_activeEventSpoolSession->AssembleFinalReport(summary, false);
		}
		return accessDeniedHr;
	}

	std::atomic<uint64_t> etwLostCount{0};
	std::optional<JsonCommand> failedStartupSource;
	HRESULT startupError = S_OK;
	std::wstring startupErrorMessage;

	const std::wstring contextCopy{contextCollectedAt};
	EventCaptureStopper stopper{};
	EventSink sink{
	    [activeWriter, contextCopy](const EventItem& item) -> HRESULT
	    {
		    if (const auto* wfp = std::get_if<WfpEventRecord>(&item.payload))
		    {
			    std::printf("%ls", RenderWfpEventConsole(*wfp).c_str());
			    if (activeWriter)
			    {
				    return activeWriter->WriteWfpEvent(*wfp, contextCopy);
			    }
		    }
		    else if (const auto* tcpip = std::get_if<TcpipEventRecord>(&item.payload))
		    {
			    std::printf("%ls", RenderTcpipEventConsole(*tcpip).c_str());
			    if (activeWriter)
			    {
				    return activeWriter->WriteTcpipEvent(*tcpip);
			    }
		    }
		    else if (const auto* diag = std::get_if<EventDiagnostic>(&item.payload))
		    {
			    std::printf("%ls", RenderEventDiagnosticConsole(*diag).c_str());
			    if (activeWriter)
			    {
				    const std::wstring_view source =
				        (diag->code == EventDiagnosticCode::EtwEventsLost) ? L"tcpip_events" : L"capture";
				    return activeWriter->WriteEventDiagnostic(source, *diag);
			    }
		    }
		    return S_OK;
	    },
	    c_eventQueueCapacity,
	    c_eventQueueBlockTimeoutMs,
	    stopper.MakeErrorStopCallback()};

	WfpEventSubscription wfpSubscription{};
	TcpipEventSubscription tcpipSubscription{};
	std::vector<EventCaptureSource> sources;

	if (captureWfp)
	{
		sources.push_back(
		    EventCaptureSource{
		        .name = L"wfp",
		        .start = [&]() -> HRESULT
		        {
			        const HRESULT hr = wfpSubscription.Start(
			            [&sink](const FWPM_NET_EVENT5& event) noexcept
			            {
				            try
				            {
					            sink.Enqueue(CaptureWfpEvent(event));
				            }
				            catch (...)
				            {
				            }
			            });
			        if (FAILED(hr))
			        {
				        failedStartupSource = JsonCommand::WfpEvents;
				        startupError = hr;
				        startupErrorMessage = L"Failed to subscribe to WFP NetEvents.";
			        }
			        else
			        {
				        std::printf(
				            "\n"
				            "**************************************************************************************\n"
				            "                            Subscribed to WFP NetEvents                               \n"
				            "                      ( press Ctrl-C to stop processing events )                      \n"
				            "**************************************************************************************\n");
			        }
			        return hr;
		        },
		        .stop =
		            [&wfpSubscription]() noexcept
		        {
			        wfpSubscription.Stop();
		        }});
	}

	if (captureTcpip)
	{
		sources.push_back(
		    EventCaptureSource{
		        .name = L"tcpip",
		        .start = [&]() -> HRESULT
		        {
			        const HRESULT hr = tcpipSubscription.Start(
			            [&sink](const EVENT_RECORD& eventRecord, const EtwClockReference& clockRef) noexcept
			            {
				            try
				            {
					            auto captured = CaptureTcpipEvent(eventRecord, clockRef);
					            if (captured.has_value())
					            {
						            sink.Enqueue(std::move(*captured));
					            }
				            }
				            catch (...)
				            {
				            }
			            });
			        if (FAILED(hr))
			        {
				        failedStartupSource = JsonCommand::TcpipEvents;
				        startupError = hr;
				        startupErrorMessage = L"Failed to start TCPIP ETW trace session.";
			        }
			        else
			        {
				        std::printf(
				            "\n"
				            "**************************************************************************************\n"
				            "                           Subscribed to TCPIP ETW Events                             \n"
				            "                      ( press Ctrl-C to stop processing events )                      \n"
				            "**************************************************************************************\n");
			        }
			        return hr;
		        },
		        .stop =
		            [&tcpipSubscription, &sink, &etwLostCount]() noexcept
		        {
			        tcpipSubscription.Stop(
			            &sink,
			            [&etwLostCount](PCWSTR name) noexcept -> std::optional<ULONG>
			            {
				            const auto lost = QueryTcpipSessionEventsLost(name);
				            if (lost.has_value() && *lost > 0)
				            {
					            etwLostCount.store(*lost, std::memory_order_relaxed);
				            }
				            return lost;
			            });
		        }});
	}

	const auto captureResult = RunEventCapture(
	    sink,
	    stopper,
	    sources,
	    [&](const EventCaptureResult& res) -> HRESULT
	    {
		    std::fflush(stdout);

		    const bool urgentClose = stopper.IsUrgentClosing();
		    const uint64_t lost = etwLostCount.load(std::memory_order_relaxed);

		    if (failedStartupSource.has_value())
		    {
			    const PCWSTR op = (*failedStartupSource == JsonCommand::WfpEvents) ? L"subscribe_wfp_events"
			                                                                       : L"subscribe_tcpip_events";
			    const std::wstring_view src =
			        (*failedStartupSource == JsonCommand::WfpEvents) ? L"wfp_events" : L"tcpip_events";
			    if (g_activeEventJsonlWriter)
			    {
				    (void)g_activeEventJsonlWriter
				        ->WriteCaptureCallbackFailedDiagnostic(src, startupError, op, startupErrorMessage);
				    if (*failedStartupSource == JsonCommand::WfpEvents && captureTcpip)
				    {
					    (void)g_activeEventJsonlWriter->WriteCaptureCallbackFailedDiagnostic(
					        L"tcpip_events",
					        startupError,
					        L"subscribe_tcpip_events",
					        L"TCPIP event capture did not start because WFP event capture failed to subscribe.");
				    }
			    }
			    else if (g_activeEventSpoolSession)
			    {
				    (void)g_activeEventSpoolSession->RecordSourceStartupFailure(
				        *failedStartupSource,
				        false,
				        startupError,
				        op,
				        startupErrorMessage);
				    if (*failedStartupSource == JsonCommand::WfpEvents && captureTcpip)
				    {
					    (void)g_activeEventSpoolSession->RecordSourceStartupFailure(
					        JsonCommand::TcpipEvents,
					        false,
					        startupError,
					        L"subscribe_tcpip_events",
					        L"TCPIP event capture did not start because WFP event capture failed to subscribe.");
				    }
			    }
		    }

		    EventCaptureFinishedSummary summary{};
		    summary.stopReason = failedStartupSource.has_value() ? EventStopReason::Error : res.stopReason;
		    summary.exitCode = static_cast<int>(res.status);
		    summary.eventCount = res.sinkStats.written;
		    summary.droppedCount = res.sinkStats.dropped;
		    summary.etwLostCount = lost;
		    summary.diagnosticCount =
		        activeWriter ? activeWriter->DiagnosticsWritten() : res.sinkStats.diagnosticsWritten;
		    summary.abandonedOnCloseCount = res.sinkStats.abandonedOnCloseCount;
		    summary.startedAt = startedAt;
		    summary.finishedAt = UtcTimestampNow();
		    summary.contextCollectedAt = contextCopy;

		    const bool hasStatusLoweringDiagnostic =
		        activeWriter ? activeWriter->HadStatusLoweringDiagnostic() : (res.sinkStats.diagnosticsWritten > 0);
		    if (failedStartupSource.has_value() || FAILED(res.sinkStats.writerError))
		    {
			    summary.status = EventCaptureStatus::Failed;
		    }
		    else if (
		        summary.droppedCount > 0 || summary.etwLostCount > 0 || summary.abandonedOnCloseCount > 0 ||
		        hasStatusLoweringDiagnostic || urgentClose || FAILED(res.status))
		    {
			    summary.status = EventCaptureStatus::Partial;
		    }
		    else
		    {
			    summary.status = EventCaptureStatus::Completed;
		    }

		    HRESULT finalizeHr = S_OK;
		    if (g_activeEventJsonlWriter)
		    {
			    if (SUCCEEDED(res.sinkStats.writerError))
			    {
				    finalizeHr = g_activeEventJsonlWriter->WriteCaptureFinished(summary);
				    const HRESULT flushHr = g_activeEventJsonlWriter->Flush();
				    if (SUCCEEDED(finalizeHr))
				    {
					    finalizeHr = flushHr;
				    }
				    g_activeEventJsonlFinishedWritten = SUCCEEDED(finalizeHr);
			    }
			    g_activeEventJsonlWriter->Close();
		    }
		    else if (g_activeEventSpoolSession)
		    {
			    const bool mustPreserveSpool = urgentClose || FAILED(res.sinkStats.writerError);
			    finalizeHr = g_activeEventSpoolSession->AssembleFinalReport(summary, mustPreserveSpool);
		    }

		    stopper.SignalFinalized();
		    return finalizeHr;
	    });

	if (!captureResult.writerQuiesced)
	{
		// Detached EventSink writer thread may still be inside WriteFile; abandon lock-free without Flush/Close
		// while the detached thread's by-value shared_ptr<EventJsonLinesWriter> keeps the writer alive until exit.
		if (g_activeEventSpoolSession)
		{
			g_activeEventSpoolSession->AbandonDetachedWriterPreserveSpool();
		}
		else if (activeWriter)
		{
			activeWriter->AbandonNoClose();
		}
		stopper.SignalFinalized();
	}

	return captureResult.status;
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
	auto network_properties_thread = std::thread{[]
	                                             {
		                                             LoadIpProperties();
	                                             }};

	// joining in the order of expected time-to-complete
	// (WFP often taking a while)
	app_package_thread.join();
	firewall_thread.join();
	network_properties_thread.join();
	wfp_thread.join();
	const std::wstring contextCollectedAt = UtcTimestampNow();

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

	if (WfpEventEnumerationEnabled() || TcpipEventEnumerationEnabled())
	{
		const HRESULT eventHr = RunLiveEventCapture(contextCollectedAt);
		RecordOperationFailure(eventHr);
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

	std::shared_ptr<EventJsonLinesWriter> eventJsonlWriter;
	std::unique_ptr<EventJsonSpoolSession> eventSpoolSession;
	const auto clearEventOutputGlobals = wil::scope_exit(
	    []() noexcept
	    {
		    g_activeEventJsonlWriter.reset();
		    g_activeEventSpoolSession = nullptr;
		    g_activeEventJsonlRunId.clear();
		    g_activeEventJsonlCommands.clear();
		    g_activeEventJsonlStartedWritten = false;
		    g_activeEventJsonlFinishedWritten = false;
	    });

	if (g_options.jsonPath)
	{
		if (IsEventCaptureJsonRequest(g_options.jsonArguments))
		{
			eventSpoolSession = std::make_unique<EventJsonSpoolSession>();
			eventSpoolSession->Open(g_options.jsonPath, g_options.jsonArguments);
			g_activeEventSpoolSession = eventSpoolSession.get();
		}
		else
		{
			InitializeProfileJsonReport(g_options.jsonPath, g_options.jsonArguments);
		}
	}
	else if (g_options.jsonlPath)
	{
		eventJsonlWriter = std::make_shared<EventJsonLinesWriter>();
		eventJsonlWriter->Open(g_options.jsonlPath);
		g_activeEventJsonlWriter = eventJsonlWriter;
		g_activeEventJsonlRunId = CreateGuidStringUpper();
		g_activeEventJsonlCommands.clear();
		for (const auto* arg : g_options.jsonlArguments)
		{
			if (_wcsicmp(arg, L"-wfp-events") == 0 &&
			    std::ranges::find(g_activeEventJsonlCommands, JsonCommand::WfpEvents) ==
			        g_activeEventJsonlCommands.end())
			{
				g_activeEventJsonlCommands.push_back(JsonCommand::WfpEvents);
			}
			else if (
			    _wcsicmp(arg, L"-tcpip-events") == 0 &&
			    std::ranges::find(g_activeEventJsonlCommands, JsonCommand::TcpipEvents) ==
			        g_activeEventJsonlCommands.end())
			{
				g_activeEventJsonlCommands.push_back(JsonCommand::TcpipEvents);
			}
		}
		g_activeEventJsonlStartedWritten = false;
		g_activeEventJsonlFinishedWritten = false;
	}

	const auto exitCode = RunFwDiagnose();

	// If an exception stopped the run before RunLiveEventCapture finalized -jsonl or -json spool, finalize cleanly.
	// Never touch Flush()/Close() if the EventSink writer thread was detached and abandoned on urgent close.
	if (eventJsonlWriter && !eventJsonlWriter->IsAbandoned() && eventJsonlWriter->IsOpen() &&
	    !g_activeEventJsonlFinishedWritten)
	{
		if (!g_activeEventJsonlStartedWritten)
		{
			(void)eventJsonlWriter
			    ->WriteCaptureStarted(g_activeEventJsonlRunId, g_activeEventJsonlCommands, VerboseOutputEnabled(), {});
		}
		const HRESULT failureHr = FAILED(static_cast<HRESULT>(exitCode)) ? static_cast<HRESULT>(exitCode) : E_FAIL;
		for (const auto cmd : g_activeEventJsonlCommands)
		{
			const auto fallbackSource = (cmd == JsonCommand::TcpipEvents) ? L"tcpip_events" : L"wfp_events";
			const auto fallbackOp =
			    (cmd == JsonCommand::TcpipEvents) ? L"subscribe_tcpip_events" : L"subscribe_wfp_events";
			(void)eventJsonlWriter->WriteCaptureCallbackFailedDiagnostic(
			    fallbackSource,
			    failureHr,
			    fallbackOp,
			    L"Event capture stopped before starting due to an unhandled error.");
		}

		EventCaptureFinishedSummary failedSummary{};
		failedSummary.status = EventCaptureStatus::Failed;
		failedSummary.stopReason = EventStopReason::Error;
		failedSummary.exitCode = exitCode;
		failedSummary.diagnosticCount = eventJsonlWriter->DiagnosticsWritten();
		failedSummary.finishedAt = UtcTimestampNow();
		(void)eventJsonlWriter->WriteCaptureFinished(failedSummary);
		(void)eventJsonlWriter->Flush();
		eventJsonlWriter->Close();
	}
	else if (eventSpoolSession && !eventSpoolSession->IsWriterAbandoned() && eventSpoolSession->IsOpen())
	{
		const HRESULT failureHr = FAILED(static_cast<HRESULT>(exitCode)) ? static_cast<HRESULT>(exitCode) : E_FAIL;
		if (WfpEventEnumerationEnabled())
		{
			(void)eventSpoolSession->RecordSourceStartupFailure(
			    JsonCommand::WfpEvents,
			    false,
			    failureHr,
			    L"subscribe_wfp_events",
			    L"WFP event capture stopped before starting due to an unhandled error.");
		}
		if (TcpipEventEnumerationEnabled())
		{
			(void)eventSpoolSession->RecordSourceStartupFailure(
			    JsonCommand::TcpipEvents,
			    false,
			    failureHr,
			    L"subscribe_tcpip_events",
			    L"TCPIP event capture stopped before starting due to an unhandled error.");
		}
		EventCaptureFinishedSummary failedSummary{};
		failedSummary.status = EventCaptureStatus::Failed;
		failedSummary.stopReason = EventStopReason::Error;
		failedSummary.exitCode = exitCode;
		failedSummary.diagnosticCount = eventSpoolSession->Writer().DiagnosticsWritten();
		failedSummary.startedAt = eventSpoolSession->StartedAt();
		failedSummary.finishedAt = UtcTimestampNow();
		(void)eventSpoolSession->AssembleFinalReport(failedSummary, false);
	}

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
