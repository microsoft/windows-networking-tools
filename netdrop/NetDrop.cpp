// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "NetDrop.h"

#include <atomic>
#include <cstdio>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <Windows.h>
#include <combaseapi.h>
#include <wil/com.h>
#include <wil/network.h>
#include <wil/resource.h>
#include <wil/result.h>
#include <winrt/base.h>

#include "CommandLine.h"
#include "EventJsonReport.h"
#include "EventSink.h"
#include "IpProperties.h"
#include "TcpipEvents.h"
#include "WfpEvents.h"
#include "WfpLookup.h"

namespace
{
bool g_verbose = false;
bool g_wfpEvents = false;
bool g_tcpipEvents = false;

std::atomic<HRESULT> g_firstOperationFailure{S_OK};
PCWSTR g_runningStep = L"netdrop";

std::shared_ptr<EventJsonLinesWriter> g_activeEventJsonlWriter;
std::wstring g_activeEventJsonlRunId;
std::vector<JsonCommand> g_activeEventJsonlCommands;
bool g_activeEventJsonlStartedWritten = false;
bool g_activeEventJsonlFinishedWritten = false;
std::unique_ptr<EventJsonSpoolSession> g_activeEventSpoolSession;

void
PrintUsage()
{
	std::printf(
	    "\nNetDrop - Live WFP NetEvent and TCPIP ETW packet-drop capture tool\n"
	    "\n"
	    "Usage: NetDrop.exe [-wfp] [-tcpip] [-verbose] [-json <path> | -jsonl <path>] [-?]\n"
	    "\n"
	    "Options:\n"
	    "  -wfp            Subscribe to live WFP NetEvents (FwpmNetEventSubscribe4).\n"
	    "                  Requires an elevated Administrator command prompt.\n"
	    "  -tcpip          Subscribe to live Microsoft-Windows-TCPIP ETW drop and security events.\n"
	    "                  Requires Administrator or Performance Log Users privileges.\n"
	    "  -verbose        Include additional detail when available.\n"
	    "  -json <path>    Write a complete JSON report to <path> when capture stops.\n"
	    "                  Streams to <path>.spool.jsonl during capture and atomically replaces <path>\n"
	    "                  on clean exit; on abnormal exit <path> is untouched and the spool is preserved.\n"
	    "  -jsonl <path>   Stream compact newline-delimited JSON (JSONL) event records to <path>.\n"
	    "                  Cannot be combined with -json.\n"
	    "  -?              Show this usage summary.\n"
	    "\n"
	    "Press Ctrl-C to stop capturing events and finalize structured output.\n");
}

std::wstring
UtcTimestampNow()
{
	SYSTEMTIME time{};
	GetSystemTime(&time);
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

std::wstring
CreateRunId()
{
	GUID guid{};
	THROW_IF_FAILED(CoCreateGuid(&guid));
	return std::format(
	    L"{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
	    guid.Data1,
	    guid.Data2,
	    guid.Data3,
	    guid.Data4[0],
	    guid.Data4[1],
	    guid.Data4[2],
	    guid.Data4[3],
	    guid.Data4[4],
	    guid.Data4[5],
	    guid.Data4[6],
	    guid.Data4[7]);
}

std::wstring
ReportEventStartupFailure(JsonCommand source, HRESULT hr)
{
	const bool isWfp = (source == JsonCommand::WfpEvents);
	const PCWSTR operation = isWfp ? L"subscribe_wfp_events" : L"subscribe_tcpip_events";
	const bool accessDenied = (hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));

	if (accessDenied)
	{
		if (isWfp)
		{
			std::printf(
			    "  %ls failed (0x%08X): administrative privileges required - try running from an elevated "
			    "Administrator "
			    "command prompt.\n",
			    operation,
			    static_cast<uint32_t>(hr));
			return L"Administrative privileges required to subscribe to WFP NetEvents; try running from an elevated "
			       L"Administrator command prompt.";
		}

		std::printf(
		    "  %ls failed (0x%08X): administrative privileges (or Performance Log Users membership) required - try "
		    "running from an elevated Administrator command prompt.\n",
		    operation,
		    static_cast<uint32_t>(hr));
		return L"Administrative privileges (or Performance Log Users membership) required to start the TCPIP ETW "
		       L"trace session; try running from an elevated Administrator command prompt.";
	}

	if (isWfp)
	{
		std::printf(
		    "  %ls failed (0x%08X): failed to subscribe to WFP NetEvents.\n",
		    operation,
		    static_cast<uint32_t>(hr));
		return L"Failed to subscribe to WFP NetEvents.";
	}

	std::printf(
	    "  %ls failed (0x%08X): failed to start TCPIP ETW trace session.\n",
	    operation,
	    static_cast<uint32_t>(hr));
	return L"Failed to start TCPIP ETW trace session.";
}

HRESULT
RunLiveEventCapture(std::wstring_view contextCollectedAt)
{
	const bool captureWfp = g_wfpEvents;
	const bool captureTcpip = g_tcpipEvents;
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
	if (captureWfp && !HasWfpAdminAccess())
	{
		constexpr HRESULT accessDeniedHr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		const std::wstring message =
		    L"Administrative privileges required to subscribe to WFP NetEvents; try running from an elevated "
		    L"Administrator command prompt.";
		std::printf(
		    "  %ls failed (0x%08X): administrative privileges required - try running from an elevated Administrator "
		    "command prompt.\n",
		    c_wfpAdminAccessOperation,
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
			(void)g_activeEventJsonlWriter
			    ->WriteAdminAccessDeniedDiagnostic(L"wfp_events", accessDeniedHr, c_wfpAdminAccessOperation, message);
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
			    c_wfpAdminAccessOperation,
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
				        startupErrorMessage = ReportEventStartupFailure(JsonCommand::WfpEvents, hr);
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
				        startupErrorMessage = ReportEventStartupFailure(JsonCommand::TcpipEvents, hr);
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

int
RunNetDrop()
try
{
	g_runningStep = L"initialize_winsock";
	const auto wsa_startup = wil::network::WSAStartup();

	std::wstring contextCollectedAt;
	if (g_wfpEvents)
	{
		g_runningStep = L"load_ip_properties";
		LoadIpProperties();
		contextCollectedAt = UtcTimestampNow();
	}

	const HRESULT eventHr = RunLiveEventCapture(contextCollectedAt);
	RecordOperationFailure(eventHr);
	return FirstOperationFailure();
}
catch (const wil::ResultException& ex)
{
	std::printf(
	    "\n*** The run stopped: %ls failed (0x%08X): %hs\n",
	    g_runningStep,
	    static_cast<uint32_t>(ex.GetErrorCode()),
	    ex.what());
	return ex.GetErrorCode();
}
catch (const std::exception& ex)
{
	std::printf(
	    "\n*** The run stopped: %ls failed (0x%08X): %hs\n",
	    g_runningStep,
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR)),
	    ex.what());
	return static_cast<int>(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR));
}

int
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
		if (const auto* message = GetCommandLineRejectionMessage(parsed.rejection))
		{
			std::printf("%s", message);
		}
		else
		{
			for (const auto* arg : parsed.unrecognizedArguments)
			{
				std::printf("Unrecognized argument: %ls\n", arg);
			}
		}
		PrintUsage();
		return parsed.exitCode;
	}
	case CommandLineAction::Run:
		break;
	}

	g_verbose = parsed.options.verbose;
	g_wfpEvents = parsed.options.wfpEvents;
	g_tcpipEvents = parsed.options.tcpipEvents;

	const auto cleanup = wil::scope_exit(
	    []() noexcept
	    {
		    CloseFwpmEngineHandle();
		    g_activeEventSpoolSession.reset();
		    g_activeEventJsonlWriter.reset();
		    g_activeEventJsonlRunId.clear();
		    g_activeEventJsonlCommands.clear();
		    g_activeEventJsonlStartedWritten = false;
		    g_activeEventJsonlFinishedWritten = false;
	    });

	if (parsed.options.jsonlPath != nullptr)
	{
		g_activeEventJsonlCommands.clear();
		if (g_wfpEvents)
		{
			g_activeEventJsonlCommands.push_back(JsonCommand::WfpEvents);
		}
		if (g_tcpipEvents)
		{
			g_activeEventJsonlCommands.push_back(JsonCommand::TcpipEvents);
		}
		g_activeEventJsonlRunId = CreateRunId();
		g_activeEventJsonlStartedWritten = false;
		g_activeEventJsonlFinishedWritten = false;
		g_activeEventJsonlWriter = std::make_shared<EventJsonLinesWriter>();
		g_activeEventJsonlWriter->Open(parsed.options.jsonlPath);
	}
	else if (parsed.options.jsonPath != nullptr)
	{
		g_activeEventSpoolSession = std::make_unique<EventJsonSpoolSession>();
		g_activeEventSpoolSession->Open(parsed.options.jsonPath, parsed.options.jsonArguments);
	}

	const int exitCode = RunNetDrop();

	if (g_activeEventJsonlWriter && g_activeEventJsonlWriter->IsOpen() && !g_activeEventJsonlWriter->IsAbandoned() &&
	    !g_activeEventJsonlFinishedWritten)
	{
		EventCaptureFinishedSummary summary{};
		summary.status = FAILED(exitCode) ? EventCaptureStatus::Failed : EventCaptureStatus::Completed;
		summary.stopReason = FAILED(exitCode) ? EventStopReason::Error : EventStopReason::None;
		summary.exitCode = exitCode;
		summary.diagnosticCount = g_activeEventJsonlWriter->DiagnosticsWritten();
		summary.finishedAt = UtcTimestampNow();
		(void)g_activeEventJsonlWriter->WriteCaptureFinished(summary);
		(void)g_activeEventJsonlWriter->Flush();
		g_activeEventJsonlWriter->Close();
	}

	return exitCode;
}
catch (const wil::ResultException& ex)
{
	std::printf("\n*** NetDrop failed (0x%08X): %hs\n", static_cast<uint32_t>(ex.GetErrorCode()), ex.what());
	return ex.GetErrorCode();
}
catch (const std::exception& ex)
{
	std::printf(
	    "\n*** NetDrop failed (0x%08X): %hs\n",
	    static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR)),
	    ex.what());
	return static_cast<int>(HRESULT_FROM_WIN32(ERROR_INTERNAL_ERROR));
}
} // namespace

bool
VerboseOutputEnabled() noexcept
{
	return g_verbose;
}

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

int __cdecl
wmain(int argc, wchar_t* argv[])
{
	winrt::init_apartment(winrt::apartment_type::multi_threaded);
	return GetWmainExitCode(argc, argv);
}
