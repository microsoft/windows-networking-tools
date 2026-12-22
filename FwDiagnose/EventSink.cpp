// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "EventSink.h"

#include <algorithm>
#include <cstdio>
#include <utility>

#include <combaseapi.h>
#include <wil/result.h>
#include <wil/stl.h>

#include "FirewallRules.h"
#include "FwDiagnose.h"
#include "WfpEvents.h"

namespace
{
std::atomic<EventCaptureStopper*> g_activeStopper{nullptr};
std::atomic<uint32_t> g_inFlightCtrlCallbacks{0};

BOOL
DefaultConsoleCtrlHandlerRegistrar(PHANDLER_ROUTINE handler, BOOL add) noexcept
{
	return SetConsoleCtrlHandler(handler, add);
}

EventItem
MakeEventsDroppedDiagnosticItem(uint64_t sequence, uint64_t droppedCount)
{
	EventItem diagItem{};
	diagItem.sequence = sequence;

	EventDiagnostic diag{};
	diag.code = EventDiagnosticCode::EventsDropped;
	diag.count = droppedCount;
	diag.firstDroppedSequenceGap = sequence;
	diag.message =
	    wil::str_printf<std::wstring>(L"Dropped %llu event(s) because the event queue was full", droppedCount);

	diagItem.payload = std::move(diag);
	return diagItem;
}
} // namespace

std::wstring
RenderEventDiagnosticConsole(const EventDiagnostic& diagnostic)
{
	if (!diagnostic.message.empty())
	{
		return wil::str_printf<std::wstring>(L"[FwDiagnose] %ls\n", diagnostic.message.c_str());
	}

	switch (diagnostic.code)
	{
	case EventDiagnosticCode::EventsDropped:
		return wil::str_printf<std::wstring>(
		    L"[FwDiagnose] Dropped %llu event(s) because the event queue was full\n",
		    diagnostic.count);
	case EventDiagnosticCode::EtwEventsLost:
		return wil::str_printf<std::wstring>(L"[FwDiagnose] ETW session lost %llu event(s)\n", diagnostic.count);
	case EventDiagnosticCode::WriterFailed:
		return wil::str_printf<std::wstring>(
		    L"[FwDiagnose] Event writer failed (0x%08lx)\n",
		    static_cast<unsigned long>(diagnostic.error));
	case EventDiagnosticCode::CaptureCallbackError:
	default:
		return wil::str_printf<std::wstring>(
		    L"[FwDiagnose] Capture callback error (0x%08lx)\n",
		    static_cast<unsigned long>(diagnostic.error));
	}
}

EventSink::EventSink(
    EventWriteFn writer, size_t capacity, DWORD blockTimeoutMs, EventWriterFailedFn onWriterFailed, DWORD flushMarginMs)
    : m_state(std::make_shared<State>())
{
	m_state->capacity = std::max<size_t>(capacity, 1);
	m_state->blockTimeoutMs = blockTimeoutMs;
	m_state->flushMarginMs = flushMarginMs;
	m_state->writer = std::move(writer);
	m_state->onWriterFailed = std::move(onWriterFailed);

	m_writerThread = std::thread(&EventSink::WriterLoop, m_state);
}

EventSink::~EventSink() noexcept
{
	if (!m_stopCompleted)
	{
		Stop(std::nullopt);
	}
}

bool
EventSink::Enqueue(EventPayload payload) const noexcept
{
	if (!m_state)
	{
		return false;
	}

	try
	{
		std::unique_lock lock{m_state->mutex};

		if (m_state->stopping || m_state->failed)
		{
			++m_state->droppedTotal;
			++m_state->droppedSinceLastReport;
			return false;
		}

		if (m_state->queue.size() >= m_state->capacity)
		{
			m_state->notFullCv.wait_for(
			    lock,
			    std::chrono::milliseconds(m_state->blockTimeoutMs),
			    [state = m_state.get()]() noexcept
			    {
				    return state->stopping || state->failed || state->queue.size() < state->capacity;
			    });

			if (m_state->stopping || m_state->failed || m_state->queue.size() >= m_state->capacity)
			{
				++m_state->droppedTotal;
				++m_state->droppedSinceLastReport;
				return false;
			}
		}

		EventItem item{};
		item.payload = std::move(payload);
		m_state->queue.push_back(std::move(item));

		auto& queued = m_state->queue.back();
		if (m_state->droppedSinceLastReport > 0)
		{
			queued.droppedBeforeDiagSequence = m_state->nextSequence++;
			queued.droppedBeforeCount = std::exchange(m_state->droppedSinceLastReport, 0);
		}
		queued.sequence = m_state->nextSequence++;
		++m_state->enqueuedTotal;

		lock.unlock();
		m_state->notEmptyCv.notify_one();
		return true;
	}
	catch (...)
	{
		std::scoped_lock lock{m_state->mutex};
		++m_state->droppedTotal;
		++m_state->droppedSinceLastReport;
		return false;
	}
}

EventSinkStopResult
EventSink::Stop(std::optional<std::chrono::steady_clock::time_point> deadline) noexcept
{
	EventSinkStopResult result{};
	if (!m_state)
	{
		result.writerQuiesced = true;
		return result;
	}

	// Destroy moved-out callback after mutex unlocks (at scope exit).
	[[maybe_unused]] EventWriterFailedFn clearedCallback;
	{
		std::scoped_lock lock{m_state->mutex};
		m_state->stopping = true;
		clearedCallback = std::exchange(m_state->onWriterFailed, {});
		if (deadline.has_value())
		{
			if (!m_state->stopDeadline.has_value() || deadline.value() < m_state->stopDeadline.value())
			{
				m_state->stopDeadline = deadline;
			}
		}
	}

	m_state->notFullCv.notify_all();
	m_state->notEmptyCv.notify_all();

	bool writerExited = false;
	if (!deadline.has_value())
	{
		if (m_writerThread.joinable())
		{
			m_writerThread.join();
		}
		writerExited = true;
	}
	else
	{
		{
			std::unique_lock lock{m_state->mutex};
			writerExited = m_state->writerExitedCv.wait_until(
			    lock,
			    deadline.value(),
			    [state = m_state.get()]() noexcept
			    {
				    return state->writerExited;
			    });
		}

		if (writerExited)
		{
			if (m_writerThread.joinable())
			{
				m_writerThread.join();
			}
		}
		else if (m_writerThread.joinable())
		{
			// Writer is still blocked in I/O past the close deadline; detach safely.
			// WriterLoop owns its own std::shared_ptr<State>, onWriterFailed has been cleared,
			// and any in-flight failure callback is awaited below before Stop() returns.
			m_writerThread.detach();
		}
	}

	{
		std::unique_lock lock{m_state->mutex};
		m_state->cvFailureCallbackDone.wait(
		    lock,
		    [state = m_state.get()]() noexcept
		    {
			    return !state->failureCallbackInFlight;
		    });
	}

	m_stopCompleted = true;
	result.writerQuiesced = writerExited;
	result.stats = GetStats();
	return result;
}

EventSinkStats
EventSink::GetStats() const noexcept
{
	EventSinkStats stats{};
	if (!m_state)
	{
		return stats;
	}

	std::scoped_lock lock{m_state->mutex};
	stats.enqueued = m_state->enqueuedTotal;
	stats.written = m_state->writtenTotal;
	stats.dropped = m_state->droppedTotal;
	stats.diagnosticsWritten = m_state->diagnosticsWritten;
	stats.abandonedOnCloseCount = m_state->abandonedOnCloseCount;
	stats.writerError = m_state->writerError;
	return stats;
}

bool
EventSink::HasWriterFailed() const noexcept
{
	if (!m_state)
	{
		return false;
	}

	std::scoped_lock lock{m_state->mutex};
	return m_state->failed;
}

HRESULT
EventSink::InvokeWriter(const EventWriteFn& writer, const EventItem& item) noexcept
{
	if (!writer)
	{
		return S_OK;
	}

	try
	{
		return writer(item);
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

void
EventSink::MarkWriterFailed(const std::shared_ptr<State>& state, HRESULT error) noexcept
{
	const HRESULT normalizedError = FAILED(error) ? error : E_FAIL;
	EventWriterFailedFn failureCallback;
	{
		std::scoped_lock lock{state->mutex};
		if (!state->failed)
		{
			state->failed = true;
			state->writerError = normalizedError;
			if (!state->stopping && state->onWriterFailed)
			{
				failureCallback = std::exchange(state->onWriterFailed, {});
				state->failureCallbackInFlight = true;
			}
		}
	}

	state->notFullCv.notify_all();
	state->notEmptyCv.notify_all();

	if (failureCallback)
	{
		try
		{
			failureCallback(normalizedError);
		}
		catch (...)
		{
		}
		failureCallback = {};

		{
			std::scoped_lock lock{state->mutex};
			state->failureCallbackInFlight = false;
		}
		state->cvFailureCallbackDone.notify_all();
	}
}

void
EventSink::WriterLoop(std::shared_ptr<State> state) noexcept
{
	const auto notifyExited = wil::scope_exit(
	    [&state]() noexcept
	    {
		    {
			    std::scoped_lock lock{state->mutex};
			    state->writerExited = true;
		    }
		    state->writerExitedCv.notify_all();
		    state->notFullCv.notify_all();
	    });

	const HRESULT comHr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	const bool comInitialized = SUCCEEDED(comHr);
	const auto comUninit = wil::scope_exit(
	    [comInitialized]() noexcept
	    {
		    if (comInitialized)
		    {
			    ::CoUninitialize();
		    }
	    });
	if (FAILED(comHr) && comHr != RPC_E_CHANGED_MODE)
	{
		MarkWriterFailed(state, comHr);
		return;
	}

	for (;;)
	{
		EventItem item{};
		bool hasItem = false;
		bool hasTrailingDropDiag = false;
		uint64_t trailingDropSeq = 0;
		uint64_t trailingDropCount = 0;

		{
			std::unique_lock lock{state->mutex};
			state->notEmptyCv.wait(
			    lock,
			    [&state]() noexcept
			    {
				    return !state->queue.empty() || state->stopping || state->failed;
			    });

			if (state->failed)
			{
				break;
			}

			if (state->stopping && state->stopDeadline.has_value())
			{
				const auto now = std::chrono::steady_clock::now();
				if (now + std::chrono::milliseconds(state->flushMarginMs) >= state->stopDeadline.value())
				{
					state->abandonedOnCloseCount = state->queue.size();
					break;
				}
			}

			if (!state->queue.empty())
			{
				item = std::move(state->queue.front());
				state->queue.pop_front();
				hasItem = true;
				lock.unlock();
				state->notFullCv.notify_one();
			}
			else if (state->stopping)
			{
				if (state->droppedSinceLastReport > 0)
				{
					trailingDropSeq = state->nextSequence++;
					trailingDropCount = std::exchange(state->droppedSinceLastReport, 0);
					hasTrailingDropDiag = true;
				}
				else
				{
					break;
				}
			}
		}

		if (hasItem)
		{
			if (item.droppedBeforeCount > 0)
			{
				try
				{
					const auto diagItem =
					    MakeEventsDroppedDiagnosticItem(item.droppedBeforeDiagSequence, item.droppedBeforeCount);
					const HRESULT diagHr = InvokeWriter(state->writer, diagItem);
					if (FAILED(diagHr))
					{
						MarkWriterFailed(state, diagHr);
						break;
					}
					std::scoped_lock lock{state->mutex};
					++state->diagnosticsWritten;
				}
				catch (...)
				{
					MarkWriterFailed(state, wil::ResultFromCaughtException());
					break;
				}
			}

			const bool isDiagnostic = std::holds_alternative<EventDiagnostic>(item.payload);
			const HRESULT writeHr = InvokeWriter(state->writer, item);
			if (FAILED(writeHr))
			{
				MarkWriterFailed(state, writeHr);
				break;
			}

			{
				std::scoped_lock lock{state->mutex};
				if (isDiagnostic)
				{
					++state->diagnosticsWritten;
				}
				else
				{
					++state->writtenTotal;
				}
			}
		}
		else if (hasTrailingDropDiag)
		{
			try
			{
				const auto diagItem = MakeEventsDroppedDiagnosticItem(trailingDropSeq, trailingDropCount);
				const HRESULT diagHr = InvokeWriter(state->writer, diagItem);
				if (FAILED(diagHr))
				{
					MarkWriterFailed(state, diagHr);
					break;
				}
				std::scoped_lock lock{state->mutex};
				++state->diagnosticsWritten;
			}
			catch (...)
			{
				MarkWriterFailed(state, wil::ResultFromCaughtException());
				break;
			}
		}
	}
}

EventCaptureStopper::StopState::StopState(DWORD closeDeadlineMs) : closeDeadlineMs(closeDeadlineMs)
{
	stopEvent.create(wil::EventOptions::ManualReset);
	finalizedEvent.create(wil::EventOptions::ManualReset);
}

void
EventCaptureStopper::StopState::RequestStop(EventStopReason reason) noexcept
{
	auto expected = StopperState::Running;
	if (state.compare_exchange_strong(expected, StopperState::GracefulStopping, std::memory_order_acq_rel))
	{
		stopReason.store(reason, std::memory_order_release);
		SetEvent(stopEvent.get());
	}
}

EventCaptureStopper::EventCaptureStopper(
    DWORD closeDeadlineMs, ConsoleCtrlHandlerRegistrarFn registrar, bool installConsoleHandler)
    : m_stopState(std::make_shared<StopState>(closeDeadlineMs)),
      m_registrar(registrar ? std::move(registrar) : ConsoleCtrlHandlerRegistrarFn{&DefaultConsoleCtrlHandlerRegistrar})
{
	if (installConsoleHandler)
	{
		EventCaptureStopper* expected = nullptr;
		if (g_activeStopper.compare_exchange_strong(expected, this, std::memory_order_seq_cst))
		{
			if (m_registrar(&EventCaptureStopper::StaticConsoleCtrlHandler, TRUE) != FALSE)
			{
				m_handlerRegistered = true;
			}
			else
			{
				g_activeStopper.store(nullptr, std::memory_order_seq_cst);
			}
		}
	}
}

EventCaptureStopper::~EventCaptureStopper() noexcept
{
	EventCaptureStopper* expected = this;
	if (g_activeStopper.compare_exchange_strong(expected, nullptr, std::memory_order_seq_cst))
	{
		if (m_handlerRegistered && m_registrar)
		{
			m_registrar(&EventCaptureStopper::StaticConsoleCtrlHandler, FALSE);
			m_handlerRegistered = false;
		}
	}

	if (m_stopState && m_stopState->finalizedEvent)
	{
		SetEvent(m_stopState->finalizedEvent.get());
	}

	while (g_inFlightCtrlCallbacks.load(std::memory_order_seq_cst) != 0)
	{
		Sleep(1);
	}
}

BOOL WINAPI
EventCaptureStopper::StaticConsoleCtrlHandler(DWORD ctrlType) noexcept
{
	g_inFlightCtrlCallbacks.fetch_add(1, std::memory_order_seq_cst);
	EventCaptureStopper* stopper = g_activeStopper.load(std::memory_order_seq_cst);
	BOOL handled = FALSE;
	if (stopper != nullptr)
	{
		handled = stopper->HandleControlEvent(ctrlType);
	}
	g_inFlightCtrlCallbacks.fetch_sub(1, std::memory_order_seq_cst);
	return handled;
}

BOOL
EventCaptureStopper::HandleControlEvent(DWORD ctrlType) const noexcept
{
	if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT)
	{
		m_stopState->RequestStop(ctrlType == CTRL_BREAK_EVENT ? EventStopReason::CtrlBreak : EventStopReason::CtrlC);
		return TRUE;
	}

	if (ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_LOGOFF_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT)
	{
		const EventStopReason reason = (ctrlType == CTRL_CLOSE_EVENT)    ? EventStopReason::CtrlClose
		                               : (ctrlType == CTRL_LOGOFF_EVENT) ? EventStopReason::Logoff
		                                                                 : EventStopReason::Shutdown;

		// Publish deadlineTickMs and stopReason before transitioning state to UrgentClosing so any thread
		// observing UrgentClosing with acquire ordering sees a valid deadline and reason.
		ULONGLONG expectedDeadline = 0;
		const ULONGLONG nowTick = GetTickCount64();
		const ULONGLONG candidateDeadline =
		    std::max<ULONGLONG>(1, nowTick + static_cast<ULONGLONG>(m_stopState->closeDeadlineMs));
		if (m_stopState->deadlineTickMs
		        .compare_exchange_strong(expectedDeadline, candidateDeadline, std::memory_order_acq_rel))
		{
			m_stopState->stopReason.store(reason, std::memory_order_release);
			auto current = m_stopState->state.load(std::memory_order_acquire);
			while (current != StopperState::UrgentClosing)
			{
				if (m_stopState->state
				        .compare_exchange_weak(current, StopperState::UrgentClosing, std::memory_order_acq_rel))
				{
					SetEvent(m_stopState->stopEvent.get());
					break;
				}
			}
		}

		const ULONGLONG deadlineTick = m_stopState->deadlineTickMs.load(std::memory_order_acquire);
		const ULONGLONG waitNowTick = GetTickCount64();
		const DWORD waitMs = (deadlineTick > waitNowTick) ? static_cast<DWORD>(std::min<ULONGLONG>(
		                                                        deadlineTick - waitNowTick,
		                                                        static_cast<ULONGLONG>(m_stopState->closeDeadlineMs)))
		                                                  : 0;
		WaitForSingleObject(m_stopState->finalizedEvent.get(), waitMs);
		return TRUE;
	}

	return FALSE;
}

void
EventCaptureStopper::RequestStop(EventStopReason reason) const noexcept
{
	m_stopState->RequestStop(reason);
}

void
EventCaptureStopper::WaitForStop() const noexcept
{
	WaitForSingleObject(m_stopState->stopEvent.get(), INFINITE);
}

bool
EventCaptureStopper::WaitForStop(DWORD timeoutMs) const noexcept
{
	return WaitForSingleObject(m_stopState->stopEvent.get(), timeoutMs) == WAIT_OBJECT_0;
}

void
EventCaptureStopper::SignalFinalized() const noexcept
{
	SetEvent(m_stopState->finalizedEvent.get());
}

EventStopReason
EventCaptureStopper::GetStopReason() const noexcept
{
	return m_stopState->stopReason.load(std::memory_order_acquire);
}

bool
EventCaptureStopper::IsStopping() const noexcept
{
	return m_stopState->state.load(std::memory_order_acquire) != StopperState::Running;
}

bool
EventCaptureStopper::IsUrgentClosing() const noexcept
{
	return m_stopState->state.load(std::memory_order_acquire) == StopperState::UrgentClosing;
}

bool
EventCaptureStopper::IsHandlerRegistered() const noexcept
{
	return m_handlerRegistered;
}

std::optional<std::chrono::steady_clock::time_point>
EventCaptureStopper::GetCloseDeadline() const noexcept
{
	if (m_stopState->state.load(std::memory_order_acquire) != StopperState::UrgentClosing)
	{
		return std::nullopt;
	}

	const ULONGLONG deadlineTick = m_stopState->deadlineTickMs.load(std::memory_order_acquire);
	const ULONGLONG nowTick = GetTickCount64();
	const auto now = std::chrono::steady_clock::now();
	if (deadlineTick <= nowTick)
	{
		return now;
	}

	const ULONGLONG remainingMs =
	    std::min<ULONGLONG>(deadlineTick - nowTick, static_cast<ULONGLONG>(m_stopState->closeDeadlineMs));
	return now + std::chrono::milliseconds(remainingMs);
}

std::function<void(HRESULT)>
EventCaptureStopper::MakeErrorStopCallback() const
{
	std::weak_ptr<StopState> weakState = m_stopState;
	return [weakState = std::move(weakState)](HRESULT) noexcept
	{
		if (const auto state = weakState.lock())
		{
			state->RequestStop(EventStopReason::Error);
		}
	};
}

EventCaptureResult
RunEventCapture(
    EventSink& sink,
    EventCaptureStopper& stopper,
    const std::vector<EventCaptureSource>& sources,
    const EventCaptureFinalizeFn& onFinalize)
{
	EventCaptureResult result{};
	const auto signalFinalized = wil::scope_exit(
	    [&stopper]() noexcept
	    {
		    stopper.SignalFinalized();
	    });

	size_t startedCount = 0;
	for (const auto& source : sources)
	{
		HRESULT startHr = S_OK;
		if (source.start)
		{
			try
			{
				startHr = source.start();
			}
			catch (...)
			{
				startHr = wil::ResultFromCaughtException();
				if (SUCCEEDED(startHr))
				{
					startHr = E_FAIL;
				}
			}
		}

		if (FAILED(startHr))
		{
			result.status = startHr;
			break;
		}
		++startedCount;
	}

	if (SUCCEEDED(result.status) && !sink.HasWriterFailed())
	{
		stopper.WaitForStop();
	}

	for (size_t i = startedCount; i > 0; --i)
	{
		const auto& source = sources[i - 1];
		if (source.stop)
		{
			try
			{
				source.stop();
			}
			catch (...)
			{
			}
		}
	}

	const auto stopResult = sink.Stop(stopper.GetCloseDeadline());
	result.stopReason = stopper.GetStopReason();
	result.writerQuiesced = stopResult.writerQuiesced;
	result.sinkStats = stopResult.stats;
	if (SUCCEEDED(result.status) && FAILED(stopResult.stats.writerError))
	{
		result.status = stopResult.stats.writerError;
	}

	if (result.writerQuiesced)
	{
		if (onFinalize)
		{
			try
			{
				const HRESULT finalizeHr = onFinalize(result);
				result.finalized = SUCCEEDED(finalizeHr);
				if (SUCCEEDED(result.status) && FAILED(finalizeHr))
				{
					result.status = finalizeHr;
				}
			}
			catch (...)
			{
				result.finalized = false;
				if (SUCCEEDED(result.status))
				{
					result.status = wil::ResultFromCaughtException();
				}
			}
		}
		else
		{
			result.finalized = true;
		}
	}
	else
	{
		result.finalized = false;
	}

	return result;
}

void
ListenForWfpNetEvents()
{
	// verify has admin access
	if (!HasFirewallAdminAccess())
	{
		std::printf(
		    "  %ls failed (0x%08X): administrative privileges required - try running from an elevated Administrator "
		    "command prompt.\n",
		    c_firewallAdminAccessOperation,
		    static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)));
		THROW_WIN32(ERROR_ACCESS_DENIED);
	}

	EventCaptureStopper stopper{};
	EventSink sink{
	    [](const EventItem& item) -> HRESULT
	    {
		    if (const auto* wfp = std::get_if<WfpEventRecord>(&item.payload))
		    {
			    std::printf("%ls", RenderWfpEventConsole(*wfp).c_str());
		    }
		    else if (const auto* diag = std::get_if<EventDiagnostic>(&item.payload))
		    {
			    std::printf("%ls", RenderEventDiagnosticConsole(*diag).c_str());
		    }
		    return S_OK;
	    },
	    c_eventQueueCapacity,
	    c_eventQueueBlockTimeoutMs,
	    stopper.MakeErrorStopCallback()};

	WfpEventSubscription subscription{};
	std::vector<EventCaptureSource> sources;
	sources.push_back(
	    EventCaptureSource{
	        .name = L"wfp",
	        .start = [&subscription, &sink]() -> HRESULT
	        {
		        const HRESULT hr = subscription.Start(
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
		        if (SUCCEEDED(hr))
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
	            [&subscription]() noexcept
	        {
		        subscription.Stop();
	        }});

	const auto result = RunEventCapture(
	    sink,
	    stopper,
	    sources,
	    [](const EventCaptureResult&) -> HRESULT
	    {
		    std::fflush(stdout);
		    return S_OK;
	    });

	THROW_IF_FAILED(result.status);
}
