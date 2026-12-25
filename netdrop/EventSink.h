// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <variant>
#include <vector>

#include <winsock2.h>
#include <windows.h>
#include <wil/resource.h>

#include "EventRecords.h"

inline constexpr size_t c_eventQueueCapacity = 10000;
inline constexpr DWORD c_eventQueueBlockTimeoutMs = 250;
inline constexpr DWORD c_eventCloseDeadlineMs = 4000;
inline constexpr DWORD c_eventCloseFlushMarginMs = 500;

using EventPayload = std::variant<WfpEventRecord, TcpipEventRecord, EventDiagnostic>;

struct EventItem
{
	uint64_t sequence{0};
	uint64_t droppedBeforeDiagSequence{0};
	uint64_t droppedBeforeCount{0};
	EventPayload payload;
};

struct EventSinkStats
{
	uint64_t enqueued{0};
	uint64_t written{0};
	uint64_t dropped{0};
	uint64_t diagnosticsWritten{0};
	uint64_t abandonedOnCloseCount{0};
	HRESULT writerError{S_OK};
};

struct EventSinkStopResult
{
	bool writerQuiesced{false};
	EventSinkStats stats{};
};

using EventWriteFn = std::function<HRESULT(const EventItem&)>;
using EventWriterFailedFn = std::function<void(HRESULT)>;

std::wstring
RenderEventDiagnosticConsole(const EventDiagnostic& diagnostic);

class EventSink
{
  public:
	explicit EventSink(
	    EventWriteFn writer,
	    size_t capacity = c_eventQueueCapacity,
	    DWORD blockTimeoutMs = c_eventQueueBlockTimeoutMs,
	    EventWriterFailedFn onWriterFailed = {},
	    DWORD flushMarginMs = c_eventCloseFlushMarginMs);
	~EventSink() noexcept;

	EventSink(const EventSink&) = delete;
	EventSink&
	operator=(const EventSink&) = delete;
	EventSink(EventSink&&) = delete;
	EventSink&
	operator=(EventSink&&) = delete;

	bool
	Enqueue(EventPayload payload) const noexcept;

	EventSinkStopResult
	Stop(std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt) noexcept;

	EventSinkStats
	GetStats() const noexcept;

	bool
	HasWriterFailed() const noexcept;

  private:
	struct State
	{
		mutable std::mutex mutex;
		std::condition_variable notEmptyCv;
		std::condition_variable notFullCv;
		std::condition_variable writerExitedCv;
		std::condition_variable cvFailureCallbackDone;

		std::deque<EventItem> queue;
		size_t capacity{c_eventQueueCapacity};
		DWORD blockTimeoutMs{c_eventQueueBlockTimeoutMs};
		DWORD flushMarginMs{c_eventCloseFlushMarginMs};

		uint64_t nextSequence{1};
		uint64_t enqueuedTotal{0};
		uint64_t writtenTotal{0};
		uint64_t droppedTotal{0};
		uint64_t droppedSinceLastReport{0};
		uint64_t diagnosticsWritten{0};
		uint64_t abandonedOnCloseCount{0};

		bool stopping{false};
		bool failed{false};
		bool writerExited{false};
		bool failureCallbackInFlight{false};
		HRESULT writerError{S_OK};
		std::optional<std::chrono::steady_clock::time_point> stopDeadline;

		EventWriteFn writer;
		EventWriterFailedFn onWriterFailed;
	};

	static void
	WriterLoop(std::shared_ptr<State> state) noexcept;
	static HRESULT
	InvokeWriter(const EventWriteFn& writer, const EventItem& item) noexcept;
	static void
	MarkWriterFailed(const std::shared_ptr<State>& state, HRESULT error) noexcept;

	std::shared_ptr<State> m_state;
	std::thread m_writerThread;
	bool m_stopCompleted{false};
};

using ConsoleCtrlHandlerRegistrarFn = std::function<BOOL(PHANDLER_ROUTINE, BOOL)>;

class EventCaptureStopper
{
  public:
	explicit EventCaptureStopper(
	    DWORD closeDeadlineMs = c_eventCloseDeadlineMs,
	    ConsoleCtrlHandlerRegistrarFn registrar = {},
	    bool installConsoleHandler = true);
	~EventCaptureStopper() noexcept;

	EventCaptureStopper(const EventCaptureStopper&) = delete;
	EventCaptureStopper&
	operator=(const EventCaptureStopper&) = delete;
	EventCaptureStopper(EventCaptureStopper&&) = delete;
	EventCaptureStopper&
	operator=(EventCaptureStopper&&) = delete;

	BOOL
	HandleControlEvent(DWORD ctrlType) const noexcept;

	void
	RequestStop(EventStopReason reason) const noexcept;

	void
	WaitForStop() const noexcept;

	bool
	WaitForStop(DWORD timeoutMs) const noexcept;

	void
	SignalFinalized() const noexcept;

	EventStopReason
	GetStopReason() const noexcept;

	bool
	IsStopping() const noexcept;

	bool
	IsUrgentClosing() const noexcept;

	bool
	IsHandlerRegistered() const noexcept;

	std::optional<std::chrono::steady_clock::time_point>
	GetCloseDeadline() const noexcept;

	std::function<void(HRESULT)>
	MakeErrorStopCallback() const;

	static BOOL WINAPI
	StaticConsoleCtrlHandler(DWORD ctrlType) noexcept;

  private:
	enum class StopperState : uint8_t
	{
		Running = 0,
		GracefulStopping = 1,
		UrgentClosing = 2
	};

	struct StopState
	{
		explicit StopState(DWORD closeDeadlineMs);

		void
		RequestStop(EventStopReason reason) noexcept;

		DWORD closeDeadlineMs{c_eventCloseDeadlineMs};
		wil::unique_event stopEvent;
		wil::unique_event finalizedEvent;
		std::atomic<StopperState> state{StopperState::Running};
		std::atomic<EventStopReason> stopReason{EventStopReason::None};
		std::atomic<ULONGLONG> deadlineTickMs{0};
	};

	std::shared_ptr<StopState> m_stopState;
	ConsoleCtrlHandlerRegistrarFn m_registrar;
	bool m_handlerRegistered{false};
};

struct EventCaptureSource
{
	std::wstring name;
	std::function<HRESULT()> start;
	std::function<void()> stop;
};

struct EventCaptureResult
{
	HRESULT status{S_OK};
	EventStopReason stopReason{EventStopReason::None};
	bool writerQuiesced{false};
	bool finalized{false};
	EventSinkStats sinkStats{};
};

using EventCaptureFinalizeFn = std::function<HRESULT(const EventCaptureResult&)>;

EventCaptureResult
RunEventCapture(
    EventSink& sink,
    EventCaptureStopper& stopper,
    const std::vector<EventCaptureSource>& sources,
    const EventCaptureFinalizeFn& onFinalize = {});
