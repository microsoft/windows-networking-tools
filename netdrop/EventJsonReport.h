// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <Windows.h>
#include <wil/resource.h>

#include "EventRecords.h"

enum class JsonCommand : uint8_t
{
	WfpEvents,
	TcpipEvents
};

void
ValidateEventJsonLinesArguments(const std::vector<PCWSTR>& arguments);

std::wstring
SerializeWfpEventJsonString(
    const WfpEventRecord& record, uint64_t sequence, std::wstring_view contextCollectedAt = {}, bool compact = false);

std::wstring
SerializeTcpipEventJsonString(const TcpipEventRecord& record, uint64_t sequence, bool compact = false);

// Injectable file operations for deterministic failure-path testing of JSONL / spool writes.
struct EventSpoolFileOps
{
	std::function<HRESULT(HANDLE, const void*, DWORD, DWORD*)> writeFile;
	std::function<HRESULT(HANDLE)> flushFile;
	std::function<HRESULT(PCWSTR, PCWSTR, DWORD)> moveFileEx;
};

enum class EventCaptureStatus : uint8_t
{
	Completed,
	Partial,
	Failed
};

struct EventCaptureFinishedSummary
{
	EventCaptureStatus status{EventCaptureStatus::Completed};
	EventStopReason stopReason{EventStopReason::None};
	int exitCode{0};
	uint64_t eventCount{0};
	uint64_t droppedCount{0};
	uint64_t etwLostCount{0};
	uint64_t diagnosticCount{0};
	uint64_t abandonedOnCloseCount{0};
	std::wstring startedAt;
	std::wstring finishedAt;
	std::wstring contextCollectedAt;
};

class EventJsonLinesWriter
{
  public:
	EventJsonLinesWriter() = default;
	~EventJsonLinesWriter() noexcept = default;

	EventJsonLinesWriter(const EventJsonLinesWriter&) = delete;
	EventJsonLinesWriter&
	operator=(const EventJsonLinesWriter&) = delete;
	EventJsonLinesWriter(EventJsonLinesWriter&&) = delete;
	EventJsonLinesWriter&
	operator=(EventJsonLinesWriter&&) = delete;

	void
	Open(PCWSTR path, EventSpoolFileOps ops = {});

	void
	AttachHandle(wil::unique_hfile file, EventSpoolFileOps ops = {});

	// Lock-free abandonment for urgent close when a detached EventSink writer thread did not quiesce.
	// Never blocks on m_mutex and never calls Flush/CloseHandle, preventing deadlock or concurrent handle close.
	void
	AbandonNoClose() noexcept
	{
		m_abandoned.store(true, std::memory_order_release);
	}

	[[nodiscard]] bool
	IsAbandoned() const noexcept
	{
		return m_abandoned.load(std::memory_order_acquire);
	}

	[[nodiscard]] bool
	IsOpen() const noexcept;

	[[nodiscard]] bool
	HasCaptureFinished() const noexcept;

	[[nodiscard]] uint64_t
	LinesWritten() const noexcept;

	[[nodiscard]] uint64_t
	NextSequence() const noexcept;

	[[nodiscard]] uint64_t
	EventsWritten(JsonCommand command) const noexcept;

	[[nodiscard]] uint64_t
	DiagnosticsWritten() const noexcept;

	[[nodiscard]] bool
	HadStatusLoweringDiagnostic() const noexcept;

	HRESULT
	WriteCaptureStarted(
	    std::wstring_view runId,
	    const std::vector<JsonCommand>& requestedCommands,
	    bool verbose,
	    std::wstring_view contextCollectedAt) noexcept;

	HRESULT
	WriteWfpEvent(const WfpEventRecord& record, std::wstring_view contextCollectedAt) noexcept;

	HRESULT
	WriteTcpipEvent(const TcpipEventRecord& record) noexcept;

	HRESULT
	WriteEventDiagnostic(std::wstring_view source, const EventDiagnostic& diagnostic) noexcept;

	HRESULT
	WriteAdminAccessDeniedDiagnostic(
	    std::wstring_view source, HRESULT error, PCWSTR operation, std::wstring_view message) noexcept;

	HRESULT
	WriteCaptureCallbackFailedDiagnostic(
	    std::wstring_view source, HRESULT error, PCWSTR operation, std::wstring_view message) noexcept;

	HRESULT
	WriteEventWriterFailedDiagnostic(HRESULT error, PCWSTR operation, std::wstring_view message) noexcept;

	HRESULT
	WriteCaptureFinished(const EventCaptureFinishedSummary& summary) noexcept;

	// Streams '\n'-terminated UTF-8 lines directly from the open file handle starting at offset 0 (no reopen by path).
	HRESULT
	ForEachLineFromStart(const std::function<HRESULT(const std::string&)>& callback) const noexcept;

	HRESULT
	Flush() const noexcept;

	void
	Close() noexcept;

  private:
	HRESULT
	WriteCompactLineUtf8Locked(std::string_view utf8Line) noexcept;

	mutable std::mutex m_mutex;
	std::atomic<bool> m_abandoned{false};
	wil::unique_hfile m_file;
	EventSpoolFileOps m_ops;
	uint64_t m_nextSequence{1};
	uint64_t m_linesWritten{0};
	uint64_t m_wfpEventsWritten{0};
	uint64_t m_tcpipEventsWritten{0};
	uint64_t m_diagnosticsWritten{0};
	bool m_hadStatusLoweringDiagnostic{false};
	bool m_captureFinishedWritten{false};
};

//
// EventJsonSpoolSession
//
// Implements the complete-or-untouched spool-and-assemble contract for -json with live event commands.
// Streams valid JSONL records to <path>.spool.jsonl during capture, then streams them in O(1) memory into
// <path>.<runId>.tmp, flushes, atomically renames over <path>, and deletes the spool on success. On any failure
// or urgent close, leaves <path> untouched and preserves <path>.spool.jsonl.
//
class EventJsonSpoolSession
{
  public:
	EventJsonSpoolSession() = default;
	~EventJsonSpoolSession() noexcept;

	EventJsonSpoolSession(const EventJsonSpoolSession&) = delete;
	EventJsonSpoolSession&
	operator=(const EventJsonSpoolSession&) = delete;

	void
	Open(
	    PCWSTR targetPath,
	    const std::vector<PCWSTR>& arguments,
	    std::wstring_view contextCollectedAt = {},
	    EventSpoolFileOps ops = {});

	[[nodiscard]] bool
	IsOpen() const noexcept
	{
		return !m_writerAbandoned && m_writer && m_writer->IsOpen();
	}

	[[nodiscard]] bool
	IsWriterAbandoned() const noexcept
	{
		return m_writerAbandoned;
	}

	EventJsonLinesWriter&
	Writer() const noexcept
	{
		return *m_writer;
	}

	[[nodiscard]] std::shared_ptr<EventJsonLinesWriter>
	SharedWriter() const noexcept
	{
		return m_writer;
	}

	[[nodiscard]] const std::wstring&
	RunId() const noexcept
	{
		return m_runId;
	}

	[[nodiscard]] const std::wstring&
	TargetPath() const noexcept
	{
		return m_targetPath;
	}

	[[nodiscard]] const std::wstring&
	SpoolPath() const noexcept
	{
		return m_spoolPath;
	}

	[[nodiscard]] const std::vector<JsonCommand>&
	RequestedCommands() const noexcept
	{
		return m_requestedCommands;
	}

	[[nodiscard]] bool
	Verbose() const noexcept
	{
		return m_verbose;
	}

	[[nodiscard]] const std::wstring&
	StartedAt() const noexcept
	{
		return m_startedAt;
	}

	void
	SetContextCollectedAt(std::wstring_view contextCollectedAt);

	HRESULT
	RecordSourceStartupFailure(
	    JsonCommand command,
	    bool isAdminAccessDenied,
	    HRESULT error,
	    PCWSTR operation,
	    std::wstring_view message) noexcept;

	HRESULT
	AssembleFinalReport(const EventCaptureFinishedSummary& summary, bool urgentClose = false) noexcept;

	void
	AbortPreserveSpool() noexcept;

	// Called when EventSink::Stop detached its writer thread on urgent close: marks the shared writer abandoned
	// without calling Flush() or Close(), avoiding any race or deadlock with the detached thread.
	void
	AbandonDetachedWriterPreserveSpool() noexcept;

  private:
	void
	PrintSpoolPreservedMessage() const noexcept;

	std::shared_ptr<EventJsonLinesWriter> m_writer{std::make_shared<EventJsonLinesWriter>()};
	EventSpoolFileOps m_ops;
	std::wstring m_targetPath;
	std::wstring m_spoolPath;
	std::wstring m_runId;
	std::wstring m_runIdToken;
	std::wstring m_startedAt;
	std::wstring m_contextCollectedAt;
	std::vector<JsonCommand> m_requestedCommands;
	bool m_verbose{false};
	bool m_wfpStartupFailed{false};
	bool m_tcpipStartupFailed{false};
	bool m_assembled{false};
	bool m_writerAbandoned{false};
	bool m_spoolNoticePrinted{false};
};
