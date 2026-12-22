// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <optional>
#include <vector>
#include <cstdint>
#include <Windows.h>
#include <wil/resource.h>

#include "ApplicationAnalysis.h"
#include "AppPackageReferenceAnalysis.h"
#include "EventRecords.h"
#include "PackageAnalysis.h"
#include "UserOwnerAnalysis.h"
#include "FilterRanking.h"
#include "DuplicateAnalysis.h"
#include "InboundProfileAnalysis.h"
#include "RuleDeletion.h"
#include "RuleStatusAnalysis.h"
#include "RuleTargetAnalysis.h"

struct FirewallPolicyObjects;
struct NormalizedFirewallRule;
struct WfpAnalysisResult;
struct ShieldsUpChangeResult;

// the commands a JSON report has results for
enum class JsonCommand : uint8_t
{
	AnalyzeRules,
	CleanRules,
	ListAppPackages,
	AnalyzeWfp,
	ShieldsUpChange,
	WfpEvents,
	TcpipEvents
};

enum class RuleStatusAnalysis : uint8_t
{
	Performed,
	NotPerformed
};

struct FirewallProfileDiagnostic
{
	std::wstring property;
	std::wstring operation;
	std::wstring message;
	std::wstring sourceProperty;
	HRESULT error{};
	std::optional<int32_t> unknownValue;
};

struct FirewallProfileData
{
	std::optional<std::wstring> name;
	std::optional<int32_t> enabled;
	std::optional<bool> blockAllInboundTraffic;
	std::optional<int32_t> defaultInboundAction;
	std::optional<int32_t> defaultOutboundAction;
	std::optional<int32_t> allowInboundRules;
	std::optional<int32_t> allowLocalFirewallRules;
	std::optional<int32_t> allowUserApps;
	std::optional<int32_t> allowUserPorts;
	std::optional<int32_t> allowUnicastResponseToMulticast;
	std::optional<std::vector<std::wstring>> disabledInterfaceAliases;
	std::vector<FirewallProfileDiagnostic> diagnostics;
};

// RanToEnd can still have a nonzero exit code: a failure that was reported did not stop the rest of the run
enum class ReportRunOutcome : uint8_t
{
	RanToEnd,
	StoppedEarly
};

bool
ProfileJsonReportEnabled() noexcept;
void
InitializeProfileJsonReport(PCWSTR path, const std::vector<PCWSTR>& arguments);
// throws E_INVALIDARG, with the message InitializeProfileJsonReport would give, when -json cannot report these
// arguments; opens nothing
void
ValidateProfileJsonArguments(const std::vector<PCWSTR>& arguments);
void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome);
// releases the report without writing it; call before COM is uninitialized, since the report holds WinRT objects
void
CloseProfileJsonReport() noexcept;
void
WriteFirewallProfileJson(const FirewallProfileData& profile, JsonCommand command);
// marks the command's result failed with a firewall_profile_collection_failed diagnostic; operation is the API that
// failed, or collect_firewall_profiles when no API failed
void
RecordProfileJsonFailure(JsonCommand command, HRESULT error, PCWSTR operation, PCSTR message);
// adds a run_interrupted diagnostic to the report's diagnostics, for an exception that ended the run; step is the
// snake_case step that was running
void
RecordReportJsonFailure(HRESULT error, PCWSTR step, PCSTR message);
void
WriteFirewallRuleStatusJson(
    const FirewallPolicyObjects& policy,
    size_t noErrorCount,
    const RuleStatusCategories& categories,
    JsonCommand command,
    RuleStatusAnalysis analysis);
// adds applicationAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteApplicationAnalysisJson(
    const FirewallPolicyObjects& policy, const ApplicationAnalysis& analysis, JsonCommand command);
// adds packageAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WritePackageAnalysisJson(const FirewallPolicyObjects& policy, const PackageAnalysis& analysis, JsonCommand command);
// adds the inventory to the list_app_packages result's data
void
WriteAppPackageInventoryJson(const AppPackageInventoryResult& inventory, JsonCommand command);
// adds both the PackageManager inventory and NetworkIsolationEnumAppContainers inventory to list_app_packages
void
WriteListAppPackagesJson(
    const AppPackageInventoryResult& inventory, const AppContainerInventoryResult& appContainers, JsonCommand command);
// adds packageReferenceAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WritePackageReferenceAnalysisJson(
    const FirewallPolicyObjects& policy, const AppPackageReferenceAnalysisResult& analysis, JsonCommand command);
// adds userAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteUserAnalysisJson(const FirewallPolicyObjects& policy, const RuleTargetAnalysis& analysis, JsonCommand command);
// adds userOwnerAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteUserOwnerAnalysisJson(const FirewallPolicyObjects& policy, const UserOwnerAnalysis& analysis, JsonCommand command);

// adds filterRankings to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteFilterRankingsJson(const FirewallPolicyObjects& policy, const FilterRankings& rankings, JsonCommand command);

// adds duplicateAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteDuplicateAnalysisJson(const FirewallPolicyObjects& policy, const DuplicateAnalysis& analysis, JsonCommand command);

// adds cleanup to the store record that WriteFirewallRuleStatusJson already wrote for this command, and adds its
// counts to the command's cleanupSummary; a failed interruption marks the cleanup partial
void
WriteCleanupJson(
    const FirewallPolicyObjects& policy, const StoreCleanup& cleanup, JsonCommand command, HRESULT interruption);

// lists a store in the command's cleanupSummary as skipped when its record says it cannot be modified locally
void
WriteCleanupSkippedStoreJson(const FirewallPolicyObjects& policy, JsonCommand command);

// marks the store record partial (or writes a failed record when there is none yet) after an error stopped
// the store's analysis at the given step; detail is the exception text, or nullptr
void
WriteStoreInterruptedJson(
    const FirewallPolicyObjects& policy, JsonCommand command, PCWSTR step, HRESULT error, PCSTR detail);

// adds inboundRuleAnalysis to the store record that WriteFirewallRuleStatusJson already wrote for this command
void
WriteInboundProfileAnalysisJson(
    const FirewallPolicyObjects& policy, const InboundProfileAnalysis& analysis, JsonCommand command);

// adds ruleTextResolutionFailures to the store record: every rule name or description whose string resource could
// not be resolved (GetRuleTextResolutionFailures); written for every analyzed store, empty when there are none
void
WriteRuleTextResolutionFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<RuleTextResolutionFailure>& failures, JsonCommand command);

// appends to the store record's propertyFailures every rule property whose derivation failed (GetPropertyFailures),
// creating the list when it is missing; written for every analyzed store, empty when there are none
void
WritePropertyFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<PropertyFailure>& failures, JsonCommand command);

// registers the analyze_wfp result (partial, with empty data) so an exception before WriteWfpAnalysisJson leaves a
// partial result; does nothing without -json
void
StartWfpAnalysisJson();

// marks the analyze_wfp result failed with a firewall_admin_access_denied diagnostic; does nothing without -json
void
RecordWfpAnalysisFailure(HRESULT error, PCWSTR operation, std::wstring_view message);

// writes the analyze_wfp result data; verbose adds the callouts, sublayers, providers and filtersWithoutProviderCount
void
WriteWfpAnalysisJson(const WfpAnalysisResult& analysis, bool verbose);

// adds the change to the shields_up_change result's data and marks the result failed when no target profile was set;
// a WinRT JSON error is rethrown as a WIL exception; does nothing without -json
void
WriteShieldsUpChangeJson(const ShieldsUpChangeResult& change);

// throws E_INVALIDARG when -jsonl cannot stream these arguments; opens nothing
void
ValidateEventJsonLinesArguments(const std::vector<PCWSTR>& arguments);

// returns true when the validated -json arguments select live event capture (-wfp-events / -tcpip-events)
bool
IsEventCaptureJsonRequest(const std::vector<PCWSTR>& arguments);

// serializes one WFP event record to a JSON string (compact single-line when compact=true, pretty otherwise)
std::wstring
SerializeWfpEventJsonString(
    const WfpEventRecord& record, uint64_t sequence, std::wstring_view contextCollectedAt, bool compact = false);

// serializes one TCPIP event record to a JSON string (compact single-line when compact=true, pretty otherwise)
std::wstring
SerializeTcpipEventJsonString(const TcpipEventRecord& record, uint64_t sequence, bool compact = false);

// injectable file I/O hooks for deterministic failure-injection testing of -jsonl and -json spool assembly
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
// Implements the 05-Q13 complete-or-untouched spool-and-assemble contract for -json with live event commands.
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