// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <winsock2.h>
#include <windows.h>
#include <evntcons.h>
#include <wil/network.h>

#include "EventRecords.h"

class EventSink;

namespace ctl
{
class ctEtwReader;
} // namespace ctl

inline constexpr uint16_t c_tcpipEventIdTransportDrop = 1214;
inline constexpr uint16_t c_tcpipEventIdNetworkDrop = 1215;
inline constexpr uint16_t c_tcpipEventIdFramingDrop = 1478;
inline constexpr uint16_t c_tcpipEventIdSecurityRateLimit = 1025;
inline constexpr uint16_t c_tcpipEventIdGlobalSynAttackEntry = 1055;
inline constexpr uint16_t c_tcpipEventIdGlobalReassemblyLimitViolation = 1056;
inline constexpr uint16_t c_tcpipEventIdGlobalConnectionRateLimitViolation = 1057;
inline constexpr uint16_t c_tcpipEventIdGlobalLandAttackSegmentDrop = 1058;
inline constexpr uint16_t c_tcpipEventIdGlobalSynAttackExit = 1063;
inline constexpr PCWSTR c_tcpipTraceSessionName = L"FwDiagnose-TCPIP";

struct TcpipEventMetadata
{
	GUID providerGuid{};
	uint16_t eventId{0};
	uint8_t eventVersion{0};
	int64_t rawTimeStamp{0};
	uint8_t clockType{c_etwClockTypeQpc};
	uint32_t processId{0};
	uint32_t threadId{0};
};

using TcpipPropertyReader = std::function<std::optional<std::wstring>(PCWSTR)>;
using TcpipLocalAddressChecker = std::function<bool(const wil::network::socket_address&)>;

std::optional<TcpipEventRecord>
CaptureTcpipEventFromProperties(
    const TcpipEventMetadata& metadata,
    const TcpipPropertyReader& readProperty,
    const EtwClockReference& clockReference,
    const TcpipLocalAddressChecker& isLocalAddress = {});

std::optional<TcpipEventRecord>
CaptureTcpipEvent(
    const EVENT_RECORD& eventRecord,
    const EtwClockReference& clockReference,
    const TcpipLocalAddressChecker& isLocalAddress = {});

std::wstring
RenderTcpipEventConsole(const TcpipEventRecord& record);

bool
IsLocalUnicastAddressFromTable(
    const wil::network::socket_address& addr, const MIB_UNICASTIPADDRESS_TABLE* table, DWORD queryError) noexcept;

std::optional<ULONG>
QueryTcpipSessionEventsLost(PCWSTR sessionName) noexcept;

using TcpipEventsLostQueryFn = std::function<std::optional<ULONG>(PCWSTR)>;

void
EmitTcpipEventsLostDiagnosticIfAny(
    EventSink& sink, PCWSTR sessionName, const TcpipEventsLostQueryFn& queryFn = QueryTcpipSessionEventsLost) noexcept;

class TcpipEventSubscription
{
  public:
	using Callback = std::function<void(const EVENT_RECORD&, const EtwClockReference&)>;

	TcpipEventSubscription() = default;
	~TcpipEventSubscription() noexcept;

	TcpipEventSubscription(const TcpipEventSubscription&) = delete;
	TcpipEventSubscription&
	operator=(const TcpipEventSubscription&) = delete;
	TcpipEventSubscription(TcpipEventSubscription&&) = delete;
	TcpipEventSubscription&
	operator=(TcpipEventSubscription&&) = delete;

	HRESULT
	Start(Callback callback, std::wstring sessionName = c_tcpipTraceSessionName) noexcept;
	void
	Stop(EventSink* sink = nullptr, const TcpipEventsLostQueryFn& queryFn = QueryTcpipSessionEventsLost) noexcept;

	const EtwClockReference&
	GetClockReference() const noexcept;

  private:
	std::wstring m_sessionName{c_tcpipTraceSessionName};
	EtwClockReference m_clockReference{};
	Callback m_callback;
	std::unique_ptr<ctl::ctEtwReader> m_etwReader;
};

void
ListenForTcpipEvents();
