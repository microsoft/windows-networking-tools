// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cwchar>
#include <format>
#include <limits>
#include <utility>

#include <combaseapi.h>

using namespace ProfileJsonReportInternal;

namespace EventJsonDetail
{
constexpr size_t c_spoolReadChunkBytes = 64 * 1024;
constexpr size_t c_maxSpoolLineBytes = 16 * 1024 * 1024;

static std::wstring
FormatGuidBracedUpper(const GUID& guid)
{
	return std::format(
	    L"{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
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

static std::wstring
FormatGuidTokenHex(const GUID& guid)
{
	return std::format(
	    L"{:08x}{:04x}{:04x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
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

static std::wstring
FormatHex32(uint32_t value)
{
	return std::format(L"0x{:08X}", value);
}

static std::wstring
FormatHexBytesLower(std::span<const UINT8> bytes)
{
	std::wstring result;
	result.reserve(bytes.size() * 2);
	for (const UINT8 byte : bytes)
	{
		result += std::format(L"{:02x}", byte);
	}
	return result;
}

static std::wstring
FormatMacAddress(const std::array<UINT8, 6>& mac)
{
	return std::format(L"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static std::wstring
FormatIpv4NetworkBytes(const UINT8 bytes[4])
{
	return std::format(L"{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
}

static std::wstring
FormatIpv4HostOrder(UINT32 addr)
{
	const UINT8 bytes[4]{
	    static_cast<UINT8>((addr >> 24) & 0xFFU),
	    static_cast<UINT8>((addr >> 16) & 0xFFU),
	    static_cast<UINT8>((addr >> 8) & 0xFFU),
	    static_cast<UINT8>(addr & 0xFFU)};
	return FormatIpv4NetworkBytes(bytes);
}

// RFC 5952 canonical lowercase compressed IPv6 string from 16 network-order bytes.
static std::wstring
FormatIpv6NetworkBytes(const std::array<UINT8, 16>& bytes)
{
	std::array<uint16_t, 8> groups{};
	for (size_t i = 0; i < 8; ++i)
	{
		groups[i] = static_cast<uint16_t>((static_cast<uint16_t>(bytes[i * 2]) << 8) | bytes[i * 2 + 1]);
	}

	// Longest run of >= 2 consecutive zero groups (first wins on tie per RFC 5952 section 4.2.3).
	size_t bestStart = 8;
	size_t bestLen = 0;
	for (size_t i = 0; i < 8;)
	{
		if (groups[i] != 0)
		{
			++i;
			continue;
		}
		size_t end = i;
		while (end < 8 && groups[end] == 0)
		{
			++end;
		}
		const size_t len = end - i;
		if (len >= 2 && len > bestLen)
		{
			bestStart = i;
			bestLen = len;
		}
		i = end;
	}

	std::wstring result;
	result.reserve(39);
	for (size_t i = 0; i < 8;)
	{
		if (i == bestStart)
		{
			result += L"::";
			i += bestLen;
			continue;
		}
		if (!result.empty() && result.back() != L':')
		{
			result += L':';
		}
		result += std::format(L"{:x}", groups[i]);
		++i;
	}
	return result;
}

static std::optional<std::wstring>
TryFormatFileTimeUtc(const FILETIME& fileTime)
{
	if (fileTime.dwLowDateTime == 0 && fileTime.dwHighDateTime == 0)
	{
		return std::nullopt;
	}

	SYSTEMTIME st{};
	if (::FileTimeToSystemTime(&fileTime, &st) == FALSE)
	{
		return std::nullopt;
	}
	if (st.wYear < 1601 || st.wYear > 9999)
	{
		return std::nullopt;
	}

	return std::format(
	    L"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
	    st.wYear,
	    st.wMonth,
	    st.wDay,
	    st.wHour,
	    st.wMinute,
	    st.wSecond,
	    st.wMilliseconds);
}

static std::wstring
DecodeUtf16BlobOrHex(const std::vector<UINT8>& blob)
{
	if (blob.empty())
	{
		return {};
	}

	if ((blob.size() % sizeof(wchar_t)) == 0)
	{
		const size_t wcharCount = blob.size() / sizeof(wchar_t);
		std::wstring decoded(wcharCount, L'\0');
		std::memcpy(decoded.data(), blob.data(), blob.size());
		while (!decoded.empty() && decoded.back() == L'\0')
		{
			decoded.pop_back();
		}
		const bool validText = std::ranges::all_of(
		    decoded,
		    [](wchar_t ch) noexcept
		    {
			    return ch >= 0x20 && ch != 0x7F;
		    });
		if (validText)
		{
			return decoded;
		}
	}

	return FormatHexBytesLower(blob);
}

static PCWSTR
StopReasonToJson(EventStopReason reason) noexcept
{
	switch (reason)
	{
	case EventStopReason::CtrlC:
		return L"ctrl_c";
	case EventStopReason::CtrlBreak:
		return L"ctrl_break";
	case EventStopReason::CtrlClose:
		return L"console_close";
	case EventStopReason::Logoff:
		return L"logoff";
	case EventStopReason::Shutdown:
		return L"shutdown";
	case EventStopReason::Error:
		return L"error";
	case EventStopReason::None:
	default:
		return L"api_stop";
	}
}

static PCWSTR
CaptureStatusToJson(EventCaptureStatus status) noexcept
{
	switch (status)
	{
	case EventCaptureStatus::Completed:
		return L"completed";
	case EventCaptureStatus::Partial:
		return L"partial";
	case EventCaptureStatus::Failed:
	default:
		return L"failed";
	}
}

static PCWSTR
WfpEventTypeToJson(FWPM_NET_EVENT_TYPE type) noexcept
{
	switch (type)
	{
	case FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE:
		return L"ike_mm_failure";
	case FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE:
		return L"ike_qm_failure";
	case FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE:
		return L"ike_em_failure";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP:
		return L"classify_drop";
	case FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP:
		return L"ipsec_kernel_drop";
	case FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP:
		return L"ipsec_dosp_drop";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW:
		return L"classify_allow";
	case FWPM_NET_EVENT_TYPE_CAPABILITY_DROP:
		return L"capability_drop";
	case FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW:
		return L"capability_allow";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC:
		return L"classify_drop_mac";
	case FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL:
		return L"lpm_packet_arrival";
	default:
		return L"unknown";
	}
}

static PCWSTR
IpVersionToJson(FWP_IP_VERSION version) noexcept
{
	switch (version)
	{
	case FWP_IP_VERSION_NONE:
		return L"none";
	case FWP_IP_VERSION_V4:
		return L"v4";
	case FWP_IP_VERSION_V6:
		return L"v6";
	default:
		return L"unknown";
	}
}

static PCWSTR
AddressFamilyToJson(FWP_AF af) noexcept
{
	switch (af)
	{
	case FWP_AF_INET:
		return L"inet";
	case FWP_AF_INET6:
		return L"inet6";
	case FWP_AF_ETHER:
		return L"ether";
	default:
		return L"unknown";
	}
}

static std::wstring
IpProtocolNumberToName(int protocol)
{
	switch (protocol)
	{
	case 0:
		return L"HOPOPT";
	case 1:
		return L"ICMP";
	case 2:
		return L"IGMP";
	case 6:
		return L"TCP";
	case 17:
		return L"UDP";
	case 41:
		return L"IPv6";
	case 47:
		return L"GRE";
	case 50:
		return L"ESP";
	case 51:
		return L"AH";
	case 58:
		return L"ICMPv6";
	default:
		return std::to_wstring(protocol);
	}
}

static std::wstring
IpsecFailurePointToName(IPSEC_FAILURE_POINT point)
{
	switch (point)
	{
	case IPSEC_FAILURE_NONE:
		return L"none";
	case IPSEC_FAILURE_ME:
		return L"me";
	case IPSEC_FAILURE_PEER:
		return L"peer";
	case IPSEC_FAILURE_POINT_MAX:
		return L"max";
	default:
		return std::to_wstring(static_cast<uint32_t>(point));
	}
}

static std::wstring
KeyingModuleTypeToName(IKEEXT_KEY_MODULE_TYPE type)
{
	switch (type)
	{
	case IKEEXT_KEY_MODULE_IKE:
		return L"IKE";
	case IKEEXT_KEY_MODULE_AUTHIP:
		return L"AuthIP";
	case IKEEXT_KEY_MODULE_IKEV2:
		return L"IKEv2";
	default:
		return std::to_wstring(static_cast<uint32_t>(type));
	}
}

static std::wstring
MmSaStateToName(IKEEXT_MM_SA_STATE state)
{
	switch (state)
	{
	case IKEEXT_MM_SA_STATE_NONE:
		return L"none";
	case IKEEXT_MM_SA_STATE_SA_SENT:
		return L"sa_sent";
	case IKEEXT_MM_SA_STATE_SSPI_SENT:
		return L"sspi_sent";
	case IKEEXT_MM_SA_STATE_FINAL:
		return L"final";
	case IKEEXT_MM_SA_STATE_FINAL_SENT:
		return L"final_sent";
	case IKEEXT_MM_SA_STATE_COMPLETE:
		return L"complete";
	default:
		return std::to_wstring(static_cast<uint32_t>(state));
	}
}

static std::wstring
QmSaStateToName(IKEEXT_QM_SA_STATE state)
{
	switch (state)
	{
	case IKEEXT_QM_SA_STATE_NONE:
		return L"none";
	case IKEEXT_QM_SA_STATE_INITIAL:
		return L"initial";
	case IKEEXT_QM_SA_STATE_FINAL:
		return L"final";
	case IKEEXT_QM_SA_STATE_COMPLETE:
		return L"complete";
	default:
		return std::to_wstring(static_cast<uint32_t>(state));
	}
}

static std::wstring
EmSaStateToName(IKEEXT_EM_SA_STATE state)
{
	switch (state)
	{
	case IKEEXT_EM_SA_STATE_NONE:
		return L"none";
	case IKEEXT_EM_SA_STATE_SENT_ATTS:
		return L"sent_atts";
	case IKEEXT_EM_SA_STATE_SSPI_SENT:
		return L"sspi_sent";
	case IKEEXT_EM_SA_STATE_AUTH_COMPLETE:
		return L"auth_complete";
	case IKEEXT_EM_SA_STATE_FINAL:
		return L"final";
	case IKEEXT_EM_SA_STATE_COMPLETE:
		return L"complete";
	default:
		return std::to_wstring(static_cast<uint32_t>(state));
	}
}

static std::wstring
SaRoleToName(IKEEXT_SA_ROLE role)
{
	switch (role)
	{
	case IKEEXT_SA_ROLE_INITIATOR:
		return L"initiator";
	case IKEEXT_SA_ROLE_RESPONDER:
		return L"responder";
	default:
		return std::to_wstring(static_cast<uint32_t>(role));
	}
}

static std::wstring
AuthMethodToName(IKEEXT_AUTHENTICATION_METHOD_TYPE method)
{
	switch (method)
	{
	case IKEEXT_PRESHARED_KEY:
		return L"preshared_key";
	case IKEEXT_CERTIFICATE:
		return L"certificate";
	case IKEEXT_KERBEROS:
		return L"kerberos";
	case IKEEXT_ANONYMOUS:
		return L"anonymous";
	case IKEEXT_SSL:
		return L"ssl";
	case IKEEXT_NTLM_V2:
		return L"ntlm_v2";
	case IKEEXT_IPV6_CGA:
		return L"ipv6_cga";
	case IKEEXT_CERTIFICATE_ECDSA_P256:
		return L"certificate_ecdsa_p256";
	case IKEEXT_CERTIFICATE_ECDSA_P384:
		return L"certificate_ecdsa_p384";
	case IKEEXT_SSL_ECDSA_P256:
		return L"ssl_ecdsa_p256";
	case IKEEXT_SSL_ECDSA_P384:
		return L"ssl_ecdsa_p384";
	case IKEEXT_EAP:
		return L"eap";
	case IKEEXT_RESERVED:
		return L"reserved";
	default:
		return std::to_wstring(static_cast<uint32_t>(method));
	}
}

static std::wstring
TrafficTypeToName(IPSEC_TRAFFIC_TYPE type)
{
	switch (type)
	{
	case IPSEC_TRAFFIC_TYPE_TRANSPORT:
		return L"transport";
	case IPSEC_TRAFFIC_TYPE_TUNNEL:
		return L"tunnel";
	default:
		return std::to_wstring(static_cast<uint32_t>(type));
	}
}

static std::wstring
FwpDirectionToName(FWP_DIRECTION direction)
{
	switch (direction)
	{
	case FWP_DIRECTION_OUTBOUND:
		return L"outbound";
	case FWP_DIRECTION_INBOUND:
		return L"inbound";
	default:
		return std::to_wstring(static_cast<uint32_t>(direction));
	}
}

static std::wstring
MsFwpDirectionToName(UINT32 direction)
{
	switch (direction)
	{
	case 0x00003900: // FWP_DIRECTION_IN
		return L"inbound";
	case 0x00003901: // FWP_DIRECTION_OUT
		return L"outbound";
	case 0x00003902: // FWP_DIRECTION_FORWARD
		return L"forward";
	default:
		return std::format(L"0x{:08X}", direction);
	}
}

static std::wstring
ProfileIdToName(UINT32 profile)
{
	switch (profile)
	{
	case 0:
		return L"none";
	case 1:
		return L"public";
	case 2:
		return L"private";
	case 3:
		return L"domain";
	default:
		return std::to_wstring(profile);
	}
}

static std::wstring
ReauthReasonToName(UINT32 reason)
{
	if (reason == 0)
	{
		return L"none";
	}

	constexpr std::array<std::pair<UINT32, PCWSTR>, 12> c_reauthFlags = {{
	    {FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE, L"policy_change"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_NEW_ARRIVAL_INTERFACE, L"new_arrival_interface"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_NEW_NEXTHOP_INTERFACE, L"new_nexthop_interface"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_PROFILE_CROSSING, L"profile_crossing"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_CLASSIFY_COMPLETION, L"classify_completion"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_IPSEC_PROPERTIES_CHANGED, L"ipsec_properties_changed"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_MID_STREAM_INSPECTION, L"mid_stream_inspection"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_SOCKET_PROPERTY_CHANGED, L"socket_property_changed"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_NEW_INBOUND_MCAST_BCAST_PACKET, L"new_inbound_mcast_bcast_packet"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_EDP_POLICY_CHANGED, L"edp_policy_changed"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_PROXY_HANDLE_CHANGED, L"proxy_handle_changed"},
	    {FWP_CONDITION_REAUTHORIZE_REASON_CHECK_OFFLOAD, L"check_offload"},
	}};

	std::wstring result;
	UINT32 remaining = reason;
	for (const auto& [flag, name] : c_reauthFlags)
	{
		if ((remaining & flag) != 0)
		{
			if (!result.empty())
			{
				result += L" | ";
			}
			result += name;
			remaining &= ~flag;
		}
	}
	if (remaining != 0)
	{
		if (!result.empty())
		{
			result += L" | ";
		}
		result += FormatHex32(remaining);
	}
	return result;
}

static std::wstring
NetworkCapabilityToName(FWPM_APPC_NETWORK_CAPABILITY_TYPE capability)
{
	switch (capability)
	{
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT:
		return L"internet_client";
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT_SERVER:
		return L"internet_client_server";
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_PRIVATE_NETWORK:
		return L"private_network_client_server";
	default:
		return std::to_wstring(static_cast<uint32_t>(capability));
	}
}

static PCWSTR
InterfaceKindToJson(InterfaceAnnotation::Kind kind) noexcept
{
	switch (kind)
	{
	case InterfaceAnnotation::Kind::L2:
		return L"l2";
	case InterfaceAnnotation::Kind::L3:
		return L"l3";
	case InterfaceAnnotation::Kind::NotLocal:
	default:
		return L"not_local";
	}
}

static PCWSTR
TcpipEventKindToJson(TcpipEventRecord::Kind kind) noexcept
{
	switch (kind)
	{
	case TcpipEventRecord::Kind::TransportDrop:
		return L"transport_drop";
	case TcpipEventRecord::Kind::NetworkDrop:
		return L"network_drop";
	case TcpipEventRecord::Kind::FramingDrop:
		return L"framing_drop";
	case TcpipEventRecord::Kind::SecurityEvent:
		return L"security_event";
	case TcpipEventRecord::Kind::Unknown:
	default:
		return L"unknown";
	}
}

static PCWSTR
TcpipFieldStateToJson(TcpipEventField::State state) noexcept
{
	switch (state)
	{
	case TcpipEventField::State::Present:
		return L"present";
	case TcpipEventField::State::NotSet:
		return L"not_set";
	case TcpipEventField::State::ReadFailed:
		return L"read_failed";
	case TcpipEventField::State::ParseFailed:
	default:
		return L"parse_failed";
	}
}

static PCWSTR
ClockTypeToJson(uint8_t clockType) noexcept
{
	switch (clockType)
	{
	case c_etwClockTypeQpc:
		return L"qpc";
	case c_etwClockTypeSystemTime:
		return L"system_time";
	default:
		return L"unknown";
	}
}

static std::optional<int>
TryParseIntSimple(const std::wstring& value) noexcept
{
	if (value.empty())
	{
		return std::nullopt;
	}
	wchar_t* end = nullptr;
	errno = 0;
	const long parsed = std::wcstol(value.c_str(), &end, 0);
	if (errno == ERANGE || end == value.c_str())
	{
		return std::nullopt;
	}
	while (*end == L' ' || *end == L'\t')
	{
		++end;
	}
	if (*end != L'\0' || parsed < (std::numeric_limits<int>::min)() || parsed > (std::numeric_limits<int>::max)())
	{
		return std::nullopt;
	}
	return static_cast<int>(parsed);
}

static std::optional<uint64_t>
TryParseUInt64Simple(const std::wstring& value) noexcept
{
	if (value.empty())
	{
		return std::nullopt;
	}
	size_t idx = 0;
	while (idx < value.size() && (value[idx] == L' ' || value[idx] == L'\t'))
	{
		++idx;
	}
	if (idx == value.size() || value[idx] == L'-')
	{
		return std::nullopt;
	}
	wchar_t* end = nullptr;
	errno = 0;
	const unsigned long long parsed = std::wcstoull(value.c_str() + idx, &end, 0);
	if (errno == ERANGE || end == value.c_str() + idx)
	{
		return std::nullopt;
	}
	while (*end == L' ' || *end == L'\t')
	{
		++end;
	}
	if (*end != L'\0')
	{
		return std::nullopt;
	}
	return static_cast<uint64_t>(parsed);
}

static std::wstring
AsciiNameOrUnknown(PCSTR asciiName, int code)
{
	if (asciiName != nullptr)
	{
		const std::string_view view(asciiName);
		return std::wstring(view.begin(), view.end());
	}
	return std::format(L"Unknown({})", code);
}

static std::wstring
TransportDiscardReasonName(int code)
{
	return AsciiNameOrUnknown(TcpipTransportDiscardReasonName(code), code);
}

static std::wstring
NetworkDiscardReasonName(int code)
{
	return AsciiNameOrUnknown(TcpipNetworkDiscardReasonName(code), code);
}

static std::wstring
FramingDiscardReasonName(int code)
{
	return AsciiNameOrUnknown(TcpipFramingDiscardReasonName(code), code);
}

static std::wstring
TcpipAddressFamilyName(int code)
{
	if (code == 2)
	{
		return L"IPv4";
	}
	if (code == 23)
	{
		return L"IPv6";
	}
	return std::to_wstring(code);
}

static std::wstring
TcpipPathDirectionName(int code)
{
	if (code == 0)
	{
		return L"Outbound";
	}
	if (code == 1)
	{
		return L"Inbound";
	}
	return std::to_wstring(code);
}

// Diagnostic factories for the 11 new event diagnostic codes.
static JsonDiagnostic
MakeEventsDroppedDiagnostic(uint64_t count, const std::optional<uint64_t>& gap, std::wstring message)
{
	auto subject = JsonSubject({{L"property", String(L"events")}, {L"droppedCount", JsonCount(count)}});
	if (gap.has_value() && *gap >= 1)
	{
		subject.SetNamedValue(L"firstDroppedSequenceGap", JsonCount(*gap));
	}
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"events_dropped",
	    .message = message.empty() ? std::format(L"Dropped {} event(s) because the event queue was full.", count)
	                               : std::move(message),
	    .operation = L"enqueue_event",
	    .subject = subject,
	    .error = DiagnosticError::Omitted()};
}

static JsonDiagnostic
MakeEtwEventsLostDiagnostic(std::wstring_view sessionName, uint64_t lostCount, std::wstring message)
{
	const std::wstring_view name = sessionName.empty() ? L"FwDiagnoseTcpipEventTrace" : sessionName;
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"etw_events_lost",
	    .message =
	        message.empty() ? std::format(L"ETW session '{}' lost {} event(s).", name, lostCount) : std::move(message),
	    .operation = L"ControlTraceW",
	    .subject = JsonSubject(
	        {{L"property", String(L"etwSession")},
	         {L"sessionName", String(name)},
	         {L"lostCount", JsonCount(lostCount)}}),
	    .error = DiagnosticError::Omitted()};
}

static JsonDiagnostic
MakeEventCaptureCallbackFailedDiagnostic(
    std::wstring_view source, PCWSTR operation, HRESULT error, std::wstring message)
{
	const std::wstring_view normalizedSource =
	    (source == L"wfp_events" || source == L"tcpip_events") ? source : L"wfp_events";
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"event_capture_callback_failed",
	    .message = message.empty() ? L"Event capture callback or subscription failed." : std::move(message),
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(L"eventCapture")}, {L"source", String(normalizedSource)}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_FAIL)};
}

static JsonDiagnostic
MakeEventWriterFailedDiagnostic(PCWSTR operation, HRESULT error, std::wstring message)
{
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"event_writer_failed",
	    .message = message.empty() ? L"Event JSON output write failed." : std::move(message),
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(L"eventOutput")}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_FAIL)};
}

static JsonDiagnostic
MakeEventTimestampInvalidDiagnostic()
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"event_timestamp_invalid",
	    .message = L"The event timestamp could not be converted to a valid UTC system time.",
	    .operation = L"FileTimeToSystemTime",
	    .subject = JsonSubject({{L"property", String(L"timestamp")}}),
	    .error = DiagnosticError::Omitted()};
}

static JsonDiagnostic
MakeWfpEventUserNotResolvedDiagnostic(PCWSTR operation, const JsonValue& sid, HRESULT error)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"wfp_event_user_not_resolved",
	    .message = L"The WFP event user SID could not be converted or resolved to an account name.",
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(L"userId")}, {L"sid", sid}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_FAIL)};
}

static JsonDiagnostic
MakeWfpEventFilterNotFoundDiagnostic(UINT64 filterId, HRESULT error, std::string_view message)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"wfp_event_filter_not_found",
	    .message = message.empty()
	                   ? std::format(L"Filter {} was not found in the loaded WFP filter snapshot.", filterId)
	                   : std::wstring(winrt::to_hstring(message)),
	    .operation = L"FindFilterByFilterId",
	    .subject = JsonSubject(
	        {{L"property", String(L"classifyDropContext")}, {L"filterId", String(std::to_wstring(filterId))}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_FAIL)};
}

static JsonDiagnostic
MakeWfpEventSublayerNotFoundDiagnostic(
    UINT64 filterId, const GUID& sublayerKey, HRESULT error, std::string_view message)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"wfp_event_sublayer_not_found",
	    .message = message.empty()
	                   ? std::format(L"Sublayer for filter {} was not found in the loaded WFP snapshot.", filterId)
	                   : std::wstring(winrt::to_hstring(message)),
	    .operation = L"FindSublayer",
	    .subject = JsonSubject(
	        {{L"property", String(L"classifyDropContext")},
	         {L"filterId", String(std::to_wstring(filterId))},
	         {L"sublayerKey", String(FormatGuidBracedUpper(sublayerKey))}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_FAIL)};
}

static JsonDiagnostic
MakeEtwPropertyReadFailedDiagnostic(std::wstring_view propertyName, uint16_t eventId)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"etw_property_read_failed",
	    .message = std::format(L"Failed to read ETW property '{}' from event {}.", propertyName, eventId),
	    .operation = L"TdhGetProperty",
	    .subject =
	        JsonSubject({{L"property", String(propertyName)}, {L"eventId", JsonValue::CreateNumberValue(eventId)}}),
	    .error = DiagnosticError::Omitted()};
}

static JsonDiagnostic
MakeEtwPropertyParseFailedDiagnostic(
    std::wstring_view propertyName, uint16_t eventId, std::wstring_view rawValue, PCWSTR operation, HRESULT error)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"etw_property_parse_failed",
	    .message =
	        std::format(L"Failed to parse ETW property '{}' ('{}') from event {}.", propertyName, rawValue, eventId),
	    .operation = operation,
	    .subject = JsonSubject(
	        {{L"property", String(propertyName)},
	         {L"eventId", JsonValue::CreateNumberValue(eventId)},
	         {L"raw", String(rawValue)}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : E_INVALIDARG)};
}

static JsonDiagnostic
MakeEtwPropertyNotSetDiagnostic(std::wstring_view propertyName, uint16_t eventId)
{
	return {
	    .severity = DiagnosticSeverity::Info,
	    .code = L"etw_property_not_set",
	    .message = std::format(L"ETW property '{}' was not set on event {}.", propertyName, eventId),
	    .operation = L"read_etw_property",
	    .subject =
	        JsonSubject({{L"property", String(propertyName)}, {L"eventId", JsonValue::CreateNumberValue(eventId)}}),
	    .error = DiagnosticError::Omitted()};
}

static JsonDiagnostic
MakeFirewallAdminAccessDeniedDiagnostic(HRESULT error, PCWSTR operation, std::wstring_view message)
{
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"firewall_admin_access_denied",
	    .message = message.empty() ? L"Administrative privileges are required to subscribe to WFP NetEvents."
	                               : std::wstring(message),
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(L"firewallPolicy")}}),
	    .error = DiagnosticError::Of(FAILED(error) ? error : HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))};
}

static JsonDiagnostic
ConvertEventDiagnostic(std::wstring_view source, const EventDiagnostic& diagnostic)
{
	switch (diagnostic.code)
	{
	case EventDiagnosticCode::EventsDropped:
		return MakeEventsDroppedDiagnostic(
		    diagnostic.count > 0 ? diagnostic.count : 1,
		    diagnostic.firstDroppedSequenceGap,
		    diagnostic.message);
	case EventDiagnosticCode::EtwEventsLost:
		return MakeEtwEventsLostDiagnostic(
		    L"FwDiagnoseTcpipEventTrace",
		    diagnostic.count > 0 ? diagnostic.count : 1,
		    diagnostic.message);
	case EventDiagnosticCode::WriterFailed:
		return MakeEventWriterFailedDiagnostic(L"write_event_jsonl", diagnostic.error, diagnostic.message);
	case EventDiagnosticCode::CaptureCallbackError:
	default:
		return MakeEventCaptureCallbackFailedDiagnostic(
		    source,
		    source == L"tcpip_events" ? L"capture_tcpip_event" : L"capture_wfp_event",
		    diagnostic.error,
		    diagnostic.message);
	}
}

static JsonObject
BuildInterfaceAnnotationJson(const InterfaceAnnotation& iface)
{
	JsonObject obj;
	obj.SetNamedValue(L"kind", String(InterfaceKindToJson(iface.kind)));
	obj.SetNamedValue(L"isIpv6", JsonValue::CreateBooleanValue(iface.isIpv6));
	obj.SetNamedValue(L"luid", String(std::to_wstring(iface.luid)));
	obj.SetNamedValue(L"index", JsonValue::CreateNumberValue(static_cast<uint32_t>(iface.index)));
	obj.SetNamedValue(L"guid", String(FormatGuidBracedUpper(iface.guid)));
	obj.SetNamedValue(L"ifType", JsonValue::CreateNumberValue(static_cast<uint32_t>(iface.ifType)));
	obj.SetNamedValue(L"ifTypeName", String(winrt::to_hstring(iface.ifTypeName)));
	obj.SetNamedValue(L"tunnelType", JsonValue::CreateNumberValue(static_cast<uint32_t>(iface.tunnelType)));
	obj.SetNamedValue(L"tunnelTypeName", String(winrt::to_hstring(iface.tunnelTypeName)));
	obj.SetNamedValue(L"alias", String(iface.alias));
	obj.SetNamedValue(L"description", String(iface.description));
	return obj;
}

static JsonObject
BuildWfpEventHeaderJson(const WfpEventHeaderRecord& header, std::vector<JsonDiagnostic>& diagnostics)
{
	JsonObject obj;
	obj.SetNamedValue(L"flags", JsonValue::CreateNumberValue(header.flags));
	obj.SetNamedValue(L"ipVersion", String(IpVersionToJson(header.ipVersion)));
	obj.SetNamedValue(L"addressFamily", String(AddressFamilyToJson(header.addressFamily)));

	if ((header.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0)
	{
		obj.SetNamedValue(L"ipProtocol", String(IpProtocolNumberToName(header.ipProtocol)));
		obj.SetNamedValue(L"ipProtocolNumber", JsonValue::CreateNumberValue(header.ipProtocol));
	}
	else
	{
		obj.SetNamedValue(L"ipProtocol", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"ipProtocolNumber", JsonValue::CreateNullValue());
	}

	const auto formatAddr = [&](bool flagSet, const std::array<UINT8, 16>& bytes) -> JsonValue
	{
		if (!flagSet)
		{
			return JsonValue::CreateNullValue();
		}
		if (header.ipVersion == FWP_IP_VERSION_V4)
		{
			return String(FormatIpv4NetworkBytes(bytes.data()));
		}
		if (header.ipVersion == FWP_IP_VERSION_V6)
		{
			return String(FormatIpv6NetworkBytes(bytes));
		}
		return JsonValue::CreateNullValue();
	};

	obj.SetNamedValue(
	    L"localAddress",
	    formatAddr((header.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0, header.localAddrBytes));
	obj.SetNamedValue(
	    L"remoteAddress",
	    formatAddr((header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0, header.remoteAddrBytes));

	if ((header.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0)
	{
		obj.SetNamedValue(L"localPort", JsonValue::CreateNumberValue(header.localPort));
	}
	else
	{
		obj.SetNamedValue(L"localPort", JsonValue::CreateNullValue());
	}

	if ((header.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0)
	{
		obj.SetNamedValue(L"remotePort", JsonValue::CreateNumberValue(header.remotePort));
	}
	else
	{
		obj.SetNamedValue(L"remotePort", JsonValue::CreateNullValue());
	}

	if ((header.flags & FWPM_NET_EVENT_FLAG_SCOPE_ID_SET) != 0)
	{
		obj.SetNamedValue(L"scopeId", JsonValue::CreateNumberValue(header.scopeId));
	}
	else
	{
		obj.SetNamedValue(L"scopeId", JsonValue::CreateNullValue());
	}

	if (header.hasAppId)
	{
		obj.SetNamedValue(L"appId", String(DecodeUtf16BlobOrHex(header.appIdBlob)));
	}
	else
	{
		obj.SetNamedValue(L"appId", JsonValue::CreateNullValue());
	}

	if (header.hasUserId)
	{
		JsonObject userId;
		const auto sidValue =
		    header.userSidConvertFailed ? JsonValue::CreateNullValue() : JsonNullIfEmpty(header.userIdSid);
		userId.SetNamedValue(L"sid", sidValue);
		userId.SetNamedValue(L"accountName", JsonNullable(header.userName));
		userId.SetNamedValue(L"domain", JsonNullable(header.userDomain));
		obj.SetNamedValue(L"userId", userId);

		if (header.userSidConvertFailed)
		{
			diagnostics.push_back(MakeWfpEventUserNotResolvedDiagnostic(
			    L"ConvertSidToStringSidW",
			    JsonValue::CreateNullValue(),
			    header.userSidConvertError));
		}
		else if (FAILED(header.userLookupError))
		{
			diagnostics.push_back(
			    MakeWfpEventUserNotResolvedDiagnostic(L"LookupAccountSidW", sidValue, header.userLookupError));
		}
	}
	else
	{
		obj.SetNamedValue(L"userId", JsonValue::CreateNullValue());
	}

	if (header.hasPackageSid && !header.packageSidConvertFailed)
	{
		obj.SetNamedValue(L"packageSid", JsonNullIfEmpty(header.packageSid));
	}
	else
	{
		obj.SetNamedValue(L"packageSid", JsonValue::CreateNullValue());
	}

	if (header.hasEnterpriseId)
	{
		obj.SetNamedValue(L"enterpriseId", String(header.enterpriseId));
	}
	else
	{
		obj.SetNamedValue(L"enterpriseId", JsonValue::CreateNullValue());
	}

	if ((header.flags & FWPM_NET_EVENT_FLAG_POLICY_FLAGS_SET) != 0)
	{
		obj.SetNamedValue(L"policyFlags", String(std::to_wstring(header.policyFlags)));
	}
	else
	{
		obj.SetNamedValue(L"policyFlags", JsonValue::CreateNullValue());
	}

	if (header.hasEffectiveName)
	{
		obj.SetNamedValue(L"effectiveName", String(DecodeUtf16BlobOrHex(header.effectiveNameBlob)));
	}
	else
	{
		obj.SetNamedValue(L"effectiveName", JsonValue::CreateNullValue());
	}

	if (header.localInterface.has_value())
	{
		obj.SetNamedValue(L"localInterface", BuildInterfaceAnnotationJson(header.localInterface.value()));
	}
	else
	{
		obj.SetNamedValue(L"localInterface", JsonValue::CreateNullValue());
	}

	return obj;
}

static JsonArray
BuildOptionalStringArray(const std::vector<std::optional<std::wstring>>& values)
{
	return ToJsonArray(
	    values,
	    [](const std::optional<std::wstring>& item)
	    {
		    return JsonNullable(item);
	    });
}

static JsonObject
BuildWfpEventDetailsJson(const WfpEventDetails& details)
{
	return std::visit(
	    [](const auto& value) -> JsonObject
	    {
		    using T = std::decay_t<decltype(value)>;
		    JsonObject obj;
		    if constexpr (std::is_same_v<T, WfpIkeMmFailureDetail>)
		    {
			    obj.SetNamedValue(L"failureErrorCode", JsonValue::CreateNumberValue(value.failureErrorCode));
			    obj.SetNamedValue(L"failureErrorHex", String(FormatHex32(value.failureErrorCode)));
			    obj.SetNamedValue(L"failurePoint", String(IpsecFailurePointToName(value.failurePoint)));
			    obj.SetNamedValue(L"flags", JsonValue::CreateNumberValue(value.flags));
			    obj.SetNamedValue(L"keyingModuleType", String(KeyingModuleTypeToName(value.keyingModuleType)));
			    obj.SetNamedValue(L"mmState", String(MmSaStateToName(value.mmState)));
			    obj.SetNamedValue(L"saRole", String(SaRoleToName(value.saRole)));
			    obj.SetNamedValue(L"mmAuthMethod", String(AuthMethodToName(value.mmAuthMethod)));
			    obj.SetNamedValue(L"endCertHash", String(FormatHexBytesLower(value.endCertHash)));
			    obj.SetNamedValue(L"mmId", String(std::to_wstring(value.mmId)));
			    obj.SetNamedValue(L"mmFilterId", String(std::to_wstring(value.mmFilterId)));
			    obj.SetNamedValue(L"localPrincipalNameForAuth", JsonNullable(value.localPrincipalNameForAuth));
			    obj.SetNamedValue(L"remotePrincipalNameForAuth", JsonNullable(value.remotePrincipalNameForAuth));
			    obj.SetNamedValue(L"localPrincipalGroupSids", BuildOptionalStringArray(value.localPrincipalGroupSids));
			    obj.SetNamedValue(
			        L"remotePrincipalGroupSids",
			        BuildOptionalStringArray(value.remotePrincipalGroupSids));
			    obj.SetNamedValue(
			        L"providerContextKey",
			        value.providerContextKey.has_value() ? String(FormatGuidBracedUpper(*value.providerContextKey))
			                                             : JsonValue::CreateNullValue());
		    }
		    else if constexpr (std::is_same_v<T, WfpIkeQmFailureDetail>)
		    {
			    obj.SetNamedValue(L"failureErrorCode", JsonValue::CreateNumberValue(value.failureErrorCode));
			    obj.SetNamedValue(L"failureErrorHex", String(FormatHex32(value.failureErrorCode)));
			    obj.SetNamedValue(L"failurePoint", String(IpsecFailurePointToName(value.failurePoint)));
			    obj.SetNamedValue(L"keyingModuleType", String(KeyingModuleTypeToName(value.keyingModuleType)));
			    obj.SetNamedValue(L"qmState", String(QmSaStateToName(value.qmState)));
			    obj.SetNamedValue(L"saRole", String(SaRoleToName(value.saRole)));
			    obj.SetNamedValue(L"saTrafficType", String(TrafficTypeToName(value.saTrafficType)));
			    obj.SetNamedValue(L"qmFilterId", String(std::to_wstring(value.qmFilterId)));
			    obj.SetNamedValue(L"mmSaLuid", String(std::to_wstring(value.mmSaLuid)));
			    obj.SetNamedValue(L"mmProviderContextKey", String(FormatGuidBracedUpper(value.mmProviderContextKey)));
		    }
		    else if constexpr (std::is_same_v<T, WfpIkeEmFailureDetail>)
		    {
			    obj.SetNamedValue(L"failureErrorCode", JsonValue::CreateNumberValue(value.failureErrorCode));
			    obj.SetNamedValue(L"failureErrorHex", String(FormatHex32(value.failureErrorCode)));
			    obj.SetNamedValue(L"failurePoint", String(IpsecFailurePointToName(value.failurePoint)));
			    obj.SetNamedValue(L"flags", JsonValue::CreateNumberValue(value.flags));
			    obj.SetNamedValue(L"emState", String(EmSaStateToName(value.emState)));
			    obj.SetNamedValue(L"saRole", String(SaRoleToName(value.saRole)));
			    obj.SetNamedValue(L"emAuthMethod", String(AuthMethodToName(value.emAuthMethod)));
			    obj.SetNamedValue(L"endCertHash", String(FormatHexBytesLower(value.endCertHash)));
			    obj.SetNamedValue(L"mmId", String(std::to_wstring(value.mmId)));
			    obj.SetNamedValue(L"qmFilterId", String(std::to_wstring(value.qmFilterId)));
			    obj.SetNamedValue(L"localPrincipalNameForAuth", JsonNullable(value.localPrincipalNameForAuth));
			    obj.SetNamedValue(L"remotePrincipalNameForAuth", JsonNullable(value.remotePrincipalNameForAuth));
			    obj.SetNamedValue(L"localPrincipalGroupSids", BuildOptionalStringArray(value.localPrincipalGroupSids));
			    obj.SetNamedValue(
			        L"remotePrincipalGroupSids",
			        BuildOptionalStringArray(value.remotePrincipalGroupSids));
			    obj.SetNamedValue(L"saTrafficType", String(TrafficTypeToName(value.saTrafficType)));
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyDropDetail>)
		    {
			    obj.SetNamedValue(L"filterId", String(std::to_wstring(value.filterId)));
			    obj.SetNamedValue(L"layerId", JsonValue::CreateNumberValue(value.layerId));
			    obj.SetNamedValue(L"reauthReason", JsonValue::CreateNumberValue(value.reauthReason));
			    obj.SetNamedValue(L"reauthReasonName", String(ReauthReasonToName(value.reauthReason)));
			    obj.SetNamedValue(L"originalProfile", JsonValue::CreateNumberValue(value.originalProfile));
			    obj.SetNamedValue(L"originalProfileName", String(ProfileIdToName(value.originalProfile)));
			    obj.SetNamedValue(L"currentProfile", JsonValue::CreateNumberValue(value.currentProfile));
			    obj.SetNamedValue(L"currentProfileName", String(ProfileIdToName(value.currentProfile)));
			    obj.SetNamedValue(L"direction", String(MsFwpDirectionToName(value.msFwpDirection)));
			    obj.SetNamedValue(L"isLoopback", JsonValue::CreateBooleanValue(value.isLoopback));
			    obj.SetNamedValue(
			        L"vSwitchId",
			        value.vSwitchId.empty() ? JsonValue::CreateNullValue()
			                                : String(FormatHexBytesLower(value.vSwitchId)));
			    obj.SetNamedValue(L"vSwitchSourcePort", JsonValue::CreateNumberValue(value.vSwitchSourcePort));
			    obj.SetNamedValue(
			        L"vSwitchDestinationPort",
			        JsonValue::CreateNumberValue(value.vSwitchDestinationPort));
		    }
		    else if constexpr (std::is_same_v<T, WfpIpSecKernelDropDetail>)
		    {
			    obj.SetNamedValue(L"failureStatus", JsonValue::CreateNumberValue(value.failureStatus));
			    obj.SetNamedValue(L"failureStatusHex", String(FormatHex32(static_cast<uint32_t>(value.failureStatus))));
			    obj.SetNamedValue(L"direction", String(FwpDirectionToName(value.direction)));
			    obj.SetNamedValue(L"spi", JsonValue::CreateNumberValue(value.spi));
			    obj.SetNamedValue(L"filterId", String(std::to_wstring(value.filterId)));
			    obj.SetNamedValue(L"layerId", JsonValue::CreateNumberValue(value.layerId));
		    }
		    else if constexpr (std::is_same_v<T, WfpIpSecDosDropDetail>)
		    {
			    obj.SetNamedValue(L"ipVersion", String(IpVersionToJson(value.ipVersion)));
			    if (value.ipVersion == FWP_IP_VERSION_V4)
			    {
				    // FWPM_NET_EVENT_IPSEC_DOSP_DROP0 IPv4 UINT32 fields are host byte order per WFP SDK convention.
				    // Per work-plan 05-Q7, JSON emits the correct host-order addresses while legacy console output
				    // keeps the pre-refactor unswapped quirk until the separate Q7 console-quirk commit.
				    obj.SetNamedValue(L"publicHostAddress", String(FormatIpv4HostOrder(value.publicHostV4Addr)));
				    obj.SetNamedValue(L"internalHostAddress", String(FormatIpv4HostOrder(value.internalHostV4Addr)));
			    }
			    else if (value.ipVersion == FWP_IP_VERSION_V6)
			    {
				    obj.SetNamedValue(L"publicHostAddress", String(FormatIpv6NetworkBytes(value.publicHostV6Addr)));
				    obj.SetNamedValue(L"internalHostAddress", String(FormatIpv6NetworkBytes(value.internalHostV6Addr)));
			    }
			    else
			    {
				    obj.SetNamedValue(L"publicHostAddress", JsonValue::CreateNullValue());
				    obj.SetNamedValue(L"internalHostAddress", JsonValue::CreateNullValue());
			    }
			    obj.SetNamedValue(L"failureStatus", JsonValue::CreateNumberValue(value.failureStatus));
			    obj.SetNamedValue(L"failureStatusHex", String(FormatHex32(static_cast<uint32_t>(value.failureStatus))));
			    obj.SetNamedValue(L"direction", String(FwpDirectionToName(value.direction)));
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyAllowDetail>)
		    {
			    obj.SetNamedValue(L"filterId", String(std::to_wstring(value.filterId)));
			    obj.SetNamedValue(L"layerId", JsonValue::CreateNumberValue(value.layerId));
			    obj.SetNamedValue(L"reauthReason", JsonValue::CreateNumberValue(value.reauthReason));
			    obj.SetNamedValue(L"reauthReasonName", String(ReauthReasonToName(value.reauthReason)));
			    obj.SetNamedValue(L"originalProfile", JsonValue::CreateNumberValue(value.originalProfile));
			    obj.SetNamedValue(L"originalProfileName", String(ProfileIdToName(value.originalProfile)));
			    obj.SetNamedValue(L"currentProfile", JsonValue::CreateNumberValue(value.currentProfile));
			    obj.SetNamedValue(L"currentProfileName", String(ProfileIdToName(value.currentProfile)));
			    obj.SetNamedValue(L"direction", String(MsFwpDirectionToName(value.msFwpDirection)));
			    obj.SetNamedValue(L"isLoopback", JsonValue::CreateBooleanValue(value.isLoopback));
		    }
		    else if constexpr (
		        std::is_same_v<T, WfpCapabilityDropDetail> || std::is_same_v<T, WfpCapabilityAllowDetail>)
		    {
			    obj.SetNamedValue(
			        L"networkCapabilityId",
			        JsonValue::CreateNumberValue(static_cast<uint32_t>(value.networkCapabilityId)));
			    obj.SetNamedValue(L"networkCapabilityName", String(NetworkCapabilityToName(value.networkCapabilityId)));
			    obj.SetNamedValue(L"filterId", String(std::to_wstring(value.filterId)));
			    obj.SetNamedValue(L"isLoopback", JsonValue::CreateBooleanValue(value.isLoopback));
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyDropMacDetail>)
		    {
			    obj.SetNamedValue(L"localMacAddress", String(FormatMacAddress(value.localMacAddr)));
			    obj.SetNamedValue(L"remoteMacAddress", String(FormatMacAddress(value.remoteMacAddr)));
			    obj.SetNamedValue(L"mediaType", JsonValue::CreateNumberValue(value.mediaType));
			    obj.SetNamedValue(L"ifType", JsonValue::CreateNumberValue(value.ifType));
			    obj.SetNamedValue(L"etherType", JsonValue::CreateNumberValue(value.etherType));
			    obj.SetNamedValue(L"ndisPortNumber", JsonValue::CreateNumberValue(value.ndisPortNumber));
			    obj.SetNamedValue(L"reserved", JsonValue::CreateNumberValue(value.reserved));
			    obj.SetNamedValue(L"vlanTag", JsonValue::CreateNumberValue(value.vlanTag));
			    obj.SetNamedValue(L"ifLuid", String(std::to_wstring(value.ifLuid)));
			    obj.SetNamedValue(L"filterId", String(std::to_wstring(value.filterId)));
			    obj.SetNamedValue(L"layerId", JsonValue::CreateNumberValue(value.layerId));
			    obj.SetNamedValue(L"reauthReason", JsonValue::CreateNumberValue(value.reauthReason));
			    obj.SetNamedValue(L"reauthReasonName", String(ReauthReasonToName(value.reauthReason)));
			    obj.SetNamedValue(L"originalProfile", JsonValue::CreateNumberValue(value.originalProfile));
			    obj.SetNamedValue(L"originalProfileName", String(ProfileIdToName(value.originalProfile)));
			    obj.SetNamedValue(L"currentProfile", JsonValue::CreateNumberValue(value.currentProfile));
			    obj.SetNamedValue(L"currentProfileName", String(ProfileIdToName(value.currentProfile)));
			    obj.SetNamedValue(L"direction", String(MsFwpDirectionToName(value.msFwpDirection)));
			    obj.SetNamedValue(L"isLoopback", JsonValue::CreateBooleanValue(value.isLoopback));
			    obj.SetNamedValue(
			        L"vSwitchId",
			        value.vSwitchId.empty() ? JsonValue::CreateNullValue()
			                                : String(FormatHexBytesLower(value.vSwitchId)));
			    obj.SetNamedValue(L"vSwitchSourcePort", JsonValue::CreateNumberValue(value.vSwitchSourcePort));
			    obj.SetNamedValue(
			        L"vSwitchDestinationPort",
			        JsonValue::CreateNumberValue(value.vSwitchDestinationPort));
		    }
		    else if constexpr (std::is_same_v<T, WfpLpmPacketArrivalDetail>)
		    {
			    obj.SetNamedValue(L"spi", JsonValue::CreateNumberValue(value.spi));
		    }
		    else
		    {
			    obj.SetNamedValue(L"rawType", JsonValue::CreateNumberValue(value.rawType));
			    obj.SetNamedValue(L"unsupportedPayload", JsonValue::CreateBooleanValue(value.unsupportedPayload));
		    }
		    return obj;
	    },
	    details);
}

static JsonObject
BuildWfpEventJson(const WfpEventRecord& record, uint64_t sequence, std::wstring_view contextCollectedAt)
{
	std::vector<JsonDiagnostic> diagnostics;

	JsonObject eventObj;
	eventObj.SetNamedValue(L"sequence", JsonCount(sequence >= 1 ? sequence : 1));
	const PCWSTR eventType =
	    std::holds_alternative<WfpUnknownDetail>(record.details) ? L"unknown" : WfpEventTypeToJson(record.type);
	eventObj.SetNamedValue(L"eventType", String(eventType));
	eventObj.SetNamedValue(L"rawEventType", JsonValue::CreateNumberValue(static_cast<uint32_t>(record.type)));

	const auto formattedTimestamp = TryFormatFileTimeUtc(record.header.timeStamp);
	if (formattedTimestamp.has_value())
	{
		eventObj.SetNamedValue(L"timestamp", String(*formattedTimestamp));
	}
	else
	{
		eventObj.SetNamedValue(L"timestamp", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEventTimestampInvalidDiagnostic());
	}

	eventObj.SetNamedValue(L"header", BuildWfpEventHeaderJson(record.header, diagnostics));
	eventObj.SetNamedValue(L"details", BuildWfpEventDetailsJson(record.details));

	if (record.classifyDropContext.attempted)
	{
		const auto& ctx = record.classifyDropContext;
		JsonObject ctxObj;
		ctxObj.SetNamedValue(L"filterId", String(std::to_wstring(ctx.filterId)));
		ctxObj.SetNamedValue(L"filterName", JsonNullable(ctx.filterName));
		ctxObj.SetNamedValue(L"filterDescription", JsonNullable(ctx.filterDescription));
		ctxObj.SetNamedValue(L"invokesCallout", JsonValue::CreateBooleanValue(ctx.invokesCallout));
		ctxObj.SetNamedValue(
		    L"calloutKey",
		    ctx.calloutKey.has_value() ? String(FormatGuidBracedUpper(*ctx.calloutKey)) : JsonValue::CreateNullValue());
		ctxObj.SetNamedValue(L"calloutText", JsonNullable(ctx.calloutText));
		ctxObj.SetNamedValue(
		    L"layerKey",
		    ctx.layerKey.has_value() ? String(FormatGuidBracedUpper(*ctx.layerKey)) : JsonValue::CreateNullValue());
		ctxObj.SetNamedValue(
		    L"layerName",
		    ctx.layerName.has_value() ? String(winrt::to_hstring(*ctx.layerName)) : JsonValue::CreateNullValue());
		ctxObj.SetNamedValue(
		    L"sublayerKey",
		    ctx.sublayerKey.has_value() ? String(FormatGuidBracedUpper(*ctx.sublayerKey))
		                                : JsonValue::CreateNullValue());
		ctxObj.SetNamedValue(L"sublayerText", JsonNullable(ctx.sublayerText));
		ctxObj.SetNamedValue(L"contextCollectedAt", JsonNullIfEmpty(contextCollectedAt));
		eventObj.SetNamedValue(L"classifyDropContext", ctxObj);

		if (FAILED(ctx.filterLookupError))
		{
			diagnostics.push_back(MakeWfpEventFilterNotFoundDiagnostic(
			    ctx.filterId,
			    ctx.filterLookupError,
			    ctx.filterLookupErrorMessage));
		}
		else if (FAILED(ctx.sublayerLookupError))
		{
			diagnostics.push_back(MakeWfpEventSublayerNotFoundDiagnostic(
			    ctx.filterId,
			    ctx.sublayerKey.value_or(GUID{}),
			    ctx.sublayerLookupError,
			    ctx.sublayerLookupErrorMessage));
		}
	}
	else
	{
		eventObj.SetNamedValue(L"classifyDropContext", JsonValue::CreateNullValue());
	}

	if (record.captureErrorMessage.has_value() && !record.captureErrorMessage->empty())
	{
		diagnostics.push_back(MakeEventCaptureCallbackFailedDiagnostic(
		    L"wfp_events",
		    L"capture_wfp_event",
		    E_FAIL,
		    std::wstring(winrt::to_hstring(*record.captureErrorMessage))));
	}

	eventObj.SetNamedValue(L"diagnostics", ToJsonArray(diagnostics));
	return eventObj;
}

template <typename NameFn>
static JsonObject
BuildTcpipCodedFieldJson(
    const TcpipEventField& field,
    std::wstring_view etwPropertyName,
    uint16_t eventId,
    bool emitNotSetDiagnostic,
    const std::optional<int>& preParsedCode,
    const NameFn& nameFn,
    std::vector<JsonDiagnostic>& diagnostics)
{
	JsonObject obj;
	obj.SetNamedValue(L"state", String(TcpipFieldStateToJson(field.state)));

	switch (field.state)
	{
	case TcpipEventField::State::Present:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		const auto code = preParsedCode.has_value() ? preParsedCode : TryParseIntSimple(field.rawValue);
		if (code.has_value())
		{
			obj.SetNamedValue(L"code", JsonValue::CreateNumberValue(*code));
			obj.SetNamedValue(L"name", String(nameFn(*code)));
		}
		else
		{
			obj.SetNamedValue(L"code", JsonValue::CreateNullValue());
			obj.SetNamedValue(L"name", JsonNullIfEmpty(field.rawValue));
		}
		break;
	}
	case TcpipEventField::State::ReadFailed:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"code", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"name", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyReadFailedDiagnostic(etwPropertyName, eventId));
		break;
	}
	case TcpipEventField::State::ParseFailed:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		obj.SetNamedValue(L"code", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"name", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyParseFailedDiagnostic(
		    etwPropertyName,
		    eventId,
		    field.rawValue,
		    L"parse_etw_property",
		    field.error));
		break;
	}
	case TcpipEventField::State::NotSet:
	default:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"code", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"name", JsonValue::CreateNullValue());
		if (emitNotSetDiagnostic)
		{
			diagnostics.push_back(MakeEtwPropertyNotSetDiagnostic(etwPropertyName, eventId));
		}
		break;
	}
	}

	return obj;
}

static JsonObject
BuildTcpipTextFieldJson(
    const TcpipEventField& field,
    std::wstring_view etwPropertyName,
    uint16_t eventId,
    bool emitNotSetDiagnostic,
    bool isSocketAddress,
    std::vector<JsonDiagnostic>& diagnostics)
{
	JsonObject obj;
	obj.SetNamedValue(L"state", String(TcpipFieldStateToJson(field.state)));

	switch (field.state)
	{
	case TcpipEventField::State::Present:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		obj.SetNamedValue(L"value", String(field.rawValue));
		break;
	}
	case TcpipEventField::State::ReadFailed:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyReadFailedDiagnostic(etwPropertyName, eventId));
		break;
	}
	case TcpipEventField::State::ParseFailed:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyParseFailedDiagnostic(
		    etwPropertyName,
		    eventId,
		    field.rawValue,
		    isSocketAddress ? L"parse_socket_address" : L"parse_etw_property",
		    field.error));
		break;
	}
	case TcpipEventField::State::NotSet:
	default:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		if (emitNotSetDiagnostic)
		{
			diagnostics.push_back(MakeEtwPropertyNotSetDiagnostic(etwPropertyName, eventId));
		}
		break;
	}
	}

	return obj;
}

static JsonObject
BuildTcpipCounterFieldJson(
    const TcpipEventField& field,
    std::wstring_view etwPropertyName,
    uint16_t eventId,
    std::vector<JsonDiagnostic>& diagnostics)
{
	JsonObject obj;
	obj.SetNamedValue(L"state", String(TcpipFieldStateToJson(field.state)));

	switch (field.state)
	{
	case TcpipEventField::State::Present:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		const auto parsed = TryParseUInt64Simple(field.rawValue);
		obj.SetNamedValue(
		    L"value",
		    parsed.has_value() ? String(std::to_wstring(*parsed)) : JsonValue::CreateNullValue());
		break;
	}
	case TcpipEventField::State::ReadFailed:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyReadFailedDiagnostic(etwPropertyName, eventId));
		break;
	}
	case TcpipEventField::State::ParseFailed:
	{
		obj.SetNamedValue(L"raw", String(field.rawValue));
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEtwPropertyParseFailedDiagnostic(
		    etwPropertyName,
		    eventId,
		    field.rawValue,
		    L"parse_etw_property",
		    field.error));
		break;
	}
	case TcpipEventField::State::NotSet:
	default:
	{
		obj.SetNamedValue(L"raw", JsonValue::CreateNullValue());
		obj.SetNamedValue(L"value", JsonValue::CreateNullValue());
		break;
	}
	}

	return obj;
}

static JsonObject
BuildTcpipEventJson(const TcpipEventRecord& record, uint64_t sequence)
{
	std::vector<JsonDiagnostic> diagnostics;

	JsonObject eventObj;
	eventObj.SetNamedValue(L"sequence", JsonCount(sequence >= 1 ? sequence : 1));
	eventObj.SetNamedValue(L"eventKind", String(TcpipEventKindToJson(record.kind)));
	eventObj.SetNamedValue(L"providerGuid", String(FormatGuidBracedUpper(record.providerGuid)));
	eventObj.SetNamedValue(L"eventId", JsonValue::CreateNumberValue(record.eventId));
	eventObj.SetNamedValue(L"eventVersion", JsonValue::CreateNumberValue(record.eventVersion));

	const auto formattedTimestamp = TryFormatFileTimeUtc(record.utcTimeStamp);
	if (formattedTimestamp.has_value())
	{
		eventObj.SetNamedValue(L"timestamp", String(*formattedTimestamp));
	}
	else
	{
		eventObj.SetNamedValue(L"timestamp", JsonValue::CreateNullValue());
		diagnostics.push_back(MakeEventTimestampInvalidDiagnostic());
	}

	eventObj.SetNamedValue(L"clockType", String(ClockTypeToJson(record.clockType)));
	eventObj.SetNamedValue(L"processId", JsonValue::CreateNumberValue(record.processId));
	eventObj.SetNamedValue(L"threadId", JsonValue::CreateNumberValue(record.threadId));

	const bool emitOptionalNotSet = !record.failedPropertyName.has_value();
	const auto afPreParsed = record.addressFamilyValue.has_value()
	                             ? std::optional<int>{static_cast<int>(*record.addressFamilyValue)}
	                             : std::nullopt;

	JsonObject fields;
	switch (record.kind)
	{
	case TcpipEventRecord::Kind::TransportDrop:
	{
		fields.SetNamedValue(
		    L"protocol",
		    BuildTcpipCodedFieldJson(
		        record.protocol,
		        L"IPTransportProtocol",
		        record.eventId,
		        false,
		        record.protocolValue,
		        IpProtocolNumberToName,
		        diagnostics));
		fields.SetNamedValue(
		    L"addressFamily",
		    BuildTcpipCodedFieldJson(
		        record.addressFamily,
		        L"AddressFamily",
		        record.eventId,
		        false,
		        afPreParsed,
		        TcpipAddressFamilyName,
		        diagnostics));
		fields.SetNamedValue(
		    L"direction",
		    BuildTcpipTextFieldJson(record.direction, L"Direction", record.eventId, false, false, diagnostics));
		fields.SetNamedValue(
		    L"localAddress",
		    BuildTcpipTextFieldJson(record.localSockAddr, L"LocalSockAddr", record.eventId, false, true, diagnostics));
		fields.SetNamedValue(
		    L"remoteAddress",
		    BuildTcpipTextFieldJson(
		        record.remoteSockAddr,
		        L"RemoteSockAddr",
		        record.eventId,
		        emitOptionalNotSet,
		        true,
		        diagnostics));
		fields.SetNamedValue(
		    L"reason",
		    BuildTcpipCodedFieldJson(
		        record.reason,
		        L"Reason",
		        record.eventId,
		        false,
		        record.reasonValue,
		        TransportDiscardReasonName,
		        diagnostics));
		break;
	}
	case TcpipEventRecord::Kind::NetworkDrop:
	{
		fields.SetNamedValue(
		    L"protocol",
		    BuildTcpipCodedFieldJson(
		        record.protocol,
		        L"IPTransportProtocol",
		        record.eventId,
		        false,
		        record.protocolValue,
		        IpProtocolNumberToName,
		        diagnostics));
		fields.SetNamedValue(
		    L"addressFamily",
		    BuildTcpipCodedFieldJson(
		        record.addressFamily,
		        L"AddressFamily",
		        record.eventId,
		        false,
		        afPreParsed,
		        TcpipAddressFamilyName,
		        diagnostics));
		fields.SetNamedValue(
		    L"direction",
		    BuildTcpipCodedFieldJson(
		        record.direction,
		        L"PathDirection",
		        record.eventId,
		        false,
		        std::nullopt,
		        TcpipPathDirectionName,
		        diagnostics));
		const std::wstring_view srcProp =
		    (record.addressFamilyValue == 23) ? L"IPv6 Source Address" : L"Source IPv4 Address";
		const std::wstring_view dstProp =
		    (record.addressFamilyValue == 23) ? L"IPv6 Dest Address" : L"Dest IPv4 Address";
		fields.SetNamedValue(
		    L"sourceAddress",
		    BuildTcpipTextFieldJson(
		        record.sourceAddress,
		        srcProp,
		        record.eventId,
		        emitOptionalNotSet && !record.isNonIpPacket,
		        false,
		        diagnostics));
		fields.SetNamedValue(
		    L"destinationAddress",
		    BuildTcpipTextFieldJson(
		        record.destinationAddress,
		        dstProp,
		        record.eventId,
		        emitOptionalNotSet && !record.isNonIpPacket,
		        false,
		        diagnostics));
		fields.SetNamedValue(L"isNonIpPacket", JsonValue::CreateBooleanValue(record.isNonIpPacket));
		fields.SetNamedValue(
		    L"reason",
		    BuildTcpipCodedFieldJson(
		        record.reason,
		        L"Reason",
		        record.eventId,
		        false,
		        record.reasonValue,
		        NetworkDiscardReasonName,
		        diagnostics));
		fields.SetNamedValue(
		    L"ifIndex",
		    BuildTcpipCodedFieldJson(
		        record.ifIndex,
		        L"IfIndex",
		        record.eventId,
		        emitOptionalNotSet,
		        std::nullopt,
		        [](int code)
		        {
			        return std::to_wstring(code);
		        },
		        diagnostics));
		break;
	}
	case TcpipEventRecord::Kind::FramingDrop:
	{
		fields.SetNamedValue(
		    L"addressFamily",
		    BuildTcpipCodedFieldJson(
		        record.addressFamily,
		        L"AddressFamily",
		        record.eventId,
		        false,
		        afPreParsed,
		        TcpipAddressFamilyName,
		        diagnostics));
		fields.SetNamedValue(
		    L"direction",
		    BuildTcpipCodedFieldJson(
		        record.direction,
		        L"PathDirection",
		        record.eventId,
		        false,
		        std::nullopt,
		        TcpipPathDirectionName,
		        diagnostics));
		fields.SetNamedValue(
		    L"interfaceName",
		    BuildTcpipTextFieldJson(
		        record.interfaceName,
		        L"Interface",
		        record.eventId,
		        emitOptionalNotSet,
		        false,
		        diagnostics));
		fields.SetNamedValue(
		    L"reason",
		    BuildTcpipCodedFieldJson(
		        record.reason,
		        L"Reason",
		        record.eventId,
		        false,
		        record.reasonValue,
		        FramingDiscardReasonName,
		        diagnostics));
		break;
	}
	case TcpipEventRecord::Kind::SecurityEvent:
	{
		fields.SetNamedValue(
		    L"synAttacksDetected",
		    BuildTcpipCounterFieldJson(record.synAttacksDetected, L"SynAttacksDetected", record.eventId, diagnostics));
		fields.SetNamedValue(
		    L"reassemblyLimitViolations",
		    BuildTcpipCounterFieldJson(
		        record.reassemblyLimitViolations,
		        L"ReassemblyLimitViolations",
		        record.eventId,
		        diagnostics));
		fields.SetNamedValue(
		    L"connectionRateLimitBacklog",
		    BuildTcpipCounterFieldJson(
		        record.connectionRateLimitBacklog,
		        L"ConnectionRateLimitBacklog",
		        record.eventId,
		        diagnostics));
		fields.SetNamedValue(
		    L"connectionRateLimitViolations",
		    BuildTcpipCounterFieldJson(
		        record.connectionRateLimitViolations,
		        L"ConnectionRateLimitViolations",
		        record.eventId,
		        diagnostics));
		fields.SetNamedValue(
		    L"landAttackSegmentsDropped",
		    BuildTcpipCounterFieldJson(
		        record.landAttackSegmentsDropped,
		        L"LandAttackSegmentsDropped",
		        record.eventId,
		        diagnostics));
		fields.SetNamedValue(
		    L"connectionRateLimitDepth",
		    BuildTcpipCounterFieldJson(
		        record.connectionRateLimitDepth,
		        L"ConnectionRateLimitDepth",
		        record.eventId,
		        diagnostics));
		break;
	}
	case TcpipEventRecord::Kind::Unknown:
	default:
		break;
	}

	eventObj.SetNamedValue(L"fields", fields);
	eventObj.SetNamedValue(L"diagnostics", ToJsonArray(diagnostics));
	return eventObj;
}

static HRESULT
WriteBytesAll(HANDLE file, std::string_view data, const EventSpoolFileOps& ops) noexcept
{
	size_t offset = 0;
	while (offset < data.size())
	{
		const DWORD chunk = static_cast<DWORD>(std::min(data.size() - offset, static_cast<size_t>(MAXDWORD)));
		DWORD written = 0;
		HRESULT hr = S_OK;
		if (ops.writeFile)
		{
			try
			{
				hr = ops.writeFile(file, data.data() + offset, chunk, &written);
			}
			catch (...)
			{
				hr = wil::ResultFromCaughtException();
			}
		}
		else if (::WriteFile(file, data.data() + offset, chunk, &written, nullptr) == FALSE)
		{
			hr = HRESULT_FROM_WIN32(::GetLastError());
		}

		if (FAILED(hr))
		{
			return hr;
		}
		if (written == 0)
		{
			return E_UNEXPECTED;
		}
		offset += written;
	}
	return S_OK;
}

static HRESULT
FlushHandle(HANDLE file, const EventSpoolFileOps& ops) noexcept
{
	if (ops.flushFile)
	{
		try
		{
			return ops.flushFile(file);
		}
		catch (...)
		{
			return wil::ResultFromCaughtException();
		}
	}
	if (::FlushFileBuffers(file) == FALSE)
	{
		return HRESULT_FROM_WIN32(::GetLastError());
	}
	return S_OK;
}

static HRESULT
MoveFileWithOps(PCWSTR srcPath, PCWSTR dstPath, DWORD flags, const EventSpoolFileOps& ops) noexcept
{
	if (ops.moveFileEx)
	{
		try
		{
			return ops.moveFileEx(srcPath, dstPath, flags);
		}
		catch (...)
		{
			return wil::ResultFromCaughtException();
		}
	}
	if (::MoveFileExW(srcPath, dstPath, flags) == FALSE)
	{
		return HRESULT_FROM_WIN32(::GetLastError());
	}
	return S_OK;
}

static HRESULT
WriteWideAsUtf8(HANDLE file, std::wstring_view text, const EventSpoolFileOps& ops) noexcept
{
	try
	{
		const std::string utf8 = winrt::to_string(text);
		return WriteBytesAll(file, utf8, ops);
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

// Reads an open spool handle from offset 0 one '\n'-terminated UTF-8 line at a time in O(1) memory.
// Rejects trailing bytes without '\n' as truncated/corrupt. Caller owns synchronization on the handle.
static HRESULT
ForEachSpoolLineFromHandle(HANDLE file, const std::function<HRESULT(const std::string&)>& callback) noexcept
{
	if (file == nullptr || file == INVALID_HANDLE_VALUE)
	{
		return E_HANDLE;
	}

	try
	{
		LARGE_INTEGER zero{};
		if (::SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) == FALSE)
		{
			return HRESULT_FROM_WIN32(::GetLastError());
		}

		const auto restoreEnd = wil::scope_exit(
		    [file]() noexcept
		    {
			    LARGE_INTEGER endZero{};
			    (void)::SetFilePointerEx(file, endZero, nullptr, FILE_END);
		    });

		std::vector<char> chunk(c_spoolReadChunkBytes);
		std::string pending;
		for (;;)
		{
			DWORD bytesRead = 0;
			if (::ReadFile(file, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr) == FALSE)
			{
				return HRESULT_FROM_WIN32(::GetLastError());
			}
			if (bytesRead == 0)
			{
				break;
			}

			size_t pos = 0;
			while (pos < bytesRead)
			{
				const char* nl = static_cast<const char*>(std::memchr(chunk.data() + pos, '\n', bytesRead - pos));
				if (nl == nullptr)
				{
					const size_t rem = bytesRead - pos;
					if (pending.size() + rem > c_maxSpoolLineBytes)
					{
						return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
					}
					pending.append(chunk.data() + pos, rem);
					break;
				}

				const size_t pieceLen = static_cast<size_t>(nl - (chunk.data() + pos));
				if (pending.size() + pieceLen > c_maxSpoolLineBytes)
				{
					return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				}
				pending.append(chunk.data() + pos, pieceLen);
				// Reject embedded '\r' or empty line.
				if (pending.empty() || pending.find('\r') != std::string::npos)
				{
					return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				}

				const HRESULT cbHr = callback(pending);
				if (FAILED(cbHr))
				{
					return cbHr;
				}
				pending.clear();
				pos += pieceLen + 1;
			}
		}

		if (!pending.empty())
		{
			// Truncated final line without terminating '\n'.
			return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
		}
		return S_OK;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

static bool
DiagnosticLowersStatus(const JsonObject& diag)
{
	if (!diag.HasKey(L"severity"))
	{
		return false;
	}
	const auto severity = diag.GetNamedString(L"severity");
	return severity == L"warning" || severity == L"error";
}

static bool
EventHasWarningOrErrorDiagnostic(const JsonObject& eventObj)
{
	if (!eventObj.HasKey(L"diagnostics"))
	{
		return false;
	}
	const auto arr = eventObj.GetNamedArray(L"diagnostics");
	for (uint32_t i = 0; i < arr.Size(); ++i)
	{
		if (DiagnosticLowersStatus(arr.GetAt(i).GetObject()))
		{
			return true;
		}
	}
	return false;
}

static std::vector<JsonCommand>
ParseEventCaptureCommands(const std::vector<PCWSTR>& arguments, bool& verbose)
{
	ValidateEventJsonLinesArguments(arguments);
	verbose = false;
	std::vector<JsonCommand> requested;
	for (const auto* arg : arguments)
	{
		if (_wcsicmp(arg, L"-verbose") == 0)
		{
			verbose = true;
		}
		else if (_wcsicmp(arg, L"-wfp-events") == 0)
		{
			if (std::ranges::find(requested, JsonCommand::WfpEvents) == requested.end())
			{
				requested.push_back(JsonCommand::WfpEvents);
			}
		}
		else if (_wcsicmp(arg, L"-tcpip-events") == 0)
		{
			if (std::ranges::find(requested, JsonCommand::TcpipEvents) == requested.end())
			{
				requested.push_back(JsonCommand::TcpipEvents);
			}
		}
	}
	return requested;
}
} // namespace EventJsonDetail

std::wstring
SerializeWfpEventJsonString(
    const WfpEventRecord& record, uint64_t sequence, std::wstring_view contextCollectedAt, bool compact)
{
	const auto obj = EventJsonDetail::BuildWfpEventJson(record, sequence, contextCollectedAt);
	return compact ? SerializeCompactJson(obj) : PrettifyJson(obj);
}

std::wstring
SerializeTcpipEventJsonString(const TcpipEventRecord& record, uint64_t sequence, bool compact)
{
	const auto obj = EventJsonDetail::BuildTcpipEventJson(record, sequence);
	return compact ? SerializeCompactJson(obj) : PrettifyJson(obj);
}

void
EventJsonLinesWriter::Open(PCWSTR path, EventSpoolFileOps ops)
{
	THROW_HR_IF_NULL(E_INVALIDARG, path);
	wil::unique_hfile file{
	    ::CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF_MSG(!file, "Could not open JSONL output file: %ls", path);
	AttachHandle(std::move(file), std::move(ops));
}

void
EventJsonLinesWriter::AttachHandle(wil::unique_hfile file, EventSpoolFileOps ops)
{
	std::scoped_lock lock{m_mutex};
	m_abandoned.store(false, std::memory_order_release);
	m_file = std::move(file);
	m_ops = std::move(ops);
	m_nextSequence = 1;
	m_linesWritten = 0;
	m_wfpEventsWritten = 0;
	m_tcpipEventsWritten = 0;
	m_diagnosticsWritten = 0;
	m_hadStatusLoweringDiagnostic = false;
	m_captureFinishedWritten = false;
}

bool
EventJsonLinesWriter::IsOpen() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return false;
	}
	std::scoped_lock lock{m_mutex};
	return !m_abandoned.load(std::memory_order_acquire) && static_cast<bool>(m_file);
}

bool
EventJsonLinesWriter::HasCaptureFinished() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return false;
	}
	std::scoped_lock lock{m_mutex};
	return !m_abandoned.load(std::memory_order_acquire) && m_captureFinishedWritten;
}

uint64_t
EventJsonLinesWriter::LinesWritten() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return 0;
	}
	std::scoped_lock lock{m_mutex};
	return m_linesWritten;
}

uint64_t
EventJsonLinesWriter::NextSequence() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return 0;
	}
	std::scoped_lock lock{m_mutex};
	return m_nextSequence;
}

uint64_t
EventJsonLinesWriter::EventsWritten(JsonCommand command) const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return 0;
	}
	std::scoped_lock lock{m_mutex};
	return command == JsonCommand::WfpEvents ? m_wfpEventsWritten : m_tcpipEventsWritten;
}

uint64_t
EventJsonLinesWriter::DiagnosticsWritten() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return 0;
	}
	std::scoped_lock lock{m_mutex};
	return m_diagnosticsWritten;
}

bool
EventJsonLinesWriter::HadStatusLoweringDiagnostic() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return false;
	}
	std::scoped_lock lock{m_mutex};
	return m_hadStatusLoweringDiagnostic;
}

HRESULT
EventJsonLinesWriter::WriteCompactLineUtf8Locked(std::string_view utf8Line) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}
	if (!m_file)
	{
		return E_HANDLE;
	}
	if (utf8Line.find('\n') != std::string_view::npos || utf8Line.find('\r') != std::string_view::npos)
	{
		return E_UNEXPECTED;
	}

	try
	{
		std::string lineWithNl;
		lineWithNl.reserve(utf8Line.size() + 1);
		lineWithNl.append(utf8Line);
		lineWithNl.push_back('\n');

		HRESULT hr = EventJsonDetail::WriteBytesAll(m_file.get(), lineWithNl, m_ops);
		if (FAILED(hr))
		{
			return hr;
		}
		hr = EventJsonDetail::FlushHandle(m_file.get(), m_ops);
		if (FAILED(hr))
		{
			return hr;
		}
		++m_linesWritten;
		return S_OK;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteCaptureStarted(
    std::wstring_view runId,
    const std::vector<JsonCommand>& requestedCommands,
    bool verbose,
    std::wstring_view contextCollectedAt) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"capture_started"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"tool", String(L"FwDiagnose"));
		line.SetNamedValue(L"runId", String(runId));
		line.SetNamedValue(
		    L"requestedCommands",
		    ToJsonArray(
		        requestedCommands,
		        [](JsonCommand cmd)
		        {
			        return String(Traits(cmd).name);
		        }));
		line.SetNamedValue(L"verbose", JsonValue::CreateBooleanValue(verbose));
		line.SetNamedValue(L"contextCollectedAt", JsonNullIfEmpty(contextCollectedAt));

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		return WriteCompactLineUtf8Locked(utf8);
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteWfpEvent(const WfpEventRecord& record, std::wstring_view contextCollectedAt) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"event"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(L"wfp_events"));
		const auto eventObj = EventJsonDetail::BuildWfpEventJson(record, seq, contextCollectedAt);
		line.SetNamedValue(L"event", eventObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_wfpEventsWritten;
			if (EventJsonDetail::EventHasWarningOrErrorDiagnostic(eventObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteTcpipEvent(const TcpipEventRecord& record) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"event"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(L"tcpip_events"));
		const auto eventObj = EventJsonDetail::BuildTcpipEventJson(record, seq);
		line.SetNamedValue(L"event", eventObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_tcpipEventsWritten;
			if (EventJsonDetail::EventHasWarningOrErrorDiagnostic(eventObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteEventDiagnostic(std::wstring_view source, const EventDiagnostic& diagnostic) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		const std::wstring_view normalizedSource =
		    (source == L"wfp_events" || source == L"tcpip_events" || source == L"capture") ? source : L"capture";
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"diagnostic"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(normalizedSource));
		const auto diagObj = EventJsonDetail::ConvertEventDiagnostic(normalizedSource, diagnostic).ToJson();
		line.SetNamedValue(L"diagnostic", diagObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_diagnosticsWritten;
			if (EventJsonDetail::DiagnosticLowersStatus(diagObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteAdminAccessDeniedDiagnostic(
    std::wstring_view source, HRESULT error, PCWSTR operation, std::wstring_view message) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		const std::wstring_view normalizedSource =
		    (source == L"wfp_events" || source == L"tcpip_events" || source == L"capture") ? source : L"wfp_events";
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"diagnostic"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(normalizedSource));
		const auto diagObj =
		    EventJsonDetail::MakeFirewallAdminAccessDeniedDiagnostic(error, operation, message).ToJson();
		line.SetNamedValue(L"diagnostic", diagObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_diagnosticsWritten;
			if (EventJsonDetail::DiagnosticLowersStatus(diagObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteCaptureCallbackFailedDiagnostic(
    std::wstring_view source, HRESULT error, PCWSTR operation, std::wstring_view message) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		const std::wstring_view normalizedSource =
		    (source == L"wfp_events" || source == L"tcpip_events") ? source : L"wfp_events";
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"diagnostic"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(normalizedSource));
		const auto diagObj = EventJsonDetail::MakeEventCaptureCallbackFailedDiagnostic(
		                         normalizedSource,
		                         operation,
		                         error,
		                         std::wstring(message))
		                         .ToJson();
		line.SetNamedValue(L"diagnostic", diagObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_diagnosticsWritten;
			if (EventJsonDetail::DiagnosticLowersStatus(diagObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteEventWriterFailedDiagnostic(
    HRESULT error, PCWSTR operation, std::wstring_view message) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"diagnostic"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(Timestamp()));
		line.SetNamedValue(L"source", String(L"capture"));
		const auto diagObj =
		    EventJsonDetail::MakeEventWriterFailedDiagnostic(operation, error, std::wstring(message)).ToJson();
		line.SetNamedValue(L"diagnostic", diagObj);

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			++m_diagnosticsWritten;
			if (EventJsonDetail::DiagnosticLowersStatus(diagObj))
			{
				m_hadStatusLoweringDiagnostic = true;
			}
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::WriteCaptureFinished(const EventCaptureFinishedSummary& summary) noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	try
	{
		std::scoped_lock lock{m_mutex};
		if (m_abandoned.load(std::memory_order_acquire))
		{
			return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
		}
		if (!m_file)
		{
			return E_HANDLE;
		}

		const uint64_t seq = m_nextSequence++;
		JsonObject line;
		line.SetNamedValue(L"schemaVersion", String(L"1.0"));
		line.SetNamedValue(L"recordType", String(L"capture_finished"));
		line.SetNamedValue(L"sequence", JsonCount(seq));
		line.SetNamedValue(L"timestamp", String(summary.finishedAt.empty() ? Timestamp() : summary.finishedAt));
		line.SetNamedValue(L"status", String(EventJsonDetail::CaptureStatusToJson(summary.status)));
		line.SetNamedValue(L"stopReason", String(EventJsonDetail::StopReasonToJson(summary.stopReason)));
		line.SetNamedValue(L"exitCode", JsonValue::CreateNumberValue(summary.exitCode));
		line.SetNamedValue(L"eventCount", JsonCount(summary.eventCount));
		line.SetNamedValue(L"droppedCount", JsonCount(summary.droppedCount));
		line.SetNamedValue(L"etwLostCount", JsonCount(summary.etwLostCount));
		line.SetNamedValue(L"diagnosticCount", JsonCount(summary.diagnosticCount));
		line.SetNamedValue(L"abandonedOnCloseCount", JsonCount(summary.abandonedOnCloseCount));

		const std::string utf8 = winrt::to_string(SerializeCompactJson(line));
		const HRESULT hr = WriteCompactLineUtf8Locked(utf8);
		if (SUCCEEDED(hr))
		{
			m_captureFinishedWritten = true;
		}
		return hr;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

HRESULT
EventJsonLinesWriter::ForEachLineFromStart(const std::function<HRESULT(const std::string&)>& callback) const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	std::scoped_lock lock{m_mutex};
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}
	if (!m_file)
	{
		return E_HANDLE;
	}
	return EventJsonDetail::ForEachSpoolLineFromHandle(m_file.get(), callback);
}

HRESULT
EventJsonLinesWriter::Flush() const noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	std::scoped_lock lock{m_mutex};
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}
	if (!m_file)
	{
		return S_OK;
	}
	return EventJsonDetail::FlushHandle(m_file.get(), m_ops);
}

void
EventJsonLinesWriter::Close() noexcept
{
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return;
	}

	std::scoped_lock lock{m_mutex};
	if (m_abandoned.load(std::memory_order_acquire))
	{
		return;
	}
	m_file.reset();
}

EventJsonSpoolSession::~EventJsonSpoolSession() noexcept
{
	if (!m_assembled && !m_writerAbandoned && m_writer && m_writer->IsOpen())
	{
		AbortPreserveSpool();
	}
}

void
EventJsonSpoolSession::Open(
    PCWSTR targetPath,
    const std::vector<PCWSTR>& arguments,
    std::wstring_view contextCollectedAt,
    EventSpoolFileOps ops)
{
	THROW_HR_IF_NULL(E_INVALIDARG, targetPath);
	THROW_HR_IF_MSG(E_INVALIDARG, targetPath[0] == L'\0', "-json requires a non-empty output path.");

	bool verbose = false;
	auto requested = EventJsonDetail::ParseEventCaptureCommands(arguments, verbose);

	GUID id{};
	THROW_IF_FAILED(CoCreateGuid(&id));
	const std::wstring runId = EventJsonDetail::FormatGuidBracedUpper(id);
	const std::wstring runIdToken = EventJsonDetail::FormatGuidTokenHex(id);

	// Step 1: Non-truncating target writability preflight (never truncates or alters existing targetPath).
	const DWORD attrs = ::GetFileAttributesW(targetPath);
	if (attrs != INVALID_FILE_ATTRIBUTES)
	{
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
		    (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0,
		    "JSON output path is a directory: %ls",
		    targetPath);
		THROW_HR_IF_MSG(
		    HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
		    (attrs & FILE_ATTRIBUTE_READONLY) != 0,
		    "JSON output file is read-only: %ls",
		    targetPath);
		wil::unique_hfile probe{::CreateFileW(
		    targetPath,
		    GENERIC_WRITE,
		    FILE_SHARE_READ | FILE_SHARE_WRITE,
		    nullptr,
		    OPEN_EXISTING,
		    FILE_ATTRIBUTE_NORMAL,
		    nullptr)};
		THROW_LAST_ERROR_IF_MSG(!probe, "JSON output file is not writable: %ls", targetPath);
	}
	else
	{
		const DWORD attrErr = ::GetLastError();
		THROW_WIN32_IF_MSG(attrErr, attrErr != ERROR_FILE_NOT_FOUND, "Cannot access JSON output path: %ls", targetPath);

		// Target does not exist yet: verify parent directory exists and is writable without creating targetPath.
		// FILE_FLAG_DELETE_ON_CLOSE ensures even an abrupt crash leaves no stray probe file behind.
		const std::wstring probePath = std::wstring(targetPath) + L"." + runIdToken + L".probe.tmp";
		wil::unique_hfile probe{::CreateFileW(
		    probePath.c_str(),
		    GENERIC_WRITE,
		    0,
		    nullptr,
		    CREATE_NEW,
		    FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
		    nullptr)};
		THROW_LAST_ERROR_IF_MSG(!probe, "Cannot create output in target directory for: %ls", targetPath);
		probe.reset();
	}

	// Step 2: Atomic CREATE_NEW spool file opened GENERIC_READ | GENERIC_WRITE with FILE_SHARE_READ so assembly
	// streams Pass 1 and Pass 2 directly from the same open handle without a close-and-reopen TOCTOU window.
	const std::wstring spoolPath = std::wstring(targetPath) + L".spool.jsonl";
	wil::unique_hfile spoolFile{::CreateFileW(
	    spoolPath.c_str(),
	    GENERIC_READ | GENERIC_WRITE,
	    FILE_SHARE_READ,
	    nullptr,
	    CREATE_NEW,
	    FILE_ATTRIBUTE_NORMAL,
	    nullptr)};
	if (!spoolFile)
	{
		const DWORD err = ::GetLastError();
		if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS)
		{
			std::printf(
			    "Refusing to overwrite existing event spool file: %ls\n"
			    "Move or delete the existing spool file before running again.\n",
			    spoolPath.c_str());
		}
		THROW_WIN32_MSG(err, "Could not create event spool file: %ls", spoolPath.c_str());
	}

	auto writer = std::make_shared<EventJsonLinesWriter>();
	const std::wstring startedAt = Timestamp();
	writer->AttachHandle(std::move(spoolFile), ops);
	const HRESULT startedHr = writer->WriteCaptureStarted(runId, requested, verbose, contextCollectedAt);
	if (FAILED(startedHr))
	{
		writer->Close();
		::DeleteFileW(spoolPath.c_str());
		THROW_HR_MSG(startedHr, "Failed to write capture_started header to spool file: %ls", spoolPath.c_str());
	}

	m_writer = std::move(writer);
	m_ops = std::move(ops);
	m_targetPath = targetPath;
	m_spoolPath = spoolPath;
	m_runId = runId;
	m_runIdToken = runIdToken;
	m_startedAt = startedAt;
	m_contextCollectedAt = contextCollectedAt;
	m_requestedCommands = std::move(requested);
	m_verbose = verbose;
	m_wfpStartupFailed = false;
	m_tcpipStartupFailed = false;
	m_assembled = false;
	m_writerAbandoned = false;
	m_spoolNoticePrinted = false;
}

void
EventJsonSpoolSession::SetContextCollectedAt(std::wstring_view contextCollectedAt)
{
	m_contextCollectedAt = contextCollectedAt;
}

HRESULT
EventJsonSpoolSession::RecordSourceStartupFailure(
    JsonCommand command, bool isAdminAccessDenied, HRESULT error, PCWSTR operation, std::wstring_view message) noexcept
{
	if (command == JsonCommand::WfpEvents)
	{
		m_wfpStartupFailed = true;
	}
	else if (command == JsonCommand::TcpipEvents)
	{
		m_tcpipStartupFailed = true;
	}

	if (m_writerAbandoned)
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}

	const std::wstring_view source = Traits(command).name;
	if (!m_writer || !m_writer->IsOpen())
	{
		return S_OK;
	}

	if (isAdminAccessDenied)
	{
		return m_writer->WriteAdminAccessDeniedDiagnostic(source, error, operation, message);
	}
	return m_writer->WriteCaptureCallbackFailedDiagnostic(source, error, operation, message);
}

void
EventJsonSpoolSession::PrintSpoolPreservedMessage() const noexcept
{
	if (!m_spoolPath.empty())
	{
		std::printf(
		    "[FwDiagnose] Final JSON report was not written; raw JSONL event spool preserved at: %ls\n",
		    m_spoolPath.c_str());
	}
}

void
EventJsonSpoolSession::AbortPreserveSpool() noexcept
{
	if (!m_writerAbandoned && m_writer)
	{
		(void)m_writer->Flush();
		m_writer->Close();
	}
	if (!m_spoolNoticePrinted)
	{
		PrintSpoolPreservedMessage();
		m_spoolNoticePrinted = true;
	}
}

void
EventJsonSpoolSession::AbandonDetachedWriterPreserveSpool() noexcept
{
	m_writerAbandoned = true;
	if (m_writer)
	{
		m_writer->AbandonNoClose();
	}
	if (!m_spoolNoticePrinted)
	{
		PrintSpoolPreservedMessage();
		m_spoolNoticePrinted = true;
	}
}

HRESULT
EventJsonSpoolSession::AssembleFinalReport(const EventCaptureFinishedSummary& summary, bool urgentClose) noexcept
{
	if (m_writerAbandoned)
	{
		return HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
	}
	if (m_spoolPath.empty() || m_targetPath.empty())
	{
		return E_UNEXPECTED;
	}

	const auto preserveOnFailure = wil::scope_exit(
	    [this]() noexcept
	    {
		    if (!m_assembled && !m_writerAbandoned)
		    {
			    AbortPreserveSpool();
		    }
	    });

	EventCaptureFinishedSummary finalSummary = summary;
	if (finalSummary.startedAt.empty())
	{
		finalSummary.startedAt = m_startedAt;
	}
	if (finalSummary.finishedAt.empty())
	{
		finalSummary.finishedAt = Timestamp();
	}
	if (finalSummary.contextCollectedAt.empty())
	{
		finalSummary.contextCollectedAt = m_contextCollectedAt;
	}

	if (urgentClose)
	{
		if (m_writer && m_writer->IsOpen())
		{
			if (!m_writer->HasCaptureFinished())
			{
				(void)m_writer->WriteCaptureFinished(finalSummary);
			}
			(void)m_writer->Flush();
			m_writer->Close();
		}
		return HRESULT_FROM_WIN32(ERROR_CANCELLED);
	}

	if (!m_writer || !m_writer->IsOpen())
	{
		return E_HANDLE;
	}

	if (!m_writer->HasCaptureFinished())
	{
		const HRESULT finHr = m_writer->WriteCaptureFinished(finalSummary);
		if (FAILED(finHr))
		{
			return finHr;
		}
	}
	const HRESULT flushSpoolHr = m_writer->Flush();
	if (FAILED(flushSpoolHr))
	{
		return flushSpoolHr;
	}

	try
	{
		// Pass 1 (O(1) memory per line): stream directly from the open spool handle (no close/reopen by path).
		uint64_t pass1TotalLines = 0;
		uint64_t wfpEventCount = 0;
		uint64_t tcpipEventCount = 0;
		bool wfpHadWarningOrError = false;
		bool tcpipHadWarningOrError = false;
		bool sawCaptureStarted = false;
		bool sawCaptureFinished = false;
		std::vector<JsonObject> wfpDiagnostics;
		std::vector<JsonObject> tcpipDiagnostics;
		std::vector<JsonObject> runDiagnostics;

		const HRESULT scanHr = m_writer->ForEachLineFromStart(
		    [&](const std::string& utf8Line) -> HRESULT
		    {
			    ++pass1TotalLines;
			    const auto wideLine = winrt::to_hstring(utf8Line);
			    JsonObject obj{nullptr};
			    if (!JsonObject::TryParse(wideLine, obj) || !obj || !obj.HasKey(L"recordType"))
			    {
				    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
			    }
			    const auto recordType = obj.GetNamedString(L"recordType");
			    if (recordType == L"capture_started")
			    {
				    sawCaptureStarted = true;
			    }
			    else if (recordType == L"capture_finished")
			    {
				    sawCaptureFinished = true;
			    }
			    else if (recordType == L"event")
			    {
				    if (!obj.HasKey(L"source") || !obj.HasKey(L"event"))
				    {
					    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				    }
				    const auto source = obj.GetNamedString(L"source");
				    const auto eventObj = obj.GetNamedObject(L"event");
				    const bool hasDiag = EventJsonDetail::EventHasWarningOrErrorDiagnostic(eventObj);
				    if (source == L"wfp_events")
				    {
					    ++wfpEventCount;
					    wfpHadWarningOrError = wfpHadWarningOrError || hasDiag;
				    }
				    else if (source == L"tcpip_events")
				    {
					    ++tcpipEventCount;
					    tcpipHadWarningOrError = tcpipHadWarningOrError || hasDiag;
				    }
				    else
				    {
					    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				    }
			    }
			    else if (recordType == L"diagnostic")
			    {
				    if (!obj.HasKey(L"source") || !obj.HasKey(L"diagnostic"))
				    {
					    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				    }
				    const auto source = obj.GetNamedString(L"source");
				    const auto diagObj = obj.GetNamedObject(L"diagnostic");
				    const bool lowers = EventJsonDetail::DiagnosticLowersStatus(diagObj);
				    if (source == L"wfp_events")
				    {
					    wfpDiagnostics.push_back(diagObj);
					    wfpHadWarningOrError = wfpHadWarningOrError || lowers;
				    }
				    else if (source == L"tcpip_events")
				    {
					    tcpipDiagnostics.push_back(diagObj);
					    tcpipHadWarningOrError = tcpipHadWarningOrError || lowers;
				    }
				    else if (source == L"capture")
				    {
					    runDiagnostics.push_back(diagObj);
				    }
				    else
				    {
					    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				    }
			    }
			    else
			    {
				    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
			    }
			    return S_OK;
		    });
		if (FAILED(scanHr) || !sawCaptureStarted || !sawCaptureFinished)
		{
			return FAILED(scanHr) ? scanHr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
		}

		// Compute per-command status and run status.
		const auto computeCommandStatus = [&](JsonCommand cmd) -> JsonStatus
		{
			if (const bool startupFailed = (cmd == JsonCommand::WfpEvents) ? m_wfpStartupFailed : m_tcpipStartupFailed)
			{
				return JsonStatus::Failed;
			}
			const bool hasLoss = finalSummary.droppedCount > 0 || finalSummary.abandonedOnCloseCount > 0 ||
			                     (cmd == JsonCommand::TcpipEvents && finalSummary.etwLostCount > 0);
			const bool hasDiag = (cmd == JsonCommand::WfpEvents) ? wfpHadWarningOrError : tcpipHadWarningOrError;
			if (hasLoss || hasDiag || finalSummary.stopReason == EventStopReason::Error)
			{
				return JsonStatus::Partial;
			}
			return JsonStatus::Completed;
		};

		bool allCompleted = runDiagnostics.empty() && finalSummary.exitCode == 0;
		bool anyCollected = false;
		for (const auto cmd : m_requestedCommands)
		{
			const JsonStatus cmdStatus = computeCommandStatus(cmd);
			allCompleted = allCompleted && cmdStatus == JsonStatus::Completed;
			anyCollected = anyCollected || IsCollected(cmdStatus);
		}
		const JsonStatus runStatus =
		    allCompleted ? JsonStatus::Completed : (anyCollected ? JsonStatus::Partial : JsonStatus::Failed);

		// Pass 2 (O(1) memory per line): stream pretty-printed report into <targetPath>.<runIdToken>.tmp
		// from the same open spool handle and verify Pass-1/Pass-2 counts before committing.
		const std::wstring tmpPath = m_targetPath + L"." + m_runIdToken + L".tmp";
		wil::unique_hfile tmpFile{
		    ::CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
		if (!tmpFile)
		{
			return HRESULT_FROM_WIN32(::GetLastError());
		}

		bool tmpRenamed = false;
		const auto cleanupTmp = wil::scope_exit(
		    [&]() noexcept
		    {
			    tmpFile.reset();
			    if (!tmpRenamed)
			    {
				    ::DeleteFileW(tmpPath.c_str());
			    }
		    });

		JsonObject runObj;
		runObj.SetNamedValue(L"exitCode", JsonValue::CreateNumberValue(finalSummary.exitCode));
		runObj.SetNamedValue(L"startedAt", String(finalSummary.startedAt));
		runObj.SetNamedValue(L"finishedAt", String(finalSummary.finishedAt));
		runObj.SetNamedValue(L"id", String(m_runId));
		runObj.SetNamedValue(
		    L"requestedCommands",
		    ToJsonArray(
		        m_requestedCommands,
		        [](JsonCommand cmd)
		        {
			        return String(Traits(cmd).name);
		        }));
		SetJsonStatus(runObj, runStatus);
		runObj.SetNamedValue(L"verbose", JsonValue::CreateBooleanValue(m_verbose));

		std::wstring header = L"{\n";
		header += L"  \"schemaVersion\": \"1.0\",\n";
		header += L"  \"run\": " + PrettifyJson(runObj, 1) + L",\n";
		header += L"  \"tool\": \"FwDiagnose\",\n";
		header += L"  \"results\": [\n";
		HRESULT writeHr = EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), header, m_ops);
		if (FAILED(writeHr))
		{
			return writeHr;
		}

		for (size_t cmdIndex = 0; cmdIndex < m_requestedCommands.size(); ++cmdIndex)
		{
			const JsonCommand cmd = m_requestedCommands[cmdIndex];
			const std::wstring_view cmdName = Traits(cmd).name;
			const JsonStatus cmdStatus = computeCommandStatus(cmd);
			const auto& cmdDiags = (cmd == JsonCommand::WfpEvents) ? wfpDiagnostics : tcpipDiagnostics;
			const uint64_t cmdEventCount = (cmd == JsonCommand::WfpEvents) ? wfpEventCount : tcpipEventCount;
			const uint64_t cmdEtwLost = (cmd == JsonCommand::TcpipEvents) ? finalSummary.etwLostCount : 0;

			JsonArray diagArr;
			for (const auto& d : cmdDiags)
			{
				diagArr.Append(d);
			}

			JsonObject captureObj;
			captureObj.SetNamedValue(L"startedAt", String(finalSummary.startedAt));
			captureObj.SetNamedValue(L"finishedAt", String(finalSummary.finishedAt));
			captureObj.SetNamedValue(L"stopReason", String(EventJsonDetail::StopReasonToJson(finalSummary.stopReason)));
			captureObj.SetNamedValue(L"eventCount", JsonCount(cmdEventCount));
			captureObj.SetNamedValue(L"droppedCount", JsonCount(finalSummary.droppedCount));
			captureObj.SetNamedValue(L"etwLostCount", JsonCount(cmdEtwLost));
			captureObj.SetNamedValue(L"diagnosticCount", JsonCount(cmdDiags.size()));
			captureObj.SetNamedValue(L"abandonedOnCloseCount", JsonCount(finalSummary.abandonedOnCloseCount));
			captureObj.SetNamedValue(L"contextCollectedAt", JsonNullIfEmpty(finalSummary.contextCollectedAt));

			std::wstring resultPrefix = L"    {\n";
			resultPrefix += L"      \"command\": " + std::wstring(String(cmdName).Stringify()) + L",\n";
			resultPrefix += L"      \"status\": " + std::wstring(ToJson(cmdStatus).Stringify()) + L",\n";
			resultPrefix += L"      \"diagnostics\": " + PrettifyJson(diagArr, 3) + L",\n";
			resultPrefix += L"      \"data\": {\n";
			resultPrefix += L"        \"capture\": " + PrettifyJson(captureObj, 4) + L",\n";
			resultPrefix += cmdEventCount == 0 ? L"        \"events\": []\n" : L"        \"events\": [\n";

			writeHr = EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), resultPrefix, m_ops);
			if (FAILED(writeHr))
			{
				return writeHr;
			}

			if (cmdEventCount > 0)
			{
				uint64_t emitted = 0;
				uint64_t pass2TotalLines = 0;
				uint64_t pass2WfpEvents = 0;
				uint64_t pass2TcpipEvents = 0;
				uint64_t pass2WfpDiags = 0;
				uint64_t pass2TcpipDiags = 0;
				uint64_t pass2RunDiags = 0;

				const HRESULT streamHr = m_writer->ForEachLineFromStart(
				    [&](const std::string& utf8Line) -> HRESULT
				    {
					    ++pass2TotalLines;
					    const auto wideLine = winrt::to_hstring(utf8Line);
					    JsonObject obj{nullptr};
					    if (!JsonObject::TryParse(wideLine, obj) || !obj || !obj.HasKey(L"recordType"))
					    {
						    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
					    }
					    const auto recordType = obj.GetNamedString(L"recordType");
					    if (recordType == L"diagnostic")
					    {
						    if (!obj.HasKey(L"source"))
						    {
							    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
						    }
						    const auto source = obj.GetNamedString(L"source");
						    if (source == L"wfp_events")
						    {
							    ++pass2WfpDiags;
						    }
						    else if (source == L"tcpip_events")
						    {
							    ++pass2TcpipDiags;
						    }
						    else if (source == L"capture")
						    {
							    ++pass2RunDiags;
						    }
						    else
						    {
							    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
						    }
						    return S_OK;
					    }
					    if (recordType != L"event")
					    {
						    return S_OK;
					    }
					    if (!obj.HasKey(L"source") || !obj.HasKey(L"event"))
					    {
						    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
					    }
					    const auto source = obj.GetNamedString(L"source");
					    if (source == L"wfp_events")
					    {
						    ++pass2WfpEvents;
					    }
					    else if (source == L"tcpip_events")
					    {
						    ++pass2TcpipEvents;
					    }
					    else
					    {
						    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
					    }
					    if (source != cmdName)
					    {
						    return S_OK;
					    }
					    ++emitted;
					    if (emitted > cmdEventCount)
					    {
						    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
					    }
					    const auto eventObj = obj.GetNamedObject(L"event");
					    std::wstring piece = L"          " + PrettifyJson(eventObj, 5);
					    piece += (emitted < cmdEventCount) ? L",\n" : L"\n";
					    return EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), piece, m_ops);
				    });
				if (FAILED(streamHr))
				{
					return streamHr;
				}
				if (emitted != cmdEventCount || pass2TotalLines != pass1TotalLines || pass2WfpEvents != wfpEventCount ||
				    pass2TcpipEvents != tcpipEventCount || pass2WfpDiags != wfpDiagnostics.size() ||
				    pass2TcpipDiags != tcpipDiagnostics.size() || pass2RunDiags != runDiagnostics.size())
				{
					return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
				}
				writeHr = EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), L"        ]\n", m_ops);
				if (FAILED(writeHr))
				{
					return writeHr;
				}
			}

			std::wstring resultSuffix = L"      }\n";
			resultSuffix += (cmdIndex + 1 < m_requestedCommands.size()) ? L"    },\n" : L"    }\n";
			writeHr = EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), resultSuffix, m_ops);
			if (FAILED(writeHr))
			{
				return writeHr;
			}
		}

		JsonArray runDiagArr;
		for (const auto& d : runDiagnostics)
		{
			runDiagArr.Append(d);
		}
		std::wstring footer = L"  ],\n";
		footer += L"  \"diagnostics\": " + PrettifyJson(runDiagArr, 1) + L"\n";
		footer += L"}\n";
		writeHr = EventJsonDetail::WriteWideAsUtf8(tmpFile.get(), footer, m_ops);
		if (FAILED(writeHr))
		{
			return writeHr;
		}

		const HRESULT flushHr = EventJsonDetail::FlushHandle(tmpFile.get(), m_ops);
		if (FAILED(flushHr))
		{
			return flushHr;
		}
		tmpFile.reset();

		const HRESULT moveHr = EventJsonDetail::MoveFileWithOps(
		    tmpPath.c_str(),
		    m_targetPath.c_str(),
		    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
		    m_ops);
		if (FAILED(moveHr))
		{
			return moveHr;
		}
		tmpRenamed = true;

		// Close spool handle only after targetPath has been atomically replaced, then delete the spool file.
		m_writer->Close();
		if (::DeleteFileW(m_spoolPath.c_str()) == FALSE)
		{
			const DWORD deleteErr = ::GetLastError();
			if (deleteErr != ERROR_FILE_NOT_FOUND)
			{
				std::fprintf(
				    stderr,
				    "[FwDiagnose] Warning: final JSON report was written, but stale spool file could not be deleted "
				    "(0x%08X): %ls\n",
				    static_cast<uint32_t>(HRESULT_FROM_WIN32(deleteErr)),
				    m_spoolPath.c_str());
			}
		}
		m_assembled = true;
		return S_OK;
	}
	catch (...)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}
