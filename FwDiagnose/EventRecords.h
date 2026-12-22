// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <windows.h>
#include <fwpmtypes.h>

inline constexpr uint8_t c_etwClockTypeQpc = 1;
inline constexpr uint8_t c_etwClockTypeSystemTime = 2;

enum class EventStopReason : uint8_t
{
	None,
	CtrlC,
	CtrlBreak,
	CtrlClose,
	Logoff,
	Shutdown,
	Error
};

enum class EventDiagnosticCode : uint8_t
{
	EventsDropped,
	EtwEventsLost,
	CaptureCallbackError,
	WriterFailed
};

struct EventDiagnostic
{
	EventDiagnosticCode code{EventDiagnosticCode::CaptureCallbackError};
	std::wstring message;
	HRESULT error{S_OK};
	uint64_t count{0};
	std::optional<uint64_t> firstDroppedSequenceGap;
};

struct InterfaceAnnotation
{
	enum class Kind : uint8_t
	{
		L2,
		L3,
		NotLocal
	};

	Kind kind{Kind::NotLocal};
	bool isIpv6{false};
	uint64_t luid{0};
	ULONG index{0};
	GUID guid{};
	ULONG ifType{0};
	ULONG tunnelType{0};
	std::wstring alias;
	std::wstring description;
	std::string ifTypeName;
	std::string tunnelTypeName;
};

struct EtwClockReference
{
	FILETIME utcFileTime{};
	int64_t qpcCounter{0};
	int64_t qpcFrequency{0};
};

inline EtwClockReference
CaptureEtwClockReference() noexcept
{
	EtwClockReference reference{};
	::GetSystemTimePreciseAsFileTime(&reference.utcFileTime);
	LARGE_INTEGER counter{};
	LARGE_INTEGER frequency{};
	if (::QueryPerformanceCounter(&counter) != FALSE)
	{
		reference.qpcCounter = counter.QuadPart;
	}
	if (::QueryPerformanceFrequency(&frequency) != FALSE)
	{
		reference.qpcFrequency = frequency.QuadPart;
	}
	return reference;
}

namespace detail
{
inline uint64_t
FileTimeToUInt64(const FILETIME& fileTime) noexcept
{
	return (static_cast<uint64_t>(fileTime.dwHighDateTime) << 32) | static_cast<uint64_t>(fileTime.dwLowDateTime);
}

inline FILETIME
UInt64ToFileTime(uint64_t value) noexcept
{
	FILETIME fileTime{};
	fileTime.dwLowDateTime = static_cast<DWORD>(value & 0xFFFFFFFFULL);
	fileTime.dwHighDateTime = static_cast<DWORD>(value >> 32);
	return fileTime;
}

// Computes floor((numerator * multiplier) / denominator) without 64-bit overflow for non-negative inputs.
inline uint64_t
MulDivUInt64(uint64_t numerator, uint64_t multiplier, uint64_t denominator) noexcept
{
	const uint64_t quotient = numerator / denominator;
	const uint64_t remainder = numerator % denominator;

	// remainder < denominator, multiplier <= 10,000,000 (24 bits).
	// Split remainder into high/low 32-bit parts so each intermediate product fits in uint64_t.
	const uint64_t remHigh = remainder >> 32;
	const uint64_t remLow = remainder & 0xFFFFFFFFULL;

	const uint64_t prodHigh = remHigh * multiplier;
	const uint64_t prodLow = remLow * multiplier;

	const uint64_t midCarry = prodLow >> 32;
	const uint64_t totalHigh = prodHigh + midCarry;
	const uint64_t totalLow32 = prodLow & 0xFFFFFFFFULL;

	// Divide 96-bit (totalHigh << 32 | totalLow32) by denominator using binary long division for exactness.
	uint64_t highQuot = totalHigh / denominator;
	uint64_t rem = totalHigh % denominator;
	uint64_t lowQuot = 0;
	for (int bit = 31; bit >= 0; --bit)
	{
		const uint64_t nextBit = (totalLow32 >> bit) & 1ULL;
		const bool overflow = (rem & (1ULL << 63)) != 0;
		rem = (rem << 1) | nextBit;
		if (overflow || rem >= denominator)
		{
			rem -= denominator;
			lowQuot |= (1ULL << bit);
		}
	}

	const uint64_t scaledRemainder = (highQuot << 32) | lowQuot;
	if (quotient > (std::numeric_limits<uint64_t>::max)() / multiplier)
	{
		return (std::numeric_limits<uint64_t>::max)();
	}
	const uint64_t whole = quotient * multiplier;
	if (whole > (std::numeric_limits<uint64_t>::max)() - scaledRemainder)
	{
		return (std::numeric_limits<uint64_t>::max)();
	}
	return whole + scaledRemainder;
}
} // namespace detail

inline FILETIME
ConvertEtwTimestampToFileTime(int64_t rawTimeStamp, uint8_t clockType, const EtwClockReference& reference) noexcept
{
	if (clockType == c_etwClockTypeSystemTime)
	{
		if (rawTimeStamp <= 0)
		{
			return FILETIME{};
		}
		return detail::UInt64ToFileTime(static_cast<uint64_t>(rawTimeStamp));
	}

	if (clockType == c_etwClockTypeQpc && reference.qpcFrequency > 0)
	{
		constexpr uint64_t c_ticksPerSecond100ns = 10'000'000ULL;
		const uint64_t baseTicks = detail::FileTimeToUInt64(reference.utcFileTime);
		const uint64_t frequency = static_cast<uint64_t>(reference.qpcFrequency);
		if (rawTimeStamp >= reference.qpcCounter)
		{
			const uint64_t deltaQpc = static_cast<uint64_t>(rawTimeStamp) - static_cast<uint64_t>(reference.qpcCounter);
			const uint64_t delta100ns = detail::MulDivUInt64(deltaQpc, c_ticksPerSecond100ns, frequency);
			if (baseTicks > (std::numeric_limits<uint64_t>::max)() - delta100ns)
			{
				return detail::UInt64ToFileTime((std::numeric_limits<uint64_t>::max)());
			}
			return detail::UInt64ToFileTime(baseTicks + delta100ns);
		}

		const uint64_t deltaQpc = static_cast<uint64_t>(reference.qpcCounter) - static_cast<uint64_t>(rawTimeStamp);
		const uint64_t delta100ns = detail::MulDivUInt64(deltaQpc, c_ticksPerSecond100ns, frequency);
		if (delta100ns >= baseTicks)
		{
			return FILETIME{};
		}
		return detail::UInt64ToFileTime(baseTicks - delta100ns);
	}

	return reference.utcFileTime;
}

struct WfpEventHeaderRecord
{
	UINT32 flags{0};
	FILETIME timeStamp{};
	FWP_IP_VERSION ipVersion{FWP_IP_VERSION_NONE};
	FWP_AF addressFamily{FWP_AF_INET};
	UINT8 ipProtocol{0};
	// Network-byte-order address bytes: first 4 bytes for IPv4 (converted from host-order localAddrV4/remoteAddrV4),
	// all 16 bytes for IPv6.
	std::array<UINT8, 16> localAddrBytes{};
	std::array<UINT8, 16> remoteAddrBytes{};
	// Also carries ICMP Type (localPort) and ICMP Code (remotePort) when ipProtocol is ICMP/ICMPv6.
	UINT16 localPort{0};
	UINT16 remotePort{0};
	UINT32 scopeId{0};

	bool hasAppId{false};
	std::vector<UINT8> appIdBlob;

	bool hasUserId{false};
	std::wstring userIdSid;
	bool userSidConvertFailed{false};
	HRESULT userSidConvertError{S_OK};
	std::optional<std::wstring> userName;
	std::optional<std::wstring> userDomain;
	HRESULT userLookupError{S_OK};
	bool userLookupFailedFirstCall{false};

	bool hasPackageSid{false};
	std::wstring packageSid;
	bool packageSidConvertFailed{false};
	HRESULT packageSidConvertError{S_OK};

	bool hasEnterpriseId{false};
	std::wstring enterpriseId;

	UINT64 policyFlags{0};

	bool hasEffectiveName{false};
	std::vector<UINT8> effectiveNameBlob;

	std::optional<InterfaceAnnotation> localInterface;
	// Populated only when local address is set and no structured FindInterfaceAnnotation callback is registered.
	std::optional<std::wstring> fallbackLocalInterfaceText;
};

struct WfpIkeMmFailureDetail
{
	UINT32 failureErrorCode{0};
	IPSEC_FAILURE_POINT failurePoint{IPSEC_FAILURE_NONE};
	UINT32 flags{0};
	IKEEXT_KEY_MODULE_TYPE keyingModuleType{IKEEXT_KEY_MODULE_IKE};
	IKEEXT_MM_SA_STATE mmState{IKEEXT_MM_SA_STATE_NONE};
	IKEEXT_SA_ROLE saRole{IKEEXT_SA_ROLE_INITIATOR};
	IKEEXT_AUTHENTICATION_METHOD_TYPE mmAuthMethod{IKEEXT_PRESHARED_KEY};
	std::array<UINT8, IKEEXT_CERT_HASH_LEN> endCertHash{};
	UINT64 mmId{0};
	UINT64 mmFilterId{0};
	std::optional<std::wstring> localPrincipalNameForAuth;
	std::optional<std::wstring> remotePrincipalNameForAuth;
	UINT32 numLocalPrincipalGroupSids{0};
	std::vector<std::optional<std::wstring>> localPrincipalGroupSids;
	UINT32 numRemotePrincipalGroupSids{0};
	std::vector<std::optional<std::wstring>> remotePrincipalGroupSids;
	std::optional<GUID> providerContextKey;
};

struct WfpIkeQmFailureDetail
{
	UINT32 failureErrorCode{0};
	IPSEC_FAILURE_POINT failurePoint{IPSEC_FAILURE_NONE};
	IKEEXT_KEY_MODULE_TYPE keyingModuleType{IKEEXT_KEY_MODULE_IKE};
	IKEEXT_QM_SA_STATE qmState{IKEEXT_QM_SA_STATE_NONE};
	IKEEXT_SA_ROLE saRole{IKEEXT_SA_ROLE_INITIATOR};
	IPSEC_TRAFFIC_TYPE saTrafficType{IPSEC_TRAFFIC_TYPE_TRANSPORT};
	UINT64 qmFilterId{0};
	UINT64 mmSaLuid{0};
	GUID mmProviderContextKey{};
};

struct WfpIkeEmFailureDetail
{
	UINT32 failureErrorCode{0};
	IPSEC_FAILURE_POINT failurePoint{IPSEC_FAILURE_NONE};
	UINT32 flags{0};
	IKEEXT_EM_SA_STATE emState{IKEEXT_EM_SA_STATE_NONE};
	IKEEXT_SA_ROLE saRole{IKEEXT_SA_ROLE_INITIATOR};
	IKEEXT_AUTHENTICATION_METHOD_TYPE emAuthMethod{IKEEXT_PRESHARED_KEY};
	std::array<UINT8, IKEEXT_CERT_HASH_LEN> endCertHash{};
	UINT64 mmId{0};
	UINT64 qmFilterId{0};
	std::optional<std::wstring> localPrincipalNameForAuth;
	std::optional<std::wstring> remotePrincipalNameForAuth;
	UINT32 numLocalPrincipalGroupSids{0};
	std::vector<std::optional<std::wstring>> localPrincipalGroupSids;
	UINT32 numRemotePrincipalGroupSids{0};
	std::vector<std::optional<std::wstring>> remotePrincipalGroupSids;
	IPSEC_TRAFFIC_TYPE saTrafficType{IPSEC_TRAFFIC_TYPE_TRANSPORT};
};

struct WfpClassifyDropDetail
{
	UINT64 filterId{0};
	UINT16 layerId{0};
	UINT32 reauthReason{0};
	UINT32 originalProfile{0};
	UINT32 currentProfile{0};
	UINT32 msFwpDirection{0};
	bool isLoopback{false};
	std::vector<UINT8> vSwitchId;
	UINT32 vSwitchSourcePort{0};
	UINT32 vSwitchDestinationPort{0};
};

struct WfpIpSecKernelDropDetail
{
	LONG failureStatus{0};
	FWP_DIRECTION direction{FWP_DIRECTION_OUTBOUND};
	IPSEC_SA_SPI spi{0};
	UINT64 filterId{0};
	UINT16 layerId{0};
};

struct WfpIpSecDosDropDetail
{
	FWP_IP_VERSION ipVersion{FWP_IP_VERSION_NONE};
	// Raw UINT32 values copied directly from FWPM_NET_EVENT_IPSEC_DOSP_DROP0 (host byte order).
	UINT32 publicHostV4Addr{0};
	UINT32 internalHostV4Addr{0};
	std::array<UINT8, 16> publicHostV6Addr{};
	std::array<UINT8, 16> internalHostV6Addr{};
	LONG failureStatus{0};
	FWP_DIRECTION direction{FWP_DIRECTION_OUTBOUND};
};

struct WfpClassifyAllowDetail
{
	UINT64 filterId{0};
	UINT16 layerId{0};
	UINT32 reauthReason{0};
	UINT32 originalProfile{0};
	UINT32 currentProfile{0};
	UINT32 msFwpDirection{0};
	bool isLoopback{false};
};

struct WfpCapabilityDropDetail
{
	FWPM_APPC_NETWORK_CAPABILITY_TYPE networkCapabilityId{FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT};
	UINT64 filterId{0};
	bool isLoopback{false};
};

struct WfpCapabilityAllowDetail
{
	FWPM_APPC_NETWORK_CAPABILITY_TYPE networkCapabilityId{FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT};
	UINT64 filterId{0};
	bool isLoopback{false};
};

struct WfpClassifyDropMacDetail
{
	std::array<UINT8, 6> localMacAddr{};
	std::array<UINT8, 6> remoteMacAddr{};
	UINT32 mediaType{0};
	UINT32 ifType{0};
	UINT16 etherType{0};
	UINT32 ndisPortNumber{0};
	UINT32 reserved{0};
	UINT16 vlanTag{0};
	UINT64 ifLuid{0};
	UINT64 filterId{0};
	UINT16 layerId{0};
	UINT32 reauthReason{0};
	UINT32 originalProfile{0};
	UINT32 currentProfile{0};
	UINT32 msFwpDirection{0};
	bool isLoopback{false};
	std::vector<UINT8> vSwitchId;
	UINT32 vSwitchSourcePort{0};
	UINT32 vSwitchDestinationPort{0};
};

struct WfpLpmPacketArrivalDetail
{
	IPSEC_SA_SPI spi{0};
};

struct WfpUnknownDetail
{
	UINT32 rawType{0};
	bool unsupportedPayload{true};
};

using WfpEventDetails = std::variant<
    WfpIkeMmFailureDetail,
    WfpIkeQmFailureDetail,
    WfpIkeEmFailureDetail,
    WfpClassifyDropDetail,
    WfpIpSecKernelDropDetail,
    WfpIpSecDosDropDetail,
    WfpClassifyAllowDetail,
    WfpCapabilityDropDetail,
    WfpCapabilityAllowDetail,
    WfpClassifyDropMacDetail,
    WfpLpmPacketArrivalDetail,
    WfpUnknownDetail>;

struct WfpClassifyDropContext
{
	bool attempted{false};
	UINT64 filterId{0};
	std::optional<std::wstring> filterName;
	std::optional<std::wstring> filterDescription;
	bool invokesCallout{false};
	std::optional<GUID> calloutKey;
	std::optional<std::wstring> calloutText;
	std::optional<GUID> layerKey;
	std::optional<std::string> layerName;
	std::optional<GUID> sublayerKey;
	std::optional<std::wstring> sublayerText;
	HRESULT filterLookupError{S_OK};
	std::string filterLookupErrorMessage;
	HRESULT sublayerLookupError{S_OK};
	std::string sublayerLookupErrorMessage;
};

struct WfpEventRecord
{
	FWPM_NET_EVENT_TYPE type{FWPM_NET_EVENT_TYPE_MAX};
	WfpEventHeaderRecord header;
	WfpEventDetails details{WfpUnknownDetail{}};
	WfpClassifyDropContext classifyDropContext;
	std::optional<std::string> captureErrorMessage;
};

struct TcpipEventField
{
	enum class State : uint8_t
	{
		Present,
		NotSet,
		ReadFailed,
		ParseFailed
	};

	State state{State::NotSet};
	std::wstring rawValue;
	HRESULT error{S_OK};
};

struct TcpipEventRecord
{
	enum class Kind : uint8_t
	{
		TransportDrop,
		NetworkDrop,
		FramingDrop,
		SecurityEvent,
		Unknown
	};

	GUID providerGuid{};
	uint16_t eventId{0};
	uint8_t eventVersion{0};
	int64_t rawTimeStamp{0};
	uint8_t clockType{c_etwClockTypeQpc};
	FILETIME utcTimeStamp{};
	uint32_t processId{0};
	uint32_t threadId{0};
	Kind kind{Kind::Unknown};

	// Common / packet drop fields
	TcpipEventField protocol;
	std::optional<int> protocolValue;

	TcpipEventField addressFamily;
	std::optional<uint16_t> addressFamilyValue;

	TcpipEventField direction;
	TcpipEventField localSockAddr;
	TcpipEventField remoteSockAddr;
	TcpipEventField sourceAddress;
	TcpipEventField destinationAddress;
	bool isNonIpPacket{false};
	TcpipEventField ifIndex;
	TcpipEventField interfaceName;

	TcpipEventField reason;
	std::optional<int> reasonValue;

	// Security event fields (1025, 1055-1058, 1063)
	TcpipEventField synAttacksDetected;
	TcpipEventField reassemblyLimitViolations;
	TcpipEventField connectionRateLimitBacklog;
	TcpipEventField connectionRateLimitViolations;
	TcpipEventField landAttackSegmentsDropped;
	TcpipEventField connectionRateLimitDepth;

	// Populated when a required property failed to read or parse (preserves exact console error lines).
	std::optional<std::wstring> failedPropertyName;
	std::optional<std::wstring> parseFailedValue;
};

// Canonical Microsoft-Windows-TCPIP ETW discard reason lookup tables shared by console rendering (TcpipEvents.cpp)
// and JSON serialization (ProfileJsonReportEvents.cpp). Returns nullptr for unknown codes so each caller can apply
// its own unknown-code formatting.
// ReSharper disable IdentifierTypo
// ReSharper disable StringLiteralTypo
[[nodiscard]] constexpr PCSTR
TcpipTransportDiscardReasonName(int reason) noexcept
{
	switch (reason)
	{
	case 0:
		return "InetDiscardSourceUnspecified";
	case 1:
		return "InetDiscardDestinationMulticast";
	case 2:
		return "InetDiscardHeaderInvalid";
	case 3:
		return "InetDiscardChecksumInvalid";
	case 4:
		return "InetDiscardEndpointNotFound";
	case 5:
		return "InetDiscardConnectedPath";
	case 6:
		return "InetDiscardSessionState";
	case 7:
		return "InetDiscardReceiveInspection";
	case 8:
		return "InetDiscardAckInvalid";
	case 9:
		return "InetDiscardExpectedSyn";
	case 10:
		return "InetDiscardRst";
	case 11:
		return "InetDiscardSynRcvdSyn";
	case 12:
		return "InetDiscardSimultaneousConnect";
	case 13:
		return "InetDiscardPawsFailed";
	case 14:
		return "InetDiscardLandAttack";
	case 15:
		return "InetDiscardMissedReset";
	case 16:
		return "InetDiscardOutsideWindow";
	case 17:
		return "InetDiscardDuplicateSegment";
	case 18:
		return "InetDiscardClosedWindow";
	case 19:
		return "InetDiscardTcbRemoved";
	case 20:
		return "InetDiscardFinWait2";
	case 21:
		return "InetDiscardReassemblyConflict";
	case 22:
		return "InetDiscardFinReceived";
	case 23:
		return "InetDiscardListenerInvalidFlags";
	case 24:
		return "InetDiscardUrgentDeliveryAllocationFailure";
	case 25:
		return "InetDiscardTcbNotInTcbTable";
	case 26:
		return "InetDiscardTimeWaitTcbReceivedRstOutsideWindow";
	case 27:
		return "InetDiscardTimeWaitTcbSynAndOtherFlags";
	case 28:
		return "InetDiscardTimeWaitTcb";
	case 29:
		return "InetDiscardSynAckWithFastopenCookieRequest";
	case 30:
		return "InetDiscardPauseAccept";
	case 31:
		return "InetDiscardSynAttack";
	case 32:
		return "InetDiscardAcceptInspection";
	case 33:
		return "InetDiscardAcceptRedirection";
	case 34:
		return "InetDiscardReasonMaxEnumValue";
	default:
		return nullptr;
	}
}

[[nodiscard]] constexpr PCSTR
TcpipNetworkDiscardReasonName(int reason) noexcept
{
	switch (reason)
	{
	case 1:
		return "IpDiscardBadSourceAddress";
	case 2:
		return "IpDiscardNotLocallyDestined";
	case 3:
		return "IpDiscardProtocolUnreachable";
	case 4:
		return "IpDiscardPortUnreachable";
	case 5:
		return "IpDiscardBadLength";
	case 6:
		return "IpDiscardMalformedHeader";
	case 7:
		return "IpDiscardNoRoute";
	case 8:
		return "IpDiscardBeyondScope";
	case 9:
		return "IpDiscardInspectionDrop";
	case 10:
		return "IpDiscardTooManyDecapsulations";
	case 11:
		return "IpDiscardAdministrativelyProhibited";
	case 12:
		return "IpDiscardBadChecksum";
	case 13:
		return "IpDiscardFirstFragmentIncomplete";
	case 14:
		return "IpDiscardHeaderNotContiguous";
	case 15:
		return "IpDiscardHeaderNotAligned";
	case 127:
		return "IpDiscardReceivePathMax";
	case 128:
		return "IpDiscardHopLimitExceeded";
	case 129:
		return "IpDiscardAddressUnreachable";
	case 130:
		return "IpDiscardRscPacket";
	case 131:
		return "IpDiscardSourceViolation";
	case 255:
		return "IpDiscardForwardPathMax";
	case 256:
		return "IpDiscardArbitrationUnhandled";
	case 257:
		return "IpDiscardInspectionAbsorb";
	case 258:
		return "IpDiscardDontFragmentMtuExceeded";
	case 259:
		return "IpDiscardBufferLengthExceeded";
	case 260:
		return "IpDiscardAddressResolutionTimeout";
	case 261:
		return "IpDiscardAddressResolutionFailure";
	case 262:
		return "IpDiscardIpsecFailure";
	case 263:
		return "IpDiscardExtensionHeadersFailure";
	case 264:
		return "IpDiscardAllocationFailure";
	case 265:
		return "IpDiscardIpsnpiClientDrop";
	case 266:
		return "IpDiscardUnsupportedOffload";
	case 267:
		return "IpDiscardRoutingFailure";
	case 268:
		return "IpDiscardAncillaryDataFailure";
	case 269:
		return "IpDiscardRawDataFailure";
	case 270:
		return "IpDiscardSessionStateFailure";
	case 271:
		return "IpDiscardIpsnpiAllocationFailure";
	case 272:
		return "IpDiscardIpsnpiModifiedButNotForwarded";
	case 273:
		return "IpDiscardIpsnpiNoNextHop";
	case 274:
		return "IpDiscardIpsnpiNoCompartment";
	case 275:
		return "IpDiscardIpsnpiNoInterface";
	case 276:
		return "IpDiscardIpsnpiNoSubInterface";
	case 277:
		return "IpDiscardIpsnpiInterfaceDisabled";
	case 278:
		return "IpDiscardIpsnpiSegmentationFailed";
	case 279:
		return "IpDiscardIpsnpiNoEthernetHeader";
	case 280:
		return "IpDiscardIpsnpiUnexpectedFragment";
	case 281:
		return "IpDiscardIpsnpiUnsupportedInterfaceType";
	case 282:
		return "IpDiscardIpsnpiInvalidLsoInfo";
	case 283:
		return "IpDiscardIpsnpiInvalidUsoInfo";
	case 284:
		return "IpDiscardInternalError";
	case 285:
		return "IpDiscardAdministrativelyConfigured";
	case 286:
		return "IpDiscardBadOption";
	case 287:
		return "IpDiscardLoopbackDisallowed";
	case 288:
		return "IpDiscardSmallerScope";
	case 289:
		return "IpDiscardQueueFull";
	case 290:
		return "IpDiscardInterfaceDisabled";
	case 291:
		return "IpDiscardNlClientDiscard";
	case 292:
		return "IpDiscardIpsnpiUroSegmentSizeExceedsMtu";
	case 293:
		return "IpDiscardSwUsoFailure";
	case 294:
		return "IpDiscardMax";
	default:
		return nullptr;
	}
}

[[nodiscard]] constexpr PCSTR
TcpipFramingDiscardReasonName(int reason) noexcept
{
	switch (reason)
	{
	case 1:
		return "FlDiscardLoopbackPacket";
	case 2:
		return "FlDiscardInvalidSnapHeader";
	case 3:
		return "FlDiscardInvalidEthernetType";
	case 4:
		return "FlDiscardInvalidPacketLength";
	case 5:
		return "FlDiscardHeaderNotContiguous";
	case 6:
		return "FlDiscardInvalidDestinationType";
	case 7:
		return "FlDiscardAllocationFailure";
	case 8:
		return "FlDiscardInterfaceRefFailure";
	case 9:
		return "FlDiscardProviderRefFailure";
	case 10:
		return "FlDiscardInvalidLsoInfo";
	case 11:
		return "FlDiscardInvalidUsoInfo";
	case 12:
		return "FlDiscardInvalidMedium";
	case 13:
		return "FlDiscardInvalidArpHeader";
	case 14:
		return "FlDiscardNoClientInterface";
	case 15:
		return "FlDiscardTooManyNetBuffers";
	case 16:
		return "FlDiscardFlsnpiClientDrop";
	case 17:
		return "FlDiscardMax";
	default:
		return nullptr;
	}
}
// ReSharper restore IdentifierTypo
// ReSharper restore StringLiteralTypo
