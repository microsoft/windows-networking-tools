// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include <winsock2.h>
#include <windows.h>
#include <Objbase.h>
#include <evntrace.h>
#include <nldef.h>

#include "TcpipEvents.h"

#include <ctEtwReader.hpp>
#include <wil/network.h>
#include <wil/resource.h>
#include <wil/stl.h>

#include "EventSink.h"
#include "WilNetworkLocal.h"

// ReSharper disable StringLiteralTypo
// ReSharper disable IdentifierTypo
static std::wstring
IpProtocolToString(UINT8 protocol)
{
	switch (protocol)
	{
	case IPPROTO_HOPOPTS:
		return L"HOPOPT (0)";
	case IPPROTO_ICMP:
		return L"ICMP (1)";
	case IPPROTO_IGMP:
		return L"IGMP (2)";
	case IPPROTO_GGP:
		return L"GGP (3)";
	case IPPROTO_IPV4:
		return L"IPv4 (4)";
	case IPPROTO_ST:
		return L"ST (5)";
	case IPPROTO_TCP:
		return L"TCP (6)";
	case IPPROTO_CBT:
		return L"CBT (7)";
	case IPPROTO_EGP:
		return L"EGP (8)";
	case IPPROTO_IGP:
		return L"IGP (9)";
	case IPPROTO_PUP:
		return L"PUP (12)";
	case IPPROTO_UDP:
		return L"UDP (17)";
	case IPPROTO_IDP:
		return L"IDP (22)";
	case IPPROTO_RDP:
		return L"RDP (27)";
	case IPPROTO_IPV6:
		return L"IPv6 (41)";
	case IPPROTO_ROUTING:
		return L"IPv6-Route (43)";
	case IPPROTO_FRAGMENT:
		return L"IPv6-Frag (44)";
	case IPPROTO_ESP:
		return L"ESP (50)";
	case IPPROTO_AH:
		return L"AH (51)";
	case IPPROTO_ICMPV6:
		return L"ICMPv6 (58)";
	case IPPROTO_NONE:
		return L"IPv6-NoNxt (59)";
	case IPPROTO_DSTOPTS:
		return L"IPv6-Opts (60)";
	case IPPROTO_ND:
		return L"ND (77)";
	case IPPROTO_ICLFXBM:
		return L"ICLFXBM (78)";
	case IPPROTO_PIM:
		return L"PIM (103)";
	case IPPROTO_PGM:
		return L"PGM (113)";
	case IPPROTO_L2TP:
		return L"L2TP (115)";
	case IPPROTO_SCTP:
		return L"SCTP (132)";
	case IPPROTO_RAW:
		return L"RAW (255)";
	default:
		return L"Unknown Protocol (" + std::to_wstring(protocol) + L")";
	}
}

static std::wstring
IpProtocolToString(int protocol)
{
	if (protocol > 0xff)
	{
		return L"Unknown Protocol (" + std::to_wstring(protocol) + L")";
	}
	return IpProtocolToString(static_cast<UINT8>(protocol));
}

namespace
{
// also listen for TCPIP ETW events for packet drops and failed connections
// IpDiscardReason, InetDiscardReason, and FlDiscardReason are intentionally retained as reference tables
// for TCPIP ETW discard reasons even though currently unused; do not remove them as dead code.
enum IpDiscardReason : uint16_t
{
	//
	// Receive path discard reasons.
	//
	IpDiscardBadSourceAddress = 1,
	IpDiscardNotLocallyDestined = 2,
	IpDiscardProtocolUnreachable = 3,
	IpDiscardPortUnreachable = 4,
	IpDiscardBadLength = 5,
	IpDiscardMalformedHeader = 6,
	IpDiscardNoRoute = 7,
	IpDiscardBeyondScope = 8,
	IpDiscardInspectionDrop = 9, // Blocked by firewall, ICMP should not be sent.
	IpDiscardTooManyDecapsulations = 10,
	IpDiscardAdministrativelyProhibited = 11, // Blocked, ICMP should be sent.
	IpDiscardBadChecksum = 12,
	IpDiscardFirstFragmentIncomplete = 13,
	IpDiscardHeaderNotContiguous = 14,
	IpDiscardHeaderNotAligned = 15,

	IpDiscardReceivePathMax = 127,

	//
	// Forward path discard reasons.
	//
	IpDiscardHopLimitExceeded = 128,
	IpDiscardAddressUnreachable = 129,
	IpDiscardRscPacket = 130,
	IpDiscardSourceViolation = 131,
	IpDiscardForwardPathMax = 255,

	//
	// Internally used discard reasons.
	//
	IpDiscardArbitrationUnhandled = 256,
	IpDiscardInspectionAbsorb = 257, // WFP took ownership of the packet.

	//
	// Send path discard reasons not covered above.
	//
	IpDiscardDontFragmentMtuExceeded = 258,
	IpDiscardBufferLengthExceeded = 259,
	IpDiscardAddressResolutionTimeout = 260,
	IpDiscardAddressResolutionFailure = 261,
	IpDiscardIpsecFailure = 262,
	IpDiscardExtensionHeadersFailure = 263,
	IpDiscardAllocationFailure = 264,

	//
	// Discard reasons common to all paths.
	//
	IpDiscardIpsnpiClientDrop = 265,

	IpDiscardUnsupportedOffload = 266,
	IpDiscardRoutingFailure = 267,
	IpDiscardAncillaryDataFailure = 268,
	IpDiscardRawDataFailure = 269,
	IpDiscardSessionStateFailure = 270,

	IpDiscardIpsnpiAllocationFailure = 271,
	IpDiscardIpsnpiModifiedButNotForwarded = 272,
	IpDiscardIpsnpiNoNextHop = 273,
	IpDiscardIpsnpiNoCompartment = 274,
	IpDiscardIpsnpiNoInterface = 275,
	IpDiscardIpsnpiNoSubInterface = 276,
	IpDiscardIpsnpiInterfaceDisabled = 277,
	IpDiscardIpsnpiSegmentationFailed = 278,
	IpDiscardIpsnpiNoEthernetHeader = 279,
	IpDiscardIpsnpiUnexpectedFragment = 280,
	IpDiscardIpsnpiUnsupportedInterfaceType = 281,
	IpDiscardIpsnpiInvalidLsoInfo = 282,
	IpDiscardIpsnpiInvalidUsoInfo = 283,

	IpDiscardInternalError = 284,
	IpDiscardAdministrativelyConfigured = 285,
	IpDiscardBadOption = 286,
	IpDiscardLoopbackDisallowed = 287,
	IpDiscardSmallerScope = 288,
	IpDiscardQueueFull = 289,
	IpDiscardInterfaceDisabled = 290,
	IpDiscardNlClientDiscard = 291,

	IpDiscardIpsnpiUroSegmentSizeExceedsMtu = 292,
	IpDiscardSwUsoFailure = 293,

	IpDiscardMax = 294
};

enum InetDiscardReason : uint8_t
{
	InetDiscardSourceUnspecified = 0,
	InetDiscardDestinationMulticast = 1,
	InetDiscardHeaderInvalid = 2,
	InetDiscardChecksumInvalid = 3,
	InetDiscardEndpointNotFound = 4,
	InetDiscardConnectedPath = 5,
	InetDiscardSessionState = 6,
	InetDiscardReceiveInspection = 7,
	InetDiscardAckInvalid = 8,
	InetDiscardExpectedSyn = 9,
	InetDiscardRst = 10,
	InetDiscardSynRcvdSyn = 11,
	InetDiscardSimultaneousConnect = 12,
	InetDiscardPawsFailed = 13,
	InetDiscardLandAttack = 14,
	InetDiscardMissedReset = 15,
	InetDiscardOutsideWindow = 16,
	InetDiscardDuplicateSegment = 17,
	InetDiscardClosedWindow = 18,
	InetDiscardTcbRemoved = 19,
	InetDiscardFinWait2 = 20,
	InetDiscardReassemblyConflict = 21,
	InetDiscardFinReceived = 22,
	InetDiscardListenerInvalidFlags = 23,
	InetDiscardUrgentDeliveryAllocationFailure = 24,
	InetDiscardTcbNotInTcbTable = 25,
	InetDiscardTimeWaitTcbReceivedRstOutsideWindow = 26,
	InetDiscardTimeWaitTcbSynAndOtherFlags = 27,
	InetDiscardTimeWaitTcb = 28,
	InetDiscardSynAckWithFastopenCookieRequest = 29,
	InetDiscardPauseAccept = 30,
	InetDiscardSynAttack = 31,
	InetDiscardAcceptInspection = 32,
	InetDiscardAcceptRedirection = 33,
	InetDiscardReasonMaxEnumValue = 34
};

enum FlDiscardReason : uint8_t
{
	FlDiscardLoopbackPacket = 1,
	FlDiscardInvalidSnapHeader = 2,
	FlDiscardInvalidEthernetType = 3,
	FlDiscardInvalidPacketLength = 4,
	FlDiscardHeaderNotContiguous = 5,
	FlDiscardInvalidDestinationType = 6,
	FlDiscardAllocationFailure = 7,
	FlDiscardInterfaceRefFailure = 8,
	FlDiscardProviderRefFailure = 9,
	FlDiscardInvalidLsoInfo = 10,
	FlDiscardInvalidUsoInfo = 11,
	FlDiscardInvalidMedium = 12,
	FlDiscardInvalidArpHeader = 13,
	FlDiscardNoClientInterface = 14,
	FlDiscardTooManyNetBuffers = 15,
	FlDiscardFlsnpiClientDrop = 16,
	FlDiscardMax = 17
};
} // namespace

static PCSTR
TransportDiscardReasonToString(int reason) noexcept
{
	if (const auto name = TcpipTransportDiscardReasonName(reason); name != nullptr)
	{
		return name;
	}
	return "Unknown InetDiscardReason";
}
static PCSTR
NetworkDiscardReasonToString(int reason) noexcept
{
	if (const auto name = TcpipNetworkDiscardReasonName(reason); name != nullptr)
	{
		return name;
	}
	return "<unknown IpDiscardReason>";
}
static PCSTR
FramingDiscardReasonToString(int reason) noexcept
{
	if (const auto name = TcpipFramingDiscardReasonName(reason); name != nullptr)
	{
		return name;
	}
	return "<unknown FlDiscardReason>";
}
// ReSharper restore IdentifierTypo
// ReSharper restore StringLiteralTypo

namespace
{
std::optional<int>
TryParseInt(const std::wstring& value) noexcept
{
	try
	{
		return std::stoi(value);
	}
	catch (...)
	{
		return std::nullopt;
	}
}

bool
DefaultIsLocalUnicastAddress(const wil::network::socket_address& local_sockaddr_without_port) noexcept
{
	// TODO: register for address change notifications
	// so I don't have to query every time
	PMIB_UNICASTIPADDRESS_TABLE unicast_ip_address_table = nullptr;
	const DWORD queryError = GetUnicastIpAddressTable(AF_UNSPEC, &unicast_ip_address_table);
	const auto free_address_table = wil::scope_exit(
	    [&unicast_ip_address_table]() noexcept
	    {
		    if (unicast_ip_address_table)
		    {
			    FreeMibTable(unicast_ip_address_table);
		    }
	    });

	return IsLocalUnicastAddressFromTable(local_sockaddr_without_port, unicast_ip_address_table, queryError);
}

TcpipEventField
MakeOptionalField(std::optional<std::wstring> value)
{
	TcpipEventField field{};
	if (value.has_value())
	{
		field.state = TcpipEventField::State::Present;
		field.rawValue = std::move(value.value());
	}
	else
	{
		field.state = TcpipEventField::State::NotSet;
	}
	return field;
}

std::wstring
FormatOptionalFieldConsole(const TcpipEventField& field)
{
	if (field.state == TcpipEventField::State::Present || field.state == TcpipEventField::State::ParseFailed)
	{
		return field.rawValue;
	}
	return L"<etw-field-not-set>";
}

std::optional<uint64_t>
TryParseUInt64(const std::wstring& value) noexcept
{
	if (value.empty())
	{
		return std::nullopt;
	}
	size_t index = 0;
	while (index < value.size() && (value[index] == L' ' || value[index] == L'\t'))
	{
		++index;
	}
	if (index == value.size() || value[index] == L'-')
	{
		return std::nullopt;
	}
	wchar_t* end = nullptr;
	errno = 0;
	const unsigned long long parsed = std::wcstoull(value.c_str() + index, &end, 0);
	if (errno == ERANGE || end == value.c_str() + index)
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

void
MarkNumericFieldParseFailedIfInvalid(TcpipEventField& field, bool parsedOk) noexcept
{
	if (field.state == TcpipEventField::State::Present && !parsedOk)
	{
		field.state = TcpipEventField::State::ParseFailed;
		field.error = E_INVALIDARG;
	}
}

std::wstring
FormatAddressFamilyConsole(const TcpipEventField& field, const std::optional<uint16_t>& familyValue)
{
	if (field.rawValue == L"2" || (field.rawValue.empty() && familyValue.has_value() && familyValue.value() == AF_INET))
	{
		return L"IPv4";
	}
	if (field.rawValue == L"23" ||
	    (field.rawValue.empty() && familyValue.has_value() && familyValue.value() == AF_INET6))
	{
		return L"IPv6";
	}
	return field.rawValue;
}

std::wstring
FormatPathDirectionConsole(const TcpipEventField& field)
{
	if (field.rawValue == L"0")
	{
		return L"Outbound";
	}
	if (field.rawValue == L"1")
	{
		return L"Inbound";
	}
	return field.rawValue;
}
} // namespace

std::optional<TcpipEventRecord>
CaptureTcpipEventFromProperties(
    const TcpipEventMetadata& metadata,
    const TcpipPropertyReader& readProperty,
    const EtwClockReference& clockReference,
    const TcpipLocalAddressChecker& isLocalAddress)
{
	if (!readProperty)
	{
		return std::nullopt;
	}

	TcpipEventRecord record{};
	record.providerGuid = metadata.providerGuid;
	record.eventId = metadata.eventId;
	record.eventVersion = metadata.eventVersion;
	record.rawTimeStamp = metadata.rawTimeStamp;
	record.clockType = metadata.clockType;
	record.utcTimeStamp = ConvertEtwTimestampToFileTime(metadata.rawTimeStamp, metadata.clockType, clockReference);
	record.processId = metadata.processId;
	record.threadId = metadata.threadId;

	switch (metadata.eventId)
	{
	case c_tcpipEventIdTransportDrop:
	{
		record.kind = TcpipEventRecord::Kind::TransportDrop;

		const auto protocol_string = readProperty(L"IPTransportProtocol");
		if (!protocol_string.has_value())
		{
			record.protocol.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"IPTransportProtocol";
			return record;
		}
		record.protocol.state = TcpipEventField::State::Present;
		record.protocol.rawValue = protocol_string.value();
		record.protocolValue = TryParseInt(protocol_string.value());
		MarkNumericFieldParseFailedIfInvalid(record.protocol, record.protocolValue.has_value());

		const auto reason_string = readProperty(L"Reason");
		if (!reason_string.has_value())
		{
			record.reason.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"Reason";
			return record;
		}
		record.reason.state = TcpipEventField::State::Present;
		record.reason.rawValue = reason_string.value();
		record.reasonValue = TryParseInt(reason_string.value());
		MarkNumericFieldParseFailedIfInvalid(record.reason, record.reasonValue.has_value());

		const auto local_address_string = readProperty(L"LocalSockAddr");
		if (!local_address_string.has_value())
		{
			record.localSockAddr.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"LocalSockAddr";
			return record;
		}
		const auto& local_address = local_address_string.value();
		record.localSockAddr.state = TcpipEventField::State::Present;
		record.localSockAddr.rawValue = local_address;

		wil::network::socket_address local_sockaddr;
		const HRESULT parseHr = ResetCompleteAddressNothrow(local_sockaddr, local_address.c_str());
		if (FAILED(parseHr))
		{
			record.localSockAddr.state = TcpipEventField::State::ParseFailed;
			record.localSockAddr.error = parseHr;
			record.failedPropertyName = L"LocalSockAddr";
			record.parseFailedValue = local_address;
			return record;
		}
		if (local_sockaddr.address_type() == NlatBroadcast || local_sockaddr.address_type() == NlatMulticast)
		{
			// ignore drops to the broadcast or multicast address - this is just noise on the wire
			// TODO: consider logging with -verbose
			return std::nullopt;
		}
		if (local_sockaddr.port() == 0)
		{
			// ignore drops to port 0 - this is generally local broadcast traffic
			// TODO: consider logging with -verbose
			return std::nullopt;
		}

		// verify the local address is on this system (drop link-local broadcast traffic)
		// TODO: consider logging with -verbose
		auto local_sockaddr_without_port = local_sockaddr;
		local_sockaddr_without_port.set_port(0);
		if (local_sockaddr_without_port.family() == AF_INET6)
		{
			local_sockaddr_without_port.set_flow_info(0);
			local_sockaddr_without_port.set_scope_id(0);
		}

		const bool found_local_address = isLocalAddress ? isLocalAddress(local_sockaddr_without_port)
		                                                : DefaultIsLocalUnicastAddress(local_sockaddr_without_port);
		if (!found_local_address)
		{
			return std::nullopt;
		}

		if (local_sockaddr.family() == AF_INET)
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET);
			record.addressFamily.state = TcpipEventField::State::Present;
			record.addressFamily.rawValue = L"IPv4";
		}
		else if (local_sockaddr.family() == AF_INET6)
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET6);
			record.addressFamily.state = TcpipEventField::State::Present;
			record.addressFamily.rawValue = L"IPv6";
		}

		record.direction.state = TcpipEventField::State::Present;
		record.direction.rawValue = L"Inbound";
		record.remoteSockAddr = MakeOptionalField(readProperty(L"RemoteSockAddr"));
		return record;
	}
	case c_tcpipEventIdNetworkDrop:
	{
		record.kind = TcpipEventRecord::Kind::NetworkDrop;

		const auto protocol_string = readProperty(L"IPTransportProtocol");
		if (!protocol_string.has_value())
		{
			record.protocol.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"IPTransportProtocol";
			return record;
		}

		if (protocol_string.value() == L"0" || protocol_string.value() == L"17" || protocol_string.value() == L"6")
		{
			// HOPOPT is noisy - ignore this
			// TODO: consider logging with -verbose
			return std::nullopt;
		}
		record.protocol.state = TcpipEventField::State::Present;
		record.protocol.rawValue = protocol_string.value();
		record.protocolValue = TryParseInt(protocol_string.value());
		MarkNumericFieldParseFailedIfInvalid(record.protocol, record.protocolValue.has_value());

		const auto address_family_string = readProperty(L"AddressFamily");
		if (!address_family_string.has_value())
		{
			record.addressFamily.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"AddressFamily";
			return record;
		}
		record.addressFamily.state = TcpipEventField::State::Present;
		record.addressFamily.rawValue = address_family_string.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.addressFamily,
		    TryParseInt(address_family_string.value()).has_value());

		const auto reason_string = readProperty(L"Reason");
		if (!reason_string.has_value())
		{
			record.reason.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"Reason";
			return record;
		}
		record.reason.state = TcpipEventField::State::Present;
		record.reason.rawValue = reason_string.value();
		record.reasonValue = TryParseInt(reason_string.value());
		MarkNumericFieldParseFailedIfInvalid(record.reason, record.reasonValue.has_value());

		const auto direction_string = readProperty(L"PathDirection");
		if (!direction_string.has_value())
		{
			record.direction.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"PathDirection";
			return record;
		}
		record.direction.state = TcpipEventField::State::Present;
		record.direction.rawValue = direction_string.value();
		MarkNumericFieldParseFailedIfInvalid(record.direction, TryParseInt(direction_string.value()).has_value());

		if (address_family_string.value() == L"2")
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET);
			record.sourceAddress = MakeOptionalField(readProperty(L"Source IPv4 Address"));
			record.destinationAddress = MakeOptionalField(readProperty(L"Dest IPv4 Address"));
		}
		else if (address_family_string.value() == L"23")
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET6);
			record.sourceAddress = MakeOptionalField(readProperty(L"IPv6 Source Address"));
			record.destinationAddress = MakeOptionalField(readProperty(L"IPv6 Dest Address"));
		}
		else
		{
			record.isNonIpPacket = true;
		}

		record.ifIndex = MakeOptionalField(readProperty(L"IfIndex"));
		MarkNumericFieldParseFailedIfInvalid(record.ifIndex, TryParseInt(record.ifIndex.rawValue).has_value());
		return record;
	}
	case c_tcpipEventIdFramingDrop:
	{
		record.kind = TcpipEventRecord::Kind::FramingDrop;

		const auto direction_string = readProperty(L"PathDirection");
		if (!direction_string.has_value())
		{
			record.direction.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"PathDirection";
			return record;
		}
		record.direction.state = TcpipEventField::State::Present;
		record.direction.rawValue = direction_string.value();
		MarkNumericFieldParseFailedIfInvalid(record.direction, TryParseInt(direction_string.value()).has_value());

		const auto address_family_string = readProperty(L"AddressFamily");
		if (!address_family_string.has_value())
		{
			record.addressFamily.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"AddressFamily";
			return record;
		}
		record.addressFamily.state = TcpipEventField::State::Present;
		record.addressFamily.rawValue = address_family_string.value();
		if (address_family_string.value() == L"2")
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET);
		}
		else if (address_family_string.value() == L"23")
		{
			record.addressFamilyValue = static_cast<uint16_t>(AF_INET6);
		}
		else
		{
			MarkNumericFieldParseFailedIfInvalid(
			    record.addressFamily,
			    TryParseInt(address_family_string.value()).has_value());
		}

		const auto reason_string = readProperty(L"Reason");
		if (!reason_string.has_value())
		{
			record.reason.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"Reason";
			return record;
		}
		if (reason_string.value() == L"3")
		{
			// ignore drops due to invalid ethernet type - this is just noise on the wire
			return std::nullopt;
		}
		record.reason.state = TcpipEventField::State::Present;
		record.reason.rawValue = reason_string.value();
		record.reasonValue = TryParseInt(reason_string.value());
		MarkNumericFieldParseFailedIfInvalid(record.reason, record.reasonValue.has_value());

		record.interfaceName = MakeOptionalField(readProperty(L"Interface"));
		return record;
	}
	case c_tcpipEventIdSecurityRateLimit:
		[[fallthrough]];
	case c_tcpipEventIdGlobalSynAttackEntry:
		[[fallthrough]];
	case c_tcpipEventIdGlobalReassemblyLimitViolation:
		[[fallthrough]];
	case c_tcpipEventIdGlobalConnectionRateLimitViolation:
		[[fallthrough]];
	case c_tcpipEventIdGlobalLandAttackSegmentDrop:
		[[fallthrough]];
	case c_tcpipEventIdGlobalSynAttackExit:
	{
		record.kind = TcpipEventRecord::Kind::SecurityEvent;

		const auto synAttacksDetected = readProperty(L"SynAttacksDetected");
		if (!synAttacksDetected.has_value())
		{
			record.synAttacksDetected.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"SynAttacksDetected";
			return record;
		}
		record.synAttacksDetected.state = TcpipEventField::State::Present;
		record.synAttacksDetected.rawValue = synAttacksDetected.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.synAttacksDetected,
		    TryParseUInt64(synAttacksDetected.value()).has_value());

		const auto reassemblyLimitViolations = readProperty(L"ReassemblyLimitViolations");
		if (!reassemblyLimitViolations.has_value())
		{
			record.reassemblyLimitViolations.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"ReassemblyLimitViolations";
			return record;
		}
		record.reassemblyLimitViolations.state = TcpipEventField::State::Present;
		record.reassemblyLimitViolations.rawValue = reassemblyLimitViolations.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.reassemblyLimitViolations,
		    TryParseUInt64(reassemblyLimitViolations.value()).has_value());

		const auto connectionRateLimitBacklog = readProperty(L"ConnectionRateLimitBacklog");
		if (!connectionRateLimitBacklog.has_value())
		{
			record.connectionRateLimitBacklog.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"ConnectionRateLimitBacklog";
			return record;
		}
		record.connectionRateLimitBacklog.state = TcpipEventField::State::Present;
		record.connectionRateLimitBacklog.rawValue = connectionRateLimitBacklog.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.connectionRateLimitBacklog,
		    TryParseUInt64(connectionRateLimitBacklog.value()).has_value());

		const auto connectionRateLimitViolations = readProperty(L"ConnectionRateLimitViolations");
		if (!connectionRateLimitViolations.has_value())
		{
			record.connectionRateLimitViolations.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"ConnectionRateLimitViolations";
			return record;
		}
		record.connectionRateLimitViolations.state = TcpipEventField::State::Present;
		record.connectionRateLimitViolations.rawValue = connectionRateLimitViolations.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.connectionRateLimitViolations,
		    TryParseUInt64(connectionRateLimitViolations.value()).has_value());

		const auto landAttackSegmentsDropped = readProperty(L"LandAttackSegmentsDropped");
		if (!landAttackSegmentsDropped.has_value())
		{
			record.landAttackSegmentsDropped.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"LandAttackSegmentsDropped";
			return record;
		}
		record.landAttackSegmentsDropped.state = TcpipEventField::State::Present;
		record.landAttackSegmentsDropped.rawValue = landAttackSegmentsDropped.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.landAttackSegmentsDropped,
		    TryParseUInt64(landAttackSegmentsDropped.value()).has_value());

		const auto connectionRateLimitDepth = readProperty(L"ConnectionRateLimitDepth");
		if (!connectionRateLimitDepth.has_value())
		{
			record.connectionRateLimitDepth.state = TcpipEventField::State::ReadFailed;
			record.failedPropertyName = L"ConnectionRateLimitDepth";
			return record;
		}
		record.connectionRateLimitDepth.state = TcpipEventField::State::Present;
		record.connectionRateLimitDepth.rawValue = connectionRateLimitDepth.value();
		MarkNumericFieldParseFailedIfInvalid(
		    record.connectionRateLimitDepth,
		    TryParseUInt64(connectionRateLimitDepth.value()).has_value());

		return record;
	}
	default:
		return std::nullopt;
	}
}

std::optional<TcpipEventRecord>
CaptureTcpipEvent(
    const EVENT_RECORD& eventRecord,
    const EtwClockReference& clockReference,
    const TcpipLocalAddressChecker& isLocalAddress)
{
	const auto event_message = ctl::ctEtwRecord(&eventRecord);

	TcpipEventMetadata metadata{};
	metadata.providerGuid = eventRecord.EventHeader.ProviderId;
	metadata.eventId = event_message.getEventId();
	metadata.eventVersion = eventRecord.EventHeader.EventDescriptor.Version;
	metadata.rawTimeStamp = eventRecord.EventHeader.TimeStamp.QuadPart;
	metadata.clockType = c_etwClockTypeQpc;
	metadata.processId = eventRecord.EventHeader.ProcessId;
	metadata.threadId = eventRecord.EventHeader.ThreadId;

	return CaptureTcpipEventFromProperties(
	    metadata,
	    [&event_message](PCWSTR propertyName) -> std::optional<std::wstring>
	    {
		    return event_message.readEventProperty(propertyName);
	    },
	    clockReference,
	    isLocalAddress);
}

std::wstring
RenderTcpipEventConsole(const TcpipEventRecord& record)
{
	switch (record.kind)
	{
	case TcpipEventRecord::Kind::TransportDrop:
	{
		if (record.failedPropertyName.has_value())
		{
			if (record.parseFailedValue.has_value())
			{
				return wil::str_printf<std::wstring>(
				    L"\n** TcpipTransportPacketDrops **\n"
				    L"       <Failed to parse '%ls' from event record: %ls>\n",
				    record.failedPropertyName.value().c_str(),
				    record.parseFailedValue.value().c_str());
			}
			return wil::str_printf<std::wstring>(
			    L"\n** TcpipTransportPacketDrops **\n"
			    L"       <Failed to read '%ls' from event record>\n",
			    record.failedPropertyName.value().c_str());
		}

		const int protocolInt = record.protocolValue.has_value() ? record.protocolValue.value()
		                                                         : TryParseInt(record.protocol.rawValue).value_or(-1);
		const int reasonInt = record.reasonValue.has_value() ? record.reasonValue.value()
		                                                     : TryParseInt(record.reason.rawValue).value_or(-1);

		std::wstring addressFamily;
		if (record.addressFamilyValue.has_value())
		{
			if (record.addressFamilyValue.value() == AF_INET)
			{
				addressFamily = L"IPv4";
			}
			else if (record.addressFamilyValue.value() == AF_INET6)
			{
				addressFamily = L"IPv6";
			}
		}
		else
		{
			addressFamily = record.addressFamily.rawValue;
		}

		return wil::str_printf<std::wstring>(
		    L"\n** TcpipTransportPacketDrops **\n"
		    L"       Protocol %ls\n"
		    L"       AddressFamily %ls\n"
		    L"       Direction Inbound\n"
		    L"       Local Address %ls\n"
		    L"       Remote Address %ls\n"
		    L"       Reason %hs\n",
		    IpProtocolToString(protocolInt).c_str(),
		    addressFamily.c_str(),
		    record.localSockAddr.rawValue.c_str(),
		    FormatOptionalFieldConsole(record.remoteSockAddr).c_str(),
		    TransportDiscardReasonToString(reasonInt));
	}
	case TcpipEventRecord::Kind::NetworkDrop:
	{
		if (record.failedPropertyName.has_value())
		{
			return wil::str_printf<std::wstring>(
			    L"\n** TcpipNetworkPacketDrops **\n"
			    L"       <Failed to read '%ls' from event record>\n",
			    record.failedPropertyName.value().c_str());
		}

		const int protocolInt = record.protocolValue.has_value() ? record.protocolValue.value()
		                                                         : TryParseInt(record.protocol.rawValue).value_or(-1);
		const int reasonInt = record.reasonValue.has_value() ? record.reasonValue.value()
		                                                     : TryParseInt(record.reason.rawValue).value_or(-1);

		const std::wstring sourceAddress =
		    record.isNonIpPacket ? L"<not an IPv4 or IPv6 packet>" : FormatOptionalFieldConsole(record.sourceAddress);
		const std::wstring destinationAddress = record.isNonIpPacket
		                                            ? L"<not an IPv4 or IPv6 packet>"
		                                            : FormatOptionalFieldConsole(record.destinationAddress);

		return wil::str_printf<std::wstring>(
		    L"\n** TcpipNetworkPacketDrops **\n"
		    L"       Protocol %ls\n"
		    L"       AddressFamily %ls\n"
		    L"       Direction %ls\n"
		    L"       Source Address %ls\n"
		    L"       Destination Address %ls\n"
		    L"       Reason %hs\n"
		    L"       IfIndex %ls\n",
		    IpProtocolToString(protocolInt).c_str(),
		    FormatAddressFamilyConsole(record.addressFamily, record.addressFamilyValue).c_str(),
		    FormatPathDirectionConsole(record.direction).c_str(),
		    sourceAddress.c_str(),
		    destinationAddress.c_str(),
		    NetworkDiscardReasonToString(reasonInt),
		    FormatOptionalFieldConsole(record.ifIndex).c_str());
	}
	case TcpipEventRecord::Kind::FramingDrop:
	{
		if (record.failedPropertyName.has_value())
		{
			return wil::str_printf<std::wstring>(
			    L"\n** TcpipFramingPacketDrops **\n"
			    L"       <Failed to read '%ls' from event record>\n",
			    record.failedPropertyName.value().c_str());
		}

		const int reasonInt = record.reasonValue.has_value() ? record.reasonValue.value()
		                                                     : TryParseInt(record.reason.rawValue).value_or(-1);

		return wil::str_printf<std::wstring>(
		    L"\n** TcpipFramingPacketDrops **\n"
		    L"       AddressFamily %ls\n"
		    L"       Direction %ls\n"
		    L"       Interface %ls\n"
		    L"       Reason %hs\n",
		    FormatAddressFamilyConsole(record.addressFamily, record.addressFamilyValue).c_str(),
		    FormatPathDirectionConsole(record.direction).c_str(),
		    FormatOptionalFieldConsole(record.interfaceName).c_str(),
		    FramingDiscardReasonToString(reasonInt));
	}
	case TcpipEventRecord::Kind::SecurityEvent:
	{
		if (record.failedPropertyName.has_value())
		{
			return wil::str_printf<std::wstring>(
			    L"\n** TcpipSecurityEvent **\n"
			    L"       <Failed to read '%ls' from event record>\n",
			    record.failedPropertyName.value().c_str());
		}

		return wil::str_printf<std::wstring>(
		    L"\n** TcpipSecurityEvent **\n"
		    L"       SynAttacksDetected %ls\n"
		    L"       ReassemblyLimitViolations %ls\n"
		    L"       ConnectionRateLimitBacklog %ls\n"
		    L"       ConnectionRateLimitViolations %ls\n"
		    L"       LandAttackSegmentsDropped %ls\n"
		    L"       ConnectionRateLimitDepth %ls\n",
		    record.synAttacksDetected.rawValue.c_str(),
		    record.reassemblyLimitViolations.rawValue.c_str(),
		    record.connectionRateLimitBacklog.rawValue.c_str(),
		    record.connectionRateLimitViolations.rawValue.c_str(),
		    record.landAttackSegmentsDropped.rawValue.c_str(),
		    record.connectionRateLimitDepth.rawValue.c_str());
	}
	case TcpipEventRecord::Kind::Unknown:
	default:
		return {};
	}
}

bool
IsLocalUnicastAddressFromTable(
    const wil::network::socket_address& addr, const MIB_UNICASTIPADDRESS_TABLE* table, DWORD queryError) noexcept
{
	if (queryError != NO_ERROR || table == nullptr)
	{
		return true;
	}

	for (const auto& entry : wil::make_range(table->Table, table->Table + table->NumEntries))
	{
		wil::network::socket_address entry_sockaddr(&entry.Address);
		if (entry_sockaddr == addr)
		{
			return true;
		}
	}
	return false;
}

std::optional<ULONG>
QueryTcpipSessionEventsLost(PCWSTR sessionName) noexcept
{
	if (sessionName == nullptr || sessionName[0] == L'\0')
	{
		return std::nullopt;
	}

	try
	{
		constexpr size_t c_maxNameChars = 1024;
		constexpr size_t c_bufferSize = sizeof(EVENT_TRACE_PROPERTIES) + (2 * c_maxNameChars * sizeof(wchar_t));
		std::vector<uint8_t> buffer(c_bufferSize, 0);

		auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data());
		properties->Wnode.BufferSize = static_cast<ULONG>(buffer.size());
		properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
		properties->LogFileNameOffset =
		    static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + (c_maxNameChars * sizeof(wchar_t)));

		const ULONG status = ControlTraceW(0, sessionName, properties, EVENT_TRACE_CONTROL_QUERY);
		if (status != ERROR_SUCCESS)
		{
			return std::nullopt;
		}

		return properties->EventsLost;
	}
	catch (...)
	{
		return std::nullopt;
	}
}

void
EmitTcpipEventsLostDiagnosticIfAny(const EventSink& sink, PCWSTR sessionName, const TcpipEventsLostQueryFn& queryFn) noexcept
{
	if (!queryFn)
	{
		return;
	}

	std::optional<ULONG> eventsLost;
	try
	{
		eventsLost = queryFn(sessionName);
	}
	catch (...)
	{
		return;
	}

	if (!eventsLost.has_value() || eventsLost.value() == 0)
	{
		return;
	}

	try
	{
		EventDiagnostic diag{};
		diag.code = EventDiagnosticCode::EtwEventsLost;
		diag.count = static_cast<uint64_t>(eventsLost.value());
		const PCWSTR displaySessionName =
		    (sessionName != nullptr && sessionName[0] != L'\0') ? sessionName : c_tcpipTraceSessionName;
		diag.message =
		    wil::str_printf<std::wstring>(L"ETW session '%ls' lost %llu event(s)", displaySessionName, diag.count);
		(void)sink.Enqueue(std::move(diag));
	}
	catch (...)
	{
	}
}

TcpipEventSubscription::TcpipEventSubscription() = default;

TcpipEventSubscription::~TcpipEventSubscription() noexcept
{
	Stop();
}

HRESULT
TcpipEventSubscription::Start(Callback callback, std::wstring sessionName) noexcept
{
	if (m_etwReader)
	{
		return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
	}

	try
	{
		m_sessionName = sessionName.empty() ? std::wstring{c_tcpipTraceSessionName} : std::move(sessionName);
		m_clockReference = CaptureEtwClockReference();
		m_callback = std::move(callback);

		m_etwReader = std::make_unique<ctl::ctEtwReader>(
		    [this](const EVENT_RECORD* pRecord) noexcept
		    {
			    if (pRecord != nullptr && m_callback)
			    {
				    try
				    {
					    m_callback(*pRecord, m_clockReference);
				    }
				    CATCH_LOG()
			    }
		    });

		constexpr GUID tcpipTraceLoggingProvider = {
		    .Data1 = 0x2F07E2EE,
		    .Data2 = 0x15DB,
		    .Data3 = 0x40F1,
		    .Data4 = {0x90, 0xEF, 0x9D, 0x7B, 0xA2, 0x82, 0x18, 0x8A}};

		// flush every 100ms to be more responsive to new events
		HRESULT hr = m_etwReader->StartTraceSession(m_sessionName.c_str(), nullptr, tcpipTraceLoggingProvider);
		if (FAILED(hr))
		{
			m_etwReader.reset();
			m_callback = {};
			return hr;
		}

		hr = m_etwReader->EnableTraceProvidersPerEventId(
		    tcpipTraceLoggingProvider,
		    {c_tcpipEventIdTransportDrop, c_tcpipEventIdNetworkDrop, c_tcpipEventIdFramingDrop});
		if (FAILED(hr))
		{
			m_etwReader->StopTraceSession();
			m_etwReader.reset();
			m_callback = {};
			return hr;
		}

		return S_OK;
	}
	catch (...)
	{
		if (m_etwReader)
		{
			try
			{
				m_etwReader->StopTraceSession();
			}
			catch (...)
			{
			}
			m_etwReader.reset();
		}
		m_callback = {};
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

void
TcpipEventSubscription::Stop(EventSink* sink, const TcpipEventsLostQueryFn& queryFn) noexcept
{
	if (!m_etwReader)
	{
		return;
	}

	auto reader = std::move(m_etwReader);
	try
	{
		(void)reader->FlushTraceSession();
	}
	catch (...)
	{
	}

	if (sink != nullptr)
	{
		EmitTcpipEventsLostDiagnosticIfAny(*sink, m_sessionName.c_str(), queryFn);
	}

	try
	{
		reader->StopTraceSession();
	}
	catch (...)
	{
	}

	m_callback = {};
}

const EtwClockReference&
TcpipEventSubscription::GetClockReference() const noexcept
{
	return m_clockReference;
}

void
ListenForTcpipEvents()
{
	EventCaptureStopper stopper{};
	EventSink sink{
	    [](const EventItem& item) -> HRESULT
	    {
		    if (const auto* tcpip = std::get_if<TcpipEventRecord>(&item.payload))
		    {
			    const std::wstring rendered = RenderTcpipEventConsole(*tcpip);
			    if (!rendered.empty())
			    {
				    std::printf("%ls", rendered.c_str());
			    }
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

	TcpipEventSubscription subscription{};
	std::vector<EventCaptureSource> sources;
	sources.push_back(
	    EventCaptureSource{
	        .name = L"tcpip",
	        .start = [&subscription, &sink]() -> HRESULT
	        {
		        const HRESULT hr = subscription.Start(
		            [&sink](const EVENT_RECORD& record, const EtwClockReference& clockRef) noexcept
		            {
			            try
			            {
				            auto captured = CaptureTcpipEvent(record, clockRef);
				            if (captured.has_value())
				            {
					            sink.Enqueue(std::move(captured.value()));
				            }
			            }
			            CATCH_LOG()
		            },
		            c_tcpipTraceSessionName);
		        if (SUCCEEDED(hr))
		        {
			        std::printf(
			            "\n"
			            "**************************************************************************************\n"
			            "                         Subscribed to TCPIP ETW events                              \n"
			            "                      ( press Ctrl-C to stop processing events )                      \n"
			            "**************************************************************************************\n");
		        }
		        return hr;
	        },
	        .stop =
	            [&subscription, &sink]() noexcept
	        {
		        subscription.Stop(&sink);
	        }});

	const auto result = RunEventCapture(
	    sink,
	    stopper,
	    sources,
	    [](const EventCaptureResult&) -> HRESULT
	    {
		    std::printf("\n**  Exiting  **\n");
		    std::fflush(stdout);
		    return S_OK;
	    });

	THROW_IF_FAILED(result.status);
}