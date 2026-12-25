// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <cstdint>
#include <format>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

#include <winsock2.h>
#include <windows.h>
#include <Objbase.h>
#include <Sddl.h>
#include <nldef.h>

#include <fwpmu.h>

#include "FirewallRules.h"
#include "IpProperties.h"
#include "WfpCounters.h"
#include "WfpEvents.h"

#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

static std::wstring
IpProtocolToString(UINT8 protocol)
{
	switch (protocol)
	{
	case IPPROTO_HOPOPTS:
		return L"(0) HOPOPT";
	case IPPROTO_ICMP:
		return L"(1) ICMP";
	case IPPROTO_IGMP:
		return L"(2) IGMP";
	case IPPROTO_GGP:
		return L"(3) GGP";
	case IPPROTO_IPV4:
		return L"(4) IPv4";
	case IPPROTO_ST:
		return L"(5) ST";
	case IPPROTO_TCP:
		return L"(6) TCP";
	case IPPROTO_CBT:
		return L"(7) CBT";
	case IPPROTO_EGP:
		return L"(8) EGP";
	case IPPROTO_IGP:
		return L"(9) IGP";
	case IPPROTO_PUP:
		return L"(12) PUP";
	case IPPROTO_UDP:
		return L"(17) UDP";
	case IPPROTO_IDP:
		return L"(22) IDP";
	case IPPROTO_RDP:
		return L"(27) RDP";
	case IPPROTO_IPV6:
		return L"(41) IPv6";
	case IPPROTO_ROUTING:
		return L"(43) IPv6-Route";
	case IPPROTO_FRAGMENT:
		return L"(44) IPv6-Frag";
	case IPPROTO_ESP:
		return L"(50) ESP";
	case IPPROTO_AH:
		return L"(51) AH";
	case IPPROTO_ICMPV6:
		return L"(58) ICMPv6";
	case IPPROTO_NONE:
		return L"(59) IPv6-NoNxt";
	case IPPROTO_DSTOPTS:
		return L"(60) IPv6-Opts";
	case IPPROTO_ND:
		return L"(77) ND";
	case IPPROTO_ICLFXBM:
		return L"(78) ICLFXBM";
	case IPPROTO_PIM:
		return L"(103) PIM";
	case IPPROTO_PGM:
		return L"(113) PGM";
	case IPPROTO_L2TP:
		return L"(115) L2TP";
	case IPPROTO_SCTP:
		return L"(132) SCTP";
	case IPPROTO_RAW:
		return L"(255) RAW";
	default:
		return L"<unknown Protocol (" + std::to_wstring(protocol) + L")>";
	}
}

static std::wstring
DirectionToString(UINT32 direction)
{
	switch (direction)
	{
	case 0x00003900L: // FWP_DIRECTION_IN:
		return L"In";

	case 0x00003901L: // FWP_DIRECTION_OUT:
		return L"Out";

	case 0x00003902L: // FWP_DIRECTION_FORWARD:
		return L"Forward";
	}

	return L"(unknown FWP_DIRECTION - " + std::to_wstring(direction) + L")";
}

static std::wstring
ProfileToString(UINT32 profile)
{
	switch (profile)
	{
	case NlincCategoryUnknown:
		return L"Unknown";
	case NlincPublic:
		return L"Public";
	case NlincPrivate:
		return L"Private";
	case NlincDomainAuthenticated:
		return L"DomainAuthenticated";
	}

	return L"(unknown Profile - " + std::to_wstring(profile) + L")";
}

static std::wstring
ReauthReasonToString(UINT32 reauthReason)
{
	if (reauthReason == 0)
	{
		return L"not-reauth";
	}

	std::wstring returnString;
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE)
	{
		returnString += L"POLICY_CHANGE ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_NEW_ARRIVAL_INTERFACE)
	{
		returnString += L"NEW_ARRIVAL_INTERFACE ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_NEW_NEXTHOP_INTERFACE)
	{
		returnString += L"NEW_NEXTHOP_INTERFACE ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_PROFILE_CROSSING)
	{
		returnString += L"PROFILE_CROSSING ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_CLASSIFY_COMPLETION)
	{
		returnString += L"CLASSIFY_COMPLETION ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_IPSEC_PROPERTIES_CHANGED)
	{
		returnString += L"IPSEC_PROPERTIES_CHANGED ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_MID_STREAM_INSPECTION)
	{
		returnString += L"MID_STREAM_INSPECTION ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_SOCKET_PROPERTY_CHANGED)
	{
		returnString += L"SOCKET_PROPERTY_CHANGED ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_NEW_INBOUND_MCAST_BCAST_PACKET)
	{
		returnString += L"NEW_INBOUND_MCAST_BCAST_PACKET ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_EDP_POLICY_CHANGED)
	{
		returnString += L"EDP_POLICY_CHANGED ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_PROXY_HANDLE_CHANGED)
	{
		returnString += L"PROXY_HANDLE_CHANGED ";
	}
	if (reauthReason & FWP_CONDITION_REAUTHORIZE_REASON_CHECK_OFFLOAD)
	{
		returnString += L"CHECK_OFFLOAD ";
	}
	return returnString;
}

// leveraged information from https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml
// and https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml
static std::wstring
PrintIcmpType(UINT8 protocol, UINT16 type)
{
	if (protocol == IPPROTO_ICMP)
	{
		switch (type)
		{
		case 0:
			return L"Echo Reply (0)";
		case 3:
			return L"Destination Unreachable (3)";
		case 4:
			return L"Source Quench [Deprecated] (4)";
		case 5:
			return L"Redirect (5)";
		case 6:
			return L"Alternate Host Address [Deprecated] (6)";
		case 8:
			return L"Echo (8)";
		case 9:
			return L"Router Advertisement (9)";
		case 10:
			return L"Router Solicitation (10)";
		case 11:
			return L"Time Exceeded (11)";
		case 12:
			return L"Parameter Problem (12)";
		case 13:
			return L"Timestamp (13)";
		case 14:
			return L"Timestamp Reply (14)";
		case 15:
			return L"Information Request [Deprecated] (15)";
		case 16:
			return L"Information Reply [Deprecated] (16)";
		case 17:
			return L"Address Mask Request [Deprecated] (17)";
		case 18:
			return L"Address Mask Reply [Deprecated] (18)";
		case 19:
			return L"Reserved (for Security) (19)";
		case 20:
		case 21:
		case 22:
		case 23:
		case 24:
		case 25:
		case 26:
		case 27:
		case 28:
		case 29:
			return L"Reserved (for Robustness Experiment) (" + std::to_wstring(type) + L")";
		case 30:
			return L"Traceroute [Deprecated] (30)";
		case 31:
			return L"Datagram Conversion Error [Deprecated] (31)";
		case 32:
			return L"Mobile Host Redirect [Deprecated] (32)";
		case 33:
			return L"IPv6 Where-Are-You [Deprecated] (33)";
		case 34:
			return L"IPv6 I-Am-Here [Deprecated] (34)";
		case 35:
			return L"Mobile Registration Request [Deprecated] (35)";
		case 36:
			return L"Mobile Registration Reply [Deprecated] (36)";
		case 37:
			return L"Domain Name Request [Deprecated] (37)";
		case 38:
			return L"Domain Name Reply [Deprecated] (38)";
		case 39:
			return L"SKIP [Deprecated] (39)";
		case 40:
			return L"Photuris (40)";
		case 41:
			return L"ICMP messages utilized by experimental mobility protocols such as Seamoby (41)";
		case 42:
			return L"Extended Echo Request (42)";
		case 43:
			return L"Extended Echo Reply (43)";
		case 253:
			return L"RFC3692-style Experiment 1 (253)";
		case 254:
			return L"RFC3692-style Experiment 2 (254)";
		case 255:
			return L"Reserved (255)";
		default:
			if (type == 1 || type == 2 || type == 7 || type >= 44 && type <= 252)
			{
				return L"Unassigned (" + std::to_wstring(type) + L")";
			}
		}
		return L"Unknown ICMP Type (" + std::to_wstring(type) + L")";
	}
	if (protocol == IPPROTO_ICMPV6)
	{
		switch (type)
		{
		case 0:
			return L"Reserved (0)";
		case 1:
			return L"Destination Unreachable (1)";
		case 2:
			return L"Packet Too Big (2)";
		case 3:
			return L"Time Exceeded (3)";
		case 4:
			return L"Parameter Problem (4)";
		case 100:
			return L"Private experimentation (100)";
		case 101:
			return L"Private experimentation (101)";
		case 127:
			return L"Reserved for expansion of ICMPv6 error messages (127)";
		case 128:
			return L"Echo Request (128)";
		case 129:
			return L"Echo Reply (129)";
		case 130:
			return L"Multicast Listener Query (130)";
		case 131:
			return L"Multicast Listener Report (131)";
		case 132:
			return L"Multicast Listener Done (132)";
		case 133:
			return L"Router Solicitation (133)";
		case 134:
			return L"Router Advertisement (134)";
		case 135:
			return L"Neighbor Solicitation (135)";
		case 136:
			return L"Neighbor Advertisement (136)";
		case 137:
			return L"Redirect Message (137)";
		case 138:
			return L"Router Renumbering (138)";
		case 139:
			return L"ICMP Node Information Query (139)";
		case 140:
			return L"ICMP Node Information Response (140)";
		case 141:
			return L"Inverse Neighbor Discovery Solicitation Message (141)";
		case 142:
			return L"Inverse Neighbor Discovery Advertisement Message (142)";
		case 143:
			return L"Version 2 Multicast Listener Report (143)";
		case 144:
			return L"Home Agent Address Discovery Request Message (144)";
		case 145:
			return L"Home Agent Address Discovery Reply Message (145)";
		case 146:
			return L"Mobile Prefix Solicitation (146)";
		case 147:
			return L"Mobile Prefix Advertisement (147)";
		case 148:
			return L"Certification Path Solicitation Message (148)";
		case 149:
			return L"Certification Path Advertisement Message (149)";
		case 150:
			return L"ICMP messages utilized by experimental mobility protocols such as Seamoby (150)";
		case 151:
			return L"Multicast Router Advertisement (151)";
		case 152:
			return L"Multicast Router Solicitation (152)";
		case 153:
			return L"Multicast Router Termination (153)";
		case 154:
			return L"FMIPv6 Messages (154)";
		case 155:
			return L"RPL Control Message (155)";
		case 156:
			return L"ILNPv6 Locator Update Message (156)";
		case 157:
			return L"Duplicate Address Request (157)";
		case 158:
			return L"Duplicate Address Confirmation (158)";
		case 159:
			return L"MPL Control Message (159)";
		case 160:
			return L"Extended Echo Request (160)";
		case 161:
			return L"Extended Echo Reply (161)";
		case 200:
			return L"Private experimentation (200)";
		case 201:
			return L"Private experimentation (201)";
		case 255:
			return L"Reserved for expansion of ICMPv6 informational messages (255)";
		default:
			if ((type >= 5 && type <= 99) || (type >= 102 && type <= 126) || (type >= 162 && type <= 199) ||
			    (type >= 202 && type <= 254))
			{
				return L"Unassigned (" + std::to_wstring(type) + L")";
			}
		}
	}
	return L"Unknown ICMPv6 Type (" + std::to_wstring(type) + L")";
}

static std::wstring
PrintIcmpCode(UINT8 protocol, UINT16 type, UINT16 code)
{
	if (protocol == IPPROTO_ICMP)
	{
		switch (type)
		{
		case 3: // Destination Unreachable
		{
			switch (code)
			{
			case 0:
				return L"Net Unreachable (0)";
			case 1:
				return L"Host Unreachable (1)";
			case 2:
				return L"Protocol Unreachable (2)";
			case 3:
				return L"Port Unreachable (3)";
			case 4:
				return L"Fragmentation Needed and Don't Fragment was Set (4)";
			case 5:
				return L"Source Route Failed (5)";
			case 6:
				return L"Destination Network Unknown (6)";
			case 7:
				return L"Destination Host Unknown (7)";
			case 8:
				return L"Source Host Isolated (8)";
			case 9:
				return L"Communication with Destination Network is Administratively Prohibited (9)";
			case 10:
				return L"Communication with Destination Host is Administratively Prohibited (10)";
			case 11:
				return L"Destination Network Unreachable for Type of Service (11)";
			case 12:
				return L"Destination Host Unreachable for Type of Service (12)";
			case 13:
				return L"Communication Administratively Prohibited (13)";
			case 14:
				return L"Host Precedence Violation (14)";
			case 15:
				return L"Precedence cutoff in effect (15)";
			}
			break;
		}
		case 5: // Redirect
		{
			switch (code)
			{
			case 0:
				return L"Redirect Datagram for the Network (0)";
			case 1:
				return L"Redirect Datagram for the Host (1)";
			case 2:
				return L"Redirect Datagram for the Type of Service and Network (2)";
			case 3:
				return L"Redirect Datagram for the Type of Service and Host (3)";
			}
			break;
		}
		case 9: // Router Advertisement
		{
			switch (code)
			{
			case 0:
				return L"Normal router advertisement (0)";
			case 16:
				return L"Does not route common traffic (16)";
			}
			break;
		}
		case 11: // Time Exceeded
		{
			switch (code)
			{
			case 0:
				return L"Time to Live exceeded in Transit (0)";
			case 1:
				return L"Fragment Reassembly Time Exceeded (1)";
			}
			break;
		}
		case 12: // Parameter Problem
		{
			switch (code)
			{
			case 0:
				return L"Pointer indicates the error (0)";
			case 1:
				return L"Missing a Required Option (1)";
			case 2:
				return L"Bad Length (2)";
			}
			break;
		}
		case 40: // Photuris
		{
			switch (code)
			{
			case 0:
				return L"Bad SPI (0)";
			case 1:
				return L"Authentication Failed (1)";
			case 2:
				return L"Decompression Failed (2)";
			case 3:
				return L"Decryption Failed (3)";
			case 4:
				return L"Need Authentication (4)";
			case 5:
				return L"Need Authorization (5)";
			}
			break;
		}
		case 43: // Extended Echo Reply
		{
			switch (code)
			{
			case 0:
				return L"No Error (0)";
			case 1:
				return L"Malformed Query (1)";
			case 2:
				return L"No Such Interface (2)";
			case 3:
				return L"No Such Table Entry (3)";
			case 4:
				return L"Multiple Interfaces Satisfy Query (4)";
			}
			if (code >= 5 && code <= 255)
			{
				return L"Unassigned (" + std::to_wstring(code) + L")";
			}
			break;
		}
		} // switch (type)
		return L"Unknown Code (" + std::to_wstring(code) + L")";
	}
	if (protocol == IPPROTO_ICMPV6)
	{
		switch (type)
		{
		case 1: // Destination Unreachable
		{
			switch (code)
			{
			case 0:
				return L"No route to destination (0)";
			case 1:
				return L"Communication with destination administratively prohibited (1)";
			case 2:
				return L"Beyond scope of source address (2)";
			case 3:
				return L"Address unreachable (3)";
			case 4:
				return L"Port unreachable (4)";
			case 5:
				return L"Source address failed ingress/egress policy (5)";
			case 6:
				return L"Reject route to destination (6)";
			case 7:
				return L"Error in Source Routing Header (7)";
			case 8:
				return L"Headers too long (8)";
			case 9:
				return L"Error in P-Route (9)";
			}
			break;
		}
		case 3: // Time Exceeded
		{
			switch (code)
			{
			case 0:
				return L"Hop limit exceeded in transit (0)";
			case 1:
				return L"Fragment reassembly time exceeded (1)";
			}
			break;
		}
		case 4: // Parameter Problem
		{
			switch (code)
			{
			case 0:
				return L"Erroneous header field encountered (0)";
			case 1:
				return L"Unrecognized Next Header type encountered (1)";
			case 2:
				return L"Unrecognized IPv6 option encountered (2)";
			case 3:
				return L"IPv6 First Fragment has incomplete IPv6 Header Chain (3)";
			case 4:
				return L"SR Upper-layer Header Error (4)";
			case 5:
				return L"Unrecognized Next Header type encountered by intermediate node (5)";
			case 6:
				return L"Extension header too big (6)";
			case 7:
				return L"Extension header chain too long (7)";
			case 8:
				return L"Too many extension headers (8)";
			case 9:
				return L"Too many options in extension header (9)";
			case 10:
				return L"Option too big (10)";
			}
			break;
		}
		case 138: // Router Renumbering
		{
			switch (code)
			{
			case 0:
				return L"Router Renumbering Command (0)";
			case 1:
				return L"Router Renumbering Result (1)";
			case 255:
				return L"Sequence Number Reset (255)";
			}
			break;
		}
		case 139: // ICMP Node Information Query
		{
			switch (code)
			{
			case 0:
				return L"Data field contains an IPv6 address (0)";
			case 1:
				return L"Data field contains a name (1)";
			case 2:
				return L"Data field contains an IPv4 address (2)";
			}
			break;
		}
		case 140: // ICMP Node Information Response
		{
			switch (code)
			{
			case 0:
				return L"A successful reply (0)";
			case 1:
				return L"The Responder refuses to supply the answer (1)";
			case 2:
				return L"The Qtype of the Query is unknown to the Responder (2)";
			}
			break;
		}
		case 157: // Duplicate Address Request
		{
			switch (code)
			{
			case 0:
				return L"DAR message (0)";
			case 1:
				return L"EDAR message with 64-bit ROVR field (1)";
			case 2:
				return L"EDAR message with 128-bit ROVR field (2)";
			case 3:
				return L"EDAR message with 192-bit ROVR field (3)";
			case 4:
				return L"EDAR message with 256-bit ROVR field (4)";
			}
			if (code >= 5 && code <= 15)
			{
				return L"Unassigned (" + std::to_wstring(code) + L")";
			}
			break;
		}
		case 158: // Duplicate Address Confirmation
		{
			switch (code)
			{
			case 0:
				return L"DAC message (0)";
			case 1:
				return L"EDAC message with 64-bit ROVR field (1)";
			case 2:
				return L"EDAC message with 128-bit ROVR field (2)";
			case 3:
				return L"EDAC message with 192-bit ROVR field (3)";
			case 4:
				return L"EDAC message with 256-bit ROVR field (4)";
			}
			if (code >= 5 && code <= 15)
			{
				return L"Unassigned (" + std::to_wstring(code) + L")";
			}
			break;
		}
		case 160:
		{
			if (code == 0)
			{
				return L"No Error (0)";
			}
			if (code >= 1 && code <= 255)
			{
				return L"Unassigned (" + std::to_wstring(code) + L")";
			}
			break;
		}
		case 161:
		{
			switch (code)
			{
			case 0:
				return L"No Error (0)";
			case 1:
				return L"Malformed Query (1)";
			case 2:
				return L"No Such Interface (2)";
			case 3:
				return L"No Such Table Entry (3)";
			case 4:
				return L"Multiple Interfaces Satisfy Query (4)";
			}
			if (code >= 5 && code <= 255)
			{
				return L"Unassigned (" + std::to_wstring(code) + L")";
			}
			break;
		}
		} // switch (type)
		return L"Unknown Code (" + std::to_wstring(code) + L")";
	}

	FAIL_FAST();
}

std::wstring
RenderWfpEventTypeConsole(FWPM_NET_EVENT_TYPE type)
{
	switch (type)
	{
	case FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE:
		return L"  - Type: IKEEXT_MM_FAILURE\n";
	case FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE:
		return L"  - Type: IKEEXT_QM_FAILURE\n";
	case FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE:
		return L"  - Type: IKEEXT_EM_FAILURE\n";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP:
		return L"  - Type: CLASSIFY_DROP\n";
	case FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP:
		return L"  - Type: IPSEC_KERNEL_DROP\n";
	case FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP:
		return L"  - Type: IPSEC_DOSP_DROP\n";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW:
		return L"  - Type: CLASSIFY_ALLOW\n";
	case FWPM_NET_EVENT_TYPE_CAPABILITY_DROP:
		return L"  - Type: CAPABILITY_DROP\n";
	case FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW:
		return L"  - Type: CAPABILITY_ALLOW\n";
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC:
		return L"  - Type: CLASSIFY_DROP_MAC\n";
	case FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL:
		return L"  - Type: LPM_PACKET_ARRIVAL\n";
	case FWPM_NET_EVENT_TYPE_MAX:
	default:
		return L"  - Type: (unknown FWPM_NET_EVENT_TYPE - " + std::to_wstring(type) + L")\n";
	}
}

std::wstring
PrintNetEventType(const FWPM_NET_EVENT5* net_event)
{
	return RenderWfpEventTypeConsole(net_event->type);
}

WfpEventHeaderRecord
CaptureWfpEventHeader(const FWPM_NET_EVENT5& net_event)
{
	WfpEventHeaderRecord header{};
	header.flags = net_event.header.flags;
	header.timeStamp = net_event.header.timeStamp;
	header.ipVersion = net_event.header.ipVersion;
	header.addressFamily = net_event.header.addressFamily;
	header.ipProtocol = net_event.header.ipProtocol;
	header.localPort = net_event.header.localPort;
	header.remotePort = net_event.header.remotePort;
	header.scopeId = net_event.header.scopeId;
	header.policyFlags = net_event.header.policyFlags;

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)
	{
		if (net_event.header.ipVersion == FWP_IP_VERSION_V4)
		{
			in_addr local_inaddr{};
			// the UINT32 is in host-byte order, so must convert it to network-byte order
			local_inaddr.s_addr = ntohl(net_event.header.localAddrV4);
			memcpy(header.localAddrBytes.data(), &local_inaddr, sizeof(local_inaddr));

			if (const auto findFn = detail::g_findIpv4InterfaceAnnotation.load(std::memory_order_acquire);
			    findFn != nullptr)
			{
				header.localInterface = findFn(local_inaddr);
			}
			else
			{
				header.fallbackLocalInterfaceText = PrintIPInterfaceInfo(15, local_inaddr);
			}
		}
		else if (net_event.header.ipVersion == FWP_IP_VERSION_V6)
		{
			in6_addr local_in6addr{};
			static_assert(
			    sizeof(local_in6addr.u.Byte) == sizeof(net_event.header.localAddrV6),
			    "localAddrV6 size does not match in6_addr size");
			memcpy(&local_in6addr.u.Byte, &net_event.header.localAddrV6, sizeof(local_in6addr));
			memcpy(header.localAddrBytes.data(), &local_in6addr.u.Byte, sizeof(local_in6addr));

			if (const auto findFn = detail::g_findIpv6InterfaceAnnotation.load(std::memory_order_acquire);
			    findFn != nullptr)
			{
				header.localInterface = findFn(local_in6addr);
			}
			else
			{
				header.fallbackLocalInterfaceText = PrintIPInterfaceInfo(15, local_in6addr);
			}
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET)
	{
		if (net_event.header.ipVersion == FWP_IP_VERSION_V4)
		{
			const ULONG fixed_address = ntohl(net_event.header.remoteAddrV4);
			memcpy(header.remoteAddrBytes.data(), &fixed_address, sizeof(fixed_address));
		}
		else if (net_event.header.ipVersion == FWP_IP_VERSION_V6)
		{
			static_assert(
			    sizeof(header.remoteAddrBytes) == sizeof(net_event.header.remoteAddrV6),
			    "remoteAddrV6 size does not match remoteAddrBytes size");
			memcpy(
			    header.remoteAddrBytes.data(),
			    &net_event.header.remoteAddrV6,
			    sizeof(net_event.header.remoteAddrV6));
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET)
	{
		if (net_event.header.appId.size > 0 && net_event.header.appId.data)
		{
			header.hasAppId = true;
			header.appIdBlob.assign(
			    net_event.header.appId.data,
			    net_event.header.appId.data + net_event.header.appId.size);
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_USER_ID_SET)
	{
		if (net_event.header.userId)
		{
			header.hasUserId = true;
			wil::unique_hlocal_string sid_string;
			if (!ConvertSidToStringSidW(net_event.header.userId, &sid_string))
			{
				const auto gle = GetLastError();
				header.userSidConvertFailed = true;
				header.userSidConvertError = HRESULT_FROM_WIN32(gle);
			}
			else
			{
				header.userIdSid = sid_string.get();

				std::wstring localUserOwnerName;
				DWORD localUserOwnerNameSize = 0;
				std::wstring localUserDomainName;
				DWORD cchReferencedDomainName = 0;
				SID_NAME_USE sid_name_use{SidTypeUnknown};
				if (!LookupAccountSidW(
				        nullptr,
				        net_event.header.userId,
				        localUserOwnerName.data(),
				        &localUserOwnerNameSize,
				        localUserDomainName.data(),
				        &cchReferencedDomainName,
				        &sid_name_use))
				{
					if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
					{
						localUserOwnerName.resize(localUserOwnerNameSize);
						localUserDomainName.resize(cchReferencedDomainName);

						if (!LookupAccountSidW(
						        nullptr,
						        net_event.header.userId,
						        localUserOwnerName.data(),
						        &localUserOwnerNameSize,
						        localUserDomainName.data(),
						        &cchReferencedDomainName,
						        &sid_name_use))
						{
							const auto gle = GetLastError();
							header.userLookupError = HRESULT_FROM_WIN32(gle);
							header.userLookupFailedFirstCall = false;
						}
						else
						{
							std::erase_if(
							    localUserOwnerName,
							    [](const auto ch)
							    {
								    return ch == L'\0';
							    });
							std::erase_if(
							    localUserDomainName,
							    [](const auto ch)
							    {
								    return ch == L'\0';
							    });
							header.userName = std::move(localUserOwnerName);
							header.userDomain = std::move(localUserDomainName);
						}
					}
					else
					{
						const auto gle = GetLastError();
						header.userLookupError = HRESULT_FROM_WIN32(gle);
						header.userLookupFailedFirstCall = true;
					}
				}
				else
				{
					// unexpected first-call success with 0-byte buffers
					header.userLookupError = E_UNEXPECTED;
					header.userLookupFailedFirstCall = true;
				}
			}
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET)
	{
		if (net_event.header.packageSid)
		{
			header.hasPackageSid = true;
			wil::unique_hlocal_string sid_string;
			if (ConvertSidToStringSidW(net_event.header.packageSid, &sid_string))
			{
				header.packageSid = sid_string.get();
			}
			else
			{
				const auto gle = GetLastError();
				header.packageSidConvertFailed = true;
				header.packageSidConvertError = HRESULT_FROM_WIN32(gle);
			}
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_ENTERPRISE_ID_SET)
	{
		if (net_event.header.enterpriseId)
		{
			header.hasEnterpriseId = true;
			header.enterpriseId = net_event.header.enterpriseId;
		}
	}

	if (net_event.header.flags & FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET)
	{
		if (net_event.header.effectiveName.size > 0 && net_event.header.effectiveName.data)
		{
			header.hasEffectiveName = true;
			header.effectiveNameBlob.assign(
			    net_event.header.effectiveName.data,
			    net_event.header.effectiveName.data + net_event.header.effectiveName.size);
		}
	}

	return header;
}

std::wstring
RenderWfpEventHeaderConsole(const WfpEventHeaderRecord& header)
{
	std::wstring result;

	// TimeStamp
	SYSTEMTIME system_time{};
	SYSTEMTIME local_time{};
	if (FileTimeToSystemTime(&header.timeStamp, &system_time) &&
	    SystemTimeToTzSpecificLocalTime(nullptr, &system_time, &local_time))
	{
		result += L"  - TimeStamp: " + std::to_wstring(local_time.wMonth) + L"/" + std::to_wstring(local_time.wDay) +
		          L"/" + std::to_wstring(local_time.wYear) + L"  " + std::to_wstring(local_time.wHour) + L":" +
		          std::to_wstring(local_time.wMinute) + L":" + std::to_wstring(local_time.wSecond) + L"\n";
	}
	else
	{
		result += L"  - TimeStamp: (invalid timestamp)\n";
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET)
	{
		result += L"    Reauthorization Event\n";
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_IP_VERSION_SET)
	{
		result += L"    IPVersion: ";
		switch (header.ipVersion)
		{
		case FWP_IP_VERSION_V4:
			result += L"IPv4";
			break;
		case FWP_IP_VERSION_V6:
			result += L"IPv6";
			break;
		case FWP_IP_VERSION_NONE:
			result += L"IP_VERSION_NONE";
			// Address Family is only set for FWP_IP_VERSION_NONE
			result += L"    AddressFamily: " + std::to_wstring(header.addressFamily);
			break;
		default:
			result += L"(unknown ipVersion - " + std::to_wstring(header.ipVersion) + L")";
			break;
		}
		result += L'\n';
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET)
	{
		result += L"    IPProtocol: " + IpProtocolToString(header.ipProtocol) + L"\n";
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)
	{
		result += L"    LocalAddr: ";

		if (header.ipVersion == FWP_IP_VERSION_V4)
		{
			in_addr local_inaddr{};
			memcpy(&local_inaddr, header.localAddrBytes.data(), sizeof(local_inaddr));

			WCHAR result_buf[17]{}; // documented to be large enough for a IPv4 address string
			if (RtlIpv4AddressToStringW(&local_inaddr, result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		else if (header.ipVersion == FWP_IP_VERSION_V6)
		{
			in6_addr local_in6addr{};
			memcpy(&local_in6addr.u.Byte, header.localAddrBytes.data(), sizeof(local_in6addr));

			WCHAR result_buf[47]{}; // documented to be large enough for a IPv6 address string
			if (RtlIpv6AddressToStringW(&local_in6addr, result_buf) != nullptr)
			{
				result += result_buf;
				if (header.scopeId != 0)
				{
					result += L"%" + std::to_wstring(header.scopeId);
				}
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		else
		{
			result += L"(unknown IPVersion for the local address " + std::to_wstring(header.ipVersion) + L")";
		}

		if (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)
		{
			if (header.ipProtocol == IPPROTO_ICMP || header.ipProtocol == IPPROTO_ICMPV6)
			{
				// ICMP/ICMPv6 does not have ports - but the port fields are used to communicate Type and Code
				// LocalPort == ICMP Type
				// RemotePort == ICMP Code
			}
			else
			{
				result += L" : " + std::to_wstring(header.localPort);
			}
		}
		result += L'\n';

		// print the interface information for this address
		// 15 == number of spaces so it lines up with the address above - "LocalAddr: "
		if (header.ipVersion == FWP_IP_VERSION_V4 || header.ipVersion == FWP_IP_VERSION_V6)
		{
			if (header.localInterface.has_value())
			{
				result += FormatInterfaceAnnotation(15, header.localInterface.value());
			}
			else if (header.fallbackLocalInterfaceText.has_value())
			{
				result += header.fallbackLocalInterfaceText.value();
			}
		}
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET)
	{
		result += L"    RemoteAddr: ";
		if (header.ipVersion == FWP_IP_VERSION_V4)
		{
			in_addr remote_inaddr{};
			memcpy(&remote_inaddr, header.remoteAddrBytes.data(), sizeof(remote_inaddr));

			WCHAR result_buf[17]{}; // documented to be large enough for a IPv4 address string
			if (RtlIpv4AddressToStringW(&remote_inaddr, result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		else if (header.ipVersion == FWP_IP_VERSION_V6)
		{
			in6_addr remote_in6addr{};
			memcpy(&remote_in6addr.u.Byte, header.remoteAddrBytes.data(), sizeof(remote_in6addr));

			WCHAR result_buf[47]{}; // documented to be large enough for a IPv6 address string
			if (RtlIpv6AddressToStringW(&remote_in6addr, result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		else
		{
			result += L"(unknown IPVersion for the remote address " + std::to_wstring(header.ipVersion) + L")";
		}

		if (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET)
		{
			if (header.ipProtocol == IPPROTO_ICMP || header.ipProtocol == IPPROTO_ICMPV6)
			{
				// ICMP/ICMPv6 does not have ports - but the port fields are used to communicate Type and Code
				// LocalPort == ICMP Type
				// RemotePort == ICMP Code
			}
			else
			{
				result += L" : " + std::to_wstring(header.remotePort);
			}
		}
		result += L'\n';
	}

	if (header.ipProtocol == IPPROTO_ICMP || header.ipProtocol == IPPROTO_ICMPV6)
	{
		// ICMP/ICMPv6 does not have ports - but the port fields are used to communicate Type and Code
		// LocalPort == ICMP Type
		// RemotePort == ICMP Code
		if (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)
		{
			result += L"    ICMP Type: " + PrintIcmpType(header.ipProtocol, header.localPort);
			result += L'\n';
		}
		else
		{
			if (header.localPort != 0)
			{
				result += L"    ICMP Type (event flag not set): " + PrintIcmpType(header.ipProtocol, header.localPort);
				result += L'\n';
			}
		}
		if (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET)
		{
			result += L"    ICMP Code: " + PrintIcmpCode(header.ipProtocol, header.localPort, header.remotePort);
			result += L'\n';
		}
		else
		{
			if (header.remotePort != 0)
			{
				result += L"    ICMP Code (event flag not set): " +
				          PrintIcmpCode(header.ipProtocol, header.localPort, header.remotePort);
				result += L'\n';
			}
		}
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET)
	{
		result += L"    AppId: ";
		if (header.hasAppId && !header.appIdBlob.empty())
		{
			std::wstring appid_string(
			    reinterpret_cast<const wchar_t*>(header.appIdBlob.data()),
			    header.appIdBlob.size() / sizeof(wchar_t));
			std::erase_if(
			    appid_string,
			    [](const auto ch)
			    {
				    return ch == L'\0';
			    }); // Remove any embedded nulls

			result += GetEscapedConsoleText(appid_string);
		}
		else
		{
			result += L"(null AppId)";
		}
		result += L'\n';
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_USER_ID_SET)
	{
		result += L"    UserId: ";
		if (header.hasUserId)
		{
			if (header.userSidConvertFailed)
			{
				result += wil::str_printf<std::wstring>(
				    L"Failed to convert UserId SID to string (0x%lx)",
				    header.userSidConvertError);
			}
			else if (FAILED(header.userLookupError))
			{
				result += wil::str_printf<std::wstring>(
				    L"LookupAccountSidW(%ls) failed (0x%08X)",
				    header.userIdSid.c_str(),
				    static_cast<uint32_t>(header.userLookupError));
			}
			else if (header.userName.has_value())
			{
				const auto& domain = header.userDomain.has_value() ? header.userDomain.value() : std::wstring{};
				if (domain.empty())
				{
					result += wil::str_printf<std::wstring>(
					    L"%ls (%ls)",
					    GetEscapedConsoleText(header.userName.value()).c_str(),
					    header.userIdSid.c_str());
				}
				else
				{
					result += wil::str_printf<std::wstring>(
					    L"%ls\\%ls (%ls)",
					    GetEscapedConsoleText(domain).c_str(),
					    GetEscapedConsoleText(header.userName.value()).c_str(),
					    header.userIdSid.c_str());
				}
			}
		}
		else
		{
			result += L"(null UserId)";
		}
		result += L'\n';
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET)
	{
		result += L"    PackageSid: ";
		if (header.hasPackageSid)
		{
			if (header.packageSidConvertFailed)
			{
				result += wil::str_printf<std::wstring>(
				    L"ConvertSidToStringSidW failed to convert Package SID to string. Error: 0x%lx",
				    header.packageSidConvertError);
			}
			else
			{
				result += header.packageSid;
				if (header.packageSid == L"S-1-0-0")
				{
					result += L" (null PackageSid)";
				}
			}
		}
		else
		{
			result += L"(null PackageSid)";
		}
		result += L'\n';
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_ENTERPRISE_ID_SET)
	{
		if (header.hasEnterpriseId)
		{
			result += L"    EnterpriseId: " + GetEscapedConsoleText(header.enterpriseId) + L"\n";
		}
		else
		{
			result += L"    EnterpriseId: (null EnterpriseId)\n";
		}
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_POLICY_FLAGS_SET)
	{
		result += std::format(L"    PolicyFlags: 0x{:x}\n", header.policyFlags);
	}

	if (header.flags & FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET)
	{
		if (header.hasEffectiveName && !header.effectiveNameBlob.empty())
		{
			std::wstring effective_name_string(
			    reinterpret_cast<const wchar_t*>(header.effectiveNameBlob.data()),
			    header.effectiveNameBlob.size() / sizeof(wchar_t));
			std::erase_if(
			    effective_name_string,
			    [](const auto ch)
			    {
				    return ch == L'\0';
			    }); // Remove any embedded nulls

			result += L"    EffectiveName: " + GetEscapedConsoleText(effective_name_string) + L"\n";
		}
		else
		{
			result += L"    EffectiveName: (null EffectiveName)\n";
		}
	}

	return result;
}

std::wstring
PrintNetEventHeader(const FWPM_NET_EVENT5* net_event)
{
	return RenderWfpEventHeaderConsole(CaptureWfpEventHeader(*net_event));
}

WfpIkeMmFailureDetail
CaptureWfpIkeMmFailure(const FWPM_NET_EVENT_IKEEXT_MM_FAILURE2& event)
{
	WfpIkeMmFailureDetail detail{};
	detail.failureErrorCode = event.failureErrorCode;
	detail.failurePoint = event.failurePoint;
	detail.flags = event.flags;
	detail.keyingModuleType = event.keyingModuleType;
	detail.mmState = event.mmState;
	detail.saRole = event.saRole;
	detail.mmAuthMethod = event.mmAuthMethod;
	memcpy(detail.endCertHash.data(), event.endCertHash, sizeof(event.endCertHash));
	detail.mmId = event.mmId;
	detail.mmFilterId = event.mmFilterId;

	if (event.localPrincipalNameForAuth)
	{
		detail.localPrincipalNameForAuth = event.localPrincipalNameForAuth;
	}
	if (event.remotePrincipalNameForAuth)
	{
		detail.remotePrincipalNameForAuth = event.remotePrincipalNameForAuth;
	}

	detail.numLocalPrincipalGroupSids = event.numLocalPrincipalGroupSids;
	if (event.numLocalPrincipalGroupSids > 0 && event.localPrincipalGroupSids)
	{
		detail.localPrincipalGroupSids.reserve(event.numLocalPrincipalGroupSids);
		for (UINT32 i = 0; i < event.numLocalPrincipalGroupSids; ++i)
		{
			if (event.localPrincipalGroupSids[i])
			{
				detail.localPrincipalGroupSids.emplace_back(event.localPrincipalGroupSids[i]);
			}
			else
			{
				detail.localPrincipalGroupSids.emplace_back(std::nullopt);
			}
		}
	}

	detail.numRemotePrincipalGroupSids = event.numRemotePrincipalGroupSids;
	if (event.numRemotePrincipalGroupSids > 0 && event.remotePrincipalGroupSids)
	{
		detail.remotePrincipalGroupSids.reserve(event.numRemotePrincipalGroupSids);
		for (UINT32 i = 0; i < event.numRemotePrincipalGroupSids; ++i)
		{
			if (event.remotePrincipalGroupSids[i])
			{
				detail.remotePrincipalGroupSids.emplace_back(event.remotePrincipalGroupSids[i]);
			}
			else
			{
				detail.remotePrincipalGroupSids.emplace_back(std::nullopt);
			}
		}
	}

	if (event.providerContextKey)
	{
		detail.providerContextKey = *event.providerContextKey;
	}

	return detail;
}

std::wstring
RenderWfpIkeMmFailureConsole(const WfpIkeMmFailureDetail& event)
{
	std::wstring result;

	result += L"    FailureErrorCode: " +
	          wil::str_printf<std::wstring>(L"0x%lx", HRESULT_FROM_WIN32(event.failureErrorCode)) + L"\n";
	result += L"    FailurePoint: " + std::to_wstring(event.failurePoint) + L"\n";
	result += std::format(L"    Flags: 0x{:x}\n", event.flags);
	result += L"    KeyingModuleType: " + std::to_wstring(event.keyingModuleType) + L"\n";
	result += L"    MmState: " + std::to_wstring(event.mmState) + L"\n";
	result += L"    SaRole: " + std::to_wstring(event.saRole) + L"\n";
	result += L"    MmAuthMethod: " + std::to_wstring(event.mmAuthMethod) + L"\n";

	result += L"    EndCertHash: ";
	for (const unsigned char i : event.endCertHash)
	{
		WCHAR buf[4];
		swprintf_s(buf, L"%02x", i);
		result += buf;
	}
	result += L'\n';

	result += L"    MmId: " + std::to_wstring(event.mmId) + L"\n";
	result += L"    MmFilterId: " + std::to_wstring(event.mmFilterId) + L"\n";

	if (event.localPrincipalNameForAuth.has_value())
	{
		result +=
		    L"    LocalPrincipalNameForAuth: " + GetEscapedConsoleText(event.localPrincipalNameForAuth.value()) + L"\n";
	}

	if (event.remotePrincipalNameForAuth.has_value())
	{
		result += L"    RemotePrincipalNameForAuth: " +
		          GetEscapedConsoleText(event.remotePrincipalNameForAuth.value()) + L"\n";
	}

	result += L"    NumLocalPrincipalGroupSids: " + std::to_wstring(event.numLocalPrincipalGroupSids) + L"\n";
	for (size_t i = 0; i < event.localPrincipalGroupSids.size(); ++i)
	{
		if (event.localPrincipalGroupSids[i].has_value())
		{
			result += L"      LocalPrincipalGroupSid[" + std::to_wstring(i) + L"]: " +
			          GetEscapedConsoleText(event.localPrincipalGroupSids[i].value()) + L"\n";
		}
	}

	result += L"    NumRemotePrincipalGroupSids: " + std::to_wstring(event.numRemotePrincipalGroupSids) + L"\n";
	for (size_t i = 0; i < event.remotePrincipalGroupSids.size(); ++i)
	{
		if (event.remotePrincipalGroupSids[i].has_value())
		{
			result += L"      RemotePrincipalGroupSid[" + std::to_wstring(i) + L"]: " +
			          GetEscapedConsoleText(event.remotePrincipalGroupSids[i].value()) + L"\n";
		}
	}

	if (event.providerContextKey.has_value())
	{
		WCHAR guid_str[40];
		StringFromGUID2(event.providerContextKey.value(), guid_str, 40);
		result += L"    ProviderContextKey: " + std::wstring(guid_str) + L"\n";
	}

	return result;
}

std::wstring
PrintNetEventIkeExtMmFailure(const FWPM_NET_EVENT_IKEEXT_MM_FAILURE2* event)
{
	return RenderWfpIkeMmFailureConsole(CaptureWfpIkeMmFailure(*event));
}

WfpIkeQmFailureDetail
CaptureWfpIkeQmFailure(const FWPM_NET_EVENT_IKEEXT_QM_FAILURE1& event)
{
	WfpIkeQmFailureDetail detail{};
	detail.failureErrorCode = event.failureErrorCode;
	detail.failurePoint = event.failurePoint;
	detail.keyingModuleType = event.keyingModuleType;
	detail.qmState = event.qmState;
	detail.saRole = event.saRole;
	detail.saTrafficType = event.saTrafficType;
	detail.qmFilterId = event.qmFilterId;
	detail.mmSaLuid = event.mmSaLuid;
	detail.mmProviderContextKey = event.mmProviderContextKey;
	return detail;
}

std::wstring
RenderWfpIkeQmFailureConsole(const WfpIkeQmFailureDetail& event)
{
	std::wstring result;

	result += L"    FailureErrorCode: " +
	          wil::str_printf<std::wstring>(L"0x%lx", HRESULT_FROM_WIN32(event.failureErrorCode)) + L"\n";
	result += L"    FailurePoint: " + std::to_wstring(event.failurePoint) + L"\n";
	result += L"    KeyingModuleType: " + std::to_wstring(event.keyingModuleType) + L"\n";
	result += L"    QmState: " + std::to_wstring(event.qmState) + L"\n";
	result += L"    SaRole: " + std::to_wstring(event.saRole) + L"\n";
	result += L"    SaTrafficType: " + std::to_wstring(event.saTrafficType) + L"\n";

	result += L"    QmFilterId: " + std::to_wstring(event.qmFilterId) + L"\n";
	result += L"    MmSaLuid: " + std::to_wstring(event.mmSaLuid) + L"\n";

	WCHAR guid_str[40];
	StringFromGUID2(event.mmProviderContextKey, guid_str, 40);
	result += L"    MmProviderContextKey: " + std::wstring(guid_str) + L"\n";

	return result;
}

std::wstring
PrintNetEventIkeExtQmFailure(const FWPM_NET_EVENT_IKEEXT_QM_FAILURE1* event)
{
	return RenderWfpIkeQmFailureConsole(CaptureWfpIkeQmFailure(*event));
}

WfpIkeEmFailureDetail
CaptureWfpIkeEmFailure(const FWPM_NET_EVENT_IKEEXT_EM_FAILURE1& event)
{
	WfpIkeEmFailureDetail detail{};
	detail.failureErrorCode = event.failureErrorCode;
	detail.failurePoint = event.failurePoint;
	detail.flags = event.flags;
	detail.emState = event.emState;
	detail.saRole = event.saRole;
	detail.emAuthMethod = event.emAuthMethod;
	memcpy(detail.endCertHash.data(), event.endCertHash, sizeof(event.endCertHash));
	detail.mmId = event.mmId;
	detail.qmFilterId = event.qmFilterId;

	if (event.localPrincipalNameForAuth)
	{
		detail.localPrincipalNameForAuth = event.localPrincipalNameForAuth;
	}
	if (event.remotePrincipalNameForAuth)
	{
		detail.remotePrincipalNameForAuth = event.remotePrincipalNameForAuth;
	}

	detail.numLocalPrincipalGroupSids = event.numLocalPrincipalGroupSids;
	if (event.numLocalPrincipalGroupSids > 0 && event.localPrincipalGroupSids)
	{
		detail.localPrincipalGroupSids.reserve(event.numLocalPrincipalGroupSids);
		for (UINT32 i = 0; i < event.numLocalPrincipalGroupSids; ++i)
		{
			if (event.localPrincipalGroupSids[i])
			{
				detail.localPrincipalGroupSids.emplace_back(event.localPrincipalGroupSids[i]);
			}
			else
			{
				detail.localPrincipalGroupSids.emplace_back(std::nullopt);
			}
		}
	}

	detail.numRemotePrincipalGroupSids = event.numRemotePrincipalGroupSids;
	if (event.numRemotePrincipalGroupSids > 0 && event.remotePrincipalGroupSids)
	{
		detail.remotePrincipalGroupSids.reserve(event.numRemotePrincipalGroupSids);
		for (UINT32 i = 0; i < event.numRemotePrincipalGroupSids; ++i)
		{
			if (event.remotePrincipalGroupSids[i])
			{
				detail.remotePrincipalGroupSids.emplace_back(event.remotePrincipalGroupSids[i]);
			}
			else
			{
				detail.remotePrincipalGroupSids.emplace_back(std::nullopt);
			}
		}
	}

	detail.saTrafficType = event.saTrafficType;
	return detail;
}

std::wstring
RenderWfpIkeEmFailureConsole(const WfpIkeEmFailureDetail& event)
{
	std::wstring result;

	result += L"    FailureErrorCode: " +
	          wil::str_printf<std::wstring>(L"0x%lx", HRESULT_FROM_WIN32(event.failureErrorCode)) + L"\n";
	result += L"    FailurePoint: " + std::to_wstring(event.failurePoint) + L"\n";
	result += std::format(L"    Flags: 0x{:x}\n", event.flags);
	result += L"    EmState: " + std::to_wstring(event.emState) + L"\n";
	result += L"    SaRole: " + std::to_wstring(event.saRole) + L"\n";
	result += L"    EmAuthMethod: " + std::to_wstring(event.emAuthMethod) + L"\n";

	result += L"    EndCertHash: ";
	for (const unsigned char i : event.endCertHash)
	{
		WCHAR buf[4];
		swprintf_s(buf, L"%02x", i);
		result += buf;
	}
	result += L'\n';

	result += L"    MmId: " + std::to_wstring(event.mmId) + L"\n";
	result += L"    QmFilterId: " + std::to_wstring(event.qmFilterId) + L"\n";

	if (event.localPrincipalNameForAuth.has_value())
	{
		result +=
		    L"    LocalPrincipalNameForAuth: " + GetEscapedConsoleText(event.localPrincipalNameForAuth.value()) + L"\n";
	}

	if (event.remotePrincipalNameForAuth.has_value())
	{
		result += L"    RemotePrincipalNameForAuth: " +
		          GetEscapedConsoleText(event.remotePrincipalNameForAuth.value()) + L"\n";
	}

	result += L"    NumLocalPrincipalGroupSids: " + std::to_wstring(event.numLocalPrincipalGroupSids) + L"\n";
	for (size_t i = 0; i < event.localPrincipalGroupSids.size(); ++i)
	{
		if (event.localPrincipalGroupSids[i].has_value())
		{
			result += L"      LocalPrincipalGroupSid[" + std::to_wstring(i) + L"]: " +
			          GetEscapedConsoleText(event.localPrincipalGroupSids[i].value()) + L"\n";
		}
	}

	result += L"    NumRemotePrincipalGroupSids: " + std::to_wstring(event.numRemotePrincipalGroupSids) + L"\n";
	for (size_t i = 0; i < event.remotePrincipalGroupSids.size(); ++i)
	{
		if (event.remotePrincipalGroupSids[i].has_value())
		{
			result += L"      RemotePrincipalGroupSid[" + std::to_wstring(i) + L"]: " +
			          GetEscapedConsoleText(event.remotePrincipalGroupSids[i].value()) + L"\n";
		}
	}

	result += L"    SA-TrafficType: " + std::to_wstring(event.saTrafficType) + L"\n";

	return result;
}

std::wstring
PrintNetEventIkeExtEmFailure(const FWPM_NET_EVENT_IKEEXT_EM_FAILURE1* event)
{
	return RenderWfpIkeEmFailureConsole(CaptureWfpIkeEmFailure(*event));
}

WfpClassifyDropDetail
CaptureWfpClassifyDrop(const FWPM_NET_EVENT_CLASSIFY_DROP2& event)
{
	WfpClassifyDropDetail detail{};
	detail.filterId = event.filterId;
	detail.layerId = event.layerId;
	detail.reauthReason = event.reauthReason;
	detail.originalProfile = event.originalProfile;
	detail.currentProfile = event.currentProfile;
	detail.msFwpDirection = event.msFwpDirection;
	detail.isLoopback = event.isLoopback != FALSE;
	if (event.vSwitchId.size > 0 && event.vSwitchId.data)
	{
		detail.vSwitchId.assign(event.vSwitchId.data, event.vSwitchId.data + event.vSwitchId.size);
	}
	detail.vSwitchSourcePort = event.vSwitchSourcePort;
	detail.vSwitchDestinationPort = event.vSwitchDestinationPort;
	return detail;
}

std::wstring
RenderWfpClassifyDropConsole(const WfpClassifyDropDetail& event)
{
	std::wstring result;

	result += L"    Direction: " + DirectionToString(event.msFwpDirection) + L"\n";
	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	result += L"    LayerId: " + std::to_wstring(event.layerId) + L"\n";

	if (event.reauthReason != 0)
	{
		result += L"    ReauthReason: " + ReauthReasonToString(event.reauthReason) + L"\n";
	}

	if (event.originalProfile == event.currentProfile)
	{
		result += L"    Profile: " + ProfileToString(event.currentProfile) + L"\n";
	}
	else
	{
		result += L"    OriginalProfile: " + ProfileToString(event.originalProfile) + L"\n";
		result += L"    CurrentProfile: " + ProfileToString(event.currentProfile) + L"\n";
	}

	if (event.isLoopback)
	{
		// writing out that it's not loopback isn't useful
		result += L"    IsLoopback: True\n";
	}

	if (!event.vSwitchId.empty())
	{
		result += L"    VSwitchId: ";
		for (const UINT8 byte : event.vSwitchId)
		{
			WCHAR buf[4];
			swprintf_s(buf, L"%02x", byte);
			result += buf;
		}
		result += L'\n';
	}

	if (event.vSwitchSourcePort > 0)
	{
		result += L"    VSwitchSourcePort: " + std::to_wstring(event.vSwitchSourcePort) + L"\n";
	}
	if (event.vSwitchDestinationPort > 0)
	{
		result += L"    VSwitchDestinationPort: " + std::to_wstring(event.vSwitchDestinationPort) + L"\n";
	}

	return result;
}

std::wstring
PrintNetEventClassifyDrop(const FWPM_NET_EVENT_CLASSIFY_DROP2* event)
{
	return RenderWfpClassifyDropConsole(CaptureWfpClassifyDrop(*event));
}

WfpIpSecKernelDropDetail
CaptureWfpIpSecKernelDrop(const FWPM_NET_EVENT_IPSEC_KERNEL_DROP0& event)
{
	WfpIpSecKernelDropDetail detail{};
	detail.failureStatus = event.failureStatus;
	detail.direction = event.direction;
	detail.spi = event.spi;
	detail.filterId = event.filterId;
	detail.layerId = event.layerId;
	return detail;
}

std::wstring
RenderWfpIpSecKernelDropConsole(const WfpIpSecKernelDropDetail& event)
{
	std::wstring result;

	result += L"    FailureStatus: " +
	          wil::str_printf<std::wstring>(L"0x%lx", static_cast<ULONG>(event.failureStatus)) + L"\n";
	result += L"    Direction: " + std::to_wstring(event.direction) + L"\n";
	result += L"    Spi: " + std::to_wstring(event.spi) + L"\n";
	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	result += L"    LayerId: " + std::to_wstring(event.layerId) + L"\n";

	return result;
}

std::wstring
PrintNetEventIpSecKernelDrop(const FWPM_NET_EVENT_IPSEC_KERNEL_DROP0* event)
{
	return RenderWfpIpSecKernelDropConsole(CaptureWfpIpSecKernelDrop(*event));
}

WfpIpSecDosDropDetail
CaptureWfpIpSecDosDrop(const FWPM_NET_EVENT_IPSEC_DOSP_DROP0& event)
{
	WfpIpSecDosDropDetail detail{};
	detail.ipVersion = event.ipVersion;
	if (event.ipVersion == FWP_IP_VERSION_V4)
	{
		detail.publicHostV4Addr = event.publicHostV4Addr;
		detail.internalHostV4Addr = event.internalHostV4Addr;
	}
	else if (event.ipVersion == FWP_IP_VERSION_V6)
	{
		memcpy(detail.publicHostV6Addr.data(), event.publicHostV6Addr, sizeof(event.publicHostV6Addr));
		memcpy(detail.internalHostV6Addr.data(), event.internalHostV6Addr, sizeof(event.internalHostV6Addr));
	}
	detail.failureStatus = event.failureStatus;
	detail.direction = event.direction;
	return detail;
}

std::wstring
RenderWfpIpSecDosDropConsole(const WfpIpSecDosDropDetail& event)
{
	std::wstring result;

	result += L"    IpVersion: ";
	switch (event.ipVersion)
	{
	case FWP_IP_VERSION_V4:
		result += L"IPv4\n";
		result += L"    PublicHostV4Addr: ";
		{
			in_addr public_addr{};
			public_addr.s_addr = ntohl(event.publicHostV4Addr);
			WCHAR result_buf[17]{};
			if (RtlIpv4AddressToStringW(&public_addr, result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		result += L'\n';
		result += L"    InternalHostV4Addr: ";
		{
			in_addr internal_addr{};
			internal_addr.s_addr = ntohl(event.internalHostV4Addr);
			WCHAR result_buf[17]{};
			if (RtlIpv4AddressToStringW(&internal_addr, result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		result += L'\n';
		break;
	case FWP_IP_VERSION_V6:
		result += L"IPv6\n";
		result += L"    PublicHostV6Addr: ";
		{
			WCHAR result_buf[47]{};
			if (RtlIpv6AddressToStringW(reinterpret_cast<const in6_addr*>(event.publicHostV6Addr.data()), result_buf) !=
			    nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		result += L'\n';
		result += L"    InternalHostV6Addr: ";
		{
			WCHAR result_buf[47]{};
			if (RtlIpv6AddressToStringW(
			        reinterpret_cast<const in6_addr*>(event.internalHostV6Addr.data()),
			        result_buf) != nullptr)
			{
				result += result_buf;
			}
			else
			{
				result += L"(invalid address)";
			}
		}
		result += L'\n';
		break;
	default:
		result += L"(unknown)\n";
		break;
	}

	result += L"    FailureStatus: " +
	          wil::str_printf<std::wstring>(L"0x%lx", static_cast<ULONG>(event.failureStatus)) + L"\n";
	result += L"    Direction: " + std::to_wstring(event.direction) + L"\n";

	return result;
}

std::wstring
PrintNetEventIpSecDosDrop(const FWPM_NET_EVENT_IPSEC_DOSP_DROP0* event)
{
	return RenderWfpIpSecDosDropConsole(CaptureWfpIpSecDosDrop(*event));
}

WfpClassifyAllowDetail
CaptureWfpClassifyAllow(const FWPM_NET_EVENT_CLASSIFY_ALLOW0& event)
{
	WfpClassifyAllowDetail detail{};
	detail.filterId = event.filterId;
	detail.layerId = event.layerId;
	detail.reauthReason = event.reauthReason;
	detail.originalProfile = event.originalProfile;
	detail.currentProfile = event.currentProfile;
	detail.msFwpDirection = event.msFwpDirection;
	detail.isLoopback = event.isLoopback != FALSE;
	return detail;
}

std::wstring
RenderWfpClassifyAllowConsole(const WfpClassifyAllowDetail& event)
{
	std::wstring result;

	result += L"    Direction: " + DirectionToString(event.msFwpDirection) + L"\n";
	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	result += L"    LayerId: " + std::to_wstring(event.layerId) + L"\n";
	if (event.reauthReason != 0)
	{
		result += L"    ReauthReason: " + ReauthReasonToString(event.reauthReason) + L"\n";
	}

	if (event.originalProfile == event.currentProfile)
	{
		result += L"    Profile: " + ProfileToString(event.currentProfile) + L"\n";
	}
	else
	{
		result += L"    OriginalProfile: " + ProfileToString(event.originalProfile) + L"\n";
		result += L"    CurrentProfile: " + ProfileToString(event.currentProfile) + L"\n";
	}

	if (event.isLoopback)
	{
		// writing out that it's not loopback isn't useful
		result += L"    IsLoopback: True\n";
	}

	return result;
}

std::wstring
PrintNetEventClassifyAllow(const FWPM_NET_EVENT_CLASSIFY_ALLOW0* event)
{
	return RenderWfpClassifyAllowConsole(CaptureWfpClassifyAllow(*event));
}

WfpCapabilityDropDetail
CaptureWfpCapabilityDrop(const FWPM_NET_EVENT_CAPABILITY_DROP0& event)
{
	WfpCapabilityDropDetail detail{};
	detail.networkCapabilityId = event.networkCapabilityId;
	detail.filterId = event.filterId;
	detail.isLoopback = event.isLoopback != FALSE;
	return detail;
}

std::wstring
RenderWfpCapabilityDropConsole(const WfpCapabilityDropDetail& event)
{
	std::wstring result;

	result += L"    NetworkCapabilityId: ";
	switch (event.networkCapabilityId)
	{
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT:
		result += L"INTERNET_CLIENT";
		break;
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT_SERVER:
		result += L"INTERNET_CLIENT_SERVER";
		break;
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_PRIVATE_NETWORK:
		result += L"INTERNET_PRIVATE_NETWORK";
		break;
	default:
		result += L"(unknown - " + std::to_wstring(event.networkCapabilityId) + L")";
		break;
	}
	result += L'\n';

	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	if (event.isLoopback)
	{
		// writing out that it's not loopback isn't useful
		result += L"    IsLoopback: True\n";
	}

	return result;
}

std::wstring
PrintNetEventCapabilityDrop(const FWPM_NET_EVENT_CAPABILITY_DROP0* event)
{
	return RenderWfpCapabilityDropConsole(CaptureWfpCapabilityDrop(*event));
}

WfpCapabilityAllowDetail
CaptureWfpCapabilityAllow(const FWPM_NET_EVENT_CAPABILITY_ALLOW0& event)
{
	WfpCapabilityAllowDetail detail{};
	detail.networkCapabilityId = event.networkCapabilityId;
	detail.filterId = event.filterId;
	detail.isLoopback = event.isLoopback != FALSE;
	return detail;
}

std::wstring
RenderWfpCapabilityAllowConsole(const WfpCapabilityAllowDetail& event)
{
	std::wstring result;

	result += L"    NetworkCapabilityId: ";
	switch (event.networkCapabilityId)
	{
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT:
		result += L"INTERNET_CLIENT";
		break;
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT_SERVER:
		result += L"INTERNET_CLIENT_SERVER";
		break;
	case FWPM_APPC_NETWORK_CAPABILITY_INTERNET_PRIVATE_NETWORK:
		result += L"INTERNET_PRIVATE_NETWORK";
		break;
	default:
		result += L"(unknown - " + std::to_wstring(event.networkCapabilityId) + L")";
		break;
	}
	result += L'\n';

	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	if (event.isLoopback)
	{
		// writing out that it's not loopback isn't useful
		result += L"    IsLoopback: True\n";
	}

	return result;
}

std::wstring
PrintNetEventCapabilityAllow(const FWPM_NET_EVENT_CAPABILITY_ALLOW0* event)
{
	return RenderWfpCapabilityAllowConsole(CaptureWfpCapabilityAllow(*event));
}

WfpClassifyDropMacDetail
CaptureWfpClassifyDropMac(const FWPM_NET_EVENT_CLASSIFY_DROP_MAC0& event)
{
	WfpClassifyDropMacDetail detail{};
	memcpy(detail.localMacAddr.data(), event.localMacAddr.byteArray6, sizeof(event.localMacAddr.byteArray6));
	memcpy(detail.remoteMacAddr.data(), event.remoteMacAddr.byteArray6, sizeof(event.remoteMacAddr.byteArray6));
	detail.mediaType = event.mediaType;
	detail.ifType = event.ifType;
	detail.etherType = event.etherType;
	detail.ndisPortNumber = event.ndisPortNumber;
	detail.reserved = event.reserved;
	detail.vlanTag = event.vlanTag;
	detail.ifLuid = event.ifLuid;
	detail.filterId = event.filterId;
	detail.layerId = event.layerId;
	detail.reauthReason = event.reauthReason;
	detail.originalProfile = event.originalProfile;
	detail.currentProfile = event.currentProfile;
	detail.msFwpDirection = event.msFwpDirection;
	detail.isLoopback = event.isLoopback != FALSE;
	if (event.vSwitchId.size > 0 && event.vSwitchId.data)
	{
		detail.vSwitchId.assign(event.vSwitchId.data, event.vSwitchId.data + event.vSwitchId.size);
	}
	detail.vSwitchSourcePort = event.vSwitchSourcePort;
	detail.vSwitchDestinationPort = event.vSwitchDestinationPort;
	return detail;
}

std::wstring
RenderWfpClassifyDropMacConsole(const WfpClassifyDropMacDetail& event)
{
	std::wstring result;

	result += L"    LocalMacAddr: ";
	for (int i = 0; i < 6; ++i)
	{
		WCHAR buf[4];
		swprintf_s(buf, L"%02x", event.localMacAddr[i]);
		result += buf;
		if (i < 5)
		{
			result += L':';
		}
	}
	result += L'\n';

	result += L"    RemoteMacAddr: ";
	for (int i = 0; i < 6; ++i)
	{
		WCHAR buf[4];
		swprintf_s(buf, L"%02x", event.remoteMacAddr[i]);
		result += buf;
		if (i < 5)
		{
			result += L':';
		}
	}
	result += L'\n';

	result += L"    Direction: " + DirectionToString(event.msFwpDirection) + L"\n";
	result += L"    MediaType: " + std::to_wstring(event.mediaType) + L"\n";
	result += L"    IfType: " + std::to_wstring(event.ifType);
	result += wil::str_printf<std::wstring>(L" (%hs)\n", IfTypeToString(event.ifType).c_str());
	result += std::format(L"    EtherType: 0x{:x}\n", event.etherType);
	result += L"    NdisPortNumber: " + std::to_wstring(event.ndisPortNumber) + L"\n";
	result += L"    Reserved: " + std::to_wstring(event.reserved) + L"\n";
	result += L"    VlanTag: " + std::to_wstring(event.vlanTag) + L"\n";
	result += L"    IfLuid: " + std::to_wstring(event.ifLuid) + L"\n";
	result += L"    FilterId: " + std::to_wstring(event.filterId) + L"\n";
	result += L"    LayerId: " + std::to_wstring(event.layerId) + L"\n";
	if (event.reauthReason != 0)
	{
		result += L"    ReauthReason: " + ReauthReasonToString(event.reauthReason) + L"\n";
	}

	if (event.originalProfile == event.currentProfile)
	{
		result += L"    Profile: " + ProfileToString(event.currentProfile) + L"\n";
	}
	else
	{
		result += L"    OriginalProfile: " + ProfileToString(event.originalProfile) + L"\n";
		result += L"    CurrentProfile: " + ProfileToString(event.currentProfile) + L"\n";
	}

	if (event.isLoopback)
	{
		// writing out that it's not loopback isn't useful
		result += L"    IsLoopback: True\n";
	}

	if (!event.vSwitchId.empty())
	{
		result += L"    VSwitchId: ";
		for (const UINT8 byte : event.vSwitchId)
		{
			WCHAR buf[4];
			swprintf_s(buf, L"%02x", byte);
			result += buf;
		}
		result += L'\n';
	}

	if (event.vSwitchSourcePort > 0)
	{
		result += L"    VSwitchSourcePort: " + std::to_wstring(event.vSwitchSourcePort) + L"\n";
	}
	if (event.vSwitchDestinationPort > 0)
	{
		result += L"    VSwitchDestinationPort: " + std::to_wstring(event.vSwitchDestinationPort) + L"\n";
	}

	return result;
}

std::wstring
PrintNetEventClassifyDropMac(const FWPM_NET_EVENT_CLASSIFY_DROP_MAC0* event)
{
	return RenderWfpClassifyDropMacConsole(CaptureWfpClassifyDropMac(*event));
}

WfpLpmPacketArrivalDetail
CaptureWfpLpmPacketArrival(const FWPM_NET_EVENT_LPM_PACKET_ARRIVAL0& event)
{
	WfpLpmPacketArrivalDetail detail{};
	detail.spi = event.spi;
	return detail;
}

std::wstring
RenderWfpLpmPacketArrivalConsole(const WfpLpmPacketArrivalDetail& event)
{
	std::wstring result;

	result += L"    SA-Spi: " + std::to_wstring(event.spi) + L"\n";

	return result;
}

std::wstring
PrintNetEventLpmPacketArrival(const FWPM_NET_EVENT_LPM_PACKET_ARRIVAL0* event)
{
	return RenderWfpLpmPacketArrivalConsole(CaptureWfpLpmPacketArrival(*event));
}

WfpEventDetails
CaptureWfpEventDetails(const FWPM_NET_EVENT5& net_event)
{
	switch (net_event.type)
	{
	case FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE:
		if (net_event.ikeMmFailure)
		{
			return CaptureWfpIkeMmFailure(*net_event.ikeMmFailure);
		}
		break;
	case FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE:
		if (net_event.ikeQmFailure)
		{
			return CaptureWfpIkeQmFailure(*net_event.ikeQmFailure);
		}
		break;
	case FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE:
		if (net_event.ikeEmFailure)
		{
			return CaptureWfpIkeEmFailure(*net_event.ikeEmFailure);
		}
		break;
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP:
		if (net_event.classifyDrop)
		{
			return CaptureWfpClassifyDrop(*net_event.classifyDrop);
		}
		break;
	case FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP:
		if (net_event.ipsecDrop)
		{
			return CaptureWfpIpSecKernelDrop(*net_event.ipsecDrop);
		}
		break;
	case FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP:
		if (net_event.idpDrop)
		{
			return CaptureWfpIpSecDosDrop(*net_event.idpDrop);
		}
		break;
	case FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW:
		if (net_event.classifyAllow)
		{
			return CaptureWfpClassifyAllow(*net_event.classifyAllow);
		}
		break;
	case FWPM_NET_EVENT_TYPE_CAPABILITY_DROP:
		if (net_event.capabilityDrop)
		{
			return CaptureWfpCapabilityDrop(*net_event.capabilityDrop);
		}
		break;
	case FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW:
		if (net_event.capabilityAllow)
		{
			return CaptureWfpCapabilityAllow(*net_event.capabilityAllow);
		}
		break;
	case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC:
		if (net_event.classifyDropMac)
		{
			return CaptureWfpClassifyDropMac(*net_event.classifyDropMac);
		}
		break;
	case FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL:
		if (net_event.lpmPacketArrival)
		{
			return CaptureWfpLpmPacketArrival(*net_event.lpmPacketArrival);
		}
		break;
	default:
		break;
	}

	return WfpUnknownDetail{.rawType = static_cast<UINT32>(net_event.type), .unsupportedPayload = true};
}

std::wstring
RenderWfpEventDetailsConsole(const WfpEventDetails& details)
{
	return std::visit(
	    [](const auto& value) -> std::wstring
	    {
		    using T = std::decay_t<decltype(value)>;
		    if constexpr (std::is_same_v<T, WfpIkeMmFailureDetail>)
		    {
			    return RenderWfpIkeMmFailureConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpIkeQmFailureDetail>)
		    {
			    return RenderWfpIkeQmFailureConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpIkeEmFailureDetail>)
		    {
			    return RenderWfpIkeEmFailureConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyDropDetail>)
		    {
			    return RenderWfpClassifyDropConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpIpSecKernelDropDetail>)
		    {
			    return RenderWfpIpSecKernelDropConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpIpSecDosDropDetail>)
		    {
			    return RenderWfpIpSecDosDropConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyAllowDetail>)
		    {
			    return RenderWfpClassifyAllowConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpCapabilityDropDetail>)
		    {
			    return RenderWfpCapabilityDropConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpCapabilityAllowDetail>)
		    {
			    return RenderWfpCapabilityAllowConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpClassifyDropMacDetail>)
		    {
			    return RenderWfpClassifyDropMacConsole(value);
		    }
		    else if constexpr (std::is_same_v<T, WfpLpmPacketArrivalDetail>)
		    {
			    return RenderWfpLpmPacketArrivalConsole(value);
		    }
		    else
		    {
			    return L"(unknown FWPM_NET_EVENT_TYPE (not expected - should never see this) - " +
			           std::to_wstring(value.rawType) + L")";
		    }
	    },
	    details);
}

WfpClassifyDropContext
CaptureWfpClassifyDropContext(UINT64 filterId)
{
	WfpClassifyDropContext context{};
	context.attempted = true;
	context.filterId = filterId;

	try
	{
		const auto& found_filter = FindFilterByFilterId(filterId);
		context.filterName = found_filter.name.value;
		context.filterDescription = found_filter.description;
		context.invokesCallout = found_filter.InvokesCallout();
		if (context.invokesCallout)
		{
			context.calloutKey = found_filter.action_type.calloutKey;
			context.calloutText = PrintCallout(found_filter.action_type.calloutKey);
		}
		context.layerKey = found_filter.layerKey;
		context.layerName = FwpmLayerToString(found_filter.layerKey);
		context.sublayerKey = found_filter.subLayerKey;

		try
		{
			const auto& found_sublayer = FindSublayer(found_filter.subLayerKey);
			context.sublayerText = SublayerToSimpleString(found_sublayer);
		}
		catch (const std::exception& ex)
		{
			const HRESULT hr = wil::ResultFromCaughtException();
			context.sublayerLookupError = FAILED(hr) ? hr : E_FAIL;
			context.sublayerLookupErrorMessage = ex.what();
		}
	}
	catch (const std::exception& ex)
	{
		const HRESULT hr = wil::ResultFromCaughtException();
		context.filterLookupError = FAILED(hr) ? hr : E_FAIL;
		context.filterLookupErrorMessage = ex.what();
	}

	return context;
}

std::wstring
RenderWfpClassifyDropContextConsole(const WfpClassifyDropContext& context)
{
	if (!context.attempted)
	{
		return {};
	}

	std::wstring result = L"   * Classify Drop Event\n";
	if (FAILED(context.filterLookupError))
	{
		result += wil::str_printf<std::wstring>(
		    L"\n*** An error occurred processing a NetEvent: %hs\n",
		    context.filterLookupErrorMessage.c_str());
		return result;
	}

	result += wil::str_printf<std::wstring>(
	    L"     * Filter name: %ls\n"
	    L"     * Filter description: %ls\n",
	    GetEscapedConsoleText(context.filterName.has_value() ? context.filterName.value() : std::wstring{}).c_str(),
	    GetEscapedConsoleText(
	        context.filterDescription.has_value() ? context.filterDescription.value() : std::wstring{})
	        .c_str());

	if (context.invokesCallout)
	{
		result += wil::str_printf<std::wstring>(
		    L"     * Filter invokes callout: %ls\n",
		    GetEscapedConsoleText(context.calloutText.has_value() ? context.calloutText.value() : std::wstring{})
		        .c_str());
	}

	if (FAILED(context.sublayerLookupError))
	{
		result += wil::str_printf<std::wstring>(
		    L"\n*** An error occurred processing a NetEvent: %hs\n",
		    context.sublayerLookupErrorMessage.c_str());
		return result;
	}

	result += wil::str_printf<std::wstring>(
	    L"     * Filter layer: %hs\n"
	    L"     * Filter sublayer: %ls\n",
	    context.layerName.has_value() ? context.layerName.value().c_str() : "",
	    GetEscapedConsoleText(context.sublayerText.has_value() ? context.sublayerText.value() : std::wstring{})
	        .c_str());

	return result;
}

WfpEventRecord
CaptureWfpEvent(const FWPM_NET_EVENT5& net_event)
{
	WfpEventRecord record{};
	record.type = net_event.type;
	try
	{
		record.header = CaptureWfpEventHeader(net_event);
		record.details = CaptureWfpEventDetails(net_event);
		if (net_event.type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP && net_event.classifyDrop)
		{
			record.classifyDropContext = CaptureWfpClassifyDropContext(net_event.classifyDrop->filterId);
		}
	}
	catch (const std::exception& ex)
	{
		record.captureErrorMessage = ex.what();
	}
	return record;
}

std::wstring
RenderWfpEventConsole(const WfpEventRecord& record)
{
	if (record.captureErrorMessage.has_value())
	{
		return wil::str_printf<std::wstring>(
		    L"\n*** An error occurred processing a NetEvent: %hs\n",
		    record.captureErrorMessage.value().c_str());
	}

	std::wstring result = L"\n** NetEvent received **\n";
	result += RenderWfpEventTypeConsole(record.type);
	result += RenderWfpEventHeaderConsole(record.header);
	result += RenderWfpEventDetailsConsole(record.details);
	if (record.type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
	{
		result += RenderWfpClassifyDropContextConsole(record.classifyDropContext);
	}
	return result;
}

WfpEventSubscription::~WfpEventSubscription() noexcept
{
	Stop();
}

HRESULT
WfpEventSubscription::Start(Callback callback) noexcept
{
	if (m_eventsHandle != nullptr)
	{
		return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
	}

	try
	{
		// sort filters by filter id for fast lookup
		SortFilterDetailsByFilterId();

		FWPM_NET_EVENT_SUBSCRIPTION0 subscription_info{};
		const HRESULT guidHr = CoCreateGuid(&subscription_info.sessionKey);
		if (FAILED(guidHr))
		{
			return guidHr;
		}

		m_callback = std::move(callback);

		HANDLE eventsHandle{};
		const DWORD fwpm_subscription_error = FwpmNetEventSubscribe4(
		    GetFwpmEngineHandle(),
		    &subscription_info,
		    &WfpEventSubscription::OnNetEvent,
		    this,
		    &eventsHandle);
		if (fwpm_subscription_error != ERROR_SUCCESS)
		{
			m_callback = {};
			return HRESULT_FROM_WIN32(fwpm_subscription_error);
		}

		m_eventsHandle = eventsHandle;
		return S_OK;
	}
	catch (...)
	{
		m_callback = {};
		const HRESULT hr = wil::ResultFromCaughtException();
		return FAILED(hr) ? hr : E_FAIL;
	}
}

void
WfpEventSubscription::Stop() noexcept
{
	if (m_eventsHandle != nullptr)
	{
		const HANDLE handle = std::exchange(m_eventsHandle, nullptr);
		try
		{
			(void)FwpmNetEventUnsubscribe0(GetFwpmEngineHandle(), handle);
		}
		catch (...)
		{
		}
		m_callback = {};
	}
}

void CALLBACK
WfpEventSubscription::OnNetEvent(void* context, const FWPM_NET_EVENT5* event) noexcept
{
	if (context == nullptr || event == nullptr)
	{
		return;
	}

	auto* self = static_cast<WfpEventSubscription*>(context);
	if (self->m_callback)
	{
		try
		{
			self->m_callback(*event);
		}
		catch (...)
		{
		}
	}
}