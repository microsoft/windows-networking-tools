// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <atomic>
#include <string>

#include <winsock2.h>
#include <ws2ipdef.h>
#include <ipifcons.h>
#include <wil/stl.h>

#include "EventRecords.h"
#include "FwDiagnose.h"
#include "NormalizedFirewallRule.h"

std::string
IfTypeToString(ULONG ifType);
std::string
IfTunnelTypeToString(ULONG tunnelType);

void
LoadIpProperties() noexcept;

InterfaceAnnotation
FindInterfaceAnnotation(const in_addr& local_addr) noexcept;
InterfaceAnnotation
FindInterfaceAnnotation(const in6_addr& local_addr) noexcept;

inline std::wstring
FormatInterfaceAnnotation(int space_count, const InterfaceAnnotation& annotation)
{
	const size_t indent = space_count > 0 ? static_cast<size_t>(space_count) : 0;
	std::wstring return_string;

	if (annotation.kind == InterfaceAnnotation::Kind::L2)
	{
		return_string.insert(return_string.size(), indent, L' ');
		return_string += wil::str_printf<std::wstring>(
		    L"Interface: %ls (%ls)\n",
		    GetEscapedConsoleText(annotation.alias).c_str(),
		    GetEscapedConsoleText(annotation.description).c_str());

		return_string.insert(return_string.size(), indent, L' ');
		if (annotation.isIpv6)
		{
			return_string += wil::str_printf<std::wstring>(
			    L"LUID: 0x%llx (Index: %lu, Guid: %ls)\n",
			    annotation.luid,
			    annotation.index,
			    GuidToString(annotation.guid).c_str());
		}
		else
		{
			return_string += wil::str_printf<std::wstring>(
			    L"LUID: 0x%llx, Index: %lu, Guid: %ls\n",
			    annotation.luid,
			    annotation.index,
			    GuidToString(annotation.guid).c_str());
		}

		return_string.insert(return_string.size(), indent, L' ');
		return_string += wil::str_printf<std::wstring>(
		    L"IfType: %ls (%hs)",
		    std::to_wstring(annotation.ifType).c_str(),
		    annotation.ifTypeName.c_str());
		if (annotation.ifType == IF_TYPE_TUNNEL)
		{
			return_string += wil::str_printf<std::wstring>(
			    L" , Tunnel Type: %ls (%hs)",
			    std::to_wstring(annotation.tunnelType).c_str(),
			    annotation.tunnelTypeName.c_str());
		}
		return_string += L'\n';
	}
	else if (annotation.kind == InterfaceAnnotation::Kind::L3)
	{
		return_string.insert(return_string.size(), indent, L' ');
		return_string += L"Interface: (no L2 information available)\n";

		return_string.insert(return_string.size(), indent, L' ');
		if (annotation.isIpv6)
		{
			return_string +=
			    wil::str_printf<std::wstring>(L"LUID: 0x%llx (Index: %lu)\n", annotation.luid, annotation.index);
		}
		else
		{
			return_string +=
			    wil::str_printf<std::wstring>(L"LUID: 0x%llx, Index: %lu\n", annotation.luid, annotation.index);
		}
	}
	else
	{
		return_string.insert(return_string.size(), indent, L' ');
		return_string += L"Interface: (address is not assigned to a local interface)\n";
	}

	return return_string;
}

std::wstring
PrintIPInterfaceInfo(int space_count, const in_addr& local_addr) noexcept;
std::wstring
PrintIPInterfaceInfo(int space_count, const in6_addr& local_addr) noexcept;

namespace detail
{
using FindIpv4InterfaceAnnotationFn = InterfaceAnnotation (*)(const in_addr&) noexcept;
using FindIpv6InterfaceAnnotationFn = InterfaceAnnotation (*)(const in6_addr&) noexcept;

extern std::atomic<FindIpv4InterfaceAnnotationFn> g_findIpv4InterfaceAnnotation;
extern std::atomic<FindIpv6InterfaceAnnotationFn> g_findIpv6InterfaceAnnotation;
} // namespace detail