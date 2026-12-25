// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "WfpLookup.h"

#include <cstring>
#include <map>
#include <mutex>
#include <unordered_map>

#include <Windows.h>
#include <fwpmu.h>
#include <wil/resource.h>
#include <wil/result.h>
#include <wil/stl.h>

#include "ctWfpCalloutNames.hpp"
#include "ctWfpSublayerNames.hpp"

#include "NetDrop.h"

namespace
{
struct GuidLess
{
	bool
	operator()(const GUID& lhs, const GUID& rhs) const noexcept
	{
		return std::memcmp(&lhs, &rhs, sizeof(GUID)) < 0;
	}
};

struct CalloutCacheEntry
{
	GUID calloutKey{};
	std::wstring name;
	bool nameIsNull{false};
};

std::mutex g_wfpEngineMutex;
HANDLE g_wfpEngineHandle{nullptr};

std::mutex g_wfpCacheMutex;
std::unordered_map<UINT64, FilterLookupDetails> g_filterCache;
std::map<GUID, CalloutCacheEntry, GuidLess> g_calloutCache;
std::map<GUID, SubLayerLookupDetails, GuidLess> g_sublayerCache;

std::wstring
FormatCalloutEntry(const CalloutCacheEntry& callout)
{
	const std::wstring internalName = ctl::wfp::GetInternalCalloutName(callout.calloutKey);
	const std::wstring consoleName = callout.nameIsNull ? std::wstring{L"(no name)"} : callout.name;

	if (!internalName.empty())
	{
		return wil::str_printf<std::wstring>(
		    L"%ls : %ls (name : %ls)",
		    GuidToString(callout.calloutKey).c_str(),
		    internalName.c_str(),
		    consoleName.empty() ? L"no name" : consoleName.c_str());
	}

	return wil::str_printf<std::wstring>(
	    L"%ls : %ls",
	    GuidToString(callout.calloutKey).c_str(),
	    consoleName.empty() ? L"(no name)" : consoleName.c_str());
}
} // namespace

bool
HasWfpAdminAccess()
{
	BYTE adminSidBuffer[SECURITY_MAX_SID_SIZE]{};
	DWORD sidSize = sizeof(adminSidBuffer);
	THROW_LAST_ERROR_IF(!::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSidBuffer, &sidSize));

	BOOL isMember = FALSE;
	THROW_LAST_ERROR_IF(!::CheckTokenMembership(nullptr, adminSidBuffer, &isMember));
	return isMember != FALSE;
}

HANDLE
GetFwpmEngineHandle()
{
	std::scoped_lock lock{g_wfpEngineMutex};
	if (g_wfpEngineHandle == nullptr)
	{
		HANDLE handle{};
		const DWORD err = ::FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &handle);
		THROW_WIN32_IF(err, err != ERROR_SUCCESS);
		g_wfpEngineHandle = handle;
	}
	return g_wfpEngineHandle;
}

void
CloseFwpmEngineHandle() noexcept
{
	std::scoped_lock lock{g_wfpEngineMutex};
	if (g_wfpEngineHandle != nullptr)
	{
		(void)::FwpmEngineClose0(g_wfpEngineHandle);
		g_wfpEngineHandle = nullptr;
	}

	std::scoped_lock cacheLock{g_wfpCacheMutex};
	g_filterCache.clear();
	g_calloutCache.clear();
	g_sublayerCache.clear();
}

FilterLookupDetails
FindFilterByFilterId(UINT64 filterId)
{
	{
		std::scoped_lock lock{g_wfpCacheMutex};
		if (const auto it = g_filterCache.find(filterId); it != g_filterCache.end())
		{
			return it->second;
		}
	}

	FWPM_FILTER0* filter = nullptr;
	const DWORD err = ::FwpmFilterGetById0(GetFwpmEngineHandle(), filterId, &filter);
	if (err != ERROR_SUCCESS || filter == nullptr)
	{
		const DWORD reported = (err != ERROR_SUCCESS) ? err : ERROR_NOT_FOUND;
		THROW_WIN32_MSG(reported, "Filter ID %llu was not found", filterId);
	}
	const auto freeFilter = wil::scope_exit(
	    [&] noexcept
	    {
		    ::FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
	    });

	FilterLookupDetails details{
	    .filterId = filter->filterId,
	    .name = filter->displayData.name ? filter->displayData.name : L"",
	    .description = filter->displayData.description ? filter->displayData.description : L"",
	    .action_type = filter->action,
	    .layerKey = filter->layerKey,
	    .subLayerKey = filter->subLayerKey};

	{
		std::scoped_lock lock{g_wfpCacheMutex};
		g_filterCache[filterId] = details;
	}
	return details;
}

std::wstring
PrintCallout(const GUID& calloutKey)
{
	{
		std::scoped_lock lock{g_wfpCacheMutex};
		if (const auto it = g_calloutCache.find(calloutKey); it != g_calloutCache.end())
		{
			return FormatCalloutEntry(it->second);
		}
	}

	FWPM_CALLOUT0* callout = nullptr;
	const DWORD err = ::FwpmCalloutGetByKey0(GetFwpmEngineHandle(), &calloutKey, &callout);
	if (err != ERROR_SUCCESS || callout == nullptr)
	{
		return wil::str_printf<std::wstring>(L"%ls : (unknown callout)", GuidToString(calloutKey).c_str());
	}
	const auto freeCallout = wil::scope_exit(
	    [&] noexcept
	    {
		    ::FwpmFreeMemory0(reinterpret_cast<void**>(&callout));
	    });

	CalloutCacheEntry entry{
	    .calloutKey = callout->calloutKey,
	    .name = callout->displayData.name ? callout->displayData.name : L"",
	    .nameIsNull = callout->displayData.name == nullptr};

	{
		std::scoped_lock lock{g_wfpCacheMutex};
		g_calloutCache[calloutKey] = entry;
	}
	return FormatCalloutEntry(entry);
}

SubLayerLookupDetails
FindSublayer(const GUID& subLayerKey)
{
	{
		std::scoped_lock lock{g_wfpCacheMutex};
		if (const auto it = g_sublayerCache.find(subLayerKey); it != g_sublayerCache.end())
		{
			return it->second;
		}
	}

	FWPM_SUBLAYER0* sublayer = nullptr;
	const DWORD err = ::FwpmSubLayerGetByKey0(GetFwpmEngineHandle(), &subLayerKey, &sublayer);
	if (err != ERROR_SUCCESS || sublayer == nullptr)
	{
		const DWORD reported = (err != ERROR_SUCCESS) ? err : ERROR_NOT_FOUND;
		THROW_WIN32_MSG(reported, "Sublayer %ls was not found", GuidToString(subLayerKey).c_str());
	}
	const auto freeSublayer = wil::scope_exit(
	    [&] noexcept
	    {
		    ::FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
	    });

	SubLayerLookupDetails details{
	    .subLayerKey = sublayer->subLayerKey,
	    .displayName = sublayer->displayData.name ? sublayer->displayData.name : L"",
	    .description = sublayer->displayData.description ? sublayer->displayData.description : L""};

	{
		std::scoped_lock lock{g_wfpCacheMutex};
		g_sublayerCache[subLayerKey] = details;
	}
	return details;
}

std::wstring
SublayerToSimpleString(const SubLayerLookupDetails& sublayer)
{
	if (ctl::wfp::IsBuiltInSublayerKey(sublayer.subLayerKey))
	{
		if (sublayer.displayName == sublayer.description)
		{
			return wil::str_printf<std::wstring>(
			    L"%ls (%ls)",
			    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
			    sublayer.displayName.empty() ? L"no display name or description" : sublayer.displayName.c_str());
		}

		if (!sublayer.description.empty())
		{
			return wil::str_printf<std::wstring>(
			    L"%ls (%ls) (%ls)",
			    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
			    sublayer.displayName.empty() ? L"no display name" : sublayer.displayName.c_str(),
			    sublayer.description.empty() ? L"no description" : sublayer.description.c_str());
		}
		return wil::str_printf<std::wstring>(
		    L"%ls (%ls)",
		    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
		    sublayer.displayName.empty() ? L"no display name" : sublayer.displayName.c_str());
	}

	if (sublayer.displayName == sublayer.description)
	{
		return wil::str_printf<std::wstring>(
		    L"%ls [%ls]",
		    sublayer.displayName.empty() ? L"[no display name or description]" : sublayer.displayName.c_str(),
		    GuidToString(sublayer.subLayerKey).c_str());
	}

	if (!sublayer.description.empty())
	{
		return wil::str_printf<std::wstring>(
		    L"%ls (%ls) [%ls]",
		    sublayer.displayName.c_str(),
		    sublayer.description.c_str(),
		    GuidToString(sublayer.subLayerKey).c_str());
	}

	return wil::str_printf<std::wstring>(
	    L"%ls [%ls]",
	    sublayer.displayName.c_str(),
	    GuidToString(sublayer.subLayerKey).c_str());
}
