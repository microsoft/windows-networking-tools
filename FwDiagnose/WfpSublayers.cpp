// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <string>
#include <vector>

#include <windows.h>
#include <fwpmu.h>

#include "WfpCounters.h"
#include "NormalizedFirewallRule.h"
#include "ctWfpSublayerNames.hpp"

#include <wil/stl.h>
#include <wil/resource.h>

static std::vector<SubLayerDetails> g_all_sublayers;
static WfpObjectLoadResult g_sublayers_load_result{};

std::wstring
SublayerToString(const SubLayerDetails& sublayer)
{
	if (ctl::wfp::IsBuiltInSublayerKey(sublayer.subLayerKey))
	{
		if (sublayer.displayName == sublayer.description)
		{
			return wil::str_printf<std::wstring>(
			    L"%ls : [%04x] %ls (%ls)",
			    GuidToString(sublayer.subLayerKey).c_str(),
			    sublayer.weight,
			    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
			    sublayer.displayName.empty() ? L"no display name or description" : sublayer.displayName.c_str());
		}

		if (!sublayer.description.empty())
		{
			return wil::str_printf<std::wstring>(
			    L"%ls : [%04x] %ls (%ls) [%ls]",
			    GuidToString(sublayer.subLayerKey).c_str(),
			    sublayer.weight,
			    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
			    sublayer.displayName.empty() ? L"no display name" : sublayer.displayName.c_str(),
			    sublayer.description.empty() ? L"no description" : sublayer.description.c_str());
		}
		return wil::str_printf<std::wstring>(
		    L"%ls : [%04x] %ls (%ls)",
		    GuidToString(sublayer.subLayerKey).c_str(),
		    sublayer.weight,
		    ctl::wfp::BuiltInSublayerToString(sublayer.subLayerKey),
		    sublayer.displayName.empty() ? L"no display name" : sublayer.displayName.c_str());
	}

	if (sublayer.displayName == sublayer.description)
	{
		return wil::str_printf<std::wstring>(
		    L"%ls : [%04x] %ls",
		    GuidToString(sublayer.subLayerKey).c_str(),
		    sublayer.weight,
		    sublayer.displayName.empty() ? L"[no display name or description]" : sublayer.displayName.c_str());
	}

	if (!sublayer.description.empty())
	{
		return wil::str_printf<std::wstring>(
		    L"%ls : [%04x] %ls (%ls)",
		    GuidToString(sublayer.subLayerKey).c_str(),
		    sublayer.weight,
		    sublayer.displayName.c_str(),
		    sublayer.description.c_str());
	}
	return wil::str_printf<std::wstring>(
	    L"%ls : [%04x] %ls",
	    GuidToString(sublayer.subLayerKey).c_str(),
	    sublayer.weight,
	    sublayer.displayName.c_str());
}

std::wstring
SublayerToSimpleString(const SubLayerDetails& sublayer)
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

//
// GetBuiltInSublayerName
//
// Parameters:
//   subLayerKey [in] - the sublayer key
//
// Returns:
//   The symbolic name of the built-in sublayer, or nullptr when the key is not a built-in sublayer.
//
PCWSTR
GetBuiltInSublayerName(const GUID& subLayerKey) noexcept
{
	return ctl::wfp::TryGetBuiltInSublayerName(subLayerKey);
}

const std::vector<SubLayerDetails>&
ReadWfpSubLayers() noexcept
{
	return g_all_sublayers;
}

//
// GetWfpSubLayersLoadResult
//
// Returns:
//   How the last LoadWfpSubLayers ended: S_OK, or the error that stopped it and the step it was in.
//
WfpObjectLoadResult
GetWfpSubLayersLoadResult() noexcept
{
	return g_sublayers_load_result;
}

void
ResetSubLayerFilterCounts() noexcept
{
	for (auto& sublayer : g_all_sublayers)
	{
		sublayer.filterCount = 0;
		sublayer.disabledFilterCount = 0;
		sublayer.persistentFilterCount = 0;
	}
}

void
LoadWfpSubLayers() noexcept
try
{
	g_all_sublayers.clear();
	g_sublayers_load_result = {};

	HANDLE fpwm_handle = GetFwpmEngineHandle(g_sublayers_load_result);
	g_sublayers_load_result.step = WfpLoadStep::CreateEnumHandle;
	HANDLE enumHandle{};
	auto fwpm_error = FwpmSubLayerCreateEnumHandle0(fpwm_handle, nullptr, &enumHandle);
	if (fwpm_error != ERROR_SUCCESS)
	{
		std::printf("*** FwpmSubLayerCreateEnumHandle0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
		g_sublayers_load_result.operation = FW_API(FwpmSubLayerCreateEnumHandle0);
		THROW_WIN32(fwpm_error);
	}
	const auto close_enum_handle = wil::scope_exit(
	    [&]
	    {
		    FwpmSubLayerDestroyEnumHandle0(fpwm_handle, enumHandle);
	    });

	g_sublayers_load_result.step = WfpLoadStep::Enumerate;
	for (;;)
	{
		FWPM_SUBLAYER0** entries{};
		constexpr UINT32 entries_quested = 100;
		UINT32 numEntriesReturned{};
		fwpm_error = FwpmSubLayerEnum0(fpwm_handle, enumHandle, entries_quested, &entries, &numEntriesReturned);
		if (fwpm_error != ERROR_SUCCESS)
		{
			std::printf("*** FwpmSubLayerEnum0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
			g_sublayers_load_result.operation = FW_API(FwpmSubLayerEnum0);
			THROW_WIN32(fwpm_error);
		}
		const auto free_sublayer_entries = wil::scope_exit(
		    [&]
		    {
			    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
		    });

		for (UINT32 i = 0; i < numEntriesReturned; ++i)
		{
			const auto* current_fwpm_filter = entries[i];
			g_all_sublayers.push_back(
			    SubLayerDetails{
			        .subLayerKey = current_fwpm_filter->subLayerKey,
			        .displayName = current_fwpm_filter->displayData.name ? current_fwpm_filter->displayData.name : L"",
			        .description = current_fwpm_filter->displayData.description
			                           ? current_fwpm_filter->displayData.description
			                           : L"",
			        .weight = current_fwpm_filter->weight,
			        .is_third_party_sublayer = !ctl::wfp::IsBuiltInSublayerKey(current_fwpm_filter->subLayerKey)});
		}

		if (numEntriesReturned < entries_quested)
		{
			break;
		}
	}

	std::ranges::sort(
	    g_all_sublayers,
	    [](const SubLayerDetails& left, const SubLayerDetails& right)
	    {
		    return left.weight > right.weight;
	    });
}
catch (const std::exception&)
{
	g_sublayers_load_result.error = wil::ResultFromCaughtException();
	PrintWfpLoadFailure("sublayers", g_sublayers_load_result);
}

SubLayerDetails&
FindSublayer(const GUID& subLayerKey)
{
	const auto found_sublayer = std::ranges::find(g_all_sublayers, subLayerKey, &SubLayerDetails::subLayerKey);
	if (found_sublayer != g_all_sublayers.end())
	{
		return *found_sublayer;
	}
	THROW_WIN32(ERROR_NOT_FOUND);
}
