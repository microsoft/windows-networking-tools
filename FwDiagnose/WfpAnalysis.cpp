// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "WfpAnalysis.h"

#include <algorithm>
#include <cstring>
#include <numeric>
#include <optional>
#include <ranges>
#include <string>
#include <utility>
#include <vector>

#include <wil/stl.h>
#include <wil/resource.h>

namespace
{
// a key and the index of the first entry, in input order, that has it
struct WfpKeyIndex
{
	GUID key{};
	size_t index{};
};

// orders GUIDs by their bytes; any total order works for the lookups
bool
IsGuidLess(const GUID& lhs, const GUID& rhs) noexcept
{
	return std::memcmp(&lhs, &rhs, sizeof(GUID)) < 0;
}

// the sorted lookup GetFirstIndexOfKey searches; ties keep the input order, so the first entry with a key comes first
template <typename T, typename GetKey>
std::vector<WfpKeyIndex>
GetKeyIndex(const std::vector<T>& entries, GetKey getKey)
{
	std::vector<WfpKeyIndex> keyIndex;
	keyIndex.reserve(entries.size());
	for (size_t index = 0; index < entries.size(); ++index)
	{
		keyIndex.push_back({.key = getKey(entries[index]), .index = index});
	}
	std::ranges::stable_sort(
	    keyIndex,
	    [](const WfpKeyIndex& lhs, const WfpKeyIndex& rhs) noexcept
	    {
		    return IsGuidLess(lhs.key, rhs.key);
	    });
	return keyIndex;
}

// the entries of the sorted lookup that have the key, in input order
std::ranges::subrange<std::vector<WfpKeyIndex>::const_iterator>
GetKeyRange(const std::vector<WfpKeyIndex>& keyIndex, const GUID& key) noexcept
{
	return std::ranges::equal_range(
	    keyIndex,
	    key,
	    [](const GUID& lhs, const GUID& rhs) noexcept
	    {
		    return IsGuidLess(lhs, rhs);
	    },
	    &WfpKeyIndex::key);
}

// the index of the first entry with the key, or nullopt when none has it
std::optional<size_t>
GetFirstIndexOfKey(const std::vector<WfpKeyIndex>& keyIndex, const GUID& key) noexcept
{
	const auto range = GetKeyRange(keyIndex, key);
	if (range.empty())
	{
		return std::nullopt;
	}
	return range.front().index;
}

// orders filters by filter ID, then by filter key bytes (decision 4)
template <typename T>
bool
IsFilterIdLess(const T& lhs, const T& rhs) noexcept
{
	if (lhs.filterId != rhs.filterId)
	{
		return lhs.filterId < rhs.filterId;
	}
	return IsGuidLess(lhs.filterKey, rhs.filterKey);
}

// the narrow layer names are ASCII (FwpmLayerToString), so each char widens to the same wchar_t
std::wstring
GetWideLayerName(const std::string& layerName)
{
	return {layerName.begin(), layerName.end()};
}

// the console's callout name: the internal or built-in name when there is one, else the loaded name
const std::wstring&
GetConsoleCalloutName(const WfpCalloutEntry& callout) noexcept
{
	return callout.symbolicName.empty() ? callout.consoleName : callout.symbolicName;
}

PCWSTR
GetConsoleDriverName(const WfpCalloutEntry& callout, const std::wstring& escapedDriverName) noexcept
{
	return callout.driverName.empty() ? L"(hidden)" : escapedDriverName.c_str();
}

template <typename T>
size_t
GetTotalFilterCount(const T& details) noexcept
{
	return details.filterCount + details.disabledFilterCount + details.persistentFilterCount;
}

// the number of entries IsThirdParty reports as third-party
template <typename T>
size_t
CountThirdParty(const std::vector<T>& entries) noexcept
{
	return static_cast<size_t>(std::ranges::count_if(
	    entries,
	    [](const T& entry) noexcept
	    {
		    return IsThirdParty(entry);
	    }));
}
} // namespace

//
// AnalyzeWfp
//
// Builds the -analyze-wfp result from the collected WFP objects: the callouts with the counts of the filters
// that invoke them, the sublayer and provider inventories, the filter totals, the filters that invoke a
// third-party callout, and the filters whose callout was not collected. Callouts are classified by key
// (IsBuiltInCalloutKey), so the classification holds for every collected callout even after a failed
// enumeration. Filters are ordered by filter ID, then by filter key (memcmp of the GUID).
//
// Parameters:
//   callouts    [in] - the collected callouts, in any order
//   sublayers   [in] - the collected sublayers, in load order (the order the console prints them)
//   providers   [in] - the collected providers, in load order (the order the console prints them)
//   filters     [in] - the collected filters, in any order
//   loadResults [in] - how the load of each object type ended
//
// Returns:
//   The analysis; the inputs are not modified.
//
WfpAnalysisResult
AnalyzeWfp(
    const std::vector<CalloutDetails>& callouts,
    const std::vector<SubLayerDetails>& sublayers,
    const std::vector<ProviderDetails>& providers,
    const std::vector<FilterDetails>& filters,
    const WfpLoadResults& loadResults)
{
	WfpAnalysisResult result;
	result.loadResults = loadResults;
	result.calloutInventoryComplete =
	    SUCCEEDED(loadResults.callouts.error) || loadResults.callouts.step == WfpLoadStep::ReadDriverNames;

	std::vector<WfpCalloutEntry> calloutEntries;
	calloutEntries.reserve(callouts.size());
	for (const auto& callout : callouts)
	{
		calloutEntries.push_back(
		    WfpCalloutEntry{
		        .calloutKey = callout.callout_key,
		        .calloutId = callout.callout_id,
		        .layerKey = callout.applicable_layer,
		        .layerName = callout.layer,
		        .name = callout.name,
		        .consoleName = GetCalloutConsoleName(callout),
		        .symbolicName = GetInternalCalloutString(callout),
		        .driverName = callout.driver_name,
		        .consoleText = PrintCallout(callout),
		        .isThirdParty = !IsBuiltInCalloutKey(callout.callout_key),
		        .enabledFilterCount = 0,
		        .disabledFilterCount = 0,
		    });
	}

	const auto calloutIndex = GetKeyIndex(
	    calloutEntries,
	    [](const WfpCalloutEntry& callout) noexcept
	    {
		    return callout.calloutKey;
	    });
	const auto sublayerIndex = GetKeyIndex(
	    sublayers,
	    [](const SubLayerDetails& sublayer) noexcept
	    {
		    return sublayer.subLayerKey;
	    });

	for (const auto& filter : filters)
	{
		++result.filterCount;
		if (filter.IsDisabled())
		{
			++result.disabledFilterCount;
		}
		if (filter.IsPersistent())
		{
			++result.persistentFilterCount;
		}
		if (!filter.providerKey.has_value())
		{
			++result.filtersWithoutProviderCount;
		}

		if (!filter.InvokesCallout())
		{
			continue;
		}

		const auto found = GetFirstIndexOfKey(calloutIndex, filter.action_type.calloutKey);
		if (!found.has_value())
		{
			result.unresolvedCalloutReferences.push_back(
			    WfpUnresolvedCalloutReference{
			        .filterId = filter.filterId,
			        .filterKey = filter.filterKey,
			        .filterName = filter.name.value,
			        .calloutKey = filter.action_type.calloutKey,
			        .disabled = filter.IsDisabled(),
			    });
			continue;
		}

		auto& callout = calloutEntries[found.value()];
		if (filter.IsDisabled())
		{
			++callout.disabledFilterCount;
		}
		else
		{
			++callout.enabledFilterCount;
		}

		if (IsThirdParty(callout))
		{
			const auto sublayer = GetFirstIndexOfKey(sublayerIndex, filter.subLayerKey);
			result.thirdPartyCalloutFilters.push_back(
			    WfpCalloutFilterEntry{
			        .filterId = filter.filterId,
			        .filterKey = filter.filterKey,
			        .name = filter.name.value,
			        .layerKey = filter.layerKey,
			        .layerName = FwpmLayerToString(filter.layerKey),
			        .subLayerKey = filter.subLayerKey,
			        .sublayerName =
			            sublayer.has_value() ? std::optional(sublayers[sublayer.value()].displayName) : std::nullopt,
			        .calloutKey = filter.action_type.calloutKey,
			        .disabled = filter.IsDisabled(),
			    });
		}
	}

	std::ranges::sort(result.thirdPartyCalloutFilters, IsFilterIdLess<WfpCalloutFilterEntry>);
	std::ranges::sort(result.unresolvedCalloutReferences, IsFilterIdLess<WfpUnresolvedCalloutReference>);

	// the SortCalloutsByFilterCounts order, with each key's string made once
	std::vector<std::wstring> calloutKeyStrings;
	calloutKeyStrings.reserve(calloutEntries.size());
	for (const auto& callout : calloutEntries)
	{
		calloutKeyStrings.push_back(GuidToString(callout.calloutKey));
	}
	std::vector<size_t> calloutOrder(calloutEntries.size());
	std::iota(calloutOrder.begin(), calloutOrder.end(), size_t{0});
	std::ranges::sort(
	    calloutOrder,
	    [&calloutEntries, &calloutKeyStrings](size_t lhs, size_t rhs) noexcept
	    {
		    if (calloutEntries[lhs].enabledFilterCount != calloutEntries[rhs].enabledFilterCount)
		    {
			    return calloutEntries[lhs].enabledFilterCount > calloutEntries[rhs].enabledFilterCount;
		    }
		    return calloutKeyStrings[lhs] < calloutKeyStrings[rhs];
	    });
	result.callouts.reserve(calloutEntries.size());
	for (const auto index : calloutOrder)
	{
		result.callouts.push_back(std::move(calloutEntries[index]));
	}

	for (const auto& callout : result.callouts)
	{
		result.enabledCalloutFilterCount += callout.enabledFilterCount;
		result.disabledCalloutFilterCount += callout.disabledFilterCount;
		if (IsThirdParty(callout))
		{
			result.thirdPartyEnabledCalloutFilterCount += callout.enabledFilterCount;
			result.thirdPartyDisabledCalloutFilterCount += callout.disabledFilterCount;
		}
	}

	result.sublayers.reserve(sublayers.size());
	for (const auto& sublayer : sublayers)
	{
		const auto* symbolicName = GetBuiltInSublayerName(sublayer.subLayerKey);
		result.sublayers.push_back(
		    WfpSublayerEntry{
		        .details = sublayer,
		        .symbolicName = symbolicName ? symbolicName : L"",
		        .consoleText = SublayerToString(sublayer),
		    });
	}

	// std::ranges::sort, not stable_sort: the same unstable sort on the same input order as the console always
	// used, so the order of sublayers with equal totals does not change
	result.sublayersByFilterCount = result.sublayers;
	std::ranges::sort(
	    result.sublayersByFilterCount,
	    [](const WfpSublayerEntry& left, const WfpSublayerEntry& right) noexcept
	    {
		    return GetTotalFilterCount(left.details) > GetTotalFilterCount(right.details);
	    });

	result.providers.reserve(providers.size());
	for (const auto& provider : providers)
	{
		const auto* symbolicName = GetBuiltInProviderName(provider.providerKey);
		result.providers.push_back(
		    WfpProviderEntry{
		        .details = provider,
		        .symbolicName = symbolicName ? symbolicName : L"",
		        .consoleText = ProviderToString(provider),
		    });
	}

	// the same unstable sort as the sublayers, for the same reason
	result.providersByFilterCount = result.providers;
	std::ranges::sort(
	    result.providersByFilterCount,
	    [](const WfpProviderEntry& left, const WfpProviderEntry& right) noexcept
	    {
		    return GetTotalFilterCount(left.details) > GetTotalFilterCount(right.details);
	    });

	result.thirdPartyCalloutCount = CountThirdParty(result.callouts);
	result.thirdPartySublayerCount = CountThirdParty(result.sublayers);
	result.thirdPartyProviderCount = CountThirdParty(result.providers);
	return result;
}

//
// GetWfpAnalysisConsoleLines
//
// Renders the -analyze-wfp console text from the analysis. Each element is the text of one printf call the
// text was printed with before the analysis was split out, so a string the C locale cannot convert cuts only its
// own element when printed with printf("%ls"). Every external string is escaped (GetEscapedConsoleText); GUIDs and
// built-in symbolic names are not.
//
// Parameters:
//   analysis [in] - the result of AnalyzeWfp
//   output   [in] - Verbose adds the inventories, the per-sublayer and per-provider filter counts, and the
//                   filters per callout
//
// Returns:
//   The console text, in print order.
//
std::vector<std::wstring>
GetWfpAnalysisConsoleLines(const WfpAnalysisResult& analysis, AnalysisOutput output)
{
	const bool verbose = output == AnalysisOutput::Verbose;
	std::vector<std::wstring> lines;

	// callouts
	lines.emplace_back(
	    L"\n"
	    L"**************************************************************************************\n"
	    L"                                     WFP Callouts                                     \n"
	    L"**************************************************************************************\n");
	lines.push_back(
	    wil::str_printf<std::wstring>(
	        L"  * Total callouts: %zu\n"
	        L"  * Total 3rd party callouts: %zu\n",
	        analysis.callouts.size(),
	        analysis.thirdPartyCalloutCount));
	for (const auto& callout : analysis.callouts)
	{
		if (IsThirdParty(callout))
		{
			const auto escapedDriverName = GetEscapedConsoleText(callout.driverName);
			lines.push_back(
			    wil::str_printf<std::wstring>(
			        L"       %ls [callout id: %u] [%ls]\n",
			        callout.consoleName.empty() ? L"(no name)" : GetEscapedConsoleText(callout.consoleName).c_str(),
			        callout.calloutId,
			        GetConsoleDriverName(callout, escapedDriverName)));
		}
	}

	if (verbose)
	{
		GUID currentLayer{};
		for (const auto& callout : analysis.callouts)
		{
			if (currentLayer != callout.layerKey)
			{
				currentLayer = callout.layerKey;
				lines.push_back(
				    wil::str_printf<std::wstring>(L"\n    %ls\n", GetWideLayerName(callout.layerName).c_str()));
			}

			lines.push_back(
			    wil::str_printf<std::wstring>(L"      %ls\n", GetEscapedConsoleText(callout.consoleText).c_str()));
		}
	}

	// sublayers
	lines.emplace_back(
	    L"\n"
	    L"**************************************************************************************\n"
	    L"                                     WFP Sublayers                                    \n"
	    L"**************************************************************************************\n");
	lines.push_back(
	    wil::str_printf<std::wstring>(
	        L"  * Total sublayers: %zu\n"
	        L"  * Total 3rd party sublayers: %zu\n",
	        analysis.sublayers.size(),
	        analysis.thirdPartySublayerCount));
	for (const auto& sublayer : analysis.sublayers)
	{
		if (IsThirdParty(sublayer))
		{
			lines.push_back(
			    wil::str_printf<std::wstring>(
			        L"      %ls [weight %hu]\n",
			        sublayer.details.displayName.empty() ? L"(no display name)"
			                                             : GetEscapedConsoleText(sublayer.details.displayName).c_str(),
			        sublayer.details.weight));
		}
	}

	if (verbose)
	{
		for (const auto& sublayer : analysis.sublayers)
		{
			lines.push_back(
			    wil::str_printf<std::wstring>(L"    %ls\n", GetEscapedConsoleText(sublayer.consoleText).c_str()));
		}
		lines.emplace_back(L"\n");
	}

	// providers
	lines.emplace_back(
	    L"\n"
	    L"**************************************************************************************\n"
	    L"                                     WFP Providers                                    \n"
	    L"**************************************************************************************\n");
	lines.push_back(
	    wil::str_printf<std::wstring>(
	        L"  * Total Providers: %zu\n"
	        L"  * Total 3rd party providers: %zu\n",
	        analysis.providers.size(),
	        analysis.thirdPartyProviderCount));
	for (const auto& provider : analysis.providers)
	{
		if (IsThirdParty(provider))
		{
			lines.push_back(
			    wil::str_printf<std::wstring>(
			        L"      %ls\n",
			        provider.details.displayName.empty()
			            ? L"(no display name)"
			            : GetEscapedConsoleText(provider.details.displayName).c_str()));
		}
	}

	if (verbose)
	{
		for (const auto& provider : analysis.providers)
		{
			lines.push_back(
			    wil::str_printf<std::wstring>(L"    %ls\n", GetEscapedConsoleText(provider.consoleText).c_str()));
		}
	}

	// filters
	lines.emplace_back(
	    L"\n"
	    L"**************************************************************************************\n"
	    L"                                     WFP Filters                                      \n"
	    L"**************************************************************************************\n");
	lines.emplace_back(L"\n");
	lines.push_back(wil::str_printf<std::wstring>(L"  * Total filters: %zu\n", analysis.filterCount));
	lines.push_back(wil::str_printf<std::wstring>(L"    * Disabled filters: %zu\n", analysis.disabledFilterCount));
	lines.push_back(wil::str_printf<std::wstring>(L"    * Persistent filters: %zu\n", analysis.persistentFilterCount));
	if (verbose)
	{
		lines.emplace_back(L"\n");
		lines.emplace_back(L"  * Filter counts per sublayer\n");
		for (const auto& sublayer : analysis.sublayersByFilterCount)
		{
			if (GetTotalFilterCount(sublayer.details) == 0)
			{
				continue;
			}

			if (!sublayer.symbolicName.empty())
			{
				lines.push_back(
				    wil::str_printf<std::wstring>(
				        L"    %ls : [filter count: %zu] %ls (disabled filters: %zu, persistent filters: %zu)\n",
				        GuidToString(sublayer.details.subLayerKey).c_str(),
				        sublayer.details.filterCount,
				        sublayer.symbolicName.c_str(),
				        sublayer.details.disabledFilterCount,
				        sublayer.details.persistentFilterCount));
			}
			else
			{
				lines.push_back(
				    wil::str_printf<std::wstring>(
				        L"    %ls : [filter count: %zu] %ls (disabled: %zu, persistent: %zu)\n",
				        GuidToString(sublayer.details.subLayerKey).c_str(),
				        sublayer.details.filterCount,
				        GetEscapedConsoleText(sublayer.details.displayName).c_str(),
				        sublayer.details.disabledFilterCount,
				        sublayer.details.persistentFilterCount));
			}
		}

		lines.emplace_back(L"\n");
		lines.emplace_back(L"  * Filter counts per provider\n");
		lines.push_back(
		    wil::str_printf<std::wstring>(
		        L"    * Filters without provider: %zu\n",
		        analysis.filtersWithoutProviderCount));
		for (const auto& provider : analysis.providersByFilterCount)
		{
			if (GetTotalFilterCount(provider.details) == 0)
			{
				continue;
			}

			lines.push_back(
			    wil::str_printf<std::wstring>(
			        L"    %ls : [filter count: %zu] %ls (disabled filters: %zu, persistent filters: %zu)\n",
			        GuidToString(provider.details.providerKey).c_str(),
			        provider.details.filterCount,
			        GetEscapedConsoleText(provider.consoleText).c_str(),
			        provider.details.disabledFilterCount,
			        provider.details.persistentFilterCount));
		}
	}

	// absence is claimed only when every callout was collected, as the JSON report's referenced_callout_not_found is
	for (const auto& reference : analysis.unresolvedCalloutReferences)
	{
		lines.push_back(wil::str_printf<std::wstring>(
		    analysis.calloutInventoryComplete
		        ? L"  ** WARNING: Filter %ls references a callout that is not present on the system: %ls\n"
		        : L"  ** WARNING: Filter %ls references a callout that was not collected; whether it is present "
		          L"could not be determined: %ls\n",
		    GetEscapedConsoleText(reference.filterName).c_str(),
		    GuidToString(reference.calloutKey).c_str()));
	}

	// callout filter totals and the filters of each third-party callout
	if (verbose)
	{
		lines.emplace_back(L"\n");
	}
	lines.push_back(
	    wil::str_printf<std::wstring>(
	        L"  * Total enabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): %llu [3rd party callout "
	        L"filters: %llu]\n",
	        analysis.enabledCalloutFilterCount,
	        analysis.thirdPartyEnabledCalloutFilterCount));
	lines.push_back(
	    wil::str_printf<std::wstring>(
	        L"  * Total disabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): %llu [3rd party callout "
	        L"filters: %llu]\n",
	        analysis.disabledCalloutFilterCount,
	        analysis.thirdPartyDisabledCalloutFilterCount));

	// the filters of each callout, in filter order, found by key once rather than by a scan per callout
	const auto filterIndex = GetKeyIndex(
	    analysis.thirdPartyCalloutFilters,
	    [](const WfpCalloutFilterEntry& filter) noexcept
	    {
		    return filter.calloutKey;
	    });

	lines.emplace_back(L"    * 3rd party callouts filters\n");
	for (const auto& callout : analysis.callouts)
	{
		if (!IsThirdParty(callout))
		{
			continue;
		}

		const auto escapedDriverName = GetEscapedConsoleText(callout.driverName);
		lines.push_back(
		    wil::str_printf<std::wstring>(
		        L"      callout id %u : [%llu filters enabled] [%llu filters disabled] [callout name: %ls] [driver "
		        L"name: %ls]\n",
		        callout.calloutId,
		        callout.enabledFilterCount,
		        callout.disabledFilterCount,
		        GetEscapedConsoleText(GetConsoleCalloutName(callout)).c_str(),
		        GetConsoleDriverName(callout, escapedDriverName)));

		// the key index is stable-sorted, so a callout's filters stay in filter order
		for (const auto& entry : GetKeyRange(filterIndex, callout.calloutKey))
		{
			const auto& filter = analysis.thirdPartyCalloutFilters[entry.index];
			lines.push_back(
			    wil::str_printf<std::wstring>(
			        L"        - filter id %llu : [filter name: %ls] [layer: %ls] [sublayer: %ls]\n",
			        filter.filterId,
			        GetEscapedConsoleText(filter.name).c_str(),
			        GetWideLayerName(filter.layerName).c_str(),
			        GetEscapedConsoleText(filter.sublayerName.value_or(L"")).c_str()));
		}
	}

	if (verbose)
	{
		lines.emplace_back(L"\n    * Filters per Callout\n");
		for (const auto& callout : analysis.callouts)
		{
			if (callout.enabledFilterCount > 0)
			{
				lines.push_back(
				    wil::str_printf<std::wstring>(
				        L"      %ls : [%llu filters enabled] [%llu filters disabled] [callout name: %ls]\n",
				        GuidToString(callout.calloutKey).c_str(),
				        callout.enabledFilterCount,
				        callout.disabledFilterCount,
				        GetEscapedConsoleText(GetConsoleCalloutName(callout)).c_str()));
			}
		}
	}

	return lines;
}
