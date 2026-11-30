// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <ranges>
#include <string>
#include <vector>
#include <cstdint>
#include <optional>

#include <windows.h>
#include <fwpmu.h>

#include "WfpCounters.h"
#include "NormalizedFirewallRule.h"

#include <wil/stl.h>
#include <wil/resource.h>

static std::vector<FilterDetails> g_all_filters;
static HRESULT g_filters_load_result{S_OK};

//
// WfpFiltersLoadResult
//
// Returns:
//   S_OK if the last LoadWfpFilters read every filter, otherwise the error that stopped it.
//   S_OK before LoadWfpFilters has run.
//
HRESULT
WfpFiltersLoadResult() noexcept
{
	return g_filters_load_result;
}

/*
*  Uncomment when needed for debugging
* 
static std::wstring FwpmConditionFieldToString(const GUID& fieldKey) noexcept;
*/
const std::vector<FilterDetails>&
ReadWfpFilters() noexcept
{
	return g_all_filters;
}

void
WriteWfpFilters() noexcept
{
	std::printf(
	    "\n"
	    "**************************************************************************************\n"
	    "                                     WFP Filters                                      \n"
	    "**************************************************************************************\n");
	size_t filter_count = 0;
	size_t disabled_count = 0;
	size_t persistent_count = 0;
	size_t filter_count_without_provider = 0;
	for (const auto& current_fwpm_filter : g_all_filters)
	{
		++filter_count;
		if (current_fwpm_filter.flags & FWPM_FILTER_FLAG_DISABLED)
		{
			++disabled_count;
		}
		if (current_fwpm_filter.flags & FWPM_FILTER_FLAG_PERSISTENT)
		{
			++persistent_count;
		}
		if (!current_fwpm_filter.providerKey.has_value())
		{
			++filter_count_without_provider;
		}
	}
	std::printf("\n");
	std::printf("  * Total filters: %zu\n", filter_count);
	std::printf("    * Disabled filters: %zu\n", disabled_count);
	std::printf("    * Persistent filters: %zu\n", persistent_count);
	if (VerboseOutputEnabled())
	{
		std::printf("\n");
		std::printf("  * Filter counts per sublayer\n");
		PrintSublayerFilterDetails();

		std::printf("\n");
		std::printf("  * Filter counts per provider\n");
		std::printf("    * Filters without provider: %zu\n", filter_count_without_provider);
		PrintProviderFilterDetails();
	}
}

void
LoadWfpFilters() noexcept
try
{
	g_all_filters.clear();
	g_filters_load_result = S_OK;

	// the counts are rebuilt below, and this function also runs when refreshing the filters
	ResetSubLayerFilterCounts();
	ResetProviderFilterCounts();

	HANDLE engine_handle = GetFwpmEngineHandle();
	HANDLE enum_handle{};
	auto fwpm_error = FwpmFilterCreateEnumHandle0(engine_handle, nullptr, &enum_handle);
	if (fwpm_error != ERROR_SUCCESS)
	{
		if (VerboseOutputEnabled())
		{
			std::printf("*** FwpmFilterCreateEnumHandle0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
		}
		THROW_WIN32(fwpm_error);
	}
	const auto close_enum_handle = wil::scope_exit(
	    [&]
	    {
		    FwpmFilterDestroyEnumHandle0(engine_handle, enum_handle);
	    });

	for (;;)
	{
		FWPM_FILTER0** entries{};
		constexpr UINT32 entries_quested = 100;
		UINT32 numEntriesReturned{};
		fwpm_error = FwpmFilterEnum0(engine_handle, enum_handle, entries_quested, &entries, &numEntriesReturned);
		if (fwpm_error != ERROR_SUCCESS)
		{
			if (VerboseOutputEnabled())
			{
				std::printf("*** FwpmFilterEnum0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
			}
			THROW_WIN32(fwpm_error);
		}
		const auto free_filter_entries = wil::scope_exit(
		    [&]
		    {
			    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
		    });

		for (UINT32 i = 0; i < numEntriesReturned; ++i)
		{
			const auto* current_fwpm_filter = entries[i];
			g_all_filters.push_back(
			    FilterDetails{
			        .filterKey = current_fwpm_filter->filterKey,
			        .filterId = current_fwpm_filter->filterId,
			        .layerKey = current_fwpm_filter->layerKey,
			        .subLayerKey = current_fwpm_filter->subLayerKey,
			        .name = current_fwpm_filter->displayData.name
			                    ? NormalizedString::Create(current_fwpm_filter->displayData.name)
			                    : NormalizedString::Create(L""),
			        .description = current_fwpm_filter->displayData.description
			                           ? current_fwpm_filter->displayData.description
			                           : L"",
			        .flags = current_fwpm_filter->flags,
			        .weight = current_fwpm_filter->weight.type == FWP_UINT64   ? *current_fwpm_filter->weight.uint64
			                  : current_fwpm_filter->weight.type == FWP_UINT32 ? current_fwpm_filter->weight.uint32
			                  : current_fwpm_filter->weight.type == FWP_UINT16 ? current_fwpm_filter->weight.uint16
			                  : current_fwpm_filter->weight.type == FWP_UINT8  ? current_fwpm_filter->weight.uint8
			                                                                   : 0,
			        .effectiveWeight = current_fwpm_filter->effectiveWeight.type == FWP_UINT64
			                               ? *current_fwpm_filter->effectiveWeight.uint64
			                           : current_fwpm_filter->effectiveWeight.type == FWP_UINT32
			                               ? current_fwpm_filter->effectiveWeight.uint32
			                           : current_fwpm_filter->effectiveWeight.type == FWP_UINT16
			                               ? current_fwpm_filter->effectiveWeight.uint16
			                           : current_fwpm_filter->effectiveWeight.type == FWP_UINT8
			                               ? current_fwpm_filter->effectiveWeight.uint8
			                               : 0,
			        .providerKey = current_fwpm_filter->providerKey ? std::optional(*current_fwpm_filter->providerKey)
			                                                        : std::nullopt,
			        .providerData =
			            current_fwpm_filter->providerData.data
			                ? std::vector(
			                      current_fwpm_filter->providerData.data,
			                      current_fwpm_filter->providerData.data + current_fwpm_filter->providerData.size)
			                : std::vector<uint8_t>{},
			        .numFilterConditions = current_fwpm_filter->numFilterConditions,
			        .filterConditions =
			            current_fwpm_filter->filterCondition
			                ? std::vector(
			                      current_fwpm_filter->filterCondition,
			                      current_fwpm_filter->filterCondition + current_fwpm_filter->numFilterConditions)
			                : std::vector<FWPM_FILTER_CONDITION0>{},
			        .action_type = current_fwpm_filter->action,
			    });

			// update sublayer details
			try
			{
				auto& sublayerDetails = FindSublayer(current_fwpm_filter->subLayerKey);
				++sublayerDetails.filterCount;
				if (current_fwpm_filter->flags & FWPM_FILTER_FLAG_DISABLED)
				{
					++sublayerDetails.disabledFilterCount;
				}
				if (current_fwpm_filter->flags & FWPM_FILTER_FLAG_PERSISTENT)
				{
					++sublayerDetails.persistentFilterCount;
				}
			}
			catch (...)
			{
				if (VerboseOutputEnabled())
				{
					std::printf(
					    "   Filter %ls in unknown sublayer %ls\n",
					    current_fwpm_filter->displayData.name
					        ? GetEscapedConsoleText(current_fwpm_filter->displayData.name).c_str()
					        : L"(no name)",
					    GuidToString(current_fwpm_filter->subLayerKey).c_str());
				}
			}

			// update provider details
			if (current_fwpm_filter->providerKey)
			{
				try
				{
					auto& providerDetails = FindProvider(*current_fwpm_filter->providerKey);
					++providerDetails.filterCount;
					if (current_fwpm_filter->flags & FWPM_FILTER_FLAG_DISABLED)
					{
						++providerDetails.disabledFilterCount;
					}
					if (current_fwpm_filter->flags & FWPM_FILTER_FLAG_PERSISTENT)
					{
						++providerDetails.persistentFilterCount;
					}
				}
				catch (...)
				{
					if (VerboseOutputEnabled())
					{

						std::printf(
						    "   Filter %ls has unknown provider %ls\n",
						    current_fwpm_filter->displayData.name
						        ? GetEscapedConsoleText(current_fwpm_filter->displayData.name).c_str()
						        : L"(no name)",
						    GuidToString(*current_fwpm_filter->providerKey).c_str());
					}
				}
			}
		}

		if (numEntriesReturned < entries_quested)
		{
			break;
		}
	}
}
catch (...)
{
	g_filters_load_result = wil::ResultFromCaughtException();
	std::printf(
	    "*** Exception occurred while reading filters (0x%08X)\n",
	    static_cast<uint32_t>(g_filters_load_result));
}

void
UpdateCalloutsByFilterCounts() noexcept
{
	// updates which callouts are referenced by filters

	// first reset all counts to 0 before iterating through filters
	for (auto& callout : ReadWfpCallouts())
	{
		callout.referenced_by_filter_count_disabled = 0;
		callout.referenced_by_filter_count_enabled = 0;
	}

	for (const auto& current_fwpm_filter : g_all_filters)
	{
		if (current_fwpm_filter.InvokesCallout())
		{
			auto found_callout = std::ranges::find_if(
			    ReadWfpCallouts(),
			    [&](const CalloutDetails& callout)
			    {
				    return callout.callout_key == current_fwpm_filter.action_type.calloutKey;
			    });
			if (found_callout == ReadWfpCallouts().end())
			{
				// the strings allocate, and the WFP load thread has no handler; a failure must not stop the counting
				try
				{
					std::printf(
					    "  ** WARNING: Filter %ls references a callout that is not present on the system: %ls\n",
					    GetEscapedConsoleText(current_fwpm_filter.name.value).c_str(),
					    GuidToString(current_fwpm_filter.action_type.calloutKey).c_str());
				}
				catch (...)
				{
					std::printf(
					    "  ** WARNING: Filter id %llu references a callout that is not present on the system\n",
					    current_fwpm_filter.filterId);
				}
			}
			else
			{
				if (current_fwpm_filter.IsDisabled())
				{
					++found_callout->referenced_by_filter_count_disabled;
				}
				else
				{
					++found_callout->referenced_by_filter_count_enabled;
				}
			}
		}
	}
}

const std::vector<FilterDetails>&
SortFilterDetailsByFilterId()
{
	std::ranges::sort(
	    g_all_filters,
	    [](const FilterDetails& lhs, const FilterDetails& rhs) noexcept
	    {
		    return lhs.filterId < rhs.filterId;
	    });
	return g_all_filters;
}

const FilterDetails&
FindFilterByFilterId(UINT64 filter_id)
{
	bool retried_when_not_found = false;
	for (;;)
	{
		const auto found_filter = std::lower_bound(
		    g_all_filters.cbegin(),
		    g_all_filters.cend(),
		    filter_id,
		    [](const FilterDetails& filter, const UINT64 id) noexcept
		    {
			    return filter.filterId < id;
		    });
		// lower_bound returns the next-higher filter when this ID is not in the list
		if (found_filter == g_all_filters.cend() || found_filter->filterId != filter_id)
		{
			if (retried_when_not_found)
			{
				THROW_WIN32_MSG(ERROR_NOT_FOUND, "Filter ID %llu was not found", filter_id);
			}

			// if the filter ID wasn't found, we need to refresh the filters and try again
			LoadWfpFilters();
			UpdateCalloutsByFilterCounts();
			SortCalloutsByFilterCounts();
			SortFilterDetailsByFilterId();
			retried_when_not_found = true;
		}
		else
		{
			return *found_filter;
		}
	}
}

const std::vector<FilterDetails>&
SortFilterDetailsByName()
{
	std::ranges::sort(
	    g_all_filters,
	    [](const FilterDetails& lhs, const FilterDetails& rhs) noexcept
	    {
		    return lhs.name < rhs.name;
	    });
	return g_all_filters;
}

size_t
CountFiltersByName(const NormalizedString& rule_name)
{
	const auto lower_bound_iter = std::lower_bound(
	    g_all_filters.cbegin(),
	    g_all_filters.cend(),
	    rule_name,
	    [](const FilterDetails& lhs, const NormalizedString& rhs) noexcept
	    {
		    return lhs.name < rhs;
	    });
	if (lower_bound_iter == g_all_filters.cend())
	{
		// there can be zero filters when a rule exists that is set to match anything
		return 0;
	}

	const auto upper_bound_iter = std::upper_bound(
	    lower_bound_iter,
	    g_all_filters.cend(),
	    rule_name,
	    [](const NormalizedString& lhs, const FilterDetails& rhs) noexcept
	    {
		    return lhs < rhs.name;
	    });

	return static_cast<size_t>(std::distance(lower_bound_iter, upper_bound_iter));
}

size_t
CountFilterConditionsByName(const NormalizedString& rule_name)
{
	const auto lower_bound_iter = std::lower_bound(
	    g_all_filters.cbegin(),
	    g_all_filters.cend(),
	    rule_name,
	    [](const FilterDetails& lhs, const NormalizedString& rhs) noexcept
	    {
		    return lhs.name < rhs;
	    });
	if (lower_bound_iter == g_all_filters.cend())
	{
		// there can be zero filters when a rule exists that is set to match anything
		return 0;
	}

	const auto upper_bound_iter = std::upper_bound(
	    lower_bound_iter,
	    g_all_filters.cend(),
	    rule_name,
	    [](const NormalizedString& lhs, const FilterDetails& rhs) noexcept
	    {
		    return lhs < rhs.name;
	    });

	size_t condition_count = 0;
	for (auto iter = lower_bound_iter; iter != upper_bound_iter; ++iter)
	{
		condition_count += iter->numFilterConditions;
	}
	return condition_count;
}

/*
*  Uncomment when needed for debugging
* 
std::wstring FwpmConditionFieldToString(const GUID& fieldKey) noexcept
{
	constexpr struct FwpmConditionField
	{
		const GUID& fieldKey;
		PCWSTR fieldName;
	} WfpConditions[] =
	{
		{ FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME, L"FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME" },
		{ FWPM_CONDITION_INTERFACE_MAC_ADDRESS, L"FWPM_CONDITION_INTERFACE_MAC_ADDRESS" },
		{ FWPM_CONDITION_MAC_LOCAL_ADDRESS, L"FWPM_CONDITION_MAC_LOCAL_ADDRESS" },
		{ FWPM_CONDITION_MAC_REMOTE_ADDRESS, L"FWPM_CONDITION_MAC_REMOTE_ADDRESS" },
		{ FWPM_CONDITION_ETHER_TYPE, L"FWPM_CONDITION_ETHER_TYPE" },
		{ FWPM_CONDITION_VLAN_ID, L"FWPM_CONDITION_VLAN_ID" },
		{ FWPM_CONDITION_VSWITCH_TENANT_NETWORK_ID, L"FWPM_CONDITION_VSWITCH_TENANT_NETWORK_ID" },
		{ FWPM_CONDITION_NDIS_PORT, L"FWPM_CONDITION_NDIS_PORT" },
		{ FWPM_CONDITION_NDIS_MEDIA_TYPE, L"FWPM_CONDITION_NDIS_MEDIA_TYPE" },
		{ FWPM_CONDITION_NDIS_PHYSICAL_MEDIA_TYPE, L"FWPM_CONDITION_NDIS_PHYSICAL_MEDIA_TYPE" },
		{ FWPM_CONDITION_L2_FLAGS, L"FWPM_CONDITION_L2_FLAGS" },
		{ FWPM_CONDITION_MAC_LOCAL_ADDRESS_TYPE, L"FWPM_CONDITION_MAC_LOCAL_ADDRESS_TYPE" },
		{ FWPM_CONDITION_MAC_REMOTE_ADDRESS_TYPE, L"FWPM_CONDITION_MAC_REMOTE_ADDRESS_TYPE" },
		{ FWPM_CONDITION_ALE_PACKAGE_ID, L"FWPM_CONDITION_ALE_PACKAGE_ID" },
		{ FWPM_CONDITION_MAC_SOURCE_ADDRESS, L"FWPM_CONDITION_MAC_SOURCE_ADDRESS" },
		{ FWPM_CONDITION_MAC_DESTINATION_ADDRESS, L"FWPM_CONDITION_MAC_DESTINATION_ADDRESS" },
		{ FWPM_CONDITION_MAC_SOURCE_ADDRESS_TYPE, L"FWPM_CONDITION_MAC_SOURCE_ADDRESS_TYPE" },
		{ FWPM_CONDITION_MAC_DESTINATION_ADDRESS_TYPE, L"FWPM_CONDITION_MAC_DESTINATION_ADDRESS_TYPE" },
		{ FWPM_CONDITION_IP_SOURCE_PORT, L"FWPM_CONDITION_IP_SOURCE_PORT" },
		{ FWPM_CONDITION_IP_DESTINATION_PORT, L"FWPM_CONDITION_IP_DESTINATION_PORT" },
		{ FWPM_CONDITION_VSWITCH_ID, L"FWPM_CONDITION_VSWITCH_ID" },
		{ FWPM_CONDITION_VSWITCH_NETWORK_TYPE, L"FWPM_CONDITION_VSWITCH_NETWORK_TYPE" },
		{ FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_ID, L"FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_ID" },
		{ FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_ID, L"FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_ID" },
		{ FWPM_CONDITION_VSWITCH_SOURCE_VM_ID, L"FWPM_CONDITION_VSWITCH_SOURCE_VM_ID" },
		{ FWPM_CONDITION_VSWITCH_DESTINATION_VM_ID, L"FWPM_CONDITION_VSWITCH_DESTINATION_VM_ID" },
		{ FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_TYPE, L"FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_TYPE" },
		{ FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_TYPE, L"FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_TYPE" },
		{ FWPM_CONDITION_ALE_SECURITY_ATTRIBUTE_FQBN_VALUE, L"FWPM_CONDITION_ALE_SECURITY_ATTRIBUTE_FQBN_VALUE" },
		{ FWPM_CONDITION_IPSEC_SECURITY_REALM_ID, L"FWPM_CONDITION_IPSEC_SECURITY_REALM_ID" },
		{ FWPM_CONDITION_ALE_EFFECTIVE_NAME, L"FWPM_CONDITION_ALE_EFFECTIVE_NAME" },
		{ FWPM_CONDITION_IP_LOCAL_ADDRESS, L"FWPM_CONDITION_IP_LOCAL_ADDRESS" },
		{ FWPM_CONDITION_IP_REMOTE_ADDRESS, L"FWPM_CONDITION_IP_REMOTE_ADDRESS" },
		{ FWPM_CONDITION_IP_SOURCE_ADDRESS, L"FWPM_CONDITION_IP_SOURCE_ADDRESS" },
		{ FWPM_CONDITION_IP_DESTINATION_ADDRESS, L"FWPM_CONDITION_IP_DESTINATION_ADDRESS" },
		{ FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE, L"FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE" },
		{ FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE, L"FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE" },
		{ FWPM_CONDITION_IP_NEXTHOP_ADDRESS, L"FWPM_CONDITION_IP_NEXTHOP_ADDRESS" },
		{ FWPM_CONDITION_IP_LOCAL_INTERFACE, L"FWPM_CONDITION_IP_LOCAL_INTERFACE" },
		{ FWPM_CONDITION_IP_ARRIVAL_INTERFACE, L"FWPM_CONDITION_IP_ARRIVAL_INTERFACE" },
		{ FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE, L"FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE" },
		{ FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE, L"FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE" },
		{ FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX, L"FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX" },
		{ FWPM_CONDITION_NEXTHOP_SUB_INTERFACE_INDEX, L"FWPM_CONDITION_NEXTHOP_SUB_INTERFACE_INDEX" },
		{ FWPM_CONDITION_IP_NEXTHOP_INTERFACE, L"FWPM_CONDITION_IP_NEXTHOP_INTERFACE" },
		{ FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE, L"FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE" },
		{ FWPM_CONDITION_NEXTHOP_TUNNEL_TYPE, L"FWPM_CONDITION_NEXTHOP_TUNNEL_TYPE" },
		{ FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX, L"FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX" },
		{ FWPM_CONDITION_ORIGINAL_PROFILE_ID, L"FWPM_CONDITION_ORIGINAL_PROFILE_ID" },
		{ FWPM_CONDITION_CURRENT_PROFILE_ID, L"FWPM_CONDITION_CURRENT_PROFILE_ID" },
		{ FWPM_CONDITION_LOCAL_INTERFACE_PROFILE_ID, L"FWPM_CONDITION_LOCAL_INTERFACE_PROFILE_ID" },
		{ FWPM_CONDITION_ARRIVAL_INTERFACE_PROFILE_ID, L"FWPM_CONDITION_ARRIVAL_INTERFACE_PROFILE_ID" },
		{ FWPM_CONDITION_NEXTHOP_INTERFACE_PROFILE_ID, L"FWPM_CONDITION_NEXTHOP_INTERFACE_PROFILE_ID" },
		{ FWPM_CONDITION_REAUTHORIZE_REASON, L"FWPM_CONDITION_REAUTHORIZE_REASON" },
		{ FWPM_CONDITION_ORIGINAL_ICMP_TYPE, L"FWPM_CONDITION_ORIGINAL_ICMP_TYPE" },
		{ FWPM_CONDITION_IP_PHYSICAL_ARRIVAL_INTERFACE, L"FWPM_CONDITION_IP_PHYSICAL_ARRIVAL_INTERFACE" },
		{ FWPM_CONDITION_IP_PHYSICAL_NEXTHOP_INTERFACE, L"FWPM_CONDITION_IP_PHYSICAL_NEXTHOP_INTERFACE" },
		{ FWPM_CONDITION_INTERFACE_QUARANTINE_EPOCH, L"FWPM_CONDITION_INTERFACE_QUARANTINE_EPOCH" },
		{ FWPM_CONDITION_INTERFACE_TYPE, L"FWPM_CONDITION_INTERFACE_TYPE" },
		{ FWPM_CONDITION_TUNNEL_TYPE, L"FWPM_CONDITION_TUNNEL_TYPE" },
		{ FWPM_CONDITION_IP_FORWARD_INTERFACE, L"FWPM_CONDITION_IP_FORWARD_INTERFACE" },
		{ FWPM_CONDITION_IP_PROTOCOL, L"FWPM_CONDITION_IP_PROTOCOL" },
		{ FWPM_CONDITION_IP_LOCAL_PORT, L"FWPM_CONDITION_IP_LOCAL_PORT" },
		{ FWPM_CONDITION_IP_REMOTE_PORT, L"FWPM_CONDITION_IP_REMOTE_PORT" },
		{ FWPM_CONDITION_EMBEDDED_LOCAL_ADDRESS_TYPE, L"FWPM_CONDITION_EMBEDDED_LOCAL_ADDRESS_TYPE" },
		{ FWPM_CONDITION_EMBEDDED_REMOTE_ADDRESS, L"FWPM_CONDITION_EMBEDDED_REMOTE_ADDRESS" },
		{ FWPM_CONDITION_EMBEDDED_PROTOCOL, L"FWPM_CONDITION_EMBEDDED_PROTOCOL" },
		{ FWPM_CONDITION_EMBEDDED_LOCAL_PORT, L"FWPM_CONDITION_EMBEDDED_LOCAL_PORT" },
		{ FWPM_CONDITION_EMBEDDED_REMOTE_PORT, L"FWPM_CONDITION_EMBEDDED_REMOTE_PORT" },
		{ FWPM_CONDITION_FLAGS, L"FWPM_CONDITION_FLAGS" },
		{ FWPM_CONDITION_DIRECTION, L"FWPM_CONDITION_DIRECTION" },
		{ FWPM_CONDITION_INTERFACE_INDEX, L"FWPM_CONDITION_INTERFACE_INDEX" },
		{ FWPM_CONDITION_SUB_INTERFACE_INDEX, L"FWPM_CONDITION_SUB_INTERFACE_INDEX" },
		{ FWPM_CONDITION_SOURCE_INTERFACE_INDEX, L"FWPM_CONDITION_SOURCE_INTERFACE_INDEX" },
		{ FWPM_CONDITION_SOURCE_SUB_INTERFACE_INDEX, L"FWPM_CONDITION_SOURCE_SUB_INTERFACE_INDEX" },
		{ FWPM_CONDITION_DESTINATION_INTERFACE_INDEX, L"FWPM_CONDITION_DESTINATION_INTERFACE_INDEX" },
		{ FWPM_CONDITION_DESTINATION_SUB_INTERFACE_INDEX, L"FWPM_CONDITION_DESTINATION_SUB_INTERFACE_INDEX" },
		{ FWPM_CONDITION_ALE_APP_ID, L"FWPM_CONDITION_ALE_APP_ID" },
		{ FWPM_CONDITION_ALE_ORIGINAL_APP_ID, L"FWPM_CONDITION_ALE_ORIGINAL_APP_ID" },
		{ FWPM_CONDITION_ALE_USER_ID, L"FWPM_CONDITION_ALE_USER_ID" },
		{ FWPM_CONDITION_ALE_REMOTE_USER_ID, L"FWPM_CONDITION_ALE_REMOTE_USER_ID" },
		{ FWPM_CONDITION_ALE_REMOTE_MACHINE_ID, L"FWPM_CONDITION_ALE_REMOTE_MACHINE_ID" },
		{ FWPM_CONDITION_ALE_PROMISCUOUS_MODE, L"FWPM_CONDITION_ALE_PROMISCUOUS_MODE" },
		{ FWPM_CONDITION_ALE_SIO_FIREWALL_SYSTEM_PORT, L"FWPM_CONDITION_ALE_SIO_FIREWALL_SYSTEM_PORT" },
		{ FWPM_CONDITION_ALE_REAUTH_REASON, L"FWPM_CONDITION_ALE_REAUTH_REASON" },
		{ FWPM_CONDITION_ALE_NAP_CONTEXT, L"FWPM_CONDITION_ALE_NAP_CONTEXT" },
		{ FWPM_CONDITION_KM_AUTH_NAP_CONTEXT, L"FWPM_CONDITION_KM_AUTH_NAP_CONTEXT" },
		{ FWPM_CONDITION_REMOTE_USER_TOKEN, L"FWPM_CONDITION_REMOTE_USER_TOKEN" },
		{ FWPM_CONDITION_RPC_IF_UUID, L"FWPM_CONDITION_RPC_IF_UUID" },
		{ FWPM_CONDITION_RPC_IF_VERSION, L"FWPM_CONDITION_RPC_IF_VERSION" },
		{ FWPM_CONDITION_RPC_IF_FLAG, L"FWPM_CONDITION_RPC_IF_FLAG" },
		{ FWPM_CONDITION_DCOM_APP_ID, L"FWPM_CONDITION_DCOM_APP_ID" },
		{ FWPM_CONDITION_IMAGE_NAME, L"FWPM_CONDITION_IMAGE_NAME" },
		{ FWPM_CONDITION_RPC_PROTOCOL, L"FWPM_CONDITION_RPC_PROTOCOL" },
		{ FWPM_CONDITION_RPC_AUTH_TYPE, L"FWPM_CONDITION_RPC_AUTH_TYPE" },
		{ FWPM_CONDITION_RPC_AUTH_LEVEL, L"FWPM_CONDITION_RPC_AUTH_LEVEL" },
		{ FWPM_CONDITION_SEC_ENCRYPT_ALGORITHM, L"FWPM_CONDITION_SEC_ENCRYPT_ALGORITHM" },
		{ FWPM_CONDITION_SEC_KEY_SIZE, L"FWPM_CONDITION_SEC_KEY_SIZE" },
		{ FWPM_CONDITION_IP_LOCAL_ADDRESS_V4, L"FWPM_CONDITION_IP_LOCAL_ADDRESS_V4" },
		{ FWPM_CONDITION_IP_LOCAL_ADDRESS_V6, L"FWPM_CONDITION_IP_LOCAL_ADDRESS_V6" },
		{ FWPM_CONDITION_PIPE, L"FWPM_CONDITION_PIPE" },
		{ FWPM_CONDITION_IP_REMOTE_ADDRESS_V4, L"FWPM_CONDITION_IP_REMOTE_ADDRESS_V4" },
		{ FWPM_CONDITION_IP_REMOTE_ADDRESS_V6, L"FWPM_CONDITION_IP_REMOTE_ADDRESS_V6" },
		{ FWPM_CONDITION_RPC_OPNUM, L"FWPM_CONDITION_RPC_OPNUM" },
		{ FWPM_CONDITION_PROCESS_WITH_RPC_IF_UUID, L"FWPM_CONDITION_PROCESS_WITH_RPC_IF_UUID" },
		{ FWPM_CONDITION_RPC_EP_VALUE, L"FWPM_CONDITION_RPC_EP_VALUE" },
		{ FWPM_CONDITION_RPC_EP_FLAGS, L"FWPM_CONDITION_RPC_EP_FLAGS" },
		{ FWPM_CONDITION_CLIENT_TOKEN, L"FWPM_CONDITION_CLIENT_TOKEN" },
		{ FWPM_CONDITION_RPC_SERVER_NAME, L"FWPM_CONDITION_RPC_SERVER_NAME" },
		{ FWPM_CONDITION_RPC_SERVER_PORT, L"FWPM_CONDITION_RPC_SERVER_PORT" },
		{ FWPM_CONDITION_RPC_PROXY_AUTH_TYPE, L"FWPM_CONDITION_RPC_PROXY_AUTH_TYPE" },
		{ FWPM_CONDITION_CLIENT_CERT_KEY_LENGTH, L"FWPM_CONDITION_CLIENT_CERT_KEY_LENGTH" },
		{ FWPM_CONDITION_CLIENT_CERT_OID, L"FWPM_CONDITION_CLIENT_CERT_OID" },
		{ FWPM_CONDITION_NET_EVENT_TYPE, L"FWPM_CONDITION_NET_EVENT_TYPE" },
		{ FWPM_CONDITION_PEER_NAME, L"FWPM_CONDITION_PEER_NAME" },
		{ FWPM_CONDITION_REMOTE_ID, L"FWPM_CONDITION_REMOTE_ID" },
		{ FWPM_CONDITION_AUTHENTICATION_TYPE, L"FWPM_CONDITION_AUTHENTICATION_TYPE" },
		{ FWPM_CONDITION_KM_TYPE, L"FWPM_CONDITION_KM_TYPE" },
		{ FWPM_CONDITION_KM_MODE, L"FWPM_CONDITION_KM_MODE" },
		{ FWPM_CONDITION_IPSEC_POLICY_KEY, L"FWPM_CONDITION_IPSEC_POLICY_KEY" },
		{ FWPM_CONDITION_QM_MODE, L"FWPM_CONDITION_QM_MODE" },
		{ FWPM_CONDITION_COMPARTMENT_ID, L"FWPM_CONDITION_COMPARTMENT_ID" },
		{ FWPM_CONDITION_RESERVED0, L"FWPM_CONDITION_RESERVED0" },
		{ FWPM_CONDITION_RESERVED1, L"FWPM_CONDITION_RESERVED1" },
		{ FWPM_CONDITION_RESERVED2, L"FWPM_CONDITION_RESERVED2" },
		{ FWPM_CONDITION_RESERVED3, L"FWPM_CONDITION_RESERVED3" },
		{ FWPM_CONDITION_RESERVED4, L"FWPM_CONDITION_RESERVED4" },
		{ FWPM_CONDITION_RESERVED5, L"FWPM_CONDITION_RESERVED5" },
		{ FWPM_CONDITION_RESERVED6, L"FWPM_CONDITION_RESERVED6" },
		{ FWPM_CONDITION_RESERVED7, L"FWPM_CONDITION_RESERVED7" },
		{ FWPM_CONDITION_RESERVED8, L"FWPM_CONDITION_RESERVED8" },
		{ FWPM_CONDITION_RESERVED9, L"FWPM_CONDITION_RESERVED9" },
		{ FWPM_CONDITION_RESERVED10, L"FWPM_CONDITION_RESERVED10" },
		{ FWPM_CONDITION_RESERVED11, L"FWPM_CONDITION_RESERVED11" },
		{ FWPM_CONDITION_RESERVED12, L"FWPM_CONDITION_RESERVED12" },
		{ FWPM_CONDITION_RESERVED13, L"FWPM_CONDITION_RESERVED13" },
		{ FWPM_CONDITION_RESERVED14, L"FWPM_CONDITION_RESERVED14" },
		{ FWPM_CONDITION_RESERVED15, L"FWPM_CONDITION_RESERVED15" }
	};

	// Search for the GUID in the array
	for (const auto& condition : WfpConditions)
	{
		if (condition.fieldKey == fieldKey)
		{
			return condition.fieldName;
		}
	}

	// If no match found, return the GUID as a string
	return GuidToString(fieldKey);
}
*/
