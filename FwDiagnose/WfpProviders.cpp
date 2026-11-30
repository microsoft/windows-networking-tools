// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <string>
#include <vector>

#include <windows.h>
#include <fwpmu.h>

#include "WfpCounters.h"
#include "NormalizedFirewallRule.h"

#include <wil/stl.h>
#include <wil/resource.h>

static std::vector<ProviderDetails> g_all_providers;

// internal providers
constexpr GUID TEREDO_WFP_PROVIDER_GUID = {
    .Data1 = 0x893a4f22, .Data2 = 0x9bba, .Data3 = 0x49b7, .Data4 = {0x8c, 0x66, 0x3d, 0x40, 0x92, 0x9c, 0x8f, 0xd5}};
// MipsProviderGuid in code
constexpr GUID MPSSVC_IPSEC_PROVIDER = {
    .Data1 = 0x1bebc969, .Data2 = 0x61a5, .Data3 = 0x4732, .Data4 = {0xa1, 0x77, 0x84, 0x7a, 0x08, 0x17, 0x86, 0x2a}};
// NduWfpCalloutProviderGuid in code
constexpr GUID NDU_WFP_CALLOUT_PROVIDER = {
    .Data1 = 0x8e44982a, .Data2 = 0xf477, .Data3 = 0x11df, .Data4 = {0x85, 0xce, 0x78, 0xe7, 0xd1, 0x81, 0x01, 0x90}};
// LipsProviderGuid in code
constexpr GUID MPSSVC_POLICY_AGENT_IPSEC_PROVIDER = {
    .Data1 = 0xaa6a7d87, .Data2 = 0x7f8f, .Data3 = 0x4d2a, .Data4 = {0xbe, 0x53, 0xfd, 0xa5, 0x55, 0xcd, 0x5f, 0xe3}};

const GUID BuiltInProviders[] = {
    FWPM_PROVIDER_MPSSVC_WSH,
    FWPM_PROVIDER_MPSSVC_WF,
    FWPM_PROVIDER_MPSSVC_EDP,
    FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
    FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
    FWPM_PROVIDER_IKEEXT,
    FWPM_PROVIDER_IPSEC_DOSP_CONFIG,
    FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
    FWPM_PROVIDER_TCP_TEMPLATES,
    MPSSVC_IPSEC_PROVIDER,
    MPSSVC_POLICY_AGENT_IPSEC_PROVIDER,
    TEREDO_WFP_PROVIDER_GUID,
    NDU_WFP_CALLOUT_PROVIDER,
};

static PCWSTR
BuiltInProvidersToString(const GUID& guid) noexcept
{
	if (guid == FWPM_PROVIDER_IKEEXT)
	{
		return L"FWPM_PROVIDER_IKEEXT";
	}
	if (guid == FWPM_PROVIDER_IPSEC_DOSP_CONFIG)
	{
		return L"FWPM_PROVIDER_IPSEC_DOSP_CONFIG";
	}
	if (guid == FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD)
	{
		return L"FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD";
	}
	if (guid == FWPM_PROVIDER_TCP_TEMPLATES)
	{
		return L"FWPM_PROVIDER_TCP_TEMPLATES";
	}
	if (guid == FWPM_PROVIDER_MPSSVC_WSH)
	{
		return L"FWPM_PROVIDER_MPSSVC_WSH";
	}
	if (guid == FWPM_PROVIDER_MPSSVC_WF)
	{
		return L"FWPM_PROVIDER_MPSSVC_WF";
	}
	if (guid == FWPM_PROVIDER_MPSSVC_EDP)
	{
		return L"FWPM_PROVIDER_MPSSVC_EDP";
	}
	if (guid == FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS)
	{
		return L"FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS";
	}
	if (guid == FWPM_PROVIDER_MPSSVC_APP_ISOLATION)
	{
		return L"FWPM_PROVIDER_MPSSVC_APP_ISOLATION";
	}
	if (guid == TEREDO_WFP_PROVIDER_GUID)
	{
		return L"TEREDO_WFP_PROVIDER_GUID";
	}
	if (guid == MPSSVC_IPSEC_PROVIDER)
	{
		return L"MPSSVC_IPSEC_PROVIDER";
	}
	if (guid == NDU_WFP_CALLOUT_PROVIDER)
	{
		return L"NDU_WFP_CALLOUT_PROVIDER";
	}
	if (guid == MPSSVC_POLICY_AGENT_IPSEC_PROVIDER)
	{
		return L"MPSSVC_POLICY_AGENT_IPSEC_PROVIDER";
	}
	FAIL_FAST();
}

std::wstring
ProviderToString(const ProviderDetails& provider)
{
	if (std::ranges::find(BuiltInProviders, provider.providerKey) != std::end(BuiltInProviders))
	{
		if (!provider.serviceName.empty())
		{
			return wil::str_printf<std::wstring>(
			    L"%ls [%ls] (service name %ls)",
			    BuiltInProvidersToString(provider.providerKey),
			    provider.displayName.c_str(),
			    provider.serviceName.c_str());
		}
		return wil::str_printf<std::wstring>(
		    L"%ls [%ls] (no service name)",
		    BuiltInProvidersToString(provider.providerKey),
		    provider.displayName.c_str());
	}

	if (!provider.serviceName.empty())
	{
		return wil::str_printf<std::wstring>(
		    L"%ls (service name %ls)",
		    provider.displayName.c_str(),
		    provider.serviceName.c_str());
	}
	return wil::str_printf<std::wstring>(L"%ls (no service name)", provider.displayName.c_str());
}

const std::vector<ProviderDetails>&
ReadWfpProviders() noexcept
{
	return g_all_providers;
}

void
ResetProviderFilterCounts() noexcept
{
	for (auto& provider : g_all_providers)
	{
		provider.filterCount = 0;
		provider.disabledFilterCount = 0;
		provider.persistentFilterCount = 0;
	}
}

void
WriteWfpProviders()
{
	std::printf(
	    "\n"
	    "**************************************************************************************\n"
	    "                                     WFP Providers                                    \n"
	    "**************************************************************************************\n");
	std::printf(
	    "  * Total Providers: %zu\n"
	    "  * Total 3rd party providers: %zd\n",
	    g_all_providers.size(),
	    std::ranges::count_if(
	        g_all_providers,
	        [](const ProviderDetails& provider)
	        {
		        return provider.is_third_party_provider;
	        }));
	for (const auto& provider : g_all_providers)
	{
		if (provider.is_third_party_provider)
		{
			std::printf(
			    "      %ls\n",
			    provider.displayName.empty() ? L"(no display name)"
			                                 : GetEscapedConsoleText(provider.displayName).c_str());
		}
	}

	if (VerboseOutputEnabled())
	{
		for (const auto& provider : g_all_providers)
		{
			std::printf("    %ls\n", GetEscapedConsoleText(ProviderToString(provider)).c_str());
		}
	}
}

void
LoadWfpProviders() noexcept
try
{
	g_all_providers.clear();

	HANDLE engine_handle = GetFwpmEngineHandle();
	HANDLE enum_handle{};
	auto fwpm_error = FwpmProviderCreateEnumHandle0(engine_handle, nullptr, &enum_handle);
	if (fwpm_error != ERROR_SUCCESS)
	{
		std::printf("*** FwpmProviderCreateEnumHandle0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
		THROW_WIN32(fwpm_error);
	}
	const auto close_enum_handle = wil::scope_exit(
	    [&]
	    {
		    FwpmProviderDestroyEnumHandle0(engine_handle, enum_handle);
	    });

	for (;;)
	{
		FWPM_PROVIDER0** entries{};
		constexpr UINT32 entries_quested = 100;
		UINT32 numEntriesReturned{};
		fwpm_error = FwpmProviderEnum0(engine_handle, enum_handle, entries_quested, &entries, &numEntriesReturned);
		if (fwpm_error != ERROR_SUCCESS)
		{
			std::printf("*** FwpmProviderEnum0 failed: 0x%lx\n", HRESULT_FROM_WIN32(fwpm_error));
			THROW_WIN32(fwpm_error);
		}
		const auto free_Provider_entries = wil::scope_exit(
		    [&]
		    {
			    FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
		    });

		for (UINT32 i = 0; i < numEntriesReturned; ++i)
		{
			const auto* current_fwpm_filter = entries[i];
			g_all_providers.push_back(
			    ProviderDetails{
			        .providerKey = current_fwpm_filter->providerKey,
			        .displayName = current_fwpm_filter->displayData.name ? current_fwpm_filter->displayData.name : L"",
			        .serviceName = current_fwpm_filter->serviceName ? current_fwpm_filter->serviceName : L"",
			        .is_third_party_provider = std::ranges::find(BuiltInProviders, current_fwpm_filter->providerKey) ==
			                                   std::end(BuiltInProviders)});
		}

		if (numEntriesReturned < entries_quested)
		{
			break;
		}
	}

	// sort by layer
	std::ranges::sort(
	    g_all_providers,
	    [](const ProviderDetails& left, const ProviderDetails& right)
	    {
		    const auto* const left_is_built_in = std::ranges::find(BuiltInProviders, left.providerKey);
		    const auto* const right_is_built_in = std::ranges::find(BuiltInProviders, right.providerKey);

		    // if only the left is built in, prefer the left
		    if (left_is_built_in != std::end(BuiltInProviders) && right_is_built_in == std::end(BuiltInProviders))
		    {
			    return true;
		    }
		    // if only the right is built in, prefer the right
		    if (left_is_built_in == std::end(BuiltInProviders) && right_is_built_in != std::end(BuiltInProviders))
		    {
			    return false;
		    }
		    // if both are built in, sort by the order in the BuiltInProviders array
		    if (left_is_built_in != std::end(BuiltInProviders) && right_is_built_in != std::end(BuiltInProviders))
		    {
			    return left_is_built_in < right_is_built_in;
		    }
		    // if neither are built in, sort by service name
		    if (left_is_built_in == std::end(BuiltInProviders) && right_is_built_in == std::end(BuiltInProviders))
		    {
			    // if neither are built in, sort by service name
			    return left.displayName < right.displayName;
		    }
		    // should never get here
		    FAIL_FAST();
	    });
}
catch (const std::exception& e)
{
	std::printf("*** Exception occurred while reading providers : %hs\n", e.what());
}

ProviderDetails&
FindProvider(const GUID& providerKey)
{
	const auto found_provider = std::ranges::find(g_all_providers, providerKey, &ProviderDetails::providerKey);
	if (found_provider != g_all_providers.end())
	{
		return *found_provider;
	}
	THROW_WIN32(ERROR_NOT_FOUND);
}

void
PrintProviderFilterDetails()
{
	// sort by filter counts, then print the details
	std::ranges::sort(
	    g_all_providers,
	    [](const ProviderDetails& left, const ProviderDetails& right)
	    {
		    return (left.filterCount + left.disabledFilterCount + left.persistentFilterCount) >
		           (right.filterCount + right.disabledFilterCount + right.persistentFilterCount);
	    });

	for (const auto& provider : g_all_providers)
	{
		if (provider.filterCount + provider.disabledFilterCount + provider.persistentFilterCount == 0)
		{
			continue;
		}

		const auto built_in_provider_string = GetEscapedConsoleText(ProviderToString(provider));
		std::printf(
		    "    %ls : [filter count: %zu] %ls (disabled filters: %zu, persistent filters: %zu)\n",
		    GuidToString(provider.providerKey).c_str(),
		    provider.filterCount,
		    built_in_provider_string.c_str(),
		    provider.disabledFilterCount,
		    provider.persistentFilterCount);
	}
}