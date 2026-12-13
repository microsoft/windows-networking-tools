// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <algorithm>
#include <vector>
#include <string>
#include <optional>
#include <tuple>
#include <ranges>
#include <iostream>
#include <initializer_list>
#include <type_traits>
#include <cstdint>
#include <utility>

#include <Windows.h>
#include <sddl.h>

#include "FwDiagnose.h"
#include "firewall.h"
#include "FirewallRules.h"
#include "ProfileJsonReport.h"
#include "RuleStatusAnalysis.h"

#include <icftypes.h>
#include <netfw.h>
#include <numeric>

#include "NormalizedFirewallRule.h"
#include "AppContainers.h"
#include "AppPackageReferenceAnalysis.h"
#include "InboundProfileAnalysis.h"
#include "ShieldsUpChange.h"

#include "ctWmiInstance.hpp"

#include <wil/stl.h>
#include <wil/com.h>
#include <wil/resource.h>
#include <wil/registry.h>

// Shield's Up Mode
// INetFwPolicy2::get/put_BlockAllInboundTraffic
constexpr uint32_t g_minimumBannerSize = 86;

static HMODULE g_FirewallApiModule = nullptr;
static decltype(FWOpenPolicyStore)* g_FWOpenPolicyStore = nullptr;
static decltype(FWClosePolicyStore)* g_FWClosePolicyStore = nullptr;
static decltype(FWEnumFirewallRules)* g_FWEnumFirewallRules = nullptr;
static decltype(FWDeleteFirewallRule)* g_FWDeleteFirewallRule = nullptr;

static FirewallPolicyObjects g_policy_objects[] = // NOLINT(bugprone-throwing-static-initialization)
    {
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Local",
         .store_type = FW_STORE_TYPE_LOCAL},
        // { .type= FW_STORE_TYPE_DYNAMIC, .type_string= "Dynamic", .normalizedRules = {}},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Group Policy",
         .store_type = FW_STORE_TYPE_GPO},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Group Policy (RSOP)",
         .store_type = FW_STORE_TYPE_GP_RSOP},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Windows Service Hardening (Static)",
         .store_type = FW_STORE_TYPE_WSH_STATIC},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Windows Service Hardening (Configurable)",
         .store_type = FW_STORE_TYPE_WSH_CONFIGURABLE},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Interface-Isolation",
         .store_type = FW_STORE_TYPE_IF_ISO},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Interface-Isolation (Dynamic)",
         .store_type = FW_STORE_TYPE_IF_ISO_DYNAMIC},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Application-Isolation",
         .store_type = FW_STORE_TYPE_APP_ISO},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Mobile-Device-Management (MDM)",
         .store_type = FW_STORE_TYPE_MDM},
        {.parent_rule = nullptr,
         .normalizedRules = {},
         .store_type_string = "Tenant Restrictions",
         .store_type = FW_STORE_TYPE_TENANT_RESTRICTIONS},
};

static void
PrintStoreLoadFailure(const FirewallPolicyObjects& policy) noexcept
{
	std::printf(
	    "  * Could not load the rules from the %hs store: %ls failed (0x%08X) - it was not analyzed\n",
	    policy.store_type_string,
	    GetStoreLoadOperation(policy),
	    static_cast<uint32_t>(policy.load_result));
	RecordOperationFailure(policy.load_result);
}

namespace details
{
// Load the necessary functions from the FirewallAPI DLL
// as documented https://learn.microsoft.com/en-us/windows/win32/ics/firewall-functions
//   operation [out] - the API being called; when this throws, the API that failed
static void
LoadFirewallFunctions(PCWSTR& operation)
{
	operation = FW_API(LoadLibraryW);
	g_FirewallApiModule = LoadLibraryW(L"FirewallAPI.dll");
	THROW_LAST_ERROR_IF(!g_FirewallApiModule);
	operation = FW_API(GetProcAddress);
	g_FWOpenPolicyStore = reinterpret_cast<decltype(FWOpenPolicyStore)*>(
	    GetProcAddress(g_FirewallApiModule, "FWOpenPolicyStore")); // NOLINT(clang-diagnostic-cast-function-type-strict)
	THROW_LAST_ERROR_IF_NULL(g_FWOpenPolicyStore);
	g_FWClosePolicyStore = reinterpret_cast<decltype(FWClosePolicyStore)*>(GetProcAddress(
	    g_FirewallApiModule,
	    "FWClosePolicyStore")); // NOLINT(clang-diagnostic-cast-function-type-strict)
	THROW_LAST_ERROR_IF_NULL(g_FWClosePolicyStore);
	g_FWEnumFirewallRules = reinterpret_cast<decltype(FWEnumFirewallRules)*>(GetProcAddress(
	    g_FirewallApiModule,
	    "FWEnumFirewallRules")); // NOLINT(clang-diagnostic-cast-function-type-strict)
	THROW_LAST_ERROR_IF_NULL(g_FWEnumFirewallRules);
	g_FWDeleteFirewallRule = reinterpret_cast<decltype(FWDeleteFirewallRule)*>(GetProcAddress(
	    g_FirewallApiModule,
	    "FWDeleteFirewallRule")); // NOLINT(clang-diagnostic-cast-function-type-strict)
	THROW_LAST_ERROR_IF_NULL(g_FWDeleteFirewallRule);
	operation = nullptr;
}

static HRESULT
LoadFirewallRulesFromStore(FirewallPolicyObjects& policy)
{
	ChronoTimer timer;
	policy.load_operation = nullptr;

	const auto store_access_right = CleanBrokenRulesEnabled() && !StoreAllowsOnlyReadAccess(policy.store_type)
	                                    ? FW_POLICY_ACCESS_RIGHT_READ_WRITE
	                                    : FW_POLICY_ACCESS_RIGHT_READ;

	// try all supported versions of the Firewall API - from most recent to oldest supported
	DWORD openStoreError{};
	WORD versionSelected{};
	for (const auto version : {FW_BINARY_VERSION_33, FW_BINARY_VERSION_31, FW_BINARY_VERSION_27})
	{
		versionSelected = version;
		timer.start("OpenPolicyStore");
		openStoreError = g_FWOpenPolicyStore(
		    versionSelected,
		    nullptr,
		    policy.store_type,
		    store_access_right,
		    FW_POLICY_STORE_FLAGS_NONE,
		    &policy.store_handle);
		if (openStoreError == ERROR_SUCCESS)
		{
			// succeeded in opening the store
			break;
		}

		if (openStoreError != ERROR_SUCCESS)
		{
			if (openStoreError == ERROR_ACCESS_DENIED)
			{
				// every store can be denied for the same reason, so only print this once
				static bool printed_elevation_message = false;
				if (!printed_elevation_message)
				{
					printed_elevation_message = true;
					std::printf(
					    "\n  Administrative privileges required - try running from an elevated Administrator "
					    "command prompt\n");
				}
				policy.load_operation = FW_API(FWOpenPolicyStore);
				return HRESULT_FROM_WIN32(openStoreError);
			}

			if (openStoreError == ERROR_FILE_NOT_FOUND)
			{
				// std::printf("\n  The %s Firewall Policy Store does not exist on this system.", policy.type_string);
				// this succeeded in opening the store (version is supported), but it does not exist on this system
				policy.load_operation = FW_API(FWOpenPolicyStore);
				return HRESULT_FROM_WIN32(openStoreError);
			}
		}
		timer.end();
	}
	if (openStoreError != ERROR_SUCCESS)
	{
		std::printf(
		    "  Failed to open %s firewall policy store. Error: 0x%lx\n",
		    policy.store_type_string,
		    HRESULT_FROM_WIN32(openStoreError));
		policy.load_operation = FW_API(FWOpenPolicyStore);
		return HRESULT_FROM_WIN32(openStoreError);
	}

	timer.start("EnumFirewallRules");
	DWORD num_rules = 0;
	const auto enumRulesError = g_FWEnumFirewallRules(
	    policy.store_handle,
	    static_cast<DWORD>(FW_RULE_STATUS_CLASS_ALL),
	    FW_PROFILE_TYPE_ALL,
	    FW_ENUM_RULES_FLAG_INCLUDE_METADATA | FW_ENUM_RULES_FLAG_RESOLVE_NAME | FW_ENUM_RULES_FLAG_RESOLVE_DESCRIPTION,
	    &num_rules,
	    &policy.parent_rule);
	if (enumRulesError != ERROR_SUCCESS)
	{
		std::printf("  Failed to enumerate firewall rules. Error: 0x%lx\n", HRESULT_FROM_WIN32(enumRulesError));
		policy.load_operation = FW_API(FWEnumFirewallRules);
		THROW_WIN32(enumRulesError);
	}
	timer.end();

	// cannot FWFreeFirewallRules - we keep those pointers around to read later

	timer.start("Normalizing Firewall rules into a vector");
	FW_RULE* rule_iterator = policy.parent_rule;
	while (rule_iterator)
	{
		policy.normalizedRules.emplace_back(rule_iterator, versionSelected);
		rule_iterator = rule_iterator->pNext;
	}
	timer.end();

	FAIL_FAST_IF(num_rules != policy.normalizedRules.size());

	// std::printf("  * Found a total of %zu Firewall rules\n", policy.normalizedRules.size());
	if (!policy.normalizedRules.empty())
	{
		timer.start("Sorting Firewall rules");
		std::ranges::sort(
		    policy.normalizedRules,
		    [](const NormalizedFirewallRule& lhs, const NormalizedFirewallRule& rhs) noexcept
		    {
			    return RuleDetailsComparison(lhs, rhs, comparison_policy_compare_all) < 0;
		    });
		timer.end();
		if (VerboseOutputEnabled())
		{
			std::printf("\n");
		}
	}

	return S_OK;
}

//
// RankRulesByFilterCounts
//
// Ranks one store's rule names by WFP filter and filter-condition counts, writes the rankings
// to the JSON report, and prints them. Records a failure for the exit code when the WFP filters
// could not be read.
//
// Parameters:
//   policy [in] - the store whose rules are ranked; LoadWfpFilters must already have run
//
static void
RankRulesByFilterCounts(const FirewallPolicyObjects& policy, JsonCommand command)
{
	// the only link from filters to rules is the display name
	SortFilterDetailsByName();
	const auto filtersLoad = GetWfpFiltersLoadResult();
	const auto rankings = AnalyzeFilterRankings(
	    policy.normalizedRules,
	    filtersLoad.error,
	    GetWfpLoadOperation(filtersLoad),
	    VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary,
	    [](const NormalizedString& rule_name)
	    {
		    return FilterCounts{CountFiltersByName(rule_name), CountFilterConditionsByName(rule_name)};
	    });
	if (FAILED(rankings.filtersLoadResult))
	{
		RecordOperationFailure(rankings.filtersLoadResult);
	}

	WriteFilterRankingsJson(policy, rankings, command);
	std::printf("%ls", PrintFilterRankings(rankings).c_str());
}

//
// CheckForDuplicateRules
//
// Finds one store's sets of duplicate rules, writes them to the JSON report, and prints them.
//
// Parameters:
//   policy  [in, out] - the store whose rules are checked; its rules are reordered so each set is adjacent
//   command [in]      - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
// Returns:
//   The sets of duplicate rules, which refer into policy.normalizedRules; DeleteDuplicateRules
//   deletes all but one rule of each set.
//
static DuplicateAnalysis
CheckForDuplicateRules(FirewallPolicyObjects& policy, JsonCommand command)
{
	auto analysis = AnalyzeDuplicateRules(policy.normalizedRules);
	WriteDuplicateAnalysisJson(policy, analysis, command);
	std::printf(
	    "%ls",
	    PrintDuplicateAnalysis(analysis, VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary)
	        .c_str());
	return analysis;
}

static void
CheckForMissingAppRules(const FirewallPolicyObjects& policy, JsonCommand command)
{
	const auto analysis = AnalyzeApplicationRules(
	    policy.normalizedRules,
	    RunningUnderWow64() ? ApplicationFileCheck::SkippedWow64Redirection : ApplicationFileCheck::Completed);
	WriteApplicationAnalysisJson(policy, analysis, command);
	std::printf(
	    "%ls",
	    PrintApplicationAnalysis(analysis, VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary)
	        .c_str());
}

static void
CheckForMissingAppPackage(FirewallPolicyObjects& policy, JsonCommand command)
{
	const PackageLookups lookups{
	    [](PCWSTR package_sid)
	    {
		    return std::get<1>(FindPackageSid(package_sid)) != AppContainerName::None;
	    },
	    [](const NormalizedString& package_family_name)
	    {
		    return std::get<1>(FindPackageFamilyName(package_family_name)) != AppContainerName::None;
	    }};
	auto analysis =
	    AnalyzePackageRules(policy.normalizedRules, GetAppPackagesLoadResult(), lookups, GetAppContainerSidFailures());
	if (FAILED(analysis.packagesLoadResult))
	{
		analysis.packagesLoadOperation = GetAppPackagesFailedOperation();
		RecordOperationFailure(analysis.packagesLoadResult);
	}

	WritePackageAnalysisJson(policy, analysis, command);
	std::printf(
	    "%ls",
	    PrintPackageAnalysis(analysis, VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary)
	        .c_str());
}

static void
CheckUnresolvedUserAccountRules(FirewallPolicyObjects& policy, JsonCommand command)
{
	const bool check_for_local_profile =
	    policy.store_type == FW_STORE_TYPE_APP_ISO || policy.store_type == FW_STORE_TYPE_IF_ISO;

	/*
		 * If a SID references a non-existing user account for an App-Isolation or Interface-Isolation rule, flag it to be deleted
		 *
			> reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\ProfileList"

			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList
				Default    REG_EXPAND_SZ    %SystemDrive%\Users\Default
				ProfilesDirectory    REG_EXPAND_SZ    %SystemDrive%\Users
				ProgramData    REG_EXPAND_SZ    %SystemDrive%\ProgramData
				Public    REG_EXPAND_SZ    %SystemDrive%\Users\Public

			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-12-1-910410835-1306523740-2996082354-1245529378
			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-18
			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-19
			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-20
			HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-99-486568272-975562994-1883531608-2732234258-332540751
		*/

	// resolves a local profile SID (its ProfileList key name without .bak) for the debug trace; the key counts as a
	// local profile either way
	const auto convert_sid_to_name = [](PCWSTR sid_string) -> std::optional<LocalProfileNameError>
	{
		const auto print_unresolved_profile = [](PCWSTR sid)
		{
			if (DebugOutputEnabled())
			{
				std::printf(
				    "    Local profile SID: %ls  (Failed to resolve the SID)\n",
				    GetEscapedConsoleText(sid).c_str());
			}
		};

		std::wstring localUserOwnerName;
		std::wstring localUserDomainName;

		// process the local user owner string for string resources
		wil::unique_any_psid localUserOwnerSid;
		if (!ConvertStringSidToSidW(sid_string, localUserOwnerSid.addressof()))
		{
			const auto gle = GetLastError();
			if (VerboseOutputEnabled())
			{
				std::printf(
				    "ConvertStringSidToSidW(%ls) failed (0x%08X)\n",
				    GetEscapedConsoleText(sid_string).c_str(),
				    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
			}
			print_unresolved_profile(sid_string);
			return LocalProfileNameError{UserOwnerResolveFailure::InvalidSidString, HRESULT_FROM_WIN32(gle)};
		}

		DWORD localUserOwnerNameSize = 0;
		DWORD cchReferencedDomainName = 0;
		SID_NAME_USE sid_name_use = SidTypeUser;
		if (!LookupAccountSidW(
		        nullptr,
		        localUserOwnerSid.get(),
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
				        localUserOwnerSid.get(),
				        localUserOwnerName.data(),
				        &localUserOwnerNameSize,
				        localUserDomainName.data(),
				        &cchReferencedDomainName,
				        &sid_name_use))
				{
					const auto gle = GetLastError();
					if (DebugOutputEnabled())
					{
						std::printf(
						    "LookupAccountSidW(%ls) failed (0x%08X)\n",
						    GetEscapedConsoleText(sid_string).c_str(),
						    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
					}
					print_unresolved_profile(sid_string);
					return LocalProfileNameError{UserOwnerResolveFailure::AccountLookupFailed, HRESULT_FROM_WIN32(gle)};
				}

				// on success, the sizes exclude the null terminator that the first call included
				localUserOwnerName.resize(localUserOwnerNameSize);
				localUserDomainName.resize(cchReferencedDomainName);

				if (DebugOutputEnabled())
				{
					if (localUserDomainName.empty())
					{
						std::printf(
						    "Successfully converted LocalUserOwner SID %ls to %ls\n",
						    GetEscapedConsoleText(sid_string).c_str(),
						    GetEscapedConsoleText(localUserOwnerName).c_str());
					}
					else
					{
						std::printf(
						    "Successfully converted LocalUserOwner SID %ls to %ls\\%ls\n",
						    GetEscapedConsoleText(sid_string).c_str(),
						    GetEscapedConsoleText(localUserDomainName).c_str(),
						    GetEscapedConsoleText(localUserOwnerName).c_str());
					}
				}
			}
			else
			{
				const auto gle = GetLastError();
				if (DebugOutputEnabled())
				{
					std::printf(
					    "LookupAccountSidW(%ls) failed (0x%08X)\n",
					    GetEscapedConsoleText(sid_string).c_str(),
					    static_cast<uint32_t>(HRESULT_FROM_WIN32(gle)));
				}
				print_unresolved_profile(sid_string);
				return LocalProfileNameError{UserOwnerResolveFailure::AccountLookupFailed, HRESULT_FROM_WIN32(gle)};
			}
		}
		else
		{
			// should never happen
			FAIL_FAST();
		}

		if (DebugOutputEnabled())
		{
			std::printf(
			    "    Local profile SID: %ls  (%ls\\%ls)\n",
			    GetEscapedConsoleText(sid_string).c_str(),
			    GetEscapedConsoleText(localUserDomainName).c_str(),
			    GetEscapedConsoleText(localUserOwnerName).c_str());
		}
		return std::nullopt;
	};

	LocalProfiles local_profiles;
	if (check_for_local_profile)
	{
		if (VerboseOutputEnabled())
		{
			std::printf(
			    "  NOTE: Since this is an App-Isolation or Interface-Isolation store,\n"
			    "        rules with unresolved local user profiles are unnecessary and unused,\n"
			    "        as those rules are automatically recreated each time a local profile is created\n"
			    "\n");
		}

		if (DebugOutputEnabled())
		{
			std::printf("  * Querying local user profiles from the registry...\n");
		}

		// the API being called, reported when it throws; nullptr while no API is called
		PCWSTR read_operation{};
		try
		{
			read_operation = FW_API(RegOpenKeyExW);
			const auto profile_key = wil::reg::open_unique_key(
			    HKEY_LOCAL_MACHINE,
			    LR"(Software\Microsoft\Windows NT\CurrentVersion\ProfileList)");
			std::vector<std::wstring> profile_sids;
			// the iterator calls RegEnumKeyExW when it is created and on each increment
			read_operation = FW_API(RegEnumKeyExW);
			auto key = wil::reg::key_iterator{profile_key.get()};
			while (key != wil::reg::key_iterator{})
			{
				read_operation = nullptr;
				profile_sids.push_back(key->name);
				read_operation = FW_API(RegEnumKeyExW);
				++key;
			}
			read_operation = nullptr;
			local_profiles = BuildLocalProfiles(profile_sids, convert_sid_to_name);
		}
		catch (...)
		{
			// without the profile list, every owner would look like it has no local profile
			local_profiles = LocalProfiles{};
			local_profiles.check = LocalProfileCheck::Failed;
			local_profiles.readResult = wil::ResultFromCaughtException();
			local_profiles.readOperation = read_operation;
			RecordOperationFailure(local_profiles.readResult);
		}

		if (DebugOutputEnabled())
		{
			std::printf("\n");
		}
	}

	const auto analysis = AnalyzeUserOwnerRules(policy.normalizedRules, local_profiles);
	if (DebugOutputEnabled())
	{
		for (const auto& rule : policy.normalizedRules)
		{
			if (rule.successfully_resolved_user_name_with_local_profile.value_or(false))
			{
				std::printf(
				    "    Rule with a SID matching a local profile:  '%ls' (%ls\\%ls)\n"
				    "      [%ls:  %ls]\n",
				    GetEscapedConsoleText(rule.fw_rule->wszLocalUserOwner).c_str(),
				    GetEscapedConsoleText(rule.local_user_domain_name).c_str(),
				    GetEscapedConsoleText(rule.local_user_owner_name).c_str(),
				    rule.rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
				    GetEscapedConsoleText(rule.rule_name.value.empty() ? rule.rule_id : rule.GetRuleNameForConsole())
				        .c_str());
			}
		}
	}

	WriteUserOwnerAnalysisJson(policy, analysis, command);
	std::printf(
	    "%ls",
	    PrintUserOwnerAnalysis(analysis, VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary)
	        .c_str());
}

//
// ReportRuleTextResolutionFailures
//
// Prints and writes to the JSON report the store's rule names and descriptions whose string resource could not
// be resolved, and writes to the JSON report the rule properties whose derivation failed. Reported with and
// without -verbose; the console prints nothing when there are none, and does not print the property failures.
//
// Parameters:
//   policy  [in] - the store, whose record in the JSON report must already be written
//   command [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//   scope   [in] - the property failures the command reports
//
static void
ReportRuleTextResolutionFailures(const FirewallPolicyObjects& policy, JsonCommand command, PropertyFailureScope scope)
{
	const auto failures = GetRuleTextResolutionFailures(policy.normalizedRules);
	std::printf("%ls", PrintRuleTextResolutionFailures(failures).c_str());
	WriteRuleTextResolutionFailuresJson(policy, failures, command);
	WritePropertyFailuresJson(policy, GetPropertyFailures(policy.normalizedRules, scope), command);
}

static void
CheckForRulesWithErrorStatus(const FirewallPolicyObjects& policy, JsonCommand command)
{
	const auto& normalized_rules = policy.normalizedRules;
	const auto status = AnalyzeRuleStatus(normalized_rules);
	const auto rules_with_no_errors = status.noErrorCount;
	const auto& status_categories = status.categories;

	const auto verbose_lines = GetRuleStatusConsoleLines(status_categories);
	const auto& verbose_rules_partially_ignored_error_strings = verbose_lines.partiallyIgnored;
	const auto& verbose_rules_completely_ignored_error_strings = verbose_lines.ignored;
	const auto& verbose_rules_with_parsing_errors_error_strings = verbose_lines.parsingError;
	const auto& verbose_rules_with_semantic_errors_error_strings = verbose_lines.semanticError;
	const auto& verbose_rules_with_runtime_errors_error_strings = verbose_lines.runtimeError;
	const auto& verbose_rules_with_unknown_errors_error_strings = verbose_lines.unknown;

	WriteFirewallRuleStatusJson(
	    policy,
	    rules_with_no_errors,
	    status_categories,
	    command,
	    RuleStatusAnalysis::Performed);

	if (!normalized_rules.empty())
	{
		std::printf("  * Summary of status analysis of firewall rules:\n");
		std::printf(
		    "   - count of rules with no errors: %zu (out of a total of %zu rules)\n",
		    rules_with_no_errors,
		    normalized_rules.size());

		if (VerboseOutputEnabled() || !verbose_rules_partially_ignored_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with partially ignored (some fields not understood): %zu\n",
			    verbose_rules_partially_ignored_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_partially_ignored_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}

		if (VerboseOutputEnabled() || !verbose_rules_completely_ignored_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with completely ignored (newer schema with unknown fields): %zu\n",
			    verbose_rules_completely_ignored_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_completely_ignored_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}

		if (VerboseOutputEnabled() || !verbose_rules_with_parsing_errors_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with parsing errors: %zu\n",
			    verbose_rules_with_parsing_errors_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_with_parsing_errors_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}

		if (VerboseOutputEnabled() || !verbose_rules_with_semantic_errors_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with semantic errors: %zu\n",
			    verbose_rules_with_semantic_errors_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_with_semantic_errors_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}

		if (VerboseOutputEnabled() || !verbose_rules_with_runtime_errors_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with runtime errors: %zu\n",
			    verbose_rules_with_runtime_errors_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_with_runtime_errors_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}

		if (VerboseOutputEnabled() || !verbose_rules_with_unknown_errors_error_strings.empty())
		{
			std::printf(
			    "   - count of rules with unknown errors: %zu\n",
			    verbose_rules_with_unknown_errors_error_strings.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& error_string : verbose_rules_with_unknown_errors_error_strings)
				{
					std::printf("       %ls", error_string.c_str());
				}
			}
		}
	}
}
} // namespace details

bool
HasFirewallAdminAccess()
{
	ChronoTimer timer;
	FW_POLICY_STORE_HANDLE test_handle = nullptr;

	timer.start("OpenPolicyStore");
	const auto openStoreError = g_FWOpenPolicyStore(
	    FW_BINARY_VERSION_27, // the earliest version supported - just testing for access
	    nullptr,
	    FW_STORE_TYPE_LOCAL,
	    FW_POLICY_ACCESS_RIGHT_READ_WRITE,
	    FW_POLICY_STORE_FLAGS_NONE,
	    &test_handle);
	if (openStoreError != ERROR_SUCCESS)
	{
		if (openStoreError == ERROR_ACCESS_DENIED)
		{
			return false;
		}
		THROW_WIN32(openStoreError);
	}
	timer.end();

	g_FWClosePolicyStore(test_handle);
	return true;
}

HRESULT
LoadFirewallRules() noexcept
try
{
	PCWSTR functionsOperation{};
	try
	{
		details::LoadFirewallFunctions(functionsOperation);
	}
	catch (...)
	{
		// no store can be opened: each records the failure, so the console and JSON name the API that failed
		const auto error = wil::ResultFromCaughtException();
		for (auto& policy : g_policy_objects)
		{
			policy.load_result = error;
			policy.load_operation = functionsOperation;
		}
		return error;
	}

	// a failure in one store must not prevent loading the others: each store records its own result
	HRESULT first_failure = S_OK;
	for (auto& policy : g_policy_objects)
	{
		try
		{
			policy.load_result = details::LoadFirewallRulesFromStore(policy);
		}
		catch (...)
		{
			policy.load_result = wil::ResultFromCaughtException();
		}

		if (SUCCEEDED(first_failure) && StoreFailedToLoad(policy))
		{
			first_failure = policy.load_result;
		}
	}
	return first_failure;
}
CATCH_RETURN()

//
// AnalyzeFirewallRulesReferencingAppPackages
//
// Reports package inventory separately and classifies each collected firewall store without using installed
// inventory to decide rule-reference categories.
//
// Returns:
//   S_OK after the configured stores have been processed; failures are recorded by store collection.
//
HRESULT
AnalyzeFirewallRulesReferencingAppPackages()
{
	WriteAppPackageInventoryJson(GetAppPackageInventorySnapshot(), JsonCommand::AnalyzeAppPackageRules);

	for (auto& policy : g_policy_objects)
	{
		if (StoreFailedToLoad(policy))
		{
			PrintStoreLoadFailure(policy);
			WriteAppPackageReferenceStoreJson(policy, nullptr, JsonCommand::AnalyzeAppPackageRules);
			continue;
		}
		if (policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
		{
			WriteAppPackageReferenceStoreJson(policy, nullptr, JsonCommand::AnalyzeAppPackageRules);
			continue;
		}

		std::vector<AppPackageRuleInput> inputs;
		inputs.reserve(policy.normalizedRules.size());
		for (const auto& rule : policy.normalizedRules)
		{
			const auto package_family_name = rule.PackageFamilyName();
			AppPackageRuleInput input;
			input.ruleId = rule.fw_rule->wszRuleId ? std::optional<std::wstring>(rule.fw_rule->wszRuleId) : std::nullopt;
			input.classificationName = rule.rule_name.value;
			if (package_family_name && package_family_name[0] != L'\0')
			{
				input.packageFamilyName = package_family_name;
			}
			if (rule.fw_rule->wszPackageId)
			{
				input.packageId = rule.fw_rule->wszPackageId;
			}
			inputs.emplace_back(std::move(input));
		}

		const auto analysis = GetAppPackageReferenceAnalysis(inputs);
		WriteAppPackageReferenceStoreJson(policy, &analysis, JsonCommand::AnalyzeAppPackageRules);

		if (analysis.packageFamilyName.rules.empty() && analysis.packageIdWithoutFamilyName.rules.empty() &&
		    analysis.packageLikeName.rules.empty())
		{
			continue;
		}

		const auto print_category = [&](PCWSTR description, const AppPackageReferenceCategoryResult& category)
		{
			wprintf(
			    L"*** Firewall Rules in %hs Store %ws [%zu rules] ***\n",
			    policy.store_type_string,
			    description,
			    category.rules.size());
			if (VerboseOutputEnabled())
			{
				for (const auto& rule : category.rules)
				{
					wprintf(
					    L"  RuleId: %ws\n",
					    GetEscapedConsoleText(rule.ruleId.has_value() ? rule.ruleId->c_str() : L"").c_str());
				}
				wprintf(L"\n\n");
			}
		};

		wprintf(L"\n\n");
		print_category(L"with a Package Family Name", analysis.packageFamilyName);
		print_category(L"with a Package ID and no Package Family Name", analysis.packageIdWithoutFamilyName);
		print_category(
		    L"without a Package ID or Package Family Name but a Firewall name that looks like a package-name",
		    analysis.packageLikeName);
	}

	return S_OK;
}

static std::string
PrintFirewallAction(const std::optional<int32_t>& value)
{
	if (!value.has_value())
	{
		return "Unavailable";
	}
	switch (*value)
	{
	case 0:
		return "Not Configured";
	case 2:
		return "Allow";
	case 4:
		return "Block";
	default:
		return "<Unknown Action value: " + std::to_string(*value) + ">";
	}
}

static std::string
PrintFirewallBoolean(const std::optional<int32_t>& value)
{
	if (!value.has_value())
	{
		return "Unavailable";
	}
	switch (*value)
	{
	case 0:
		return "False";
	case 1:
		return "True";
	case 2:
		return "Not Configured";
	default:
		return "<Unknown Boolean value: " + std::to_string(*value) + ">";
	}
}

static NET_FW_PROFILE_TYPE2
StringToEnum(PCWSTR profile_string)
{
	if (_wcsicmp(profile_string, L"Domain") == 0)
	{
		return NET_FW_PROFILE2_DOMAIN;
	}
	if (_wcsicmp(profile_string, L"Private") == 0)
	{
		return NET_FW_PROFILE2_PRIVATE;
	}
	if (_wcsicmp(profile_string, L"Public") == 0)
	{
		return NET_FW_PROFILE2_PUBLIC;
	}
	THROW_HR_MSG(E_INVALIDARG, "Invalid profile string: %ls", profile_string);
}

namespace
{
enum class NullProfileProperty : uint8_t
{
	Unavailable,
	EmptyValue
};
} // namespace

template <typename T>
static std::optional<T>
ReadFirewallProfileProperty(
    const ctl::ctWmiInstance& profile,
    PCWSTR source,
    PCWSTR property,
    FirewallProfileData& data,
    std::initializer_list<int32_t> acceptable_values = {},
    NullProfileProperty nullHandling = NullProfileProperty::Unavailable)
{
	wil::unique_variant variant;
	HRESULT error = profile.get_no_throw(source, variant.addressof());
	PCWSTR operation = L"IWbemClassObject::Get";
	T value{};
	if (SUCCEEDED(error))
	{
		// no API fails after IWbemClassObject::Get: only converting the value to the property's type can
		operation = L"read_firewall_profile_property";
		try
		{
			if (ctl::ctWmiReadFromVariant(variant.addressof(), &value))
			{
				if constexpr (std::is_same_v<T, int32_t>)
				{
					if (!acceptable_values.empty() &&
					    std::ranges::find(acceptable_values, value) == acceptable_values.end())
					{
						std::printf(" ** Unknown firewall profile value for %ls: %d **\n", source, value);
						data.diagnostics.push_back(
						    {.property = property,
						     .operation = L"IWbemClassObject::Get",
						     .message = L"The policy value is not recognized; its raw code is preserved.",
						     .sourceProperty = source,
						     .unknownValue = value});
					}
				}
				return value;
			}
			if (nullHandling == NullProfileProperty::EmptyValue)
			{
				return T{};
			}
			error = WBEM_E_VALUE_OUT_OF_RANGE;
		}
		catch (const wil::ResultException& ex)
		{
			error = ex.GetErrorCode();
		}
	}
	std::printf(
	    " ** Could not read firewall profile property %ls: %ls failed (0x%08X) **\n",
	    source,
	    operation,
	    static_cast<uint32_t>(error));
	data.diagnostics.push_back(
	    {.property = property,
	     .operation = operation,
	     .message = std::wstring(L"Could not read firewall profile property ") + source + L".",
	     .sourceProperty = source,
	     .error = error});
	return std::nullopt;
}

static std::optional<bool>
ReadShieldsUp(FirewallProfileData& data)
{
	const auto* profile_name = data.name.has_value() ? data.name->c_str() : L"(unavailable)";
	HRESULT error = E_INVALIDARG;
	PCWSTR operation = L"resolve_firewall_profile_type";
	try
	{
		THROW_HR_IF(E_INVALIDARG, !data.name.has_value());
		const auto profile_type = StringToEnum(profile_name);
		operation = L"CoCreateInstance(NetFwPolicy2)";
		const auto firewallPolicy2 = wil::CoCreateInstance<NetFwPolicy2, INetFwPolicy2>();
		VARIANT_BOOL isShieldsUpEnabled{FALSE};
		operation = L"INetFwPolicy2::get_BlockAllInboundTraffic";
		error = firewallPolicy2->get_BlockAllInboundTraffic(profile_type, &isShieldsUpEnabled);
		if (SUCCEEDED(error))
		{
			return isShieldsUpEnabled == VARIANT_TRUE;
		}
	}
	catch (const wil::ResultException& ex)
	{
		error = ex.GetErrorCode();
	}
	std::printf(
	    " ** Could not read Shields-Up for profile %ls: %ls failed (0x%08X) **\n",
	    profile_name,
	    operation,
	    static_cast<uint32_t>(error));
	data.diagnostics.push_back(
	    {.property = L"blockAllInboundTraffic",
	     .operation = operation,
	     .message = L"Could not read the Shields-Up setting.",
	     .error = error});
	return std::nullopt;
}

std::vector<FirewallProfileData>
ProcessFirewallPolicy(JsonCommand command) noexcept
{
	// the records printed before an exception are still returned
	std::vector<FirewallProfileData> profiles;
	// the API being called, reported when it throws; nullptr while no API is called
	PCWSTR operation{};
	try
	{
		// PolicyStore is a context object to be passed to MSFT_NetFirewallProfile
		// analogous to the powershell command: Get-NetFirewallProfile -PolicyStore ActiveStore
		constexpr auto* policyStoreValue = L"ActiveStore";
		operation = L"CoCreateInstance(WbemContext)";
		const wil::com_ptr<IWbemContext> policyStoreContext = wil::CoCreateInstance<WbemContext, IWbemContext>();
		auto policyStoreVariant = wil::make_variant_bstr(policyStoreValue);
		operation = L"IWbemContext::SetValue";
		THROW_IF_FAILED(policyStoreContext->SetValue(L"PolicyStore", 0, policyStoreVariant.addressof()));
		operation = nullptr;

		std::wstring banner_header;
		banner_header.insert(banner_header.begin(), g_minimumBannerSize, L'*');

		auto banner_output =
		    wil::str_printf<std::wstring>(L"Analyzing the currently active Firewall Profile configuration");
		const size_t prefix_spaces =
		    banner_header.size() > banner_output.size() ? (banner_header.size() - banner_output.size()) / 2 : 0;
		banner_output.insert(0, prefix_spaces, L' ');

		if (banner_output.size() > banner_header.size())
		{
			banner_header.insert(banner_header.end(), banner_output.size() - banner_header.size(), L'*');
		}

		std::printf(
		    "\n"
		    "%ls\n"
		    "%ls\n"
		    "%ls\n",
		    banner_header.c_str(),
		    banner_output.c_str(),
		    banner_header.c_str());

		// ctWmiService connects with IWbemLocator::ConnectServer; the enumerator's begin() and ++ call
		// IEnumWbemClassObject::Next
		operation = L"IWbemLocator::ConnectServer";
		ctl::ctWmiService wmiService{L"ROOT\\StandardCimv2"};
		operation = L"IWbemServices::ExecQuery";
		const auto profileQuery = ctl::ctWmiEnumerateInstance::Query(
		    L"SELECT * FROM MSFT_NetFirewallProfile",
		    policyStoreContext,
		    std::move(wmiService));
		operation = L"IEnumWbemClassObject::Next";
		for (const auto& profile : profileQuery)
		{
			operation = nullptr;
			FirewallProfileData data;
			data.name = ReadFirewallProfileProperty<std::wstring>(profile, L"Name", L"profile", data);
			data.enabled = ReadFirewallProfileProperty<int32_t>(profile, L"Enabled", L"enabled", data, {0, 1, 2});
			data.defaultInboundAction = ReadFirewallProfileProperty<int32_t>(
			    profile,
			    L"DefaultInboundAction",
			    L"defaultInboundAction",
			    data,
			    {0, 2, 4});
			data.defaultOutboundAction = ReadFirewallProfileProperty<int32_t>(
			    profile,
			    L"DefaultOutboundAction",
			    L"defaultOutboundAction",
			    data,
			    {0, 2, 4});
			data.allowInboundRules = ReadFirewallProfileProperty<int32_t>(
			    profile,
			    L"AllowInboundRules",
			    L"allowInboundRules",
			    data,
			    {0, 1, 2});
			data.allowLocalFirewallRules = ReadFirewallProfileProperty<int32_t>(
			    profile,
			    L"AllowLocalFirewallRules",
			    L"allowLocalFirewallRules",
			    data,
			    {0, 1, 2});
			data.allowUserApps =
			    ReadFirewallProfileProperty<int32_t>(profile, L"AllowUserApps", L"allowUserApps", data, {0, 1, 2});
			data.allowUserPorts =
			    ReadFirewallProfileProperty<int32_t>(profile, L"AllowUserPorts", L"allowUserPorts", data, {0, 1, 2});
			data.allowUnicastResponseToMulticast = ReadFirewallProfileProperty<int32_t>(
			    profile,
			    L"AllowUnicastResponseToMulticast",
			    L"allowUnicastResponseToMulticast",
			    data,
			    {0, 1, 2});

			// Null aliases mean no interfaces are disabled, not a failed property read.
			data.disabledInterfaceAliases = ReadFirewallProfileProperty<std::vector<std::wstring>>(
			    profile,
			    L"DisabledInterfaceAliases",
			    L"disabledInterfaceAliases",
			    data,
			    {},
			    NullProfileProperty::EmptyValue);
			data.blockAllInboundTraffic = ReadShieldsUp(data);

			std::printf(
			    "Firewall Policies for profile: %ls\n"
			    "    Enabled: %ls\n"
			    "    Shield's Up (block all inbound traffic): %hs\n"
			    "    Default Inbound Action: %hs\n"
			    "    Default Outbound Action: %hs\n"
			    "    Allow Inbound Rules: %hs\n"
			    "    Allow Local Firewall Rules: %hs\n"
			    "    Allow User Apps: %hs\n"
			    "    Allow User Ports: %hs\n"
			    "    Allow Unicast Response To Multicast: %hs\n",
			    data.name.has_value() ? data.name->c_str() : L"Unavailable",
			    data.enabled.has_value() ? std::to_wstring(*data.enabled).c_str() : L"Unavailable",
			    data.blockAllInboundTraffic.has_value() ? (*data.blockAllInboundTraffic ? "Enabled" : "Disabled")
			                                            : "Unavailable",
			    PrintFirewallAction(data.defaultInboundAction).c_str(),
			    PrintFirewallAction(data.defaultOutboundAction).c_str(),
			    PrintFirewallBoolean(data.allowInboundRules).c_str(),
			    PrintFirewallBoolean(data.allowLocalFirewallRules).c_str(),
			    PrintFirewallBoolean(data.allowUserApps).c_str(),
			    PrintFirewallBoolean(data.allowUserPorts).c_str(),
			    PrintFirewallBoolean(data.allowUnicastResponseToMulticast).c_str());
			if (!data.disabledInterfaceAliases.has_value())
			{
				wprintf(L"    Disabled Interface Aliases: Unavailable\n");
			}
			else if (data.disabledInterfaceAliases->empty())
			{
				wprintf(L"    Disabled Interface Aliases: None\n");
			}
			else
			{
				wprintf(L"    Disabled Interface Aliases:\n");
				for (const auto& name : *data.disabledInterfaceAliases)
				{
					wprintf(L"    %ws\n", name.c_str());
				}
			}

			std::printf("\n");
			const auto& recorded = profiles.emplace_back(std::move(data));
			WriteFirewallProfileJson(recorded, command);
			operation = L"IEnumWbemClassObject::Next";
		}
	}
	catch (const std::exception& ex)
	{
		const auto error = wil::ResultFromCaughtException();
		const auto* failedOperation = operation ? operation : L"collect_firewall_profiles";
		std::printf(
		    "Could not read the firewall profiles: %ls failed (0x%08X)\n",
		    failedOperation,
		    static_cast<uint32_t>(error));
		RecordProfileJsonFailure(command, error, failedOperation, ex.what());
		RecordOperationFailure(error);
	}
	return profiles;
}

void
ProcessFirewallRules()
{
	const auto command = CleanBrokenRulesEnabled() ? JsonCommand::CleanRules : JsonCommand::AnalyzeRules;
	for (auto& policy : g_policy_objects)
	{
		// cannot directly modify MDM or GP rules locally
		if (CleanBrokenRulesEnabled() && StoreAllowsOnlyReadAccess(policy.store_type))
		{
			std::wstring banner_header;
			banner_header.insert(banner_header.begin(), g_minimumBannerSize, L'*');

			std::printf(
			    "\n"
			    "%ls\n"
			    "  Skipping the %hs Firewall Policy Store\n"
			    "%ls\n"
			    "  NOTE: The %hs Firewall Policy Store cannot be modified locally.\n"
			    "        Skipping any deletion of rules in this store.\n",
			    banner_header.c_str(),
			    policy.store_type_string,
			    banner_header.c_str(),
			    policy.store_type_string);
			WriteFirewallRuleStatusJson(policy, 0, {}, JsonCommand::CleanRules, RuleStatusAnalysis::NotPerformed);
			WriteCleanupSkippedStoreJson(policy, JsonCommand::CleanRules);
			continue;
		}

		// declared outside the try, so the actions taken before an exception are still reported
		StoreCleanup cleanup;
		bool cleanup_started = false;
		// the step that was running, for the JSON report when an exception stops this store's analysis
		PCWSTR step = L"check_rule_status";
		const auto writeInterruptedStore = [&](HRESULT error, PCSTR detail) noexcept
		{
			try
			{
				WriteStoreInterruptedJson(policy, command, step, error, detail);
			}
			catch (...)
			{
				RecordOperationFailure(wil::ResultFromCaughtException());
			}
		};
		const auto writeInterruptedCleanup = [&](HRESULT error) noexcept
		{
			if (!cleanup_started)
			{
				return;
			}
			try
			{
				WriteCleanupJson(policy, cleanup, JsonCommand::CleanRules, error);
			}
			catch (...)
			{
				RecordOperationFailure(wil::ResultFromCaughtException());
			}
		};

		try
		{
			std::wstring banner_header;
			banner_header.insert(banner_header.begin(), g_minimumBannerSize, L'*');

			auto banner_output =
			    wil::str_printf<std::wstring>(L"Analyzing the %hs Firewall Policy Store", policy.store_type_string);
			const size_t prefix_spaces =
			    banner_header.size() > banner_output.size() ? (banner_header.size() - banner_output.size()) / 2 : 0;
			banner_output.insert(0, prefix_spaces, L' ');

			if (banner_output.size() > banner_header.size())
			{
				banner_header.insert(banner_header.end(), banner_output.size() - banner_header.size(), L'*');
			}

			std::printf(
			    "\n"
			    "%ls\n"
			    "%ls\n"
			    "%ls\n",
			    banner_header.c_str(),
			    banner_output.c_str(),
			    banner_header.c_str());

			if (StoreFailedToLoad(policy) || policy.normalizedRules.empty())
			{
				if (StoreFailedToLoad(policy))
				{
					PrintStoreLoadFailure(policy);
				}
				else
				{
					std::printf("  * No Rules in this store\n");
				}
				WriteFirewallRuleStatusJson(policy, 0, {}, command, RuleStatusAnalysis::NotPerformed);
				continue;
			}

			ChronoTimer timer;
			timer.start("SortRulesByName");
			SortRulesByName(policy.normalizedRules);
			timer.end();

			timer.start("CheckForRulesWithErrorStatus");
			details::CheckForRulesWithErrorStatus(policy, command);
			timer.end();

			details::ReportRuleTextResolutionFailures(policy, command, PropertyFailureScope::PackageId);

			if (VerboseOutputEnabled())
			{
				std::printf("\n");
			}
			step = L"check_missing_applications";
			timer.start("CheckForMissingAppRules");
			details::CheckForMissingAppRules(policy, command);
			timer.end();

			if (VerboseOutputEnabled())
			{
				std::printf("\n");
			}
			step = L"check_missing_packages";
			timer.start("CheckForMissingAppPackage");
			details::CheckForMissingAppPackage(policy, command);
			timer.end();

			if (CleanBrokenRulesEnabled())
			{
				std::printf("\n");
				cleanup_started = true;
				step = L"delete_missing_application_rules";
				DeleteMissingAppRules(
				    policy.normalizedRules,
				    std::wcin,
				    [&policy](PCWSTR ruleId)
				    {
					    return g_FWDeleteFirewallRule(policy.store_handle, ruleId);
				    },
				    cleanup);
			}

			if (VerboseOutputEnabled())
			{
				std::printf("\n");
			}
			step = L"check_user_owners";
			timer.start("CheckUnresolvedUserAccountRules");
			details::CheckUnresolvedUserAccountRules(policy, command);
			timer.end();

			if (CleanBrokenRulesEnabled())
			{
				// the owner lookups that failed operationally on the rules the owner analysis marked deleted
				WritePropertyFailuresJson(
				    policy,
				    GetPropertyFailures(policy.normalizedRules, PropertyFailureScope::DeletedRuleLocalUserOwner),
				    JsonCommand::CleanRules);
				std::printf("\n");
				step = L"delete_user_owner_rules";
				DeleteUnresolvedUserAccountRules(
				    policy.normalizedRules,
				    std::wcin,
				    [&policy](PCWSTR ruleId)
				    {
					    return g_FWDeleteFirewallRule(policy.store_handle, ruleId);
				    },
				    cleanup);
			}

			if (VerboseOutputEnabled())
			{
				std::printf("\n");
			}

			step = L"rank_filters";
			timer.start("RankRulesByFilterCounts");
			details::RankRulesByFilterCounts(policy, command);
			timer.end();

			step = L"check_duplicates";
			timer.start("Counting duplicate rules");
			const auto duplicateRules = details::CheckForDuplicateRules(policy, command);
			timer.end();

			if (CleanBrokenRulesEnabled())
			{
				std::printf("\n");
				step = L"delete_duplicates";
				DeleteDuplicateRules(
				    duplicateRules,
				    std::wcin,
				    [&policy](PCWSTR ruleId)
				    {
					    return g_FWDeleteFirewallRule(policy.store_handle, ruleId);
				    },
				    cleanup);
				// a failure writing it is not reported again as an interrupted cleanup
				cleanup_started = false;
				step = L"write_cleanup";
				WriteCleanupJson(policy, cleanup, JsonCommand::CleanRules, S_OK);
			}
		}
		catch (const wil::ResultException& ex)
		{
			std::printf(" -- an error occurred in %ls (0x%08X) -- \n", step, static_cast<uint32_t>(ex.GetErrorCode()));
			RecordOperationFailure(ex.GetErrorCode());
			writeInterruptedCleanup(ex.GetErrorCode());
			writeInterruptedStore(ex.GetErrorCode(), nullptr);
		}
		catch (const std::exception& ex)
		{
			std::printf(" -- an unexpected error occurred in %ls: %s -- \n", step, ex.what());
			RecordOperationFailure(wil::ResultFromCaughtException());
			writeInterruptedCleanup(wil::ResultFromCaughtException());
			writeInterruptedStore(wil::ResultFromCaughtException(), ex.what());
		}
	}
}

void
ProcessInboundRules()
{
	for (auto& policy : g_policy_objects)
	{
		// the step that was running, for the console and the JSON report when an exception stops this store's analysis
		PCWSTR step = L"analyze_inbound_profiles";
		// writes the store_analysis_interrupted diagnostic when an exception stops this store's analysis
		const auto writeInterruptedStore = [&](HRESULT error, PCSTR detail) noexcept
		{
			try
			{
				WriteStoreInterruptedJson(policy, JsonCommand::AnalyzeInboundRules, step, error, detail);
			}
			catch (...)
			{
				RecordOperationFailure(wil::ResultFromCaughtException());
			}
		};

		try
		{
			std::wstring banner_header;
			banner_header.insert(banner_header.begin(), g_minimumBannerSize, L'*');

			auto banner_output = wil::str_printf<std::wstring>(
			    L"Analyzing rules allowing Inbound connectivity in the %hs Firewall Policy Store",
			    policy.store_type_string);
			const size_t prefix_spaces =
			    banner_header.size() > banner_output.size() ? (banner_header.size() - banner_output.size()) / 2 : 0;
			banner_output.insert(0, prefix_spaces, L' ');

			if (banner_output.size() > banner_header.size())
			{
				banner_header.insert(banner_header.end(), banner_output.size() - banner_header.size(), L'*');
			}
			std::printf(
			    "\n"
			    "%ls\n"
			    "%ls\n"
			    "%ls\n",
			    banner_header.c_str(),
			    banner_output.c_str(),
			    banner_header.c_str());

			if (StoreFailedToLoad(policy))
			{
				PrintStoreLoadFailure(policy);
				WriteInboundStoreUnavailableJson(policy, JsonCommand::AnalyzeInboundRules);
				continue;
			}

			ChronoTimer timer;
			timer.start("AnalyzeInboundProfiles");
			// a store that is not present has no rules, and is reported with zero counts
			const auto inbound_rule_analysis = AnalyzeInboundProfiles(policy.normalizedRules);
			timer.end();

			step = L"print_inbound_analysis";
			timer.start("PrintInboundProfileAnalysis");
			std::printf(
			    "%ls",
			    PrintInboundProfileAnalysis(
			        inbound_rule_analysis,
			        VerboseOutputEnabled() ? AnalysisOutput::Verbose : AnalysisOutput::Summary)
			        .c_str());
			timer.end();

			step = L"write_inbound_analysis";
			WriteInboundProfileAnalysisJson(policy, inbound_rule_analysis, JsonCommand::AnalyzeInboundRules);
			step = L"report_rule_text_failures";
			details::ReportRuleTextResolutionFailures(
			    policy,
			    JsonCommand::AnalyzeInboundRules,
			    PropertyFailureScope::PackageIdAndLocalUserOwner);
		}
		catch (const wil::ResultException& ex)
		{
			std::printf(" -- an error occurred in %ls (0x%08X) -- \n", step, static_cast<uint32_t>(ex.GetErrorCode()));
			RecordOperationFailure(ex.GetErrorCode());
			writeInterruptedStore(ex.GetErrorCode(), nullptr);
		}
		catch (const std::exception& ex)
		{
			std::printf(" -- an unexpected error occurred in %ls: %s -- \n", step, ex.what());
			RecordOperationFailure(wil::ResultFromCaughtException());
			writeInterruptedStore(wil::ResultFromCaughtException(), ex.what());
		}
	}
}

void
ProcessShieldsUp()
{
	const auto profiles = GetShieldsUpProfiles();
	bool enabled{};
	if (TurnOffShieldsUpSet())
	{
		enabled = false;
	}
	else if (TurnOnShieldsUpSet())
	{
		enabled = true;
	}
	else
	{
		FAIL_FAST();
	}

	// a failure to create the policy is reported as the outcome of every profile, rather than ending the run
	wil::com_ptr<INetFwPolicy2> firewallPolicy2;
	HRESULT policyError = S_OK;
	try
	{
		firewallPolicy2 = wil::CoCreateInstance<NetFwPolicy2, INetFwPolicy2>();
	}
	catch (...)
	{
		policyError = wil::ResultFromCaughtException();
	}
	const auto change = ApplyShieldsUpChange(
	    profiles,
	    enabled,
	    policyError,
	    [&firewallPolicy2](NET_FW_PROFILE_TYPE2 profile, bool value)
	    {
		    return firewallPolicy2->put_BlockAllInboundTraffic(profile, value ? VARIANT_TRUE : VARIANT_FALSE);
	    });

	// one printf per element, as the -analyze-wfp output does
	for (const auto& line : GetShieldsUpChangeConsoleLines(change))
	{
		std::printf("%ls", line.c_str());
	}
	for (const auto& profile : change.profiles)
	{
		RecordOperationFailure(profile.error);
	}

	const auto readback = ProcessFirewallPolicy(JsonCommand::ShieldsUpChange);
	WriteShieldsUpChangeJson(GetShieldsUpChangeResult(change, readback));
}