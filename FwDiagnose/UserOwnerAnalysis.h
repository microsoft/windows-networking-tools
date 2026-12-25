// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <functional>
#include <istream>
#include <optional>
#include <string>
#include <vector>
#include <Windows.h>

#include "AnalysisOutput.h"
#include "NormalizedFirewallRule.h"
#include "RuleDeletion.h"
#include "RulePackageIdentity.h"

// whether rule owners were checked against the local profiles in the registry
enum class LocalProfileCheck : uint8_t
{
	// only Application-Isolation and Interface-Isolation rules are recreated for each local profile
	NotApplicable,
	Completed,
	// the profile list could not be read, so no rule was checked
	Failed
};

// a local profile whose name did not resolve to an account name; it still counts as a local profile
struct LocalProfileNameFailure
{
	// the profile's entry in LocalProfiles::sids
	std::wstring sid;
	UserOwnerResolveFailure step{UserOwnerResolveFailure::None};
	HRESULT error{S_OK};
};

// the operation a local profile list read failure reports: the API that failed, or read_profile_list when no API
// call failed
inline PCWSTR
GetLocalProfilesReadOperation(PCWSTR operation) noexcept
{
	return operation != nullptr ? operation : L"read_profile_list";
}

struct LocalProfiles
{
	LocalProfileCheck check{LocalProfileCheck::NotApplicable};
	HRESULT readResult{S_OK};
	// the API whose failure is readResult, a static literal; nullptr when none did
	PCWSTR readOperation{};
	// every ProfileList key name without a trailing ".bak", once each (compared case-insensitively), in enumeration
	// order, whether or not it resolves to an account
	std::vector<std::wstring> sids;
	// the sids entries whose account name did not resolve, in enumeration order
	std::vector<LocalProfileNameFailure> nameFailures;
};

// the failure of one local profile name resolution
struct LocalProfileNameError
{
	UserOwnerResolveFailure step{UserOwnerResolveFailure::None};
	HRESULT error{S_OK};
};

// resolves a local profile SID to an account name, for the debug trace; nullopt on success
using ResolveLocalProfileNameFunction = std::function<std::optional<LocalProfileNameError>(PCWSTR sid)>;

// builds the local profile list from the ProfileList key names
//   [in] keyNames - the key names, in enumeration order; a key named <SID>.bak (suffix in any case) is <SID>
//   [in] resolveForDisplay - called once per entry added to sids, with that entry, in order; must not throw. Its
//                            result only adds to nameFailures
// returns check Completed, every distinct key name (without .bak) in sids, and one nameFailures entry for each failed
// resolution
LocalProfiles
BuildLocalProfiles(const std::vector<std::wstring>& keyNames, const ResolveLocalProfileNameFunction& resolveForDisplay);


// the pointers refer to the analyzed rules, which must outlive the analysis
struct UnresolvedSidFinding
{
	PCWSTR ruleId{};
	// the name as stored in the rule, for JSON
	PCWSTR name{};
	PCWSTR localUserOwnerSid{};
	UserOwnerResolveFailure reason{UserOwnerResolveFailure::None};
	HRESULT error{S_OK};
	// the console name (NormalizedFirewallRule::GetRuleNameForConsole), copied; empty when the rule has no name
	std::wstring displayName;
	// ASCII
	PCSTR failureText{""};
	// copied, because the rules are reordered before some findings are written
	std::optional<RulePackageIdentity> packageIdentity;
	// copied: the raw and resolved name and description
	RuleText ruleText;
};

struct MissingLocalProfileFinding
{
	PCWSTR ruleId{};
	PCWSTR name{};
	PCWSTR localUserOwnerSid{};
	PCWSTR domain{L""};
	PCWSTR user{L""};
	std::wstring displayName;
	std::optional<RulePackageIdentity> packageIdentity;
	RuleText ruleText;
};

struct UserOwnerAnalysis
{
	LocalProfileCheck localProfileCheck{LocalProfileCheck::NotApplicable};
	HRESULT localProfilesReadResult{S_OK};
	// the API whose failure is localProfilesReadResult, a static literal; nullptr when none did
	PCWSTR localProfilesReadOperation{};
	size_t localUserOwnerRuleCount{};
	// owner lookups that failed operationally, so the owner was not checked; never deleted
	std::vector<UnresolvedSidFinding> uncheckedSidRules;
	std::vector<UnresolvedSidFinding> unresolvedSidRules;
	// empty unless localProfileCheck is Completed
	std::vector<MissingLocalProfileFinding> missingLocalProfileRules;
	// the local profiles whose names did not resolve, in enumeration order; empty unless localProfileCheck is Completed
	std::vector<LocalProfileNameFailure> localProfileNameFailures;
};

// sets unresolve_user_sid and successfully_resolved_user_name_with_local_profile on the analyzed rules;
// rules already marked is_rule_deleted are not analyzed, so the findings match what can still be deleted
UserOwnerAnalysis
AnalyzeUserOwnerRules(std::vector<NormalizedFirewallRule>& rules, const LocalProfiles& localProfiles);

// the console text for one store's SID-owner analysis; empty when there is nothing to report
std::wstring
PrintUserOwnerAnalysis(const UserOwnerAnalysis& analysis, AnalysisOutput output);

void
DeleteUnresolvedUserAccountRules(
    std::vector<NormalizedFirewallRule>& rules,
    std::wistream& input,
    const DeleteFirewallRuleFunction& deleteRule,
    StoreCleanup& cleanup);
