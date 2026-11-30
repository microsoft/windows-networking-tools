// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "InboundProfileAnalysis.h"

#include <algorithm>
#include <cwchar>
#include <format>
#include <string_view>
#include <utility>

#include <wil/result.h>

namespace
{
//
// CompareRuleIds
//
// Orders two rule IDs, treating a missing ID as before any other.
//
// Parameters:
//   lhs [in] - a rule ID, or nullptr
//   rhs [in] - a rule ID, or nullptr
//
// Returns:
//   A negative value, zero, or a positive value, as for wcscmp.
//
int
CompareRuleIds(PCWSTR lhs, PCWSTR rhs) noexcept
{
	if (!lhs || !rhs)
	{
		return (lhs ? 1 : 0) - (rhs ? 1 : 0);
	}
	return std::wcscmp(lhs, rhs);
}

//
// IsOrderedByNameThenId
//
// The order of matched Public rules and of the rules in each target list.
//
// Parameters:
//   lhs [in] - a rule
//   rhs [in] - another rule
//
// Returns:
//   true when lhs belongs before rhs: alphabetically by normalized name, then by rule ID.
//
bool
IsOrderedByNameThenId(const NormalizedFirewallRule& lhs, const NormalizedFirewallRule& rhs) noexcept
{
	const auto names = NormalizedString::AlphabeticalCompare(lhs.rule_name, rhs.rule_name);
	if (names != 0)
	{
		return names < 0;
	}
	return CompareRuleIds(lhs.fw_rule->wszRuleId, rhs.fw_rule->wszRuleId) < 0;
}

//
// ReturnComparisonPolicy
//
// Parameters:
//   category [in] - the group of the rule compared with the Public rules: PrivateOnly or IncludesDomain
//
// Returns:
//   The settings the comparison ignores: profiles and enabled state, and for Private-only rules also
//   the Local Subnet address keyword.
//
ComparisonPolicy
ReturnComparisonPolicy(InboundProfileClassification category) noexcept
{
	constexpr auto domain_policy =
	    comparison_policy_skip_comparing_if_enabled | comparison_policy_skip_comparing_profiles;
	return category == InboundProfileClassification::PrivateOnly
	           ? domain_policy | comparison_policy_skip_comparing_local_subnet
	           : domain_policy;
}

//
// AddRuleCounts
//
// Sets a group's counts from its rules, so the counts always match the rules listed.
//
// Parameters:
//   group [in, out] - the group whose rules are counted
//
void
AddRuleCounts(InboundRuleGroup& group) noexcept
{
	for (const auto& entry : group.rules)
	{
		const auto& rule = *entry.rule;
		++(rule.fw_rule->Action == FW_RULE_ACTION_ALLOW_BYPASS ? group.allowBypassRuleCount : group.allowRuleCount);
		++(rule.is_rule_enabled ? group.enabledRuleCount : group.disabledRuleCount);
		++group.targetRuleCounts[static_cast<size_t>(entry.target)];
		if (rule.RuleTargetsLocalUser())
		{
			++group.localUserRuleCount;
		}
		if (!entry.matchedPublicRules.empty() && std::ranges::all_of(
		                                             entry.matchedPublicRules,
		                                             [](const InboundPublicMatch& match)
		                                             {
			                                             return match.matchIgnoredLocalSubnet;
		                                             }))
		{
			++group.onlyMatchesIgnoredLocalSubnetCount;
		}
	}
}

//
// GroupHeading
//
// Parameters:
//   classification [in] - a group
//
// Returns:
//   The group's console heading.
//
PCWSTR
GroupHeading(InboundProfileClassification classification) noexcept
{
	switch (classification)
	{
	case InboundProfileClassification::PrivateOnly:
		return L"Private profile only";
	case InboundProfileClassification::IncludesDomain:
		return L"Domain profile (exclusive of the Public profile)";
	case InboundProfileClassification::IncludesPublic:
		return L"Public profiles (in combination with any other profile)";
	case InboundProfileClassification::EquivalentToPublic:
		return L"Equivalent to Public (Private or Domain rules that match a Public rule)";
	}
	FAIL_FAST();
}

//
// TargetListHeading
//
// Parameters:
//   target [in] - a target list
//
// Returns:
//   The verbose heading of the target list.
//
PCWSTR
TargetListHeading(InboundRuleTarget target) noexcept
{
	switch (target)
	{
	case InboundRuleTarget::Application:
		return L"Rules targeting specific applications";
	case InboundRuleTarget::System:
		return L"Rules targeting System (drivers)";
	case InboundRuleTarget::Service:
		return L"Rules targeting an NT Service";
	case InboundRuleTarget::NoApplicationOrService:
		return L"Rules not targeting an application or service";
	}
	FAIL_FAST();
}

//
// PrintPublicMatches
//
// Parameters:
//   entry [in] - an equivalent_to_public rule
//
// Returns:
//   The verbose lines listing the Public rules the rule matches, or an empty string when there are none.
//
std::wstring
PrintPublicMatches(const InboundRuleEntry& entry)
{
	if (entry.matchedPublicRules.empty())
	{
		return {};
	}

	auto text = std::format(L"           Equivalent to Public rules: {}\n", entry.matchedPublicRules.size());
	for (const auto& match : entry.matchedPublicRules)
	{
		const auto& rule = *match.publicRule;
		text += std::format(
		    L"             - Rule Name: {}, RuleId: {}, {}{}\n",
		    rule.rule_name.value.empty() ? L"<empty>" : GetEscapedConsoleText(rule.GetRuleNameForConsole()),
		    GetEscapedConsoleText(FirewallRuleTextToString(rule.fw_rule->wszRuleId)),
		    rule.is_rule_enabled ? L"Enabled" : L"Disabled",
		    match.matchIgnoredLocalSubnet ? L", matches only when the Local Subnet address keyword is ignored" : L"");
	}
	return text;
}

//
// PrintInboundRuleGroup
//
// Parameters:
//   group  [in] - one group of the analysis
//   output [in] - Verbose adds each rule, in lists by target
//
// Returns:
//   The group's console text, or an empty string when the group has no rules.
//
std::wstring
PrintInboundRuleGroup(const InboundRuleGroup& group, AnalysisOutput output)
{
	if (group.RuleCount() == 0)
	{
		return {};
	}

	const auto targetCount = [&](InboundRuleTarget target)
	{
		return group.targetRuleCounts[static_cast<size_t>(target)];
	};

	auto text = std::format(L"\n{} inbound allow rules: {}\n", GroupHeading(group.classification), group.RuleCount());
	text += std::format(L"  Enabled rule count: {}\n", group.enabledRuleCount);
	text += std::format(L"  Disabled rule count: {}\n", group.disabledRuleCount);
	text += std::format(L"  Allow rule count: {}\n", group.allowRuleCount);
	if (group.allowBypassRuleCount > 0)
	{
		text += std::format(
		    L"  Allow-bypass rule count: {} (takes precedence over matching block rules)\n",
		    group.allowBypassRuleCount);
	}
	text += std::format(L"   - Targeting specific applications: {}\n", targetCount(InboundRuleTarget::Application));
	text += std::format(L"   - Targeting System (drivers): {}\n", targetCount(InboundRuleTarget::System));
	text += std::format(L"   - Targeting an NT Service: {}\n", targetCount(InboundRuleTarget::Service));
	if (targetCount(InboundRuleTarget::NoApplicationOrService) > 0)
	{
		text += std::format(
		    L"   - Targeting neither an application nor an NT Service: {}\n",
		    targetCount(InboundRuleTarget::NoApplicationOrService));
	}
	if (group.localUserRuleCount > 0)
	{
		text += std::format(L"   - Targeting an individual user: {}\n", group.localUserRuleCount);
	}

	if (output != AnalysisOutput::Verbose)
	{
		return text;
	}

	// the rules are ordered by target, so each target's list is contiguous
	size_t counter = 0;
	for (size_t index = 0; index < group.rules.size(); ++index)
	{
		const auto& entry = group.rules[index];
		if (index == 0 || group.rules[index - 1].target != entry.target)
		{
			text += std::format(L"    {}:\n", TargetListHeading(entry.target));
			counter = 0;
		}

		const auto& rule = *entry.rule;
		const bool bypass = rule.fw_rule->Action == FW_RULE_ACTION_ALLOW_BYPASS;
		text += FormatRuleContents(rule, ++counter, entry.contents, MissingPackageNotice::Omit);
		text += std::format(
		    L"           Action: {}{}\n",
		    bypass ? L"Allow bypass" : L"Allow",
		    bypass ? L" (takes precedence over matching block rules)" : L" (matching block rules take precedence)");
		text += std::format(L"           Status: {}\n", rule.is_rule_enabled ? L"Enabled" : L"Disabled");
		text += PrintPublicMatches(entry);
	}
	return text;
}
} // namespace

//
// IsInboundAllowRule
//
// Parameters:
//   rule [in] - a rule
//
// Returns:
//   true for an inbound rule whose action is Allow or Allow-bypass, the only rules the analysis counts.
//
bool
IsInboundAllowRule(const NormalizedFirewallRule& rule) noexcept
{
	return rule.fw_rule->Direction == FW_DIR_IN &&
	       (rule.fw_rule->Action == FW_RULE_ACTION_ALLOW || rule.fw_rule->Action == FW_RULE_ACTION_ALLOW_BYPASS);
}

//
// ReturnInboundProfileCategory
//
// Parameters:
//   rule [in] - an inbound rule
//
// Returns:
//   IncludesPublic when the rule's profiles include Public, PrivateOnly when they are only Private,
//   and otherwise IncludesDomain.
//
InboundProfileClassification
ReturnInboundProfileCategory(const NormalizedFirewallRule& rule) noexcept
{
	if (rule.fw_rule->dwProfiles & FW_PROFILE_TYPE_PUBLIC)
	{
		return InboundProfileClassification::IncludesPublic;
	}
	if (rule.fw_rule->dwProfiles == FW_PROFILE_TYPE_PRIVATE)
	{
		return InboundProfileClassification::PrivateOnly;
	}
	return InboundProfileClassification::IncludesDomain;
}

//
// ReturnInboundRuleTarget
//
// Parameters:
//   rule [in] - an inbound rule
//
// Returns:
//   Service when the rule names an NT service; otherwise System when its application is System;
//   otherwise Application when it names an application or app package; otherwise NoApplicationOrService.
//
InboundRuleTarget
ReturnInboundRuleTarget(const NormalizedFirewallRule& rule)
{
	if (rule.RuleTargetsNtService())
	{
		return InboundRuleTarget::Service;
	}
	if (rule.RuleTargetsLocalSystemApplication())
	{
		return InboundRuleTarget::System;
	}
	if (rule.RuleTargetsLocalNonSystemApplication())
	{
		return InboundRuleTarget::Application;
	}
	return InboundRuleTarget::NoApplicationOrService;
}

//
// AnalyzeInboundProfiles
//
// Groups a store's inbound Allow and Allow-bypass rules by the profiles they apply to. A Private-only or
// Domain rule that matches a Public rule with the same target is equivalent_to_public instead. The match
// ignores rule ID, name, description, schema version, profiles, and the enabled state of both rules, and
// for Private-only rules also the Local Subnet address keyword. Every matching Public rule is recorded.
// Rules marked is_rule_deleted (by an earlier -clean-rules phase) are left out and counted.
//
// Parameters:
//   rules [in] - the store's rules; the result points into this vector, so it must not be reordered,
//                resized, or destroyed while the result is in use
//
// Returns:
//   The groups, their counts, and their rules. Every list is sorted, so the result does not depend on
//   the order of rules.
//
InboundProfileAnalysis
AnalyzeInboundProfiles(const std::vector<NormalizedFirewallRule>& rules)
{
	InboundProfileAnalysis analysis;
	for (size_t index = 0; index < InboundProfileClassificationCount; ++index)
	{
		analysis.groups[index].classification = static_cast<InboundProfileClassification>(index);
	}

	struct Candidate
	{
		const NormalizedFirewallRule* rule;
		InboundProfileClassification category;
		InboundRuleTarget target;
	};
	std::vector<Candidate> candidates;
	std::array<std::vector<const NormalizedFirewallRule*>, InboundRuleTargetCount> publicRulesByTarget;

	const auto addEntry = [&](InboundProfileClassification group, InboundRuleEntry entry)
	{
		entry.contents = ReturnRuleContentFields(*entry.rule);
		analysis.groups[static_cast<size_t>(group)].rules.push_back(std::move(entry));
	};

	for (const auto& rule : rules)
	{
		if (!IsInboundAllowRule(rule))
		{
			continue;
		}
		if (rule.is_rule_deleted)
		{
			++analysis.excludedDeletedRuleCount;
			continue;
		}

		const auto category = ReturnInboundProfileCategory(rule);
		const auto target = ReturnInboundRuleTarget(rule);
		if (category == InboundProfileClassification::IncludesPublic)
		{
			publicRulesByTarget[static_cast<size_t>(target)].push_back(&rule);
			addEntry(category, {.rule = &rule, .target = target});
		}
		else
		{
			candidates.push_back({&rule, category, target});
		}
	}

	for (const auto& candidate : candidates)
	{
		const auto policy = ReturnComparisonPolicy(candidate.category);
		InboundRuleEntry entry{.rule = candidate.rule, .target = candidate.target};
		for (const auto* publicRule : publicRulesByTarget[static_cast<size_t>(candidate.target)])
		{
			if (RuleDetailsComparison(*candidate.rule, *publicRule, policy) == 0)
			{
				// the policy compared every other keyword, so a difference here is Local Subnet
				entry.matchedPublicRules.push_back(
				    {.publicRule = publicRule,
				     .matchIgnoredLocalSubnet = CompareKeywords(candidate.rule->fw_rule, publicRule->fw_rule) != 0});
			}
		}
		std::ranges::sort(
		    entry.matchedPublicRules,
		    [](const InboundPublicMatch& lhs, const InboundPublicMatch& rhs)
		    {
			    return IsOrderedByNameThenId(*lhs.publicRule, *rhs.publicRule);
		    });
		// decided before the call: the entry argument may be moved from before the other argument is evaluated
		const auto group =
		    entry.matchedPublicRules.empty() ? candidate.category : InboundProfileClassification::EquivalentToPublic;
		addEntry(group, std::move(entry));
	}

	for (auto& group : analysis.groups)
	{
		std::ranges::sort(
		    group.rules,
		    [](const InboundRuleEntry& lhs, const InboundRuleEntry& rhs)
		    {
			    if (lhs.target != rhs.target)
			    {
				    return lhs.target < rhs.target;
			    }
			    return IsOrderedByNameThenId(*lhs.rule, *rhs.rule);
		    });
		AddRuleCounts(group);
		analysis.totalRuleCount += group.RuleCount();
	}
	return analysis;
}

//
// PrintInboundProfileAnalysis
//
// Parameters:
//   analysis [in] - the result of AnalyzeInboundProfiles
//   output   [in] - Verbose adds each rule, in lists by target, and the Public rules each equivalent rule matches
//
// Returns:
//   The console text of the analysis.
//
std::wstring
PrintInboundProfileAnalysis(const InboundProfileAnalysis& analysis, AnalysisOutput output)
{
	std::wstring text = L"\nAnalysis of Firewall rules allowing inbound connectivity\n";
	if (analysis.totalRuleCount > 0)
	{
		// clang-format off
		text += L"Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public\n";
		text += L"- Equivalent means the rules match on every setting except rule ID, name, description, schema version,\n";
		text += L"  profiles, and enabled state; text settings are compared without regard to case, and only rules with the\n";
		text += L"  same target (application, System, NT Service, or neither) are compared\n";
		text += L"- Either rule may be disabled, so an equivalent rule is not necessarily allowed on the Public profile\n";
		text += L"- When considering equivalency, Private profile comparisons also ignore the Local Subnet address keyword\n";
		text += L"  (the security profile is not significantly different on-network or routed with > 1 hops in today's deployments)\n";
		text += L"\n";
		// clang-format on
	}

	text += std::format(L"Total Firewall rules allowing inbound connectivity: {}\n", analysis.totalRuleCount);
	if (analysis.excludedDeletedRuleCount > 0)
	{
		text += std::format(
		    L"  Not analyzed because they were deleted earlier in this run: {}\n",
		    analysis.excludedDeletedRuleCount);
	}
	if (analysis.totalRuleCount == 0)
	{
		return text;
	}

	for (const auto& group : analysis.groups)
	{
		text += std::format(L"  {}: {}\n", GroupHeading(group.classification), group.RuleCount());
	}
	const auto& equivalent = analysis.Group(InboundProfileClassification::EquivalentToPublic);
	if (equivalent.onlyMatchesIgnoredLocalSubnetCount > 0)
	{
		text += std::format(
		    L"   - Equivalent to Public only when the Local Subnet address keyword is ignored: {}\n",
		    equivalent.onlyMatchesIgnoredLocalSubnetCount);
	}

	for (const auto& group : analysis.groups)
	{
		text += PrintInboundRuleGroup(group, output);
	}
	return text;
}

//
// InboundClassificationJsonName
//
// Parameters:
//   classification [in] - a group
//
// Returns:
//   The group's JSON classification.
//
PCWSTR
InboundClassificationJsonName(InboundProfileClassification classification) noexcept
{
	switch (classification)
	{
	case InboundProfileClassification::PrivateOnly:
		return L"private_only";
	case InboundProfileClassification::IncludesDomain:
		return L"includes_domain";
	case InboundProfileClassification::IncludesPublic:
		return L"includes_public";
	case InboundProfileClassification::EquivalentToPublic:
		return L"equivalent_to_public";
	}
	FAIL_FAST();
}

//
// InboundRuleTargetJsonName
//
// Parameters:
//   target [in] - a target list
//
// Returns:
//   The target list's JSON name.
//
PCWSTR
InboundRuleTargetJsonName(InboundRuleTarget target) noexcept
{
	switch (target)
	{
	case InboundRuleTarget::Application:
		return L"application";
	case InboundRuleTarget::System:
		return L"system";
	case InboundRuleTarget::Service:
		return L"service";
	case InboundRuleTarget::NoApplicationOrService:
		return L"no_application_or_service";
	}
	FAIL_FAST();
}
