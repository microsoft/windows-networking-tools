// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "RuleTargetAnalysis.h"

#include <format>

RuleTargetAnalysis
AnalyzeRuleTargets(const std::vector<NormalizedFirewallRule>& rules)
{
	RuleTargetAnalysis analysis;
	analysis.ruleCount = rules.size();
	for (const auto& rule : rules)
	{
		const auto target = GetInboundRuleTarget(rule);
		++analysis.targetRuleCounts[static_cast<size_t>(target)];
		if (rule.RuleTargetsLocalUser())
		{
			++analysis.localUserRuleCount;
		}
	}
	return analysis;
}

std::wstring
PrintRuleTargetAnalysis(const RuleTargetAnalysis& analysis)
{
	const auto targetCount = [&analysis](InboundRuleTarget target) noexcept
	{
		return analysis.targetRuleCounts[static_cast<size_t>(target)];
	};

	std::wstring text = L"  * Summary of user analysis of firewall rules:\n";
	text += std::format(L"   - count of rules: {}\n", analysis.ruleCount);
	text += std::format(L"   - Targeting specific applications: {}\n", targetCount(InboundRuleTarget::Application));
	text += std::format(L"   - Targeting System (drivers): {}\n", targetCount(InboundRuleTarget::System));
	text += std::format(L"   - Targeting an NT Service: {}\n", targetCount(InboundRuleTarget::Service));
	text += std::format(
	    L"   - Targeting neither an application nor an NT Service: {}\n",
	    targetCount(InboundRuleTarget::NoApplicationOrService));
	text += std::format(L"   - Targeting an individual user: {}\n", analysis.localUserRuleCount);
	return text;
}
