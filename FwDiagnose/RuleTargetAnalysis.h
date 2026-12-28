// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <array>
#include <cstddef>
#include <string>
#include <vector>

#include "InboundProfileAnalysis.h"
#include "NormalizedFirewallRule.h"

struct RuleTargetAnalysis
{
	size_t ruleCount{};
	// indexed by InboundRuleTarget; mutually exclusive and summing to ruleCount
	std::array<size_t, InboundRuleTargetCount> targetRuleCounts{};
	// rules with a non-empty LocalUserAuthorizationList (overlaps targetRuleCounts; distinct from LocalUserOwner)
	size_t localUserRuleCount{};
};

RuleTargetAnalysis
AnalyzeRuleTargets(const std::vector<NormalizedFirewallRule>& rules);

std::wstring
PrintRuleTargetAnalysis(const RuleTargetAnalysis& analysis);
