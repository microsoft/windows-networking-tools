// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "UserOwnerAnalysis.h"
#include "NormalizedFirewallRule.h"
#include "FwDiagnose.h"
#include <algorithm>
#include <cstdio>
#include <format>
#include <string_view>
#include <wil/stl.h>
#include <wil/resource.h>

namespace
{
std::wstring
Widen(PCSTR text)
{
	// failure text is ASCII
	return {text, text + strlen(text)};
}
} // namespace

LocalProfiles
BuildLocalProfiles(const std::vector<std::wstring>& keyNames, const ResolveLocalProfileNameFunction& resolveForDisplay)
{
	constexpr std::wstring_view backupSuffix{L".bak"};
	LocalProfiles profiles;
	profiles.check = LocalProfileCheck::Completed;
	for (const auto& keyName : keyNames)
	{
		// Windows can rename a profile's key to <SID>.bak (a temporary profile); it still identifies <SID>
		std::wstring sid = keyName;
		if (sid.size() > backupSuffix.size() &&
		    _wcsicmp(sid.c_str() + sid.size() - backupSuffix.size(), backupSuffix.data()) == 0)
		{
			sid.resize(sid.size() - backupSuffix.size());
		}
		if (std::ranges::any_of(
		        profiles.sids,
		        [&sid](const std::wstring& existing)
		        {
			        return _wcsicmp(existing.c_str(), sid.c_str()) == 0;
		        }))
		{
			continue;
		}

		// a name that does not resolve still identifies a local profile
		const auto failure = resolveForDisplay(sid.c_str());
		if (failure.has_value())
		{
			profiles.nameFailures.push_back({.sid = sid, .step = failure->step, .error = failure->error});
		}
		profiles.sids.push_back(std::move(sid));
	}
	return profiles;
}


UserOwnerAnalysis
AnalyzeUserOwnerRules(std::vector<NormalizedFirewallRule>& rules, const LocalProfiles& localProfiles)
{
	UserOwnerAnalysis analysis;
	analysis.localProfileCheck = localProfiles.check;
	analysis.localProfilesReadResult = localProfiles.readResult;
	analysis.localProfilesReadOperation = localProfiles.readOperation;
	if (localProfiles.check == LocalProfileCheck::Completed)
	{
		analysis.localProfileNameFailures = localProfiles.nameFailures;
	}

	for (auto& rule : rules)
	{
		// -clean-rules deletes missing-application rules before this analysis
		if (rule.is_rule_deleted)
		{
			continue;
		}
		if (!rule.successfully_resolved_user_name.has_value())
		{
			if (rule.resolve_name_failure != UserOwnerResolveFailure::None)
			{
				++analysis.localUserOwnerRuleCount;
				analysis.uncheckedSidRules.push_back(
				    {.ruleId = rule.fw_rule->wszRuleId,
				     .name = rule.fw_rule->wszName,
				     .localUserOwnerSid = rule.fw_rule->wszLocalUserOwner,
				     .reason = rule.resolve_name_failure,
				     .error = rule.resolve_name_error,
				     .displayName = rule.GetRuleNameForConsole(),
				     .failureText = rule.resolve_name_failure_string.c_str(),
				     .packageIdentity = rule.package_identity,
				     .ruleText = rule.rule_text});
			}
			continue;
		}

		++analysis.localUserOwnerRuleCount;

		if (!rule.successfully_resolved_user_name.value())
		{
			rule.unresolve_user_sid = true;
			analysis.unresolvedSidRules.push_back(
			    {.ruleId = rule.fw_rule->wszRuleId,
			     .name = rule.fw_rule->wszName,
			     .localUserOwnerSid = rule.fw_rule->wszLocalUserOwner,
			     .reason = rule.resolve_name_failure,
			     .error = rule.resolve_name_error,
			     .displayName = rule.GetRuleNameForConsole(),
			     .failureText = rule.resolve_name_failure_string.c_str(),
			     .packageIdentity = rule.package_identity,
			     .ruleText = rule.rule_text});
		}
		else if (localProfiles.check == LocalProfileCheck::Completed)
		{
			const PCWSTR owner = rule.fw_rule->wszLocalUserOwner;
			const bool hasLocalProfile = std::ranges::any_of(
			    localProfiles.sids,
			    [owner](const std::wstring& sid)
			    {
				    return _wcsicmp(sid.c_str(), owner) == 0;
			    });
			rule.successfully_resolved_user_name_with_local_profile = hasLocalProfile;
			if (!hasLocalProfile)
			{
				analysis.missingLocalProfileRules.push_back(
				    {.ruleId = rule.fw_rule->wszRuleId,
				     .name = rule.fw_rule->wszName,
				     .localUserOwnerSid = owner,
				     .domain = rule.local_user_domain_name.c_str(),
				     .user = rule.local_user_owner_name.c_str(),
				     .displayName = rule.GetRuleNameForConsole(),
				     .packageIdentity = rule.package_identity,
				     .ruleText = rule.rule_text});
			}
		}
	}
	return analysis;
}

std::wstring
PrintUserOwnerAnalysis(const UserOwnerAnalysis& analysis, AnalysisOutput output)
{
	const bool verbose = output == AnalysisOutput::Verbose;
	std::wstring text;
	if (analysis.localProfileCheck == LocalProfileCheck::Failed)
	{
		text += std::format(
		    L"  * Skipping the local-profile check: local profiles could not be read: {} failed (0x{:08X})\n",
		    GetLocalProfilesReadOperation(analysis.localProfilesReadOperation),
		    static_cast<uint32_t>(analysis.localProfilesReadResult));
	}

	if (!verbose && analysis.unresolvedSidRules.empty() && analysis.missingLocalProfileRules.empty() &&
	    analysis.uncheckedSidRules.empty())
	{
		return text;
	}

	text += L"  * Summary of SID owner analysis of firewall rules:\n";
	text += std::format(L"   - count of rules with LocalUserOwner SID: {}\n", analysis.localUserOwnerRuleCount);
	text += std::format(
	    L"   - count of rules with LocalUserOwner SID referencing unresolved SID: {}\n",
	    analysis.unresolvedSidRules.size());
	if (analysis.localProfileCheck == LocalProfileCheck::Completed)
	{
		text += std::format(
		    L"   - count of rules with LocalUserOwner SID referencing non-existing local profile: {}\n",
		    analysis.missingLocalProfileRules.size());
	}
	if (!analysis.uncheckedSidRules.empty())
	{
		// printed in summary output too: these rules were not checked and are never deleted
		text += std::format(
		    L"   - count of rules with LocalUserOwner SID that could not be checked: {}\n",
		    analysis.uncheckedSidRules.size());
		for (const auto& finding : analysis.uncheckedSidRules)
		{
			text += std::format(
			    L"     Unchecked SID:  '{}'  ({})  {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.localUserOwnerSid)),
			    Widen(finding.failureText),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}

	if (verbose)
	{
		if (!analysis.unresolvedSidRules.empty())
		{
			text += L"   - rules with unresolved SIDs:\n";
		}
		for (const auto& finding : analysis.unresolvedSidRules)
		{
			text += std::format(
			    L"     Unresolved SID:  '{}'  ({})  {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.localUserOwnerSid)),
			    Widen(finding.failureText),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}

		if (!analysis.missingLocalProfileRules.empty())
		{
			text += L"   - rules with no local profile:\n";
		}
		for (const auto& finding : analysis.missingLocalProfileRules)
		{
			const bool hasDomain = finding.domain && finding.domain[0] != L'\0';
			text += std::format(
			    L"     SID:  '{}' ({}{}{})  {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.localUserOwnerSid)),
			    hasDomain ? GetEscapedConsoleText(finding.domain) : std::wstring{},
			    hasDomain ? L"\\" : L"",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.user)),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}
	return text;
}

//
// DeleteUnresolvedUserAccountRules
//
// Asks, for each rule whose owner SID does not resolve to an account, or (in the Application-Isolation
// and Interface-Isolation stores) resolves but has no local profile, whether to delete it, and deletes
// it. Each failure is printed and passed to RecordOperationFailure.
//
// Parameters:
//   rules      [in, out] - the store's rules, after AnalyzeUserOwnerRules; each rule deleted is marked
//                          is_rule_deleted, and rules already marked are skipped
//   input      [in] - where the answers are read from: std::wcin, or a scripted stream in tests. At the
//                     console an end of input asks again; when redirected input ends, nothing more is
//                     deleted without an answer, as with 's', and the decision is recorded as EndOfInput.
//   deleteRule [in] - deletes one rule by rule ID; FWDeleteFirewallRule on the store's handle, or a
//                     fake in tests
//   cleanup    [in, out] - one action is appended for each rule proposed, including the rules left
//                          unprompted after 's' or the end of input; each is appended before its deletion
//
void
DeleteUnresolvedUserAccountRules(
    std::vector<NormalizedFirewallRule>& rules,
    std::wistream& input,
    const DeleteFirewallRuleFunction& deleteRule,
    StoreCleanup& cleanup)
{
	bool delete_all_with_no_more_prompts = false;
	bool skip_remaining_rules = false;
	bool printed_deletion_header = false;

	for (auto& rule : rules)
	{
		if (rule.is_rule_deleted)
		{
			continue;
		}

		if (!rule.successfully_resolved_user_name.has_value())
		{
			// this rule was not checked for user account existence, skip it
			continue;
		}

		// prompt to delete if:
		// - rule does not have a valid user account
		// - rule has a valid user account but does not have a local profile (only for App-Isolation and Interface-Isolation stores)
		std::wstring rule_to_delete;
		if (!rule.successfully_resolved_user_name.value())
		{
			rule_to_delete = wil::str_printf<std::wstring>(
			    L"\n"
			    L"  - Unresolved SID '%ls'  (%hs)  [%ls:  %ls]\n",
			    GetEscapedConsoleText(rule.fw_rule->wszLocalUserOwner).c_str(),
			    rule.resolve_name_failure_string.c_str(),
			    rule.rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
			    GetEscapedConsoleText(rule.rule_name.value.empty() ? rule.rule_id : rule.GetRuleNameForConsole())
			        .c_str());
		}

		if (rule.successfully_resolved_user_name_with_local_profile.has_value())
		{
			// name resolved - only prompt if checking for local profile and rule does not have a local profile
			if (!rule.successfully_resolved_user_name_with_local_profile.value())
			{
				rule_to_delete = wil::str_printf<std::wstring>(
				    L"\n"
				    L"  - Valid SID but no local profile '%ls' (%ls\\%ls)\n"
				    L"      [%ls:  %ls]\n",
				    GetEscapedConsoleText(rule.fw_rule->wszLocalUserOwner).c_str(),
				    GetEscapedConsoleText(rule.local_user_domain_name).c_str(),
				    GetEscapedConsoleText(rule.local_user_owner_name).c_str(),
				    rule.rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
				    GetEscapedConsoleText(rule.rule_name.value.empty() ? rule.rule_id : rule.GetRuleNameForConsole())
				        .c_str());
			}
		}

		if (rule_to_delete.empty())
		{
			continue;
		}

		// built before the action is added, so a failed copy never leaves an action without its rule
		auto proposed = GetRuleDeletionRecord(rule);
		auto& action = cleanup.actions.emplace_back();
		action.reason = rule.successfully_resolved_user_name.value() ? CleanupReason::MissingLocalProfile
		                                                             : CleanupReason::UnresolvedUserOwner;
		action.rules.push_back(std::move(proposed));
		if (skip_remaining_rules)
		{
			// recorded without printing, so the JSON shows which rules are still there
			continue;
		}

		if (!printed_deletion_header)
		{
			printed_deletion_header = true;
			PrintDeletionHeader(
			    "Deleting rules with unresolved SIDs or SIDs without local profiles",
			    "the one rule prompted",
			    "rules with unresolved SIDs or SIDs without local profiles");
		}

		std::printf("%ls", rule_to_delete.c_str());

		if (delete_all_with_no_more_prompts)
		{
			action.approvalSource = ApprovalSource::DeleteAll;
		}
		else
		{
			switch (const auto response = PromptForDeletion(RuleDeletionPrompt, input))
			{
			case PromptResponse::Yes:
				// continue to delete this rule
				action.decision = CleanupDecision::Yes;
				action.approvalSource = ApprovalSource::Prompt;
				break;

			case PromptResponse::No:
				action.decision = CleanupDecision::No;
				std::printf("       - Skipping this rule\n");
				continue;

			case PromptResponse::Skip:
			case PromptResponse::EndOfInput:
				action.decision =
				    response == PromptResponse::Skip ? CleanupDecision::SkipRemaining : CleanupDecision::EndOfInput;
				std::printf("       - Skipping the remainder of the rules with unresolved SIDs in this store\n");
				skip_remaining_rules = true;
				continue;

			case PromptResponse::All:
				action.decision = CleanupDecision::DeleteAll;
				action.approvalSource = ApprovalSource::Prompt;
				std::printf("       - Deleting all rules with unresolved SIDs in this store\n");
				delete_all_with_no_more_prompts = true;
				break;
			}
		}

		auto& record = action.rules.front();
		const auto deleteRuleError = deleteRule(rule.fw_rule->wszRuleId);
		if (deleteRuleError != ERROR_SUCCESS)
		{
			record.outcome = DeletionOutcome::Failed;
			record.operation = c_deleteFirewallRuleOperation;
			record.error = HRESULT_FROM_WIN32(deleteRuleError);
			std::printf(
			    "       - Could not delete the firewall rule: %ls failed (0x%08X)\n",
			    record.operation,
			    static_cast<uint32_t>(record.error));
			RecordOperationFailure(HRESULT_FROM_WIN32(deleteRuleError));
		}
		else
		{
			record.outcome = DeletionOutcome::Succeeded;
			rule.is_rule_deleted = true;
			std::printf("       - Successfully deleted the firewall rule\n");
		}
	}
}
