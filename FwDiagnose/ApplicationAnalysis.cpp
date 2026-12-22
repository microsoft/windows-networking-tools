// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ApplicationAnalysis.h"
#include "NormalizedFirewallRule.h"
#include "FwDiagnose.h"

#include <cstdio>
#include <format>

namespace
{
ApplicationRuleFinding
MakeFinding(const NormalizedFirewallRule& rule, ApplicationFindingReason reason)
{
	return {
	    .ruleId = rule.fw_rule->wszRuleId,
	    .name = rule.fw_rule->wszName,
	    .application = rule.fw_rule->wszLocalApplication,
	    .reason = reason,
	    .error = reason == ApplicationFindingReason::EnvironmentExpansionFailed ? rule.local_application_expand_error
	                                                                            : rule.local_application_lookup_error,
	    .displayName = rule.GetRuleNameForConsole(),
	    .failureText = rule.local_application_failure_string.c_str(),
	    .packageIdentity = rule.package_identity,
	    .ruleText = rule.rule_text};
}

std::wstring
Widen(PCSTR text)
{
	// failure text is ASCII
	return {text, text + strlen(text)};
}
} // namespace

ApplicationAnalysis
AnalyzeApplicationRules(const std::vector<NormalizedFirewallRule>& rules, ApplicationFileCheck fileCheck)
{
	ApplicationAnalysis analysis;
	analysis.fileCheck = fileCheck;
	for (const auto& rule : rules)
	{
		if (!rule.fw_rule->wszLocalApplication)
		{
			continue;
		}

		++analysis.applicationRuleCount;
		if (rule.local_application_uses_service_profile_variable)
		{
			analysis.serviceProfileVariableRules.push_back(
			    MakeFinding(rule, ApplicationFindingReason::ServiceProfileEnvironmentVariable));
		}

		if (FAILED(rule.local_application_expand_error))
		{
			analysis.uncheckedApplicationRules.push_back(
			    MakeFinding(rule, ApplicationFindingReason::EnvironmentExpansionFailed));
		}

		if (!rule.local_application_exists.has_value() && FAILED(rule.local_application_lookup_error))
		{
			analysis.uncheckedApplicationRules.push_back(MakeFinding(rule, ApplicationFindingReason::FileLookupFailed));
		}

		if (rule.local_application_exists.has_value() && !rule.local_application_exists.value())
		{
			if (rule.local_application_uses_per_user_variable)
			{
				++analysis.perUserVariableRuleCount;
			}
			analysis.missingApplicationRules.push_back(MakeFinding(
			    rule,
			    rule.local_application_uses_per_user_variable ? ApplicationFindingReason::PerUserEnvironmentVariable
			                                                  : ApplicationFindingReason::FileLookupFailed));
		}
	}
	return analysis;
}

std::wstring
PrintApplicationAnalysis(const ApplicationAnalysis& analysis, AnalysisOutput output)
{
	const bool verbose = output == AnalysisOutput::Verbose;
	std::wstring text;
	if (analysis.fileCheck == ApplicationFileCheck::SkippedWow64Redirection)
	{
		text += L"  * Skipping the check for missing application files: this 32-bit build cannot see the same paths "
		        L"as the Firewall on 64-bit Windows - use the 64-bit build\n";
	}

	if (!verbose && analysis.missingApplicationRules.empty() && analysis.serviceProfileVariableRules.empty() &&
	    analysis.uncheckedApplicationRules.empty())
	{
		return text;
	}

	text += L"  * Summary of application analysis of firewall rules:\n";
	text += std::format(L"   - count of rules with an application exe: {}\n", analysis.applicationRuleCount);
	text += std::format(
	    L"   - count of rules with an application exe referencing non-existing file: {}\n",
	    analysis.missingApplicationRules.size());
	if (verbose || analysis.perUserVariableRuleCount > 0)
	{
		text += std::format(
		    L"     - of those, using a per-user environment variable (the Firewall service resolves it as "
		    L"LocalService): {}\n",
		    analysis.perUserVariableRuleCount);
	}

	if (!analysis.serviceProfileVariableRules.empty())
	{
		text += std::format(
		    L"   - WARNING: count of rules with an application exe using %USERPROFILE%, %APPDATA%, %LOCALAPPDATA%, "
		    L"%TEMP%, or %TMP% (resolves within the profile of the Firewall service account): {}\n",
		    analysis.serviceProfileVariableRules.size());
		for (const auto& finding : analysis.serviceProfileVariableRules)
		{
			text += std::format(
			    L"     WARNING: Application-exe:  '{}'  {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.application)),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}

	if (!analysis.uncheckedApplicationRules.empty())
	{
		text += std::format(
		    L"   - count of rules with an application exe that could not be checked: {}\n",
		    analysis.uncheckedApplicationRules.size());
		for (const auto& finding : analysis.uncheckedApplicationRules)
		{
			text += std::format(
			    L"     Application-exe:  '{}'  ({}) {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.application)),
			    Widen(finding.failureText),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}

	if (verbose && !analysis.missingApplicationRules.empty())
	{
		text += L"   - rules with an application exe referencing non-existing file:\n";
		for (const auto& finding : analysis.missingApplicationRules)
		{
			text += std::format(
			    L"     Application-exe:  '{}'{}  ({}) {}\n",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.application)),
			    finding.reason == ApplicationFindingReason::PerUserEnvironmentVariable ? PerUserVariableNote : L"",
			    Widen(finding.failureText),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}
	return text;
}

//
// DeleteMissingAppRules
//
// Asks, for each rule whose application file was checked and not found, whether to delete it, and
// deletes it. Each failure is printed and passed to RecordOperationFailure.
//
// Parameters:
//   rules      [in, out] - the store's rules, after the missing-application check; each rule deleted is marked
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
DeleteMissingAppRules(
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

		if (!rule.local_application_exists.has_value())
		{
			// this rule was not checked for app file existence, skip it
			continue;
		}

		if (rule.local_application_exists.value() == true)
		{
			continue; // verified this file exists
		}

		// built before the action is added, so a failed copy never leaves an action without its rule
		auto proposed = GetRuleDeletionRecord(rule);
		auto& action = cleanup.actions.emplace_back();
		action.reason = CleanupReason::MissingApplication;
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
			    "Deleting rules with an application exe referencing non-existing file",
			    "the one rule prompted",
			    "rules with an application exe referencing non-existing file");
		}

		std::printf(
		    "\n"
		    "     Application-exe:  '%ls'%ls  [%ls:  %ls]\n",
		    GetEscapedConsoleText(FirewallRuleTextToString(rule.fw_rule->wszLocalApplication)).c_str(),
		    rule.local_application_uses_per_user_variable ? PerUserVariableNote : L"",
		    rule.rule_name.value.empty() ? L"(no Rule Name) RuleId" : L"Rule Name",
		    GetEscapedConsoleText(rule.rule_name.value.empty() ? rule.rule_id : rule.GetRuleNameForConsole()).c_str());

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
				std::printf(
				    "       - Skipping the remainder of the rules with an application exe referencing "
				    "non-existing file in this store\n");
				skip_remaining_rules = true;
				continue;

			case PromptResponse::All:
				action.decision = CleanupDecision::DeleteAll;
				action.approvalSource = ApprovalSource::Prompt;
				std::printf(
				    "       - Deleting all rules with an application exe referencing non-existing file in this "
				    "store\n");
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
