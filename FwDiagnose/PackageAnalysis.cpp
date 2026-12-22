// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "PackageAnalysis.h"
#include "FwDiagnose.h"
#include "NormalizedFirewallRule.h"

#include <algorithm>
#include <cstdio>
#include <format>
#include <limits>
#include <utility>

namespace
{
bool
IsAsciiPackageNameChar(wchar_t ch) noexcept
{
	return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9') || ch == L'.' ||
	       ch == L'-';
}

bool
IsAsciiCrockfordBase32Char(wchar_t ch) noexcept
{
	if (ch >= L'0' && ch <= L'9')
	{
		return true;
	}
	if (ch >= L'a' && ch <= L'z')
	{
		return ch != L'i' && ch != L'l' && ch != L'o' && ch != L'u';
	}
	if (ch >= L'A' && ch <= L'Z')
	{
		return ch != L'I' && ch != L'L' && ch != L'O' && ch != L'U';
	}
	return false;
}

bool
EqualOrdinalIgnoreCase(std::wstring_view left, std::wstring_view right) noexcept
{
	if (left.size() != right.size())
	{
		return false;
	}
	if (left.empty())
	{
		return true;
	}
	if (left.size() > static_cast<size_t>((std::numeric_limits<int>::max)()))
	{
		return false;
	}
	return CompareStringOrdinal(
	           left.data(),
	           static_cast<int>(left.size()),
	           right.data(),
	           static_cast<int>(right.size()),
	           TRUE) == CSTR_EQUAL;
}
} // namespace

bool
IsPackageFamilyNameShape(std::wstring_view name) noexcept
{
	const auto underscore = name.rfind(L'_');
	if (underscore == std::wstring_view::npos)
	{
		return false;
	}

	const auto packageName = name.substr(0, underscore);
	const auto publisherId = name.substr(underscore + 1);
	if (packageName.size() < 3 || packageName.size() > 50 || publisherId.size() != 13)
	{
		return false;
	}

	return std::ranges::all_of(packageName, IsAsciiPackageNameChar) &&
	       std::ranges::all_of(publisherId, IsAsciiCrockfordBase32Char);
}

bool
IsLiveAppContainer(
    std::wstring_view packageFamilyName,
    std::wstring_view derivedAppContainerSid,
    const std::vector<AppContainerEntry>& containers) noexcept
{
	for (const auto& entry : containers)
	{
		if (!packageFamilyName.empty() && EqualOrdinalIgnoreCase(entry.name, packageFamilyName))
		{
			return true;
		}
		if (!derivedAppContainerSid.empty() && EqualOrdinalIgnoreCase(entry.sid, derivedAppContainerSid))
		{
			return true;
		}
	}
	return false;
}

std::wstring
PrintPackageNotConfirmed(const std::optional<PackageNotConfirmed>& notConfirmed)
{
	if (!notConfirmed.has_value() || notConfirmed->ruleCount == 0)
	{
		return {};
	}
	return std::format(
	    L"       - Not offered for deletion: {} {} whose package family name could not be confirmed as a package "
	    L"that is not installed (AppContainer names of non-packaged apps, or the check failed)\n",
	    notConfirmed->ruleCount,
	    notConfirmed->ruleCount == 1 ? L"rule" : L"rules");
}

PackageAnalysis
AnalyzePackageRules(
    std::vector<NormalizedFirewallRule>& rules,
    HRESULT packagesLoadResult,
    const PackageLookups& lookups,
    std::vector<AppContainerSidFailure>&& sidFailures)
{
	PackageAnalysis analysis;
	analysis.packagesLoadResult = packagesLoadResult;
	// without the list of installed packages, every package would look like it does not exist
	if (FAILED(packagesLoadResult))
	{
		return analysis;
	}

	std::erase_if(
	    sidFailures,
	    [](const AppContainerSidFailure& failure) noexcept
	    {
		    return failure.kind != PackageNameKind::FamilyName;
	    });
	analysis.sidFailures = std::move(sidFailures);
	for (auto& rule : rules)
	{
		const PCWSTR package_id = rule.fw_rule->wszPackageId; // the package ID SID
		if (package_id && package_id[0] != L'\0')
		{
			++analysis.packageIdRuleCount;
			if (!lookups.packageIdExists(package_id))
			{
				rule.missing_package_id = true;
				analysis.missingPackageRules.push_back(
				    {.ruleId = rule.fw_rule->wszRuleId,
				     .name = rule.fw_rule->wszName,
				     .reference = PackageReference::PackageId,
				     .package = package_id,
				     .displayName = rule.GetRuleNameForConsole(),
				     .packageIdentity = rule.package_identity,
				     .ruleText = rule.rule_text});
			}
		}

		// PackageFamilyName() is nullptr unless both the requested version and the rule's schema version support it
		const PCWSTR package_family_name = rule.PackageFamilyName();
		if (package_family_name && package_family_name[0] != L'\0')
		{
			++analysis.packageFamilyNameRuleCount;
			if (rule.package_identity.has_value() && FAILED(rule.package_identity->packageIdFailure))
			{
				analysis.packageIdFailed = true;
			}
			if (!lookups.packageFamilyNameExists(rule.normalized_package_family_name))
			{
				rule.missing_package_family_name = true;
				if (IsPackageFamilyNameShape(package_family_name))
				{
					++analysis.missingPackageFamilyNameShapeRuleCount;
				}
				analysis.missingPackageRules.push_back(
				    {.ruleId = rule.fw_rule->wszRuleId,
				     .name = rule.fw_rule->wszName,
				     .reference = PackageReference::PackageFamilyName,
				     .package = package_family_name,
				     .displayName = rule.GetRuleNameForConsole(),
				     .packageIdentity = rule.package_identity,
				     .ruleText = rule.rule_text});
			}
		}
	}
	return analysis;
}

std::wstring
PrintPackageAnalysis(
    const PackageAnalysis& analysis, AnalysisOutput output, const AppPackageReferenceAnalysisResult* referenceAnalysis)
{
	if (FAILED(analysis.packagesLoadResult))
	{
		return std::format(
		    L"  * Skipping the app-package analysis: installed packages could not be loaded: {} failed (0x{:08X})\n",
		    GetAppPackagesLoadOperation(analysis.packagesLoadOperation),
		    static_cast<uint32_t>(analysis.packagesLoadResult));
	}

	std::wstring text = L"  * Summary of app-package analysis of firewall rules:\n";
	text += std::format(L"   - count of rules with a package ID: {}\n", analysis.packageIdRuleCount);
	text += std::format(
	    L"   - count of rules with a package ID referencing a non-existing package: {}\n",
	    analysis.MissingCount(PackageReference::PackageId));
	text += std::format(L"   - count of rules with a package family name: {}\n", analysis.packageFamilyNameRuleCount);
	if (output == AnalysisOutput::Verbose && referenceAnalysis != nullptr)
	{
		text += PrintAppPackageReferenceRuleLines(referenceAnalysis->packageFamilyName);
	}
	text += std::format(
	    L"   - count of rules with a package family name not matching an installed package: {}\n",
	    analysis.MissingCount(PackageReference::PackageFamilyName));
	text += std::format(
	    L"     - of which have the shape of a package family name (can be offered by -clean-rules): {}\n",
	    analysis.missingPackageFamilyNameShapeRuleCount);
	if (!analysis.sidFailures.empty())
	{
		text += std::format(
		    L"   - WARNING: count of installed packages whose app-container SID could not be derived from the family "
		    L"name (rules naming them by package ID are reported as referencing a non-existing package): {}\n",
		    analysis.sidFailures.size());
		if (output == AnalysisOutput::Verbose)
		{
			for (const auto& failure : analysis.sidFailures)
			{
				text += std::format(
				    L"     '{}'  (0x{:08X})\n",
				    GetEscapedConsoleText(failure.packageName),
				    static_cast<uint32_t>(failure.error));
			}
		}
	}

	if (output == AnalysisOutput::Verbose && !analysis.missingPackageRules.empty())
	{
		text += L"   - rules referencing a non-existing package:\n";
		for (const auto& finding : analysis.missingPackageRules)
		{
			text += std::format(
			    L"     {}:  '{}'  {}\n",
			    finding.reference == PackageReference::PackageId ? L"Package-ID" : L"Package-Family-Name",
			    GetEscapedConsoleText(FirewallRuleTextToString(finding.package)),
			    RuleConsoleLabel(finding.displayName.c_str(), finding.ruleId));
		}
	}
	return text;
}

//
// DeleteMissingPackageRules
//
// Asks, for each rule whose package family name was flagged by the package analysis and confirmed as a
// package that is not installed (shape check, complete system-wide AppContainer coverage, and targeted
// re-checks before both the prompt and the deletion), whether to delete it, and deletes it. Rules flagged
// by the analysis that cannot be confirmed are recorded in cleanup.packageNotConfirmed and summarized once
// after the phase.
//
void
DeleteMissingPackageRules(
    std::vector<NormalizedFirewallRule>& rules,
    HRESULT packagesLoadResult,
    const AppContainerCoverageProbe& getAppContainerCoverage,
    const PackageInstalledCheck& checkInstalled,
    std::wistream& input,
    const DeleteFirewallRuleFunction& deleteRule,
    StoreCleanup& cleanup)
{
	bool delete_all_with_no_more_prompts = false;
	bool skip_remaining_rules = false;
	bool printed_deletion_header = false;
	bool coverage_probed = false;
	AppContainerCoverage coverage = AppContainerCoverage::NotNeeded;
	HRESULT coverage_error = S_OK;
	PackageNotConfirmed notConfirmed;

	const auto recordNotConfirmed = [&notConfirmed](const NormalizedFirewallRule& rule)
	{
		++notConfirmed.ruleCount;
		notConfirmed.ruleIds.push_back(
		    rule.fw_rule->wszRuleId ? std::optional<std::wstring>{rule.fw_rule->wszRuleId} : std::nullopt);
	};

	for (auto& rule : rules)
	{
		if (rule.is_rule_deleted)
		{
			continue;
		}

		if (!rule.missing_package_family_name)
		{
			continue;
		}

		const PCWSTR package_family_name = rule.PackageFamilyName();
		if (!package_family_name || package_family_name[0] == L'\0')
		{
			continue;
		}

		if (FAILED(packagesLoadResult) || !IsPackageFamilyNameShape(package_family_name))
		{
			recordNotConfirmed(rule);
			continue;
		}

		if (!coverage_probed)
		{
			coverage_probed = true;
			coverage_error = S_OK;
			coverage =
			    getAppContainerCoverage ? getAppContainerCoverage(coverage_error) : AppContainerCoverage::Unresolved;
			notConfirmed.coverage = coverage;
			notConfirmed.coverageError = coverage == AppContainerCoverage::Unresolved ? coverage_error : S_OK;
		}

		if (coverage != AppContainerCoverage::Complete)
		{
			recordNotConfirmed(rule);
			continue;
		}

		if (!checkInstalled || checkInstalled(rule.normalized_package_family_name) != PackageInstallCheck::NotInstalled)
		{
			recordNotConfirmed(rule);
			continue;
		}

		// built before the action is added, so a failed copy never leaves an action without its rule
		auto proposed = GetRuleDeletionRecord(rule);
		auto& action = cleanup.actions.emplace_back();
		action.reason = CleanupReason::MissingPackageFamilyName;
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
			    "Deleting rules with a package family name referencing a package that is not installed",
			    "the one rule prompted",
			    "rules with a package family name referencing a package that is not installed");
		}

		std::printf(
		    "\n"
		    "     Package-Family-Name:  '%ls'  [%ls:  %ls]\n",
		    GetEscapedConsoleText(FirewallRuleTextToString(package_family_name)).c_str(),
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
				    "       - Skipping the remainder of the rules with a package family name referencing a package "
				    "that is not installed in this store\n");
				skip_remaining_rules = true;
				continue;

			case PromptResponse::All:
				action.decision = CleanupDecision::DeleteAll;
				action.approvalSource = ApprovalSource::Prompt;
				std::printf("       - Deleting all rules with a package family name referencing a package that is not "
				            "installed in this store\n");
				delete_all_with_no_more_prompts = true;
				break;
			}
		}

		// fresh re-check immediately before deletion (including after 'a')
		if (checkInstalled(rule.normalized_package_family_name) != PackageInstallCheck::NotInstalled)
		{
			std::printf("       - Not deleted: the package or AppContainer now exists, or the check failed\n");
			recordNotConfirmed(rule);
			continue;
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

	if (notConfirmed.ruleCount > 0)
	{
		cleanup.packageNotConfirmed = std::move(notConfirmed);
		std::printf("%ls", PrintPackageNotConfirmed(cleanup.packageNotConfirmed).c_str());
	}
}
