// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "AppPackageReferenceAnalysis.h"

#include <algorithm>
#include <cwchar>
#include <format>
#include <ranges>
#include <string_view>
#include <tuple>
#include <utility>

#include "NormalizedFirewallRule.h"
#include "NormalizedString.h"

namespace
{
//
// CompareText
//
// Compares text using the user-visible normalized alphabetical ordering, with an ordinal tie-break.
//
// Parameters:
//   lhs [in] - the left-hand string
//   rhs [in] - the right-hand string
//
// Returns:
//   A negative value, zero, or a positive value according to the ordering.
//
int
CompareText(std::wstring_view lhs, std::wstring_view rhs)
{
	const auto normalizedLhs = NormalizedString::Create(std::wstring(lhs));
	const auto normalizedRhs = NormalizedString::Create(std::wstring(rhs));
	const auto alphabetical = NormalizedString::AlphabeticalCompare(normalizedLhs, normalizedRhs);
	if (alphabetical != 0)
	{
		return alphabetical;
	}
	return lhs < rhs ? -1 : lhs > rhs ? 1 : 0;
}

//
// AppPackageRecordLess
//
// Orders package rows by display names and stable package metadata.
//
// Parameters:
//   lhs [in] - the left-hand package record
//   rhs [in] - the right-hand package record
//
// Returns:
//   true when lhs sorts before rhs.
//
bool
AppPackageRecordLess(const AppPackageRecord& lhs, const AppPackageRecord& rhs)
{
	if (const auto order = CompareText(lhs.familyName, rhs.familyName); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareText(lhs.fullName, rhs.fullName); order != 0)
	{
		return order < 0;
	}
	if (const auto leftVersion =
	        std::tie(lhs.version.major, lhs.version.minor, lhs.version.build, lhs.version.revision);
	    leftVersion != std::tie(rhs.version.major, rhs.version.minor, rhs.version.build, rhs.version.revision))
	{
		return leftVersion < std::tie(rhs.version.major, rhs.version.minor, rhs.version.build, rhs.version.revision);
	}
	if (const auto order = CompareText(lhs.architecture, rhs.architecture); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareText(lhs.publisherId, rhs.publisherId); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareText(lhs.name, rhs.name); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareText(lhs.publisher, rhs.publisher); order != 0)
	{
		return order < 0;
	}
	return CompareText(lhs.resourceId, rhs.resourceId) < 0;
}
} // namespace

AppPackageInventoryResult
GetAppPackageInventoryResult(
    std::vector<AppPackageRecord> records,
    AppPackageEnumerationStatus enumerationStatus,
    HRESULT enumerationError,
    PCWSTR enumerationOperation)
{
	AppPackageInventoryResult result;
	result.packages = std::move(records);
	const bool enumerationFailed = enumerationStatus == AppPackageEnumerationStatus::Failed || FAILED(enumerationError);
	result.enumerationError = enumerationFailed ? FAILED(enumerationError) ? enumerationError : E_UNEXPECTED : S_OK;
	result.enumerationOperation = enumerationFailed ? enumerationOperation : nullptr;

	const auto addDiagnostic = [&](std::wstring code,
	                               std::wstring subjectProperty,
	                               std::wstring packageName,
	                               std::wstring message,
	                               HRESULT error,
	                               AppPackageInventoryDiagnosticSeverity severity,
	                               AppContainerSidStep step)
	{
		result.diagnostics.push_back(
		    {.code = std::move(code),
		     .operation = GetAppContainerSidOperation(step),
		     .subjectProperty = std::move(subjectProperty),
		     .packageName = std::move(packageName),
		     .message = std::move(message),
		     .error = error,
		     .severity = severity});
	};

	std::vector<AppPackageRecord*> packagesInDisplayOrder;
	packagesInDisplayOrder.reserve(result.packages.size());
	for (auto& package : result.packages)
	{
		packagesInDisplayOrder.push_back(&package);
	}
	std::ranges::stable_sort(
	    packagesInDisplayOrder,
	    [](const AppPackageRecord* lhs, const AppPackageRecord* rhs)
	    {
		    return AppPackageRecordLess(*lhs, *rhs);
	    });

	// A full-name SID failure is informational: rules match packages by the family-name SID, and a full name
	// longer than 64 characters is never a valid app-container name. Only family-name failures make the
	// inventory partial.
	bool familyNameSidFailure = false;
	for (auto* packagePointer : packagesInDisplayOrder)
	{
		auto& package = *packagePointer;
		if (!package.fullNameSid.has_value() || package.fullNameSid->empty())
		{
			// a SID missing without a recorded failure gets a placeholder error from the derivation step
			const auto step =
			    FAILED(package.fullNameSidError) ? package.fullNameSidFailedStep : AppContainerSidStep::Unrecorded;
			const auto error = FAILED(package.fullNameSidError) ? package.fullNameSidError : E_UNEXPECTED;
			package.fullNameSid.reset();
			package.fullNameSidError = error;
			package.fullNameSidFailedStep = step;
			addDiagnostic(
			    L"app_container_sid_not_derived",
			    L"packageFullName",
			    package.fullName,
			    L"The app-container SID could not be derived from this installed package's full name.",
			    error,
			    AppPackageInventoryDiagnosticSeverity::Info,
			    step);
		}
		if (!package.familyNameSid.has_value() || package.familyNameSid->empty())
		{
			const auto step =
			    FAILED(package.familyNameSidError) ? package.familyNameSidFailedStep : AppContainerSidStep::Unrecorded;
			const auto error = FAILED(package.familyNameSidError) ? package.familyNameSidError : E_UNEXPECTED;
			package.familyNameSid.reset();
			package.familyNameSidError = error;
			package.familyNameSidFailedStep = step;
			familyNameSidFailure = true;
			addDiagnostic(
			    L"app_container_sid_not_derived",
			    L"packageFamilyName",
			    package.familyName,
			    L"The app-container SID could not be derived from this installed package's family name.",
			    error,
			    AppPackageInventoryDiagnosticSeverity::Error,
			    step);
		}
	}

	if (enumerationFailed)
	{
		result.diagnostics.push_back(
		    {.code = L"app_package_enumeration_failed",
		     .operation = GetAppPackagesLoadOperation(result.enumerationOperation),
		     .subjectProperty = L"installedPackages",
		     .packageName = {},
		     .message = L"Installed app packages could not be completely enumerated.",
		     .error = result.enumerationError,
		     .severity = AppPackageInventoryDiagnosticSeverity::Error});
	}

	if (result.enumerationError == S_OK && !familyNameSidFailure)
	{
		result.status = AppPackageInventoryStatus::Completed;
	}
	else if (!result.packages.empty())
	{
		result.status = AppPackageInventoryStatus::Partial;
	}
	else
	{
		result.status = AppPackageInventoryStatus::Failed;
	}

	return result;
}

//
// GetAppPackageRecordsInDisplayOrder
//
// Returns a sorted copy of package records for the package command's console and JSON output.
//
// Parameters:
//   records [in] - the package records to display
//
// Returns:
//   A copy sorted by normalized family/full name and stable package metadata tie-breaks.
//
std::vector<AppPackageRecord>
GetAppPackageRecordsInDisplayOrder(std::span<const AppPackageRecord> records)
{
	std::vector<AppPackageRecord> result(records.begin(), records.end());
	std::ranges::sort(result, AppPackageRecordLess);
	return result;
}

AppPackageReferenceAnalysisResult
GetAppPackageReferenceAnalysis(std::span<const AppPackageRuleInput> inputs)
{
	AppPackageReferenceAnalysisResult result;
	const auto addRule = [](AppPackageReferenceCategoryResult& category, const AppPackageRuleInput& input)
	{
		category.rules.push_back(
		    {.ruleId = input.ruleId,
		     .classificationName = input.classificationName,
		     .displayName = input.displayName.empty() ? input.classificationName : input.displayName});
	};

	for (const auto& input : inputs)
	{
		if (input.packageFamilyName.has_value() && !input.packageFamilyName->empty())
		{
			addRule(result.packageFamilyName, input);
		}
		else if (input.packageId.has_value() && !input.packageId->empty())
		{
			addRule(result.packageIdWithoutFamilyName, input);
		}
		else if (!input.classificationName.empty() && input.classificationName.front() == L'@')
		{
			addRule(result.packageLikeName, input);
		}
	}

	// matches IsOrderedByNameThenId: normalized alphabetical name order, then missing rule ID first, then wcscmp
	const auto sortRules = [](AppPackageReferenceCategoryResult& category)
	{
		std::ranges::sort(
		    category.rules,
		    [](const AppPackageRuleReference& lhs, const AppPackageRuleReference& rhs)
		    {
			    const auto normalizedLhs = NormalizedString::Create(lhs.classificationName);
			    const auto normalizedRhs = NormalizedString::Create(rhs.classificationName);
			    if (const auto order = NormalizedString::AlphabeticalCompare(normalizedLhs, normalizedRhs); order != 0)
			    {
				    return order < 0;
			    }
			    if (lhs.ruleId.has_value() != rhs.ruleId.has_value())
			    {
				    return !lhs.ruleId.has_value();
			    }
			    return lhs.ruleId.has_value() && std::wcscmp(lhs.ruleId->c_str(), rhs.ruleId->c_str()) < 0;
		    });
	};
	sortRules(result.packageFamilyName);
	sortRules(result.packageIdWithoutFamilyName);
	sortRules(result.packageLikeName);

	return result;
}

std::wstring
PrintAppPackageReferenceRuleLines(const AppPackageReferenceCategoryResult& category)
{
	std::wstring text;
	for (const auto& rule : category.rules)
	{
		const std::wstring name =
		    rule.displayName.empty() ? L"(no Rule Name)" : GetEscapedConsoleText(rule.displayName);
		const std::wstring id =
		    (rule.ruleId.has_value() && !rule.ruleId->empty()) ? GetEscapedConsoleText(*rule.ruleId) : L"(none)";
		text += std::format(L"     {} (RuleId: {})\n", name, id);
	}
	return text;
}

std::wstring
PrintAppPackageReferenceLines(const AppPackageReferenceAnalysisResult& analysis, AnalysisOutput output)
{
	std::wstring text;
	text += std::format(
	    L"   - count of rules with a package ID and no package family name: {}\n",
	    analysis.packageIdWithoutFamilyName.rules.size());
	if (output == AnalysisOutput::Verbose)
	{
		text += PrintAppPackageReferenceRuleLines(analysis.packageIdWithoutFamilyName);
	}
	text += std::format(
	    L"   - count of rules with no package ID or package family name but a package-like name: {}\n",
	    analysis.packageLikeName.rules.size());
	if (output == AnalysisOutput::Verbose)
	{
		text += PrintAppPackageReferenceRuleLines(analysis.packageLikeName);
	}
	return text;
}

PCWSTR
GetAppPackageInventoryStatusName(AppPackageInventoryStatus status) noexcept
{
	switch (status)
	{
	case AppPackageInventoryStatus::Completed:
		return L"completed";
	case AppPackageInventoryStatus::Partial:
		return L"partial";
	case AppPackageInventoryStatus::Failed:
		return L"failed";
	}
	return L"failed";
}

PCWSTR
GetAppPackageReferenceCategoryName(AppPackageReferenceCategory category) noexcept
{
	switch (category)
	{
	case AppPackageReferenceCategory::PackageFamilyName:
		return L"package_family_name";
	case AppPackageReferenceCategory::PackageIdWithoutFamilyName:
		return L"package_id_without_family_name";
	case AppPackageReferenceCategory::PackageLikeName:
		return L"package_like_name";
	}
	return L"package_like_name";
}
