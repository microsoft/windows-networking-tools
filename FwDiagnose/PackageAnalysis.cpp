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

int
CompareOptionalText(const std::optional<std::wstring>& lhs, const std::optional<std::wstring>& rhs)
{
	if (lhs.has_value() != rhs.has_value())
	{
		return lhs.has_value() ? 1 : -1;
	}
	if (!lhs.has_value())
	{
		return 0;
	}
	return CompareText(*lhs, *rhs);
}

int
CompareAppContainerBinaries(const std::vector<std::wstring>& lhs, const std::vector<std::wstring>& rhs)
{
	const auto common = std::min(lhs.size(), rhs.size());
	for (size_t index = 0; index < common; ++index)
	{
		if (const auto order = CompareText(lhs[index], rhs[index]); order != 0)
		{
			return order;
		}
	}
	return lhs.size() < rhs.size() ? -1 : lhs.size() > rhs.size() ? 1 : 0;
}

int
CompareAppContainerCapabilities(
    const std::vector<AppContainerCapabilityRecord>& lhs, const std::vector<AppContainerCapabilityRecord>& rhs)
{
	const auto common = std::min(lhs.size(), rhs.size());
	for (size_t index = 0; index < common; ++index)
	{
		if (const auto order = CompareText(lhs[index].sid, rhs[index].sid); order != 0)
		{
			return order;
		}
		if (lhs[index].attributes != rhs[index].attributes)
		{
			return lhs[index].attributes < rhs[index].attributes ? -1 : 1;
		}
	}
	return lhs.size() < rhs.size() ? -1 : lhs.size() > rhs.size() ? 1 : 0;
}

void
SortAppContainerChildren(AppContainerRecord& record)
{
	std::ranges::sort(
	    record.binaries,
	    [](const std::wstring& lhs, const std::wstring& rhs)
	    {
		    return CompareText(lhs, rhs) < 0;
	    });
	std::ranges::sort(
	    record.capabilities,
	    [](const AppContainerCapabilityRecord& lhs, const AppContainerCapabilityRecord& rhs)
	    {
		    if (const auto order = CompareText(lhs.sid, rhs.sid); order != 0)
		    {
			    return order < 0;
		    }
		    return lhs.attributes < rhs.attributes;
	    });
}

bool
AppContainerRecordLess(const AppContainerRecord& lhs, const AppContainerRecord& rhs)
{
	if (const auto order = CompareText(lhs.appContainerName, rhs.appContainerName); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareText(lhs.appContainerSid, rhs.appContainerSid); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareOptionalText(lhs.userSid, rhs.userSid); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareOptionalText(lhs.packageFullName, rhs.packageFullName); order != 0)
	{
		return order < 0;
	}
	if (lhs.registeredWithPackageManager != rhs.registeredWithPackageManager)
	{
		return static_cast<uint8_t>(lhs.registeredWithPackageManager) <
		       static_cast<uint8_t>(rhs.registeredWithPackageManager);
	}
	if (const auto order = CompareOptionalText(lhs.displayName, rhs.displayName); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareOptionalText(lhs.description, rhs.description); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareOptionalText(lhs.workingDirectory, rhs.workingDirectory); order != 0)
	{
		return order < 0;
	}
	if (const auto order = CompareAppContainerBinaries(lhs.binaries, rhs.binaries); order != 0)
	{
		return order < 0;
	}
	return CompareAppContainerCapabilities(lhs.capabilities, rhs.capabilities) < 0;
}

std::wstring
FormatOptionalConsoleValue(const std::optional<std::wstring>& value)
{
	if (!value.has_value())
	{
		return FirewallRuleNoValueText;
	}
	if (value->empty())
	{
		return FirewallRuleEmptyText;
	}
	return GetEscapedConsoleText(*value);
}
} // namespace

bool
IsPackagedAppContainer(const AppContainerRecord& record) noexcept
{
	return record.packageFullName.has_value() && !record.packageFullName->empty();
}

PCWSTR
GetAppContainerInventoryStatusName(AppContainerEnumerationStatus status) noexcept
{
	switch (status)
	{
	case AppContainerEnumerationStatus::Completed:
		return L"completed";
	case AppContainerEnumerationStatus::Failed:
		return L"failed";
	}
	return L"failed";
}

PCWSTR
GetPackageManagerRegistrationName(PackageManagerRegistration registration) noexcept
{
	switch (registration)
	{
	case PackageManagerRegistration::Registered:
		return L"registered";
	case PackageManagerRegistration::NotRegistered:
		return L"not_registered";
	case PackageManagerRegistration::Unknown:
		return L"unknown";
	}
	return L"unknown";
}

AppContainerInventoryResult
GetAppContainerInventoryResult(
    std::vector<AppContainerRecord> records,
    AppContainerEnumerationStatus enumerationStatus,
    HRESULT enumerationError,
    PCWSTR enumerationOperation)
{
	AppContainerInventoryResult result;
	const bool enumerationFailed =
	    enumerationStatus == AppContainerEnumerationStatus::Failed || FAILED(enumerationError);
	result.enumerationError = enumerationFailed ? (FAILED(enumerationError) ? enumerationError : E_UNEXPECTED) : S_OK;
	result.enumerationOperation = enumerationFailed ? enumerationOperation : nullptr;

	if (enumerationFailed)
	{
		result.status = AppContainerEnumerationStatus::Failed;
		result.diagnostics.push_back(
		    {.code = L"app_container_enumeration_failed",
		     .operation = GetAppContainerEnumerationOperation(result.enumerationOperation),
		     .subjectProperty = L"installedAppContainers",
		     .message = L"AppContainers could not be enumerated.",
		     .error = result.enumerationError});
		return result;
	}

	result.containers = std::move(records);
	for (auto& container : result.containers)
	{
		SortAppContainerChildren(container);
	}
	result.status = AppContainerEnumerationStatus::Completed;
	return result;
}

std::vector<AppContainerRecord>
GetAppContainerRecordsInDisplayOrder(std::span<const AppContainerRecord> records)
{
	std::vector<AppContainerRecord> result(records.begin(), records.end());
	for (auto& container : result)
	{
		SortAppContainerChildren(container);
	}
	std::ranges::sort(result, AppContainerRecordLess);
	return result;
}

std::wstring
FormatAllAppPackages(const AppPackageInventoryResult& inventory, const AppContainerInventoryResult& appContainers)
{
	std::wstring text = L"Packaged apps (PackageManager):\n";
	if (FAILED(inventory.enumerationError))
	{
		text += std::format(
		    L"  Failed to load packaged apps: {} failed (0x{:08X})\n",
		    GetAppPackagesLoadOperation(inventory.enumerationOperation),
		    static_cast<uint32_t>(inventory.enumerationError));
	}
	const auto packages = GetAppPackageRecordsInDisplayOrder(inventory.packages);
	if (!packages.empty() || SUCCEEDED(inventory.enumerationError))
	{
		text += std::format(L"  Count: {}\n", packages.size());
	}
	for (const auto& package : packages)
	{
		text += L'\n';
		text += std::format(L"Package: {}\n", GetEscapedConsoleText(package.name));
		text += std::format(
		    L"  Version: {}.{}.{}.{}\n",
		    package.version.major,
		    package.version.minor,
		    package.version.build,
		    package.version.revision);
		text += std::format(L"  Architecture: {}\n", package.architecture);
		text += std::format(L"  ResourceId: {}\n", GetEscapedConsoleText(package.resourceId));
		text += std::format(L"  Publisher: {}\n", GetEscapedConsoleText(package.publisher));
		text += std::format(L"  PublisherId: {}\n", GetEscapedConsoleText(package.publisherId));
		text += std::format(L"  FullName: {}\n", GetEscapedConsoleText(package.fullName));
		text += std::format(L"   - FullName SID: {}\n", package.fullNameSid.has_value() ? *package.fullNameSid : L"");
		text += std::format(L"  FamilyName: {}\n", GetEscapedConsoleText(package.familyName));
		text +=
		    std::format(L"   - FamilyName SID: {}\n", package.familyNameSid.has_value() ? *package.familyNameSid : L"");
	}

	text += L"\nAppContainers (NetworkIsolationEnumAppContainers):\n";
	if (FAILED(appContainers.enumerationError))
	{
		text += std::format(
		    L"  Failed to enumerate AppContainers: {} failed (0x{:08X})\n",
		    GetAppContainerEnumerationOperation(appContainers.enumerationOperation),
		    static_cast<uint32_t>(appContainers.enumerationError));
		return text;
	}

	const auto containers = GetAppContainerRecordsInDisplayOrder(appContainers.containers);
	text += std::format(L"  Count: {}\n", containers.size());
	for (const auto& container : containers)
	{
		const PCWSTR registrationText =
		    container.registeredWithPackageManager == PackageManagerRegistration::Registered      ? L"registered"
		    : container.registeredWithPackageManager == PackageManagerRegistration::NotRegistered ? L"not registered"
		                                                                                          : L"unknown";
		text += L'\n';
		text += std::format(
		    L"AppContainer: {} [{}]\n",
		    GetEscapedConsoleText(container.appContainerName),
		    IsPackagedAppContainer(container) ? L"Packaged" : L"Non-packaged");
		text += std::format(L"  PackageManager registration: {}\n", registrationText);
		text += std::format(L"  AppContainer SID: {}\n", GetEscapedConsoleText(container.appContainerSid));
		text += std::format(L"  User SID: {}\n", FormatOptionalConsoleValue(container.userSid));
		text += std::format(L"  PackageFullName: {}\n", FormatOptionalConsoleValue(container.packageFullName));
		text += std::format(L"  DisplayName: {}\n", FormatOptionalConsoleValue(container.displayName));
		text += std::format(L"  Description: {}\n", FormatOptionalConsoleValue(container.description));
		text += std::format(L"  WorkingDirectory: {}\n", FormatOptionalConsoleValue(container.workingDirectory));
		text += std::format(L"  Binaries ({}):\n", container.binaries.size());
		for (const auto& binary : container.binaries)
		{
			text += std::format(L"    {}\n", GetEscapedConsoleText(binary));
		}
		text += std::format(L"  Capabilities ({}):\n", container.capabilities.size());
		for (const auto& capability : container.capabilities)
		{
			text += std::format(
			    L"    {} (Attributes: 0x{:08X})\n",
			    GetEscapedConsoleText(capability.sid),
			    capability.attributes);
		}
	}
	return text;
}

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

	analysis.appContainersLoadResult = lookups.appContainersLoadResult;
	analysis.appContainersLoadOperation = lookups.appContainersLoadOperation;

	std::erase_if(
	    sidFailures,
	    [](const AppContainerSidFailure& failure) noexcept
	    {
		    return failure.kind != PackageNameKind::FamilyName;
	    });
	analysis.sidFailures = std::move(sidFailures);

	const auto emptyFamilyName = NormalizedString::Create(L"");
	for (auto& rule : rules)
	{
		std::optional<MatchedAppContainerInfo> matchedAppContainer;
		std::vector<PackageReference> matchedReferences;

		const PCWSTR package_id = rule.fw_rule->wszPackageId; // the package ID SID
		if (package_id && package_id[0] != L'\0')
		{
			++analysis.packageIdRuleCount;
			if (!lookups.packageIdExists(package_id))
			{
				std::optional<MatchedAppContainerInfo> match;
				if (SUCCEEDED(lookups.appContainersLoadResult) && lookups.findAppContainer)
				{
					match = lookups.findAppContainer(package_id, emptyFamilyName);
				}
				if (match.has_value())
				{
					matchedReferences.push_back(PackageReference::PackageId);
					matchedAppContainer = std::move(match);
				}
				else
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
				std::optional<MatchedAppContainerInfo> match;
				if (SUCCEEDED(lookups.appContainersLoadResult) && lookups.findAppContainer)
				{
					match = lookups.findAppContainer(nullptr, rule.normalized_package_family_name);
				}
				if (match.has_value())
				{
					matchedReferences.push_back(PackageReference::PackageFamilyName);
					if (!matchedAppContainer.has_value())
					{
						matchedAppContainer = std::move(match);
					}
				}
				else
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

		if (matchedAppContainer.has_value())
		{
			rule.matched_app_container = true;
			std::ranges::sort(
			    matchedAppContainer->binaries,
			    [](const std::wstring& lhs, const std::wstring& rhs)
			    {
				    return CompareText(lhs, rhs) < 0;
			    });
			++analysis.matchedAppContainerRuleCount;
			analysis.matchedAppContainerRules.push_back(
			    {.ruleId = rule.fw_rule->wszRuleId,
			     .name = rule.fw_rule->wszName,
			     .matchedReferences = std::move(matchedReferences),
			     .packageId =
			         (package_id && package_id[0] != L'\0') ? std::optional<std::wstring>(package_id) : std::nullopt,
			     .packageFamilyName = (package_family_name && package_family_name[0] != L'\0')
			                              ? std::optional<std::wstring>(package_family_name)
			                              : std::nullopt,
			     .appContainerName = std::move(matchedAppContainer->appContainerName),
			     .appContainerSid = std::move(matchedAppContainer->appContainerSid),
			     .userSid = std::move(matchedAppContainer->userSid),
			     .packageFullName = std::move(matchedAppContainer->packageFullName),
			     .binaries = std::move(matchedAppContainer->binaries),
			     .displayName = rule.GetRuleNameForConsole(),
			     .packageIdentity = rule.package_identity,
			     .ruleText = rule.rule_text});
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
	text += std::format(
	    L"   - count of rules matching a registered AppContainer (not in PackageManager): {}\n",
	    analysis.matchedAppContainerRuleCount);
	if (FAILED(analysis.appContainersLoadResult))
	{
		text += std::format(
		    L"   - WARNING: registered AppContainers could not be enumerated: {} failed (0x{:08X}); unmatched rules "
		    L"were not checked against registered AppContainers\n",
		    GetAppContainerEnumerationOperation(analysis.appContainersLoadOperation),
		    static_cast<uint32_t>(analysis.appContainersLoadResult));
	}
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

	if (output == AnalysisOutput::Verbose && !analysis.matchedAppContainerRules.empty())
	{
		text += L"   - rules matching a registered AppContainer (not in PackageManager):\n";
		for (const auto& matched : analysis.matchedAppContainerRules)
		{
			std::wstring binariesText;
			if (matched.binaries.empty())
			{
				binariesText = L"(none)";
			}
			else
			{
				for (size_t index = 0; index < matched.binaries.size(); ++index)
				{
					if (index > 0)
					{
						binariesText += L", ";
					}
					binariesText += GetEscapedConsoleText(matched.binaries[index]);
				}
			}
			text += std::format(
			    L"     {}  AppContainer: '{}' (SID: {}, User SID: {}, Binaries: {})\n",
			    RuleConsoleLabel(matched.displayName.c_str(), matched.ruleId),
			    GetEscapedConsoleText(matched.appContainerName),
			    GetEscapedConsoleText(matched.appContainerSid),
			    FormatOptionalConsoleValue(matched.userSid),
			    binariesText);
		}
	}

	if (output == AnalysisOutput::Verbose && !analysis.missingPackageRules.empty())
	{
		text += FAILED(analysis.appContainersLoadResult)
		            ? L"   - rules referencing a non-existing package (not checked against registered AppContainers):\n"
		            : L"   - rules referencing a non-existing package:\n";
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

		if (rule.matched_app_container)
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
