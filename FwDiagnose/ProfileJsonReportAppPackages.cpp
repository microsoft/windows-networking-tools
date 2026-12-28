// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"

using namespace ProfileJsonReportInternal;

namespace
{
JsonObject
BuildAppPackageInventoryJson(const AppPackageInventoryResult& inventory)
{
	JsonObject inventoryObject;
	inventoryObject.SetNamedValue(L"status", String(GetAppPackageInventoryStatusName(inventory.status)));
	inventoryObject.SetNamedValue(L"packageCount", JsonCount(inventory.packages.size()));

	const auto packagesInDisplayOrder = GetAppPackageRecordsInDisplayOrder(inventory.packages);
	JsonArray packages;
	for (const auto& package : packagesInDisplayOrder)
	{
		JsonObject version;
		version.SetNamedValue(L"major", JsonCount(package.version.major));
		version.SetNamedValue(L"minor", JsonCount(package.version.minor));
		version.SetNamedValue(L"build", JsonCount(package.version.build));
		version.SetNamedValue(L"revision", JsonCount(package.version.revision));

		JsonObject entry;
		entry.SetNamedValue(L"name", String(package.name));
		entry.SetNamedValue(L"version", version);
		entry.SetNamedValue(L"architecture", String(package.architecture));
		entry.SetNamedValue(L"resourceId", String(package.resourceId));
		entry.SetNamedValue(L"publisher", String(package.publisher));
		entry.SetNamedValue(L"publisherId", String(package.publisherId));
		entry.SetNamedValue(L"fullName", String(package.fullName));
		entry.SetNamedValue(L"fullNameSid", JsonNullable(package.fullNameSid));
		entry.SetNamedValue(L"familyName", String(package.familyName));
		entry.SetNamedValue(L"familyNameSid", JsonNullable(package.familyNameSid));
		packages.Append(entry);
	}
	inventoryObject.SetNamedValue(L"packages", packages);
	inventoryObject.SetNamedValue(
	    L"diagnostics",
	    ToJsonArray(
	        inventory.diagnostics,
	        [](const AppPackageInventoryDiagnostic& entry)
	        {
		        auto subject = JsonSubject({{L"property", String(L"installedPackages")}});
		        if (entry.subjectProperty != L"installedPackages" && !entry.packageName.empty())
		        {
			        subject.SetNamedValue(entry.subjectProperty, String(entry.packageName));
		        }
		        return JsonDiagnostic{
		            .severity = entry.severity == AppPackageInventoryDiagnosticSeverity::Info
		                            ? DiagnosticSeverity::Info
		                            : DiagnosticSeverity::Error,
		            .code = entry.code,
		            .message = entry.message,
		            .operation = entry.operation,
		            .subject = subject,
		            .error = DiagnosticError::Of(entry.error)}
		            .ToJson();
	        }));
	return inventoryObject;
}

JsonObject
BuildAppContainerInventoryJson(const AppContainerInventoryResult& appContainers)
{
	JsonObject appContainersObject;
	appContainersObject.SetNamedValue(L"status", String(GetAppContainerInventoryStatusName(appContainers.status)));
	appContainersObject.SetNamedValue(L"appContainerCount", JsonCount(appContainers.containers.size()));

	const auto containersInDisplayOrder = GetAppContainerRecordsInDisplayOrder(appContainers.containers);
	JsonArray containers;
	for (const auto& container : containersInDisplayOrder)
	{
		JsonObject entry;
		entry.SetNamedValue(L"appContainerName", String(container.appContainerName));
		entry.SetNamedValue(L"appContainerSid", String(container.appContainerSid));
		entry.SetNamedValue(L"userSid", JsonNullable(container.userSid));
		entry.SetNamedValue(L"kind", String(IsPackagedAppContainer(container) ? L"packaged" : L"non_packaged"));
		entry.SetNamedValue(L"packageFullName", JsonNullable(container.packageFullName));
		entry.SetNamedValue(
		    L"registeredWithPackageManager",
		    String(GetPackageManagerRegistrationName(container.registeredWithPackageManager)));
		entry.SetNamedValue(L"displayName", JsonNullable(container.displayName));
		entry.SetNamedValue(L"description", JsonNullable(container.description));
		entry.SetNamedValue(L"workingDirectory", JsonNullable(container.workingDirectory));
		entry.SetNamedValue(
		    L"binaries",
		    ToJsonArray(
		        container.binaries,
		        [](const std::wstring& path)
		        {
			        return String(path);
		        }));
		entry.SetNamedValue(
		    L"capabilities",
		    ToJsonArray(
		        container.capabilities,
		        [](const AppContainerCapabilityRecord& capability)
		        {
			        JsonObject capObject;
			        capObject.SetNamedValue(L"sid", String(capability.sid));
			        capObject.SetNamedValue(L"attributes", JsonCount(capability.attributes));
			        return capObject;
		        }));
		containers.Append(entry);
	}
	appContainersObject.SetNamedValue(L"appContainers", containers);
	auto diagnostics = ToJsonArray(
	    appContainers.diagnostics,
	    [](const AppContainerInventoryDiagnostic& entry)
	    {
		    return JsonDiagnostic{
		        .severity = DiagnosticSeverity::Error,
		        .code = entry.code,
		        .message = entry.message,
		        .operation = entry.operation,
		        .subject = JsonSubject({{L"property", String(entry.subjectProperty)}}),
		        .error = DiagnosticError::Of(entry.error)}
		        .ToJson();
	    });
	if (appContainers.status == AppContainerEnumerationStatus::Failed && appContainers.diagnostics.empty())
	{
		const HRESULT error = FAILED(appContainers.enumerationError) ? appContainers.enumerationError : E_OUTOFMEMORY;
		diagnostics.Append(
		    JsonDiagnostic{
		        .severity = DiagnosticSeverity::Error,
		        .code = L"app_container_enumeration_failed",
		        .message = L"AppContainers could not be enumerated.",
		        .operation = GetAppContainerEnumerationOperation(appContainers.enumerationOperation),
		        .subject = JsonSubject({{L"property", String(L"installedAppContainers")}}),
		        .error = DiagnosticError::Of(error)}
		        .ToJson());
	}
	appContainersObject.SetNamedValue(L"diagnostics", diagnostics);
	return appContainersObject;
}
} // namespace

//
// WriteListAppPackagesJson
//
// Adds both the PackageManager inventory and NetworkIsolationEnumAppContainers inventory to list_app_packages,
// and fails the result only when both inventories failed.
//
void
WriteListAppPackagesJson(
    const AppPackageInventoryResult& inventory, const AppContainerInventoryResult& appContainers, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto* inventoryKey = Traits(command).inventoryKey;
	THROW_HR_IF_MSG(E_UNEXPECTED, !inventoryKey, "The command has no app-package inventory.");
	auto inventoryJson = BuildAppPackageInventoryJson(inventory);
	auto appContainersJson = BuildAppContainerInventoryJson(appContainers);
	JsonObject data;
	data.SetNamedValue(inventoryKey, inventoryJson);
	data.SetNamedValue(L"appContainers", appContainersJson);
	JsonReport::Active().Result(command).SetNamedValue(L"data", data);
	if (command == JsonCommand::ListAppPackages && inventory.status == AppPackageInventoryStatus::Failed &&
	    appContainers.status == AppContainerEnumerationStatus::Failed)
	{
		JsonReport::Active().FailResult(command);
	}
}

//
// WritePackageReferenceAnalysisJson
//
// Adds packageReferenceAnalysis to the store's record in the JSON report: the three mutually exclusive
// package-reference categories with their counts, and ruleIds when -verbose is set. Does nothing when JSON
// output is not enabled.
//
// Parameters:
//   policy   [in] - the policy store whose record WriteFirewallRuleStatusJson already wrote
//   analysis [in] - the classification result for the store's rules
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
void
WritePackageReferenceAnalysisJson(
    const FirewallPolicyObjects& policy, const AppPackageReferenceAnalysisResult& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	SectionWriter section;
	const bool verbose = section.Verbose();
	JsonArray categories;
	for (const auto* category :
	     {&analysis.packageFamilyName, &analysis.packageIdWithoutFamilyName, &analysis.packageLikeName})
	{
		JsonObject outputCategory;
		outputCategory.SetNamedValue(L"category", String(GetAppPackageReferenceCategoryName(category->category)));
		outputCategory.SetNamedValue(L"count", JsonCount(category->rules.size()));
		if (verbose)
		{
			outputCategory.SetNamedValue(
			    L"ruleIds",
			    ToJsonArray(
			        category->rules,
			        [](const auto& rule)
			        {
				        return JsonNullable(rule.ruleId);
			        }));
		}
		categories.Append(outputCategory);
	}

	section.Set(L"categories", categories);
	section.WriteTo(command, policy.store_type, L"packageReferenceAnalysis");
}
