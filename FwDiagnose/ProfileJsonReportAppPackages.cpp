// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"

using namespace ProfileJsonReportInternal;

//
// WriteAppPackageInventoryJson
//
// Adds a plain app-package inventory snapshot to the command's result, under the command's inventory key.
//
// Parameters:
//   inventory [in] - the package inventory and its collection/SID diagnostics
//   command   [in] - the JSON command result to update
//
void
WriteAppPackageInventoryJson(const AppPackageInventoryResult& inventory, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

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
		            entry.severity == AppPackageInventoryDiagnosticSeverity::Info ? DiagnosticSeverity::Info
		                                                                          : DiagnosticSeverity::Error,
		            entry.code,
		            entry.message,
		            entry.operation,
		            subject,
		            DiagnosticError::Of(entry.error)}
		            .ToJson();
	        }));

	const auto* inventoryKey = Traits(command).inventoryKey;
	THROW_HR_IF_MSG(E_UNEXPECTED, !inventoryKey, "The command has no app-package inventory.");
	JsonReport::Active().Result(command).GetNamedObject(L"data").SetNamedValue(inventoryKey, inventoryObject);
	if (command == JsonCommand::ListAppPackages && inventory.status == AppPackageInventoryStatus::Failed)
	{
		JsonReport::Active().FailResult(command);
	}
}

//
// WriteAppPackageReferenceStoreJson
//
// Adds one package-reference result or collection status for a firewall policy store. A store record has
// diagnostics only when its rules were not loaded (SetJsonStoreLoadFailure creates the array).
//
// Parameters:
//   policy   [in] - the policy store and its load status
//   analysis [in] - the classification result, or nullptr when rule collection failed
//   command  [in] - the JSON command result to update
//
void
WriteAppPackageReferenceStoreJson(
    const FirewallPolicyObjects& policy, const AppPackageReferenceAnalysisResult* analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto store = NewJsonStoreRecord(policy);

	if (policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		SetJsonStatus(store, JsonStatus::NotPresent);
	}
	else if (FAILED(policy.load_result))
	{
		SetJsonStoreLoadFailure(store, policy, L"app-package reference analysis");
	}
	else
	{
		THROW_HR_IF_MSG(E_UNEXPECTED, analysis == nullptr, "A loaded store needs a package-reference result.");
		SetJsonStatus(store, JsonStatus::Completed);

		const auto verbose = JsonReport::Active().Verbose();
		JsonArray categories;
		for (const auto* category :
		     {&analysis->packageFamilyName, &analysis->packageIdWithoutFamilyName, &analysis->packageLikeName})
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

		JsonObject referenceAnalysis;
		referenceAnalysis.SetNamedValue(L"categories", categories);
		store.SetNamedValue(L"packageReferenceAnalysis", referenceAnalysis);
	}

	JsonReport::Active().AppendStore(command, store);
}
