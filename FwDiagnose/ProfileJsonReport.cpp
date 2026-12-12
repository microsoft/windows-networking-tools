// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReport.h"
#include "FirewallRules.h"
#include "WfpAnalysis.h"
#include "ShieldsUpChange.h"

#include <algorithm>
#include <cstdio>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <wil/com.h>
#include <wil/resource.h>

namespace
{
using namespace winrt::Windows::Data::Json;

wil::unique_hfile g_output;
JsonObject g_jsonReport{nullptr};
JsonArray g_jsonResults{nullptr};

JsonValue
String(std::wstring_view value)
{
	return JsonValue::CreateStringValue(value);
}

std::wstring
Timestamp()
{
	SYSTEMTIME time{};
	GetSystemTime(&time);
	return std::format(
	    L"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
	    time.wYear,
	    time.wMonth,
	    time.wDay,
	    time.wHour,
	    time.wMinute,
	    time.wSecond,
	    time.wMilliseconds);
}

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
JsonObject
GetJsonErrorObject(HRESULT error)
{
	JsonObject details;
	details.SetNamedValue(L"domain", String(L"hresult"));
	details.SetNamedValue(L"code", JsonValue::CreateNumberValue(static_cast<uint32_t>(error)));
	details.SetNamedValue(L"hex", String(std::format(L"0x{:08X}", static_cast<uint32_t>(error))));
	return details;
}

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
JsonObject
GetJsonDiagnosticObject(PCWSTR property, PCWSTR operation, HRESULT error, std::wstring_view message)
{
	JsonObject diagnostic;
	diagnostic.SetNamedValue(L"severity", String(L"error"));
	diagnostic.SetNamedValue(L"code", String(L"policy_property_read_failed"));
	diagnostic.SetNamedValue(L"message", String(message));
	diagnostic.SetNamedValue(L"operation", String(operation));

	JsonObject subject;
	subject.SetNamedValue(L"property", String(property));
	diagnostic.SetNamedValue(L"subject", subject);

	diagnostic.SetNamedValue(L"error", GetJsonErrorObject(error));

	return diagnostic;
}

//
// GetJsonPackageIdDiagnosticObject
//
// Builds the package_id_not_derived warning for a rule whose package ID could not be derived from its package
// family name.
//
// Parameters:
//   packageFamilyName [in] - the rule's package family name, for subject.packageFamilyName
//   operation         [in] - the literal API name that failed
//   error             [in] - the failure
//
JsonObject
GetJsonPackageIdDiagnosticObject(std::wstring_view packageFamilyName, PCWSTR operation, HRESULT error)
{
	auto diagnostic = GetJsonDiagnosticObject(
	    L"packageId",
	    operation,
	    error,
	    L"The package ID (app-container SID) could not be derived from the rule's package family name.");
	diagnostic.SetNamedValue(L"severity", String(L"warning"));
	diagnostic.SetNamedValue(L"code", String(L"package_id_not_derived"));
	diagnostic.GetNamedObject(L"subject").SetNamedValue(L"packageFamilyName", String(packageFamilyName));
	return diagnostic;
}

//
// GetJsonLocalUserOwnerDiagnosticObject
//
// Builds the local_user_owner_not_resolved warning for a rule whose owner lookup failed with an operational
// error, which left the owner unchecked.
//
// Parameters:
//   localUserOwnerSid [in] - the rule's owner SID string, for subject.localUserOwnerSid
//   operation         [in] - the literal API name that failed
//   error             [in] - the failure
//
JsonObject
GetJsonLocalUserOwnerDiagnosticObject(std::wstring_view localUserOwnerSid, PCWSTR operation, HRESULT error)
{
	auto diagnostic = GetJsonDiagnosticObject(
	    L"localUserOwner",
	    operation,
	    error,
	    L"The rule owner's account name could not be looked up because of an error; the rule owner was not checked.");
	diagnostic.SetNamedValue(L"severity", String(L"warning"));
	diagnostic.SetNamedValue(L"code", String(L"local_user_owner_not_resolved"));
	diagnostic.GetNamedObject(L"subject").SetNamedValue(L"localUserOwnerSid", String(localUserOwnerSid));
	return diagnostic;
}

// the API whose failure left a package ID underived
PCWSTR
GetPackageIdOperation(AppContainerSidStep step) noexcept
{
	return step == AppContainerSidStep::ConvertSidToString ? L"ConvertSidToStringSidW"
	                                                       : L"DeriveAppContainerSidFromAppContainerName";
}

// { "status": "failed", "diagnostic": {...} }
JsonObject
GetJsonFailedResolutionObject(const JsonObject& diagnostic)
{
	JsonObject resolution;
	resolution.SetNamedValue(L"status", String(L"failed"));
	resolution.SetNamedValue(L"diagnostic", diagnostic);
	return resolution;
}

//
// SetJsonPackageIdentity
//
// Adds the app package a rule applies to, to the rule's JSON entry: packageId, packageIdSource,
// packageIdFailures (only when the package ID could not be derived: { "status": "failed", "diagnostic": {...} }
// with a package_id_not_derived warning), and packageFamilyName.
//
// Parameters:
//   entry    [in] - the rule's entry; JsonObject is ref-counted, so the caller's object is updated
//   identity [in] - the rule's package identity; nothing is added when it is nullopt
//
void
SetJsonPackageIdentity(const JsonObject& entry, const std::optional<RulePackageIdentity>& identity)
{
	if (!identity.has_value())
	{
		return;
	}

	entry.SetNamedValue(
	    L"packageId",
	    identity->packageId.has_value() ? String(*identity->packageId) : JsonValue::CreateNullValue());
	entry.SetNamedValue(
	    L"packageIdSource",
	    String(identity->packageIdSource == PackageIdSource::Rule ? L"rule" : L"derived_from_family_name"));
	if (FAILED(identity->packageIdFailure))
	{
		entry.SetNamedValue(
		    L"packageIdFailures",
		    GetJsonFailedResolutionObject(GetJsonPackageIdDiagnosticObject(
		        identity->packageFamilyName.has_value() ? identity->packageFamilyName.value() : std::wstring{},
		        GetPackageIdOperation(identity->packageIdFailedStep),
		        identity->packageIdFailure)));
	}
	entry.SetNamedValue(
	    L"packageFamilyName",
	    identity->packageFamilyName.has_value() ? String(*identity->packageFamilyName) : JsonValue::CreateNullValue());
}

//
// GetJsonRuleTextDiagnosticObject
//
// Builds the diagnostic for a rule name or description whose string resource could not be resolved.
//
// Parameters:
//   field      [in] - which text: subject.property is "name" or "description"
//   resolution [in] - the failed resolution; its failure gives the code and operation
//
// Returns:
//   A warning diagnostic with the failure's stable code; it has an error only when the resolution recorded one
//   (an invalid reference has none).
//
JsonObject
GetJsonRuleTextDiagnosticObject(RuleTextField field, const RuleTextResolution& resolution)
{
	const PCWSTR property = field == RuleTextField::Name ? L"name" : L"description";
	PCWSTR operation{L"parse_string_resource_reference"};
	PCWSTR message{L"The text is not a valid string resource reference (@<path>,-<id>), so it was not resolved."};
	switch (resolution.failure)
	{
	case RuleTextFailure::PathExpansionFailed:
	{
		operation = L"expand_string_resource_path";
		message = L"The path in the string resource reference could not be expanded.";
		break;
	}
	case RuleTextFailure::DllLoadFailed:
	{
		operation = L"load_string_resource_module";
		message = L"The module named in the string resource reference could not be loaded.";
		break;
	}
	case RuleTextFailure::NotFound:
	{
		operation = L"load_string_resource";
		message = L"The string resource could not be loaded from the module named in the reference.";
		break;
	}
	case RuleTextFailure::InvalidReference:
	case RuleTextFailure::None:
	default:
		break;
	}

	auto diagnostic = GetJsonDiagnosticObject(property, operation, resolution.error, message);
	diagnostic.SetNamedValue(L"severity", String(L"warning"));
	diagnostic.SetNamedValue(L"code", String(GetRuleTextFailureCode(resolution.failure)));
	if (SUCCEEDED(resolution.error))
	{
		diagnostic.Remove(L"error");
	}
	return diagnostic;
}

//
// SetJsonRuleText
//
// Adds a rule's resolved name and description to the rule's JSON entry. The entry's "name" is not changed:
// it stays the text stored in the rule. Added: resolvedName, description, and resolvedDescription (null when
// the text is absent or could not be resolved), and nameResolution or descriptionResolution,
// { "status": "failed", "diagnostic": {...} }, only for a text whose string resource could not be resolved.
//
// Parameters:
//   entry    [in] - the rule's entry; JsonObject is ref-counted, so the caller's object is updated
//   ruleText [in] - the rule's name and description, raw and resolved
//
void
SetJsonRuleText(const JsonObject& entry, const RuleText& ruleText)
{
	const auto setText = [&entry](
	                         RuleTextField field,
	                         const RuleTextResolution& resolution,
	                         PCWSTR rawKey,
	                         PCWSTR resolvedKey,
	                         PCWSTR resolutionKey)
	{
		if (rawKey)
		{
			entry.SetNamedValue(
			    rawKey,
			    resolution.raw.has_value() ? String(resolution.raw.value()) : JsonValue::CreateNullValue());
		}
		entry.SetNamedValue(
		    resolvedKey,
		    resolution.resolved.has_value() ? String(resolution.resolved.value()) : JsonValue::CreateNullValue());
		if (resolution.status == RuleTextStatus::Failed)
		{
			JsonObject result;
			result.SetNamedValue(L"status", String(L"failed"));
			result.SetNamedValue(L"diagnostic", GetJsonRuleTextDiagnosticObject(field, resolution));
			entry.SetNamedValue(resolutionKey, result);
		}
	};
	setText(RuleTextField::Name, ruleText.name, nullptr, L"resolvedName", L"nameResolution");
	setText(
	    RuleTextField::Description,
	    ruleText.description,
	    L"description",
	    L"resolvedDescription",
	    L"descriptionResolution");
}

enum class PolicyValueKind : uint8_t
{
	Boolean,
	Action
};

PCWSTR
State(int32_t code, PolicyValueKind kind)
{
	switch (kind)
	{
	case PolicyValueKind::Action:
	{
		switch (code)
		{
		case 0:
			return L"not_configured";
		case 2:
			return L"allow";
		case 4:
			return L"block";
		default:
			return L"unknown";
		}
	}

	case PolicyValueKind::Boolean:
	{
		switch (code)
		{
		case 0:
			return L"false";
		case 1:
			return L"true";
		case 2:
			return L"not_configured";
		default:
			return L"unknown";
		}
	}
	} // switch

	// should never get here
	WI_ASSERT(false);
	return L"unknown";
}

JsonObject
GetJsonCodedValueObject(const std::optional<int32_t>& code, PolicyValueKind kind)
{
	JsonObject value;
	value.SetNamedValue(L"code", code.has_value() ? JsonValue::CreateNumberValue(*code) : JsonValue::CreateNullValue());
	value.SetNamedValue(L"state", String(code.has_value() ? State(*code, kind) : L"unavailable"));
	return value;
}

bool
IsShieldsCommand(PCWSTR argument, PCWSTR command)
{
	const auto length = wcslen(command);
	if (_wcsnicmp(argument, command, length) != 0)
	{
		return false;
	}
	if (argument[length] == L'\0')
	{
		return true;
	}
	if (argument[length] != L':')
	{
		return false;
	}

	const auto* profile = argument + length + 1;
	return _wcsicmp(profile, L"public") == 0 || _wcsicmp(profile, L"private") == 0 || _wcsicmp(profile, L"domain") == 0;
}

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
JsonObject
GetJsonResultObject(PCWSTR command)
{
	for (const auto& result : g_jsonResults)
	{
		auto object = result.GetObject();
		if (object.GetNamedString(L"command") == command)
		{
			return object;
		}
	}

	JsonObject result;
	result.SetNamedValue(L"command", String(command));
	// FinishProfileJsonReport sets the final status
	result.SetNamedValue(L"status", String(L"partial"));

	JsonObject data;
	// These commands do not report the firewall profiles.
	const std::wstring_view commandName(command);
	if (commandName != L"analyze_inbound_rules" && commandName != L"analyze_app_package_rules" &&
	    commandName != L"list_app_packages" && commandName != L"analyze_wfp")
	{
		data.SetNamedValue(L"firewallProfiles", JsonArray{});
	}
	// list_app_packages and analyze_wfp report no store, and Shields Up has none
	if (commandName != L"list_app_packages" && commandName != L"analyze_wfp" && commandName != L"shields_up_change")
	{
		data.SetNamedValue(L"stores", JsonArray{});
	}
	result.SetNamedValue(L"data", data);

	result.SetNamedValue(L"diagnostics", JsonArray{});
	g_jsonResults.Append(result);
	return result;
}

PCWSTR
StoreJsonName(FW_STORE_TYPE storeType)
{
	switch (storeType)
	{
	case FW_STORE_TYPE_LOCAL:
		return L"local";
	case FW_STORE_TYPE_GPO:
		return L"group_policy";
	case FW_STORE_TYPE_GP_RSOP:
		return L"group_policy_rsop";
	case FW_STORE_TYPE_WSH_STATIC:
		return L"service_hardening_static";
	case FW_STORE_TYPE_WSH_CONFIGURABLE:
		return L"service_hardening_configurable";
	case FW_STORE_TYPE_IF_ISO:
		return L"interface_isolation";
	case FW_STORE_TYPE_IF_ISO_DYNAMIC:
		return L"interface_isolation_dynamic";
	case FW_STORE_TYPE_APP_ISO:
		return L"application_isolation";
	case FW_STORE_TYPE_MDM:
		return L"mdm";
	case FW_STORE_TYPE_TENANT_RESTRICTIONS:
		return L"tenant_restrictions";
	default:
		THROW_HR_MSG(E_UNEXPECTED, "Unknown firewall policy store type.");
	}
}

// the most recent record for the store, or nullptr when there is none
JsonObject
FindJsonStoreObject(PCWSTR command, FW_STORE_TYPE storeType)
{
	const auto stores = GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores");
	const std::wstring_view storeName = StoreJsonName(storeType);
	for (auto index = stores.Size(); index > 0; --index)
	{
		auto store = stores.GetAt(index - 1).GetObject();
		if (store.GetNamedString(L"store") == storeName)
		{
			return store;
		}
	}
	return nullptr;
}

// the most recent record for the store, which WriteFirewallRuleStatusJson writes before any other store analysis
JsonObject
GetJsonStoreObject(PCWSTR command, FW_STORE_TYPE storeType)
{
	auto store = FindJsonStoreObject(command, storeType);
	THROW_HR_IF_MSG(E_UNEXPECTED, !store, "The store record must be written before its analyses.");
	return store;
}

//
// RollUpJsonStoreStatus
//
// Lowers a completed store to partial when a member section is partial or failed, or when a store failure list
// (ruleTextResolutionFailures, propertyFailures) is not empty. It never raises a status, and changes no status
// other than completed.
//
// Parameters:
//   store [in] - the store record; JsonObject is ref-counted, so the caller's object is updated
//
void
RollUpJsonStoreStatus(const JsonObject& store)
{
	if (!store.HasKey(L"status") || store.GetNamedString(L"status") != L"completed")
	{
		return;
	}

	bool lowered = false;
	for (const auto& member : store)
	{
		const auto value = member.Value();
		if (value.ValueType() == JsonValueType::Object)
		{
			const auto section = value.GetObject();
			if (section.HasKey(L"status"))
			{
				const auto status = section.GetNamedString(L"status");
				if (status == L"partial" || status == L"failed")
				{
					lowered = true;
					break;
				}
			}
		}
	}

	const auto nonEmptyList = [&store](PCWSTR key)
	{
		return store.HasKey(key) && store.GetNamedArray(key).Size() != 0;
	};
	if (nonEmptyList(L"ruleTextResolutionFailures") || nonEmptyList(L"propertyFailures"))
	{
		lowered = true;
	}

	if (lowered)
	{
		store.SetNamedValue(L"status", String(L"partial"));
	}
}

//
// SetJsonStoreSection
//
// Attaches a section, or a failure list, to the store record that WriteFirewallRuleStatusJson (or
// WriteInboundProfileAnalysisJson) already wrote, then rolls up the store's status.
//
// Parameters:
//   command   [in] - the JSON command the store record belongs to
//   storeType [in] - the store
//   key       [in] - the section's key, e.g. L"applicationAnalysis"
//   value     [in] - the section
//
void
SetJsonStoreSection(PCWSTR command, FW_STORE_TYPE storeType, PCWSTR key, const IJsonValue& value)
{
	const auto store = GetJsonStoreObject(command, storeType);
	store.SetNamedValue(key, value);
	RollUpJsonStoreStatus(store);
}

//
// SetJsonStoreLoadFailure
//
// Records on a store record that the store's rules were not collected: status not_present, not_collected,
// or failed, and a firewall_store_collection_unavailable diagnostic.
//
// Parameters:
//   store        [in] - the store record, which has a diagnostics array; JsonObject is ref-counted, so the
//                       caller's object is updated
//   policy       [in] - the store, whose load_result is a failure
//   analysisName [in] - what is not available, for the message, e.g. L"status analysis"
//
void
SetJsonStoreLoadFailure(const JsonObject& store, const FirewallPolicyObjects& policy, std::wstring_view analysisName)
{
	store.SetNamedValue(
	    L"status",
	    String(
	        policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? L"not_present"
	        : policy.load_result == E_PENDING                              ? L"not_collected"
	                                                                       : L"failed"));
	auto diagnostic = GetJsonDiagnosticObject(
	    L"rules",
	    L"load_firewall_rules",
	    policy.load_result,
	    std::format(L"Rules were not successfully collected for this store; no {} is available.", analysisName));
	diagnostic.SetNamedValue(L"code", String(L"firewall_store_collection_unavailable"));
	diagnostic.GetNamedObject(L"subject").SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.GetNamedArray(L"diagnostics").Append(diagnostic);
}

//
// IsJsonResultComplete
//
// Decides whether everything a command's result reports finished: no result diagnostic, every
// firewall profile completed (when the result reports them), every store completed, not present, or
// skipped, every reported app-package inventory completed, no store section partial or failed, and
// no error diagnostic on a store. A WFP collection or a Shields Up change must be written and completed.
//
// Parameters:
//   result [in] - one entry of the report's results
//
// Returns:
//   true when the result can be marked completed.
//
bool
IsJsonResultComplete(const JsonObject& result)
{
	if (result.GetNamedArray(L"diagnostics").Size() != 0)
	{
		return false;
	}

	const auto data = result.GetNamedObject(L"data");
	if (data.HasKey(L"firewallProfiles"))
	{
		for (const auto& profile : data.GetNamedArray(L"firewallProfiles"))
		{
			if (profile.GetObject().GetNamedString(L"status") != L"completed")
			{
				return false;
			}
		}
	}

	if (data.HasKey(L"inventory") || data.HasKey(L"appPackageInventory"))
	{
		const auto inventory = data.GetNamedObject(data.HasKey(L"inventory") ? L"inventory" : L"appPackageInventory");
		if (inventory.GetNamedString(L"status") != L"completed")
		{
			return false;
		}
	}

	// the WFP result starts with empty data (StartWfpAnalysisJson); only a written, complete collection completes it
	if (result.GetNamedString(L"command") == L"analyze_wfp")
	{
		return data.HasKey(L"collection") &&
		       data.GetNamedObject(L"collection").GetNamedString(L"status") == L"completed";
	}

	// the profiles alone do not complete a Shields Up result: only a written, completed change does
	if (result.GetNamedString(L"command") == L"shields_up_change")
	{
		return data.HasKey(L"change") && data.GetNamedObject(L"change").GetNamedString(L"status") == L"completed";
	}

	if (!data.HasKey(L"stores"))
	{
		return true;
	}

	for (const auto& value : data.GetNamedArray(L"stores"))
	{
		const auto store = value.GetObject();
		const std::wstring_view status = store.GetNamedString(L"status");
		if (status != L"completed" && status != L"not_present" && status != L"skipped")
		{
			return false;
		}

		for (const auto& member : store)
		{
			if (member.Value().ValueType() != JsonValueType::Object)
			{
				continue;
			}
			const auto section = member.Value().GetObject();
			if (section.HasKey(L"status"))
			{
				const std::wstring_view sectionStatus = section.GetNamedString(L"status");
				if (sectionStatus == L"partial" || sectionStatus == L"failed")
				{
					return false;
				}
			}
		}

		if (store.HasKey(L"diagnostics"))
		{
			for (const auto& diagnostic : store.GetNamedArray(L"diagnostics"))
			{
				if (diagnostic.GetObject().GetNamedString(L"severity") == L"error")
				{
					return false;
				}
			}
		}
	}
	return true;
}

//
// JsonRuleResultCollectedData
//
// Decides whether a rule command's result collected any data. not_present, not_collected, failed and skipped
// stores are not collected data; a completed store with ruleCount 0 is (its rules were read).
//
// Parameters:
//   result [in] - one rule command's entry of the report's results
//
// Returns:
//   true when data.firewallProfiles is not empty, or any store is completed or partial.
//
bool
JsonRuleResultCollectedData(const JsonObject& result)
{
	const auto data = result.GetNamedObject(L"data");
	if (data.HasKey(L"firewallProfiles") && data.GetNamedArray(L"firewallProfiles").Size() != 0)
	{
		return true;
	}
	if (data.HasKey(L"stores"))
	{
		for (const auto& value : data.GetNamedArray(L"stores"))
		{
			const auto store = value.GetObject();
			const std::wstring_view status = store.GetNamedString(L"status");
			if (status == L"completed" || status == L"partial")
			{
				return true;
			}
		}
	}
	return false;
}

// the commands whose result and run statuses follow the collected-data rule
bool
IsJsonRuleCommand(std::wstring_view command) noexcept
{
	return command == L"analyze_rules" || command == L"clean_rules" || command == L"analyze_inbound_rules";
}

JsonObject
GetJsonCleanupCountsObject(const CleanupCounts& counts)
{
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};
	JsonObject object;
	object.SetNamedValue(L"candidateRuleCount", count(counts.candidate));
	object.SetNamedValue(L"attemptedCount", count(counts.attempted));
	object.SetNamedValue(L"succeededCount", count(counts.succeeded));
	object.SetNamedValue(L"failedCount", count(counts.failed));
	object.SetNamedValue(L"declinedCount", count(counts.declined));
	object.SetNamedValue(L"skippedCount", count(counts.skipped));
	return object;
}

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
JsonObject
GetJsonCleanupSummaryObject(PCWSTR command)
{
	auto data = GetJsonResultObject(command).GetNamedObject(L"data");
	if (!data.HasKey(L"cleanupSummary"))
	{
		JsonObject summary;
		summary.SetNamedValue(L"cleanedStoreCount", JsonValue::CreateNumberValue(0));
		summary.SetNamedValue(L"counts", GetJsonCleanupCountsObject({}));
		summary.SetNamedValue(L"skippedStores", JsonArray{});
		data.SetNamedValue(L"cleanupSummary", summary);
	}
	return data.GetNamedObject(L"cleanupSummary");
}

PCWSTR
CleanupReasonName(CleanupReason reason)
{
	switch (reason)
	{
	case CleanupReason::MissingApplication:
		return L"missing_application";
	case CleanupReason::UnresolvedUserOwner:
		return L"unresolved_user_owner";
	case CleanupReason::MissingLocalProfile:
		return L"missing_local_profile";
	case CleanupReason::Duplicate:
		return L"duplicate";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown cleanup reason.");
}

PCWSTR
CleanupDecisionName(CleanupDecision decision)
{
	switch (decision)
	{
	case CleanupDecision::Yes:
		return L"yes";
	case CleanupDecision::No:
		return L"no";
	case CleanupDecision::SkipRemaining:
		return L"skip_remaining";
	case CleanupDecision::DeleteAll:
		return L"delete_all";
	case CleanupDecision::EndOfInput:
		return L"end_of_input";
	case CleanupDecision::NotPrompted:
		return L"not_prompted";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown cleanup decision.");
}

JsonValue
ApprovalSourceValue(ApprovalSource source)
{
	switch (source)
	{
	case ApprovalSource::None:
		return JsonValue::CreateNullValue();
	case ApprovalSource::Prompt:
		return String(L"prompt");
	case ApprovalSource::DeleteAll:
		return String(L"delete_all");
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown approval source.");
}

PCWSTR
DeletionOutcomeName(DeletionOutcome outcome)
{
	switch (outcome)
	{
	case DeletionOutcome::Kept:
		return L"kept";
	case DeletionOutcome::Succeeded:
		return L"succeeded";
	case DeletionOutcome::Failed:
		return L"failed";
	case DeletionOutcome::NotAttempted:
		return L"not_attempted";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown deletion outcome.");
}

std::wstring
PrettifyJson(const IJsonValue& value, size_t depth = 0)
{
	const std::wstring indent(depth * 2, L' ');
	const std::wstring childIndent((depth + 1) * 2, L' ');

	std::wstring text = L"{\n";
	if (value.ValueType() == JsonValueType::Object)
	{
		const auto object = value.GetObject();
		if (object.Size() == 0)
		{
			return L"{}";
		}

		if (object.Size() == 2 && object.HasKey(L"code") && object.HasKey(L"state"))
		{
			return L"{ \"code\": " + std::wstring(object.GetNamedValue(L"code").Stringify()) + L", \"state\": " +
			       std::wstring(object.GetNamedValue(L"state").Stringify()) + L" }";
		}

		// a Shields Up set outcome is written on one line, with its error null or an hresult error object
		if (object.Size() == 3 && object.HasKey(L"status") && object.HasKey(L"operation") && object.HasKey(L"error"))
		{
			const auto error = object.GetNamedValue(L"error");
			std::wstring errorText = L"null";
			if (error.ValueType() == JsonValueType::Object)
			{
				const auto errorObject = error.GetObject();
				errorText = L"{ \"domain\": " + std::wstring(errorObject.GetNamedValue(L"domain").Stringify()) +
				            L", \"code\": " + std::wstring(errorObject.GetNamedValue(L"code").Stringify()) +
				            L", \"hex\": " + std::wstring(errorObject.GetNamedValue(L"hex").Stringify()) + L" }";
			}
			return L"{ \"status\": " + std::wstring(object.GetNamedValue(L"status").Stringify()) +
			       L", \"operation\": " + std::wstring(object.GetNamedValue(L"operation").Stringify()) +
			       L", \"error\": " + errorText + L" }";
		}

		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			text += childIndent + std::wstring(String(key).Stringify()) + L": " + PrettifyJson(member, depth + 1);
			text += ++index < object.Size() ? L",\n" : L"\n";
		};

		const bool isProfile = object.HasKey(L"profile") && object.HasKey(L"policyStore") && object.HasKey(L"enabled");

		// clang-format off
	    constexpr std::wstring_view profileOrder[]{L"profile",
		                                           L"displayName",
		                                           L"policyStore",
		                                           L"enabled",
		                                           L"defaultInboundAction",
		                                           L"defaultOutboundAction",
		                                           L"blockAllInboundTraffic",
		                                           L"allowUserApps",
		                                           L"allowUnicastResponseToMulticast",
		                                           L"allowLocalFirewallRules",
		                                           L"allowInboundRules",
		                                           L"allowUserPorts",
		                                           L"disabledInterfaceAliases",
		                                           L"status",
		                                           L"diagnostics"};

		constexpr std::wstring_view categoryOrder[]{L"category",
		                                            L"count",
		                                            L"rules"};

		constexpr std::wstring_view ruleDetailsOrder[]{L"totalRuleCount",
		                                               L"errorRuleCount",
		                                               L"categories"};

		constexpr std::wstring_view storeOrder[]{L"store",
		                                         L"displayName",
		                                         L"ruleDetails",
		                                         L"applicationAnalysis",
		                                         L"packageAnalysis",
		                                         L"packageReferenceAnalysis",
		                                         L"userOwnerAnalysis",
		                                         L"filterRankings",
		                                         L"duplicateAnalysis",
		                                         L"inboundRuleAnalysis",
		                                         L"cleanup",
		                                         L"ruleTextResolutionFailures",
		                                         L"propertyFailures",
		                                         L"ruleCount",
		                                         L"status",
		                                         L"reason",
		                                         L"diagnostics"};

		constexpr std::wstring_view applicationAnalysisOrder[]{L"status",
		                                                       L"reason",
		                                                       L"applicationRuleCount",
		                                                       L"missingApplicationRuleCount",
		                                                       L"uncheckedApplicationRuleCount",
		                                                       L"perUserVariableRuleCount",
		                                                       L"serviceProfileVariableRuleCount",
		                                                       L"serviceProfileVariableRules",
		                                                       L"uncheckedApplicationRules",
		                                                       L"missingApplicationRules"};

		constexpr std::wstring_view packageAnalysisOrder[]{L"status",
		                                                   L"reason",
		                                                   L"packageIdRuleCount",
		                                                   L"missingPackageIdRuleCount",
		                                                   L"packageFamilyNameRuleCount",
		                                                   L"missingPackageFamilyNameRuleCount",
		                                                   L"missingPackageIdRules",
		                                                   L"missingPackageFamilyNameRules",
		                                                   L"diagnostics"};

		constexpr std::wstring_view appPackageInventoryOrder[]{L"status", L"packageCount", L"packages", L"diagnostics"};

		constexpr std::wstring_view appPackageRecordOrder[]{L"name",
		                                                    L"version",
		                                                    L"architecture",
		                                                    L"resourceId",
		                                                    L"publisher",
		                                                    L"publisherId",
		                                                    L"fullName",
		                                                    L"fullNameSid",
		                                                    L"familyName",
		                                                    L"familyNameSid"};

		constexpr std::wstring_view appPackageVersionOrder[]{L"major", L"minor", L"build", L"revision"};

		constexpr std::wstring_view appPackageReferenceAnalysisOrder[]{L"categories"};

		constexpr std::wstring_view appPackageReferenceCategoryOrder[]{L"category", L"count", L"ruleIds"};

		constexpr std::wstring_view userOwnerAnalysisOrder[]{L"status",
		                                                     L"localUserOwnerRuleCount",
		                                                     L"unresolvedSidRuleCount",
		                                                     L"uncheckedSidRuleCount",
		                                                     L"localProfileCheck",
		                                                     L"missingLocalProfileRulesRecreated",
		                                                     L"missingLocalProfileRuleCount",
		                                                     L"uncheckedSidRules",
		                                                     L"unresolvedSidRules",
		                                                     L"missingLocalProfileRules",
		                                                     L"diagnostics"};

		constexpr std::wstring_view filterRankingsOrder[]{L"status",
		                                                  L"correlationMethod",
		                                                  L"filterScope",
		                                                  L"limit",
		                                                  L"byFilterCount",
		                                                  L"byFilterConditionCount",
		                                                  L"diagnostics"};

		constexpr std::wstring_view rankedRuleNameOrder[]{
		    L"ruleName", L"ruleCount", L"filterCount", L"filterConditionCount", L"ruleIds"};

		constexpr std::wstring_view duplicateAnalysisOrder[]{
		    L"status", L"ignoredFields", L"duplicateSetCount", L"duplicateRuleCount", L"duplicateSets"};

		constexpr std::wstring_view duplicateSetOrder[]{L"ruleCount", L"application", L"rules"};

		constexpr std::wstring_view ruleEntryOrder[]{L"ruleId",
		                                             L"name",
		                                             L"resolvedName",
		                                             L"nameResolution",
		                                             L"description",
		                                             L"resolvedDescription",
		                                             L"descriptionResolution",
		                                             L"application",
		                                             L"packageId",
		                                             L"packageIdSource",
		                                             L"packageIdFailures",
		                                             L"packageFamilyName",
		                                             L"localUserOwnerSid",
		                                             L"domain",
		                                             L"user",
		                                             L"reason",
		                                             L"operation",
		                                             L"status",
		                                             L"statusHex",
		                                             L"outcome",
		                                             L"error"};

		constexpr std::wstring_view inboundRuleAnalysisOrder[]{L"status",
		                                                       L"comparisonPolicy",
		                                                       L"totalRuleCount",
		                                                       L"excludedDeletedRuleCount",
		                                                       L"groups"};

		constexpr std::wstring_view comparisonPolicyOrder[]{L"matchedClassification",
		                                                    L"ignoredFields",
		                                                    L"sameTargetCategory",
		                                                    L"additionallyIgnored"};

		constexpr std::wstring_view additionallyIgnoredOrder[]{L"classification",
		                                                       L"fields"};

		constexpr std::wstring_view inboundGroupOrder[]{L"classification",
		                                                L"ruleCount",
		                                                L"enabledRuleCount",
		                                                L"disabledRuleCount",
		                                                L"allowRuleCount",
		                                                L"allowBypassRuleCount",
		                                                L"applicationRuleCount",
		                                                L"systemRuleCount",
		                                                L"serviceRuleCount",
		                                                L"noApplicationOrServiceRuleCount",
		                                                L"localUserRuleCount",
		                                                L"onlyMatchesIgnoredLocalSubnetCount",
		                                                L"ruleLists"};

		constexpr std::wstring_view inboundRuleListOrder[]{L"target",
		                                                   L"rules"};

		constexpr std::wstring_view inboundRuleEntryOrder[]{L"ruleId",
		                                                    L"name",
		                                                    L"resolvedName",
		                                                    L"nameResolution",
		                                                    L"description",
		                                                    L"resolvedDescription",
		                                                    L"descriptionResolution",
		                                                    L"packageId",
		                                                    L"packageIdSource",
		                                                    L"packageIdFailures",
		                                                    L"packageFamilyName",
		                                                    L"localUserOwnerSid",
		                                                    L"userResolution",
		                                                    L"enabled",
		                                                    L"action",
		                                                    L"targetsLocalUser",
		                                                    L"contents",
		                                                    L"matchedPublicRules"};

		constexpr std::wstring_view publicMatchOrder[]{L"ruleId",
		                                               L"name",
		                                               L"resolvedName",
		                                               L"nameResolution",
		                                               L"description",
		                                               L"resolvedDescription",
		                                               L"descriptionResolution",
		                                               L"enabled",
		                                               L"matchIgnoredLocalSubnet"};

		constexpr std::wstring_view ruleContentsOrder[]{L"description",
		                                                L"localService",
		                                                L"application",
		                                                L"packageFamilyName",
		                                                L"packageId",
		                                                L"user",
		                                                L"localUserAuthorizationList",
		                                                L"localAddressConstraints",
		                                                L"remoteAddressConstraints",
		                                                L"targetAddressConstraints",
		                                                L"protocol",
		                                                L"localPortConstraints",
		                                                L"remotePortConstraints",
		                                                L"localPorts",
		                                                L"remotePorts",
		                                                L"icmpTypeCodeConstraints"};

		constexpr std::wstring_view errorOrder[]{L"domain",
		                                         L"code",
		                                         L"hex"};

		constexpr std::wstring_view dataOrder[]{L"firewallProfiles",
		                                        L"inventory",
		                                        L"appPackageInventory",
		                                        L"stores",
		                                        L"cleanupSummary"};

		constexpr std::wstring_view cleanupOrder[]{L"status",
		                                           L"counts",
		                                           L"actions",
		                                           L"diagnostics"};

		constexpr std::wstring_view cleanupSummaryOrder[]{L"cleanedStoreCount",
		                                                  L"counts",
		                                                  L"skippedStores"};

		constexpr std::wstring_view cleanupCountsOrder[]{L"candidateRuleCount",
		                                                 L"attemptedCount",
		                                                 L"succeededCount",
		                                                 L"failedCount",
		                                                 L"declinedCount",
		                                                 L"skippedCount"};

		constexpr std::wstring_view cleanupActionOrder[]{L"action",
		                                                 L"reason",
		                                                 L"ruleCount",
		                                                 L"ruleId",
		                                                 L"name",
		                                                 L"resolvedName",
		                                                 L"nameResolution",
		                                                 L"description",
		                                                 L"resolvedDescription",
		                                                 L"descriptionResolution",
		                                                 L"application",
		                                                 L"packageId",
		                                                 L"packageIdSource",
		                                                 L"packageIdFailures",
		                                                 L"packageFamilyName",
		                                                 L"localUserOwnerSid",
		                                                 L"decision",
		                                                 L"approvalSource",
		                                                 L"keepChoice",
		                                                 L"keptRule",
		                                                 L"outcome",
		                                                 L"error",
		                                                 L"rules"};

		constexpr std::wstring_view keepChoiceOrder[]{L"choices",
		                                              L"choiceRuleIds",
		                                              L"result",
		                                              L"answer"};

		constexpr std::wstring_view skippedStoreOrder[]{L"store",
		                                                L"reason"};

		constexpr std::wstring_view resolutionFailureOrder[]{L"ruleId",
		                                                     L"field",
		                                                     L"raw",
		                                                     L"diagnostic"};

		constexpr std::wstring_view propertyFailureOrder[]{L"ruleId",
		                                                   L"property",
		                                                   L"raw",
		                                                   L"diagnostic"};

		constexpr std::wstring_view ruleTextResolutionOrder[]{L"status",
		                                                      L"diagnostic"};

		constexpr std::wstring_view wfpDataOrder[]{L"collection",
		                                           L"summary",
		                                           L"callouts",
		                                           L"sublayers",
		                                           L"providers",
		                                           L"filtersWithoutProviderCount"};

		constexpr std::wstring_view wfpSummaryOrder[]{L"calloutCount",
		                                              L"thirdPartyCalloutCount",
		                                              L"sublayerCount",
		                                              L"thirdPartySublayerCount",
		                                              L"providerCount",
		                                              L"thirdPartyProviderCount",
		                                              L"filterCount",
		                                              L"disabledFilterCount",
		                                              L"persistentFilterCount",
		                                              L"enabledCalloutFilterCount",
		                                              L"thirdPartyEnabledCalloutFilterCount",
		                                              L"disabledCalloutFilterCount",
		                                              L"thirdPartyDisabledCalloutFilterCount",
		                                              L"thirdPartyCallouts",
		                                              L"thirdPartySublayers",
		                                              L"thirdPartyProviders",
		                                              L"filters"};

		constexpr std::wstring_view wfpCalloutOrder[]{L"calloutKey",
		                                              L"calloutId",
		                                              L"name",
		                                              L"symbolicName",
		                                              L"driverName",
		                                              L"driverNameResolution",
		                                              L"layerKey",
		                                              L"layerName",
		                                              L"toolClassification",
		                                              L"enabledFilterCount",
		                                              L"disabledFilterCount"};

		constexpr std::wstring_view wfpFilterOrder[]{L"filterId",
		                                             L"filterKey",
		                                             L"name",
		                                             L"layerKey",
		                                             L"layerName",
		                                             L"sublayerKey",
		                                             L"sublayerName",
		                                             L"calloutKey",
		                                             L"enabled"};

		constexpr std::wstring_view wfpSublayerOrder[]{L"sublayerKey",
		                                               L"displayName",
		                                               L"description",
		                                               L"symbolicName",
		                                               L"weight",
		                                               L"toolClassification",
		                                               L"filterCount",
		                                               L"disabledFilterCount",
		                                               L"persistentFilterCount"};

		constexpr std::wstring_view wfpProviderOrder[]{L"providerKey",
		                                               L"displayName",
		                                               L"serviceName",
		                                               L"symbolicName",
		                                               L"toolClassification",
		                                               L"filterCount",
		                                               L"disabledFilterCount",
		                                               L"persistentFilterCount"};

		constexpr std::wstring_view wfpUnresolvedCalloutSubjectOrder[]{L"filterId",
		                                                               L"filterKey",
		                                                               L"filterName",
		                                                               L"calloutKey",
		                                                               L"enabled"};

		constexpr std::wstring_view wfpObjectSubjectOrder[]{L"objectType",
		                                                    L"inventory"};

		constexpr std::wstring_view shieldsUpDataOrder[]{L"firewallProfiles",
		                                                 L"change"};

		constexpr std::wstring_view shieldsUpChangeOrder[]{L"status",
		                                                   L"setting",
		                                                   L"friendlyName",
		                                                   L"requestedState",
		                                                   L"targetProfiles",
		                                                   L"profiles"};

		constexpr std::wstring_view shieldsUpProfileOrder[]{L"profile",
		                                                    L"setOutcome",
		                                                    L"observedState",
		                                                    L"observedStateStatus"};
		// clang-format on
		std::span<const std::wstring_view> fieldOrder;
		if (isProfile)
		{
			fieldOrder = profileOrder;
		}
		// the -analyze-inbound-rules objects come first: they share keys with the orders below
		else if (object.HasKey(L"comparisonPolicy"))
		{
			fieldOrder = inboundRuleAnalysisOrder;
		}
		else if (object.HasKey(L"matchedClassification"))
		{
			fieldOrder = comparisonPolicyOrder;
		}
		else if (object.HasKey(L"classification") && object.HasKey(L"fields"))
		{
			fieldOrder = additionallyIgnoredOrder;
		}
		else if (object.HasKey(L"classification") && object.HasKey(L"ruleCount"))
		{
			fieldOrder = inboundGroupOrder;
		}
		else if (object.HasKey(L"target") && object.HasKey(L"rules"))
		{
			fieldOrder = inboundRuleListOrder;
		}
		else if (object.HasKey(L"ruleId") && object.HasKey(L"targetsLocalUser"))
		{
			fieldOrder = inboundRuleEntryOrder;
		}
		else if (object.HasKey(L"ruleId") && object.HasKey(L"matchIgnoredLocalSubnet"))
		{
			fieldOrder = publicMatchOrder;
		}
		else if (object.HasKey(L"icmpTypeCodeConstraints"))
		{
			fieldOrder = ruleContentsOrder;
		}
		// the -analyze-wfp objects: none of the orders above matches them, and their keys are distinct from the
		// ones below (a filter has layerKey, which the unresolved-callout subject does not)
		else if (object.HasKey(L"summary") && object.HasKey(L"collection"))
		{
			fieldOrder = wfpDataOrder;
		}
		else if (object.HasKey(L"thirdPartyCalloutCount"))
		{
			fieldOrder = wfpSummaryOrder;
		}
		else if (object.HasKey(L"filterId") && object.HasKey(L"filterKey") && object.HasKey(L"layerKey"))
		{
			fieldOrder = wfpFilterOrder;
		}
		else if (object.HasKey(L"filterId") && object.HasKey(L"filterName"))
		{
			fieldOrder = wfpUnresolvedCalloutSubjectOrder;
		}
		else if (object.HasKey(L"calloutKey") && object.HasKey(L"calloutId"))
		{
			fieldOrder = wfpCalloutOrder;
		}
		else if (object.HasKey(L"sublayerKey") && object.HasKey(L"weight"))
		{
			fieldOrder = wfpSublayerOrder;
		}
		else if (object.HasKey(L"providerKey") && object.HasKey(L"serviceName"))
		{
			fieldOrder = wfpProviderOrder;
		}
		else if (object.HasKey(L"objectType"))
		{
			fieldOrder = wfpObjectSubjectOrder;
		}
		// the shields_up_change data, its change, and the change's profile entries; their keys requestedState,
		// setOutcome and change are not in any other object
		else if (object.HasKey(L"firewallProfiles") && object.HasKey(L"change"))
		{
			fieldOrder = shieldsUpDataOrder;
		}
		else if (object.HasKey(L"requestedState"))
		{
			fieldOrder = shieldsUpChangeOrder;
		}
		else if (object.HasKey(L"setOutcome"))
		{
			fieldOrder = shieldsUpProfileOrder;
		}
		else if (object.HasKey(L"firewallProfiles") && object.HasKey(L"stores"))
		{
			fieldOrder = dataOrder;
		}
		else if (object.HasKey(L"inventory") || object.HasKey(L"appPackageInventory"))
		{
			fieldOrder = dataOrder;
		}
		else if (object.HasKey(L"actions") && object.HasKey(L"counts"))
		{
			fieldOrder = cleanupOrder;
		}
		else if (object.HasKey(L"cleanedStoreCount"))
		{
			fieldOrder = cleanupSummaryOrder;
		}
		else if (object.HasKey(L"candidateRuleCount"))
		{
			fieldOrder = cleanupCountsOrder;
		}
		else if (object.HasKey(L"action") && object.HasKey(L"decision"))
		{
			// before the duplicate-set and rule-entry orders, whose keys an action also has
			fieldOrder = cleanupActionOrder;
		}
		else if (object.HasKey(L"choices") && object.HasKey(L"result"))
		{
			fieldOrder = keepChoiceOrder;
		}
		else if (object.Size() == 2 && object.HasKey(L"store") && object.HasKey(L"reason"))
		{
			fieldOrder = skippedStoreOrder;
		}
		else if (object.HasKey(L"category") && object.HasKey(L"count") && !object.HasKey(L"rules"))
		{
			fieldOrder = appPackageReferenceCategoryOrder;
		}
		else if (object.HasKey(L"category") && object.HasKey(L"count"))
		{
			fieldOrder = categoryOrder;
		}
		else if (object.HasKey(L"packageCount") && object.HasKey(L"packages"))
		{
			fieldOrder = appPackageInventoryOrder;
		}
		else if (object.HasKey(L"major") && object.HasKey(L"minor") && object.HasKey(L"revision"))
		{
			fieldOrder = appPackageVersionOrder;
		}
		else if (object.HasKey(L"categories") && object.Size() == 1)
		{
			fieldOrder = appPackageReferenceAnalysisOrder;
		}
		else if (object.HasKey(L"totalRuleCount") && object.HasKey(L"errorRuleCount") && object.HasKey(L"categories"))
		{
			fieldOrder = ruleDetailsOrder;
		}
		else if (object.HasKey(L"name") && object.HasKey(L"fullName") && object.HasKey(L"familyName"))
		{
			fieldOrder = appPackageRecordOrder;
		}
		else if (object.HasKey(L"store") && object.HasKey(L"displayName") && object.HasKey(L"status"))
		{
			fieldOrder = storeOrder;
		}
		else if (object.HasKey(L"applicationRuleCount"))
		{
			fieldOrder = applicationAnalysisOrder;
		}
		else if (object.HasKey(L"correlationMethod"))
		{
			fieldOrder = filterRankingsOrder;
		}
		else if (object.HasKey(L"filterConditionCount"))
		{
			fieldOrder = rankedRuleNameOrder;
		}
		else if (object.HasKey(L"duplicateSetCount"))
		{
			fieldOrder = duplicateAnalysisOrder;
		}
		else if (object.HasKey(L"rules") && object.HasKey(L"ruleCount"))
		{
			fieldOrder = duplicateSetOrder;
		}
		else if (object.HasKey(L"localUserOwnerRuleCount"))
		{
			fieldOrder = userOwnerAnalysisOrder;
		}
		else if (
		    object.HasKey(L"packageIdRuleCount") ||
		    (object.Size() == 2 && object.HasKey(L"status") && object.HasKey(L"diagnostics")))
		{
			// also orders a failed package analysis, which has only status and diagnostics
			fieldOrder = packageAnalysisOrder;
		}
		else if (object.HasKey(L"ruleId") && object.HasKey(L"property") && object.HasKey(L"raw"))
		{
			// before the rule-entry order, whose ruleId a property failure also has
			fieldOrder = propertyFailureOrder;
		}
		else if (object.HasKey(L"ruleId") && object.HasKey(L"field") && object.HasKey(L"raw"))
		{
			// before the rule-entry order, whose ruleId a resolution failure also has
			fieldOrder = resolutionFailureOrder;
		}
		else if (object.Size() == 2 && object.HasKey(L"status") && object.HasKey(L"diagnostic"))
		{
			fieldOrder = ruleTextResolutionOrder;
		}
		else if (object.HasKey(L"ruleId"))
		{
			fieldOrder = ruleEntryOrder;
		}
		else if (object.HasKey(L"domain") && object.HasKey(L"code") && object.HasKey(L"hex"))
		{
			fieldOrder = errorOrder;
		}

		for (const auto key : fieldOrder)
		{
			if (object.HasKey(key))
			{
				append(key, object.GetNamedValue(key));
			}
		}

		for (const auto& entry : object)
		{
			if (std::ranges::find(fieldOrder, std::wstring_view(entry.Key())) == fieldOrder.end())
			{
				append(entry.Key(), entry.Value());
			}
		}

		text += indent + L"}";
	}
	else if (value.ValueType() == JsonValueType::Array)
	{
		const auto array = value.GetArray();
		if (array.Size() == 0)
		{
			return L"[]";
		}

		text = L"[\n";
		for (uint32_t index = 0; index < array.Size(); ++index)
		{
			text += childIndent + PrettifyJson(array.GetAt(index), depth + 1);
			text += index + 1 < array.Size() ? L",\n" : L"\n";
		}

		text += indent + L"]";
	}
	else
	{
		text = std::wstring(value.Stringify());
	}

	return text;
}
} // namespace

bool
ProfileJsonReportEnabled() noexcept
{
	return static_cast<bool>(g_output);
}

void
InitializeProfileJsonReport(PCWSTR path, const std::vector<PCWSTR>& arguments)
{
	bool hasJsonCommand = false;
	bool verbose = false;
	JsonArray commands;
	for (const auto* argument : arguments)
	{
		if (_wcsicmp(argument, L"-verbose") == 0)
		{
			verbose = true;
			continue;
		}

		std::wstring command;
		if (_wcsicmp(argument, L"-analyze-rules") == 0)
		{
			command = L"analyze_rules";
		}
		else if (_wcsicmp(argument, L"-clean-rules") == 0)
		{
			command = L"clean_rules";
		}
		else if (_wcsicmp(argument, L"-analyze-inbound-rules") == 0)
		{
			command = L"analyze_inbound_rules";
		}
		else if (_wcsicmp(argument, L"-list-app-packages") == 0)
		{
			command = L"list_app_packages";
		}
		else if (_wcsicmp(argument, L"-analyze-app-package-rules") == 0)
		{
			command = L"analyze_app_package_rules";
		}
		else if (_wcsicmp(argument, L"-analyze-wfp") == 0)
		{
			command = L"analyze_wfp";
		}
		else if (
		    IsShieldsCommand(argument, L"-enable-shields-up") || IsShieldsCommand(argument, L"-disable-shields-up"))
		{
			command = L"shields_up_change";
		}
		else
		{
			THROW_HR_MSG(
			    E_INVALIDARG,
			    "-json supports -analyze-rules, -clean-rules, -analyze-inbound-rules, -analyze-wfp, either app-package "
			    "command, and Shields Up commands (plus -verbose).");
		}

		hasJsonCommand = true;
		commands.Append(String(command));
	}

	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    !hasJsonCommand,
	    "-json requires a supported report command.");

	const auto hasPackageCommand = std::ranges::any_of(
	    commands,
	    [](const IJsonValue& command)
	    {
		    return command.GetString() == L"list_app_packages" || command.GetString() == L"analyze_app_package_rules";
	    });
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    hasPackageCommand && commands.Size() != 1,
	    "App-package JSON commands cannot be combined with another report command.");

	const auto hasWfpCommand = std::ranges::any_of(
	    commands,
	    [](const IJsonValue& command)
	    {
		    return command.GetString() == L"analyze_wfp";
	    });
	THROW_HR_IF_MSG(
	    E_INVALIDARG,
	    hasWfpCommand && commands.Size() != 1,
	    "-analyze-wfp JSON cannot be combined with another report command.");

	// the report is built in locals and published only when complete, so a failure leaves no report open
	wil::unique_hfile output{
	    CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
	THROW_LAST_ERROR_IF_MSG(!output, "Could not open JSON output file: %ls", path);

	JsonObject report;
	report.SetNamedValue(L"schemaVersion", String(L"1.0"));
	report.SetNamedValue(L"tool", String(L"FwDiagnose"));

	GUID id{};
	THROW_IF_FAILED(CoCreateGuid(&id));
	wchar_t idString[39]{};
	THROW_HR_IF(E_UNEXPECTED, StringFromGUID2(id, idString, ARRAYSIZE(idString)) == 0);

	JsonObject run;
	run.SetNamedValue(L"id", String(idString));
	run.SetNamedValue(L"startedAt", String(Timestamp()));
	run.SetNamedValue(L"requestedCommands", commands);
	run.SetNamedValue(L"verbose", JsonValue::CreateBooleanValue(verbose));

	JsonArray results;
	report.SetNamedValue(L"run", run);
	report.SetNamedValue(L"results", results);
	report.SetNamedValue(L"diagnostics", JsonArray{});

	g_jsonResults = std::move(results);
	g_jsonReport = std::move(report);
	g_output = std::move(output);
}

void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	// the report is closed whether or not it could be written
	const auto closeReport = wil::scope_exit(
	    []() noexcept
	    {
		    CloseProfileJsonReport();
	    });

	// a non-rule result RecordProfileJsonFailure marked failed stays failed; a rule result is failed only when it
	// collected nothing
	const bool noReportDiagnostics = g_jsonReport.GetNamedArray(L"diagnostics").Size() == 0;
	bool allCompleted = noReportDiagnostics;
	bool anyCollected = false;
	bool allRuleCommands = g_jsonResults.Size() != 0;
	for (const auto& value : g_jsonResults)
	{
		auto result = value.GetObject();
		if (IsJsonRuleCommand(result.GetNamedString(L"command")))
		{
			result.SetNamedValue(
			    L"status",
			    String(
			        !JsonRuleResultCollectedData(result)                                             ? L"failed"
			        : result.GetNamedString(L"status") == L"failed" || !IsJsonResultComplete(result) ? L"partial"
			                                                                                         : L"completed"));
		}
		else
		{
			allRuleCommands = false;
			if (result.GetNamedString(L"status") != L"failed")
			{
				result.SetNamedValue(L"status", String(IsJsonResultComplete(result) ? L"completed" : L"partial"));
			}
		}
		const std::wstring_view status = result.GetNamedString(L"status");
		allCompleted = allCompleted && status == L"completed";
		anyCollected = anyCollected || status == L"completed" || status == L"partial";
	}

	PCWSTR runStatus{};
	if (allRuleCommands)
	{
		runStatus = outcome != ReportRunOutcome::StoppedEarly && exitCode == 0 && allCompleted ? L"completed"
		            : anyCollected                                                             ? L"partial"
		                                                                                       : L"failed";
	}
	else
	{
		runStatus = outcome == ReportRunOutcome::StoppedEarly ? L"failed"
		            : exitCode == 0 && allCompleted           ? L"completed"
		                                                      : L"partial";
	}

	auto run = g_jsonReport.GetNamedObject(L"run");
	run.SetNamedValue(L"finishedAt", String(Timestamp()));
	run.SetNamedValue(L"exitCode", JsonValue::CreateNumberValue(exitCode));
	run.SetNamedValue(L"status", String(runStatus));

	const auto bytes = winrt::to_string(PrettifyJson(g_jsonReport) + L"\n");
	size_t offset = 0;
	while (offset < bytes.size())
	{
		const auto length = static_cast<DWORD>(std::min(bytes.size() - offset, static_cast<size_t>(MAXDWORD)));
		DWORD written{};
		THROW_LAST_ERROR_IF_MSG(
		    !WriteFile(g_output.get(), bytes.data() + offset, length, &written, nullptr),
		    "Failed to write JSON output.");
		THROW_HR_IF_MSG(E_UNEXPECTED, written == 0, "JSON output write made no progress.");
		offset += written;
	}

	THROW_LAST_ERROR_IF_MSG(!FlushFileBuffers(g_output.get()), "Failed to flush JSON output.");
}

//
// CloseProfileJsonReport
//
// Releases the JSON report and its output file without writing the report. FinishProfileJsonReport calls this
// after writing; wmain also calls it on every exit path so the WinRT objects are released before COM is
// uninitialized. Does nothing when no report is open.
//
void
CloseProfileJsonReport() noexcept
{
	g_jsonResults = nullptr;
	g_jsonReport = nullptr;
	g_output.reset();
}

void
WriteFirewallProfileJson(const FirewallProfileData& profile, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto& name = profile.name;
	std::wstring canonical = name.value_or(L"");
	if (_wcsicmp(canonical.c_str(), L"Public") == 0)
	{
		canonical = L"public";
	}
	else if (_wcsicmp(canonical.c_str(), L"Private") == 0)
	{
		canonical = L"private";
	}
	else if (_wcsicmp(canonical.c_str(), L"Domain") == 0)
	{
		canonical = L"domain";
	}

	JsonObject output;
	output.SetNamedValue(L"profile", name.has_value() ? String(canonical) : JsonValue::CreateNullValue());
	output.SetNamedValue(L"displayName", name.has_value() ? String(*name) : JsonValue::CreateNullValue());
	output.SetNamedValue(L"policyStore", String(L"ActiveStore"));

	output.SetNamedValue(L"enabled", GetJsonCodedValueObject(profile.enabled, PolicyValueKind::Boolean));
	output.SetNamedValue(
	    L"defaultInboundAction",
	    GetJsonCodedValueObject(profile.defaultInboundAction, PolicyValueKind::Action));
	output.SetNamedValue(
	    L"defaultOutboundAction",
	    GetJsonCodedValueObject(profile.defaultOutboundAction, PolicyValueKind::Action));
	output.SetNamedValue(
	    L"allowInboundRules",
	    GetJsonCodedValueObject(profile.allowInboundRules, PolicyValueKind::Boolean));
	output.SetNamedValue(
	    L"allowLocalFirewallRules",
	    GetJsonCodedValueObject(profile.allowLocalFirewallRules, PolicyValueKind::Boolean));
	output.SetNamedValue(L"allowUserApps", GetJsonCodedValueObject(profile.allowUserApps, PolicyValueKind::Boolean));
	output.SetNamedValue(L"allowUserPorts", GetJsonCodedValueObject(profile.allowUserPorts, PolicyValueKind::Boolean));
	output.SetNamedValue(
	    L"allowUnicastResponseToMulticast",
	    GetJsonCodedValueObject(profile.allowUnicastResponseToMulticast, PolicyValueKind::Boolean));

	const auto& aliases = profile.disabledInterfaceAliases;
	JsonArray aliasArray;
	if (aliases.has_value())
	{
		for (const auto& alias : *aliases)
		{
			aliasArray.Append(String(alias));
		}
	}
	output.SetNamedValue(
	    L"disabledInterfaceAliases",
	    aliases.has_value() ? IJsonValue(aliasArray) : IJsonValue(JsonValue::CreateNullValue()));

	const auto& shields_up = profile.blockAllInboundTraffic;
	JsonObject shieldsValue;
	shieldsValue.SetNamedValue(L"friendlyName", String(L"Shields-Up"));
	shieldsValue.SetNamedValue(
	    L"value",
	    shields_up.has_value() ? JsonValue::CreateBooleanValue(*shields_up) : JsonValue::CreateNullValue());
	output.SetNamedValue(L"blockAllInboundTraffic", shieldsValue);

	JsonArray diagnostics;
	for (const auto& recorded : profile.diagnostics)
	{
		auto diagnostic = GetJsonDiagnosticObject(
		    recorded.property.c_str(),
		    recorded.operation.c_str(),
		    recorded.error,
		    recorded.message);

		if (recorded.unknownValue.has_value())
		{
			diagnostic.SetNamedValue(L"severity", String(L"warning"));
			diagnostic.SetNamedValue(L"code", String(L"unknown_policy_value"));
			diagnostic.Remove(L"error");
			diagnostic.GetNamedObject(L"subject")
			    .SetNamedValue(L"value", JsonValue::CreateNumberValue(*recorded.unknownValue));
		}

		if (!recorded.sourceProperty.empty())
		{
			diagnostic.GetNamedObject(L"subject").SetNamedValue(L"sourceProperty", String(recorded.sourceProperty));
		}

		diagnostic.GetNamedObject(L"subject")
		    .SetNamedValue(L"profile", name.has_value() ? String(canonical) : JsonValue::CreateNullValue());

		diagnostics.Append(diagnostic);
	}

	output.SetNamedValue(L"diagnostics", diagnostics);
	output.SetNamedValue(L"status", String(diagnostics.Size() == 0 ? L"completed" : L"partial"));

	// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
	JsonObject result = GetJsonResultObject(command);
	result.GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").Append(output);
}

void
RecordProfileJsonFailure(PCWSTR command, HRESULT error, PCSTR message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto diagnostic =
	    GetJsonDiagnosticObject(L"firewallProfiles", L"collect_firewall_profiles", error, winrt::to_hstring(message));
	diagnostic.SetNamedValue(L"code", String(L"firewall_profile_collection_failed"));

	if (command)
	{
		// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
		JsonObject result = GetJsonResultObject(command);
		result.SetNamedValue(L"status", String(L"failed"));
		result.GetNamedArray(L"diagnostics").Append(diagnostic);
	}
	else
	{
		g_jsonReport.GetNamedArray(L"diagnostics").Append(diagnostic);
	}
}

void
WriteFirewallRuleStatusJson(
    const FirewallPolicyObjects& policy,
    size_t noErrorCount,
    const RuleStatusCategories& categories,
    PCWSTR command,
    RuleStatusAnalysis analysisMode)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	PCWSTR storeName = StoreJsonName(policy.store_type);

	JsonObject store;
	store.SetNamedValue(L"store", String(storeName));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));

	// diagnostics is written only where it can be filled: a store whose rules were not loaded, and an analyzed
	// store, which an interruption can add a diagnostic to (WriteStoreInterruptedJson adds the key to the others)
	if (policy.store_type == FW_STORE_TYPE_GP_RSOP && policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		store.SetNamedValue(L"status", String(L"not_present"));
	}
	else if (FAILED(policy.load_result))
	{
		store.SetNamedValue(L"diagnostics", JsonArray{});
		SetJsonStoreLoadFailure(store, policy, L"status analysis");
	}
	else if (analysisMode == RuleStatusAnalysis::NotPerformed && !policy.normalizedRules.empty())
	{
		store.SetNamedValue(L"status", String(L"skipped"));
		store.SetNamedValue(L"reason", String(L"store_cannot_be_modified_locally"));
	}
	else
	{
		store.SetNamedValue(L"status", String(L"completed"));
		if (analysisMode == RuleStatusAnalysis::NotPerformed)
		{
			store.SetNamedValue(L"ruleCount", JsonValue::CreateNumberValue(0));
		}
		else
		{
			store.SetNamedValue(L"diagnostics", JsonArray{});
			JsonObject analysis;
			const auto errorRuleCount = policy.normalizedRules.size() - noErrorCount;
			analysis.SetNamedValue(
			    L"totalRuleCount",
			    JsonValue::CreateNumberValue(static_cast<double>(policy.normalizedRules.size())));
			analysis.SetNamedValue(
			    L"errorRuleCount",
			    JsonValue::CreateNumberValue(static_cast<double>(errorRuleCount)));

			const auto verbose = g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose");

			JsonArray outputCategories;
			for (const auto* entry :
			     {&categories.partiallyIgnored,
			      &categories.ignored,
			      &categories.parsingError,
			      &categories.semanticError,
			      &categories.runtimeError,
			      &categories.unknown})
			{
				const auto& rules = entry->rules;
				if (rules.empty())
				{
					continue;
				}

				JsonObject category;
				category.SetNamedValue(L"category", String(entry->name));
				category.SetNamedValue(L"count", JsonValue::CreateNumberValue(static_cast<double>(rules.size())));
				if (verbose)
				{
					JsonArray details;
					for (const auto* rule : rules)
					{
						JsonObject detail;
						detail.SetNamedValue(
						    L"ruleId",
						    rule->fw_rule->wszRuleId ? String(rule->fw_rule->wszRuleId) : JsonValue::CreateNullValue());
						detail.SetNamedValue(
						    L"name",
						    rule->fw_rule->wszName ? String(rule->fw_rule->wszName) : JsonValue::CreateNullValue());
						JsonObject status;
						status.SetNamedValue(L"code", JsonValue::CreateNumberValue(rule->fw_rule->Status));
						status.SetNamedValue(L"state", String(entry->name));
						detail.SetNamedValue(L"status", status);
						detail.SetNamedValue(
						    L"statusHex",
						    String(std::format(L"0x{:08X}", static_cast<uint32_t>(rule->fw_rule->Status))));
						SetJsonPackageIdentity(detail, rule->package_identity);
						SetJsonRuleText(detail, rule->rule_text);
						details.Append(detail);
					}

					category.SetNamedValue(L"rules", details);
				}

				outputCategories.Append(category);
			}

			analysis.SetNamedValue(L"categories", outputCategories);
			store.SetNamedValue(L"ruleDetails", analysis);
		}
	}
	GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
}

void
WriteApplicationAnalysisJson(const FirewallPolicyObjects& policy, const ApplicationAnalysis& analysis, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto nullableString = [](PCWSTR value)
	{
		return value ? String(value) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};
	const auto ruleEntries = [&](const std::vector<ApplicationRuleFinding>& findings)
	{
		JsonArray entries;
		for (const auto& finding : findings)
		{
			JsonObject entry;
			entry.SetNamedValue(L"ruleId", nullableString(finding.ruleId));
			entry.SetNamedValue(L"name", nullableString(finding.name));
			entry.SetNamedValue(L"application", nullableString(finding.application));
			switch (finding.reason)
			{
			case ApplicationFindingReason::PerUserEnvironmentVariable:
			{
				entry.SetNamedValue(L"reason", String(L"per_user_environment_variable"));
				break;
			}
			case ApplicationFindingReason::FileLookupFailed:
			{
				entry.SetNamedValue(L"reason", String(L"file_lookup_failed"));
				entry.SetNamedValue(L"operation", String(L"FindFirstFileExW"));
				entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
				break;
			}
			case ApplicationFindingReason::EnvironmentExpansionFailed:
			{
				entry.SetNamedValue(L"reason", String(L"environment_expansion_failed"));
				entry.SetNamedValue(L"operation", String(L"ExpandEnvironmentStringsW"));
				entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
				break;
			}
			case ApplicationFindingReason::ServiceProfileEnvironmentVariable:
			{
				// the list name already states why these rules are reported
				break;
			}
			}
			SetJsonPackageIdentity(entry, finding.packageIdentity);
			SetJsonRuleText(entry, finding.ruleText);
			entries.Append(entry);
		}
		return entries;
	};

	JsonObject section;
	if (analysis.fileCheck == ApplicationFileCheck::SkippedWow64Redirection)
	{
		section.SetNamedValue(L"status", String(L"skipped"));
		section.SetNamedValue(L"reason", String(L"wow64_redirection"));
	}
	else
	{
		// a rule whose file could not be checked leaves part of the analysis undone, and an entry whose
		// derivation failed reports a property that is not known
		const auto anyDerivationFailure = [](const std::vector<ApplicationRuleFinding>& findings)
		{
			return std::ranges::any_of(
			    findings,
			    [](const ApplicationRuleFinding& finding)
			    {
				    return EntryHasDerivationFailure(finding.packageIdentity, finding.ruleText);
			    });
		};
		const bool partial = !analysis.uncheckedApplicationRules.empty() ||
		                     anyDerivationFailure(analysis.serviceProfileVariableRules) ||
		                     anyDerivationFailure(analysis.uncheckedApplicationRules) ||
		                     anyDerivationFailure(analysis.missingApplicationRules);
		section.SetNamedValue(L"status", String(partial ? L"partial" : L"completed"));
	}

	section.SetNamedValue(L"applicationRuleCount", count(analysis.applicationRuleCount));
	section.SetNamedValue(L"missingApplicationRuleCount", count(analysis.missingApplicationRules.size()));
	section.SetNamedValue(L"uncheckedApplicationRuleCount", count(analysis.uncheckedApplicationRules.size()));
	section.SetNamedValue(L"perUserVariableRuleCount", count(analysis.perUserVariableRuleCount));
	section.SetNamedValue(L"serviceProfileVariableRuleCount", count(analysis.serviceProfileVariableRules.size()));
	section.SetNamedValue(L"serviceProfileVariableRules", ruleEntries(analysis.serviceProfileVariableRules));
	section.SetNamedValue(L"uncheckedApplicationRules", ruleEntries(analysis.uncheckedApplicationRules));
	if (g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose"))
	{
		section.SetNamedValue(L"missingApplicationRules", ruleEntries(analysis.missingApplicationRules));
	}

	SetJsonStoreSection(command, policy.store_type, L"applicationAnalysis", section);
}

void
WritePackageAnalysisJson(const FirewallPolicyObjects& policy, const PackageAnalysis& analysis, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject section;
	if (FAILED(analysis.packagesLoadResult))
	{
		section.SetNamedValue(L"status", String(L"failed"));
		auto diagnostic = GetJsonDiagnosticObject(
		    L"installedPackages",
		    L"load_app_packages",
		    analysis.packagesLoadResult,
		    L"Installed app packages could not be loaded, so no rule's package references were checked.");
		diagnostic.SetNamedValue(L"code", String(L"app_packages_not_loaded"));
		JsonArray diagnostics;
		diagnostics.Append(diagnostic);
		section.SetNamedValue(L"diagnostics", diagnostics);
		SetJsonStoreSection(command, policy.store_type, L"packageAnalysis", section);
		return;
	}

	const auto nullableString = [](PCWSTR value)
	{
		return value ? String(value) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};
	const auto ruleEntries = [&](PackageReference reference, PCWSTR packageKey)
	{
		JsonArray entries;
		for (const auto& finding : analysis.missingPackageRules)
		{
			if (finding.reference == reference)
			{
				JsonObject entry;
				entry.SetNamedValue(L"ruleId", nullableString(finding.ruleId));
				entry.SetNamedValue(L"name", nullableString(finding.name));
				entry.SetNamedValue(packageKey, nullableString(finding.package));
				SetJsonPackageIdentity(entry, finding.packageIdentity);
				SetJsonRuleText(entry, finding.ruleText);
				entries.Append(entry);
			}
		}
		return entries;
	};

	// a package whose SID could not be derived from its family name cannot be matched to the rules that name
	// it by package ID; a full-name failure is informational, because rules use the family-name SID
	const bool familyNameFailed = std::ranges::any_of(
	    analysis.sidFailures,
	    [](const AppContainerSidFailure& failure)
	    {
		    return failure.kind == PackageNameKind::FamilyName;
	    });
	// an entry whose derivation failed reports a property that is not known
	const bool entryFailed = std::ranges::any_of(
	    analysis.missingPackageRules,
	    [](const PackageRuleFinding& finding)
	    {
		    return EntryHasDerivationFailure(finding.packageIdentity, finding.ruleText);
	    });
	section.SetNamedValue(
	    L"status",
	    String(familyNameFailed || analysis.packageIdFailed || entryFailed ? L"partial" : L"completed"));
	section.SetNamedValue(L"packageIdRuleCount", count(analysis.packageIdRuleCount));
	section.SetNamedValue(L"missingPackageIdRuleCount", count(analysis.MissingCount(PackageReference::PackageId)));
	section.SetNamedValue(L"packageFamilyNameRuleCount", count(analysis.packageFamilyNameRuleCount));
	section.SetNamedValue(
	    L"missingPackageFamilyNameRuleCount",
	    count(analysis.MissingCount(PackageReference::PackageFamilyName)));
	if (g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose"))
	{
		section.SetNamedValue(L"missingPackageIdRules", ruleEntries(PackageReference::PackageId, L"packageId"));
		section.SetNamedValue(
		    L"missingPackageFamilyNameRules",
		    ruleEntries(PackageReference::PackageFamilyName, L"packageFamilyName"));
	}
	if (!analysis.sidFailures.empty())
	{
		JsonArray diagnostics;
		for (const auto& failure : analysis.sidFailures)
		{
			const bool familyName = failure.kind == PackageNameKind::FamilyName;
			auto diagnostic = GetJsonDiagnosticObject(
			    L"installedPackages",
			    failure.step == AppContainerSidStep::ConvertSidToString ? L"ConvertSidToStringSidW"
			                                                            : L"derive_app_container_sid",
			    failure.error,
			    familyName
			        ? L"The app-container SID could not be derived from this installed package's family name, so "
			          L"rules naming it by package ID are reported as referencing a missing package."
			        : L"The app-container SID could not be derived from this installed package's full name. Rules "
			          L"use the family-name SID, so this does not affect the analysis.");
			diagnostic.SetNamedValue(L"code", String(L"app_container_sid_not_derived"));
			if (!familyName)
			{
				diagnostic.SetNamedValue(L"severity", String(L"info"));
			}
			diagnostic.GetNamedObject(L"subject")
			    .SetNamedValue(familyName ? L"packageFamilyName" : L"packageFullName", String(failure.packageName));
			diagnostics.Append(diagnostic);
		}
		section.SetNamedValue(L"diagnostics", diagnostics);
	}

	SetJsonStoreSection(command, policy.store_type, L"packageAnalysis", section);
}

//
// WriteAppPackageInventoryJson
//
// Adds a plain app-package inventory snapshot to the selected command result.
//
// Parameters:
//   inventory  [in] - the package inventory and its collection/SID diagnostics
//   command    [in] - the JSON command result to update
//   inventoryKey [in] - the data property that owns the inventory object
//
void
WriteAppPackageInventoryJson(
    const AppPackageInventoryResult& inventory,
    PCWSTR command,
    PCWSTR inventoryKey)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject inventoryObject;
	inventoryObject.SetNamedValue(L"status", String(GetAppPackageInventoryStatusName(inventory.status)));
	inventoryObject.SetNamedValue(
	    L"packageCount",
	    JsonValue::CreateNumberValue(static_cast<double>(inventory.packages.size())));

	const auto packagesInDisplayOrder = GetAppPackageRecordsInDisplayOrder(inventory.packages);
	JsonArray packages;
	for (const auto& package : packagesInDisplayOrder)
	{
		JsonObject version;
		version.SetNamedValue(L"major", JsonValue::CreateNumberValue(package.version.major));
		version.SetNamedValue(L"minor", JsonValue::CreateNumberValue(package.version.minor));
		version.SetNamedValue(L"build", JsonValue::CreateNumberValue(package.version.build));
		version.SetNamedValue(L"revision", JsonValue::CreateNumberValue(package.version.revision));

		JsonObject entry;
		entry.SetNamedValue(L"name", String(package.name));
		entry.SetNamedValue(L"version", version);
		entry.SetNamedValue(L"architecture", String(package.architecture));
		entry.SetNamedValue(L"resourceId", String(package.resourceId));
		entry.SetNamedValue(L"publisher", String(package.publisher));
		entry.SetNamedValue(L"publisherId", String(package.publisherId));
		entry.SetNamedValue(L"fullName", String(package.fullName));
		entry.SetNamedValue(
		    L"fullNameSid",
		    package.fullNameSid.has_value() ? String(*package.fullNameSid) : JsonValue::CreateNullValue());
		entry.SetNamedValue(L"familyName", String(package.familyName));
		entry.SetNamedValue(
		    L"familyNameSid",
		    package.familyNameSid.has_value() ? String(*package.familyNameSid) : JsonValue::CreateNullValue());
		packages.Append(entry);
	}
	inventoryObject.SetNamedValue(L"packages", packages);

	JsonArray diagnostics;
	for (const auto& entry : inventory.diagnostics)
	{
		auto diagnostic =
		    GetJsonDiagnosticObject(L"installedPackages", entry.operation.c_str(), entry.error, entry.message);
		diagnostic.SetNamedValue(L"code", String(entry.code));
		diagnostic.SetNamedValue(
		    L"severity",
		    String(entry.severity == AppPackageInventoryDiagnosticSeverity::Info ? L"info" : L"error"));
		if (entry.subjectProperty != L"installedPackages" && !entry.packageName.empty())
		{
			diagnostic.GetNamedObject(L"subject")
			    .SetNamedValue(entry.subjectProperty.c_str(), String(entry.packageName));
		}
		diagnostics.Append(diagnostic);
	}
	inventoryObject.SetNamedValue(L"diagnostics", diagnostics);

	auto result = GetJsonResultObject(command);
	result.GetNamedObject(L"data").SetNamedValue(inventoryKey, inventoryObject);
	if (std::wstring_view(command) == L"list_app_packages" &&
	    inventory.status == AppPackageInventoryStatus::Failed)
	{
		result.SetNamedValue(L"status", String(L"failed"));
	}
}

//
// WriteAppPackageReferenceStoreJson
//
// Adds one package-reference result or collection status for a firewall policy store.
//
// Parameters:
//   policy   [in] - the policy store and its load status
//   analysis [in] - the classification result, or nullptr when rule collection failed
//   command  [in] - the JSON command result to update
//
void
WriteAppPackageReferenceStoreJson(
    const FirewallPolicyObjects& policy,
    const AppPackageReferenceAnalysisResult* analysis,
    PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject store;
	store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
	store.SetNamedValue(L"diagnostics", JsonArray{});

	if (policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		store.SetNamedValue(L"status", String(L"not_present"));
	}
	else if (FAILED(policy.load_result))
	{
		SetJsonStoreLoadFailure(store, policy, L"app-package reference analysis");
	}
	else
	{
		THROW_HR_IF_MSG(E_UNEXPECTED, analysis == nullptr, "A loaded store needs a package-reference result.");
		store.SetNamedValue(L"status", String(L"completed"));

		const auto verbose = g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose");
		JsonArray categories;
		for (const auto* category :
		     {&analysis->packageFamilyName, &analysis->packageIdWithoutFamilyName, &analysis->packageLikeName})
		{
			JsonObject outputCategory;
			outputCategory.SetNamedValue(L"category", String(GetAppPackageReferenceCategoryName(category->category)));
			outputCategory.SetNamedValue(
			    L"count",
			    JsonValue::CreateNumberValue(static_cast<double>(category->rules.size())));
			if (verbose)
			{
				JsonArray ruleIds;
				for (const auto& rule : category->rules)
				{
					ruleIds.Append(rule.ruleId.has_value() ? String(*rule.ruleId) : JsonValue::CreateNullValue());
				}
				outputCategory.SetNamedValue(L"ruleIds", ruleIds);
			}
			categories.Append(outputCategory);
		}

		JsonObject referenceAnalysis;
		referenceAnalysis.SetNamedValue(L"categories", categories);
		store.SetNamedValue(L"packageReferenceAnalysis", referenceAnalysis);
	}

	GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
}

void
WriteUserOwnerAnalysisJson(const FirewallPolicyObjects& policy, const UserOwnerAnalysis& analysis, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto nullableString = [](PCWSTR value)
	{
		return value ? String(value) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};

	JsonObject section;
	// a failed local-profile check or an owner lookup that failed operationally leaves part of the analysis undone,
	// and an entry whose derivation failed reports a property that is not known
	const auto anyDerivationFailure = [](const auto& findings)
	{
		return std::ranges::any_of(
		    findings,
		    [](const auto& finding)
		    {
			    return EntryHasDerivationFailure(finding.packageIdentity, finding.ruleText);
		    });
	};
	const bool partial = analysis.localProfileCheck == LocalProfileCheck::Failed ||
	                     !analysis.uncheckedSidRules.empty() || anyDerivationFailure(analysis.uncheckedSidRules) ||
	                     anyDerivationFailure(analysis.unresolvedSidRules) ||
	                     anyDerivationFailure(analysis.missingLocalProfileRules);
	section.SetNamedValue(L"status", String(partial ? L"partial" : L"completed"));
	section.SetNamedValue(L"localUserOwnerRuleCount", count(analysis.localUserOwnerRuleCount));
	section.SetNamedValue(L"unresolvedSidRuleCount", count(analysis.unresolvedSidRules.size()));
	section.SetNamedValue(L"uncheckedSidRuleCount", count(analysis.uncheckedSidRules.size()));
	switch (analysis.localProfileCheck)
	{
	case LocalProfileCheck::NotApplicable:
	{
		section.SetNamedValue(L"localProfileCheck", String(L"not_applicable"));
		// only the isolation stores are checked: Windows re-creates their rules for profiles that come back
		section.SetNamedValue(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(false));
		break;
	}
	case LocalProfileCheck::Completed:
	{
		section.SetNamedValue(L"localProfileCheck", String(L"completed"));
		section.SetNamedValue(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(true));
		section.SetNamedValue(L"missingLocalProfileRuleCount", count(analysis.missingLocalProfileRules.size()));
		if (!analysis.localProfileNameFailures.empty())
		{
			// in registry enumeration order
			JsonArray diagnostics;
			for (const auto& failure : analysis.localProfileNameFailures)
			{
				auto diagnostic = GetJsonDiagnosticObject(
				    L"localProfiles",
				    GetUserOwnerLookupApiName(failure.step),
				    failure.error,
				    L"The local profile's ProfileList key did not resolve to an account name; a rule owner whose account "
				    L"name resolved and that matches localProfileSid is not reported as missing a local profile.");
				diagnostic.SetNamedValue(L"severity", String(L"info"));
				diagnostic.SetNamedValue(L"code", String(L"local_profile_name_not_resolved"));
				diagnostic.GetNamedObject(L"subject").SetNamedValue(L"localProfileSid", String(failure.sid));
				diagnostics.Append(diagnostic);
			}
			section.SetNamedValue(L"diagnostics", diagnostics);
		}
		break;
	}
	case LocalProfileCheck::Failed:
	{
		section.SetNamedValue(L"localProfileCheck", String(L"failed"));
		section.SetNamedValue(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(true));
		auto diagnostic = GetJsonDiagnosticObject(
		    L"localProfiles",
		    L"read_profile_list",
		    analysis.localProfilesReadResult,
		    L"The local profile list could not be read from the registry, so no rule owner was checked for a local "
		    L"profile.");
		diagnostic.SetNamedValue(L"code", String(L"local_profiles_not_read"));
		JsonArray diagnostics;
		diagnostics.Append(diagnostic);
		section.SetNamedValue(L"diagnostics", diagnostics);
		break;
	}
	}

	// written in summary output too: these rules were not checked and are never deleted
	JsonArray unchecked;
	for (const auto& finding : analysis.uncheckedSidRules)
	{
		JsonObject entry;
		entry.SetNamedValue(L"ruleId", nullableString(finding.ruleId));
		entry.SetNamedValue(L"name", nullableString(finding.name));
		entry.SetNamedValue(L"localUserOwnerSid", nullableString(finding.localUserOwnerSid));
		entry.SetNamedValue(L"operation", nullableString(GetUserOwnerLookupApiName(finding.reason)));
		entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
		SetJsonPackageIdentity(entry, finding.packageIdentity);
		SetJsonRuleText(entry, finding.ruleText);
		unchecked.Append(entry);
	}
	section.SetNamedValue(L"uncheckedSidRules", unchecked);

	if (g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose"))
	{
		JsonArray unresolved;
		for (const auto& finding : analysis.unresolvedSidRules)
		{
			JsonObject entry;
			entry.SetNamedValue(L"ruleId", nullableString(finding.ruleId));
			entry.SetNamedValue(L"name", nullableString(finding.name));
			entry.SetNamedValue(L"localUserOwnerSid", nullableString(finding.localUserOwnerSid));
			entry.SetNamedValue(
			    L"reason",
			    String(
			        finding.reason == UserOwnerResolveFailure::InvalidSidString ? L"invalid_sid_string"
			                                                                    : L"account_lookup_failed"));
			entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
			SetJsonPackageIdentity(entry, finding.packageIdentity);
			SetJsonRuleText(entry, finding.ruleText);
			unresolved.Append(entry);
		}
		section.SetNamedValue(L"unresolvedSidRules", unresolved);

		JsonArray missing;
		for (const auto& finding : analysis.missingLocalProfileRules)
		{
			JsonObject entry;
			entry.SetNamedValue(L"ruleId", nullableString(finding.ruleId));
			entry.SetNamedValue(L"name", nullableString(finding.name));
			entry.SetNamedValue(L"localUserOwnerSid", nullableString(finding.localUserOwnerSid));
			entry.SetNamedValue(L"domain", nullableString(finding.domain));
			entry.SetNamedValue(L"user", nullableString(finding.user));
			SetJsonPackageIdentity(entry, finding.packageIdentity);
			SetJsonRuleText(entry, finding.ruleText);
			missing.Append(entry);
		}
		section.SetNamedValue(L"missingLocalProfileRules", missing);
	}

	SetJsonStoreSection(command, policy.store_type, L"userOwnerAnalysis", section);
}

//
// WriteFilterRankingsJson
//
// Adds the filterRankings section to the store's record in the JSON report. Does nothing when
// JSON output is not enabled.
//
// Parameters:
//   policy   [in] - the store the rankings are for; selects the store record
//   rankings [in] - the result of AnalyzeFilterRankings
//   command  [in] - the JSON command the store record belongs to, e.g. L"analyze_rules"
//
// Rule IDs are written only for verbose reports. On failure the section has a diagnostic
// instead of the rankings.
//
void
WriteFilterRankingsJson(const FirewallPolicyObjects& policy, const FilterRankings& rankings, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject section;
	section.SetNamedValue(L"status", String(FAILED(rankings.filtersLoadResult) ? L"failed" : L"completed"));
	// rules are linked to filters only by display name, and the filters come from every store
	section.SetNamedValue(L"correlationMethod", String(L"rule_name"));
	section.SetNamedValue(L"filterScope", String(L"all_wfp_filters"));
	if (FAILED(rankings.filtersLoadResult))
	{
		auto diagnostic = GetJsonDiagnosticObject(
		    L"wfpFilters",
		    L"enumerate_wfp_filters",
		    rankings.filtersLoadResult,
		    L"The WFP filters could not be read, so no rule was ranked by filter count.");
		diagnostic.SetNamedValue(L"code", String(L"wfp_filters_not_loaded"));
		JsonArray diagnostics;
		diagnostics.Append(diagnostic);
		section.SetNamedValue(L"diagnostics", diagnostics);
		SetJsonStoreSection(command, policy.store_type, L"filterRankings", section);
		return;
	}

	const bool verbose = g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose");
	const auto ranking = [verbose](const std::vector<RankedRuleName>& ruleNames)
	{
		JsonArray entries;
		for (const auto& ruleName : ruleNames)
		{
			JsonObject entry;
			entry.SetNamedValue(L"ruleName", String(ruleName.ruleName));
			entry.SetNamedValue(L"ruleCount", JsonValue::CreateNumberValue(static_cast<double>(ruleName.ruleCount)));
			entry.SetNamedValue(
			    L"filterCount",
			    JsonValue::CreateNumberValue(static_cast<double>(ruleName.filterCount)));
			entry.SetNamedValue(
			    L"filterConditionCount",
			    JsonValue::CreateNumberValue(static_cast<double>(ruleName.filterConditionCount)));
			if (verbose)
			{
				JsonArray ruleIds;
				for (const auto ruleId : ruleName.ruleIds)
				{
					ruleIds.Append(ruleId ? String(ruleId) : JsonValue::CreateNullValue());
				}
				entry.SetNamedValue(L"ruleIds", ruleIds);
			}
			entries.Append(entry);
		}
		return entries;
	};
	section.SetNamedValue(L"limit", JsonValue::CreateNumberValue(static_cast<double>(rankings.limit)));
	section.SetNamedValue(L"byFilterCount", ranking(rankings.byFilterCount));
	section.SetNamedValue(L"byFilterConditionCount", ranking(rankings.byFilterConditionCount));
	SetJsonStoreSection(command, policy.store_type, L"filterRankings", section);
}

//
// WriteDuplicateAnalysisJson
//
// Adds the duplicateAnalysis section to the store's record in the JSON report. Does nothing when
// JSON output is not enabled.
//
// Parameters:
//   policy   [in] - the store the analysis is for; selects the store record
//   analysis [in] - the result of AnalyzeDuplicateRules
//   command  [in] - the JSON command the store record belongs to, e.g. L"analyze_rules"
//
// The sets of duplicate rules are written only for verbose reports.
//
void
WriteDuplicateAnalysisJson(const FirewallPolicyObjects& policy, const DuplicateAnalysis& analysis, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto nullableString = [](PCWSTR value)
	{
		return value ? String(value) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};

	JsonObject section;
	// an entry whose derivation failed reports a property that is not known
	const bool entryFailed = std::ranges::any_of(
	    analysis.duplicateSets,
	    [](const DuplicateRuleSet& set)
	    {
		    return std::any_of(
		        set.duplicate_rule_begin,
		        set.duplicate_rule_end,
		        [](const NormalizedFirewallRule& rule)
		        {
			        return EntryHasDerivationFailure(rule.package_identity, rule.rule_text);
		        });
	    });
	section.SetNamedValue(L"status", String(entryFailed ? L"partial" : L"completed"));
	// the fields RuleDetailsComparison does not compare
	JsonArray ignoredFields;
	for (const auto* field : {L"ruleId", L"name", L"description", L"schemaVersion"})
	{
		ignoredFields.Append(String(field));
	}
	section.SetNamedValue(L"ignoredFields", ignoredFields);
	section.SetNamedValue(L"duplicateSetCount", count(analysis.duplicateSets.size()));
	section.SetNamedValue(L"duplicateRuleCount", count(analysis.duplicateRuleCount));
	if (g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose"))
	{
		JsonArray sets;
		for (const auto& set : analysis.duplicateSets)
		{
			const auto application = set.duplicate_rule_begin->fw_rule->wszLocalApplication;
			JsonObject entry;
			entry.SetNamedValue(
			    L"ruleCount",
			    count(static_cast<size_t>(set.duplicate_rule_end - set.duplicate_rule_begin)));
			// every rule in a set has the same application
			entry.SetNamedValue(
			    L"application",
			    application && application[0] != L'\0' ? String(application) : JsonValue::CreateNullValue());
			JsonArray rules;
			for (auto rule = set.duplicate_rule_begin; rule != set.duplicate_rule_end; ++rule)
			{
				JsonObject ruleEntry;
				ruleEntry.SetNamedValue(L"ruleId", nullableString(rule->fw_rule->wszRuleId));
				ruleEntry.SetNamedValue(L"name", nullableString(rule->fw_rule->wszName));
				SetJsonPackageIdentity(ruleEntry, rule->package_identity);
				SetJsonRuleText(ruleEntry, rule->rule_text);
				rules.Append(ruleEntry);
			}
			entry.SetNamedValue(L"rules", rules);
			sets.Append(entry);
		}
		section.SetNamedValue(L"duplicateSets", sets);
	}
	SetJsonStoreSection(command, policy.store_type, L"duplicateAnalysis", section);
}

//
// WriteInboundStoreUnavailableJson
//
// Writes the record of a store whose rules could not be loaded (other than a store that is not present),
// which -analyze-inbound-rules does not analyze: status not_collected or failed, a
// firewall_store_collection_unavailable diagnostic, and no inboundRuleAnalysis. Does nothing when JSON
// output is not enabled.
//
// Parameters:
//   policy  [in] - the store that failed to load
//   command [in] - the JSON command the store record belongs to, L"analyze_inbound_rules"
//
void
WriteInboundStoreUnavailableJson(const FirewallPolicyObjects& policy, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject store;
	store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
	store.SetNamedValue(L"diagnostics", JsonArray{});
	SetJsonStoreLoadFailure(store, policy, L"inbound rule analysis");
	GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
}

//
// WriteInboundProfileAnalysisJson
//
// Writes the store's record with its inboundRuleAnalysis section: the same groups and counts the console
// prints, and for verbose reports the same rule lists with the same rule contents and matches. A store
// that is not present has status not_present, no diagnostic, and a section with zero counts. Does nothing
// when JSON output is not enabled.
//
// Parameters:
//   policy   [in] - the store the analysis is for
//   analysis [in] - the result of AnalyzeInboundProfiles for the store's rules
//   command  [in] - the JSON command the store record belongs to, L"analyze_inbound_rules"
//
void
WriteInboundProfileAnalysisJson(
    const FirewallPolicyObjects& policy, const InboundProfileAnalysis& analysis, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto nullableString = [](PCWSTR value)
	{
		return value ? String(value) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};
	const auto stringArray = [](std::initializer_list<PCWSTR> values)
	{
		JsonArray array;
		for (const auto* value : values)
		{
			array.Append(String(value));
		}
		return array;
	};

	JsonObject comparisonPolicy;
	comparisonPolicy.SetNamedValue(
	    L"matchedClassification",
	    String(InboundClassificationJsonName(InboundProfileClassification::IncludesPublic)));
	// the fields the comparison does not compare; the remaining text is compared without regard to case
	comparisonPolicy.SetNamedValue(
	    L"ignoredFields",
	    stringArray({L"ruleId", L"name", L"description", L"schemaVersion", L"profiles", L"enabled"}));
	comparisonPolicy.SetNamedValue(L"sameTargetCategory", JsonValue::CreateBooleanValue(true));
	JsonObject privateOnlyIgnored;
	privateOnlyIgnored.SetNamedValue(
	    L"classification",
	    String(InboundClassificationJsonName(InboundProfileClassification::PrivateOnly)));
	privateOnlyIgnored.SetNamedValue(L"fields", stringArray({L"localSubnetAddressKeyword"}));
	JsonArray additionallyIgnored;
	additionallyIgnored.Append(privateOnlyIgnored);
	comparisonPolicy.SetNamedValue(L"additionallyIgnored", additionallyIgnored);

	JsonObject section;
	// an examined rule whose derivation failed reports a property that is not known
	const bool entryFailed = std::ranges::any_of(
	    analysis.groups,
	    [](const InboundRuleGroup& group)
	    {
		    return std::ranges::any_of(
		        group.rules,
		        [](const InboundRuleEntry& entry)
		        {
			        return RuleHasDerivationFailure(*entry.rule);
		        });
	    });
	section.SetNamedValue(L"status", String(entryFailed ? L"partial" : L"completed"));
	section.SetNamedValue(L"comparisonPolicy", comparisonPolicy);
	section.SetNamedValue(L"totalRuleCount", count(analysis.totalRuleCount));
	section.SetNamedValue(L"excludedDeletedRuleCount", count(analysis.excludedDeletedRuleCount));

	const auto verbose = g_jsonReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose");
	JsonArray groups;
	for (const auto& group : analysis.groups)
	{
		const bool equivalentToPublic = group.classification == InboundProfileClassification::EquivalentToPublic;
		JsonObject groupEntry;
		groupEntry.SetNamedValue(L"classification", String(InboundClassificationJsonName(group.classification)));
		groupEntry.SetNamedValue(L"ruleCount", count(group.RuleCount()));
		groupEntry.SetNamedValue(L"enabledRuleCount", count(group.enabledRuleCount));
		groupEntry.SetNamedValue(L"disabledRuleCount", count(group.disabledRuleCount));
		groupEntry.SetNamedValue(L"allowRuleCount", count(group.allowRuleCount));
		groupEntry.SetNamedValue(L"allowBypassRuleCount", count(group.allowBypassRuleCount));
		groupEntry.SetNamedValue(
		    L"applicationRuleCount",
		    count(group.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::Application)]));
		groupEntry.SetNamedValue(
		    L"systemRuleCount",
		    count(group.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::System)]));
		groupEntry.SetNamedValue(
		    L"serviceRuleCount",
		    count(group.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::Service)]));
		groupEntry.SetNamedValue(
		    L"noApplicationOrServiceRuleCount",
		    count(group.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::NoApplicationOrService)]));
		groupEntry.SetNamedValue(L"localUserRuleCount", count(group.localUserRuleCount));
		if (equivalentToPublic)
		{
			groupEntry.SetNamedValue(
			    L"onlyMatchesIgnoredLocalSubnetCount",
			    count(group.onlyMatchesIgnoredLocalSubnetCount));
		}

		if (verbose)
		{
			// the rules are ordered by target, so each target's rules are contiguous
			JsonArray ruleLists;
			JsonObject ruleList;
			JsonArray rules;
			for (const auto& entry : group.rules)
			{
				const auto target = String(InboundRuleTargetJsonName(entry.target));
				if (!ruleList.HasKey(L"target") || ruleList.GetNamedString(L"target") != target.GetString())
				{
					ruleList = JsonObject{};
					rules = JsonArray{};
					ruleList.SetNamedValue(L"target", target);
					ruleList.SetNamedValue(L"rules", rules);
					ruleLists.Append(ruleList);
				}

				const auto& rule = *entry.rule;
				JsonObject ruleEntry;
				ruleEntry.SetNamedValue(L"ruleId", nullableString(rule.fw_rule->wszRuleId));
				ruleEntry.SetNamedValue(L"name", nullableString(rule.fw_rule->wszName));
				SetJsonPackageIdentity(ruleEntry, rule.package_identity);
				SetJsonRuleText(ruleEntry, rule.rule_text);
				const PCWSTR localUserOwner = rule.fw_rule->wszLocalUserOwner;
				if (localUserOwner && localUserOwner[0] != L'\0')
				{
					ruleEntry.SetNamedValue(L"localUserOwnerSid", String(localUserOwner));
					// an expected outcome is a finding, shown by contents.user; only an operational failure is
					// a failed resolution
					if (rule.resolve_name_failure != UserOwnerResolveFailure::None &&
					    GetUserOwnerLookupFailureKind(rule.resolve_name_failure, rule.resolve_name_error) ==
					        LookupFailureKind::OperationalError)
					{
						ruleEntry.SetNamedValue(
						    L"userResolution",
						    GetJsonFailedResolutionObject(GetJsonLocalUserOwnerDiagnosticObject(
						        localUserOwner,
						        GetUserOwnerLookupApiName(rule.resolve_name_failure),
						        rule.resolve_name_error)));
					}
				}
				ruleEntry.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(rule.is_rule_enabled));
				ruleEntry.SetNamedValue(
				    L"action",
				    String(rule.fw_rule->Action == FW_RULE_ACTION_ALLOW_BYPASS ? L"allow_bypass" : L"allow"));
				ruleEntry.SetNamedValue(
				    L"targetsLocalUser",
				    JsonValue::CreateBooleanValue(rule.RuleTargetsLocalUser()));
				JsonObject contents;
				for (const auto& field : entry.contents)
				{
					contents.SetNamedValue(field.jsonKey, String(field.value));
				}
				ruleEntry.SetNamedValue(L"contents", contents);
				if (equivalentToPublic)
				{
					JsonArray matches;
					for (const auto& match : entry.matchedPublicRules)
					{
						JsonObject matchEntry;
						matchEntry.SetNamedValue(L"ruleId", nullableString(match.publicRule->fw_rule->wszRuleId));
						matchEntry.SetNamedValue(L"name", nullableString(match.publicRule->fw_rule->wszName));
						SetJsonRuleText(matchEntry, match.publicRule->rule_text);
						matchEntry.SetNamedValue(
						    L"enabled",
						    JsonValue::CreateBooleanValue(match.publicRule->is_rule_enabled));
						matchEntry.SetNamedValue(
						    L"matchIgnoredLocalSubnet",
						    JsonValue::CreateBooleanValue(match.matchIgnoredLocalSubnet));
						matches.Append(matchEntry);
					}
					ruleEntry.SetNamedValue(L"matchedPublicRules", matches);
				}
				rules.Append(ruleEntry);
			}
			groupEntry.SetNamedValue(L"ruleLists", ruleLists);
		}
		groups.Append(groupEntry);
	}
	section.SetNamedValue(L"groups", groups);

	JsonObject store;
	store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
	store.SetNamedValue(L"inboundRuleAnalysis", section);
	// a store that is not present has no rules: the analysis above reports zero counts
	store.SetNamedValue(
	    L"status",
	    String(policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? L"not_present" : L"completed"));
	store.SetNamedValue(L"diagnostics", JsonArray{});
	RollUpJsonStoreStatus(store);
	GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
}

//
// WriteRuleTextResolutionFailuresJson
//
// Adds ruleTextResolutionFailures to the store's record in the JSON report: one entry, { ruleId, field, raw,
// diagnostic }, for each rule name or description whose string resource could not be resolved. Written with and
// without -verbose, so the failures are reported even when the rule lists are not. Does nothing when JSON output
// is not enabled.
//
// Parameters:
//   policy   [in] - the store the failures are for; selects the store record, which must already be written
//   failures [in] - the result of GetRuleTextResolutionFailures for the store's rules
//   command  [in] - the JSON command the store record belongs to, e.g. L"analyze_rules"
//
void
WriteRuleTextResolutionFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<RuleTextResolutionFailure>& failures, PCWSTR command)
{
	// a store that is not present has no rules, so the list would always be empty
	if (!ProfileJsonReportEnabled() || policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		return;
	}

	JsonArray entries;
	for (const auto& failure : failures)
	{
		JsonObject entry;
		entry.SetNamedValue(
		    L"ruleId",
		    failure.ruleId.has_value() ? String(failure.ruleId.value()) : JsonValue::CreateNullValue());
		entry.SetNamedValue(L"field", String(failure.field == RuleTextField::Name ? L"name" : L"description"));
		entry.SetNamedValue(
		    L"raw",
		    failure.resolution.raw.has_value() ? String(failure.resolution.raw.value()) : JsonValue::CreateNullValue());
		entry.SetNamedValue(L"diagnostic", GetJsonRuleTextDiagnosticObject(failure.field, failure.resolution));
		entries.Append(entry);
	}
	SetJsonStoreSection(command, policy.store_type, L"ruleTextResolutionFailures", entries);
}

//
// WritePropertyFailuresJson
//
// Appends to the store record's propertyFailures, creating the list when it is missing: one entry, { ruleId,
// property, raw, diagnostic }, for each rule property whose derivation failed. Written with and without -verbose.
// The store's status rolls up after each call. Does nothing when JSON output is not enabled, or for a store that
// is not present.
//
// Parameters:
//   policy   [in] - the store the failures are for; selects the store record, which must already be written
//   failures [in] - the result of GetPropertyFailures for the store's rules
//   command  [in] - the JSON command the store record belongs to, e.g. L"analyze_rules"
//
void
WritePropertyFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<PropertyFailure>& failures, PCWSTR command)
{
	if (!ProfileJsonReportEnabled() || policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		return;
	}

	const auto store = GetJsonStoreObject(command, policy.store_type);
	JsonArray entries = store.HasKey(L"propertyFailures") ? store.GetNamedArray(L"propertyFailures") : JsonArray{};
	for (const auto& failure : failures)
	{
		const bool packageId = failure.property == DerivedProperty::PackageId;
		JsonObject entry;
		entry.SetNamedValue(
		    L"ruleId",
		    failure.ruleId.has_value() ? String(failure.ruleId.value()) : JsonValue::CreateNullValue());
		entry.SetNamedValue(L"property", String(packageId ? L"packageId" : L"localUserOwner"));
		entry.SetNamedValue(L"raw", String(failure.raw));
		entry.SetNamedValue(
		    L"diagnostic",
		    packageId ? GetJsonPackageIdDiagnosticObject(failure.raw, failure.operation, failure.error)
		              : GetJsonLocalUserOwnerDiagnosticObject(failure.raw, failure.operation, failure.error));
		entries.Append(entry);
	}
	SetJsonStoreSection(command, policy.store_type, L"propertyFailures", entries);
}

//
// WriteCleanupJson
//
// Adds the cleanup section, one record per rule or set of duplicates that -clean-rules proposed deleting,
// to the store's record in the JSON report, and adds the store's counts to the command's cleanupSummary.
// Does nothing when JSON output is not enabled.
//
// Parameters:
//   policy       [in] - the store that was cleaned; selects the store record
//   cleanup      [in] - the actions recorded by the deletion functions for this store
//   command      [in] - the JSON command the store record belongs to, L"clean_rules"
//   interruption [in] - S_OK when every deletion phase ran; otherwise the error that stopped the store,
//                       which marks the section partial
//
// The section is the same with and without -verbose.
//
void
WriteCleanupJson(const FirewallPolicyObjects& policy, const StoreCleanup& cleanup, PCWSTR command, HRESULT interruption)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto nullableString = [](const std::optional<std::wstring>& value)
	{
		return value.has_value() ? String(value->c_str()) : JsonValue::CreateNullValue();
	};
	const auto count = [](size_t value)
	{
		return JsonValue::CreateNumberValue(static_cast<double>(value));
	};
	const auto errorValue = [](const RuleDeletionRecord& record)
	{
		return record.outcome == DeletionOutcome::Failed ? IJsonValue(GetJsonErrorObject(record.error))
		                                                 : IJsonValue(JsonValue::CreateNullValue());
	};

	JsonArray actions;
	for (const auto& action : cleanup.actions)
	{
		JsonObject entry;
		entry.SetNamedValue(L"reason", String(CleanupReasonName(action.reason)));
		entry.SetNamedValue(L"decision", String(CleanupDecisionName(action.decision)));
		entry.SetNamedValue(L"approvalSource", ApprovalSourceValue(action.approvalSource));
		if (action.reason == CleanupReason::Duplicate)
		{
			entry.SetNamedValue(L"action", String(L"delete_duplicates"));
			entry.SetNamedValue(L"ruleCount", count(action.rules.size()));
			// every rule in a set has the same application
			const auto* application = action.rules.empty() ? nullptr : &action.rules.front().application;
			entry.SetNamedValue(
			    L"application",
			    application && application->has_value() && !(*application)->empty() ? String((*application)->c_str())
			                                                                        : JsonValue::CreateNullValue());

			if (action.keepChoice.has_value())
			{
				JsonObject keepChoice;
				JsonArray choices;
				for (const auto& choice : action.keepChoice->choices)
				{
					choices.Append(String(choice));
				}
				keepChoice.SetNamedValue(L"choices", choices);
				// parallel to choices; null where the rule ID is null or was not recorded
				JsonArray choiceRuleIds;
				for (size_t choice = 0; choice < action.keepChoice->choices.size(); ++choice)
				{
					choiceRuleIds.Append(
					    choice < action.keepChoice->choiceRuleIds.size()
					        ? nullableString(action.keepChoice->choiceRuleIds[choice])
					        : JsonValue::CreateNullValue());
				}
				keepChoice.SetNamedValue(L"choiceRuleIds", choiceRuleIds);
				keepChoice.SetNamedValue(
				    L"result",
				    String(action.keepChoice->answer.has_value() ? L"chosen" : L"end_of_input"));
				keepChoice.SetNamedValue(
				    L"answer",
				    action.keepChoice->answer.has_value() ? count(*action.keepChoice->answer)
				                                          : JsonValue::CreateNullValue());
				entry.SetNamedValue(L"keepChoice", keepChoice);
			}
			else
			{
				entry.SetNamedValue(L"keepChoice", JsonValue::CreateNullValue());
			}

			if (action.keptRuleIndex.has_value())
			{
				const auto& kept = action.rules[*action.keptRuleIndex];
				JsonObject keptRule;
				keptRule.SetNamedValue(L"ruleId", nullableString(kept.ruleId));
				keptRule.SetNamedValue(L"name", nullableString(kept.name));
				SetJsonRuleText(keptRule, kept.ruleText);
				entry.SetNamedValue(L"keptRule", keptRule);
			}
			else
			{
				entry.SetNamedValue(L"keptRule", JsonValue::CreateNullValue());
			}

			size_t succeeded = 0;
			size_t failed = 0;
			JsonArray rules;
			for (const auto& record : action.rules)
			{
				succeeded += record.outcome == DeletionOutcome::Succeeded ? 1 : 0;
				failed += record.outcome == DeletionOutcome::Failed ? 1 : 0;
				JsonObject ruleEntry;
				ruleEntry.SetNamedValue(L"ruleId", nullableString(record.ruleId));
				ruleEntry.SetNamedValue(L"name", nullableString(record.name));
				ruleEntry.SetNamedValue(L"outcome", String(DeletionOutcomeName(record.outcome)));
				ruleEntry.SetNamedValue(L"error", errorValue(record));
				SetJsonPackageIdentity(ruleEntry, record.packageIdentity);
				SetJsonRuleText(ruleEntry, record.ruleText);
				rules.Append(ruleEntry);
			}
			entry.SetNamedValue(
			    L"outcome",
			    String(
			        succeeded + failed == 0 ? L"not_attempted"
			        : failed == 0           ? L"succeeded"
			        : succeeded == 0        ? L"failed"
			                                : L"partial"));
			entry.SetNamedValue(L"rules", rules);
		}
		else
		{
			const auto& record = action.rules.front();
			entry.SetNamedValue(L"action", String(L"delete_rule"));
			entry.SetNamedValue(L"ruleId", nullableString(record.ruleId));
			entry.SetNamedValue(L"name", nullableString(record.name));
			if (action.reason == CleanupReason::MissingApplication)
			{
				entry.SetNamedValue(L"application", nullableString(record.application));
			}
			else
			{
				entry.SetNamedValue(L"localUserOwnerSid", nullableString(record.localUserOwnerSid));
			}
			SetJsonPackageIdentity(entry, record.packageIdentity);
			SetJsonRuleText(entry, record.ruleText);
			entry.SetNamedValue(L"outcome", String(DeletionOutcomeName(record.outcome)));
			entry.SetNamedValue(L"error", errorValue(record));
		}
		actions.Append(entry);
	}

	const auto counts = CountCleanup(cleanup);
	// an interruption or a failed deletion leaves the cleanup undone, and an entry whose derivation failed
	// reports a property that is not known
	const bool entryFailed = std::ranges::any_of(
	    cleanup.actions,
	    [](const CleanupAction& action)
	    {
		    return std::ranges::any_of(
		        action.rules,
		        [](const RuleDeletionRecord& record)
		        {
			        return EntryHasDerivationFailure(record.packageIdentity, record.ruleText);
		        });
	    });
	JsonObject section;
	section.SetNamedValue(
	    L"status",
	    String(FAILED(interruption) || counts.failed > 0 || entryFailed ? L"partial" : L"completed"));
	section.SetNamedValue(L"counts", GetJsonCleanupCountsObject(counts));
	section.SetNamedValue(L"actions", actions);
	if (FAILED(interruption))
	{
		auto diagnostic = GetJsonDiagnosticObject(
		    L"cleanup",
		    L"clean_rules",
		    interruption,
		    L"An error stopped the cleanup of this store; the actions taken before it are listed.");
		diagnostic.SetNamedValue(L"code", String(L"cleanup_interrupted"));
		JsonArray diagnostics;
		diagnostics.Append(diagnostic);
		section.SetNamedValue(L"diagnostics", diagnostics);
	}
	SetJsonStoreSection(command, policy.store_type, L"cleanup", section);

	auto summary = GetJsonCleanupSummaryObject(command);
	summary.SetNamedValue(
	    L"cleanedStoreCount",
	    count(static_cast<size_t>(summary.GetNamedNumber(L"cleanedStoreCount")) + 1));
	auto totals = summary.GetNamedObject(L"counts");
	const std::pair<PCWSTR, size_t> additions[]{
	    {L"candidateRuleCount", counts.candidate},
	    {L"attemptedCount", counts.attempted},
	    {L"succeededCount", counts.succeeded},
	    {L"failedCount", counts.failed},
	    {L"declinedCount", counts.declined},
	    {L"skippedCount", counts.skipped}};
	for (const auto& [key, value] : additions)
	{
		totals.SetNamedValue(key, count(static_cast<size_t>(totals.GetNamedNumber(key)) + value));
	}
}

//
// WriteCleanupSkippedStoreJson
//
// Lists the store in the command's cleanupSummary as skipped, when its record says it has rules that
// cannot be modified locally; creates the cleanupSummary either way. Does nothing when JSON output is
// not enabled.
//
// Parameters:
//   policy  [in] - the store -clean-rules did not clean; its record must already be written
//   command [in] - the JSON command the store record belongs to, L"clean_rules"
//
void
WriteCleanupSkippedStoreJson(const FirewallPolicyObjects& policy, PCWSTR command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto summary = GetJsonCleanupSummaryObject(command);
	const auto store = GetJsonStoreObject(command, policy.store_type);
	if (store.GetNamedString(L"status") != L"skipped")
	{
		return;
	}

	JsonObject entry;
	entry.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	entry.SetNamedValue(L"reason", store.GetNamedValue(L"reason"));
	summary.GetNamedArray(L"skippedStores").Append(entry);
}

//
// WriteStoreInterruptedJson
//
// Records that an error stopped the analysis of a store. When the store's record was already written,
// a completed record is marked partial and keeps the sections written before the error; otherwise a
// failed record is written. Either way the record gets a store_analysis_interrupted diagnostic. Does
// nothing when JSON output is not enabled.
//
// Parameters:
//   policy  [in] - the store whose analysis stopped
//   command [in] - the JSON command the store record belongs to, e.g. L"analyze_rules"
//   step    [in] - the analysis step that was running, e.g. L"check_duplicates"
//   error   [in] - the error that stopped the analysis
//   detail  [in] - the exception text, or nullptr
//
void
WriteStoreInterruptedJson(const FirewallPolicyObjects& policy, PCWSTR command, PCWSTR step, HRESULT error, PCSTR detail)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	std::wstring message = L"An error stopped the analysis of this store; the sections written before it are kept.";
	if (detail)
	{
		message += L" ";
		message += winrt::to_hstring(detail);
	}
	auto diagnostic = GetJsonDiagnosticObject(L"store", step, error, message);
	diagnostic.SetNamedValue(L"code", String(L"store_analysis_interrupted"));
	diagnostic.GetNamedObject(L"subject").SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));

	auto store = FindJsonStoreObject(command, policy.store_type);
	if (!store)
	{
		store = JsonObject{};
		store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
		store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
		store.SetNamedValue(L"status", String(L"failed"));
		store.SetNamedValue(L"diagnostics", JsonArray{});
		GetJsonResultObject(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
	}
	else if (store.GetNamedString(L"status") == L"completed")
	{
		store.SetNamedValue(L"status", String(L"partial"));
	}

	if (!store.HasKey(L"diagnostics"))
	{
		store.SetNamedValue(L"diagnostics", JsonArray{});
	}
	store.GetNamedArray(L"diagnostics").Append(diagnostic);
}

namespace
{
JsonValue
GetJsonCount(uint64_t value)
{
	return JsonValue::CreateNumberValue(static_cast<double>(value));
}

// null when the string is empty, which is how WFP and the tool report an absent value
JsonValue
GetJsonOptionalString(std::wstring_view value)
{
	return value.empty() ? JsonValue::CreateNullValue() : String(value);
}

PCWSTR
GetWfpToolClassification(bool isThirdParty) noexcept
{
	return isThirdParty ? L"third_party" : L"built_in";
}

//
// GetJsonWfpCalloutObject
//
// Builds the JSON entry of one callout. A callout without a driver name has driverName null and a
// driverNameResolution with an info diagnostic.
//
// Parameters:
//   callout [in] - the callout, with its referencing-filter counts
//
// Returns:
//   The callout's JSON entry.
//
JsonObject
GetJsonWfpCalloutObject(const WfpCalloutEntry& callout)
{
	JsonObject entry;
	entry.SetNamedValue(L"calloutKey", String(GuidToString(callout.calloutKey)));
	entry.SetNamedValue(L"calloutId", GetJsonCount(callout.calloutId));
	entry.SetNamedValue(L"name", String(callout.name));
	entry.SetNamedValue(L"symbolicName", GetJsonOptionalString(callout.symbolicName));
	entry.SetNamedValue(L"driverName", GetJsonOptionalString(callout.driverName));
	if (callout.driverName.empty())
	{
		JsonObject subject;
		subject.SetNamedValue(L"calloutKey", String(GuidToString(callout.calloutKey)));
		subject.SetNamedValue(L"calloutId", GetJsonCount(callout.calloutId));

		JsonObject diagnostic;
		diagnostic.SetNamedValue(L"severity", String(L"info"));
		diagnostic.SetNamedValue(L"code", String(L"wfp_callout_driver_name_unavailable"));
		diagnostic.SetNamedValue(
		    L"message",
		    String(L"The callout rundown did not report a driver name for this callout."));
		diagnostic.SetNamedValue(L"operation", String(L"read_callout_driver_names"));
		diagnostic.SetNamedValue(L"subject", subject);
		diagnostic.SetNamedValue(L"error", JsonValue::CreateNullValue());

		JsonObject resolution;
		resolution.SetNamedValue(L"status", String(L"unavailable"));
		resolution.SetNamedValue(L"diagnostic", diagnostic);
		entry.SetNamedValue(L"driverNameResolution", resolution);
	}
	entry.SetNamedValue(L"layerKey", String(GuidToString(callout.layerKey)));
	entry.SetNamedValue(L"layerName", String(winrt::to_hstring(callout.layerName)));
	entry.SetNamedValue(L"toolClassification", String(GetWfpToolClassification(callout.isThirdParty)));
	entry.SetNamedValue(L"enabledFilterCount", GetJsonCount(callout.enabledFilterCount));
	entry.SetNamedValue(L"disabledFilterCount", GetJsonCount(callout.disabledFilterCount));
	return entry;
}

JsonObject
GetJsonWfpSublayerObject(const WfpSublayerEntry& sublayer)
{
	JsonObject entry;
	entry.SetNamedValue(L"sublayerKey", String(GuidToString(sublayer.details.subLayerKey)));
	entry.SetNamedValue(L"displayName", String(sublayer.details.displayName));
	entry.SetNamedValue(L"description", String(sublayer.details.description));
	entry.SetNamedValue(L"symbolicName", GetJsonOptionalString(sublayer.symbolicName));
	entry.SetNamedValue(L"weight", GetJsonCount(sublayer.details.weight));
	entry.SetNamedValue(
	    L"toolClassification",
	    String(GetWfpToolClassification(sublayer.details.is_third_party_sublayer)));
	entry.SetNamedValue(L"filterCount", GetJsonCount(sublayer.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", GetJsonCount(sublayer.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", GetJsonCount(sublayer.details.persistentFilterCount));
	return entry;
}

JsonObject
GetJsonWfpProviderObject(const WfpProviderEntry& provider)
{
	JsonObject entry;
	entry.SetNamedValue(L"providerKey", String(GuidToString(provider.details.providerKey)));
	entry.SetNamedValue(L"displayName", String(provider.details.displayName));
	entry.SetNamedValue(L"serviceName", GetJsonOptionalString(provider.details.serviceName));
	entry.SetNamedValue(L"symbolicName", GetJsonOptionalString(provider.symbolicName));
	entry.SetNamedValue(
	    L"toolClassification",
	    String(GetWfpToolClassification(provider.details.is_third_party_provider)));
	entry.SetNamedValue(L"filterCount", GetJsonCount(provider.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", GetJsonCount(provider.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", GetJsonCount(provider.details.persistentFilterCount));
	return entry;
}

// weight descending, then key, so the JSON order does not depend on the enumeration order
std::vector<const WfpSublayerEntry*>
GetWfpSublayersInJsonOrder(const std::vector<WfpSublayerEntry>& sublayers)
{
	std::vector<std::pair<std::wstring, const WfpSublayerEntry*>> keyed;
	keyed.reserve(sublayers.size());
	for (const auto& sublayer : sublayers)
	{
		keyed.emplace_back(GuidToString(sublayer.details.subLayerKey), &sublayer);
	}
	std::ranges::sort(
	    keyed,
	    [](const auto& lhs, const auto& rhs)
	    {
		    if (lhs.second->details.weight != rhs.second->details.weight)
		    {
			    return lhs.second->details.weight > rhs.second->details.weight;
		    }
		    return lhs.first < rhs.first;
	    });

	std::vector<const WfpSublayerEntry*> ordered;
	ordered.reserve(keyed.size());
	for (const auto& entry : keyed)
	{
		ordered.push_back(entry.second);
	}
	return ordered;
}

// built-in first, then display name, then key, so the JSON order does not depend on the enumeration order
std::vector<const WfpProviderEntry*>
GetWfpProvidersInJsonOrder(const std::vector<WfpProviderEntry>& providers)
{
	std::vector<std::pair<std::wstring, const WfpProviderEntry*>> keyed;
	keyed.reserve(providers.size());
	for (const auto& provider : providers)
	{
		keyed.emplace_back(GuidToString(provider.details.providerKey), &provider);
	}
	std::ranges::sort(
	    keyed,
	    [](const auto& lhs, const auto& rhs)
	    {
		    const auto& left = lhs.second->details;
		    const auto& right = rhs.second->details;
		    if (left.is_third_party_provider != right.is_third_party_provider)
		    {
			    return !left.is_third_party_provider;
		    }
		    if (left.displayName != right.displayName)
		    {
			    return left.displayName < right.displayName;
		    }
		    return lhs.first < rhs.first;
	    });

	std::vector<const WfpProviderEntry*> ordered;
	ordered.reserve(keyed.size());
	for (const auto& entry : keyed)
	{
		ordered.push_back(entry.second);
	}
	return ordered;
}

// collection start: nothing of the object type was collected when a step before enumeration failed
bool
IsWfpCollectionStartStep(WfpLoadStep step) noexcept
{
	return step == WfpLoadStep::OpenEngine || step == WfpLoadStep::CreateEnumHandle;
}

PCWSTR
GetWfpLoadStepOperation(WfpLoadStep step) noexcept
{
	switch (step)
	{
	case WfpLoadStep::OpenEngine:
		return L"open_wfp_engine";
	case WfpLoadStep::CreateEnumHandle:
		return L"create_wfp_enum_handle";
	case WfpLoadStep::Enumerate:
		return L"enumerate_wfp_objects";
	case WfpLoadStep::ReadDriverNames:
		return L"read_callout_driver_names";
	}
	return L"enumerate_wfp_objects";
}

//
// GetJsonWfpLoadDiagnostic
//
// Builds the collection diagnostic of a WFP object type whose load failed. subject.inventory says whether
// none of the objects were collected (unavailable: the load failed at collection start) or some data is
// missing (incomplete: enumeration stopped early, or the callout driver names could not be read).
//
// Parameters:
//   objectType [in] - "callouts", "sublayers", "providers" or "filters"
//   load       [in] - the failed load
//
// Returns:
//   An error diagnostic: wfp_access_denied for access denied at collection start,
//   wfp_callout_driver_names_unavailable for the driver-name step, else wfp_object_enumeration_failed.
//
JsonObject
GetJsonWfpLoadDiagnostic(PCWSTR objectType, const WfpObjectLoadResult& load)
{
	const bool atStart = IsWfpCollectionStartStep(load.step);
	PCWSTR code{L"wfp_object_enumeration_failed"};
	std::wstring message;
	if (atStart && load.error == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
	{
		code = L"wfp_access_denied";
		message =
		    std::format(L"Access was denied when collection of the WFP {} started; none were collected.", objectType);
	}
	else if (load.step == WfpLoadStep::ReadDriverNames)
	{
		code = L"wfp_callout_driver_names_unavailable";
		message =
		    L"The callout driver names could not be read; every callout was collected, but none has a driver name.";
	}
	else if (atStart)
	{
		message = std::format(L"Collection of the WFP {} failed before any were collected.", objectType);
	}
	else
	{
		message = std::format(
		    L"Collection of the WFP {} stopped early; only those collected before the failure are reported.",
		    objectType);
	}

	JsonObject subject;
	subject.SetNamedValue(L"objectType", String(objectType));
	subject.SetNamedValue(L"inventory", String(atStart ? L"unavailable" : L"incomplete"));

	JsonObject diagnostic;
	diagnostic.SetNamedValue(L"severity", String(L"error"));
	diagnostic.SetNamedValue(L"code", String(code));
	diagnostic.SetNamedValue(L"message", String(message));
	diagnostic.SetNamedValue(L"operation", String(GetWfpLoadStepOperation(load.step)));
	diagnostic.SetNamedValue(L"subject", subject);
	diagnostic.SetNamedValue(L"error", GetJsonErrorObject(load.error));
	return diagnostic;
}

//
// GetJsonWfpCollectionObject
//
// Builds data.collection: an error diagnostic per failed loader (callouts, sublayers, providers, filters), then
// a warning per filter whose callout was not collected, in filter order.
//
// Parameters:
//   analysis [in] - the WFP analysis
//
// Returns:
//   The collection object. Its status is failed when every object type failed at collection start, so nothing
//   at all was collected, whatever the reason; partial when any loader failed after some data was collected;
//   else completed. Warnings do not change the status.
//
JsonObject
GetJsonWfpCollectionObject(const WfpAnalysisResult& analysis)
{
	const std::pair<PCWSTR, const WfpObjectLoadResult*> loads[]{
	    {L"callouts", &analysis.loadResults.callouts},
	    {L"sublayers", &analysis.loadResults.sublayers},
	    {L"providers", &analysis.loadResults.providers},
	    {L"filters", &analysis.loadResults.filters},
	};

	JsonArray diagnostics;
	bool anyFailed = false;
	bool allUnavailable = true;
	for (const auto& [objectType, load] : loads)
	{
		if (SUCCEEDED(load->error))
		{
			allUnavailable = false;
			continue;
		}

		anyFailed = true;
		allUnavailable = allUnavailable && IsWfpCollectionStartStep(load->step);
		diagnostics.Append(GetJsonWfpLoadDiagnostic(objectType, *load));
	}

	for (const auto& reference : analysis.unresolvedCalloutReferences)
	{
		JsonObject subject;
		subject.SetNamedValue(L"filterId", String(std::to_wstring(reference.filterId)));
		subject.SetNamedValue(L"filterKey", String(GuidToString(reference.filterKey)));
		subject.SetNamedValue(L"filterName", String(reference.filterName));
		subject.SetNamedValue(L"calloutKey", String(GuidToString(reference.calloutKey)));
		subject.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(!reference.disabled));

		JsonObject diagnostic;
		diagnostic.SetNamedValue(L"severity", String(L"warning"));
		if (analysis.calloutInventoryComplete)
		{
			diagnostic.SetNamedValue(L"code", String(L"referenced_callout_not_found"));
			diagnostic.SetNamedValue(
			    L"message",
			    String(L"A filter references a callout not found in the collected inventory."));
		}
		else
		{
			diagnostic.SetNamedValue(L"code", String(L"referenced_callout_not_collected"));
			diagnostic.SetNamedValue(
			    L"message",
			    String(
			        L"A filter references a callout that was not collected; the callout inventory is incomplete, so "
			        L"the callout may exist."));
		}
		diagnostic.SetNamedValue(L"operation", String(L"resolve_callout"));
		diagnostic.SetNamedValue(L"subject", subject);
		diagnostic.SetNamedValue(L"error", JsonValue::CreateNullValue());
		diagnostics.Append(diagnostic);
	}

	JsonObject collection;
	collection.SetNamedValue(
	    L"status",
	    String(
	        anyFailed && allUnavailable ? L"failed"
	        : anyFailed                 ? L"partial"
	                                    : L"completed"));
	collection.SetNamedValue(L"diagnostics", diagnostics);
	return collection;
}

JsonObject
GetJsonWfpSummaryObject(
    const WfpAnalysisResult& analysis,
    const std::vector<const WfpSublayerEntry*>& sublayersInJsonOrder,
    const std::vector<const WfpProviderEntry*>& providersInJsonOrder)
{
	JsonArray thirdPartyCallouts;
	for (const auto& callout : analysis.callouts)
	{
		if (callout.isThirdParty)
		{
			thirdPartyCallouts.Append(GetJsonWfpCalloutObject(callout));
		}
	}

	JsonArray thirdPartySublayers;
	for (const auto* sublayer : sublayersInJsonOrder)
	{
		if (sublayer->details.is_third_party_sublayer)
		{
			JsonObject entry;
			entry.SetNamedValue(L"sublayerKey", String(GuidToString(sublayer->details.subLayerKey)));
			entry.SetNamedValue(L"displayName", String(sublayer->details.displayName));
			entry.SetNamedValue(L"weight", GetJsonCount(sublayer->details.weight));
			thirdPartySublayers.Append(entry);
		}
	}

	JsonArray thirdPartyProviders;
	for (const auto* provider : providersInJsonOrder)
	{
		if (provider->details.is_third_party_provider)
		{
			JsonObject entry;
			entry.SetNamedValue(L"providerKey", String(GuidToString(provider->details.providerKey)));
			entry.SetNamedValue(L"displayName", String(provider->details.displayName));
			entry.SetNamedValue(L"serviceName", GetJsonOptionalString(provider->details.serviceName));
			thirdPartyProviders.Append(entry);
		}
	}

	JsonArray filters;
	for (const auto& filter : analysis.thirdPartyCalloutFilters)
	{
		JsonObject entry;
		entry.SetNamedValue(L"filterId", String(std::to_wstring(filter.filterId)));
		entry.SetNamedValue(L"filterKey", String(GuidToString(filter.filterKey)));
		entry.SetNamedValue(L"name", String(filter.name));
		entry.SetNamedValue(L"layerKey", String(GuidToString(filter.layerKey)));
		entry.SetNamedValue(L"layerName", String(winrt::to_hstring(filter.layerName)));
		entry.SetNamedValue(L"sublayerKey", String(GuidToString(filter.subLayerKey)));
		entry.SetNamedValue(
		    L"sublayerName",
		    filter.sublayerName.has_value() ? String(filter.sublayerName.value()) : JsonValue::CreateNullValue());
		entry.SetNamedValue(L"calloutKey", String(GuidToString(filter.calloutKey)));
		entry.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(!filter.disabled));
		filters.Append(entry);
	}

	JsonObject summary;
	summary.SetNamedValue(L"calloutCount", GetJsonCount(analysis.callouts.size()));
	summary.SetNamedValue(L"thirdPartyCalloutCount", GetJsonCount(thirdPartyCallouts.Size()));
	summary.SetNamedValue(L"sublayerCount", GetJsonCount(analysis.sublayers.size()));
	summary.SetNamedValue(L"thirdPartySublayerCount", GetJsonCount(thirdPartySublayers.Size()));
	summary.SetNamedValue(L"providerCount", GetJsonCount(analysis.providers.size()));
	summary.SetNamedValue(L"thirdPartyProviderCount", GetJsonCount(thirdPartyProviders.Size()));
	summary.SetNamedValue(L"filterCount", GetJsonCount(analysis.filterCount));
	summary.SetNamedValue(L"disabledFilterCount", GetJsonCount(analysis.disabledFilterCount));
	summary.SetNamedValue(L"persistentFilterCount", GetJsonCount(analysis.persistentFilterCount));
	summary.SetNamedValue(L"enabledCalloutFilterCount", GetJsonCount(analysis.enabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyEnabledCalloutFilterCount",
	    GetJsonCount(analysis.thirdPartyEnabledCalloutFilterCount));
	summary.SetNamedValue(L"disabledCalloutFilterCount", GetJsonCount(analysis.disabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyDisabledCalloutFilterCount",
	    GetJsonCount(analysis.thirdPartyDisabledCalloutFilterCount));
	summary.SetNamedValue(L"thirdPartyCallouts", thirdPartyCallouts);
	summary.SetNamedValue(L"thirdPartySublayers", thirdPartySublayers);
	summary.SetNamedValue(L"thirdPartyProviders", thirdPartyProviders);
	summary.SetNamedValue(L"filters", filters);
	return summary;
}
} // namespace

void
StartWfpAnalysisJson()
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	GetJsonResultObject(L"analyze_wfp");
}

void
RecordWfpAnalysisFailure(HRESULT error, std::wstring_view message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto diagnostic = GetJsonDiagnosticObject(L"firewallPolicy", L"check_firewall_admin_access", error, message);
	diagnostic.SetNamedValue(L"code", String(L"firewall_admin_access_denied"));

	// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
	JsonObject result = GetJsonResultObject(L"analyze_wfp");
	result.SetNamedValue(L"status", String(L"failed"));
	result.GetNamedArray(L"diagnostics").Append(diagnostic);
}

//
// WriteWfpAnalysisJson
//
// Writes the analyze_wfp result's data from the analysis the console also prints from. The data object is
// built completely before it replaces the result's empty data, so an exception leaves the result partial
// (IsJsonResultComplete) rather than completed with half the data.
//
// Parameters:
//   analysis [in] - the WFP analysis
//   verbose  [in] - adds callouts, sublayers, providers and filtersWithoutProviderCount; they are absent otherwise
//
void
WriteWfpAnalysisJson(const WfpAnalysisResult& analysis, bool verbose)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto sublayersInJsonOrder = GetWfpSublayersInJsonOrder(analysis.sublayers);
	const auto providersInJsonOrder = GetWfpProvidersInJsonOrder(analysis.providers);

	const auto collection = GetJsonWfpCollectionObject(analysis);
	const bool collectionFailed = collection.GetNamedString(L"status") == L"failed";

	JsonObject data;
	data.SetNamedValue(L"collection", collection);
	data.SetNamedValue(L"summary", GetJsonWfpSummaryObject(analysis, sublayersInJsonOrder, providersInJsonOrder));
	if (verbose)
	{
		JsonArray callouts;
		for (const auto& callout : analysis.callouts)
		{
			callouts.Append(GetJsonWfpCalloutObject(callout));
		}

		JsonArray sublayers;
		for (const auto* sublayer : sublayersInJsonOrder)
		{
			sublayers.Append(GetJsonWfpSublayerObject(*sublayer));
		}

		JsonArray providers;
		for (const auto* provider : providersInJsonOrder)
		{
			providers.Append(GetJsonWfpProviderObject(*provider));
		}

		data.SetNamedValue(L"callouts", callouts);
		data.SetNamedValue(L"sublayers", sublayers);
		data.SetNamedValue(L"providers", providers);
		data.SetNamedValue(L"filtersWithoutProviderCount", GetJsonCount(analysis.filtersWithoutProviderCount));
	}

	// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
	JsonObject result = GetJsonResultObject(L"analyze_wfp");
	result.SetNamedValue(L"data", data);
	if (collectionFailed)
	{
		result.SetNamedValue(L"status", String(L"failed"));
	}
}

namespace
{
// the profile token firewallProfiles uses; only a single target profile has one
PCWSTR
ShieldsUpProfileJsonName(NET_FW_PROFILE_TYPE2 profile)
{
	switch (profile)
	{
	case NET_FW_PROFILE2_PUBLIC:
		return L"public";
	case NET_FW_PROFILE2_PRIVATE:
		return L"private";
	case NET_FW_PROFILE2_DOMAIN:
		return L"domain";
	default:
		THROW_HR_MSG(E_UNEXPECTED, "Unknown Shields Up target profile.");
	}
}

PCWSTR
ShieldsUpSetOperationName(ShieldsUpSetOperation operation)
{
	switch (operation)
	{
	case ShieldsUpSetOperation::CreatePolicy:
		return L"CoCreateInstance(NetFwPolicy2)";
	case ShieldsUpSetOperation::PutBlockAllInboundTraffic:
		return L"INetFwPolicy2::put_BlockAllInboundTraffic";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown Shields Up set operation.");
}

PCWSTR
ShieldsUpObservationName(ShieldsUpObservation observation)
{
	switch (observation)
	{
	case ShieldsUpObservation::Observed:
		return L"observed";
	case ShieldsUpObservation::Unavailable:
		return L"unavailable";
	case ShieldsUpObservation::NotCollected:
		return L"not_collected";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown Shields Up observation.");
}
} // namespace

//
// WriteShieldsUpChangeJson
//
// Adds the change to the shields_up_change result's data: the requested state, the target profiles, and each
// profile's set outcome and observed state. The change object is built completely before it is added, so an
// exception leaves the result partial (IsJsonResultComplete) with no change. The change is failed when no target
// profile was set, completed when every set succeeded and every target's state was observed, and partial otherwise;
// a failed change marks the result failed.
//
// A winrt::hresult_error from the JSON calls is rethrown as a WIL exception, which RunFwDiagnose catches, so the
// report is still written.
//
// Parameters:
//   change [in] - the change with its readback (GetShieldsUpChangeResult)
//
void
WriteShieldsUpChangeJson(const ShieldsUpChangeResult& change)
try
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	bool anySetSucceeded = false;
	bool allCompleted = true;
	JsonArray targetProfiles;
	JsonArray profiles;
	for (const auto& profile : change.profiles)
	{
		const auto* profileName = ShieldsUpProfileJsonName(profile.profile);
		targetProfiles.Append(String(profileName));

		const bool setSucceeded = profile.setStatus == ShieldsUpSetStatus::Succeeded;
		anySetSucceeded = anySetSucceeded || setSucceeded;
		allCompleted = allCompleted && setSucceeded && profile.observation == ShieldsUpObservation::Observed;

		JsonObject setOutcome;
		setOutcome.SetNamedValue(L"status", String(setSucceeded ? L"succeeded" : L"failed"));
		setOutcome.SetNamedValue(L"operation", String(ShieldsUpSetOperationName(profile.operation)));
		if (setSucceeded)
		{
			setOutcome.SetNamedValue(L"error", JsonValue::CreateNullValue());
		}
		else
		{
			setOutcome.SetNamedValue(L"error", GetJsonErrorObject(profile.error));
		}

		JsonObject entry;
		entry.SetNamedValue(L"profile", String(profileName));
		entry.SetNamedValue(L"setOutcome", setOutcome);
		// a state that was not observed is unknown, never false
		if (profile.observation == ShieldsUpObservation::Observed && profile.observedState.has_value())
		{
			entry.SetNamedValue(L"observedState", JsonValue::CreateBooleanValue(*profile.observedState));
		}
		else
		{
			entry.SetNamedValue(L"observedState", JsonValue::CreateNullValue());
		}
		entry.SetNamedValue(L"observedStateStatus", String(ShieldsUpObservationName(profile.observation)));
		profiles.Append(entry);
	}

	const bool changeFailed = !anySetSucceeded;
	JsonObject changeObject;
	changeObject.SetNamedValue(L"status", String(changeFailed ? L"failed" : allCompleted ? L"completed" : L"partial"));
	changeObject.SetNamedValue(L"setting", String(L"blockAllInboundTraffic"));
	changeObject.SetNamedValue(L"friendlyName", String(L"Shields-Up"));
	changeObject.SetNamedValue(L"requestedState", JsonValue::CreateBooleanValue(change.requestedState));
	changeObject.SetNamedValue(L"targetProfiles", targetProfiles);
	changeObject.SetNamedValue(L"profiles", profiles);

	// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
	JsonObject result = GetJsonResultObject(L"shields_up_change");
	result.GetNamedObject(L"data").SetNamedValue(L"change", changeObject);
	if (changeFailed)
	{
		result.SetNamedValue(L"status", String(L"failed"));
	}
}
catch (const winrt::hresult_error& ex)
{
	// RunFwDiagnose catches only WIL and standard exceptions
	THROW_HR_MSG(static_cast<HRESULT>(ex.code()), "%ls", ex.message().c_str());
}