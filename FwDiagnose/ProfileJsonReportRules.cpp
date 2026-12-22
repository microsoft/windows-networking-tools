// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"

using namespace ProfileJsonReportInternal;

namespace
{
JsonObject
GetJsonCleanupCountsObject(const CleanupCounts& counts)
{
	JsonObject object;
	object.SetNamedValue(L"candidateRuleCount", JsonCount(counts.candidate));
	object.SetNamedValue(L"attemptedCount", JsonCount(counts.attempted));
	object.SetNamedValue(L"succeededCount", JsonCount(counts.succeeded));
	object.SetNamedValue(L"failedCount", JsonCount(counts.failed));
	object.SetNamedValue(L"declinedCount", JsonCount(counts.declined));
	object.SetNamedValue(L"skippedCount", JsonCount(counts.skipped));
	return object;
}

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
JsonObject
GetJsonCleanupSummaryObject(JsonCommand command)
{
	auto data = JsonReport::Active().Result(command).GetNamedObject(L"data");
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
	case CleanupReason::MissingPackageFamilyName:
		return L"missing_package_family_name";
	case CleanupReason::Duplicate:
		return L"duplicate";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown cleanup reason.");
}

PCWSTR
AppContainerCoverageName(AppContainerCoverage coverage)
{
	switch (coverage)
	{
	case AppContainerCoverage::NotNeeded:
		return L"not_needed";
	case AppContainerCoverage::Complete:
		return L"complete";
	case AppContainerCoverage::Unresolved:
		return L"unresolved";
	}
	THROW_HR_MSG(E_UNEXPECTED, "Unknown AppContainer coverage.");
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
} // namespace

void
WriteFirewallProfileJson(const FirewallProfileData& profile, JsonCommand command)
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

	const auto profileName = name.has_value() ? String(canonical) : JsonValue::CreateNullValue();
	JsonObject output;
	output.SetNamedValue(L"profile", profileName);
	output.SetNamedValue(L"displayName", JsonNullable(name));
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

	const auto diagnostics = ToJsonArray(
	    profile.diagnostics,
	    [&profileName](const FirewallProfileDiagnostic& recorded)
	    {
		    return ProfilePropertyDiagnostic(recorded, profileName).ToJson();
	    });
	output.SetNamedValue(L"diagnostics", diagnostics);
	SetJsonStatus(output, diagnostics.Size() == 0 ? JsonStatus::Completed : JsonStatus::Partial);

	JsonReport::Active().Result(command).GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").Append(output);
}

void
WriteFirewallRuleStatusJson(
    const FirewallPolicyObjects& policy,
    size_t noErrorCount,
    const RuleStatusCategories& categories,
    JsonCommand command,
    RuleStatusAnalysis analysisMode)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto store = NewJsonStoreRecord(policy);

	// diagnostics is written only where it can be filled: a store whose rules were not loaded, and an analyzed
	// store, which an interruption can add a diagnostic to (WriteStoreInterruptedJson adds the key to the others)
	if (policy.store_type == FW_STORE_TYPE_GP_RSOP && policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		SetJsonStatus(store, JsonStatus::NotPresent);
	}
	else if (FAILED(policy.load_result))
	{
		store.SetNamedValue(L"diagnostics", JsonArray{});
		SetJsonStoreLoadFailure(store, policy, L"status analysis");
	}
	else if (analysisMode == RuleStatusAnalysis::NotPerformed && !policy.normalizedRules.empty())
	{
		SetJsonStatus(store, JsonStatus::Skipped);
		store.SetNamedValue(L"reason", String(L"store_cannot_be_modified_locally"));
	}
	else
	{
		SetJsonStatus(store, JsonStatus::Completed);
		if (analysisMode == RuleStatusAnalysis::NotPerformed)
		{
			store.SetNamedValue(L"ruleCount", JsonValue::CreateNumberValue(0));
		}
		else
		{
			store.SetNamedValue(L"diagnostics", JsonArray{});
			JsonObject analysis;
			analysis.SetNamedValue(L"totalRuleCount", JsonCount(policy.normalizedRules.size()));
			analysis.SetNamedValue(L"errorRuleCount", JsonCount(policy.normalizedRules.size() - noErrorCount));

			const auto verbose = JsonReport::Active().Verbose();
			JsonArray outputCategories;
			for (const auto* entry :
			     {&categories.partiallyIgnored,
			      &categories.ignored,
			      &categories.parsingError,
			      &categories.semanticError,
			      &categories.runtimeError,
			      &categories.unknown})
			{
				if (entry->rules.empty())
				{
					continue;
				}

				JsonObject category;
				category.SetNamedValue(L"category", String(entry->name));
				category.SetNamedValue(L"count", JsonCount(entry->rules.size()));
				if (verbose)
				{
					category.SetNamedValue(
					    L"rules",
					    ToJsonArray(
					        entry->rules,
					        [entry](const NormalizedFirewallRule* rule)
					        {
						        auto detail = NewRuleEntry(*rule, PackageIdentityOutput::Include);
						        JsonObject status;
						        status.SetNamedValue(L"code", JsonValue::CreateNumberValue(rule->fw_rule->Status));
						        status.SetNamedValue(L"state", String(entry->name));
						        detail.SetNamedValue(L"status", status);
						        detail.SetNamedValue(
						            L"statusHex",
						            String(std::format(L"0x{:08X}", static_cast<uint32_t>(rule->fw_rule->Status))));
						        return detail;
					        }));
				}

				outputCategories.Append(category);
			}

			analysis.SetNamedValue(L"categories", outputCategories);
			store.SetNamedValue(L"ruleDetails", analysis);
		}
	}
	JsonReport::Active().AppendStore(command, store);
}

void
WriteApplicationAnalysisJson(
    const FirewallPolicyObjects& policy, const ApplicationAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto ruleEntry = [](const ApplicationRuleFinding& finding)
	{
		auto entry = NewRuleEntry(finding, PackageIdentityOutput::Include);
		entry.SetNamedValue(L"application", JsonNullable(finding.application));
		const auto setFailure = [&](PCWSTR reason, PCWSTR operation)
		{
			entry.SetNamedValue(L"reason", String(reason));
			entry.SetNamedValue(L"operation", String(operation));
			entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
		};
		switch (finding.reason)
		{
		case ApplicationFindingReason::PerUserEnvironmentVariable:
		{
			entry.SetNamedValue(L"reason", String(L"per_user_environment_variable"));
			break;
		}
		case ApplicationFindingReason::FileLookupFailed:
		{
			setFailure(L"file_lookup_failed", L"FindFirstFileExW");
			break;
		}
		case ApplicationFindingReason::EnvironmentExpansionFailed:
		{
			setFailure(L"environment_expansion_failed", L"ExpandEnvironmentStringsW");
			break;
		}
		case ApplicationFindingReason::ServiceProfileEnvironmentVariable:
		{
			// the list name already states why these rules are reported
			break;
		}
		}
		return entry;
	};

	SectionWriter section;
	if (analysis.fileCheck == ApplicationFileCheck::SkippedWow64Redirection)
	{
		section.Skip(L"wow64_redirection");
	}
	else if (!analysis.uncheckedApplicationRules.empty())
	{
		// a rule whose file could not be checked leaves part of the analysis undone
		section.MarkPartial();
	}

	section.SetCount(L"applicationRuleCount", analysis.applicationRuleCount);
	section.SetCount(L"perUserVariableRuleCount", analysis.perUserVariableRuleCount);
	section.AddCountedList(
	    L"serviceProfileVariableRuleCount",
	    L"serviceProfileVariableRules",
	    ListOutput::Always,
	    analysis.serviceProfileVariableRules,
	    ruleEntry);
	section.AddCountedList(
	    L"uncheckedApplicationRuleCount",
	    L"uncheckedApplicationRules",
	    ListOutput::Always,
	    analysis.uncheckedApplicationRules,
	    ruleEntry);
	section.AddCountedList(
	    L"missingApplicationRuleCount",
	    L"missingApplicationRules",
	    ListOutput::VerboseOnly,
	    analysis.missingApplicationRules,
	    ruleEntry);
	section.WriteTo(command, policy.store_type, L"applicationAnalysis");
}

void
WritePackageAnalysisJson(const FirewallPolicyObjects& policy, const PackageAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	SectionWriter section;
	if (FAILED(analysis.packagesLoadResult))
	{
		section.Fail(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"app_packages_not_loaded",
		     .message = L"Installed app packages could not be loaded, so no rule's package references were checked.",
		     .operation = GetAppPackagesLoadOperation(analysis.packagesLoadOperation),
		     .subject = JsonSubject({{L"property", String(L"installedPackages")}}),
		     .error = DiagnosticError::Of(analysis.packagesLoadResult)});
		section.WriteTo(command, policy.store_type, L"packageAnalysis");
		return;
	}

	// a package whose SID could not be derived from its family name, or a failed AppContainer enumeration, leaves
	// packageAnalysis partial
	if (analysis.packageIdFailed || !analysis.sidFailures.empty() || FAILED(analysis.appContainersLoadResult))
	{
		section.MarkPartial();
	}

	section.SetCount(L"packageIdRuleCount", analysis.packageIdRuleCount);
	section.SetCount(L"packageFamilyNameRuleCount", analysis.packageFamilyNameRuleCount);
	section.SetCount(L"missingPackageFamilyNameShapeRuleCount", analysis.missingPackageFamilyNameShapeRuleCount);
	const auto addMissingRules = [&](PackageReference reference, PCWSTR countKey, PCWSTR listKey, PCWSTR packageKey)
	{
		section.AddCountedList(
		    countKey,
		    listKey,
		    ListOutput::VerboseOnly,
		    analysis.missingPackageRules | std::views::filter(
		                                       [reference](const PackageRuleFinding& finding)
		                                       {
			                                       return finding.reference == reference;
		                                       }),
		    [packageKey](const PackageRuleFinding& finding)
		    {
			    auto entry = NewRuleEntry(finding, PackageIdentityOutput::Include);
			    entry.SetNamedValue(packageKey, JsonNullable(finding.package));
			    return entry;
		    });
	};
	addMissingRules(PackageReference::PackageId, L"missingPackageIdRuleCount", L"missingPackageIdRules", L"packageId");
	addMissingRules(
	    PackageReference::PackageFamilyName,
	    L"missingPackageFamilyNameRuleCount",
	    L"missingPackageFamilyNameRules",
	    L"packageFamilyName");
	section.AddCountedList(
	    L"matchedAppContainerRuleCount",
	    L"matchedAppContainerRules",
	    ListOutput::VerboseOnly,
	    analysis.matchedAppContainerRules,
	    [](const MatchedAppContainerRule& matched)
	    {
		    auto entry = NewRuleEntry(matched, PackageIdentityOutput::Include);
		    entry.SetNamedValue(
		        L"matchedReferences",
		        ToJsonArray(
		            matched.matchedReferences,
		            [](PackageReference reference)
		            {
			            return String(
			                reference == PackageReference::PackageId ? L"package_id" : L"package_family_name");
		            }));
		    entry.SetNamedValue(L"appContainerName", String(matched.appContainerName));
		    entry.SetNamedValue(L"appContainerSid", String(matched.appContainerSid));
		    entry.SetNamedValue(L"userSid", JsonNullable(matched.userSid));
		    entry.SetNamedValue(L"packageFullName", JsonNullable(matched.packageFullName));
		    entry.SetNamedValue(
		        L"binaries",
		        ToJsonArray(
		            matched.binaries,
		            [](const std::wstring& path)
		            {
			            return String(path);
		            }));
		    return entry;
	    });

	for (const auto& failure : analysis.sidFailures)
	{
		section.AddDiagnostic(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"app_container_sid_not_derived",
		     .message = L"The app-container SID could not be derived from this installed package's family name, so "
		                L"rules naming it by package ID are reported as referencing a missing package.",
		     .operation = GetAppContainerSidOperation(failure.step),
		     .subject = JsonSubject(
		         {{L"property", String(L"installedPackages")}, {L"packageFamilyName", String(failure.packageName)}}),
		     .error = DiagnosticError::Of(failure.error)});
	}
	if (FAILED(analysis.appContainersLoadResult))
	{
		section.AddDiagnostic(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"app_container_enumeration_failed",
		     .message = L"Registered AppContainers could not be enumerated, so unmatched package references were not "
		                L"checked against registered AppContainers.",
		     .operation = GetAppContainerEnumerationOperation(analysis.appContainersLoadOperation),
		     .subject = JsonSubject({{L"property", String(L"packageAnalysis")}}),
		     .error = DiagnosticError::Of(analysis.appContainersLoadResult)});
	}

	section.WriteTo(command, policy.store_type, L"packageAnalysis");
}

void
WriteUserOwnerAnalysisJson(const FirewallPolicyObjects& policy, const UserOwnerAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	SectionWriter section;
	// a failed local-profile check or an owner lookup that failed operationally leaves part of the analysis undone
	if (analysis.localProfileCheck == LocalProfileCheck::Failed || !analysis.uncheckedSidRules.empty())
	{
		section.MarkPartial();
	}
	section.SetCount(L"localUserOwnerRuleCount", analysis.localUserOwnerRuleCount);
	const auto localProfilesSubject = []()
	{
		return JsonSubject({{L"property", String(L"localProfiles")}});
	};
	switch (analysis.localProfileCheck)
	{
	case LocalProfileCheck::NotApplicable:
	{
		section.Set(L"localProfileCheck", String(L"not_applicable"));
		// only the isolation stores are checked: Windows re-creates their rules for profiles that come back
		section.Set(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(false));
		break;
	}
	case LocalProfileCheck::Completed:
	{
		section.Set(L"localProfileCheck", String(L"completed"));
		section.Set(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(true));
		section.SetCount(L"missingLocalProfileRuleCount", analysis.missingLocalProfileRules.size());
		// in registry enumeration order
		for (const auto& failure : analysis.localProfileNameFailures)
		{
			auto subject = localProfilesSubject();
			subject.SetNamedValue(L"localProfileSid", String(failure.sid));
			section.AddDiagnostic(
			    {.severity = DiagnosticSeverity::Info,
			     .code = L"local_profile_name_not_resolved",
			     .message =
			         L"The local profile's ProfileList key did not resolve to an account name; a rule owner whose "
			         L"account name resolved and that matches localProfileSid is not reported as missing a local "
			         L"profile.",
			     .operation = GetUserOwnerLookupApiName(failure.step),
			     .subject = subject,
			     .error = DiagnosticError::Of(failure.error)});
		}
		break;
	}
	case LocalProfileCheck::Failed:
	{
		section.Set(L"localProfileCheck", String(L"failed"));
		section.Set(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(true));
		section.AddDiagnostic(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"local_profiles_not_read",
		     .message = L"The local profile list could not be read from the registry, so no rule owner was checked for "
		                L"a local profile.",
		     .operation = GetLocalProfilesReadOperation(analysis.localProfilesReadOperation),
		     .subject = localProfilesSubject(),
		     .error = DiagnosticError::Of(analysis.localProfilesReadResult)});
		break;
	}
	}

	const auto newEntry = [](const auto& finding)
	{
		auto entry = NewRuleEntry(finding, PackageIdentityOutput::Include);
		entry.SetNamedValue(L"localUserOwnerSid", JsonNullable(finding.localUserOwnerSid));
		return entry;
	};
	// written in summary output too: these rules were not checked and are never deleted
	section.AddCountedList(
	    L"uncheckedSidRuleCount",
	    L"uncheckedSidRules",
	    ListOutput::Always,
	    analysis.uncheckedSidRules,
	    [&newEntry](const UnresolvedSidFinding& finding)
	    {
		    auto entry = newEntry(finding);
		    entry.SetNamedValue(L"operation", JsonNullable(GetUserOwnerLookupApiName(finding.reason)));
		    entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
		    return entry;
	    });
	section.AddCountedList(
	    L"unresolvedSidRuleCount",
	    L"unresolvedSidRules",
	    ListOutput::VerboseOnly,
	    analysis.unresolvedSidRules,
	    [&newEntry](const UnresolvedSidFinding& finding)
	    {
		    auto entry = newEntry(finding);
		    entry.SetNamedValue(
		        L"reason",
		        String(
		            finding.reason == UserOwnerResolveFailure::InvalidSidString ? L"invalid_sid_string"
		                                                                        : L"account_lookup_failed"));
		    entry.SetNamedValue(L"error", GetJsonErrorObject(finding.error));
		    return entry;
	    });
	// the count is written only when the check ran (above), but the list with every verbose report
	section.AddList(
	    L"missingLocalProfileRules",
	    ListOutput::VerboseOnly,
	    analysis.missingLocalProfileRules,
	    [&newEntry](const MissingLocalProfileFinding& finding)
	    {
		    auto entry = newEntry(finding);
		    entry.SetNamedValue(L"domain", JsonNullable(finding.domain));
		    entry.SetNamedValue(L"user", JsonNullable(finding.user));
		    return entry;
	    });

	section.WriteTo(command, policy.store_type, L"userOwnerAnalysis");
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
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
// Rule IDs are written only for verbose reports. On failure the section has a diagnostic
// instead of the rankings.
//
void
WriteFilterRankingsJson(const FirewallPolicyObjects& policy, const FilterRankings& rankings, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	SectionWriter section;
	// rules are linked to filters only by display name, and the filters come from every store
	section.Set(L"correlationMethod", String(L"rule_name"));
	section.Set(L"filterScope", String(L"all_wfp_filters"));
	if (FAILED(rankings.filtersLoadResult))
	{
		section.Fail(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"wfp_filters_not_loaded",
		     .message = L"The WFP filters could not be read, so no rule was ranked by filter count.",
		     .operation = GetFiltersLoadOperation(rankings),
		     .subject = JsonSubject({{L"property", String(L"wfpFilters")}}),
		     .error = DiagnosticError::Of(rankings.filtersLoadResult)});
		section.WriteTo(command, policy.store_type, L"filterRankings");
		return;
	}

	const auto ranking = [verbose = section.Verbose()](const std::vector<RankedRuleName>& ruleNames)
	{
		return ToJsonArray(
		    ruleNames,
		    [verbose](const RankedRuleName& ruleName)
		    {
			    JsonObject entry;
			    entry.SetNamedValue(L"ruleName", String(ruleName.ruleName));
			    entry.SetNamedValue(L"ruleCount", JsonCount(ruleName.ruleCount));
			    entry.SetNamedValue(L"filterCount", JsonCount(ruleName.filterCount));
			    entry.SetNamedValue(L"filterConditionCount", JsonCount(ruleName.filterConditionCount));
			    if (verbose)
			    {
				    entry.SetNamedValue(
				        L"ruleIds",
				        ToJsonArray(
				            ruleName.ruleIds,
				            [](PCWSTR ruleId)
				            {
					            return JsonNullable(ruleId);
				            }));
			    }
			    return entry;
		    });
	};
	section.SetCount(L"limit", rankings.limit);
	section.Set(L"byFilterCount", ranking(rankings.byFilterCount));
	section.Set(L"byFilterConditionCount", ranking(rankings.byFilterConditionCount));
	section.WriteTo(command, policy.store_type, L"filterRankings");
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
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
// The sets of duplicate rules are written only for verbose reports.
//
void
WriteDuplicateAnalysisJson(const FirewallPolicyObjects& policy, const DuplicateAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	SectionWriter section;
	// the fields RuleDetailsComparison does not compare
	section.Set(L"ignoredFields", StringArray({L"ruleId", L"name", L"description", L"schemaVersion"}));
	section.SetCount(L"duplicateRuleCount", analysis.duplicateRuleCount);
	section.AddCountedList(
	    L"duplicateSetCount",
	    L"duplicateSets",
	    ListOutput::VerboseOnly,
	    analysis.duplicateSets,
	    [](const DuplicateRuleSet& set)
	    {
		    const std::ranges::subrange rules{set.duplicate_rule_begin, set.duplicate_rule_end};
		    JsonObject entry;
		    entry.SetNamedValue(L"ruleCount", JsonCount(rules.size()));
		    // every rule in a set has the same application
		    entry.SetNamedValue(
		        L"application",
		        JsonNullIfEmpty(set.duplicate_rule_begin->fw_rule->wszLocalApplication));
		    entry.SetNamedValue(
		        L"rules",
		        ToJsonArray(
		            rules,
		            [](const NormalizedFirewallRule& rule)
		            {
			            return NewRuleEntry(rule, PackageIdentityOutput::Include);
		            }));
		    return entry;
	    });
	section.WriteTo(command, policy.store_type, L"duplicateAnalysis");
}

//
// WriteUserAnalysisJson
//
// Adds userAnalysis to the store's record in the JSON report: the per-target counts and local-user
// authorization count across all rules in the store. Does nothing when JSON output is not enabled.
//
// Parameters:
//   policy   [in] - the store whose record WriteFirewallRuleStatusJson already wrote
//   analysis [in] - the result of AnalyzeRuleTargets for the store's rules
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
void
WriteUserAnalysisJson(const FirewallPolicyObjects& policy, const RuleTargetAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto targetCount = [&analysis](InboundRuleTarget target) noexcept
	{
		return analysis.targetRuleCounts[static_cast<size_t>(target)];
	};

	SectionWriter section;
	section.SetCount(L"ruleCount", analysis.ruleCount);
	section.SetCount(L"applicationRuleCount", targetCount(InboundRuleTarget::Application));
	section.SetCount(L"systemRuleCount", targetCount(InboundRuleTarget::System));
	section.SetCount(L"serviceRuleCount", targetCount(InboundRuleTarget::Service));
	section.SetCount(L"noApplicationOrServiceRuleCount", targetCount(InboundRuleTarget::NoApplicationOrService));
	section.SetCount(L"localUserRuleCount", analysis.localUserRuleCount);
	section.WriteTo(command, policy.store_type, L"userAnalysis");
}

//
// WriteInboundProfileAnalysisJson
//
// Adds inboundRuleAnalysis to the store's record in the JSON report: the same groups and counts the console
// prints, and for verbose reports the same rule lists with the same rule contents and matches. Does nothing
// when JSON output is not enabled.
//
// Parameters:
//   policy   [in] - the store whose record WriteFirewallRuleStatusJson already wrote
//   analysis [in] - the result of AnalyzeInboundProfiles for the store's rules
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
void
WriteInboundProfileAnalysisJson(
    const FirewallPolicyObjects& policy, const InboundProfileAnalysis& analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	JsonObject comparisonPolicy;
	comparisonPolicy.SetNamedValue(
	    L"matchedClassification",
	    String(InboundClassificationJsonName(InboundProfileClassification::IncludesPublic)));
	// the fields the comparison does not compare; the remaining text is compared without regard to case
	comparisonPolicy.SetNamedValue(
	    L"ignoredFields",
	    StringArray({L"ruleId", L"name", L"description", L"schemaVersion", L"profiles", L"enabled"}));
	comparisonPolicy.SetNamedValue(L"sameTargetCategory", JsonValue::CreateBooleanValue(true));
	JsonObject privateOnlyIgnored;
	privateOnlyIgnored.SetNamedValue(
	    L"classification",
	    String(InboundClassificationJsonName(InboundProfileClassification::PrivateOnly)));
	privateOnlyIgnored.SetNamedValue(L"fields", StringArray({L"localSubnetAddressKeyword"}));
	JsonArray additionallyIgnored;
	additionallyIgnored.Append(privateOnlyIgnored);
	comparisonPolicy.SetNamedValue(L"additionallyIgnored", additionallyIgnored);

	SectionWriter section;
	section.Set(L"comparisonPolicy", comparisonPolicy);
	section.SetCount(L"totalRuleCount", analysis.totalRuleCount);
	section.SetCount(L"excludedDeletedRuleCount", analysis.excludedDeletedRuleCount);

	const auto ruleEntry = [](const InboundRuleEntry& entry, bool equivalentToPublic)
	{
		const auto& rule = *entry.rule;
		auto ruleEntry = NewRuleEntry(rule, PackageIdentityOutput::Include);
		const PCWSTR localUserOwner = rule.fw_rule->wszLocalUserOwner;
		if (localUserOwner && localUserOwner[0] != L'\0')
		{
			ruleEntry.SetNamedValue(L"localUserOwnerSid", String(localUserOwner));
			// an expected outcome is a finding, shown by contents.user; only an operational failure is a failed
			// resolution
			if (rule.resolve_name_failure != UserOwnerResolveFailure::None &&
			    GetUserOwnerLookupFailureKind(rule.resolve_name_failure, rule.resolve_name_error) ==
			        LookupFailureKind::OperationalError)
			{
				ruleEntry.SetNamedValue(
				    L"userResolution",
				    GetJsonResolutionObject(
				        L"failed",
				        LocalUserOwnerNotResolved(
				            localUserOwner,
				            GetUserOwnerLookupApiName(rule.resolve_name_failure),
				            rule.resolve_name_error)));
			}
		}
		ruleEntry.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(rule.is_rule_enabled));
		ruleEntry.SetNamedValue(
		    L"action",
		    String(rule.fw_rule->Action == FW_RULE_ACTION_ALLOW_BYPASS ? L"allow_bypass" : L"allow"));
		ruleEntry.SetNamedValue(L"targetsLocalUser", JsonValue::CreateBooleanValue(rule.RuleTargetsLocalUser()));
		JsonObject contents;
		for (const auto& field : entry.contents)
		{
			contents.SetNamedValue(field.jsonKey, String(field.value));
		}
		ruleEntry.SetNamedValue(L"contents", contents);
		if (equivalentToPublic)
		{
			// each matched rule is also an entry of the includes_public group, which reports its derivation
			ruleEntry.SetNamedValue(
			    L"matchedPublicRules",
			    ToJsonArray(
			        entry.matchedPublicRules,
			        [](const auto& match)
			        {
				        auto matchEntry = NewRuleEntry(*match.publicRule, PackageIdentityOutput::Omit);
				        matchEntry.SetNamedValue(
				            L"enabled",
				            JsonValue::CreateBooleanValue(match.publicRule->is_rule_enabled));
				        matchEntry.SetNamedValue(
				            L"matchIgnoredLocalSubnet",
				            JsonValue::CreateBooleanValue(match.matchIgnoredLocalSubnet));
				        return matchEntry;
			        }));
		}
		return ruleEntry;
	};

	section.AddList(
	    L"groups",
	    ListOutput::Always,
	    analysis.groups,
	    [&ruleEntry, verbose = section.Verbose()](const InboundRuleGroup& group)
	    {
		    const bool equivalentToPublic = group.classification == InboundProfileClassification::EquivalentToPublic;
		    const auto targetCount = [&group](InboundRuleTarget target)
		    {
			    return JsonCount(group.targetRuleCounts[static_cast<size_t>(target)]);
		    };
		    JsonObject groupEntry;
		    groupEntry.SetNamedValue(L"classification", String(InboundClassificationJsonName(group.classification)));
		    groupEntry.SetNamedValue(L"ruleCount", JsonCount(group.RuleCount()));
		    groupEntry.SetNamedValue(L"enabledRuleCount", JsonCount(group.enabledRuleCount));
		    groupEntry.SetNamedValue(L"disabledRuleCount", JsonCount(group.disabledRuleCount));
		    groupEntry.SetNamedValue(L"allowRuleCount", JsonCount(group.allowRuleCount));
		    groupEntry.SetNamedValue(L"allowBypassRuleCount", JsonCount(group.allowBypassRuleCount));
		    groupEntry.SetNamedValue(L"applicationRuleCount", targetCount(InboundRuleTarget::Application));
		    groupEntry.SetNamedValue(L"systemRuleCount", targetCount(InboundRuleTarget::System));
		    groupEntry.SetNamedValue(L"serviceRuleCount", targetCount(InboundRuleTarget::Service));
		    groupEntry.SetNamedValue(
		        L"noApplicationOrServiceRuleCount",
		        targetCount(InboundRuleTarget::NoApplicationOrService));
		    groupEntry.SetNamedValue(L"localUserRuleCount", JsonCount(group.localUserRuleCount));
		    if (equivalentToPublic)
		    {
			    groupEntry.SetNamedValue(
			        L"onlyMatchesIgnoredLocalSubnetCount",
			        JsonCount(group.onlyMatchesIgnoredLocalSubnetCount));
		    }

		    if (verbose)
		    {
			    // the rules are ordered by target, so each target's rules are contiguous
			    JsonArray ruleLists;
			    std::optional<InboundRuleTarget> listTarget;
			    JsonArray rules{nullptr};
			    for (const auto& entry : group.rules)
			    {
				    if (listTarget != entry.target)
				    {
					    listTarget = entry.target;
					    rules = JsonArray{};
					    JsonObject ruleList;
					    ruleList.SetNamedValue(L"target", String(InboundRuleTargetJsonName(entry.target)));
					    ruleList.SetNamedValue(L"rules", rules);
					    ruleLists.Append(ruleList);
				    }
				    rules.Append(ruleEntry(entry, equivalentToPublic));
			    }
			    groupEntry.SetNamedValue(L"ruleLists", ruleLists);
		    }
		    return groupEntry;
	    });

	section.WriteTo(command, policy.store_type, L"inboundRuleAnalysis");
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
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
void
WriteRuleTextResolutionFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<RuleTextResolutionFailure>& failures, JsonCommand command)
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
		entry.SetNamedValue(L"ruleId", JsonNullable(failure.ruleId));
		entry.SetNamedValue(L"field", String(failure.field == RuleTextField::Name ? L"name" : L"description"));
		entry.SetNamedValue(L"raw", JsonNullable(failure.resolution.raw));
		entry.SetNamedValue(L"diagnostic", RuleTextNotResolved(failure.field, failure.resolution).ToJson());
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
//   command  [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//
void
WritePropertyFailuresJson(
    const FirewallPolicyObjects& policy, const std::vector<PropertyFailure>& failures, JsonCommand command)
{
	if (!ProfileJsonReportEnabled() || policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
	{
		return;
	}

	const auto store = JsonReport::Active().Store(command, policy.store_type);
	JsonArray entries = store.HasKey(L"propertyFailures") ? store.GetNamedArray(L"propertyFailures") : JsonArray{};
	for (const auto& failure : failures)
	{
		const bool packageId = failure.property == DerivedProperty::PackageId;
		JsonObject entry;
		entry.SetNamedValue(L"ruleId", JsonNullable(failure.ruleId));
		entry.SetNamedValue(L"property", String(packageId ? L"packageId" : L"localUserOwner"));
		entry.SetNamedValue(L"raw", String(failure.raw));
		entry.SetNamedValue(
		    L"diagnostic",
		    (packageId ? PackageIdNotDerived(failure.raw, failure.operation, failure.error)
		               : LocalUserOwnerNotResolved(failure.raw, failure.operation, failure.error))
		        .ToJson());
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
//   command      [in] - the JSON command the store record belongs to, JsonCommand::CleanRules
//   interruption [in] - S_OK when every deletion phase ran; otherwise the error that stopped the store,
//                       which marks the section partial
//
// The section is the same with and without -verbose, except that a missing_package_not_confirmed diagnostic's
// subject includes ruleIds only when -verbose is set.
//
void
WriteCleanupJson(
    const FirewallPolicyObjects& policy, const StoreCleanup& cleanup, JsonCommand command, HRESULT interruption)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto recordEntry = [](const RuleDeletionRecord& record)
	{
		auto entry = NewRuleEntry(record, PackageIdentityOutput::Include);
		entry.SetNamedValue(L"outcome", String(DeletionOutcomeName(record.outcome)));
		const bool failed = record.outcome == DeletionOutcome::Failed;
		entry.SetNamedValue(
		    L"operation",
		    failed ? String(GetDeletionOperation(record.operation)) : JsonValue::CreateNullValue());
		entry.SetNamedValue(
		    L"error",
		    failed ? IJsonValue(GetJsonErrorObject(record.error)) : IJsonValue(JsonValue::CreateNullValue()));
		return entry;
	};
	const auto duplicateAction = [&recordEntry](const CleanupAction& action, const JsonObject& entry)
	{
		entry.SetNamedValue(L"action", String(L"delete_duplicates"));
		entry.SetNamedValue(L"ruleCount", JsonCount(action.rules.size()));
		// every rule in a set has the same application
		const auto* application = action.rules.empty() ? nullptr : &action.rules.front().application;
		entry.SetNamedValue(
		    L"application",
		    application && application->has_value() ? JsonNullIfEmpty(**application) : JsonValue::CreateNullValue());

		if (action.keepChoice.has_value())
		{
			const auto& choices = action.keepChoice->choices;
			const auto& choiceRuleIds = action.keepChoice->choiceRuleIds;
			JsonObject keepChoice;
			keepChoice.SetNamedValue(
			    L"choices",
			    ToJsonArray(
			        choices,
			        [](const auto& choice)
			        {
				        return String(choice);
			        }));
			// parallel to choices; null where the rule ID is null or was not recorded
			keepChoice.SetNamedValue(
			    L"choiceRuleIds",
			    ToJsonArray(
			        std::views::iota(size_t{0}, choices.size()),
			        [&choiceRuleIds](size_t choice)
			        {
				        return choice < choiceRuleIds.size() ? JsonNullable(choiceRuleIds[choice])
				                                             : JsonValue::CreateNullValue();
			        }));
			const auto& answer = action.keepChoice->answer;
			keepChoice.SetNamedValue(L"result", String(answer.has_value() ? L"chosen" : L"end_of_input"));
			keepChoice.SetNamedValue(L"answer", answer.has_value() ? JsonCount(*answer) : JsonValue::CreateNullValue());
			entry.SetNamedValue(L"keepChoice", keepChoice);
		}
		else
		{
			entry.SetNamedValue(L"keepChoice", JsonValue::CreateNullValue());
		}

		entry.SetNamedValue(
		    L"keptRule",
		    action.keptRuleIndex.has_value()
		        ? IJsonValue(NewRuleEntry(action.rules[*action.keptRuleIndex], PackageIdentityOutput::Omit))
		        : IJsonValue(JsonValue::CreateNullValue()));

		const auto succeeded =
		    std::ranges::count(action.rules, DeletionOutcome::Succeeded, &RuleDeletionRecord::outcome);
		const auto failed = std::ranges::count(action.rules, DeletionOutcome::Failed, &RuleDeletionRecord::outcome);
		entry.SetNamedValue(
		    L"outcome",
		    String(
		        succeeded + failed == 0 ? L"not_attempted"
		        : failed == 0           ? L"succeeded"
		        : succeeded == 0        ? L"failed"
		                                : L"partial"));
		entry.SetNamedValue(L"rules", ToJsonArray(action.rules, recordEntry));
	};

	const auto counts = CountCleanup(cleanup);
	SectionWriter section;
	// an interruption or a failed deletion leaves the cleanup undone
	if (FAILED(interruption) || counts.failed > 0)
	{
		section.MarkPartial();
	}
	section.Set(L"counts", GetJsonCleanupCountsObject(counts));
	if (cleanup.remainingDuplicates.has_value())
	{
		section.SetCount(L"remainingDuplicateSetCount", cleanup.remainingDuplicates->setCount);
		section.SetCount(L"remainingDuplicateRuleCount", cleanup.remainingDuplicates->ruleCount);
	}
	section.AddList(
	    L"actions",
	    ListOutput::Always,
	    cleanup.actions,
	    [&](const CleanupAction& action)
	    {
		    JsonObject entry;
		    if (action.reason == CleanupReason::Duplicate)
		    {
			    duplicateAction(action, entry);
		    }
		    else
		    {
			    const auto& record = action.rules.front();
			    entry = recordEntry(record);
			    entry.SetNamedValue(L"action", String(L"delete_rule"));
			    if (action.reason == CleanupReason::MissingApplication)
			    {
				    entry.SetNamedValue(L"application", JsonNullable(record.application));
			    }
			    else if (action.reason != CleanupReason::MissingPackageFamilyName)
			    {
				    entry.SetNamedValue(L"localUserOwnerSid", JsonNullable(record.localUserOwnerSid));
			    }
		    }
		    entry.SetNamedValue(L"reason", String(CleanupReasonName(action.reason)));
		    entry.SetNamedValue(L"decision", String(CleanupDecisionName(action.decision)));
		    entry.SetNamedValue(L"approvalSource", ApprovalSourceValue(action.approvalSource));
		    return entry;
	    });
	if (cleanup.packageNotConfirmed.has_value() && cleanup.packageNotConfirmed->ruleCount > 0)
	{
		const auto& notConfirmed = *cleanup.packageNotConfirmed;
		auto subject = JsonSubject(
		    {{L"property", String(L"cleanup")},
		     {L"ruleCount", JsonCount(notConfirmed.ruleCount)},
		     {L"coverage", String(AppContainerCoverageName(notConfirmed.coverage))}});
		if (section.Verbose())
		{
			subject.SetNamedValue(
			    L"ruleIds",
			    ToJsonArray(
			        notConfirmed.ruleIds,
			        [](const std::optional<std::wstring>& ruleId)
			        {
				        return JsonNullable(ruleId);
			        }));
		}
		section.AddDiagnostic(
		    {.severity = DiagnosticSeverity::Info,
		     .code = L"missing_package_not_confirmed",
		     .message =
		         L"Some rules flagged by package analysis were not offered for deletion because their package family "
		         L"name could not be confirmed as a package that is not installed.",
		     .operation = L"delete_missing_package_rules",
		     .subject = subject,
		     .error = DiagnosticError::IfFailed(notConfirmed.coverageError)});
	}
	if (FAILED(interruption))
	{
		section.AddDiagnostic(
		    {.severity = DiagnosticSeverity::Error,
		     .code = L"cleanup_interrupted",
		     .message = L"An error stopped the cleanup of this store; the actions taken before it are listed.",
		     .operation = L"clean_rules",
		     .subject = JsonSubject({{L"property", String(L"cleanup")}}),
		     .error = DiagnosticError::Of(interruption)});
	}
	section.WriteTo(command, policy.store_type, L"cleanup");

	auto summary = GetJsonCleanupSummaryObject(command);
	summary.SetNamedValue(
	    L"cleanedStoreCount",
	    JsonCount(static_cast<uint64_t>(summary.GetNamedNumber(L"cleanedStoreCount")) + 1));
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
		totals.SetNamedValue(key, JsonCount(static_cast<uint64_t>(totals.GetNamedNumber(key)) + value));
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
//   command [in] - the JSON command the store record belongs to, JsonCommand::CleanRules
//
void
WriteCleanupSkippedStoreJson(const FirewallPolicyObjects& policy, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto summary = GetJsonCleanupSummaryObject(command);
	const auto store = JsonReport::Active().Store(command, policy.store_type);
	if (TryGetJsonStatus(store) != JsonStatus::Skipped)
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
//   command [in] - the JSON command the store record belongs to, e.g. JsonCommand::AnalyzeRules
//   step    [in] - the analysis step that was running, e.g. L"check_duplicates"
//   error   [in] - the error that stopped the analysis
//   detail  [in] - the exception text, or nullptr
//
void
WriteStoreInterruptedJson(
    const FirewallPolicyObjects& policy, JsonCommand command, PCWSTR step, HRESULT error, PCSTR detail)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	std::wstring message = L"An error stopped the analysis of this store; the sections written before it are kept.";
	if (detail)
	{
		message += L' ';
		message += winrt::to_hstring(detail);
	}
	const auto diagnostic =
	    JsonDiagnostic{
	        .severity = DiagnosticSeverity::Error,
	        .code = L"store_analysis_interrupted",
	        .message = std::move(message),
	        .operation = step,
	        .subject =
	            JsonSubject({{L"property", String(L"store")}, {L"store", String(StoreJsonName(policy.store_type))}}),
	        .error = DiagnosticError::Of(error)}
	        .ToJson();

	auto store = JsonReport::Active().FindStore(command, policy.store_type);
	if (!store)
	{
		store = NewJsonStoreRecord(policy);
		SetJsonStatus(store, JsonStatus::Failed);
		JsonReport::Active().AppendStore(command, store);
	}
	else if (TryGetJsonStatus(store) == JsonStatus::Completed)
	{
		SetJsonStatus(store, JsonStatus::Partial);
	}

	if (!store.HasKey(L"diagnostics"))
	{
		store.SetNamedValue(L"diagnostics", JsonArray{});
	}
	store.GetNamedArray(L"diagnostics").Append(diagnostic);
}
