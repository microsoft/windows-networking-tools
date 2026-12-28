// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReportInternal.h"
#include "ShieldsUpChange.h"

using namespace ProfileJsonReportInternal;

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
		// null when the state was not observed; it has no effect on the status
		if (profile.observation == ShieldsUpObservation::Observed && profile.observedState.has_value())
		{
			entry.SetNamedValue(
			    L"observedMatchesRequest",
			    JsonValue::CreateBooleanValue(*profile.observedState == change.requestedState));
		}
		else
		{
			entry.SetNamedValue(L"observedMatchesRequest", JsonValue::CreateNullValue());
		}
		profiles.Append(entry);
	}

	const bool changeFailed = !anySetSucceeded;
	JsonObject changeObject;
	SetJsonStatus(
	    changeObject,
	    changeFailed   ? JsonStatus::Failed
	    : allCompleted ? JsonStatus::Completed
	                   : JsonStatus::Partial);
	changeObject.SetNamedValue(L"setting", String(L"blockAllInboundTraffic"));
	changeObject.SetNamedValue(L"friendlyName", String(L"Shields-Up"));
	changeObject.SetNamedValue(L"requestedState", JsonValue::CreateBooleanValue(change.requestedState));
	changeObject.SetNamedValue(L"targetProfiles", targetProfiles);
	changeObject.SetNamedValue(L"profiles", profiles);

	auto& report = JsonReport::Active();
	report.Result(JsonCommand::ShieldsUpChange).GetNamedObject(L"data").SetNamedValue(L"change", changeObject);
	if (changeFailed)
	{
		report.FailResult(JsonCommand::ShieldsUpChange);
	}
}
catch (const winrt::hresult_error& ex)
{
	// RunFwDiagnose catches only WIL and standard exceptions
	THROW_HR_MSG(static_cast<HRESULT>(ex.code()), "%ls", ex.message().c_str());
}
