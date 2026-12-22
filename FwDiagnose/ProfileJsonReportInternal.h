// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// The JSON report helpers the ProfileJsonReport*.cpp files share.

#pragma once

#include "ProfileJsonReport.h"
#include "FirewallRules.h"
#include "FwDiagnose.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <format>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <wil/com.h>
#include <wil/resource.h>

namespace ProfileJsonReportInternal
{
using namespace winrt::Windows::Data::Json;

inline JsonValue
String(std::wstring_view value)
{
	return JsonValue::CreateStringValue(value);
}

inline JsonValue
JsonCount(uint64_t value)
{
	return JsonValue::CreateNumberValue(static_cast<double>(value));
}

// null for a null string; an empty string is written as ""
inline JsonValue
JsonNullable(PCWSTR value)
{
	return value ? String(value) : JsonValue::CreateNullValue();
}

inline JsonValue
JsonNullable(const std::optional<std::wstring>& value)
{
	return value.has_value() ? String(*value) : JsonValue::CreateNullValue();
}

// null when the string is empty, which is how WFP and the tool report an absent value
inline JsonValue
JsonNullIfEmpty(std::wstring_view value)
{
	return value.empty() ? JsonValue::CreateNullValue() : String(value);
}

inline JsonValue
JsonNullIfEmpty(PCWSTR value)
{
	return value ? JsonNullIfEmpty(std::wstring_view{value}) : JsonValue::CreateNullValue();
}

template <typename Range, typename Write>
JsonArray
ToJsonArray(Range&& items, const Write& write)
{
	JsonArray array;
	for (const auto& item : items)
	{
		array.Append(write(item));
	}
	return array;
}

inline JsonArray
StringArray(std::initializer_list<PCWSTR> values)
{
	return ToJsonArray(
	    values,
	    [](PCWSTR value)
	    {
		    return String(value);
	    });
}

// the status of a result, store, section, profile, inventory, collection or change
enum class JsonStatus : uint8_t
{
	Completed,
	Partial,
	Failed,
	NotPresent,
	NotCollected,
	Skipped
};

// indexed by JsonStatus
inline constexpr PCWSTR c_jsonStatusNames[]{
    L"completed", L"partial", L"failed", L"not_present", L"not_collected", L"skipped"};

inline JsonValue
ToJson(JsonStatus status)
{
	return String(c_jsonStatusNames[static_cast<size_t>(status)]);
}

// nullopt when the object has no status, or one that is not a JsonStatus (such as a resolution's "unavailable")
inline std::optional<JsonStatus>
TryGetJsonStatus(const JsonObject& object)
{
	if (!object.HasKey(L"status"))
	{
		return std::nullopt;
	}
	const std::wstring_view name = object.GetNamedString(L"status");
	for (size_t index = 0; index < std::size(c_jsonStatusNames); ++index)
	{
		if (name == c_jsonStatusNames[index])
		{
			return static_cast<JsonStatus>(index);
		}
	}
	return std::nullopt;
}

inline void
SetJsonStatus(const JsonObject& object, JsonStatus status)
{
	object.SetNamedValue(L"status", ToJson(status));
}

// a partial or failed member lowers a completed parent to partial
inline bool
LowersParent(JsonStatus status) noexcept
{
	return status == JsonStatus::Partial || status == JsonStatus::Failed;
}

// a completed or partial store or result collected data
inline bool
IsCollected(JsonStatus status) noexcept
{
	return status == JsonStatus::Completed || status == JsonStatus::Partial;
}

inline std::wstring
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

// the members a command's result data starts with
enum class ResultData : uint8_t
{
	None,
	Profiles,
	Stores,
	ProfilesAndStores
};

// how FinishProfileJsonReport decides a command's result status
enum class ResultStatusRule : uint8_t
{
	// failed when nothing was collected (JsonRuleResultCollectedData), otherwise completed or partial
	CollectedData,
	// a result a writer failed stays failed; otherwise failed when nothing was collected (JsonResultCollectedData),
	// else completed or partial
	Recorded
};

// the two command families supported under -json; they cannot be mixed in one run
enum class JsonCommandFamily : uint8_t
{
	Report,
	EventCapture
};

struct JsonCommandTraits
{
	PCWSTR name;
	// the command-line argument; nullptr for Shields Up, whose arguments IsShieldsCommand matches
	PCWSTR argument;
	JsonCommandFamily family;
	ResultData data;
	ResultStatusRule statusRule;
	// the data member that holds the command's app-package inventory, or nullptr
	PCWSTR inventoryKey;
	// the data member that must be written and completed for the result to be complete; nullptr when the stores
	// decide
	PCWSTR completingMember;
	// why the command cannot be combined with another report command, or nullptr when it can
	PCSTR exclusiveMessage;
};

inline constexpr PCSTR c_packageCommandExclusive =
    "-list-app-packages JSON cannot be combined with another report command.";

// indexed by JsonCommand; InitializeProfileJsonReport checks the exclusive commands in this order
inline constexpr JsonCommandTraits c_jsonCommands[]{
    {.name = L"analyze_rules",
     .argument = L"-analyze-rules",
     .family = JsonCommandFamily::Report,
     .data = ResultData::ProfilesAndStores,
     .statusRule = ResultStatusRule::CollectedData,
     .inventoryKey = nullptr,
     .completingMember = nullptr,
     .exclusiveMessage = nullptr},
    {.name = L"clean_rules",
     .argument = L"-clean-rules",
     .family = JsonCommandFamily::Report,
     .data = ResultData::ProfilesAndStores,
     .statusRule = ResultStatusRule::CollectedData,
     .inventoryKey = nullptr,
     .completingMember = nullptr,
     .exclusiveMessage = nullptr},
    {.name = L"list_app_packages",
     .argument = L"-list-app-packages",
     .family = JsonCommandFamily::Report,
     .data = ResultData::None,
     .statusRule = ResultStatusRule::Recorded,
     .inventoryKey = L"inventory",
     .completingMember = nullptr,
     .exclusiveMessage = c_packageCommandExclusive},
    {.name = L"analyze_wfp",
     .argument = L"-analyze-wfp",
     .family = JsonCommandFamily::Report,
     .data = ResultData::None,
     .statusRule = ResultStatusRule::Recorded,
     .inventoryKey = nullptr,
     .completingMember = L"collection",
     .exclusiveMessage = "-analyze-wfp JSON cannot be combined with another report command."},
    {.name = L"shields_up_change",
     .argument = nullptr,
     .family = JsonCommandFamily::Report,
     .data = ResultData::Profiles,
     .statusRule = ResultStatusRule::Recorded,
     .inventoryKey = nullptr,
     .completingMember = L"change",
     .exclusiveMessage = nullptr},
    {.name = L"wfp_events",
     .argument = L"-wfp-events",
     .family = JsonCommandFamily::EventCapture,
     .data = ResultData::None,
     .statusRule = ResultStatusRule::Recorded,
     .inventoryKey = nullptr,
     .completingMember = L"capture",
     .exclusiveMessage = nullptr},
    {.name = L"tcpip_events",
     .argument = L"-tcpip-events",
     .family = JsonCommandFamily::EventCapture,
     .data = ResultData::None,
     .statusRule = ResultStatusRule::Recorded,
     .inventoryKey = nullptr,
     .completingMember = L"capture",
     .exclusiveMessage = nullptr}};
static_assert(std::size(c_jsonCommands) == static_cast<size_t>(JsonCommand::TcpipEvents) + 1);

std::wstring
PrettifyJson(const IJsonValue& value, size_t depth = 0);

std::wstring
SerializeCompactJson(const IJsonValue& value);

inline const JsonCommandTraits&
Traits(JsonCommand command) noexcept
{
	return c_jsonCommands[static_cast<size_t>(command)];
}

//
// JsonReport
//
// The open JSON report: its output file, the report document, and a result for each requested command that has
// been written to, in the order each was first written. A result is created only for a requested command, and a
// lookup never creates a result or a store record. Writers can only fail a result; FinishProfileJsonReport
// decides every other result status.
//
class JsonReport
{
  public:
	// the process's one report
	static JsonReport&
	Active() noexcept
	{
		static JsonReport report;
		return report;
	}

	[[nodiscard]] bool
	IsOpen() const noexcept
	{
		return static_cast<bool>(m_output);
	}

	void
	Open(PCWSTR path, const std::vector<PCWSTR>& arguments);
	void
	Finish(int exitCode, ReportRunOutcome outcome);

	void
	Close() noexcept
	{
		m_results.clear();
		m_requested.clear();
		m_document = nullptr;
		m_output.reset();
	}

	// the report; tests read it, and set run.verbose through it
	[[nodiscard]] const JsonObject&
	Document() const noexcept
	{
		return m_document;
	}

	[[nodiscard]] HANDLE
	OutputFile() const noexcept
	{
		return m_output.get();
	}

	[[nodiscard]] bool
	Verbose() const
	{
		return m_document.GetNamedObject(L"run").GetNamedBoolean(L"verbose");
	}

	// the command's result, created partial with the data members its traits list on first use; a command that
	// was not requested has no result (E_UNEXPECTED)
	JsonObject
	Result(JsonCommand command);

	void
	FailResult(JsonCommand command)
	{
		SetJsonStatus(Result(command), JsonStatus::Failed);
	}

	void
	AppendStore(JsonCommand command, const JsonObject& store)
	{
		Result(command).GetNamedObject(L"data").GetNamedArray(L"stores").Append(store);
	}

	// the most recent record for the store, or nullptr when there is none
	[[nodiscard]] JsonObject
	FindStore(JsonCommand command, FW_STORE_TYPE storeType) const;

	// the most recent record for the store, which WriteFirewallRuleStatusJson writes before any other store analysis
	[[nodiscard]] JsonObject
	Store(JsonCommand command, FW_STORE_TYPE storeType) const
	{
		auto store = FindStore(command, storeType);
		THROW_HR_IF_MSG(E_UNEXPECTED, !store, "The store record must be written before its analyses.");
		return store;
	}

	void
	AddDiagnostic(const JsonObject& diagnostic) const
	{
		m_document.GetNamedArray(L"diagnostics").Append(diagnostic);
	}

  private:
	wil::unique_hfile m_output;
	JsonObject m_document{nullptr};
	std::vector<JsonCommand> m_requested;
	std::vector<std::pair<JsonCommand, JsonObject>> m_results;
};

// Windows::Data::Json::JsonObject is a ref-counted object - not a deep copy
inline JsonObject
GetJsonErrorObject(HRESULT error)
{
	JsonObject details;
	details.SetNamedValue(L"domain", String(L"hresult"));
	details.SetNamedValue(L"code", JsonValue::CreateNumberValue(static_cast<uint32_t>(error)));
	details.SetNamedValue(L"hex", String(std::format(L"0x{:08X}", static_cast<uint32_t>(error))));
	return details;
}

enum class DiagnosticSeverity : uint8_t
{
	Info,
	Warning,
	Error
};

// a diagnostic's error member: omitted, an explicit null, or the HRESULT object
class DiagnosticError
{
  public:
	static DiagnosticError
	Omitted() noexcept
	{
		return {Kind::Omitted, S_OK};
	}

	static DiagnosticError
	Null() noexcept
	{
		return {Kind::Null, S_OK};
	}

	static DiagnosticError
	Of(HRESULT error) noexcept
	{
		return {Kind::Hresult, error};
	}

	// omitted when the operation recorded no error
	static DiagnosticError
	IfFailed(HRESULT error) noexcept
	{
		return FAILED(error) ? Of(error) : Omitted();
	}

	void
	WriteTo(const JsonObject& diagnostic) const
	{
		if (m_kind == Kind::Null)
		{
			diagnostic.SetNamedValue(L"error", JsonValue::CreateNullValue());
		}
		else if (m_kind == Kind::Hresult)
		{
			diagnostic.SetNamedValue(L"error", GetJsonErrorObject(m_error));
		}
	}

  private:
	enum class Kind : uint8_t
	{
		Omitted,
		Null,
		Hresult
	};

	DiagnosticError(Kind kind, HRESULT error) noexcept : m_kind(kind), m_error(error)
	{
	}

	Kind m_kind;
	HRESULT m_error;
};

// the members of a diagnostic's subject
inline JsonObject
JsonSubject(std::initializer_list<std::pair<PCWSTR, IJsonValue>> members)
{
	JsonObject subject;
	for (const auto& [key, value] : members)
	{
		subject.SetNamedValue(key, value);
	}
	return subject;
}

// one diagnostic; each code has one factory below, and ToJson is its only serializer
struct JsonDiagnostic
{
	DiagnosticSeverity severity;
	std::wstring code;
	std::wstring message;
	std::wstring operation;
	JsonObject subject;
	DiagnosticError error;

	JsonObject
	ToJson() const
	{
		JsonObject diagnostic;
		diagnostic.SetNamedValue(
		    L"severity",
		    String(
		        severity == DiagnosticSeverity::Info      ? L"info"
		        : severity == DiagnosticSeverity::Warning ? L"warning"
		                                                  : L"error"));
		diagnostic.SetNamedValue(L"code", String(code));
		diagnostic.SetNamedValue(L"message", String(message));
		diagnostic.SetNamedValue(L"operation", String(operation));
		diagnostic.SetNamedValue(L"subject", subject);
		error.WriteTo(diagnostic);
		return diagnostic;
	}
};

inline JsonArray
ToJsonArray(const std::vector<JsonDiagnostic>& diagnostics)
{
	return ToJsonArray(
	    diagnostics,
	    [](const JsonDiagnostic& diagnostic)
	    {
		    return diagnostic.ToJson();
	    });
}

// a profile property that could not be read, or whose value the tool does not know
inline JsonDiagnostic
ProfilePropertyDiagnostic(const FirewallProfileDiagnostic& recorded, const JsonValue& profile)
{
	const bool unknownValue = recorded.unknownValue.has_value();
	auto subject = JsonSubject({{L"property", String(recorded.property)}, {L"profile", profile}});
	if (unknownValue)
	{
		subject.SetNamedValue(L"value", JsonValue::CreateNumberValue(*recorded.unknownValue));
	}
	if (!recorded.sourceProperty.empty())
	{
		subject.SetNamedValue(L"sourceProperty", String(recorded.sourceProperty));
	}
	return {
	    .severity = unknownValue ? DiagnosticSeverity::Warning : DiagnosticSeverity::Error,
	    .code = unknownValue ? L"unknown_policy_value" : L"policy_property_read_failed",
	    .message = recorded.message,
	    .operation = recorded.operation,
	    .subject = subject,
	    .error = unknownValue ? DiagnosticError::Omitted() : DiagnosticError::Of(recorded.error)};
}

inline JsonDiagnostic
FirewallProfileCollectionFailed(HRESULT error, PCWSTR operation, std::wstring message)
{
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"firewall_profile_collection_failed",
	    .message = std::move(message),
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(L"firewallProfiles")}}),
	    .error = DiagnosticError::Of(error)};
}

//
// RunInterrupted
//
// The report-level run_interrupted error for an exception that ended the run.
//
// Parameters:
//   error   [in] - the exception's error
//   step    [in] - the step that was running when the exception was thrown, a snake_case literal
//   message [in] - the exception's text
//
inline JsonDiagnostic
RunInterrupted(HRESULT error, PCWSTR step, std::wstring message)
{
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"run_interrupted",
	    .message = std::move(message),
	    .operation = step,
	    .subject = JsonSubject({{L"property", String(L"run")}}),
	    .error = DiagnosticError::Of(error)};
}

//
// PackageIdNotDerived
//
// The package_id_not_derived warning for a rule whose package ID could not be derived from its package family name.
//
// Parameters:
//   packageFamilyName [in] - the rule's package family name, for subject.packageFamilyName
//   operation         [in] - the literal API name that failed
//   error             [in] - the failure
//
inline JsonDiagnostic
PackageIdNotDerived(std::wstring_view packageFamilyName, PCWSTR operation, HRESULT error)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"package_id_not_derived",
	    .message = L"The package ID (app-container SID) could not be derived from the rule's package family name.",
	    .operation = operation,
	    .subject =
	        JsonSubject({{L"property", String(L"packageId")}, {L"packageFamilyName", String(packageFamilyName)}}),
	    .error = DiagnosticError::Of(error)};
}

//
// LocalUserOwnerNotResolved
//
// The local_user_owner_not_resolved warning for a rule whose owner lookup failed with an operational error, which
// left the owner unchecked.
//
// Parameters:
//   localUserOwnerSid [in] - the rule's owner SID string, for subject.localUserOwnerSid
//   operation         [in] - the literal API name that failed
//   error             [in] - the failure
//
inline JsonDiagnostic
LocalUserOwnerNotResolved(std::wstring_view localUserOwnerSid, PCWSTR operation, HRESULT error)
{
	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = L"local_user_owner_not_resolved",
	    .message = L"The rule owner's account name could not be looked up because of an error; the rule owner was not "
	               L"checked.",
	    .operation = operation,
	    .subject =
	        JsonSubject({{L"property", String(L"localUserOwner")}, {L"localUserOwnerSid", String(localUserOwnerSid)}}),
	    .error = DiagnosticError::Of(error)};
}

//
// RuleTextNotResolved
//
// The warning for a rule name or description whose string resource could not be resolved.
//
// Parameters:
//   field      [in] - which text: subject.property is "name" or "description"
//   resolution [in] - the failed resolution; its failure gives the code and operation
//
// Returns:
//   A warning with the failure's stable code; it has an error only when the resolution recorded one (an invalid
//   reference has none).
//
inline JsonDiagnostic
RuleTextNotResolved(RuleTextField field, const RuleTextResolution& resolution)
{
	PCWSTR operation{L"parse_string_resource_reference"};
	PCWSTR message{L"The text is not a valid string resource reference (@<path>,-<id>), so it was not resolved."};
	switch (resolution.failure)
	{
	case RuleTextFailure::PathExpansionFailed:
	{
		operation = FW_API(ExpandEnvironmentStringsW);
		message = L"The path in the string resource reference could not be expanded.";
		break;
	}
	case RuleTextFailure::DllLoadFailed:
	{
		operation = FW_API(LoadLibraryExW);
		message = L"The module named in the string resource reference could not be loaded.";
		break;
	}
	case RuleTextFailure::NotFound:
	{
		operation = FW_API(LoadStringW);
		message = L"The string resource could not be loaded from the module named in the reference.";
		break;
	}
	case RuleTextFailure::InvalidReference:
	case RuleTextFailure::None:
	default:
		break;
	}

	return {
	    .severity = DiagnosticSeverity::Warning,
	    .code = GetRuleTextFailureCode(resolution.failure),
	    .message = message,
	    .operation = operation,
	    .subject = JsonSubject({{L"property", String(field == RuleTextField::Name ? L"name" : L"description")}}),
	    .error = DiagnosticError::IfFailed(resolution.error)};
}

// { "status": status, "diagnostic": {...} }
inline JsonObject
GetJsonResolutionObject(PCWSTR status, const JsonDiagnostic& diagnostic)
{
	JsonObject resolution;
	resolution.SetNamedValue(L"status", String(status));
	resolution.SetNamedValue(L"diagnostic", diagnostic.ToJson());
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
inline void
SetJsonPackageIdentity(const JsonObject& entry, const std::optional<RulePackageIdentity>& identity)
{
	if (!identity.has_value())
	{
		return;
	}

	entry.SetNamedValue(L"packageId", JsonNullable(identity->packageId));
	entry.SetNamedValue(
	    L"packageIdSource",
	    String(identity->packageIdSource == PackageIdSource::Rule ? L"rule" : L"derived_from_family_name"));
	if (FAILED(identity->packageIdFailure))
	{
		entry.SetNamedValue(
		    L"packageIdFailures",
		    GetJsonResolutionObject(
		        L"failed",
		        PackageIdNotDerived(
		            identity->packageFamilyName.has_value() ? identity->packageFamilyName.value() : std::wstring{},
		            GetAppContainerSidOperation(identity->packageIdFailedStep),
		            identity->packageIdFailure)));
	}
	entry.SetNamedValue(L"packageFamilyName", JsonNullable(identity->packageFamilyName));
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
inline void
SetJsonRuleText(const JsonObject& entry, const RuleText& ruleText)
{
	const auto setText = [&entry](RuleTextField field, const RuleTextResolution& resolution, PCWSTR resolvedKey)
	{
		entry.SetNamedValue(resolvedKey, JsonNullable(resolution.resolved));
		if (resolution.status == RuleTextStatus::Failed)
		{
			entry.SetNamedValue(
			    field == RuleTextField::Name ? L"nameResolution" : L"descriptionResolution",
			    GetJsonResolutionObject(L"failed", RuleTextNotResolved(field, resolution)));
		}
	};
	setText(RuleTextField::Name, ruleText.name, L"resolvedName");
	entry.SetNamedValue(L"description", JsonNullable(ruleText.description.raw));
	setText(RuleTextField::Description, ruleText.description, L"resolvedDescription");
}

enum class PackageIdentityOutput : uint8_t
{
	Include,
	Omit
};

//
// NewRuleEntry
//
// Starts a rule's JSON entry with what every rule entry reports: ruleId, name, the package identity (unless
// omitted) and the rule text. The caller adds the fields of its list.
//
inline JsonObject
NewRuleEntry(
    const JsonValue& ruleId,
    const JsonValue& name,
    const std::optional<RulePackageIdentity>& packageIdentity,
    const RuleText& ruleText,
    PackageIdentityOutput output)
{
	JsonObject entry;
	entry.SetNamedValue(L"ruleId", ruleId);
	entry.SetNamedValue(L"name", name);
	if (output == PackageIdentityOutput::Include)
	{
		SetJsonPackageIdentity(entry, packageIdentity);
	}
	SetJsonRuleText(entry, ruleText);
	return entry;
}

inline JsonObject
NewRuleEntry(const NormalizedFirewallRule& rule, PackageIdentityOutput output)
{
	return NewRuleEntry(
	    JsonNullable(rule.fw_rule->wszRuleId),
	    JsonNullable(rule.fw_rule->wszName),
	    rule.package_identity,
	    rule.rule_text,
	    output);
}

// an analysis finding or a deletion record: the rule's ID and name, copied, with its package identity and text
template <typename Finding>
concept RuleFinding = requires(const Finding& finding) {
	finding.ruleId;
	finding.name;
	finding.packageIdentity;
	finding.ruleText;
};

template <RuleFinding Finding>
JsonObject
NewRuleEntry(const Finding& finding, PackageIdentityOutput output)
{
	return NewRuleEntry(
	    JsonNullable(finding.ruleId),
	    JsonNullable(finding.name),
	    finding.packageIdentity,
	    finding.ruleText,
	    output);
}

// HasDerivationFailure: whether an item a section lists reports a rule property that is not known; a section
// that lists such an item is partial (SectionWriter)
template <RuleFinding Finding>
bool
HasDerivationFailure(const Finding& finding) noexcept
{
	return EntryHasDerivationFailure(finding.packageIdentity, finding.ruleText);
}

enum class PolicyValueKind : uint8_t
{
	Boolean,
	Action
};

inline PCWSTR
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

inline JsonObject
GetJsonCodedValueObject(const std::optional<int32_t>& code, PolicyValueKind kind)
{
	JsonObject value;
	value.SetNamedValue(L"code", code.has_value() ? JsonValue::CreateNumberValue(*code) : JsonValue::CreateNullValue());
	value.SetNamedValue(L"state", String(code.has_value() ? State(*code, kind) : L"unavailable"));
	return value;
}

inline bool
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

inline JsonObject
JsonReport::Result(JsonCommand command)
{
	for (const auto& [resultCommand, result] : m_results)
	{
		if (resultCommand == command)
		{
			return result;
		}
	}
	THROW_HR_IF_MSG(
	    E_UNEXPECTED,
	    std::ranges::find(m_requested, command) == m_requested.end(),
	    "A JSON result was written for a command that was not requested.");

	const auto& traits = Traits(command);
	JsonObject result;
	result.SetNamedValue(L"command", String(traits.name));
	// FinishProfileJsonReport sets the final status
	SetJsonStatus(result, JsonStatus::Partial);

	JsonObject data;
	if (traits.data == ResultData::Profiles || traits.data == ResultData::ProfilesAndStores)
	{
		data.SetNamedValue(L"firewallProfiles", JsonArray{});
	}
	if (traits.data == ResultData::Stores || traits.data == ResultData::ProfilesAndStores)
	{
		data.SetNamedValue(L"stores", JsonArray{});
	}
	result.SetNamedValue(L"data", data);

	result.SetNamedValue(L"diagnostics", JsonArray{});
	m_document.GetNamedArray(L"results").Append(result);
	m_results.emplace_back(command, result);
	return result;
}

inline PCWSTR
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

// a store record with its store and displayName; the caller adds it to the result with JsonReport::AppendStore
inline JsonObject
NewJsonStoreRecord(const FirewallPolicyObjects& policy)
{
	JsonObject store;
	store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
	return store;
}

inline JsonObject
JsonReport::FindStore(JsonCommand command, FW_STORE_TYPE storeType) const
{
	const auto found = std::ranges::find(m_results, command, &std::pair<JsonCommand, JsonObject>::first);
	if (found == m_results.end())
	{
		return nullptr;
	}
	const auto stores = found->second.GetNamedObject(L"data").GetNamedArray(L"stores");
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

// whether a member section of the store is partial or failed
inline bool
AnySectionLowersParent(const JsonObject& store)
{
	for (const auto& member : store)
	{
		const auto value = member.Value();
		if (value.ValueType() == JsonValueType::Object)
		{
			const auto status = TryGetJsonStatus(value.GetObject());
			if (status.has_value() && LowersParent(*status))
			{
				return true;
			}
		}
	}
	return false;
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
inline void
RollUpJsonStoreStatus(const JsonObject& store)
{
	if (TryGetJsonStatus(store) != JsonStatus::Completed)
	{
		return;
	}

	const auto nonEmptyList = [&store](PCWSTR key)
	{
		return store.HasKey(key) && store.GetNamedArray(key).Size() != 0;
	};
	if (AnySectionLowersParent(store) || nonEmptyList(L"ruleTextResolutionFailures") ||
	    nonEmptyList(L"propertyFailures"))
	{
		SetJsonStatus(store, JsonStatus::Partial);
	}
}

//
// SetJsonStoreSection
//
// Attaches a section, or a failure list, to the store record that WriteFirewallRuleStatusJson already wrote,
// then rolls up the store's status.
//
// Parameters:
//   command   [in] - the JSON command the store record belongs to
//   storeType [in] - the store
//   key       [in] - the section's key, e.g. L"applicationAnalysis"
//   value     [in] - the section
//
inline void
SetJsonStoreSection(JsonCommand command, FW_STORE_TYPE storeType, PCWSTR key, const IJsonValue& value)
{
	const auto store = JsonReport::Active().Store(command, storeType);
	store.SetNamedValue(key, value);
	RollUpJsonStoreStatus(store);
}

inline bool
HasDerivationFailure(const DuplicateRuleSet& set) noexcept
{
	return std::any_of(
	    set.duplicate_rule_begin,
	    set.duplicate_rule_end,
	    [](const NormalizedFirewallRule& rule)
	    {
		    return EntryHasDerivationFailure(rule.package_identity, rule.rule_text);
	    });
}

// the group's entries also report an owner lookup that failed operationally (userResolution)
inline bool
HasDerivationFailure(const InboundRuleGroup& group) noexcept
{
	return std::ranges::any_of(
	    group.rules,
	    [](const InboundRuleEntry& entry)
	    {
		    return RuleHasDerivationFailure(*entry.rule);
	    });
}

inline bool
HasDerivationFailure(const CleanupAction& action) noexcept
{
	return std::ranges::any_of(
	    action.rules,
	    [](const RuleDeletionRecord& record)
	    {
		    return HasDerivationFailure(record);
	    });
}

enum class ListOutput : uint8_t
{
	Always,
	VerboseOnly
};

//
// SectionWriter
//
// Builds a store section. Its status starts completed: MarkPartial lowers it, and Fail and Skip set it. A list
// added with AddList lowers it to partial when any of the list's items has a derivation failure (a section that
// writes an entry whose property is not known is partial); every item is checked whether or not the list is
// written, so summary and verbose reports have the same status, and no JSON is built for a list that is not
// written. diagnostics is written only when there is one.
//
class SectionWriter
{
  public:
	SectionWriter() : m_verbose(JsonReport::Active().Verbose())
	{
	}

	[[nodiscard]] bool
	Verbose() const noexcept
	{
		return m_verbose;
	}

	void
	MarkPartial() noexcept
	{
		if (m_status == JsonStatus::Completed)
		{
			m_status = JsonStatus::Partial;
		}
	}

	// the diagnostic says why the section failed
	void
	Fail(JsonDiagnostic diagnostic)
	{
		m_status = JsonStatus::Failed;
		m_diagnostics.push_back(std::move(diagnostic));
	}

	void
	Skip(PCWSTR reason)
	{
		m_status = JsonStatus::Skipped;
		m_section.SetNamedValue(L"reason", String(reason));
	}

	void
	AddDiagnostic(JsonDiagnostic diagnostic)
	{
		m_diagnostics.push_back(std::move(diagnostic));
	}

	void
	Set(PCWSTR key, const IJsonValue& value) const
	{
		m_section.SetNamedValue(key, value);
	}

	void
	SetCount(PCWSTR key, uint64_t value) const
	{
		m_section.SetNamedValue(key, JsonCount(value));
	}

	template <typename Range, typename Write>
	void
	AddList(PCWSTR key, ListOutput output, Range&& items, const Write& write)
	{
		for (const auto& item : items)
		{
			if (HasDerivationFailure(item))
			{
				MarkPartial();
				break;
			}
		}
		if (output == ListOutput::Always || m_verbose)
		{
			m_section.SetNamedValue(key, ToJsonArray(items, write));
		}
	}

	// the count is written with every report, the list as output says
	template <typename Range, typename Write>
	void
	AddCountedList(PCWSTR countKey, PCWSTR listKey, ListOutput output, Range&& items, const Write& write)
	{
		SetCount(countKey, static_cast<uint64_t>(std::ranges::distance(items)));
		AddList(listKey, output, items, write);
	}

	// attaches the section to the store record and rolls up the store's status
	void
	WriteTo(JsonCommand command, FW_STORE_TYPE storeType, PCWSTR key) const
	{
		SetJsonStoreSection(command, storeType, key, Finish());
	}

	JsonObject
	Finish() const
	{
		SetJsonStatus(m_section, m_status);
		if (!m_diagnostics.empty())
		{
			m_section.SetNamedValue(L"diagnostics", ToJsonArray(m_diagnostics));
		}
		return m_section;
	}

  private:
	bool m_verbose;
	JsonStatus m_status{JsonStatus::Completed};
	JsonObject m_section;
	std::vector<JsonDiagnostic> m_diagnostics;
};

inline JsonDiagnostic
FirewallStoreCollectionUnavailable(const FirewallPolicyObjects& policy, std::wstring_view analysisName)
{
	return {
	    .severity = DiagnosticSeverity::Error,
	    .code = L"firewall_store_collection_unavailable",
	    .message =
	        std::format(L"Rules were not successfully collected for this store; no {} is available.", analysisName),
	    .operation = GetStoreLoadOperation(policy),
	    .subject = JsonSubject({{L"property", String(L"rules")}, {L"store", String(StoreJsonName(policy.store_type))}}),
	    .error = DiagnosticError::Of(policy.load_result)};
}

//
// SetJsonStoreLoadFailure
//
// Records on a store record that the store's rules were not collected: status not_present, not_collected,
// or failed, and a firewall_store_collection_unavailable diagnostic.
//
// Parameters:
//   store        [in] - the store record; its diagnostics array is created when it has none. JsonObject is
//                       ref-counted, so the caller's object is updated
//   policy       [in] - the store, whose load_result is a failure
//   analysisName [in] - what is not available, for the message, e.g. L"status analysis"
//
inline void
SetJsonStoreLoadFailure(const JsonObject& store, const FirewallPolicyObjects& policy, std::wstring_view analysisName)
{
	SetJsonStatus(
	    store,
	    policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? JsonStatus::NotPresent
	    : policy.load_result == E_PENDING                              ? JsonStatus::NotCollected
	                                                                   : JsonStatus::Failed);
	if (!store.HasKey(L"diagnostics"))
	{
		store.SetNamedValue(L"diagnostics", JsonArray{});
	}
	store.GetNamedArray(L"diagnostics").Append(FirewallStoreCollectionUnavailable(policy, analysisName).ToJson());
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
//   command [in] - the result's command
//   result  [in] - one entry of the report's results
//
// Returns:
//   true when the result can be marked completed.
//
inline bool
IsJsonResultComplete(JsonCommand command, const JsonObject& result)
{
	if (result.GetNamedArray(L"diagnostics").Size() != 0)
	{
		return false;
	}

	const auto completed = [](const JsonObject& object)
	{
		return TryGetJsonStatus(object) == JsonStatus::Completed;
	};
	const auto data = result.GetNamedObject(L"data");
	if (data.HasKey(L"firewallProfiles"))
	{
		for (const auto& profile : data.GetNamedArray(L"firewallProfiles"))
		{
			if (!completed(profile.GetObject()))
			{
				return false;
			}
		}
	}

	const auto& traits = Traits(command);
	if (traits.inventoryKey && data.HasKey(traits.inventoryKey) && !completed(data.GetNamedObject(traits.inventoryKey)))
	{
		return false;
	}
	if (data.HasKey(L"appContainers") && !completed(data.GetNamedObject(L"appContainers")))
	{
		return false;
	}

	// the WFP result starts with empty data (StartWfpAnalysisJson), and the profiles alone do not complete a
	// Shields Up result: only a written, completed collection or change completes them
	if (traits.completingMember)
	{
		return data.HasKey(traits.completingMember) && completed(data.GetNamedObject(traits.completingMember));
	}

	if (!data.HasKey(L"stores"))
	{
		return true;
	}

	for (const auto& value : data.GetNamedArray(L"stores"))
	{
		const auto store = value.GetObject();
		const auto status = TryGetJsonStatus(store);
		if (status != JsonStatus::Completed && status != JsonStatus::NotPresent && status != JsonStatus::Skipped)
		{
			return false;
		}

		if (AnySectionLowersParent(store))
		{
			return false;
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
inline bool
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
			const auto status = TryGetJsonStatus(value.GetObject());
			if (status.has_value() && IsCollected(*status))
			{
				return true;
			}
		}
	}
	return false;
}

//
// JsonResultCollectedData
//
// Decides whether any command's result collected data, for the result status and the run status. A rule command
// follows JsonRuleResultCollectedData. A result that ended with no data (data {}) collected none.
//
// Parameters:
//   command [in] - the result's command
//   result  [in] - one entry of the report's results
//
// Returns:
//   list_app_packages: the inventory is written and not failed. analyze_wfp: the collection is written and not
//   failed. shields_up_change: the change is written and not failed, or a firewall profile readback was written.
//
inline bool
JsonResultCollectedData(JsonCommand command, const JsonObject& result)
{
	const auto data = result.GetNamedObject(L"data");
	const auto collected = [&](PCWSTR member)
	{
		if (!data.HasKey(member))
		{
			return false;
		}
		const auto status = TryGetJsonStatus(data.GetNamedObject(member));
		return status.has_value() && IsCollected(*status);
	};

	switch (command)
	{
	case JsonCommand::ListAppPackages:
		return collected(L"inventory") || collected(L"appContainers");
	case JsonCommand::AnalyzeWfp:
		return collected(L"collection");
	case JsonCommand::ShieldsUpChange:
		return collected(L"change") || JsonRuleResultCollectedData(result);
	default:
		return JsonRuleResultCollectedData(result);
	}
}
} // namespace ProfileJsonReportInternal
