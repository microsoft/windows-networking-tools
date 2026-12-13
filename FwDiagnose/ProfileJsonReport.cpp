// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ProfileJsonReport.h"
#include "FirewallRules.h"
#include "FwDiagnose.h"
#include "WfpAnalysis.h"
#include "ShieldsUpChange.h"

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

namespace
{
using namespace winrt::Windows::Data::Json;

JsonValue
String(std::wstring_view value)
{
	return JsonValue::CreateStringValue(value);
}

JsonValue
JsonCount(uint64_t value)
{
	return JsonValue::CreateNumberValue(static_cast<double>(value));
}

// null for a null string; an empty string is written as ""
JsonValue
JsonNullable(PCWSTR value)
{
	return value ? String(value) : JsonValue::CreateNullValue();
}

JsonValue
JsonNullable(const std::optional<std::wstring>& value)
{
	return value.has_value() ? String(*value) : JsonValue::CreateNullValue();
}

// null when the string is empty, which is how WFP and the tool report an absent value
JsonValue
JsonNullIfEmpty(std::wstring_view value)
{
	return value.empty() ? JsonValue::CreateNullValue() : String(value);
}

JsonValue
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

JsonArray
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
constexpr PCWSTR c_jsonStatusNames[]{L"completed", L"partial", L"failed", L"not_present", L"not_collected", L"skipped"};

JsonValue
ToJson(JsonStatus status)
{
	return String(c_jsonStatusNames[static_cast<size_t>(status)]);
}

// nullopt when the object has no status, or one that is not a JsonStatus (such as a resolution's "unavailable")
std::optional<JsonStatus>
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

void
SetJsonStatus(const JsonObject& object, JsonStatus status)
{
	object.SetNamedValue(L"status", ToJson(status));
}

// a partial or failed member lowers a completed parent to partial
bool
LowersParent(JsonStatus status) noexcept
{
	return status == JsonStatus::Partial || status == JsonStatus::Failed;
}

// a completed or partial store or result collected data
bool
IsCollected(JsonStatus status) noexcept
{
	return status == JsonStatus::Completed || status == JsonStatus::Partial;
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

// the members a command's result data starts with
enum class ResultData : uint8_t
{
	None,
	Profiles,
	Stores,
	ProfilesAndStores
};

// how FinishProfileJsonReport decides a command's result status, and whether the run status follows the rule
// commands' collected-data rule
enum class ResultStatusRule : uint8_t
{
	// failed when nothing was collected (JsonRuleResultCollectedData), otherwise completed or partial
	CollectedData,
	// a failed result stays failed, otherwise completed or partial
	Recorded
};

struct JsonCommandTraits
{
	PCWSTR name;
	// the command-line argument; nullptr for Shields Up, whose arguments IsShieldsCommand matches
	PCWSTR argument;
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

constexpr PCSTR c_packageCommandExclusive = "App-package JSON commands cannot be combined with another report command.";

// indexed by JsonCommand; InitializeProfileJsonReport checks the exclusive commands in this order
constexpr JsonCommandTraits c_jsonCommands[]{
    {L"analyze_rules",
     L"-analyze-rules",
     ResultData::ProfilesAndStores,
     ResultStatusRule::CollectedData,
     nullptr,
     nullptr,
     nullptr},
    {L"clean_rules",
     L"-clean-rules",
     ResultData::ProfilesAndStores,
     ResultStatusRule::CollectedData,
     nullptr,
     nullptr,
     nullptr},
    {L"analyze_inbound_rules",
     L"-analyze-inbound-rules",
     ResultData::Stores,
     ResultStatusRule::CollectedData,
     nullptr,
     nullptr,
     nullptr},
    {L"list_app_packages",
     L"-list-app-packages",
     ResultData::None,
     ResultStatusRule::Recorded,
     L"inventory",
     nullptr,
     c_packageCommandExclusive},
    {L"analyze_app_package_rules",
     L"-analyze-app-package-rules",
     ResultData::Stores,
     ResultStatusRule::Recorded,
     L"appPackageInventory",
     nullptr,
     c_packageCommandExclusive},
    {L"analyze_wfp",
     L"-analyze-wfp",
     ResultData::None,
     ResultStatusRule::Recorded,
     nullptr,
     L"collection",
     "-analyze-wfp JSON cannot be combined with another report command."},
    {L"shields_up_change", nullptr, ResultData::Profiles, ResultStatusRule::Recorded, nullptr, L"change", nullptr}};
static_assert(std::size(c_jsonCommands) == static_cast<size_t>(JsonCommand::ShieldsUpChange) + 1);

const JsonCommandTraits&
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

JsonReport&
ActiveJsonReport() noexcept
{
	static JsonReport report;
	return report;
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
JsonObject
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

JsonArray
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
JsonDiagnostic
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
	    unknownValue ? DiagnosticSeverity::Warning : DiagnosticSeverity::Error,
	    unknownValue ? L"unknown_policy_value" : L"policy_property_read_failed",
	    recorded.message,
	    recorded.operation,
	    subject,
	    unknownValue ? DiagnosticError::Omitted() : DiagnosticError::Of(recorded.error)};
}

JsonDiagnostic
FirewallProfileCollectionFailed(HRESULT error, PCWSTR operation, std::wstring message)
{
	return {
	    DiagnosticSeverity::Error,
	    L"firewall_profile_collection_failed",
	    std::move(message),
	    operation,
	    JsonSubject({{L"property", String(L"firewallProfiles")}}),
	    DiagnosticError::Of(error)};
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
JsonDiagnostic
RunInterrupted(HRESULT error, PCWSTR step, std::wstring message)
{
	return {
	    DiagnosticSeverity::Error,
	    L"run_interrupted",
	    std::move(message),
	    step,
	    JsonSubject({{L"property", String(L"run")}}),
	    DiagnosticError::Of(error)};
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
JsonDiagnostic
PackageIdNotDerived(std::wstring_view packageFamilyName, PCWSTR operation, HRESULT error)
{
	return {
	    DiagnosticSeverity::Warning,
	    L"package_id_not_derived",
	    L"The package ID (app-container SID) could not be derived from the rule's package family name.",
	    operation,
	    JsonSubject({{L"property", String(L"packageId")}, {L"packageFamilyName", String(packageFamilyName)}}),
	    DiagnosticError::Of(error)};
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
JsonDiagnostic
LocalUserOwnerNotResolved(std::wstring_view localUserOwnerSid, PCWSTR operation, HRESULT error)
{
	return {
	    DiagnosticSeverity::Warning,
	    L"local_user_owner_not_resolved",
	    L"The rule owner's account name could not be looked up because of an error; the rule owner was not checked.",
	    operation,
	    JsonSubject({{L"property", String(L"localUserOwner")}, {L"localUserOwnerSid", String(localUserOwnerSid)}}),
	    DiagnosticError::Of(error)};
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
JsonDiagnostic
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
	    DiagnosticSeverity::Warning,
	    GetRuleTextFailureCode(resolution.failure),
	    message,
	    operation,
	    JsonSubject({{L"property", String(field == RuleTextField::Name ? L"name" : L"description")}}),
	    DiagnosticError::IfFailed(resolution.error)};
}

// { "status": status, "diagnostic": {...} }
JsonObject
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
void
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
void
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
JsonObject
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

JsonObject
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

JsonObject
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

// a store record with its store and displayName; the caller adds it to the result with JsonReport::AppendStore
JsonObject
NewJsonStoreRecord(const FirewallPolicyObjects& policy)
{
	JsonObject store;
	store.SetNamedValue(L"store", String(StoreJsonName(policy.store_type)));
	store.SetNamedValue(L"displayName", String(winrt::to_hstring(policy.store_type_string)));
	return store;
}

JsonObject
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
bool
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
void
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
SetJsonStoreSection(JsonCommand command, FW_STORE_TYPE storeType, PCWSTR key, const IJsonValue& value)
{
	const auto store = ActiveJsonReport().Store(command, storeType);
	store.SetNamedValue(key, value);
	RollUpJsonStoreStatus(store);
}

bool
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
bool
HasDerivationFailure(const InboundRuleGroup& group) noexcept
{
	return std::ranges::any_of(
	    group.rules,
	    [](const InboundRuleEntry& entry)
	    {
		    return RuleHasDerivationFailure(*entry.rule);
	    });
}

bool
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
	SectionWriter() : m_verbose(ActiveJsonReport().Verbose())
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

JsonDiagnostic
FirewallStoreCollectionUnavailable(const FirewallPolicyObjects& policy, std::wstring_view analysisName)
{
	return {
	    DiagnosticSeverity::Error,
	    L"firewall_store_collection_unavailable",
	    std::format(L"Rules were not successfully collected for this store; no {} is available.", analysisName),
	    GetStoreLoadOperation(policy),
	    JsonSubject({{L"property", String(L"rules")}, {L"store", String(StoreJsonName(policy.store_type))}}),
	    DiagnosticError::Of(policy.load_result)};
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
	SetJsonStatus(
	    store,
	    policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? JsonStatus::NotPresent
	    : policy.load_result == E_PENDING                              ? JsonStatus::NotCollected
	                                                                   : JsonStatus::Failed);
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
bool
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
			const auto status = TryGetJsonStatus(value.GetObject());
			if (status.has_value() && IsCollected(*status))
			{
				return true;
			}
		}
	}
	return false;
}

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
	auto data = ActiveJsonReport().Result(command).GetNamedObject(L"data");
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

// the key orders PrettifyJson writes objects in; a key an order does not list is written after the listed keys,
// in the object's own order
template <size_t... Sizes>
consteval std::array<std::wstring_view, (Sizes + ...)>
JoinKeys(const std::array<std::wstring_view, Sizes>&... parts)
{
	std::array<std::wstring_view, (Sizes + ...)> keys{};
	auto next = keys.begin();
	((next = std::ranges::copy(parts, next).out), ...);
	return keys;
}

// the identity every rule entry starts with
constexpr auto c_ruleIdentityKeys = std::to_array<std::wstring_view>(
    {L"ruleId",
     L"name",
     L"resolvedName",
     L"nameResolution",
     L"description",
     L"resolvedDescription",
     L"descriptionResolution"});
// the package and owner identity a rule entry carries
constexpr auto c_rulePackageOwnerKeys = std::to_array<std::wstring_view>(
    {L"packageId", L"packageIdSource", L"packageIdFailures", L"packageFamilyName", L"localUserOwnerSid"});

constexpr auto c_codeStateOrder = std::to_array<std::wstring_view>({L"code", L"state"});
constexpr auto c_setOutcomeOrder = std::to_array<std::wstring_view>({L"status", L"operation", L"error"});
constexpr auto c_errorOrder = std::to_array<std::wstring_view>({L"domain", L"code", L"hex"});
constexpr auto c_profileOrder = std::to_array<std::wstring_view>(
    {L"profile",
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
     L"diagnostics"});
constexpr auto c_categoryOrder = std::to_array<std::wstring_view>({L"category", L"count", L"rules"});
constexpr auto c_ruleDetailsOrder =
    std::to_array<std::wstring_view>({L"totalRuleCount", L"errorRuleCount", L"categories"});
constexpr auto c_storeOrder = std::to_array<std::wstring_view>(
    {L"store",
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
     L"diagnostics"});
constexpr auto c_applicationAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"reason",
     L"applicationRuleCount",
     L"missingApplicationRuleCount",
     L"uncheckedApplicationRuleCount",
     L"perUserVariableRuleCount",
     L"serviceProfileVariableRuleCount",
     L"serviceProfileVariableRules",
     L"uncheckedApplicationRules",
     L"missingApplicationRules"});
constexpr auto c_packageAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"reason",
     L"packageIdRuleCount",
     L"missingPackageIdRuleCount",
     L"packageFamilyNameRuleCount",
     L"missingPackageFamilyNameRuleCount",
     L"missingPackageIdRules",
     L"missingPackageFamilyNameRules",
     L"diagnostics"});
// an analysis that failed before it produced anything
constexpr auto c_failedAnalysisOrder = std::to_array<std::wstring_view>({L"status", L"diagnostics"});
constexpr auto c_appPackageInventoryOrder =
    std::to_array<std::wstring_view>({L"status", L"packageCount", L"packages", L"diagnostics"});
constexpr auto c_appPackageRecordOrder = std::to_array<std::wstring_view>(
    {L"name",
     L"version",
     L"architecture",
     L"resourceId",
     L"publisher",
     L"publisherId",
     L"fullName",
     L"fullNameSid",
     L"familyName",
     L"familyNameSid"});
constexpr auto c_appPackageVersionOrder = std::to_array<std::wstring_view>({L"major", L"minor", L"build", L"revision"});
constexpr auto c_appPackageReferenceAnalysisOrder = std::to_array<std::wstring_view>({L"categories"});
constexpr auto c_appPackageReferenceCategoryOrder =
    std::to_array<std::wstring_view>({L"category", L"count", L"ruleIds"});
constexpr auto c_userOwnerAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"localUserOwnerRuleCount",
     L"unresolvedSidRuleCount",
     L"uncheckedSidRuleCount",
     L"localProfileCheck",
     L"missingLocalProfileRulesRecreated",
     L"missingLocalProfileRuleCount",
     L"uncheckedSidRules",
     L"unresolvedSidRules",
     L"missingLocalProfileRules",
     L"diagnostics"});
constexpr auto c_filterRankingsOrder = std::to_array<std::wstring_view>(
    {L"status",
     L"correlationMethod",
     L"filterScope",
     L"limit",
     L"byFilterCount",
     L"byFilterConditionCount",
     L"diagnostics"});
constexpr auto c_rankedRuleNameOrder =
    std::to_array<std::wstring_view>({L"ruleName", L"ruleCount", L"filterCount", L"filterConditionCount", L"ruleIds"});
constexpr auto c_duplicateAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status", L"ignoredFields", L"duplicateSetCount", L"duplicateRuleCount", L"duplicateSets"});
constexpr auto c_duplicateSetOrder = std::to_array<std::wstring_view>({L"ruleCount", L"application", L"rules"});
constexpr auto c_ruleEntryOrder = JoinKeys(
    c_ruleIdentityKeys,
    std::to_array<std::wstring_view>({L"application"}),
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"domain", L"user", L"reason", L"status", L"statusHex", L"outcome", L"operation", L"error"}));
constexpr auto c_inboundRuleAnalysisOrder = std::to_array<std::wstring_view>(
    {L"status", L"comparisonPolicy", L"totalRuleCount", L"excludedDeletedRuleCount", L"groups"});
constexpr auto c_comparisonPolicyOrder = std::to_array<std::wstring_view>(
    {L"matchedClassification", L"ignoredFields", L"sameTargetCategory", L"additionallyIgnored"});
constexpr auto c_additionallyIgnoredOrder = std::to_array<std::wstring_view>({L"classification", L"fields"});
constexpr auto c_inboundGroupOrder = std::to_array<std::wstring_view>(
    {L"classification",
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
     L"ruleLists"});
constexpr auto c_inboundRuleListOrder = std::to_array<std::wstring_view>({L"target", L"rules"});
constexpr auto c_inboundRuleEntryOrder = JoinKeys(
    c_ruleIdentityKeys,
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"userResolution", L"enabled", L"action", L"targetsLocalUser", L"contents", L"matchedPublicRules"}));
constexpr auto c_publicMatchOrder =
    JoinKeys(c_ruleIdentityKeys, std::to_array<std::wstring_view>({L"enabled", L"matchIgnoredLocalSubnet"}));
constexpr auto c_ruleContentsOrder = std::to_array<std::wstring_view>(
    {L"description",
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
     L"icmpTypeCodeConstraints"});
constexpr auto c_dataOrder = std::to_array<std::wstring_view>(
    {L"firewallProfiles", L"inventory", L"appPackageInventory", L"stores", L"cleanupSummary"});
constexpr auto c_cleanupOrder = std::to_array<std::wstring_view>({L"status", L"counts", L"actions", L"diagnostics"});
constexpr auto c_cleanupSummaryOrder =
    std::to_array<std::wstring_view>({L"cleanedStoreCount", L"counts", L"skippedStores"});
constexpr auto c_cleanupCountsOrder = std::to_array<std::wstring_view>(
    {L"candidateRuleCount", L"attemptedCount", L"succeededCount", L"failedCount", L"declinedCount", L"skippedCount"});
constexpr auto c_cleanupActionOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"action", L"reason", L"ruleCount"}),
    c_ruleIdentityKeys,
    std::to_array<std::wstring_view>({L"application"}),
    c_rulePackageOwnerKeys,
    std::to_array<std::wstring_view>(
        {L"decision", L"approvalSource", L"keepChoice", L"keptRule", L"outcome", L"operation", L"error", L"rules"}));
constexpr auto c_keepChoiceOrder =
    std::to_array<std::wstring_view>({L"choices", L"choiceRuleIds", L"result", L"answer"});
constexpr auto c_skippedStoreOrder = std::to_array<std::wstring_view>({L"store", L"reason"});
constexpr auto c_resolutionFailureOrder =
    std::to_array<std::wstring_view>({L"ruleId", L"field", L"raw", L"diagnostic"});
constexpr auto c_propertyFailureOrder =
    std::to_array<std::wstring_view>({L"ruleId", L"property", L"raw", L"diagnostic"});
constexpr auto c_ruleTextResolutionOrder = std::to_array<std::wstring_view>({L"status", L"diagnostic"});
constexpr auto c_wfpDataOrder = std::to_array<std::wstring_view>(
    {L"collection", L"summary", L"callouts", L"sublayers", L"providers", L"filtersWithoutProviderCount"});
constexpr auto c_wfpSummaryOrder = std::to_array<std::wstring_view>(
    {L"calloutCount",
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
     L"filters"});
constexpr auto c_wfpCalloutOrder = std::to_array<std::wstring_view>(
    {L"calloutKey",
     L"calloutId",
     L"name",
     L"symbolicName",
     L"driverName",
     L"driverNameResolution",
     L"layerKey",
     L"layerName",
     L"toolClassification",
     L"enabledFilterCount",
     L"disabledFilterCount"});
constexpr auto c_wfpFilterOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"filterKey",
     L"name",
     L"layerKey",
     L"layerName",
     L"sublayerKey",
     L"sublayerName",
     L"calloutKey",
     L"enabled"});
// the classification and filter counts a sublayer and a provider end with
constexpr auto c_wfpFilterCountKeys = std::to_array<std::wstring_view>(
    {L"toolClassification", L"filterCount", L"disabledFilterCount", L"persistentFilterCount"});
constexpr auto c_wfpSublayerOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"sublayerKey", L"displayName", L"description", L"symbolicName", L"weight"}),
    c_wfpFilterCountKeys);
constexpr auto c_wfpProviderOrder = JoinKeys(
    std::to_array<std::wstring_view>({L"providerKey", L"displayName", L"serviceName", L"symbolicName"}),
    c_wfpFilterCountKeys);
constexpr auto c_wfpUnresolvedCalloutSubjectOrder =
    std::to_array<std::wstring_view>({L"filterId", L"filterKey", L"filterName", L"calloutKey", L"enabled"});
constexpr auto c_wfpObjectSubjectOrder = std::to_array<std::wstring_view>({L"objectType", L"inventory"});
constexpr auto c_shieldsUpDataOrder = std::to_array<std::wstring_view>({L"firewallProfiles", L"change"});
constexpr auto c_shieldsUpChangeOrder = std::to_array<std::wstring_view>(
    {L"status", L"setting", L"friendlyName", L"requestedState", L"targetProfiles", L"profiles"});
constexpr auto c_shieldsUpProfileOrder =
    std::to_array<std::wstring_view>({L"profile", L"setOutcome", L"observedState", L"observedStateStatus"});

constexpr auto c_reportOrder =
    std::to_array<std::wstring_view>({L"schemaVersion", L"run", L"tool", L"results", L"diagnostics"});
constexpr auto c_runOrder = std::to_array<std::wstring_view>(
    {L"exitCode", L"startedAt", L"finishedAt", L"id", L"requestedCommands", L"status", L"verbose"});
constexpr auto c_resultOrder = std::to_array<std::wstring_view>({L"command", L"status", L"diagnostics", L"data"});
constexpr auto c_diagnosticKeys =
    std::to_array<std::wstring_view>({L"code", L"message", L"severity", L"operation", L"subject", L"error"});
constexpr auto c_friendlyValueOrder = std::to_array<std::wstring_view>({L"friendlyName", L"value"});
constexpr auto c_propertySubjectKeys = std::to_array<std::wstring_view>(
    {L"store",
     L"profile",
     L"localProfileSid",
     L"localUserOwnerSid",
     L"packageFullName",
     L"packageFamilyName",
     L"property",
     L"sourceProperty",
     L"value"});

// how PrettifyJson writes an object kind's members
enum class KeyLayout : uint8_t
{
	// one member per line, the listed keys first
	Lines,
	// on one line, only the listed keys; an object member is written the same way in error order
	Inline,
	// one member per line in the object's own order; the listed keys are the ones the kind may have
	Stored
};

// an object kind: the keys that identify it, and the order its members are written in
struct JsonObjectKind
{
	// the keys the object has; unused entries are empty
	std::array<std::wstring_view, 3> keys;
	std::span<const std::wstring_view> order;
	// the object's exact key count, or 0 for any
	uint32_t size = 0;
	// a key the object does not have, or empty
	std::wstring_view absentKey{};
	KeyLayout layout = KeyLayout::Lines;
};

// PrettifyJson writes an object as the first kind it matches, so a kind is listed before the kinds whose keys it
// also has
constexpr JsonObjectKind c_jsonObjectKinds[]{
    {{L"code", L"state"}, c_codeStateOrder, 2, {}, KeyLayout::Inline},
    // a Shields Up set outcome, with its error null or an hresult error object
    {{L"status", L"operation", L"error"}, c_setOutcomeOrder, 3, {}, KeyLayout::Inline},
    {{L"profile", L"policyStore", L"enabled"}, c_profileOrder},
    // the -analyze-inbound-rules objects come first: they share keys with the kinds below
    {{L"comparisonPolicy"}, c_inboundRuleAnalysisOrder},
    {{L"matchedClassification"}, c_comparisonPolicyOrder},
    {{L"classification", L"fields"}, c_additionallyIgnoredOrder},
    {{L"classification", L"ruleCount"}, c_inboundGroupOrder},
    {{L"target", L"rules"}, c_inboundRuleListOrder},
    {{L"ruleId", L"targetsLocalUser"}, c_inboundRuleEntryOrder},
    {{L"ruleId", L"matchIgnoredLocalSubnet"}, c_publicMatchOrder},
    {{L"icmpTypeCodeConstraints"}, c_ruleContentsOrder},
    // the -analyze-wfp objects (a filter has layerKey, which the unresolved-callout subject does not)
    {{L"summary", L"collection"}, c_wfpDataOrder},
    {{L"thirdPartyCalloutCount"}, c_wfpSummaryOrder},
    {{L"filterId", L"filterKey", L"layerKey"}, c_wfpFilterOrder},
    {{L"filterId", L"filterName"}, c_wfpUnresolvedCalloutSubjectOrder},
    {{L"calloutKey", L"calloutId"}, c_wfpCalloutOrder},
    {{L"sublayerKey", L"weight"}, c_wfpSublayerOrder},
    {{L"providerKey", L"serviceName"}, c_wfpProviderOrder},
    {{L"objectType"}, c_wfpObjectSubjectOrder},
    // the shields_up_change data, its change, and the change's profile entries
    {{L"firewallProfiles", L"change"}, c_shieldsUpDataOrder},
    {{L"requestedState"}, c_shieldsUpChangeOrder},
    {{L"setOutcome"}, c_shieldsUpProfileOrder},
    {{L"firewallProfiles", L"stores"}, c_dataOrder},
    {{L"inventory"}, c_dataOrder},
    {{L"appPackageInventory"}, c_dataOrder},
    {{L"actions", L"counts"}, c_cleanupOrder},
    {{L"cleanedStoreCount"}, c_cleanupSummaryOrder},
    {{L"candidateRuleCount"}, c_cleanupCountsOrder},
    // before the duplicate-set and rule-entry kinds, whose keys an action also has
    {{L"action", L"decision"}, c_cleanupActionOrder},
    {{L"choices", L"result"}, c_keepChoiceOrder},
    {{L"store", L"reason"}, c_skippedStoreOrder, 2},
    {{L"category", L"count"}, c_appPackageReferenceCategoryOrder, 0, L"rules"},
    {{L"category", L"count"}, c_categoryOrder},
    {{L"packageCount", L"packages"}, c_appPackageInventoryOrder},
    {{L"major", L"minor", L"revision"}, c_appPackageVersionOrder},
    {{L"categories"}, c_appPackageReferenceAnalysisOrder, 1},
    {{L"totalRuleCount", L"errorRuleCount", L"categories"}, c_ruleDetailsOrder},
    {{L"name", L"fullName", L"familyName"}, c_appPackageRecordOrder},
    {{L"store", L"displayName", L"status"}, c_storeOrder},
    {{L"applicationRuleCount"}, c_applicationAnalysisOrder},
    {{L"correlationMethod"}, c_filterRankingsOrder},
    {{L"filterConditionCount"}, c_rankedRuleNameOrder},
    {{L"duplicateSetCount"}, c_duplicateAnalysisOrder},
    {{L"rules", L"ruleCount"}, c_duplicateSetOrder},
    {{L"localUserOwnerRuleCount"}, c_userOwnerAnalysisOrder},
    {{L"packageIdRuleCount"}, c_packageAnalysisOrder},
    {{L"status", L"diagnostics"}, c_failedAnalysisOrder, 2},
    // the failures come before the rule-entry kind, whose ruleId they also have
    {{L"ruleId", L"property", L"raw"}, c_propertyFailureOrder},
    {{L"ruleId", L"field", L"raw"}, c_resolutionFailureOrder},
    {{L"status", L"diagnostic"}, c_ruleTextResolutionOrder, 2},
    {{L"ruleId"}, c_ruleEntryOrder},
    {{L"domain", L"code", L"hex"}, c_errorOrder},
    // the report, its run and results, and the diagnostics and their subjects
    {{L"schemaVersion", L"run"}, c_reportOrder},
    {{L"requestedCommands"}, c_runOrder},
    {{L"command", L"status"}, c_resultOrder},
    {{L"code", L"message"}, c_diagnosticKeys, 0, {}, KeyLayout::Stored},
    {{L"friendlyName", L"value"}, c_friendlyValueOrder, 2},
    {{L"property"}, c_propertySubjectKeys, 0, {}, KeyLayout::Stored}};

const JsonObjectKind*
FindJsonObjectKind(const JsonObject& object)
{
	const auto matches = [&](const JsonObjectKind& kind)
	{
		return (kind.size == 0 || object.Size() == kind.size) &&
		       (kind.absentKey.empty() || !object.HasKey(kind.absentKey)) &&
		       std::ranges::all_of(
		           kind.keys,
		           [&](std::wstring_view key)
		           {
			           return key.empty() || object.HasKey(key);
		           });
	};
	const auto* kind = std::ranges::find_if(c_jsonObjectKinds, matches);
	return kind == std::end(c_jsonObjectKinds) ? nullptr : kind;
}

#if defined(FWDIAGNOSE_CHECK_JSON_KEY_ORDER)
// set by the tests while a report is written: PrettifyJson adds an entry for each object with a key its kind's
// order does not list, and for each object with more than one key that matches no kind
std::vector<std::wstring>* g_jsonKeyOrderDrift = nullptr;
#endif

void
CheckJsonKeyOrder([[maybe_unused]] const JsonObject& object, [[maybe_unused]] const JsonObjectKind* kind)
{
#if defined(FWDIAGNOSE_CHECK_JSON_KEY_ORDER)
	if (!g_jsonKeyOrderDrift)
	{
		return;
	}
	std::wstring keys;
	bool unlisted = !kind && object.Size() > 1;
	for (const auto& entry : object)
	{
		const std::wstring_view key = entry.Key();
		keys += (keys.empty() ? L"" : L", ") + std::wstring(key);
		unlisted = unlisted || (kind && std::ranges::find(kind->order, key) == kind->order.end());
	}
	if (unlisted)
	{
		g_jsonKeyOrderDrift->push_back(
		    (kind ? L"{" + std::wstring(kind->order.front()) + L", ...} order: " : std::wstring(L"no order: ")) + keys);
	}
#endif
}

std::wstring
InlineJson(const JsonObject& object, std::span<const std::wstring_view> order)
{
	std::wstring text = L"{ ";
	for (const auto key : order)
	{
		const auto member = object.GetNamedValue(key);
		text += (text.size() > 2 ? L", " : L"") + std::wstring(String(key).Stringify()) + L": ";
		text += member.ValueType() == JsonValueType::Object ? InlineJson(member.GetObject(), c_errorOrder)
		                                                    : std::wstring(member.Stringify());
	}
	return text + L" }";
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

		const auto* kind = FindJsonObjectKind(object);
		CheckJsonKeyOrder(object, kind);
		if (kind && kind->layout == KeyLayout::Inline)
		{
			return InlineJson(object, kind->order);
		}

		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			text += childIndent + std::wstring(String(key).Stringify()) + L": " + PrettifyJson(member, depth + 1);
			text += ++index < object.Size() ? L",\n" : L"\n";
		};

		const auto fieldOrder =
		    kind && kind->layout == KeyLayout::Lines ? kind->order : std::span<const std::wstring_view>{};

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

std::optional<JsonCommand>
ParseJsonCommand(PCWSTR argument)
{
	for (size_t index = 0; index < std::size(c_jsonCommands); ++index)
	{
		const auto* commandArgument = c_jsonCommands[index].argument;
		if (commandArgument && _wcsicmp(argument, commandArgument) == 0)
		{
			return static_cast<JsonCommand>(index);
		}
	}
	if (IsShieldsCommand(argument, L"-enable-shields-up") || IsShieldsCommand(argument, L"-disable-shields-up"))
	{
		return JsonCommand::ShieldsUpChange;
	}
	return std::nullopt;
}

void
JsonReport::Open(PCWSTR path, const std::vector<PCWSTR>& arguments)
{
	bool verbose = false;
	std::vector<JsonCommand> requested;
	for (const auto* argument : arguments)
	{
		if (_wcsicmp(argument, L"-verbose") == 0)
		{
			verbose = true;
			continue;
		}

		const auto command = ParseJsonCommand(argument);
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    !command.has_value(),
		    "-json supports -analyze-rules, -clean-rules, -analyze-inbound-rules, -analyze-wfp, either app-package "
		    "command, and Shields Up commands (plus -verbose).");
		requested.push_back(*command);
	}

	THROW_HR_IF_MSG(E_INVALIDARG, requested.empty(), "-json requires a supported report command.");

	for (size_t index = 0; index < std::size(c_jsonCommands); ++index)
	{
		THROW_HR_IF_MSG(
		    E_INVALIDARG,
		    c_jsonCommands[index].exclusiveMessage && requested.size() != 1 &&
		        std::ranges::find(requested, static_cast<JsonCommand>(index)) != requested.end(),
		    "%hs",
		    c_jsonCommands[index].exclusiveMessage);
	}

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
	run.SetNamedValue(
	    L"requestedCommands",
	    ToJsonArray(
	        requested,
	        [](JsonCommand command)
	        {
		        return String(Traits(command).name);
	        }));
	run.SetNamedValue(L"verbose", JsonValue::CreateBooleanValue(verbose));

	report.SetNamedValue(L"run", run);
	report.SetNamedValue(L"results", JsonArray{});
	report.SetNamedValue(L"diagnostics", JsonArray{});

	m_requested = std::move(requested);
	m_results.clear();
	m_document = std::move(report);
	m_output = std::move(output);
}

void
JsonReport::Finish(int exitCode, ReportRunOutcome outcome)
{
	// the report is closed whether or not it could be written
	const auto closeReport = wil::scope_exit(
	    [this]() noexcept
	    {
		    Close();
	    });

	// a non-rule result a writer failed stays failed; a rule result is failed only when it collected nothing
	bool allCompleted = m_document.GetNamedArray(L"diagnostics").Size() == 0;
	bool anyCollected = false;
	bool allRuleCommands = !m_results.empty();
	for (const auto& [command, result] : m_results)
	{
		const auto recorded = TryGetJsonStatus(result);
		if (Traits(command).statusRule == ResultStatusRule::CollectedData)
		{
			SetJsonStatus(
			    result,
			    !JsonRuleResultCollectedData(result)                                       ? JsonStatus::Failed
			    : recorded == JsonStatus::Failed || !IsJsonResultComplete(command, result) ? JsonStatus::Partial
			                                                                               : JsonStatus::Completed);
		}
		else
		{
			allRuleCommands = false;
			if (recorded != JsonStatus::Failed)
			{
				SetJsonStatus(
				    result,
				    IsJsonResultComplete(command, result) ? JsonStatus::Completed : JsonStatus::Partial);
			}
		}
		const auto status = TryGetJsonStatus(result);
		allCompleted = allCompleted && status == JsonStatus::Completed;
		anyCollected = anyCollected || (status.has_value() && IsCollected(*status));
	}

	JsonStatus runStatus{JsonStatus::Failed};
	if (allRuleCommands)
	{
		runStatus = outcome != ReportRunOutcome::StoppedEarly && exitCode == 0 && allCompleted ? JsonStatus::Completed
		            : anyCollected                                                             ? JsonStatus::Partial
		                                                                                       : JsonStatus::Failed;
	}
	else
	{
		runStatus = outcome == ReportRunOutcome::StoppedEarly ? JsonStatus::Failed
		            : exitCode == 0 && allCompleted           ? JsonStatus::Completed
		                                                      : JsonStatus::Partial;
	}

	auto run = m_document.GetNamedObject(L"run");
	run.SetNamedValue(L"finishedAt", String(Timestamp()));
	run.SetNamedValue(L"exitCode", JsonValue::CreateNumberValue(exitCode));
	SetJsonStatus(run, runStatus);

	const auto bytes = winrt::to_string(PrettifyJson(m_document) + L"\n");
	size_t offset = 0;
	while (offset < bytes.size())
	{
		const auto length = static_cast<DWORD>(std::min(bytes.size() - offset, static_cast<size_t>(MAXDWORD)));
		DWORD written{};
		THROW_LAST_ERROR_IF_MSG(
		    !WriteFile(m_output.get(), bytes.data() + offset, length, &written, nullptr),
		    "Failed to write JSON output.");
		THROW_HR_IF_MSG(E_UNEXPECTED, written == 0, "JSON output write made no progress.");
		offset += written;
	}

	THROW_LAST_ERROR_IF_MSG(!FlushFileBuffers(m_output.get()), "Failed to flush JSON output.");
}
} // namespace

bool
ProfileJsonReportEnabled() noexcept
{
	return ActiveJsonReport().IsOpen();
}

void
InitializeProfileJsonReport(PCWSTR path, const std::vector<PCWSTR>& arguments)
{
	ActiveJsonReport().Open(path, arguments);
}

void
FinishProfileJsonReport(int exitCode, ReportRunOutcome outcome)
{
	if (ProfileJsonReportEnabled())
	{
		ActiveJsonReport().Finish(exitCode, outcome);
	}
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
	ActiveJsonReport().Close();
}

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

	ActiveJsonReport().Result(command).GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").Append(output);
}

void
RecordProfileJsonFailure(JsonCommand command, HRESULT error, PCWSTR operation, PCSTR message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto& report = ActiveJsonReport();
	report.FailResult(command);
	report.Result(command)
	    .GetNamedArray(L"diagnostics")
	    .Append(FirewallProfileCollectionFailed(error, operation, std::wstring{winrt::to_hstring(message)}).ToJson());
}

void
RecordReportJsonFailure(HRESULT error, PCWSTR step, PCSTR message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	ActiveJsonReport().AddDiagnostic(RunInterrupted(error, step, std::wstring{winrt::to_hstring(message)}).ToJson());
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

			const auto verbose = ActiveJsonReport().Verbose();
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
	ActiveJsonReport().AppendStore(command, store);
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
		    {DiagnosticSeverity::Error,
		     L"app_packages_not_loaded",
		     L"Installed app packages could not be loaded, so no rule's package references were checked.",
		     GetAppPackagesLoadOperation(analysis.packagesLoadOperation),
		     JsonSubject({{L"property", String(L"installedPackages")}}),
		     DiagnosticError::Of(analysis.packagesLoadResult)});
		section.WriteTo(command, policy.store_type, L"packageAnalysis");
		return;
	}

	// a package whose SID could not be derived from its family name cannot be matched to the rules that name
	// it by package ID; a full-name failure is informational, because rules use the family-name SID
	if (analysis.packageIdFailed || std::ranges::any_of(
	                                    analysis.sidFailures,
	                                    [](const AppContainerSidFailure& failure)
	                                    {
		                                    return failure.kind == PackageNameKind::FamilyName;
	                                    }))
	{
		section.MarkPartial();
	}

	section.SetCount(L"packageIdRuleCount", analysis.packageIdRuleCount);
	section.SetCount(L"packageFamilyNameRuleCount", analysis.packageFamilyNameRuleCount);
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

	for (const auto& failure : analysis.sidFailures)
	{
		const bool familyName = failure.kind == PackageNameKind::FamilyName;
		section.AddDiagnostic(
		    {familyName ? DiagnosticSeverity::Error : DiagnosticSeverity::Info,
		     L"app_container_sid_not_derived",
		     familyName ? L"The app-container SID could not be derived from this installed package's family name, so "
		                  L"rules naming it by package ID are reported as referencing a missing package."
		                : L"The app-container SID could not be derived from this installed package's full name. Rules "
		                  L"use the family-name SID, so this does not affect the analysis.",
		     GetAppContainerSidOperation(failure.step),
		     JsonSubject(
		         {{L"property", String(L"installedPackages")},
		          {familyName ? L"packageFamilyName" : L"packageFullName", String(failure.packageName)}}),
		     DiagnosticError::Of(failure.error)});
	}

	section.WriteTo(command, policy.store_type, L"packageAnalysis");
}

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
	ActiveJsonReport().Result(command).GetNamedObject(L"data").SetNamedValue(inventoryKey, inventoryObject);
	if (command == JsonCommand::ListAppPackages && inventory.status == AppPackageInventoryStatus::Failed)
	{
		ActiveJsonReport().FailResult(command);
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
    const FirewallPolicyObjects& policy, const AppPackageReferenceAnalysisResult* analysis, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto store = NewJsonStoreRecord(policy);
	store.SetNamedValue(L"diagnostics", JsonArray{});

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

		const auto verbose = ActiveJsonReport().Verbose();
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

	ActiveJsonReport().AppendStore(command, store);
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
			    {DiagnosticSeverity::Info,
			     L"local_profile_name_not_resolved",
			     L"The local profile's ProfileList key did not resolve to an account name; a rule owner whose account "
			     L"name resolved and that matches localProfileSid is not reported as missing a local profile.",
			     GetUserOwnerLookupApiName(failure.step),
			     subject,
			     DiagnosticError::Of(failure.error)});
		}
		break;
	}
	case LocalProfileCheck::Failed:
	{
		section.Set(L"localProfileCheck", String(L"failed"));
		section.Set(L"missingLocalProfileRulesRecreated", JsonValue::CreateBooleanValue(true));
		section.AddDiagnostic(
		    {DiagnosticSeverity::Error,
		     L"local_profiles_not_read",
		     L"The local profile list could not be read from the registry, so no rule owner was checked for a local "
		     L"profile.",
		     GetLocalProfilesReadOperation(analysis.localProfilesReadOperation),
		     localProfilesSubject(),
		     DiagnosticError::Of(analysis.localProfilesReadResult)});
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
		    {DiagnosticSeverity::Error,
		     L"wfp_filters_not_loaded",
		     L"The WFP filters could not be read, so no rule was ranked by filter count.",
		     GetFiltersLoadOperation(rankings),
		     JsonSubject({{L"property", String(L"wfpFilters")}}),
		     DiagnosticError::Of(rankings.filtersLoadResult)});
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
// WriteInboundStoreUnavailableJson
//
// Writes the record of a store whose rules could not be loaded (other than a store that is not present),
// which -analyze-inbound-rules does not analyze: status not_collected or failed, a
// firewall_store_collection_unavailable diagnostic, and no inboundRuleAnalysis. Does nothing when JSON
// output is not enabled.
//
// Parameters:
//   policy  [in] - the store that failed to load
//   command [in] - the JSON command the store record belongs to, JsonCommand::AnalyzeInboundRules
//
void
WriteInboundStoreUnavailableJson(const FirewallPolicyObjects& policy, JsonCommand command)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	const auto store = NewJsonStoreRecord(policy);
	store.SetNamedValue(L"diagnostics", JsonArray{});
	SetJsonStoreLoadFailure(store, policy, L"inbound rule analysis");
	ActiveJsonReport().AppendStore(command, store);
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
//   command  [in] - the JSON command the store record belongs to, JsonCommand::AnalyzeInboundRules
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

	const auto store = NewJsonStoreRecord(policy);
	store.SetNamedValue(L"inboundRuleAnalysis", section.Finish());
	// a store that is not present has no rules: the analysis above reports zero counts
	SetJsonStatus(
	    store,
	    policy.load_result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ? JsonStatus::NotPresent
	                                                                   : JsonStatus::Completed);
	store.SetNamedValue(L"diagnostics", JsonArray{});
	RollUpJsonStoreStatus(store);
	ActiveJsonReport().AppendStore(command, store);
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

	const auto store = ActiveJsonReport().Store(command, policy.store_type);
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
// The section is the same with and without -verbose.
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
			    else
			    {
				    entry.SetNamedValue(L"localUserOwnerSid", JsonNullable(record.localUserOwnerSid));
			    }
		    }
		    entry.SetNamedValue(L"reason", String(CleanupReasonName(action.reason)));
		    entry.SetNamedValue(L"decision", String(CleanupDecisionName(action.decision)));
		    entry.SetNamedValue(L"approvalSource", ApprovalSourceValue(action.approvalSource));
		    return entry;
	    });
	if (FAILED(interruption))
	{
		section.AddDiagnostic(
		    {DiagnosticSeverity::Error,
		     L"cleanup_interrupted",
		     L"An error stopped the cleanup of this store; the actions taken before it are listed.",
		     L"clean_rules",
		     JsonSubject({{L"property", String(L"cleanup")}}),
		     DiagnosticError::Of(interruption)});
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
	const auto store = ActiveJsonReport().Store(command, policy.store_type);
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
	        DiagnosticSeverity::Error,
	        L"store_analysis_interrupted",
	        std::move(message),
	        step,
	        JsonSubject({{L"property", String(L"store")}, {L"store", String(StoreJsonName(policy.store_type))}}),
	        DiagnosticError::Of(error)}
	        .ToJson();

	auto store = ActiveJsonReport().FindStore(command, policy.store_type);
	if (!store)
	{
		store = NewJsonStoreRecord(policy);
		SetJsonStatus(store, JsonStatus::Failed);
		ActiveJsonReport().AppendStore(command, store);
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

namespace
{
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
	entry.SetNamedValue(L"calloutId", JsonCount(callout.calloutId));
	entry.SetNamedValue(L"name", String(callout.name));
	entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(callout.symbolicName));
	entry.SetNamedValue(L"driverName", JsonNullIfEmpty(callout.driverName));
	if (callout.driverName.empty())
	{
		entry.SetNamedValue(
		    L"driverNameResolution",
		    GetJsonResolutionObject(
		        L"unavailable",
		        {DiagnosticSeverity::Info,
		         L"wfp_callout_driver_name_unavailable",
		         L"The callout rundown did not report a driver name for this callout.",
		         L"read_callout_driver_names",
		         JsonSubject(
		             {{L"calloutKey", String(GuidToString(callout.calloutKey))},
		              {L"calloutId", JsonCount(callout.calloutId)}}),
		         DiagnosticError::Null()}));
	}
	entry.SetNamedValue(L"layerKey", String(GuidToString(callout.layerKey)));
	entry.SetNamedValue(L"layerName", String(winrt::to_hstring(callout.layerName)));
	entry.SetNamedValue(L"toolClassification", String(GetWfpToolClassification(callout.isThirdParty)));
	entry.SetNamedValue(L"enabledFilterCount", JsonCount(callout.enabledFilterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(callout.disabledFilterCount));
	return entry;
}

JsonObject
GetJsonWfpSublayerObject(const WfpSublayerEntry& sublayer)
{
	JsonObject entry;
	entry.SetNamedValue(L"sublayerKey", String(GuidToString(sublayer.details.subLayerKey)));
	entry.SetNamedValue(L"displayName", String(sublayer.details.displayName));
	entry.SetNamedValue(L"description", String(sublayer.details.description));
	entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(sublayer.symbolicName));
	entry.SetNamedValue(L"weight", JsonCount(sublayer.details.weight));
	entry.SetNamedValue(
	    L"toolClassification",
	    String(GetWfpToolClassification(sublayer.details.is_third_party_sublayer)));
	entry.SetNamedValue(L"filterCount", JsonCount(sublayer.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(sublayer.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", JsonCount(sublayer.details.persistentFilterCount));
	return entry;
}

JsonObject
GetJsonWfpProviderObject(const WfpProviderEntry& provider)
{
	JsonObject entry;
	entry.SetNamedValue(L"providerKey", String(GuidToString(provider.details.providerKey)));
	entry.SetNamedValue(L"displayName", String(provider.details.displayName));
	entry.SetNamedValue(L"serviceName", JsonNullIfEmpty(provider.details.serviceName));
	entry.SetNamedValue(L"symbolicName", JsonNullIfEmpty(provider.symbolicName));
	entry.SetNamedValue(
	    L"toolClassification",
	    String(GetWfpToolClassification(provider.details.is_third_party_provider)));
	entry.SetNamedValue(L"filterCount", JsonCount(provider.details.filterCount));
	entry.SetNamedValue(L"disabledFilterCount", JsonCount(provider.details.disabledFilterCount));
	entry.SetNamedValue(L"persistentFilterCount", JsonCount(provider.details.persistentFilterCount));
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

//
// WfpLoadFailed
//
// The collection diagnostic of a WFP object type whose load failed. subject.inventory says whether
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
JsonDiagnostic
WfpLoadFailed(PCWSTR objectType, const WfpObjectLoadResult& load)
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

	return {
	    DiagnosticSeverity::Error,
	    code,
	    std::move(message),
	    GetWfpLoadOperation(load),
	    JsonSubject(
	        {{L"objectType", String(objectType)}, {L"inventory", String(atStart ? L"unavailable" : L"incomplete")}}),
	    DiagnosticError::Of(load.error)};
}

// a filter whose callout is not in the collected inventory
JsonDiagnostic
ReferencedCalloutUnresolved(const WfpUnresolvedCalloutReference& reference, bool calloutInventoryComplete)
{
	return {
	    DiagnosticSeverity::Warning,
	    calloutInventoryComplete ? L"referenced_callout_not_found" : L"referenced_callout_not_collected",
	    calloutInventoryComplete
	        ? L"A filter references a callout not found in the collected inventory."
	        : L"A filter references a callout that was not collected; the callout inventory is incomplete, so the "
	          L"callout may exist.",
	    L"resolve_callout",
	    JsonSubject(
	        {{L"filterId", String(std::to_wstring(reference.filterId))},
	         {L"filterKey", String(GuidToString(reference.filterKey))},
	         {L"filterName", String(reference.filterName)},
	         {L"calloutKey", String(GuidToString(reference.calloutKey))},
	         {L"enabled", JsonValue::CreateBooleanValue(!reference.disabled)}}),
	    DiagnosticError::Null()};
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
		diagnostics.Append(WfpLoadFailed(objectType, *load).ToJson());
	}

	for (const auto& reference : analysis.unresolvedCalloutReferences)
	{
		diagnostics.Append(ReferencedCalloutUnresolved(reference, analysis.calloutInventoryComplete).ToJson());
	}

	JsonObject collection;
	SetJsonStatus(
	    collection,
	    anyFailed && allUnavailable ? JsonStatus::Failed
	    : anyFailed                 ? JsonStatus::Partial
	                                : JsonStatus::Completed);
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
			entry.SetNamedValue(L"weight", JsonCount(sublayer->details.weight));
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
			entry.SetNamedValue(L"serviceName", JsonNullIfEmpty(provider->details.serviceName));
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
		entry.SetNamedValue(L"sublayerName", JsonNullable(filter.sublayerName));
		entry.SetNamedValue(L"calloutKey", String(GuidToString(filter.calloutKey)));
		entry.SetNamedValue(L"enabled", JsonValue::CreateBooleanValue(!filter.disabled));
		filters.Append(entry);
	}

	JsonObject summary;
	summary.SetNamedValue(L"calloutCount", JsonCount(analysis.callouts.size()));
	summary.SetNamedValue(L"thirdPartyCalloutCount", JsonCount(thirdPartyCallouts.Size()));
	summary.SetNamedValue(L"sublayerCount", JsonCount(analysis.sublayers.size()));
	summary.SetNamedValue(L"thirdPartySublayerCount", JsonCount(thirdPartySublayers.Size()));
	summary.SetNamedValue(L"providerCount", JsonCount(analysis.providers.size()));
	summary.SetNamedValue(L"thirdPartyProviderCount", JsonCount(thirdPartyProviders.Size()));
	summary.SetNamedValue(L"filterCount", JsonCount(analysis.filterCount));
	summary.SetNamedValue(L"disabledFilterCount", JsonCount(analysis.disabledFilterCount));
	summary.SetNamedValue(L"persistentFilterCount", JsonCount(analysis.persistentFilterCount));
	summary.SetNamedValue(L"enabledCalloutFilterCount", JsonCount(analysis.enabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyEnabledCalloutFilterCount",
	    JsonCount(analysis.thirdPartyEnabledCalloutFilterCount));
	summary.SetNamedValue(L"disabledCalloutFilterCount", JsonCount(analysis.disabledCalloutFilterCount));
	summary.SetNamedValue(
	    L"thirdPartyDisabledCalloutFilterCount",
	    JsonCount(analysis.thirdPartyDisabledCalloutFilterCount));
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

	ActiveJsonReport().Result(JsonCommand::AnalyzeWfp);
}

void
RecordWfpAnalysisFailure(HRESULT error, PCWSTR operation, std::wstring_view message)
{
	if (!ProfileJsonReportEnabled())
	{
		return;
	}

	auto& report = ActiveJsonReport();
	report.FailResult(JsonCommand::AnalyzeWfp);
	report.Result(JsonCommand::AnalyzeWfp)
	    .GetNamedArray(L"diagnostics")
	    .Append(JsonDiagnostic{
	        DiagnosticSeverity::Error,
	        L"firewall_admin_access_denied",
	        std::wstring{message},
	        operation,
	        JsonSubject({{L"property", String(L"firewallPolicy")}}),
	        DiagnosticError::Of(error)}
	                .ToJson());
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
	const bool collectionFailed = TryGetJsonStatus(collection) == JsonStatus::Failed;

	JsonObject data;
	data.SetNamedValue(L"collection", collection);
	data.SetNamedValue(L"summary", GetJsonWfpSummaryObject(analysis, sublayersInJsonOrder, providersInJsonOrder));
	if (verbose)
	{
		data.SetNamedValue(L"callouts", ToJsonArray(analysis.callouts, GetJsonWfpCalloutObject));
		data.SetNamedValue(
		    L"sublayers",
		    ToJsonArray(
		        sublayersInJsonOrder,
		        [](const WfpSublayerEntry* sublayer)
		        {
			        return GetJsonWfpSublayerObject(*sublayer);
		        }));
		data.SetNamedValue(
		    L"providers",
		    ToJsonArray(
		        providersInJsonOrder,
		        [](const WfpProviderEntry* provider)
		        {
			        return GetJsonWfpProviderObject(*provider);
		        }));
		data.SetNamedValue(L"filtersWithoutProviderCount", JsonCount(analysis.filtersWithoutProviderCount));
	}

	auto& report = ActiveJsonReport();
	report.Result(JsonCommand::AnalyzeWfp).SetNamedValue(L"data", data);
	if (collectionFailed)
	{
		report.FailResult(JsonCommand::AnalyzeWfp);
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

	auto& report = ActiveJsonReport();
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