// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <string>
#include <string_view>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>
#include <Windows.h>

#include "firewall.h"
#include "NormalizedString.h"
#include "RulePackageIdentity.h"
#include "WfpCounters.h"

// true for a 32-bit process on 64-bit Windows, where the paths it sees differ from the paths rules refer to
bool
RunningUnderWow64() noexcept;

// true for a 32-bit WOW64 process running on ARM64 Windows (or when host architecture cannot be verified)
bool
RunningUnderWow64OnArm64() noexcept;

namespace details
{
using EnvVarLookupFn = std::function<std::optional<std::wstring>(PCWSTR name)>;

// expands environment variables in original_filename as a native 64-bit process sees them, mapping WOW64
// variables without mutating the process environment
std::wstring
ExpandStringAsNative(const std::wstring& original_filename, HRESULT& error, const EnvVarLookupFn& lookupEnv = {});

// true when path contains a \Sysnative\ segment or ends with \Sysnative (case-insensitive)
bool
PathReferencesSysnative(std::wstring_view path) noexcept;

// looks up path with WOW64 filesystem redirection temporarily disabled (returning ERROR_PATH_NOT_FOUND for \Sysnative\)
HANDLE
FindFileAsNative(PCWSTR path, WIN32_FIND_DATAW& findData, HRESULT& error) noexcept;
} // namespace details

// placeholders shared by the firewall rule printers so every rule prints the same set of fields
inline constexpr PCWSTR FirewallRuleNoValueText = L"(none)";
inline constexpr PCWSTR FirewallRuleEmptyText = L"(empty)";

// (none) for nullptr, (empty) for an empty string, otherwise the string
std::wstring
FirewallRuleTextToString(PCWSTR value);

// rule text made safe for one console line: control characters print as \n, \r, \t, or \uXXXX; other text is unchanged
std::wstring
GetEscapedConsoleText(std::wstring_view text);

// the step that failed when a rule's local user owner SID was not resolved to an account
enum class UserOwnerResolveFailure : uint8_t
{
	None,
	InvalidSidString,
	AccountLookupFailed
};

// whether a failed lookup means the object is absent (a finding) or the lookup itself failed (an operational error)
enum class LookupFailureKind : uint8_t
{
	ExpectedAbsence,
	OperationalError
};

// classifies a failed FindFirstFileExW of a rule's application path
//   [in] error - HRESULT_FROM_WIN32 of GetLastError() after FindFirstFileExW failed
// returns ExpectedAbsence for ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_INVALID_DRIVE and ERROR_INVALID_NAME;
// otherwise OperationalError
LookupFailureKind
GetFileLookupFailureKind(HRESULT error) noexcept;

// classifies a failed resolution of a local user owner SID to an account
//   [in] step - the call that failed
//   [in] error - HRESULT_FROM_WIN32 of its last error
// returns ExpectedAbsence for ERROR_INVALID_SID or ERROR_INVALID_PARAMETER from ConvertStringSidToSidW and
// ERROR_NONE_MAPPED from LookupAccountSidW; otherwise OperationalError
LookupFailureKind
GetUserOwnerLookupFailureKind(UserOwnerResolveFailure step, HRESULT error) noexcept;

// the Win32 API that failed for a resolve step: ConvertStringSidToSidW, LookupAccountSidW, or nullptr for None
PCWSTR
GetUserOwnerLookupApiName(UserOwnerResolveFailure step) noexcept;

// the rule field whose text is resolved from a string resource
enum class RuleTextField : uint8_t
{
	Name,
	Description
};

// how a rule's name or description was resolved
enum class RuleTextStatus : uint8_t
{
	// the rule's field is null: there is no raw or resolved text
	Absent,
	// plain text, not an indirect string: the resolved text is the raw text
	NotIndirect,
	// an AppX "@{...ms-resource://...}" reference, which is not resolved: the resolved text is the raw text
	AppxResource,
	// an indirect string "@<path>,<id>" whose string resource was loaded
	Resolved,
	// an indirect string whose string resource could not be loaded: there is no resolved text
	Failed
};

// why an indirect string was not resolved; checked in this order, so the first that applies is reported
enum class RuleTextFailure : uint8_t
{
	None,
	// not "@<path>,<id>": no comma, an empty path or ID, or an ID that is not an optional '-' and digits up to 65535
	InvalidReference,
	PathExpansionFailed,
	DllLoadFailed,
	// LoadStringW returned 0
	NotFound
};

// a rule's name or description as stored in the rule, and as resolved from a string resource
struct RuleTextResolution
{
	// nullopt when the rule's field is null
	std::optional<std::wstring> raw;
	// in its original case; nullopt when the field is null or the resolution failed
	std::optional<std::wstring> resolved;
	RuleTextStatus status{RuleTextStatus::Absent};
	RuleTextFailure failure{RuleTextFailure::None};
	// the failing call's error, as an HRESULT; S_OK when there is none (InvalidReference)
	HRESULT error{S_OK};
};

// a rule's name and description; copied into findings and records, so they never refer into the rules
struct RuleText
{
	RuleTextResolution name;
	RuleTextResolution description;
};

// a module loaded by StringResourceLoader::loadModuleAsDataFile; released when the last copy is destroyed
using StringResourceModule = std::shared_ptr<void>;

// the system calls that resolve an indirect string; tests supply fakes. Each returns S_OK or the failure,
// as an HRESULT. Exceptions they throw (for example std::bad_alloc) propagate to the caller.
struct StringResourceLoader
{
	// expands the environment variables in the path from the reference
	std::function<HRESULT(const std::wstring& path, std::wstring& expandedPath)> expandPath;
	// loads the expanded path as a data file
	std::function<HRESULT(const std::wstring& expandedPath, StringResourceModule& module)> loadModuleAsDataFile;
	// copies the string with the ID from the module
	std::function<HRESULT(HMODULE module, UINT id, std::wstring& text)> loadString;
};

// resolves one rule's raw name or description text (nullptr when the field is null)
using RuleTextResolver = std::function<RuleTextResolution(PCWSTR rawText)>;

//
// GetDefaultStringResourceLoader
//
// Returns:
//   The loader that calls ExpandEnvironmentStringsW, LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE), and LoadStringW.
//
const StringResourceLoader&
GetDefaultStringResourceLoader();

//
// GetResolvedRuleText
//
// Resolves a rule's name or description. Text that does not start with '@' is not indirect, and an AppX
// "@{...ms-resource://...}" reference is not resolved; both resolve to the raw text. Any other text starting
// with '@' must be "@<path>,<id>": the last comma separates the path from the ID, the path is not empty, and
// the ID is an optional '-' followed by ASCII digits whose value is at most 65535. The reference is checked
// before the path is expanded or the module loaded.
//
// Parameters:
//   rawText [in] - the rule's text, or nullptr when the field is null
//   loader  [in] - the calls that expand the path, load the module, and load the string
//
// Returns:
//   The raw text, the resolved text (nullopt on failure), the status, and on failure the first failure in the
//   order invalid reference, path expansion, module load, string not found, with the failing call's error.
//
RuleTextResolution
GetResolvedRuleText(PCWSTR rawText, const StringResourceLoader& loader);

//
// GetDefaultRuleTextResolver
//
// Returns:
//   The resolver that calls GetResolvedRuleText with GetDefaultStringResourceLoader().
//
const RuleTextResolver&
GetDefaultRuleTextResolver();

//
// GetRuleTextFailureCode
//
// Parameters:
//   failure [in] - why an indirect string was not resolved
//
// Returns:
//   The stable code reported in the JSON and on the console, e.g. L"string_resource_dll_load_failed";
//   an empty string for None.
//
PCWSTR
GetRuleTextFailureCode(RuleTextFailure failure) noexcept;

//
// GetRuleTextFailureMarker
//
// Parameters:
//   resolution [in] - a rule's name or description
//
// Returns:
//   L" (string resource resolution failed: <code>)" when the resolution failed; otherwise an empty string.
//
std::wstring
GetRuleTextFailureMarker(const RuleTextResolution& resolution);

//
// GetRuleTextForConsole
//
// Parameters:
//   resolution [in] - a rule's name or description
//
// Returns:
//   The resolved text (FirewallRuleEmptyText when it is empty), or on failure the raw text followed by
//   GetRuleTextFailureMarker; FirewallRuleNoValueText when the field is null. Not escaped: callers pass it
//   through GetEscapedConsoleText.
//
std::wstring
GetRuleTextForConsole(const RuleTextResolution& resolution);

struct NormalizedFirewallRule
{
	NormalizedFirewallRule(const FW_RULE* fwRule, WORD requestedRuleVersion);
	// resolver resolves the rule's name and description; tests supply a fake
	NormalizedFirewallRule(const FW_RULE* fwRule, WORD requestedRuleVersion, const RuleTextResolver& resolver);

	const FW_RULE* fw_rule{};
	WORD requested_rule_version{};
	std::wstring rule_id{};
	// the comparison and grouping key: the normalized resolved name, or the normalized raw name when the
	// resolution failed
	NormalizedString rule_name{NormalizedString::Create(L"")};
	// the resolved description, or the raw description when the resolution failed
	std::wstring rule_description{};
	// the raw and resolved name and description, and how they were resolved
	RuleText rule_text{};

	NormalizedString normalized_rule_details{NormalizedString::Create(L"")};
	NormalizedString normalized_package_family_name{NormalizedString::Create(L"")};

	std::wstring local_user_owner_name{};
	std::wstring local_user_domain_name{};

	std::string resolve_name_failure_string;
	UserOwnerResolveFailure resolve_name_failure{UserOwnerResolveFailure::None};
	HRESULT resolve_name_error{S_OK};
	std::optional<bool> successfully_resolved_user_name{std::nullopt};
	std::optional<bool> successfully_resolved_user_name_with_local_profile{std::nullopt};

	std::string local_application_failure_string;
	std::optional<bool> local_application_exists{std::nullopt};
	// S_OK unless the file lookup itself failed
	HRESULT local_application_lookup_error{S_OK};
	// S_OK unless expanding the environment variables in the path failed, which left the file unchecked
	HRESULT local_application_expand_error{S_OK};

	// nullopt unless the rule has a package ID or a package family name
	std::optional<RulePackageIdentity> package_identity;

	bool is_rule_enabled = false;
	bool is_rule_deleted = false;
	bool missing_package_id = false;
	bool missing_package_family_name = false;
	bool matched_app_container{false};
	bool unresolve_user_sid = false;
	bool local_application_uses_per_user_variable = false;
	bool local_application_uses_service_profile_variable = false;

	NormalizedFirewallRule(const NormalizedFirewallRule&) = delete;
	NormalizedFirewallRule&
	operator=(const NormalizedFirewallRule&) = delete;

	NormalizedFirewallRule(NormalizedFirewallRule&&) noexcept = default;
	NormalizedFirewallRule&
	operator=(NormalizedFirewallRule&&) noexcept = default;

	~NormalizedFirewallRule() = default;

	std::wstring
	PrintRule() const;

	// the normalized name followed by GetRuleTextFailureMarker when its resolution failed; not escaped
	std::wstring
	GetRuleNameForConsole() const;

	// FW_RULE is allocated for the requested version, and the rule supports only the fields of its own schema version
	bool
	SupportsFieldsFromVersion(WORD version) const noexcept
	{
		return requested_rule_version >= version && fw_rule->wSchemaVersion >= version;
	}

	// nullptr when the requested version or the rule's schema version predates the field (2.33)
	PCWSTR
	PackageFamilyName() const noexcept
	{
		return SupportsFieldsFromVersion(FW_BINARY_VERSION_33) ? fw_rule->wszPackageFamilyName : nullptr;
	}

	// placeholder for a field that the rule's schema version or the requested version does not support
	std::wstring
	FieldNotAvailableText() const;

	bool
	RuleTargetsLocalUser() const;
	bool
	RuleTargetsNtService() const;
	bool
	RuleTargetsLocalNonSystemApplication() const;
	bool
	RuleTargetsLocalSystemApplication() const;
	bool
	RuleTargetsLocalAppxRuleApplication() const;

  private:
	void
	ReportListWithNoEntries(PCSTR list_description) const;
	void
	CheckIfLocalApplicationExists();
	void
	ProcessLocalUserSid();
	void
	ProcessPackageIdentity();

	void
	AppendValue(const GUID& guid);
	void
	AppendValue(const FW_PORT_RANGE_LIST& list);
	void
	AppendValue(const FW_ICMP_TYPE_CODE_LIST& list);

	void
	AppendValue(const FW_IPV4_SUBNET_LIST& list);
	void
	AppendValue(const FW_IPV6_SUBNET_LIST& list);
	void
	AppendValue(const FW_IPV4_RANGE_LIST& list);
	void
	AppendValue(const FW_IPV6_RANGE_LIST& list);

	void
	AppendValue(const FW_INTERFACE_LUIDS& interface_luids);
	void
	AppendValue(const FW_OS_PLATFORM_LIST& list);
	void
	AppendValue(const FW_OBJECT_METADATA* pMetadata);
	void
	AppendValue(const FW_NETWORK_NAMES& network_names);
	void
	AppendValue(const FW_RULE::FW_DYNAMIC_KEYWORD_ADDRESS_ID_LIST& list);

	void
	AppendValue(PCWSTR value)
	{
		if (!value || value[0] == L'\0')
		{
			normalized_rule_details.value.append(L"null,");
			return;
		}

		NormalizedString normalized_string = NormalizedString::Create(value);
		normalized_string.value += L',';

		normalized_rule_details.append(std::move(normalized_string));
	}

	void
	AppendValue(PWSTR value)
	{
		const PCWSTR const_value{value};
		return AppendValue(const_value);
	}
	template <typename T>
	void
	AppendValue(T t)
	{
		// convert any integer type T
		const auto convertedValue = static_cast<uint64_t>(t);
		normalized_rule_details.value.append(std::to_wstring(convertedValue) + L',');
	}
};

// records a failed FindFirstFileExW: missing for an expected absence, otherwise left unchecked (nullopt) with the API
// name in the text
//   [in,out] rule - sets local_application_lookup_error, local_application_failure_string and, for an absence,
//                   local_application_exists = false
//   [in] error - HRESULT_FROM_WIN32 of the last error
void
RecordFileLookupFailure(NormalizedFirewallRule& rule, HRESULT error);

// records a failed owner SID resolution: unresolved for an expected outcome, otherwise left unchecked (nullopt) with
// the API name in the text
//   [in,out] rule - sets resolve_name_failure, resolve_name_error, resolve_name_failure_string and, for an expected
//                   outcome, successfully_resolved_user_name = false
//   [in] step - InvalidSidString or AccountLookupFailed
//   [in] error - HRESULT_FROM_WIN32 of the last error
void
RecordUserOwnerLookupFailure(NormalizedFirewallRule& rule, UserOwnerResolveFailure step, HRESULT error);

// one line of the verbose inbound-rule summary: the JSON key, the console label, and the value both print
struct RuleContentField
{
	PCWSTR jsonKey{};
	PCWSTR label{};
	std::wstring value;
};

// whether FormatRuleContents prints the line saying the rule's app package is not installed
enum class MissingPackageNotice : uint8_t
{
	Print,
	Omit
};

// the fields of the verbose inbound-rule summary, the same for every schema version and protocol
std::vector<RuleContentField>
GetRuleContentFields(const NormalizedFirewallRule& rule_details);

// one numbered rule: the normalized rule name, then one line per field
std::wstring
FormatRuleContents(
    const NormalizedFirewallRule& rule_details,
    size_t counter,
    const std::vector<RuleContentField>& fields,
    MissingPackageNotice notice);

// the verbose rule summary: one numbered rule with the same labels for every schema version and protocol
std::wstring
PrintRuleContents(const NormalizedFirewallRule& rule_details, size_t counter);

// one rule name or description whose string resource could not be resolved; copied from the rule
struct RuleTextResolutionFailure
{
	// nullopt when the rule's ID is null
	std::optional<std::wstring> ruleId;
	RuleTextField field{RuleTextField::Name};
	RuleTextResolution resolution;
};

//
// GetRuleTextResolutionFailures
//
// Collects a store's rule names and descriptions whose string resource could not be resolved.
//
// Parameters:
//   rules [in] - the store's rules
//
// Returns:
//   One entry per failed name or description, sorted alphabetically by rule ID (a null ID first), the name
//   before the description of the same rule.
//
std::vector<RuleTextResolutionFailure>
GetRuleTextResolutionFailures(const std::vector<NormalizedFirewallRule>& rules);

//
// PrintRuleTextResolutionFailures
//
// Formats the failures from GetRuleTextResolutionFailures as console text, printed in summary and verbose output.
//
// Parameters:
//   failures [in] - one store's failures
//
// Returns:
//   A count line and one line per failure with the rule ID, the field, the raw text, the failure code, and the
//   error when there is one; all externally supplied text escaped. Empty when there are no failures.
//
std::wstring
PrintRuleTextResolutionFailures(const std::vector<RuleTextResolutionFailure>& failures);

// a rule property derived by an API call whose failure is reported in the store's propertyFailures
enum class DerivedProperty : uint8_t
{
	// the app-container SID derived from the package family name
	PackageId,
	// the account name looked up from the local user owner SID
	LocalUserOwner
};

// which property failures GetPropertyFailures collects
enum class PropertyFailureScope : uint8_t
{
	// analyze_rules, clean_rules: the package ID of every rule
	PackageId,
	// clean_rules, after the owner analysis: the operational owner-lookup failures of rules with is_rule_deleted
	DeletedRuleLocalUserOwner
};

// one rule property whose derivation failed; copied from the rule
struct PropertyFailure
{
	// nullopt when the rule's ID is null
	std::optional<std::wstring> ruleId;
	DerivedProperty property{DerivedProperty::PackageId};
	// the package family name (PackageId) or the owner SID string (LocalUserOwner)
	std::wstring raw;
	// the literal API name that failed
	PCWSTR operation{};
	HRESULT error{S_OK};
};

//
// GetPropertyFailures
//
// Collects a store's rule properties whose derivation failed, for the scope.
//
// Parameters:
//   rules [in] - the store's rules
//   scope [in] - the properties and rules to collect
//
// Returns:
//   The packageId entries, then the localUserOwner entries, each in rule order (IsOrderedByNameThenId).
//   An owner lookup that failed with an expected outcome is not a failure.
//
std::vector<PropertyFailure>
GetPropertyFailures(const std::vector<NormalizedFirewallRule>& rules, PropertyFailureScope scope);

// true when an entry's name or description failed to resolve, or its package ID could not be derived:
// exactly the entries SetJsonRuleText/SetJsonPackageIdentity write nameResolution, descriptionResolution or
// packageIdFailures for
bool
EntryHasDerivationFailure(const std::optional<RulePackageIdentity>& packageIdentity, const RuleText& ruleText) noexcept;

// EntryHasDerivationFailure for the rule, or an operational (not expected) owner-lookup failure
bool
RuleHasDerivationFailure(const NormalizedFirewallRule& rule) noexcept;

//
// IsOrderedByNameThenId
//
// The order rules are reported in: by name, then by rule ID, so the order never depends on the order the
// store enumerated the rules in.
//
// Parameters:
//   lhs [in] - a rule
//   rhs [in] - another rule
//
// Returns:
//   true when lhs belongs before rhs: alphabetically by normalized name (NormalizedString::AlphabeticalCompare),
//   then by rule ID as for wcscmp, a missing rule ID first.
//
bool
IsOrderedByNameThenId(const NormalizedFirewallRule& lhs, const NormalizedFirewallRule& rhs) noexcept;

inline int
CompareFlagsIgnoringActive(_In_ const FW_RULE* lhs, _In_ const FW_RULE* rhs) noexcept
{
	// remove the FW_RULE_FLAGS_ACTIVE flag from both before comparing
	const auto lhs_flags = lhs->wFlags & ~FW_RULE_FLAGS_ACTIVE;
	const auto rhs_flags = rhs->wFlags & ~FW_RULE_FLAGS_ACTIVE;
	if (lhs_flags == rhs_flags)
	{
		return 0;
	}
	return lhs_flags < rhs_flags ? -1 : 1;
}

inline int
CompareFlags(_In_ const FW_RULE* lhs, _In_ const FW_RULE* rhs) noexcept
{
	if (lhs->wFlags == rhs->wFlags)
	{
		return 0;
	}
	return lhs->wFlags < rhs->wFlags ? -1 : 1;
}

inline int
CompareKeywordsIgnoringLocalSubnet(_In_ const FW_RULE* lhs, _In_ const FW_RULE* rhs) noexcept
{
	// remove the FW_ADDRESS_KEYWORD_LOCAL_SUBNET flag from both before comparing
	const auto lhs_local_v4_keywords = lhs->LocalAddresses.dwV4AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	const auto rhs_local_v4_keywords = rhs->LocalAddresses.dwV4AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	if (lhs_local_v4_keywords != rhs_local_v4_keywords)
	{
		return lhs_local_v4_keywords < rhs_local_v4_keywords ? -1 : 1;
	}

	const auto lhs_local_v6_keywords = lhs->LocalAddresses.dwV6AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	const auto rhs_local_v6_keywords = rhs->LocalAddresses.dwV6AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	if (lhs_local_v6_keywords != rhs_local_v6_keywords)
	{
		return lhs_local_v6_keywords < rhs_local_v6_keywords ? -1 : 1;
	}

	const auto lhs_remote_v4_keywords = lhs->RemoteAddresses.dwV4AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	const auto rhs_remote_v4_keywords = rhs->RemoteAddresses.dwV4AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	if (lhs_remote_v4_keywords != rhs_remote_v4_keywords)
	{
		return lhs_remote_v4_keywords < rhs_remote_v4_keywords ? -1 : 1;
	}

	const auto lhs_remote_v6_keywords = lhs->RemoteAddresses.dwV6AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	const auto rhs_remote_v6_keywords = rhs->RemoteAddresses.dwV6AddressKeywords & ~FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	if (lhs_remote_v6_keywords != rhs_remote_v6_keywords)
	{
		return lhs_remote_v6_keywords < rhs_remote_v6_keywords ? -1 : 1;
	}

	return 0;
}

inline int
CompareKeywords(_In_ const FW_RULE* lhs, _In_ const FW_RULE* rhs) noexcept
{
	if (lhs->LocalAddresses.dwV4AddressKeywords != rhs->LocalAddresses.dwV4AddressKeywords)
	{
		return lhs->LocalAddresses.dwV4AddressKeywords < rhs->LocalAddresses.dwV4AddressKeywords ? -1 : 1;
	}

	if (lhs->LocalAddresses.dwV6AddressKeywords != rhs->LocalAddresses.dwV6AddressKeywords)
	{
		return lhs->LocalAddresses.dwV6AddressKeywords < rhs->LocalAddresses.dwV6AddressKeywords ? -1 : 1;
	}

	if (lhs->RemoteAddresses.dwV4AddressKeywords != rhs->RemoteAddresses.dwV4AddressKeywords)
	{
		return lhs->RemoteAddresses.dwV4AddressKeywords < rhs->RemoteAddresses.dwV4AddressKeywords ? -1 : 1;
	}

	if (lhs->RemoteAddresses.dwV6AddressKeywords != rhs->RemoteAddresses.dwV6AddressKeywords)
	{
		return lhs->RemoteAddresses.dwV6AddressKeywords < rhs->RemoteAddresses.dwV6AddressKeywords ? -1 : 1;
	}

	return 0;
}

enum ComparisonPolicy : uint8_t
{
	comparison_policy_compare_all = 0x0,
	comparison_policy_skip_comparing_profiles = 0x1,
	comparison_policy_skip_comparing_if_enabled = 0x2,
	comparison_policy_skip_comparing_local_subnet = 0x4,
};
DEFINE_ENUM_FLAG_OPERATORS(ComparisonPolicy)

// returns the same integer value as memcmp()
// -1 if lhs < rhs, 0 if equal, +1 if lhs > rhs
inline int
RuleDetailsComparison(
    const NormalizedFirewallRule& lhs,
    const NormalizedFirewallRule& rhs,
    ComparisonPolicy policy = comparison_policy_compare_all) noexcept
{
	// check the optional fields based off the bool input parameters
	if (policy & comparison_policy_skip_comparing_profiles)
	{
		// don't compare dwProfiles
	}
	else if (lhs.fw_rule->dwProfiles != rhs.fw_rule->dwProfiles)
	{
		return lhs.fw_rule->dwProfiles < rhs.fw_rule->dwProfiles ? -1 : 1;
	}

	int flag_comparison = 0;
	if (policy & comparison_policy_skip_comparing_if_enabled)
	{
		// don't match if the rules are enabled
		flag_comparison = CompareFlagsIgnoringActive(lhs.fw_rule, rhs.fw_rule);
	}
	else
	{
		flag_comparison = CompareFlags(lhs.fw_rule, rhs.fw_rule);
	}
	if (flag_comparison != 0)
	{
		return flag_comparison;
	}

	int keyword_comparison = 0;
	if (policy & comparison_policy_skip_comparing_local_subnet)
	{
		keyword_comparison = CompareKeywordsIgnoringLocalSubnet(lhs.fw_rule, rhs.fw_rule);
	}
	else
	{
		keyword_comparison = CompareKeywords(lhs.fw_rule, rhs.fw_rule);
	}
	if (keyword_comparison != 0)
	{
		return keyword_comparison;
	}

	return NormalizedString::StringCompare(lhs.normalized_rule_details, rhs.normalized_rule_details);
}
