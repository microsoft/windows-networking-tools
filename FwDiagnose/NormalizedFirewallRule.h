// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <string>
#include <string_view>
#include <cstdint>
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

struct NormalizedFirewallRule
{
	NormalizedFirewallRule(const FW_RULE* fwRule, WORD requestedRuleVersion);

	const FW_RULE* fw_rule{};
	WORD requested_rule_version{};
	std::wstring rule_id{};
	NormalizedString rule_name{NormalizedString::Create(L"")};
	std::wstring rule_description{};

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
ReturnRuleContentFields(const NormalizedFirewallRule& rule_details);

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
