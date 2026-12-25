// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Verifies that NormalizedFirewallRule::PrintRule prints the same fields for every schema version and IP protocol,
// with placeholders for fields the rule's schema version or protocol cannot carry.

#include <algorithm>
#include <array>
#include <cstdio>
#include <deque>
#include <format>
#include <functional>
#include <map>
#include <new>
#include <numeric>
#include <optional>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>
#include <string_view>

#include <io.h>
#include <wil/network.h>
#include <Windows.h>
#include <sddl.h>
#include <userenv.h>
#include <wil/resource.h>

#include "..\NormalizedFirewallRule.h"
#include "..\ApplicationAnalysis.h"
#include "..\PackageAnalysis.h"
#include "..\UserOwnerAnalysis.h"
#include "..\FilterRanking.h"
#include "..\DuplicateAnalysis.h"
#include "..\InboundProfileAnalysis.h"
#include "..\RuleTargetAnalysis.h"
#include "..\AppPackageReferenceAnalysis.h"
#include "..\WfpAnalysis.h"
#include "..\ProfileJsonReport.h"
#include "..\ShieldsUpChange.h"
#include "..\RuleStatusAnalysis.h"
#include "..\FirewallRules.h"
#include "..\AppContainers.h"

bool
VerboseOutputEnabled() noexcept
{
	return false;
}

bool
DebugOutputEnabled() noexcept
{
	return false;
}

// the failures DeleteDuplicateRules reports, in order
std::vector<HRESULT> g_recorded_failures;

void
RecordOperationFailure(HRESULT error) noexcept
{
	g_recorded_failures.push_back(error);
}

// The string helpers AnalyzeWfp calls from the WFP sources, which this test does not compile (they need a WFP
// engine). Each result is derived from its input only; a key whose Data2 is WfpBuiltInMarker is a built-in key.
constexpr unsigned short WfpBuiltInMarker = 1;

bool
IsBuiltInCalloutKey(const GUID& calloutKey)
{
	return calloutKey.Data2 == WfpBuiltInMarker;
}

std::wstring
GetInternalCalloutString(const CalloutDetails& callout)
{
	return callout.callout_key.Data2 == WfpBuiltInMarker ? L"FWPM_CALLOUT_TEST" : L"";
}

std::wstring
GetCalloutConsoleName(const CalloutDetails& callout)
{
	return callout.name_is_null ? std::wstring{L"(no name)"} : callout.name;
}

std::wstring
PrintCallout(const CalloutDetails& callout)
{
	return L"callout-text " + callout.name;
}

std::string
FwpmLayerToString(const GUID& layerGuid)
{
	return std::format("LAYER_{:X}", layerGuid.Data1);
}

std::wstring
SublayerToString(const SubLayerDetails& sublayer)
{
	return L"sublayer-text " + sublayer.displayName;
}

std::wstring
ProviderToString(const ProviderDetails& provider)
{
	return L"provider-text " + provider.displayName;
}

PCWSTR
GetBuiltInSublayerName(const GUID& subLayerKey) noexcept
{
	return subLayerKey.Data2 == WfpBuiltInMarker ? L"FWPM_SUBLAYER_TEST" : nullptr;
}

PCWSTR
GetBuiltInProviderName(const GUID& providerKey) noexcept
{
	return providerKey.Data2 == WfpBuiltInMarker ? L"FWPM_PROVIDER_TEST" : nullptr;
}

namespace
{
int g_failures = 0;
int g_checks = 0;

void
Check(bool condition, const char* description)
{
	++g_checks;
	if (!condition)
	{
		++g_failures;
		std::printf("FAIL: %s\n", description);
	}
}

using PrintedFields = std::vector<std::pair<std::wstring, std::wstring>>;

PrintedFields
ParsePrintedRule(const std::wstring& printed)
{
	PrintedFields fields;
	size_t line_start = 0;
	while (line_start < printed.size())
	{
		auto line_end = printed.find(L'\n', line_start);
		if (line_end == std::wstring::npos)
		{
			line_end = printed.size();
		}
		const auto line = printed.substr(line_start, line_end - line_start);
		line_start = line_end + 1;

		// platform validity entries are printed as indented continuation lines
		if (line.starts_with(L"  - "))
		{
			continue;
		}
		const auto separator = line.find(L": ");
		if (separator == std::wstring::npos)
		{
			fields.emplace_back(line, L"");
		}
		else
		{
			fields.emplace_back(line.substr(0, separator), line.substr(separator + 2));
		}
	}
	return fields;
}

std::vector<std::wstring>
Labels(const PrintedFields& fields)
{
	std::vector<std::wstring> labels;
	for (const auto& [label, value] : fields)
	{
		labels.push_back(label);
	}
	return labels;
}

std::wstring
ValueOf(const PrintedFields& fields, std::wstring_view label)
{
	for (const auto& [field_label, value] : fields)
	{
		if (field_label == label)
		{
			return value;
		}
	}
	return L"<missing label>";
}

wchar_t g_rule_id[] = L"{TEST-RULE}";
wchar_t g_package_family_name[] = L"Contoso.App_8wekyb3d8bbwe";
wchar_t g_empty_string[] = L"";

FW_RULE
MakeRule(WORD schema_version, WORD protocol)
{
	FW_RULE rule{};
	rule.wSchemaVersion = schema_version;
	rule.wszRuleId = g_rule_id;
	rule.Direction = FW_DIR_IN;
	rule.Action = FW_RULE_ACTION_ALLOW;
	rule.wIpProtocol = protocol;
	// values a rule with an older schema version cannot carry; they must never be printed for such rules
	rule.providerContextKey = {0x11111111, 0x2222, 0x3333, {0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44}};
	rule.wszPackageFamilyName = g_package_family_name;
	return rule;
}

PrintedFields
Print(const FW_RULE& rule, WORD requested_version)
{
	const NormalizedFirewallRule normalized_rule{&rule, requested_version};
	return ParsePrintedRule(normalized_rule.PrintRule());
}

void
TestSameLabelsForEverySchemaVersionAndProtocol()
{
	const auto expected_labels = Labels(Print(MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP), FW_BINARY_VERSION_33));
	Check(expected_labels.size() > 50, "PrintRule prints every FW_RULE field");

	const std::pair<WORD, WORD> versions[]{
	    {FW_BINARY_VERSION_27, FW_BINARY_VERSION_27},
	    {FW_BINARY_VERSION_31, FW_BINARY_VERSION_27},
	    {FW_BINARY_VERSION_31, FW_BINARY_VERSION_31},
	    {FW_BINARY_VERSION_33, FW_BINARY_VERSION_27},
	    {FW_BINARY_VERSION_33, FW_BINARY_VERSION_31},
	    {FW_BINARY_VERSION_31, FW_BINARY_VERSION_33},
	    {FW_BINARY_VERSION_33, FW_BINARY_VERSION_33}};
	constexpr WORD protocols[]{IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP, IPPROTO_ICMPV6, FW_IP_PROTOCOL_ANY, 47};
	for (const auto& [requested_version, schema_version] : versions)
	{
		for (const auto protocol : protocols)
		{
			Check(
			    Labels(Print(MakeRule(schema_version, protocol), requested_version)) == expected_labels,
			    "the same labels print in the same order for every schema version and protocol");
		}
	}
}

void
TestPlaceholdersForFieldsTheSchemaVersionCannotCarry()
{
	const auto rule_227 = Print(MakeRule(FW_BINARY_VERSION_27, IPPROTO_TCP), FW_BINARY_VERSION_33);
	Check(
	    ValueOf(rule_227, L"Provider Context Key") == L"(not available in schema version 2.27)",
	    "2.31 field is a placeholder for a 2.27 rule");
	Check(
	    ValueOf(rule_227, L"Remote Dynamic Keyword Address IDs") == L"(not available in schema version 2.27)",
	    "2.31 list field is a placeholder for a 2.27 rule");
	Check(
	    ValueOf(rule_227, L"Package Family Name") == L"(not available in schema version 2.27)",
	    "2.33 field is a placeholder for a 2.27 rule");

	// a store opened at 2.31 allocates 2.31-sized rules, even when the rule itself is newer
	const auto rule_opened_at_231 = Print(MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP), FW_BINARY_VERSION_31);
	Check(
	    ValueOf(rule_opened_at_231, L"Package Family Name") == L"(not available in schema version 2.31)",
	    "2.33 field is a placeholder when the store was opened at 2.31");
	Check(
	    ValueOf(rule_opened_at_231, L"Provider Context Key") == L"{11111111-2222-3333-4444-444444444444}",
	    "2.31 field prints when both versions support it");

	const auto rule_233 = Print(MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP), FW_BINARY_VERSION_33);
	Check(ValueOf(rule_233, L"Package Family Name") == g_package_family_name, "2.33 field prints for a 2.33 rule");
	Check(
	    ValueOf(rule_233, L"Remote Dynamic Keyword Address IDs") == L"(not restricted by dynamic keyword addresses)",
	    "empty supported dynamic keyword list prints the effective policy");
}

void
TestPackageFamilyNameAccessor()
{
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	Check(
	    NormalizedFirewallRule(&rule, FW_BINARY_VERSION_33).PackageFamilyName() == g_package_family_name,
	    "PackageFamilyName returns the field when both versions support it");
	Check(
	    NormalizedFirewallRule(&rule, FW_BINARY_VERSION_31).PackageFamilyName() == nullptr,
	    "PackageFamilyName is nullptr when the requested version predates it");

	rule.wSchemaVersion = FW_BINARY_VERSION_31;
	Check(
	    NormalizedFirewallRule(&rule, FW_BINARY_VERSION_33).PackageFamilyName() == nullptr,
	    "PackageFamilyName is nullptr when the rule's schema version predates it");
}

void
TestEmptyAndNullText()
{
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	rule.wszPackageFamilyName = nullptr;
	rule.wszDescription = g_empty_string;
	rule.wszGPOName = nullptr;
	const auto printed = Print(rule, FW_BINARY_VERSION_33);
	Check(
	    ValueOf(printed, L"Package Family Name") == L"(not restricted - any package family)",
	    "null condition text prints the effective policy");
	Check(ValueOf(printed, L"Description") == L"(empty)", "empty informational text prints (empty)");
	Check(ValueOf(printed, L"GPO Name") == L"(none)", "null informational text prints (none)");
	Check(
	    ValueOf(printed, L"Local Application") == L"(not restricted - any application)",
	    "absent application prints the effective policy");
}

PrintedFields
PrintContents(const FW_RULE& rule, WORD requested_version);

void
TestEmptyConditionsPrintTheEffectivePolicy()
{
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	rule.dwProfiles = FW_PROFILE_TYPE_ALL;
	const auto printed = Print(rule, FW_BINARY_VERSION_33);
	Check(ValueOf(printed, L"Profiles") == L"0x7fffffff (not restricted - all profiles)", "all profiles");
	Check(ValueOf(printed, L"Local Ports") == L"(not restricted - any port)", "no ports or keywords is any port");
	Check(
	    ValueOf(printed, L"Local Address V4 Subnets") == L"(not restricted - any address)",
	    "no addresses or keywords is any address");
	Check(
	    ValueOf(printed, L"Local Interface IDs") == L"(not restricted - all interfaces)",
	    "no interface IDs is all interfaces");
	Check(
	    ValueOf(printed, L"Local Interface Types") == L"0x0 (not restricted - all interface types)",
	    "interface types 0 is all interface types");
	Check(ValueOf(printed, L"Network Names") == L"(not restricted - any network)", "no network names");
	Check(ValueOf(printed, L"Platform Validity List") == L"(not restricted - all platforms)", "no platforms");

	// keywords restrict a condition even when its list is empty
	auto keyword_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	keyword_rule.LocalPorts.wPortKeywords = FW_PORT_KEYWORD_DYNAMIC_RPC_PORTS;
	keyword_rule.RemoteAddresses.dwV6AddressKeywords = FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	const auto keywords = Print(keyword_rule, FW_BINARY_VERSION_33);
	Check(
	    ValueOf(keywords, L"Local Ports") == L"(set by port keywords: DynamicRpcPorts)",
	    "port keywords are the restriction when the port list is empty");
	Check(
	    ValueOf(keywords, L"Remote Address V4 Subnets") == L"(set by address keywords: LocalSubnet)",
	    "address keywords are the restriction when the address lists are empty");
	const auto keyword_contents = PrintContents(keyword_rule, FW_BINARY_VERSION_33);
	Check(
	    ValueOf(keyword_contents, L"Local Ports") == L"(set by port keywords: DynamicRpcPorts)",
	    "PrintRuleContents port keywords restriction");
	Check(
	    ValueOf(keyword_contents, L"Local Addresses Constraints") == L"(not restricted - any address)",
	    "PrintRuleContents any local address");
	Check(
	    ValueOf(keyword_contents, L"Remote Addresses Constraints") == L"IPv4 (None) IPv6 (LocalSubnet)",
	    "PrintRuleContents remote address keywords");

	// one address list restricts the side, so the other empty lists are just empty
	FW_IPV4_SUBNET subnets[]{{0x0a000000, 0xff000000}};
	auto subnet_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	subnet_rule.LocalAddresses.V4SubNets = {1, subnets};
	const auto subnet = Print(subnet_rule, FW_BINARY_VERSION_33);
	Check(ValueOf(subnet, L"Local Address V4 Subnets") == L"1 entries", "address list count prints");
	Check(ValueOf(subnet, L"Local Address V6 Ranges") == L"(none)", "other address lists are empty, not any address");

	// dynamic keyword addresses restrict the remote address when there are no remote address lists or keywords
	GUID dynamic_keyword_ids[]{{0x55555555, 0x6666, 0x7777, {0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88}}};
	auto dynamic_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	dynamic_rule.RemoteDynamicKeywordAddresses = {1, dynamic_keyword_ids};
	Check(
	    ValueOf(Print(dynamic_rule, FW_BINARY_VERSION_33), L"Remote Address V4 Subnets") ==
	        L"(set by dynamic keyword addresses)",
	    "dynamic keyword addresses restrict the remote address");

	auto any_protocol_rule = MakeRule(FW_BINARY_VERSION_33, FW_IP_PROTOCOL_ANY);
	Check(
	    ValueOf(PrintContents(any_protocol_rule, FW_BINARY_VERSION_33), L"Protocol") ==
	        L"(not restricted - any protocol)",
	    "any protocol prints the effective policy");

	auto icmp_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_ICMP);
	Check(
	    ValueOf(Print(icmp_rule, FW_BINARY_VERSION_33), L"ICMP v4 Type/Code List") ==
	        L"(not restricted - any ICMP type and code)",
	    "no ICMP type/codes is any type and code");
}

void
TestPortsAndIcmpFollowTheProtocol()
{
	FW_PORT_RANGE local_ports[]{{80, 80}, {443, 445}};
	auto tcp_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	tcp_rule.LocalPorts.Ports = {2, local_ports};
	const auto tcp = Print(tcp_rule, FW_BINARY_VERSION_33);
	Check(ValueOf(tcp, L"Local Ports") == L"80, 443-445", "TCP local ports print");
	Check(ValueOf(tcp, L"Remote Ports") == L"(not restricted - any port)", "TCP rule without remote ports is any port");
	Check(
	    ValueOf(tcp, L"ICMP v4 Type/Code List") == L"(not applicable to IP protocol 6)",
	    "ICMP list is not read for a TCP rule");

	// ports and ICMP type/codes share a union, so an ICMP rule must not print its type/codes as ports
	FW_ICMP_TYPE_CODE type_codes[]{{8, 0}};
	auto icmp_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_ICMP);
	icmp_rule.V4TypeCodeList = {1, type_codes};
	const auto icmp = Print(icmp_rule, FW_BINARY_VERSION_33);
	Check(ValueOf(icmp, L"ICMP v4 Type/Code List") == L"[type] 8 - [code] 0", "ICMPv4 type/codes print");
	Check(
	    ValueOf(icmp, L"ICMP v6 Type/Code List") == L"(not applicable to IP protocol 1)",
	    "ICMPv6 list is not read for an ICMPv4 rule");
	Check(ValueOf(icmp, L"Local Ports") == L"(not applicable to IP protocol 1)", "ports are not read for an ICMP rule");

	auto icmpv6_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_ICMPV6);
	icmpv6_rule.V6TypeCodeList = {1, type_codes};
	const auto icmpv6 = Print(icmpv6_rule, FW_BINARY_VERSION_33);
	Check(ValueOf(icmpv6, L"ICMP v6 Type/Code List") == L"[type] 8 - [code] 0", "ICMPv6 type/codes print");
	Check(
	    ValueOf(icmpv6, L"ICMP v4 Type/Code List") == L"(not applicable to IP protocol 58)",
	    "ICMPv4 list is not read for an ICMPv6 rule");
}

void
TestHexValues()
{
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	rule.dwProfiles = 0x10;
	rule.Status = static_cast<FW_RULE_STATUS>(0x20000);
	const auto printed = Print(rule, FW_BINARY_VERSION_33);
	Check(ValueOf(printed, L"Profiles") == L"0x10", "0x-prefixed values are hexadecimal");
	Check(ValueOf(printed, L"Status") == L"0x00020000", "non-OK status prints as 8-digit hexadecimal, matching JSON");
}

PrintedFields
PrintContents(const FW_RULE& rule, WORD requested_version)
{
	const NormalizedFirewallRule normalized_rule{&rule, requested_version};
	const auto printed = PrintRuleContents(normalized_rule, 1);

	// drop the numbered "Rule Name" heading and the indentation, leaving "Label: value" lines
	std::wstring fields;
	size_t line_start = 0;
	while (line_start < printed.size())
	{
		auto line_end = printed.find(L'\n', line_start);
		if (line_end == std::wstring::npos)
		{
			line_end = printed.size();
		}
		const auto line = printed.substr(line_start, line_end - line_start);
		line_start = line_end + 1;
		if (line.find(L" : Rule Name: ") == std::wstring::npos)
		{
			fields += line.substr(line.find_first_not_of(L' ')) + L"\n";
		}
	}
	return ParsePrintedRule(fields);
}

wchar_t g_local_service[] = L"TestService";
wchar_t g_local_application[] = L"%SystemRoot%\\system32\\svchost.exe";
wchar_t g_package_id[] = L"S-1-15-2-1";
wchar_t g_local_user_authorization_list[] = L"O:LSD:(A;;CC;;;S-1-5-18)";
wchar_t g_system_sid[] = L"S-1-5-18";
wchar_t g_unknown_sid[] = L"S-1-5-21-1-2-3-999999";
GUID g_dynamic_keyword_ids[]{{0x55555555, 0x6666, 0x7777, {0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88}}};
FW_PORT_RANGE g_remote_ports[]{{1024, 2048}};

std::wstring
NotAvailablePlaceholder(WORD schema_version)
{
	return std::format(L"(not available in schema version {}.{})", HIBYTE(schema_version), LOBYTE(schema_version));
}

// a rule using most fields, so values common to every schema version can be compared across versions
FW_RULE
MakePopulatedRule(WORD schema_version, WORD protocol)
{
	auto rule = MakeRule(schema_version, protocol);
	rule.wszDescription = g_rule_id;
	rule.dwProfiles = 0x5;
	rule.wFlags = FW_RULE_FLAGS_ACTIVE;
	rule.wszLocalService = g_local_service;
	rule.wszLocalApplication = g_local_application;
	rule.wszPackageId = g_package_id;
	rule.wszLocalUserAuthorizationList = g_local_user_authorization_list;
	rule.LocalAddresses.dwV4AddressKeywords = FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	rule.RemoteAddresses.dwV6AddressKeywords = FW_ADDRESS_KEYWORD_DNS | FW_ADDRESS_KEYWORD_DHCP;
	if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP)
	{
		rule.LocalPorts.wPortKeywords = FW_PORT_KEYWORD_DYNAMIC_RPC_PORTS;
		rule.RemotePorts.Ports = {1, g_remote_ports};
	}
	rule.RemoteDynamicKeywordAddresses = {1, g_dynamic_keyword_ids};
	return rule;
}

void
TestPopulatedRulesPrintTheSameAcrossSchemaVersions()
{
	constexpr WORD versions[]{FW_BINARY_VERSION_27, FW_BINARY_VERSION_31, FW_BINARY_VERSION_33};
	constexpr WORD protocols[]{IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP, IPPROTO_ICMPV6, FW_IP_PROTOCOL_ANY};
	// fields that only some schema versions carry; every other field must print the same value for every version
	const std::wstring_view version_specific_labels[]{
	    L"Schema Version",
	    L"Provider Context Key",
	    L"Remote Dynamic Keyword Address IDs",
	    L"Package Family Name"};
	const auto is_version_specific = [&](const std::wstring& label)
	{
		return std::ranges::find(version_specific_labels, label) != std::end(version_specific_labels);
	};

	for (const auto protocol : protocols)
	{
		const auto newest_rule = MakePopulatedRule(FW_BINARY_VERSION_33, protocol);
		const auto newest = Print(newest_rule, FW_BINARY_VERSION_33);
		const auto newest_contents = PrintContents(newest_rule, FW_BINARY_VERSION_33);
		for (const auto version : versions)
		{
			const auto rule = MakePopulatedRule(version, protocol);
			const auto printed = Print(rule, FW_BINARY_VERSION_33);
			const auto contents = PrintContents(rule, FW_BINARY_VERSION_33);
			Check(Labels(printed) == Labels(newest), "PrintRule labels match the newest schema version");
			Check(
			    Labels(contents) == Labels(newest_contents),
			    "PrintRuleContents labels match the newest schema version");
			for (size_t index = 0; index < printed.size() && index < newest.size(); ++index)
			{
				if (!is_version_specific(printed[index].first))
				{
					Check(
					    printed[index].second == newest[index].second,
					    "PrintRule values common to every schema version match");
				}
			}
			for (size_t index = 0; index < contents.size() && index < newest_contents.size(); ++index)
			{
				if (!is_version_specific(contents[index].first))
				{
					Check(
					    contents[index].second == newest_contents[index].second,
					    "PrintRuleContents values common to every schema version match");
				}
			}

			const auto expected_pfn = version >= FW_BINARY_VERSION_33 ? std::wstring{g_package_family_name}
			                                                          : NotAvailablePlaceholder(version);
			Check(ValueOf(printed, L"Package Family Name") == expected_pfn, "PrintRule package family name");
			Check(ValueOf(contents, L"Package Family Name") == expected_pfn, "PrintRuleContents package family name");
			Check(
			    ValueOf(printed, L"Remote Dynamic Keyword Address IDs") ==
			        (version >= FW_BINARY_VERSION_31 ? std::wstring{L"{55555555-6666-7777-8888-888888888888}"}
			                                         : NotAvailablePlaceholder(version)),
			    "PrintRule dynamic keywords");
		}
	}
}

void
TestPrintRuleContentsValues()
{
	const auto tcp = PrintContents(MakePopulatedRule(FW_BINARY_VERSION_33, IPPROTO_TCP), FW_BINARY_VERSION_33);
	Check(ValueOf(tcp, L"Description") == g_rule_id, "description prints");
	Check(ValueOf(tcp, L"Local Service") == g_local_service, "local service prints");
	Check(ValueOf(tcp, L"Application") == g_local_application, "application prints");
	Check(ValueOf(tcp, L"Package ID") == g_package_id, "package ID prints");
	Check(ValueOf(tcp, L"User") == L"(not restricted - all users)", "rule without an owner applies to all users");
	Check(
	    ValueOf(tcp, L"Local User Authorization List") == g_local_user_authorization_list,
	    "local user authorization list prints");
	Check(ValueOf(tcp, L"Local Addresses Constraints") == L"IPv4 (LocalSubnet) IPv6 (None)", "local keywords print");
	Check(ValueOf(tcp, L"Remote Addresses Constraints") == L"IPv4 (None) IPv6 (DNS DHCP)", "remote keywords print");
	Check(
	    ValueOf(tcp, L"Target Address Constraints") == L"(not restricted by address subnets or ranges)",
	    "no address lists print the effective policy");
	Check(ValueOf(tcp, L"Protocol") == L"TCP", "protocol prints");
	Check(ValueOf(tcp, L"Local Port Constraints") == L"DynamicRpcPorts", "port keyword prints");
	Check(ValueOf(tcp, L"Remote Port Constraints") == L"None", "no port keyword prints None");
	Check(
	    ValueOf(tcp, L"Local Ports") == L"(set by port keywords: DynamicRpcPorts)",
	    "no local ports with a keyword prints the keyword restriction");
	Check(ValueOf(tcp, L"Remote Ports") == L"1024-2048", "remote port range prints");
	Check(ValueOf(tcp, L"ICMP Type/Code Constraints") == L"(not applicable to TCP)", "ICMP is not read for TCP");

	FW_ICMP_TYPE_CODE type_codes[]{{8, 256}};
	auto icmp_rule = MakeRule(FW_BINARY_VERSION_27, IPPROTO_ICMP);
	icmp_rule.V4TypeCodeList = {1, type_codes};
	const auto icmp = PrintContents(icmp_rule, FW_BINARY_VERSION_33);
	Check(ValueOf(icmp, L"ICMP Type/Code Constraints") == L"[type] 8 - [code] 256", "ICMPv4 type/code prints");
	Check(ValueOf(icmp, L"Local Ports") == L"(not applicable to ICMPv4)", "ports are not read for ICMP");

	auto unknown_owner = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	unknown_owner.wszLocalUserOwner = g_unknown_sid;
	Check(
	    ValueOf(PrintContents(unknown_owner, FW_BINARY_VERSION_33), L"User") ==
	        std::wstring{g_unknown_sid} + L" (not resolved)",
	    "an unresolved owner prints its SID");
}

void
TestResolvedUserNameHasNoEmbeddedNull()
{
	// LookupAccountSid sizes include the terminator on the first call; a name that keeps it truncates the printout
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	rule.wszLocalUserOwner = g_system_sid;
	const NormalizedFirewallRule normalized_rule{&rule, FW_BINARY_VERSION_33};
	Check(normalized_rule.successfully_resolved_user_name.value_or(false), "the SYSTEM SID resolves");
	Check(
	    !normalized_rule.local_user_owner_name.empty() &&
	        normalized_rule.local_user_owner_name.find(L'\0') == std::wstring::npos,
	    "the resolved user name has no embedded null");
	Check(
	    !normalized_rule.local_user_domain_name.empty() &&
	        normalized_rule.local_user_domain_name.find(L'\0') == std::wstring::npos,
	    "the resolved domain name has no embedded null");

	const auto contents = PrintContents(rule, FW_BINARY_VERSION_33);
	Check(
	    ValueOf(contents, L"User") ==
	        normalized_rule.local_user_domain_name + L"\\" + normalized_rule.local_user_owner_name,
	    "the resolved user prints as domain\\name");
	Check(Labels(contents).back() == L"ICMP Type/Code Constraints", "fields after the user still print");
}

wchar_t g_app_rule_ids[6][16]{
    L"{APP-RULE-0}", L"{APP-RULE-1}", L"{APP-RULE-2}", L"{APP-RULE-3}", L"{APP-RULE-4}", L"{APP-RULE-5}"};
wchar_t g_system_application[] = L"System";
wchar_t g_existing_application[] = L"%SystemRoot%\\System32\\svchost.exe";
wchar_t g_per_user_application[] = L"%HOMEPATH%\\app.exe";
wchar_t g_missing_application[] = L"C:\\FwDiagnoseTest-missing\\app.exe";
wchar_t g_service_profile_application[] = L"%APPDATA%\\app.exe";
wchar_t g_per_user_rule_name[] = L"Per-user rule";
wchar_t g_service_rule_name[] = L"Service rule";

constexpr PCWSTR ApplicationSummaryHeader = L"  * Summary of application analysis of firewall rules:\n";
constexpr PCWSTR PerUserCountLine =
    L"     - of those, using a per-user environment variable (the Firewall service resolves it as LocalService): ";
constexpr PCWSTR ServiceProfileCountLine =
    L"   - WARNING: count of rules with an application exe using %USERPROFILE%, %APPDATA%, %LOCALAPPDATA%, %TEMP%, "
    L"or %TMP% (resolves within the profile of the Firewall service account): ";
constexpr PCWSTR Wow64SkipLine =
    L"  * Skipping the check for missing application files: this 32-bit build cannot see the same paths as the "
    L"Firewall on 64-bit Windows - use the 64-bit build\n";

void
TestApplicationAnalysisWithNoApplicationRules()
{
	const auto empty = AnalyzeApplicationRules({}, ApplicationFileCheck::Completed);
	Check(empty.applicationRuleCount == 0 && empty.perUserVariableRuleCount == 0, "no rules have no counts");
	Check(
	    empty.missingApplicationRules.empty() && empty.serviceProfileVariableRules.empty(),
	    "no rules have no findings");
	Check(
	    PrintApplicationAnalysis(empty, AnalysisOutput::Summary).empty(),
	    "the summary prints nothing when there is nothing to report");
	Check(
	    PrintApplicationAnalysis(empty, AnalysisOutput::Verbose) ==
	        std::wstring{ApplicationSummaryHeader} + L"   - count of rules with an application exe: 0\n" +
	            L"   - count of rules with an application exe referencing non-existing file: 0\n" + PerUserCountLine +
	            L"0\n",
	    "verbose output prints zero counts and no lists");

	// a rule without an application is not an application rule
	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&rule, FW_BINARY_VERSION_33);
	Check(
	    AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed).applicationRuleCount == 0,
	    "a rule without an application is not counted");

	Check(
	    PrintApplicationAnalysis(
	        AnalyzeApplicationRules({}, ApplicationFileCheck::SkippedWow64Redirection),
	        AnalysisOutput::Summary) == Wow64SkipLine,
	    "the WOW64 skip is printed even when there is nothing else to report");
}

void
TestApplicationAnalysisWithEveryKindOfApplicationRule()
{
	FW_RULE fw_rules[6]{};
	for (size_t index = 0; index < std::size(fw_rules); ++index)
	{
		fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rules[index].wszRuleId = g_app_rule_ids[index];
	}
	// fw_rules[0] has no application
	fw_rules[1].wszLocalApplication = g_system_application;
	fw_rules[2].wszLocalApplication = g_existing_application;
	fw_rules[3].wszLocalApplication = g_per_user_application;
	fw_rules[3].wszName = g_per_user_rule_name;
	fw_rules[4].wszLocalApplication = g_missing_application;
	fw_rules[5].wszLocalApplication = g_service_profile_application;
	fw_rules[5].wszName = g_service_rule_name;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}

	if (RunningUnderWow64OnArm64())
	{
		std::printf("SKIP: file lookups are not performed under WOW64 on ARM64\n");
		return;
	}

	const auto analysis = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	Check(analysis.applicationRuleCount == 5, "every rule with an application is counted, including System");
	Check(analysis.perUserVariableRuleCount == 1, "the per-user variable rule is counted");
	Check(analysis.missingApplicationRules.size() == 2, "only the per-user and missing files are missing");
	Check(analysis.serviceProfileVariableRules.size() == 1, "the service-profile variable rule is a warning");
	if (analysis.missingApplicationRules.size() == 2 && analysis.serviceProfileVariableRules.size() == 1)
	{
		const auto& per_user = analysis.missingApplicationRules[0];
		Check(
		    per_user.reason == ApplicationFindingReason::PerUserEnvironmentVariable && per_user.error == S_OK,
		    "a per-user variable is reported without a file lookup");
		Check(std::wstring_view{per_user.name} == g_per_user_rule_name, "the finding keeps the rule name");
		const auto& missing = analysis.missingApplicationRules[1];
		Check(
		    missing.reason == ApplicationFindingReason::FileLookupFailed &&
		        missing.error == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
		    "a failed lookup keeps its error");
		Check(
		    missing.name == nullptr && std::wstring_view{missing.ruleId} == g_app_rule_ids[4],
		    "a rule without a name keeps its ID");
		Check(
		    std::wstring_view{analysis.serviceProfileVariableRules[0].application} == g_service_profile_application,
		    "the warning keeps the application path");
	}

	// the console prints the normalized (lowercase) rule name, as it always has
	const std::wstring counts = std::wstring{ApplicationSummaryHeader} +
	                            L"   - count of rules with an application exe: 5\n" +
	                            L"   - count of rules with an application exe referencing non-existing file: 2\n" +
	                            PerUserCountLine + L"1\n" + ServiceProfileCountLine + L"1\n" +
	                            L"     WARNING: Application-exe:  '%APPDATA%\\app.exe'  [Rule Name:  service rule]\n";
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Summary) == counts,
	    "the summary prints counts and warnings without the missing-file list");
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Verbose) ==
	        counts + L"   - rules with an application exe referencing non-existing file:\n" +
	            L"     Application-exe:  '%HOMEPATH%\\app.exe' (per-user environment variable)  (Contains per-user "
	            L"environment variable) [Rule Name:  per-user rule]\n" +
	            L"     Application-exe:  'C:\\FwDiagnoseTest-missing\\app.exe'  (Failed to find the file (0x80070003)) "
	            L"[(no Rule Name) RuleId:  {APP-RULE-4}]\n",
	    "verbose output lists every missing file");
}

void
TestApplicationAnalysisWithNullFindingFields()
{
	ApplicationAnalysis analysis;
	analysis.applicationRuleCount = 1;
	analysis.missingApplicationRules.push_back(
	    {.reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	     .failureText = "Failed to find the file (0x80070002)"});
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Verbose)
	        .ends_with(
	            L"     Application-exe:  '(none)'  (Failed to find the file (0x80070002)) [(no Rule Name) RuleId:  "
	            L"(none)]\n"),
	    "a finding without a rule ID or application prints placeholders");
}

wchar_t g_package_rule_ids[6][16]{
    L"{PKG-RULE-0}", L"{PKG-RULE-1}", L"{PKG-RULE-2}", L"{PKG-RULE-3}", L"{PKG-RULE-4}", L"{PKG-RULE-5}"};
wchar_t g_installed_package_id[] = L"S-1-15-2-1";
wchar_t g_missing_package_id[] = L"S-1-15-2-999";
wchar_t g_missing_package_family_name[] = L"Missing.App_x";
wchar_t g_both_missing_rule_name[] = L"Both Missing";

constexpr PCWSTR PackageSummaryHeader = L"  * Summary of app-package analysis of firewall rules:\n";

std::wstring
PackageCounts(
    size_t idRules,
    size_t missingIdRules,
    size_t familyNameRules,
    size_t missingFamilyNameRules,
    size_t missingFamilyNameShapeRules = 0,
    size_t matchedAppContainerRules = 0)
{
	return std::wstring{PackageSummaryHeader} + std::format(L"   - count of rules with a package ID: {}\n", idRules) +
	       std::format(
	           L"   - count of rules with a package ID referencing a non-existing package: {}\n",
	           missingIdRules) +
	       std::format(L"   - count of rules with a package family name: {}\n", familyNameRules) +
	       std::format(
	           L"   - count of rules with a package family name not matching an installed package: {}\n",
	           missingFamilyNameRules) +
	       std::format(
	           L"     - of which have the shape of a package family name (can be offered by -clean-rules): {}\n",
	           missingFamilyNameShapeRules) +
	       std::format(
	           L"   - count of rules matching a registered AppContainer (not in PackageManager): {}\n",
	           matchedAppContainerRules);
}

PackageLookups
InstalledPackageLookups(size_t& lookupCount)
{
	return {
	    .packageIdExists =
	        [&lookupCount](PCWSTR package_sid)
	    {
		    ++lookupCount;
		    return std::wstring_view{package_sid} == g_installed_package_id;
	    },
	    .packageFamilyNameExists =
	        [&lookupCount](const NormalizedString& package_family_name)
	    {
		    ++lookupCount;
		    return package_family_name == NormalizedString::Create(std::wstring{g_package_family_name});
	    }};
}

void
TestPackageAnalysisWithNoPackageRules()
{
	size_t lookupCount = 0;
	std::vector<NormalizedFirewallRule> none;
	const auto empty = AnalyzePackageRules(none, S_OK, InstalledPackageLookups(lookupCount), {});
	Check(empty.packageIdRuleCount == 0 && empty.packageFamilyNameRuleCount == 0, "no rules have no package rules");
	Check(
	    PrintPackageAnalysis(empty, AnalysisOutput::Summary) == PackageCounts(0, 0, 0, 0),
	    "the summary always prints its counts, even when they are zero");
	Check(
	    PrintPackageAnalysis(empty, AnalysisOutput::Verbose) == PackageCounts(0, 0, 0, 0),
	    "verbose output prints no list header when nothing is missing");

	auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	rule.wszPackageId = g_missing_package_id;
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&rule, FW_BINARY_VERSION_33);
	auto failed = AnalyzePackageRules(rules, E_ACCESSDENIED, InstalledPackageLookups(lookupCount), {});
	Check(lookupCount == 0, "no package is looked up when the installed packages could not be loaded");
	Check(
	    failed.packageIdRuleCount == 0 && failed.missingPackageRules.empty() && !rules[0].missing_package_id &&
	        !rules[0].missing_package_family_name,
	    "no rule is counted or flagged when the installed packages could not be loaded");
	Check(
	    PrintPackageAnalysis(failed, AnalysisOutput::Verbose) ==
	        L"  * Skipping the app-package analysis: installed packages could not be loaded: load_app_packages failed "
	        L"(0x80070005)\n",
	    "a load failure without a failed API prints only the skip line, with the step and an 8-digit error code");
	failed.packagesLoadOperation = L"IPackageManager::FindPackages";
	Check(
	    PrintPackageAnalysis(failed, AnalysisOutput::Verbose) ==
	        L"  * Skipping the app-package analysis: installed packages could not be loaded: "
	        L"IPackageManager::FindPackages failed (0x80070005)\n",
	    "a load failure names the API that failed");
}

void
TestPackageAnalysisWithEveryKindOfPackageRule()
{
	FW_RULE fw_rules[6]{};
	for (size_t index = 0; index < std::size(fw_rules); ++index)
	{
		fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rules[index].wszRuleId = g_package_rule_ids[index];
	}
	// fw_rules[0] has no package ID and no package family name
	fw_rules[0].wszPackageFamilyName = nullptr;
	// fw_rules[1] references an installed package by both
	fw_rules[1].wszPackageId = g_installed_package_id;
	// fw_rules[2] references a missing package by both
	fw_rules[2].wszPackageId = g_missing_package_id;
	fw_rules[2].wszPackageFamilyName = g_missing_package_family_name;
	fw_rules[2].wszName = g_both_missing_rule_name;
	// fw_rules[3] is a 2.27 rule, which cannot carry a package family name
	fw_rules[3].wSchemaVersion = FW_BINARY_VERSION_27;
	fw_rules[3].wszPackageFamilyName = g_missing_package_family_name;
	// fw_rules[4] references a missing package family name and has no name
	fw_rules[4].wszPackageFamilyName = g_missing_package_family_name;
	// fw_rules[5] has an empty package ID
	fw_rules[5].wszPackageId = g_empty_string;
	fw_rules[5].wszPackageFamilyName = nullptr;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}

	size_t lookupCount = 0;
	const auto analysis = AnalyzePackageRules(rules, S_OK, InstalledPackageLookups(lookupCount), {});
	Check(analysis.packageIdRuleCount == 2, "only non-empty package IDs are counted");
	Check(analysis.packageFamilyNameRuleCount == 3, "the 2.27 rule's package family name is not counted");
	Check(analysis.MissingCount(PackageReference::PackageId) == 1, "one package ID is missing");
	Check(analysis.MissingCount(PackageReference::PackageFamilyName) == 2, "two package family names are missing");
	Check(
	    analysis.missingPackageFamilyNameShapeRuleCount == 0,
	    "Missing.App_x does not have the shape of an MSIX package family name");
	Check(lookupCount == 5, "every counted reference is looked up once");
	Check(
	    rules[2].missing_package_id && rules[2].missing_package_family_name && !rules[4].missing_package_id &&
	        rules[4].missing_package_family_name,
	    "missing references are flagged on the rules");
	Check(
	    !rules[0].missing_package_id && !rules[1].missing_package_id && !rules[1].missing_package_family_name &&
	        !rules[3].missing_package_family_name && !rules[5].missing_package_id,
	    "installed, absent, and unreadable references are not flagged");
	if (analysis.missingPackageRules.size() == 3)
	{
		const auto& first = analysis.missingPackageRules[0];
		Check(
		    first.reference == PackageReference::PackageId &&
		        std::wstring_view{first.package} == g_missing_package_id &&
		        std::wstring_view{first.name} == g_both_missing_rule_name,
		    "the finding keeps the package ID and the stored rule name");
		const auto& last = analysis.missingPackageRules[2];
		Check(
		    last.name == nullptr && std::wstring_view{last.ruleId} == g_package_rule_ids[4],
		    "a rule without a name keeps its ID");
	}
	else
	{
		Check(false, "a rule missing both references is reported twice");
	}

	const auto counts = PackageCounts(2, 1, 3, 2);
	Check(
	    PrintPackageAnalysis(analysis, AnalysisOutput::Summary) == counts,
	    "the summary prints counts without the list");
	// the console prints the normalized (lowercase) rule name, as it always has
	Check(
	    PrintPackageAnalysis(analysis, AnalysisOutput::Verbose) ==
	        counts + L"   - rules referencing a non-existing package:\n" +
	            L"     Package-ID:  'S-1-15-2-999'  [Rule Name:  both missing]\n" +
	            L"     Package-Family-Name:  'Missing.App_x'  [Rule Name:  both missing]\n" +
	            L"     Package-Family-Name:  'Missing.App_x'  [(no Rule Name) RuleId:  {PKG-RULE-4}]\n",
	    "verbose output lists missing references in rule order");
}

void
TestPackageAnalysisWithNullFindingFields()
{
	PackageAnalysis analysis;
	analysis.packageIdRuleCount = 1;
	analysis.missingPackageRules.push_back({.reference = PackageReference::PackageId});
	Check(
	    PrintPackageAnalysis(analysis, AnalysisOutput::Verbose)
	        .ends_with(L"     Package-ID:  '(none)'  [(no Rule Name) RuleId:  (none)]\n"),
	    "a finding without a rule ID or package prints placeholders");
}
wchar_t g_user_rule_ids[6][16]{
    L"{USER-RULE-0}", L"{USER-RULE-1}", L"{USER-RULE-2}", L"{USER-RULE-3}", L"{USER-RULE-4}", L"{USER-RULE-5}"};
wchar_t g_invalid_sid[] = L"not-a-sid";
wchar_t g_unmapped_sid[] = L"S-1-5-21-1-2-3-1001";
wchar_t g_no_profile_sid[] = L"S-1-5-21-1-2-3-1002";
wchar_t g_no_profile_no_domain_sid[] = L"S-1-5-21-1-2-3-1003";
wchar_t g_invalid_sid_rule_name[] = L"Bad SID rule";
wchar_t g_no_profile_rule_name[] = L"No profile rule";

constexpr PCWSTR UserOwnerSummaryHeader = L"  * Summary of SID owner analysis of firewall rules:\n";
constexpr PCWSTR UserOwnerSkipLine =
    L"  * Skipping the local-profile check: local profiles could not be read: RegOpenKeyExW failed (0x80070005)\n";

std::wstring
UserOwnerCounts(size_t ownerRules, size_t unresolvedRules)
{
	return std::wstring{UserOwnerSummaryHeader} +
	       std::format(L"   - count of rules with LocalUserOwner SID: {}\n", ownerRules) +
	       std::format(
	           L"   - count of rules with LocalUserOwner SID referencing unresolved SID: {}\n",
	           unresolvedRules);
}

std::wstring
MissingProfileCount(size_t missingRules)
{
	return std::format(
	    L"   - count of rules with LocalUserOwner SID referencing non-existing local profile: {}\n",
	    missingRules);
}

void
TestUserOwnerAnalysisWithNoOwnerRules()
{
	auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);

	const auto notApplicable = AnalyzeUserOwnerRules(rules, {});
	Check(
	    notApplicable.localUserOwnerRuleCount == 0 && notApplicable.unresolvedSidRules.empty() &&
	        notApplicable.missingLocalProfileRules.empty(),
	    "a rule without an owner is not counted");
	Check(PrintUserOwnerAnalysis(notApplicable, AnalysisOutput::Summary).empty(), "the summary prints nothing");
	Check(
	    PrintUserOwnerAnalysis(notApplicable, AnalysisOutput::Verbose) == UserOwnerCounts(0, 0),
	    "verbose output prints zero counts without the local-profile count when the check does not apply");

	const auto completed = AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Completed});
	Check(
	    PrintUserOwnerAnalysis(completed, AnalysisOutput::Verbose) == UserOwnerCounts(0, 0) + MissingProfileCount(0),
	    "verbose output prints the local-profile count when the check completed");
	Check(
	    !rules[0].successfully_resolved_user_name_with_local_profile.has_value() && !rules[0].unresolve_user_sid,
	    "a rule without an owner is not flagged");

	const auto failed = AnalyzeUserOwnerRules(
	    rules,
	    {.check = LocalProfileCheck::Failed, .readResult = E_ACCESSDENIED, .readOperation = L"RegOpenKeyExW"});
	Check(
	    PrintUserOwnerAnalysis(failed, AnalysisOutput::Summary) == UserOwnerSkipLine,
	    "the summary prints only the skip line, naming the API that failed, when the profiles could not be read");
	Check(
	    PrintUserOwnerAnalysis(failed, AnalysisOutput::Verbose) == UserOwnerSkipLine + UserOwnerCounts(0, 0),
	    "verbose output prints the skip line and counts without the local-profile count");

	const auto failedWithoutApi =
	    AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Failed, .readResult = E_OUTOFMEMORY});
	Check(
	    PrintUserOwnerAnalysis(failedWithoutApi, AnalysisOutput::Summary) ==
	        L"  * Skipping the local-profile check: local profiles could not be read: read_profile_list failed "
	        L"(0x8007000E)\n",
	    "a profile list failure outside an API call names the step");
}

void
TestUserOwnerAnalysisWithEveryKindOfOwnerRule()
{
	FW_RULE fw_rules[6]{};
	for (size_t index = 0; index < std::size(fw_rules); ++index)
	{
		fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rules[index].wszRuleId = g_user_rule_ids[index];
	}
	// fw_rules[0] has no owner; fw_rules[1] has an owner that is not a SID string
	fw_rules[1].wszLocalUserOwner = g_invalid_sid;
	fw_rules[1].wszName = g_invalid_sid_rule_name;
	fw_rules[4].wszName = g_no_profile_rule_name;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}
	Check(
	    rules[1].resolve_name_failure == UserOwnerResolveFailure::InvalidSidString &&
	        rules[1].resolve_name_error == HRESULT_FROM_WIN32(ERROR_INVALID_SID),
	    "an owner that is not a SID string records why it was not resolved");

	// the remaining owners are set after normalization so the test does not depend on account lookups
	const auto setOwner = [&](size_t index, PWSTR sid, bool resolved, PCWSTR domain, PCWSTR user)
	{
		fw_rules[index].wszLocalUserOwner = sid;
		rules[index].successfully_resolved_user_name = resolved;
		rules[index].local_user_domain_name = domain;
		rules[index].local_user_owner_name = user;
	};
	// fw_rules[2] has a SID with no account, and no name
	setOwner(2, g_unmapped_sid, false, L"", L"");
	rules[2].resolve_name_failure = UserOwnerResolveFailure::AccountLookupFailed;
	rules[2].resolve_name_error = HRESULT_FROM_WIN32(ERROR_NONE_MAPPED);
	rules[2].resolve_name_failure_string = "Failed to lookup account SID (0x80070534)";
	// fw_rules[3] has a local profile; fw_rules[4] and fw_rules[5] do not
	setOwner(3, g_system_sid, true, L"NT AUTHORITY", L"SYSTEM");
	setOwner(4, g_no_profile_sid, true, L"CONTOSO", L"alice");
	setOwner(5, g_no_profile_no_domain_sid, true, L"", L"bob");

	// profile SIDs compare case-insensitively
	const LocalProfiles profiles{.check = LocalProfileCheck::Completed, .sids = {L"s-1-5-18"}};
	const auto analysis = AnalyzeUserOwnerRules(rules, profiles);
	Check(analysis.localUserOwnerRuleCount == 5, "every rule with an owner is counted");
	Check(
	    rules[1].unresolve_user_sid && rules[2].unresolve_user_sid && !rules[3].unresolve_user_sid,
	    "unresolved owners are flagged on the rules");
	Check(
	    rules[3].successfully_resolved_user_name_with_local_profile == true &&
	        rules[4].successfully_resolved_user_name_with_local_profile == false &&
	        rules[5].successfully_resolved_user_name_with_local_profile == false &&
	        !rules[1].successfully_resolved_user_name_with_local_profile.has_value(),
	    "resolved owners are flagged with whether they have a local profile");
	if (analysis.unresolvedSidRules.size() == 2 && analysis.missingLocalProfileRules.size() == 2)
	{
		const auto& invalid = analysis.unresolvedSidRules[0];
		Check(
		    std::wstring_view{invalid.name} == g_invalid_sid_rule_name &&
		        invalid.reason == UserOwnerResolveFailure::InvalidSidString,
		    "the finding keeps the stored rule name and the reason");
		const auto& lookup = analysis.unresolvedSidRules[1];
		Check(
		    lookup.name == nullptr && lookup.reason == UserOwnerResolveFailure::AccountLookupFailed &&
		        lookup.error == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED),
		    "a failed lookup keeps its error");
		const auto& missing = analysis.missingLocalProfileRules[0];
		Check(
		    std::wstring_view{missing.localUserOwnerSid} == g_no_profile_sid &&
		        std::wstring_view{missing.domain} == L"CONTOSO" && std::wstring_view{missing.user} == L"alice",
		    "the finding keeps the SID and account");
	}
	else
	{
		Check(false, "two unresolved owners and two owners without a local profile are reported");
	}

	const auto counts = UserOwnerCounts(5, 2) + MissingProfileCount(2);
	Check(
	    PrintUserOwnerAnalysis(analysis, AnalysisOutput::Summary) == counts,
	    "the summary prints counts without the lists");
	Check(
	    PrintUserOwnerAnalysis(analysis, AnalysisOutput::Verbose) ==
	        counts + L"   - rules with unresolved SIDs:\n" +
	            L"     Unresolved SID:  'not-a-sid'  (Failed to convert string SID to SID (0x80070539))  "
	            L"[Rule Name:  bad sid rule]\n" +
	            L"     Unresolved SID:  'S-1-5-21-1-2-3-1001'  (Failed to lookup account SID (0x80070534))  "
	            L"[(no Rule Name) RuleId:  {USER-RULE-2}]\n" +
	            L"   - rules with no local profile:\n" +
	            L"     SID:  'S-1-5-21-1-2-3-1002' (CONTOSO\\alice)  [Rule Name:  no profile rule]\n" +
	            L"     SID:  'S-1-5-21-1-2-3-1003' (bob)  [(no Rule Name) RuleId:  {USER-RULE-5}]\n",
	    "verbose output lists unresolved owners, then owners without a local profile");

	const auto failed = AnalyzeUserOwnerRules(
	    rules,
	    {.check = LocalProfileCheck::Failed, .readResult = E_ACCESSDENIED, .readOperation = L"RegOpenKeyExW"});
	Check(
	    failed.unresolvedSidRules.size() == 2 && failed.missingLocalProfileRules.empty(),
	    "unresolved owners are still reported when the profiles could not be read");
	Check(
	    PrintUserOwnerAnalysis(failed, AnalysisOutput::Summary) == UserOwnerSkipLine + UserOwnerCounts(5, 2),
	    "the summary prints the skip line and counts without the local-profile count");
}

void
TestUserOwnerAnalysisWithNullFindingFields()
{
	UserOwnerAnalysis analysis;
	analysis.localProfileCheck = LocalProfileCheck::Completed;
	analysis.unresolvedSidRules.push_back({});
	analysis.missingLocalProfileRules.push_back({});
	const auto printed = PrintUserOwnerAnalysis(analysis, AnalysisOutput::Verbose);
	Check(
	    printed.find(L"     Unresolved SID:  '(none)'  ()  [(no Rule Name) RuleId:  (none)]\n") != std::wstring::npos,
	    "an unresolved finding without a rule ID or SID prints placeholders");
	Check(
	    printed.ends_with(L"     SID:  '(none)' ((empty))  [(no Rule Name) RuleId:  (none)]\n"),
	    "a missing-profile finding without a rule ID, SID, or account prints placeholders");
}

// ProfileList key names: the first resolves, the second fails its account lookup, and the third is not a SID
// string
wchar_t g_profile_resolved_sid[] = L"S-1-5-21-1-2-3-2001";
wchar_t g_profile_lookup_failed_sid[] = L"S-1-5-21-1-2-3-2002";
wchar_t g_profile_not_a_sid[] = L"NotASid-2003";
// an owner with no ProfileList key
wchar_t g_profile_absent_sid[] = L"S-1-5-21-1-2-3-2004";
wchar_t g_name_failure_rule_ids[2][24]{L"{NAME-FAILURE-RULE-0}", L"{NAME-FAILURE-RULE-1}"};
wchar_t g_name_failure_rule_name[] = L"name failure owner rule";
wchar_t g_absent_profile_rule_name[] = L"absent profile owner rule";
const HRESULT g_profile_lookup_error = HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE);
const HRESULT g_profile_convert_error = HRESULT_FROM_WIN32(ERROR_INVALID_SID);

//
// MakeNameFailureProfiles
//
// Returns:
//   The local profiles BuildLocalProfiles builds from the three ProfileList key names above, with a fake
//   resolver that fails the second key's account lookup and the third key's SID conversion. calls receives the
//   key names the resolver was called with, in order.
//
LocalProfiles
MakeNameFailureProfiles(std::vector<std::wstring>& calls)
{
	const std::vector<std::wstring> keyNames{g_profile_resolved_sid, g_profile_lookup_failed_sid, g_profile_not_a_sid};
	return BuildLocalProfiles(
	    keyNames,
	    [&](PCWSTR sid) -> std::optional<LocalProfileNameError>
	    {
		    calls.emplace_back(sid);
		    if (std::wstring_view{sid} == g_profile_lookup_failed_sid)
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::AccountLookupFailed,
			        .error = g_profile_lookup_error};
		    }
		    if (std::wstring_view{sid} == g_profile_not_a_sid)
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::InvalidSidString,
			        .error = g_profile_convert_error};
		    }
		    return std::nullopt;
	    });
}

//
// NameFailuresAreTheTwoFailedKeys
//
// Returns:
//   true when failures are the account-lookup failure of the second key, then the SID-conversion failure of the
//   third key, each with its error.
//
bool
NameFailuresAreTheTwoFailedKeys(const std::vector<LocalProfileNameFailure>& failures)
{
	return failures.size() == 2 && failures[0].sid == g_profile_lookup_failed_sid &&
	       failures[0].step == UserOwnerResolveFailure::AccountLookupFailed &&
	       failures[0].error == g_profile_lookup_error && failures[1].sid == g_profile_not_a_sid &&
	       failures[1].step == UserOwnerResolveFailure::InvalidSidString &&
	       failures[1].error == g_profile_convert_error;
}

//
// TestBuildLocalProfilesKeepsUnresolvedSids
//
// Item 14.0: a ProfileList key whose name does not resolve to an account still counts as a local profile.
// Checks that BuildLocalProfiles keeps every key name in sids, in enumeration order, records one name failure
// for each failed resolution, and calls the resolver once per key name, in order.
//
void
TestBuildLocalProfilesKeepsUnresolvedSids()
{
	std::vector<std::wstring> calls;
	const auto profiles = MakeNameFailureProfiles(calls);
	const std::vector<std::wstring> expected{g_profile_resolved_sid, g_profile_lookup_failed_sid, g_profile_not_a_sid};
	Check(
	    profiles.check == LocalProfileCheck::Completed && profiles.readResult == S_OK,
	    "the local-profile check is completed even when some names do not resolve");
	Check(profiles.sids == expected, "every key name is a local profile SID, in enumeration order");
	Check(NameFailuresAreTheTwoFailedKeys(profiles.nameFailures), "each failed name resolution is recorded, in order");
	Check(calls == expected, "the resolver is called once for each key name, in order");
}

//
// TestBuildLocalProfilesEmpty
//
// Checks that an empty ProfileList gives a completed check with no SIDs and no name failures, without calling
// the resolver.
//
void
TestBuildLocalProfilesEmpty()
{
	size_t calls{};
	const auto profiles = BuildLocalProfiles(
	    {},
	    [&](PCWSTR) -> std::optional<LocalProfileNameError>
	    {
		    ++calls;
		    return std::nullopt;
	    });
	Check(
	    profiles.check == LocalProfileCheck::Completed && profiles.readResult == S_OK && profiles.sids.empty() &&
	        profiles.nameFailures.empty(),
	    "an empty profile list is a completed check with no profiles");
	Check(calls == 0, "the resolver is not called for an empty profile list");
}

//
// TestUserOwnerAnalysisLocalProfileNameFailure
//
// Item 14.0: a rule whose owner is a local profile with an unresolved name is not reported as having no local
// profile; a rule whose owner has no local profile still is. The analysis keeps the name failures, and the
// console prints only the rule without a local profile.
//
void
TestUserOwnerAnalysisLocalProfileNameFailure()
{
	std::vector<std::wstring> calls;
	const auto profiles = MakeNameFailureProfiles(calls);

	FW_RULE fw_rules[2]{};
	for (size_t index = 0; index < std::size(fw_rules); ++index)
	{
		fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rules[index].wszRuleId = g_name_failure_rule_ids[index];
	}
	fw_rules[0].wszName = g_name_failure_rule_name;
	fw_rules[1].wszName = g_absent_profile_rule_name;
	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}
	// the owners are set after normalization so the test does not depend on account lookups
	fw_rules[0].wszLocalUserOwner = g_profile_lookup_failed_sid;
	rules[0].successfully_resolved_user_name = true;
	rules[0].local_user_domain_name = L"CONTOSO";
	rules[0].local_user_owner_name = L"alice";
	fw_rules[1].wszLocalUserOwner = g_profile_absent_sid;
	rules[1].successfully_resolved_user_name = true;
	rules[1].local_user_domain_name = L"CONTOSO";
	rules[1].local_user_owner_name = L"bob";

	const auto analysis = AnalyzeUserOwnerRules(rules, profiles);
	Check(
	    analysis.localProfileCheck == LocalProfileCheck::Completed && analysis.localUserOwnerRuleCount == 2 &&
	        analysis.unresolvedSidRules.empty(),
	    "both owners are counted and resolved");
	Check(
	    analysis.missingLocalProfileRules.size() == 1 &&
	        std::wstring_view{analysis.missingLocalProfileRules[0].ruleId} == g_name_failure_rule_ids[1] &&
	        std::wstring_view{analysis.missingLocalProfileRules[0].localUserOwnerSid} == g_profile_absent_sid,
	    "only the owner with no ProfileList key has no local profile");
	Check(
	    rules[0].successfully_resolved_user_name_with_local_profile == true &&
	        rules[1].successfully_resolved_user_name_with_local_profile == false,
	    "the owner whose profile name did not resolve is flagged as having a local profile");
	Check(
	    NameFailuresAreTheTwoFailedKeys(analysis.localProfileNameFailures),
	    "the analysis keeps the local profile name failures");
	Check(
	    PrintUserOwnerAnalysis(analysis, AnalysisOutput::Verbose) ==
	        UserOwnerCounts(2, 0) + MissingProfileCount(1) + L"   - rules with no local profile:\n" +
	            L"     SID:  'S-1-5-21-1-2-3-2004' (CONTOSO\\bob)  [Rule Name:  absent profile owner rule]\n",
	    "verbose output lists only the rule whose owner has no local profile");
}

//
// TestUserOwnerAnalysisNameFailuresWithoutResolvedOwners
//
// Checks that AnalyzeUserOwnerRules keeps the local profile name failures when no rule has a resolved owner:
// with no rules, and with one rule whose owner did not resolve. The name failures print nothing on the console.
//
void
TestUserOwnerAnalysisNameFailuresWithoutResolvedOwners()
{
	const auto profiles = BuildLocalProfiles(
	    {g_profile_resolved_sid, g_profile_lookup_failed_sid},
	    [](PCWSTR sid) -> std::optional<LocalProfileNameError>
	    {
		    if (std::wstring_view{sid} == g_profile_lookup_failed_sid)
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::AccountLookupFailed,
			        .error = g_profile_lookup_error};
		    }
		    return std::nullopt;
	    });
	const auto oneFailure = [](const UserOwnerAnalysis& analysis)
	{
		return analysis.localProfileNameFailures.size() == 1 &&
		       analysis.localProfileNameFailures[0].sid == g_profile_lookup_failed_sid &&
		       analysis.localProfileNameFailures[0].step == UserOwnerResolveFailure::AccountLookupFailed &&
		       analysis.localProfileNameFailures[0].error == g_profile_lookup_error;
	};

	std::vector<NormalizedFirewallRule> noRules;
	const auto withoutRules = AnalyzeUserOwnerRules(noRules, profiles);
	Check(oneFailure(withoutRules), "the name failure is kept when there are no rules");
	Check(
	    PrintUserOwnerAnalysis(withoutRules, AnalysisOutput::Summary).empty(),
	    "a local profile name failure prints nothing in the summary");

	auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fw_rule.wszRuleId = g_name_failure_rule_ids[0];
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	// set after normalization so the test does not depend on account lookups
	fw_rule.wszLocalUserOwner = g_unmapped_sid;
	rules[0].successfully_resolved_user_name = false;
	rules[0].resolve_name_failure = UserOwnerResolveFailure::AccountLookupFailed;
	rules[0].resolve_name_error = HRESULT_FROM_WIN32(ERROR_NONE_MAPPED);
	const auto unresolvedOnly = AnalyzeUserOwnerRules(rules, profiles);
	Check(
	    unresolvedOnly.unresolvedSidRules.size() == 1 && unresolvedOnly.missingLocalProfileRules.empty(),
	    "the only owner is unresolved");
	Check(oneFailure(unresolvedOnly), "the name failure is kept when no owner resolved");
}

// a local profile SID whose ProfileList key may be named <SID>.bak, and a second profile SID
wchar_t g_bak_profile_sid[] = L"S-1-5-21-1-2-3-3001";
wchar_t g_bak_other_profile_sid[] = L"S-1-5-21-1-2-3-3002";
// an owner with no ProfileList key
wchar_t g_bak_absent_sid[] = L"S-1-5-21-1-2-3-3003";
wchar_t g_bak_rule_ids[2][20]{L"{BAK-PROFILE-RULE}", L"{BAK-ABSENT-RULE}"};

//
// BuildRecordingLocalProfiles
//
// Returns:
//   BuildLocalProfiles of keyNames with a fake resolver that records each name it is called with in calls, in
//   order, and fails the SID conversion of failSid (compared exactly) with ERROR_INVALID_SID.
//
LocalProfiles
BuildRecordingLocalProfiles(
    const std::vector<std::wstring>& keyNames, std::vector<std::wstring>& calls, std::wstring_view failSid = {})
{
	return BuildLocalProfiles(
	    keyNames,
	    [&](PCWSTR sid) -> std::optional<LocalProfileNameError>
	    {
		    calls.emplace_back(sid);
		    if (!failSid.empty() && std::wstring_view{sid} == failSid)
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::InvalidSidString,
			        .error = g_profile_convert_error};
		    }
		    return std::nullopt;
	    });
}

//
// TestBuildLocalProfilesBakKeyIsTheSid
//
// Item 14.0: a ProfileList key named <SID>.bak, with the suffix in any case, is the local profile <SID>. Checks that
// sids holds <SID> and the resolver is called with <SID>, never with the key name.
//
void
TestBuildLocalProfilesBakKeyIsTheSid()
{
	const std::pair<PCWSTR, const char*> suffixes[]{
	    {L".bak", ".bak"},
	    {L".BAK", ".BAK"},
	    {L".Bak", ".Bak"},
	    {L".bAK", ".bAK"}};
	for (const auto& [suffix, label] : suffixes)
	{
		std::vector<std::wstring> calls;
		const auto profiles = BuildRecordingLocalProfiles({std::wstring{g_bak_profile_sid} + suffix}, calls);
		const std::vector<std::wstring> expected{g_bak_profile_sid};
		Check(
		    profiles.check == LocalProfileCheck::Completed && profiles.sids == expected &&
		        profiles.nameFailures.empty(),
		    std::format("a <SID>{} key is the local profile <SID>", label).c_str());
		Check(calls == expected, std::format("the resolver is called with <SID> for a <SID>{} key", label).c_str());
	}
}

//
// TestBuildLocalProfilesBakAndPlainKeysAreOneProfile
//
// Item 14.0: <SID> and <SID>.bak keys, in either order, are one local profile at the first key's position. The
// resolver is called once for it, and a failed resolution is recorded once.
//
void
TestBuildLocalProfilesBakAndPlainKeysAreOneProfile()
{
	const std::wstring plain{g_bak_profile_sid};
	const std::wstring backup = plain + L".bak";
	const std::vector<std::vector<std::wstring>> orders{
	    {plain, g_bak_other_profile_sid, backup},
	    {backup, g_bak_other_profile_sid, plain}};
	const std::vector<std::wstring> expected{plain, g_bak_other_profile_sid};
	for (size_t index = 0; index < orders.size(); ++index)
	{
		const auto& keyNames = orders[index];
		const auto order = index == 0 ? "(<SID> first)" : "(<SID>.bak first)";
		std::vector<std::wstring> calls;
		const auto resolved = BuildRecordingLocalProfiles(keyNames, calls);
		Check(
		    resolved.sids == expected && resolved.nameFailures.empty(),
		    std::format("<SID> and <SID>.bak are one profile at the first key's position {}", order).c_str());
		Check(calls == expected, std::format("the resolver is called once for <SID> and <SID>.bak {}", order).c_str());

		std::vector<std::wstring> failedCalls;
		const auto failed = BuildRecordingLocalProfiles(keyNames, failedCalls, plain);
		Check(
		    failed.sids == expected && failedCalls == expected && failed.nameFailures.size() == 1 &&
		        failed.nameFailures[0].sid == plain &&
		        failed.nameFailures[0].step == UserOwnerResolveFailure::InvalidSidString &&
		        failed.nameFailures[0].error == g_profile_convert_error,
		    std::format("a failed resolution of <SID> and <SID>.bak is recorded once {}", order).c_str());
	}
}

//
// TestBuildLocalProfilesCaseOnlyKeysAreOneProfile
//
// Item 14.0: key names that differ only in case, with or without .bak, are one local profile, kept as the first
// key spells it, and resolved once.
//
void
TestBuildLocalProfilesCaseOnlyKeysAreOneProfile()
{
	const std::wstring upper{g_bak_profile_sid};
	const std::wstring lower{L"s-1-5-21-1-2-3-3001"};
	std::vector<std::wstring> calls;
	const auto profiles = BuildRecordingLocalProfiles({lower, upper, upper + L".BAK", lower + L".bak"}, calls);
	const std::vector<std::wstring> expected{lower};
	Check(profiles.sids == expected, "keys that differ only in case are one profile, spelled as the first key");
	Check(calls == expected, "the resolver is called once for keys that differ only in case");
}

//
// TestBuildLocalProfilesBakEdgeNames
//
// Item 14.0: only one trailing .bak is removed, and only from a name longer than the suffix. A key named exactly
// .bak stays .bak; x.bak.bak becomes x.bak; a.bak becomes a; S-1-5-18bak, without the dot, is unchanged. The edge
// names stay distinct profiles in enumeration order.
//
void
TestBuildLocalProfilesBakEdgeNames()
{
	std::vector<std::wstring> calls;
	const auto profiles = BuildRecordingLocalProfiles({L".bak", L"x.bak.bak", L"a.bak", L"S-1-5-18bak"}, calls);
	const std::vector<std::wstring> expected{L".bak", L"x.bak", L"a", L"S-1-5-18bak"};
	Check(profiles.sids == expected, "only one trailing .bak is removed, and only from a name longer than .bak");
	Check(calls == expected, "the resolver is called with each edge name after the .bak removal");
}

//
// TestBuildLocalProfilesBakConversionFailure
//
// Item 14.0: a foo.bak key whose name is not a SID string records its conversion failure under foo, the name the
// resolver was called with and that rule owners are matched against.
//
void
TestBuildLocalProfilesBakConversionFailure()
{
	std::vector<std::wstring> calls;
	const auto profiles = BuildRecordingLocalProfiles({L"foo.bak"}, calls, L"foo");
	const std::vector<std::wstring> expected{L"foo"};
	Check(profiles.sids == expected && calls == expected, "a foo.bak key is the local profile foo");
	Check(
	    profiles.nameFailures.size() == 1 && profiles.nameFailures[0].sid == L"foo" &&
	        profiles.nameFailures[0].step == UserOwnerResolveFailure::InvalidSidString &&
	        profiles.nameFailures[0].error == g_profile_convert_error,
	    "the conversion failure of a foo.bak key is recorded under foo");
}

//
// TestUserOwnerAnalysisBakProfileKey
//
// Item 14.0 regression: a rule owned by <SID> whose only ProfileList key is <SID>.bak has a local profile and is not
// reported; a rule owned by a SID with no key still is. Without the .bak removal, <SID>.bak does not match the owner
// and both rules are reported.
//
void
TestUserOwnerAnalysisBakProfileKey()
{
	std::vector<std::wstring> calls;
	const auto profiles = BuildRecordingLocalProfiles({std::wstring{g_bak_profile_sid} + L".bak"}, calls);

	FW_RULE fw_rules[2]{};
	for (size_t index = 0; index < std::size(fw_rules); ++index)
	{
		fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rules[index].wszRuleId = g_bak_rule_ids[index];
	}
	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}
	// the owners are set after normalization so the test does not depend on account lookups
	fw_rules[0].wszLocalUserOwner = g_bak_profile_sid;
	rules[0].successfully_resolved_user_name = true;
	fw_rules[1].wszLocalUserOwner = g_bak_absent_sid;
	rules[1].successfully_resolved_user_name = true;

	const auto analysis = AnalyzeUserOwnerRules(rules, profiles);
	Check(
	    analysis.localProfileCheck == LocalProfileCheck::Completed && analysis.localUserOwnerRuleCount == 2 &&
	        analysis.unresolvedSidRules.empty() && analysis.localProfileNameFailures.empty(),
	    "both owners are counted and resolved");
	Check(
	    analysis.missingLocalProfileRules.size() == 1 &&
	        std::wstring_view{analysis.missingLocalProfileRules[0].ruleId} == g_bak_rule_ids[1] &&
	        std::wstring_view{analysis.missingLocalProfileRules[0].localUserOwnerSid} == g_bak_absent_sid,
	    "a rule owned by <SID> with only a <SID>.bak key is not missing a local profile; the other owner is");
	Check(
	    rules[0].successfully_resolved_user_name_with_local_profile == true &&
	        rules[1].successfully_resolved_user_name_with_local_profile == false,
	    "the owner with a <SID>.bak key is flagged as having a local profile");
}

wchar_t g_alpha_name[] = L"Alpha";
wchar_t g_alpha_upper_name[] = L"ALPHA";
wchar_t g_beta_name[] = L"beta";
wchar_t g_gamma_name[] = L"gamma";
wchar_t g_delta_name[] = L"delta";
wchar_t g_epsilon_name[] = L"epsilon";
wchar_t g_alpha_rule_id[] = L"{alpha-1}";
wchar_t g_beta_rule_id[] = L"{beta}";

//
// MakeRankingRules
//
// Returns:
//   Rules named Alpha, beta, ALPHA, gamma, delta, epsilon, in that (unsorted) order. The two
//   Alpha rules share a name but differ in case; the second has no rule ID.
//
std::vector<FW_RULE>
MakeRankingRules()
{
	PWSTR names[]{g_alpha_name, g_beta_name, g_alpha_upper_name, g_gamma_name, g_delta_name, g_epsilon_name};
	std::vector<FW_RULE> fw_rules;
	for (const auto name : names)
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszName = name;
		fw_rules.push_back(fw_rule);
	}
	fw_rules[0].wszRuleId = g_alpha_rule_id;
	fw_rules[1].wszRuleId = g_beta_rule_id;
	fw_rules[2].wszRuleId = nullptr;
	return fw_rules;
}

//
// NormalizeRules
//
// Parameters:
//   fw_rules [in] - the rules to normalize; they must outlive the result, which points into them
//
// Returns:
//   One NormalizedFirewallRule per rule, in the same order.
//
std::vector<NormalizedFirewallRule>
NormalizeRules(const std::vector<FW_RULE>& fw_rules)
{
	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	}
	return rules;
}

//
// RankedNames
//
// Parameters:
//   ranking [in] - a ranking from AnalyzeFilterRankings
//
// Returns:
//   The ranked rule names in order, each followed by ';', so a test can compare a whole ranking.
//
std::wstring
RankedNames(const std::vector<RankedRuleName>& ranking)
{
	std::wstring names;
	for (const auto& ruleName : ranking)
	{
		names += ruleName.ruleName + L";";
	}
	return names;
}

//
// TestFilterRankingsGroupAndOrderRuleNames
//
// Checks that rule names are grouped case-insensitively, counted once each, ranked by count and
// then by name, limited to 3 (or 10 when verbose), and printed with the expected text.
//
void
TestFilterRankingsGroupAndOrderRuleNames()
{
	const auto fw_rules = MakeRankingRules();
	const auto rules = NormalizeRules(fw_rules);
	size_t calls{};
	const auto counter = [&calls](const NormalizedString& name)
	{
		++calls;
		const std::wstring_view value{name.value};
		if (value == L"alpha")
		{
			return FilterCounts{5, 0};
		}
		if (value == L"beta")
		{
			return FilterCounts{5, 7};
		}
		if (value == L"gamma")
		{
			return FilterCounts{9, 7};
		}
		if (value == L"delta")
		{
			return FilterCounts{1, 7};
		}
		return FilterCounts{0, 3};
	};

	const auto summary = AnalyzeFilterRankings(rules, S_OK, nullptr, AnalysisOutput::Summary, counter);
	Check(calls == 5, "filters are counted once per rule name, even when rules sharing a name are not adjacent");
	Check(summary.limit == 3, "the summary rankings hold 3 rule names");
	Check(
	    RankedNames(summary.byFilterCount) == L"gamma;alpha;beta;",
	    "rule names are ranked by filter count, then by name; names without filters are not ranked");
	Check(
	    RankedNames(summary.byFilterConditionCount) == L"beta;delta;gamma;",
	    "rule names are ranked by condition count, then by name; names without conditions are not ranked");
	const auto& alpha = summary.byFilterCount[1];
	Check(
	    alpha.ruleCount == 2 && alpha.filterCount == 5 && alpha.filterConditionCount == 0 &&
	        alpha.ruleIds == std::vector<PCWSTR>{nullptr, g_alpha_rule_id},
	    "rule names differing only in case are one entry with every rule ID, a null ID first");
	Check(
	    PrintFilterRankings(summary) == L"\n  * Top 3 rule names by WFP filter count:\n"
	                                    L"    [9 filters] 'gamma'\n"
	                                    L"    [5 filters] 'alpha'  [2 rules match this name]\n"
	                                    L"    [5 filters] 'beta'\n"
	                                    L"\n  * Top 3 rule names by WFP filter-condition count:\n"
	                                    L"    [7 conditions] 'beta'\n"
	                                    L"    [7 conditions] 'delta'\n"
	                                    L"    [7 conditions] 'gamma'\n",
	    "the summary rankings print each rule name once, with the rule count only when it is shared");

	const auto verbose = AnalyzeFilterRankings(rules, S_OK, nullptr, AnalysisOutput::Verbose, counter);
	Check(
	    verbose.limit == 10 && RankedNames(verbose.byFilterCount) == L"gamma;alpha;beta;delta;" &&
	        RankedNames(verbose.byFilterConditionCount) == L"beta;delta;gamma;epsilon;",
	    "the verbose rankings hold up to 10 rule names");
	Check(
	    PrintFilterRankings(verbose).starts_with(L"\n  * Top 10 rule names by WFP filter count:\n"),
	    "the verbose heading states the verbose limit");
}

//
// TestFilterRankingsWithoutFilters
//
// Checks the rankings when the filters could not be read, when no rule name has filters, and
// when the store has no rules.
//
void
TestFilterRankingsWithoutFilters()
{
	const auto fw_rules = MakeRankingRules();
	const auto rules = NormalizeRules(fw_rules);
	size_t calls{};
	const auto counter = [&calls](const NormalizedString&)
	{
		++calls;
		return FilterCounts{};
	};

	const auto failed =
	    AnalyzeFilterRankings(rules, E_ACCESSDENIED, L"FwpmFilterEnum0", AnalysisOutput::Summary, counter);
	Check(
	    calls == 0 && failed.byFilterCount.empty() && failed.byFilterConditionCount.empty(),
	    "nothing is ranked when the WFP filters could not be read");
	Check(
	    PrintFilterRankings(failed) == L"\n  * Skipping the filter rankings: WFP filters could not be read: "
	                                   L"FwpmFilterEnum0 failed (0x80070005)\n",
	    "a filter-read failure is reported, naming the API that failed, instead of empty rankings");
	const auto failedWithoutApi =
	    AnalyzeFilterRankings(rules, E_OUTOFMEMORY, nullptr, AnalysisOutput::Summary, counter);
	Check(
	    PrintFilterRankings(failedWithoutApi) == L"\n  * Skipping the filter rankings: WFP filters could not be read: "
	                                             L"enumerate_wfp_objects failed (0x8007000E)\n",
	    "a filter-read failure with no API names the step");

	const auto noFilters = AnalyzeFilterRankings(rules, S_OK, nullptr, AnalysisOutput::Verbose, counter);
	Check(
	    noFilters.byFilterCount.empty() && noFilters.byFilterConditionCount.empty() &&
	        PrintFilterRankings(noFilters).empty(),
	    "nothing is printed when no rule name has filters");

	const auto noRules = AnalyzeFilterRankings({}, S_OK, nullptr, AnalysisOutput::Summary, counter);
	Check(
	    noRules.byFilterCount.empty() && PrintFilterRankings(noRules).empty(),
	    "nothing is printed for a store without rules");
}

wchar_t g_same_name[] = L"Same";
wchar_t g_same_upper_name[] = L"SAME";
wchar_t g_same_lower_name[] = L"same";
wchar_t g_order_rule_ids[6][8]{L"{o-a}", L"{o-b}", L"{o-c}", L"{o-d}", L"{o-e}", L"{o-f}"};

//
// MakeOrderRules
//
// Returns:
//   Rules in an order no sort would produce: Same {o-c}, beta {o-a}, SAME (no ID), "" {o-e},
//   same {o-b}, Alpha {o-f}, "" {o-d}. Three share the name "same" in different cases, and two
//   have an empty name.
//
std::vector<FW_RULE>
MakeOrderRules()
{
	const std::pair<PWSTR, PWSTR> rules[]{
	    {g_same_name, g_order_rule_ids[2]},
	    {g_beta_name, g_order_rule_ids[0]},
	    {g_same_upper_name, nullptr},
	    {g_empty_string, g_order_rule_ids[4]},
	    {g_same_lower_name, g_order_rule_ids[1]},
	    {g_alpha_name, g_order_rule_ids[5]},
	    {g_empty_string, g_order_rule_ids[3]}};
	std::vector<FW_RULE> fw_rules;
	for (const auto& [name, rule_id] : rules)
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszName = name;
		fw_rule.wszRuleId = rule_id;
		fw_rules.push_back(fw_rule);
	}
	return fw_rules;
}

//
// SortedRuleIds
//
// Parameters:
//   rules [in] - the rules to sort, in the order to present them to the sort
//
// Returns:
//   The rule IDs after sorting the rules with IsOrderedByNameThenId.
//
std::vector<PCWSTR>
SortedRuleIds(std::vector<const NormalizedFirewallRule*> rules)
{
	std::ranges::sort(
	    rules,
	    [](const NormalizedFirewallRule* lhs, const NormalizedFirewallRule* rhs)
	    {
		    return IsOrderedByNameThenId(*lhs, *rhs);
	    });
	std::vector<PCWSTR> rule_ids;
	for (const auto rule : rules)
	{
		rule_ids.push_back(rule->fw_rule->wszRuleId);
	}
	return rule_ids;
}

//
// TestRulesOrderedByNameThenId
//
// Checks that IsOrderedByNameThenId orders rules by name, ignoring case, then by rule ID with a
// missing ID first, and that sorting with it gives the same order for forward and reversed input.
//
void
TestRulesOrderedByNameThenId()
{
	const auto fw_rules = MakeOrderRules();
	const auto rules = NormalizeRules(fw_rules);
	const auto& same_c = rules[0];
	const auto& beta_a = rules[1];
	const auto& same_null = rules[2];
	const auto& empty_e = rules[3];
	const auto& same_b = rules[4];
	const auto& alpha_f = rules[5];
	const auto& empty_d = rules[6];

	Check(
	    IsOrderedByNameThenId(same_b, same_c) && !IsOrderedByNameThenId(same_c, same_b),
	    "rules whose names differ only in case are ordered by rule ID, in either argument order");
	Check(
	    IsOrderedByNameThenId(same_null, same_b) && !IsOrderedByNameThenId(same_b, same_null),
	    "a rule without a rule ID is ordered before a rule with the same name and a rule ID");
	Check(
	    !IsOrderedByNameThenId(same_null, same_null) && !IsOrderedByNameThenId(same_b, same_b),
	    "a rule is not ordered before itself, with or without a rule ID");
	Check(
	    IsOrderedByNameThenId(alpha_f, beta_a) && !IsOrderedByNameThenId(beta_a, alpha_f) &&
	        IsOrderedByNameThenId(beta_a, same_null) && !IsOrderedByNameThenId(same_null, beta_a),
	    "different names are ordered by name, whatever their rule IDs");
	Check(
	    IsOrderedByNameThenId(empty_d, empty_e) && !IsOrderedByNameThenId(empty_e, empty_d) &&
	        IsOrderedByNameThenId(empty_e, alpha_f),
	    "rules with empty names are ordered by rule ID, before every named rule");

	std::vector<const NormalizedFirewallRule*> forward;
	for (const auto& rule : rules)
	{
		forward.push_back(&rule);
	}
	const std::vector<const NormalizedFirewallRule*> reversed(forward.rbegin(), forward.rend());
	const std::vector<PCWSTR> expected{
	    g_order_rule_ids[3],
	    g_order_rule_ids[4],
	    g_order_rule_ids[5],
	    g_order_rule_ids[0],
	    nullptr,
	    g_order_rule_ids[1],
	    g_order_rule_ids[2]};
	Check(
	    SortedRuleIds(forward) == expected && SortedRuleIds(reversed) == expected,
	    "sorting by name then rule ID gives the same order for forward and reversed input");
}

//
// TestFilterRankingsOrderSameNameRuleIds
//
// Checks that a filter-ranking entry lists the rule IDs of rules sharing its name in rule-ID
// order, a missing ID first, whichever order the rules are given in.
//
void
TestFilterRankingsOrderSameNameRuleIds()
{
	const auto fw_rules = MakeOrderRules();
	const auto rules = NormalizeRules(fw_rules);
	std::vector<FW_RULE> reversed_fw_rules(fw_rules.rbegin(), fw_rules.rend());
	const auto reversed_rules = NormalizeRules(reversed_fw_rules);
	const auto counter = [](const NormalizedString& name)
	{
		return std::wstring_view{name.value} == L"same" ? FilterCounts{9, 0} : FilterCounts{1, 0};
	};

	const std::vector<PCWSTR> expected{nullptr, g_order_rule_ids[1], g_order_rule_ids[2]};
	const auto forward = AnalyzeFilterRankings(rules, S_OK, nullptr, AnalysisOutput::Summary, counter);
	const auto reversed = AnalyzeFilterRankings(reversed_rules, S_OK, nullptr, AnalysisOutput::Summary, counter);
	Check(
	    !forward.byFilterCount.empty() && forward.byFilterCount[0].ruleIds == expected &&
	        !reversed.byFilterCount.empty() && reversed.byFilterCount[0].ruleIds == expected,
	    "a ranked rule name lists its rules' IDs in rule-ID order, a missing ID first, for either input order");
}

wchar_t g_duplicate_rule_ids[9][8]{L"{d1}", L"{d2}", L"{d3}", L"{d4}", L"{d5}", L"{d6}", L"{d7}", L"{d8}", L"{d9}"};
wchar_t g_zz_lower_name[] = L"zz";
wchar_t g_zz_upper_name[] = L"ZZ";
wchar_t g_another_name[] = L"Another";
wchar_t g_long_name[] = L"beta-long-name";
wchar_t g_duplicate_description[] = L"only one rule of the set has this description";
wchar_t g_private_name[] = L"private";
wchar_t g_public_name[] = L"public";
wchar_t g_active_name[] = L"active";

//
// MakeDuplicateRules
//
// Returns:
//   Nine rules: three sets of two duplicate rules and three rules that are not duplicates of anything,
//   in an order that is not sorted by any of the analysis's comparisons:
//     - UDP: "ZZ" {d2} and "zz" {d1}, names differing only in case
//     - blocked: "beta-long-name" {d4} (with a description) and "Another" {d3}, different names
//     - outbound, with an application: two rules with no name, {d6} and {d5}
//     - "private" {d7}, "public" {d8}, and "active" {d9}: "public" differs from "private" only in its
//       profile and from "active" only in the active flag
//
std::vector<FW_RULE>
MakeDuplicateRules()
{
	std::vector<FW_RULE> fw_rules;
	const auto add = [&fw_rules](PWSTR name, PWSTR rule_id)
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszName = name;
		fw_rule.wszRuleId = rule_id;
		fw_rules.push_back(fw_rule);
		return fw_rules.size() - 1;
	};

	for (const auto index :
	     {add(g_zz_upper_name, g_duplicate_rule_ids[1]), add(g_zz_lower_name, g_duplicate_rule_ids[0])})
	{
		fw_rules[index].wIpProtocol = IPPROTO_UDP;
	}
	fw_rules[add(g_private_name, g_duplicate_rule_ids[6])].dwProfiles = FW_PROFILE_TYPE_PRIVATE;
	fw_rules[add(g_public_name, g_duplicate_rule_ids[7])].dwProfiles = FW_PROFILE_TYPE_PUBLIC;
	for (const auto index : {add(g_long_name, g_duplicate_rule_ids[3]), add(g_another_name, g_duplicate_rule_ids[2])})
	{
		fw_rules[index].Action = FW_RULE_ACTION_BLOCK;
	}
	fw_rules[fw_rules.size() - 2].wszDescription = g_duplicate_description;
	for (const auto index : {add(nullptr, g_duplicate_rule_ids[5]), add(nullptr, g_duplicate_rule_ids[4])})
	{
		fw_rules[index].Direction = FW_DIR_OUT;
		fw_rules[index].wszLocalApplication = g_existing_application;
	}
	const auto active = add(g_active_name, g_duplicate_rule_ids[8]);
	fw_rules[active].dwProfiles = FW_PROFILE_TYPE_PUBLIC;
	fw_rules[active].wFlags = FW_RULE_FLAGS_ACTIVE;
	return fw_rules;
}

//
// RuleIdsOf
//
// Parameters:
//   set [in] - a set of duplicate rules from AnalyzeDuplicateRules
//
// Returns:
//   The set's rule IDs in order, each followed by ';', so a test can compare a whole set.
//
std::wstring
RuleIdsOf(const DuplicateRuleSet& set)
{
	std::wstring ids;
	for (auto rule = set.duplicate_rule_begin; rule != set.duplicate_rule_end; ++rule)
	{
		ids += rule->fw_rule->wszRuleId;
		ids += L';';
	}
	return ids;
}

//
// TestDuplicateAnalysisFindsAndOrdersSets
//
// Checks which rules are duplicates (rule ID, name, and description are ignored; profiles and the
// active flag are not), the counts, the alphabetical order of the sets and of the rules within each
// set, and the printed text.
//
void
TestDuplicateAnalysisFindsAndOrdersSets()
{
	const auto fw_rules = MakeDuplicateRules();
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);

	Check(
	    analysis.duplicateSets.size() == 3 && analysis.duplicateRuleCount == 6,
	    "rules differing only in rule ID, name, or description are duplicates; profile or active flag differences "
	    "are not");
	if (analysis.duplicateSets.size() != 3)
	{
		return;
	}
	Check(
	    RuleIdsOf(analysis.duplicateSets[0]) == L"{d5};{d6};" &&
	        RuleIdsOf(analysis.duplicateSets[1]) == L"{d3};{d4};" &&
	        RuleIdsOf(analysis.duplicateSets[2]) == L"{d1};{d2};",
	    "sets are ordered alphabetically by the name of their first rule (not shorter names first), and rules "
	    "within a set by name, then rule ID");
	Check(
	    analysis.duplicateSets[0].nameCount == 1 && analysis.duplicateSets[1].nameCount == 2 &&
	        analysis.duplicateSets[2].nameCount == 1,
	    "names differing only in case are the same name");

	const std::wstring summary = L"\n  * Summary of duplicate analysis of firewall rules:\n"
	                             L"   - count of sets of duplicate rules: 3\n"
	                             L"   - count of rules in sets of duplicate rules: 6\n";
	Check(PrintDuplicateAnalysis(analysis, AnalysisOutput::Summary) == summary, "the summary prints only the counts");
	Check(
	    PrintDuplicateAnalysis(analysis, AnalysisOutput::Verbose) ==
	        summary + L"   - sets of duplicate rules:\n"
	                  L"       [2 rules] (no Rule Name) RuleId:  {d5}  (Application-exe: "
	                  L"'%SystemRoot%\\System32\\svchost.exe')\n"
	                  L"       [2 rules] Rule Name:  another  [2 different names]\n"
	                  L"       [2 rules] Rule Name:  zz\n",
	    "the verbose output lists each set once, by its first rule, with its application and name count");
}

//
// TestDuplicateAnalysisWithoutDuplicates
//
// Checks the output when a store has rules but no duplicates, and when it has no rules.
//
void
TestDuplicateAnalysisWithoutDuplicates()
{
	auto fw_rules = MakeDuplicateRules();
	fw_rules.resize(1);
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	Check(
	    analysis.duplicateSets.empty() && analysis.duplicateRuleCount == 0,
	    "a single rule is not a set of duplicate rules");
	Check(
	    PrintDuplicateAnalysis(analysis, AnalysisOutput::Summary).empty(),
	    "the summary prints nothing when there are no duplicates");
	Check(
	    PrintDuplicateAnalysis(analysis, AnalysisOutput::Verbose) ==
	        L"\n  * Summary of duplicate analysis of firewall rules:\n"
	        L"   - count of sets of duplicate rules: 0\n"
	        L"   - count of rules in sets of duplicate rules: 0\n",
	    "the verbose output prints zero counts and no list when there are no duplicates");

	std::vector<NormalizedFirewallRule> none;
	Check(AnalyzeDuplicateRules(none).duplicateSets.empty(), "a store without rules has no duplicates");
}

wchar_t g_keep_ids[4][8]{L"{k1}", L"{k2}", L"{k3}", L"{k4}"};
wchar_t g_keep_upper_alpha[] = L"ALPHA";
wchar_t g_keep_lower_alpha[] = L"alpha";
wchar_t g_keep_zed[] = L"Zed";

//
// TestDuplicateKeepChoices
//
// Checks the names offered when deleting all but one rule of a set: one per different name, in
// alphabetical order, each keeping the first rule with that name, and a rule without a name labeled by
// its rule ID instead of an empty entry.
//
void
TestDuplicateKeepChoices()
{
	std::vector<FW_RULE> fw_rules;
	for (const auto& [name, rule_id] :
	     {std::pair{g_keep_zed, g_keep_ids[0]},
	      std::pair{g_keep_upper_alpha, g_keep_ids[2]},
	      std::pair<PWSTR, PWSTR>{nullptr, g_keep_ids[3]},
	      std::pair{g_keep_lower_alpha, g_keep_ids[1]}})
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszName = name;
		fw_rule.wszRuleId = rule_id;
		fw_rules.push_back(fw_rule);
	}
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	Check(
	    analysis.duplicateSets.size() == 1 && RuleIdsOf(analysis.duplicateSets[0]) == L"{k4};{k2};{k3};{k1};",
	    "a rule without a name is first in its set");
	if (analysis.duplicateSets.size() != 1)
	{
		return;
	}
	const auto choices = GetDuplicateKeepChoices(analysis.duplicateSets[0]);
	Check(
	    choices.size() == 3 && choices[0].label == L"(no Rule Name) RuleId:  {k4}" && choices[0].ruleIndex == 0 &&
	        choices[1].label == L"alpha" && choices[1].ruleIndex == 1 && choices[2].label == L"zed" &&
	        choices[2].ruleIndex == 3,
	    "one choice per name, alphabetically, keeping the first rule with that name; no empty label");

	const auto same_name_rules = MakeDuplicateRules();
	auto same_name = NormalizeRules(same_name_rules);
	const auto same_name_analysis = AnalyzeDuplicateRules(same_name);
	const auto one_choice = GetDuplicateKeepChoices(same_name_analysis.duplicateSets.back());
	Check(
	    one_choice.size() == 1 && one_choice[0].label == L"zz" && one_choice[0].ruleIndex == 0,
	    "names differing only in case are one choice");
}

//
// SuppressStdout
//
// Sends stdout to NUL while it exists, so the deletion prompts do not clutter the test output. Check
// results only after it is destroyed, so failures are printed.
//
class SuppressStdout
{
  public:
	SuppressStdout() noexcept
	{
		std::fflush(stdout);
		m_saved = _dup(_fileno(stdout));
		FILE* ignored{};
		freopen_s(&ignored, "NUL", "w", stdout);
	}

	~SuppressStdout() noexcept
	{
		std::fflush(stdout);
		_dup2(m_saved, _fileno(stdout));
		_close(m_saved);
	}

	SuppressStdout(const SuppressStdout&) = delete;
	SuppressStdout&
	operator=(const SuppressStdout&) = delete;

  private:
	int m_saved{-1};
};

//
// CaptureStdout
//
// Sends stdout to a scratch file in the current directory while it exists, so a test can check the
// deletion headers and prompts. Read the text with Finish, which also restores stdout; check results
// only after that, so failures are printed.
//
class CaptureStdout
{
  public:
	CaptureStdout() noexcept
	{
		std::fflush(stdout);
		m_saved = _dup(_fileno(stdout));
		FILE* ignored{};
		freopen_s(&ignored, CaptureFileName, "w", stdout);
	}

	~CaptureStdout() noexcept
	{
		Restore();
		std::remove(CaptureFileName);
	}

	//
	// Finish
	//
	// Restores stdout and reads what was printed.
	//
	// Returns:
	//   Everything printed to stdout since the capture started.
	//
	std::string
	Finish()
	{
		Restore();
		std::string text;
		FILE* file{};
		if (fopen_s(&file, CaptureFileName, "r") == 0 && file)
		{
			char buffer[4096];
			size_t read{};
			while ((read = std::fread(buffer, 1, sizeof(buffer), file)) > 0)
			{
				text.append(buffer, read);
			}
			std::fclose(file);
		}
		std::remove(CaptureFileName);
		return text;
	}

	CaptureStdout(const CaptureStdout&) = delete;
	CaptureStdout&
	operator=(const CaptureStdout&) = delete;

  private:
	static constexpr auto* CaptureFileName = "FirewallRulePrintTests-stdout.txt";

	//
	// Restore
	//
	// Points stdout back where it was, once; this also closes the scratch file.
	//
	void
	Restore() noexcept
	{
		if (m_saved != -1)
		{
			std::fflush(stdout);
			_dup2(m_saved, _fileno(stdout));
			_close(m_saved);
			m_saved = -1;
		}
	}

	int m_saved{-1};
};

//
// RunDeleteDuplicateRules
//
// Runs DeleteDuplicateRules over the sets of MakeDuplicateRules with scripted answers and a fake delete
// function. The sets are, in order: {d5};{d6} (no names), {d3} "Another";{d4} "beta-long-name", and
// {d1};{d2} (both "zz").
//
// Parameters:
//   answers    [in] - the user's input, one answer per line
//   failing_id [in] - a rule ID the fake fails to delete with ERROR_ACCESS_DENIED, or nullptr
//
// Returns:
//   The rule IDs the fake was asked to delete, in order, each followed by ';'. Also checks that exactly
//   the rules deleted without failure are marked is_rule_deleted.
//
std::wstring
RunDeleteDuplicateRules(const wchar_t* answers, const wchar_t* failing_id = nullptr)
{
	const auto fw_rules = MakeDuplicateRules();
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	std::wistringstream input(answers);
	std::wstring attempted;
	std::wstring expected_deleted;
	StoreCleanup cleanup;
	g_recorded_failures.clear();
	{
		SuppressStdout quiet;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&](PCWSTR rule_id) -> DWORD
		    {
			    attempted += rule_id;
			    attempted += L';';
			    if (failing_id && std::wstring_view(rule_id) == failing_id)
			    {
				    return ERROR_ACCESS_DENIED;
			    }
			    expected_deleted += rule_id;
			    expected_deleted += L';';
			    return ERROR_SUCCESS;
		    },
		    cleanup);
	}

	std::wstring marked_deleted;
	for (const auto& set : analysis.duplicateSets)
	{
		for (auto rule = set.duplicate_rule_begin; rule != set.duplicate_rule_end; ++rule)
		{
			if (rule->is_rule_deleted)
			{
				marked_deleted += rule->fw_rule->wszRuleId;
				marked_deleted += L';';
			}
		}
	}
	Check(marked_deleted == expected_deleted, "exactly the rules deleted without failure are marked deleted");
	return attempted;
}

//
// TestDeleteDuplicateRules
//
// Checks which rules DeleteDuplicateRules deletes for each answer, which rule it keeps, that running out
// of input never deletes anything more, and that a failed deletion is recorded.
//
void
TestDeleteDuplicateRules()
{
	Check(
	    RunDeleteDuplicateRules(L"y\nn\ny\n") == L"{d6};{d2};",
	    "'y' deletes all but the first rule of a set when the names match; 'n' deletes nothing from that set");
	Check(
	    RunDeleteDuplicateRules(L"n\ny\n1\nn\n") == L"{d4};",
	    "choosing the first name keeps the rule with that name");
	Check(
	    RunDeleteDuplicateRules(L"a\n2\n") == L"{d6};{d3};{d2};",
	    "'a' deletes from every set without asking again, but still asks which name to keep");
	Check(RunDeleteDuplicateRules(L"y\ns\n") == L"{d6};", "'s' deletes nothing more from the store");
	Check(RunDeleteDuplicateRules(L"Y\nx\nN\nS\n") == L"{d6};", "answers are case-insensitive; others ask again");
	Check(RunDeleteDuplicateRules(L"") == L"", "no input deletes nothing");
	Check(
	    RunDeleteDuplicateRules(L"n\ny\nx\n0\n9\n") == L"",
	    "numbers that are not listed ask again; running out of input keeps the set and skips the rest");
	Check(g_recorded_failures.empty(), "no failure is recorded when every deletion succeeds");

	Check(
	    RunDeleteDuplicateRules(L"a\n1\n", L"{d4}") == L"{d6};{d4};{d2};",
	    "a failed deletion does not stop the remaining deletions");
	Check(
	    g_recorded_failures.size() == 1 && g_recorded_failures[0] == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
	    "a failed deletion is recorded as an HRESULT");
}

wchar_t g_deleted_copy_id[] = L"{d0}";

//
// MakeRulesWithDeletedDuplicates
//
// Returns:
//   The rules of MakeDuplicateRules plus a third UDP "zz" copy {d0}, which sorts first in its set. Mark
//   rules deleted with MarkRulesDeleted after normalizing them.
//
std::vector<FW_RULE>
MakeRulesWithDeletedDuplicates()
{
	auto fw_rules = MakeDuplicateRules();
	auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fw_rule.wIpProtocol = IPPROTO_UDP;
	fw_rule.wszName = g_zz_lower_name;
	fw_rule.wszRuleId = g_deleted_copy_id;
	fw_rules.push_back(fw_rule);
	return fw_rules;
}

//
// MarkRulesDeleted
//
// Marks {d0} and {d6} is_rule_deleted, as an earlier -clean-rules phase would. That leaves the UDP set
// {d0};{d1};{d2} with two live rules (the deleted one sorting first), and the outbound set {d5};{d6}
// with one (the deleted one sorting last).
//
// Parameters:
//   rules [in, out] - rules normalized from MakeRulesWithDeletedDuplicates
//
void
MarkRulesDeleted(std::vector<NormalizedFirewallRule>& rules)
{
	for (auto& rule : rules)
	{
		const std::wstring_view rule_id = rule.fw_rule->wszRuleId;
		if (rule_id == g_deleted_copy_id || rule_id == g_duplicate_rule_ids[5])
		{
			rule.is_rule_deleted = true;
		}
	}
}

//
// MarkedDeletedIds
//
// Parameters:
//   rules [in] - rules normalized from MakeRulesWithDeletedDuplicates
//
// Returns:
//   The rule IDs of the rules marked is_rule_deleted, sorted, each followed by ';'.
//
std::wstring
MarkedDeletedIds(const std::vector<NormalizedFirewallRule>& rules)
{
	std::vector<std::wstring> ids;
	for (const auto& rule : rules)
	{
		if (rule.is_rule_deleted)
		{
			ids.emplace_back(rule.fw_rule->wszRuleId);
		}
	}
	std::ranges::sort(ids);
	std::wstring text;
	for (const auto& id : ids)
	{
		text += id + L";";
	}
	return text;
}

//
// TestDuplicateAnalysisSkipsDeletedRules
//
// Checks that rules already marked is_rule_deleted are left out of the sets and the count, that a set
// left with one live rule is not reported, and that a set's first rule (the one kept by default) is live.
//
void
TestDuplicateAnalysisSkipsDeletedRules()
{
	const auto fw_rules = MakeRulesWithDeletedDuplicates();
	auto rules = NormalizeRules(fw_rules);
	MarkRulesDeleted(rules);
	const auto analysis = AnalyzeDuplicateRules(rules);

	Check(
	    analysis.duplicateSets.size() == 2 && analysis.duplicateRuleCount == 4,
	    "deleted rules are not counted, and a set with one live rule left is not a set of duplicates");
	bool any_deleted_in_a_set = false;
	bool lone_live_rule_in_a_set = false;
	for (const auto& set : analysis.duplicateSets)
	{
		for (auto rule = set.duplicate_rule_begin; rule != set.duplicate_rule_end; ++rule)
		{
			any_deleted_in_a_set = any_deleted_in_a_set || rule->is_rule_deleted;
			lone_live_rule_in_a_set =
			    lone_live_rule_in_a_set || std::wstring_view(rule->fw_rule->wszRuleId) == g_duplicate_rule_ids[4];
		}
	}
	Check(!any_deleted_in_a_set, "no set contains a rule already deleted");
	Check(!lone_live_rule_in_a_set, "the one live rule left of a set is not in any set");
	if (analysis.duplicateSets.size() != 2)
	{
		return;
	}
	Check(
	    RuleIdsOf(analysis.duplicateSets[0]) == L"{d3};{d4};" && RuleIdsOf(analysis.duplicateSets[1]) == L"{d1};{d2};",
	    "the live rules of a set with a deleted rule are still a set, and its first rule is live");
	Check(
	    rules.size() >= 2 && rules[rules.size() - 1].is_rule_deleted && rules[rules.size() - 2].is_rule_deleted,
	    "the deleted rules are sorted after the rules not deleted");
	Check(
	    PrintDuplicateAnalysis(analysis, AnalysisOutput::Summary) ==
	        L"\n  * Summary of duplicate analysis of firewall rules:\n"
	        L"   - count of sets of duplicate rules: 2\n"
	        L"   - count of rules in sets of duplicate rules: 4\n",
	    "the summary counts only the live rules");
	Check(
	    PrintRemainingDuplicates(std::nullopt).empty(),
	    "PrintRemainingDuplicates returns empty text when no remaining counts were recorded");

	// after deleting all duplicate sets ('a'), a second analysis reports 0 sets / 0 rules
	{
		auto afterDeleteAll = NormalizeRules(fw_rules);
		MarkRulesDeleted(afterDeleteAll);
		{
			const auto beforeCleanup = AnalyzeDuplicateRules(afterDeleteAll);
			std::wistringstream input(L"a\n1\n");
			StoreCleanup cleanup;
			SuppressStdout quiet;
			DeleteDuplicateRules(
			    beforeCleanup,
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		const auto remaining = AnalyzeDuplicateRules(afterDeleteAll);
		Check(
		    remaining.duplicateSets.empty() && remaining.duplicateRuleCount == 0,
		    "a second duplicate analysis after answering 'a' reports 0 sets and 0 rules");
		const RemainingDuplicateCounts counts{
		    .setCount = remaining.duplicateSets.size(),
		    .ruleCount = remaining.duplicateRuleCount};
		Check(
		    PrintRemainingDuplicates(counts) ==
		        L"  * After cleanup: count of sets of duplicate rules remaining: 0 (rules in them: 0)\n",
		    "PrintRemainingDuplicates formats zero remaining sets and rules");
	}

	// after declining all duplicate sets ('n'), a second analysis reports the original sets / rules
	{
		auto afterDeclineAll = NormalizeRules(fw_rules);
		MarkRulesDeleted(afterDeclineAll);
		{
			const auto beforeCleanup = AnalyzeDuplicateRules(afterDeclineAll);
			std::wistringstream input(L"n\nn\n");
			StoreCleanup cleanup;
			SuppressStdout quiet;
			DeleteDuplicateRules(
			    beforeCleanup,
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		const auto remaining = AnalyzeDuplicateRules(afterDeclineAll);
		Check(
		    remaining.duplicateSets.size() == 2 && remaining.duplicateRuleCount == 4,
		    "a second duplicate analysis after answering 'n' reports the original 2 sets and 4 rules");
		const RemainingDuplicateCounts counts{
		    .setCount = remaining.duplicateSets.size(),
		    .ruleCount = remaining.duplicateRuleCount};
		Check(
		    PrintRemainingDuplicates(counts) ==
		        L"  * After cleanup: count of sets of duplicate rules remaining: 2 (rules in them: 4)\n",
		    "PrintRemainingDuplicates formats nonzero remaining sets and rules");
	}
}

//
// TestDeleteDuplicateRulesSkipsDeletedRules
//
// Checks that DeleteDuplicateRules, after an earlier phase deleted some copies, never deletes a rule
// again, keeps a live rule of each set, and deletes the other live copies.
//
void
TestDeleteDuplicateRulesSkipsDeletedRules()
{
	const auto fw_rules = MakeRulesWithDeletedDuplicates();
	auto rules = NormalizeRules(fw_rules);
	MarkRulesDeleted(rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	std::wistringstream input(L"a\n1\n");
	std::wstring attempted;
	StoreCleanup cleanup;
	g_recorded_failures.clear();
	{
		SuppressStdout quiet;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&attempted](PCWSTR rule_id) -> DWORD
		    {
			    attempted += rule_id;
			    attempted += L';';
			    return ERROR_SUCCESS;
		    },
		    cleanup);
	}

	Check(
	    attempted.find(g_deleted_copy_id) == std::wstring::npos &&
	        attempted.find(g_duplicate_rule_ids[5]) == std::wstring::npos,
	    "a rule already deleted is not deleted again");
	Check(
	    attempted.find(g_duplicate_rule_ids[0]) == std::wstring::npos,
	    "a live rule is kept, not the deleted copy that sorts first in its set");
	Check(
	    attempted.find(g_duplicate_rule_ids[4]) == std::wstring::npos,
	    "the one live rule left of a set is not deleted");
	Check(attempted == L"{d4};{d2};", "the live copies that are not kept are deleted");
	Check(
	    MarkedDeletedIds(rules) == L"{d0};{d2};{d4};{d6};",
	    "the rules deleted earlier stay marked, and only the newly deleted rules are added");
	Check(g_recorded_failures.empty(), "no failure is recorded");
}

wchar_t g_clean_rule_ids[7][8]{L"{c1}", L"{c2}", L"{c3}", L"{c4}", L"{c5}", L"{c6}", L"{c7}"};

// DeleteMissingAppRules or DeleteUnresolvedUserAccountRules
using DeleteRulesFunction =
    void (*)(std::vector<NormalizedFirewallRule>&, std::wistream&, const DeleteFirewallRuleFunction&, StoreCleanup&);

//
// MakeCleanupRules
//
// Returns:
//   Seven rules {c1} to {c7}, each with a missing application and an owner SID, for the tests to set
//   their check results on after normalizing them.
//
std::vector<FW_RULE>
MakeCleanupRules()
{
	std::vector<FW_RULE> fw_rules;
	for (auto& rule_id : g_clean_rule_ids)
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszRuleId = rule_id;
		fw_rule.wszLocalApplication = g_missing_application;
		fw_rule.wszLocalUserOwner = g_unmapped_sid;
		fw_rules.push_back(fw_rule);
	}
	return fw_rules;
}

//
// SetMissingAppResults
//
// Sets the missing-application check results so that DeleteMissingAppRules offers {c1}, {c4}, and {c7}:
// {c1}, {c4}, {c7} missing; {c2} not checked; {c3} and {c6} found; {c5} missing but already deleted.
//
// Parameters:
//   rules [in, out] - rules normalized from MakeCleanupRules
//
void
SetMissingAppResults(std::vector<NormalizedFirewallRule>& rules)
{
	const std::optional<bool> exists[7]{false, std::nullopt, true, false, false, true, false};
	for (size_t index = 0; index < rules.size(); ++index)
	{
		rules[index].local_application_exists = exists[index];
	}
	rules[4].is_rule_deleted = true;
}

//
// SetUnresolvedOwnerResults
//
// Sets the owner check results so that DeleteUnresolvedUserAccountRules offers {c1}, {c4}, and {c7}:
// {c1} and {c7} unresolved; {c2} not checked; {c3} resolved, profile not checked; {c4} resolved without
// a local profile; {c5} unresolved but already deleted; {c6} resolved with a local profile.
//
// Parameters:
//   rules [in, out] - rules normalized from MakeCleanupRules
//
void
SetUnresolvedOwnerResults(std::vector<NormalizedFirewallRule>& rules)
{
	const std::optional<bool> resolved[7]{false, std::nullopt, true, true, false, true, false};
	const std::optional<bool>
	    has_profile[7]{std::nullopt, std::nullopt, std::nullopt, false, std::nullopt, true, std::nullopt};
	for (size_t index = 0; index < rules.size(); ++index)
	{
		rules[index].successfully_resolved_user_name = resolved[index];
		rules[index].successfully_resolved_user_name_with_local_profile = has_profile[index];
	}
	rules[4].is_rule_deleted = true;
}

//
// RunDeleteRules
//
// Runs one deletion phase over rules with scripted answers and a fake delete function.
//
// Parameters:
//   deleteRules [in]      - DeleteMissingAppRules or DeleteUnresolvedUserAccountRules
//   rules       [in, out] - the rules to delete from; deleted rules are marked is_rule_deleted
//   answers     [in]      - the user's input, one answer per line
//   failing_id  [in]      - a rule ID the fake fails to delete with ERROR_ACCESS_DENIED, or nullptr
//   cleanup     [in, out] - receives the actions recorded, or nullptr to discard them
//
// Returns:
//   The rule IDs the fake was asked to delete, in order, each followed by ';'. Also checks that exactly
//   the rules marked deleted before, and the rules deleted without failure, are marked is_rule_deleted.
//
std::wstring
RunDeleteRules(
    DeleteRulesFunction deleteRules,
    std::vector<NormalizedFirewallRule>& rules,
    const wchar_t* answers,
    const wchar_t* failing_id = nullptr,
    StoreCleanup* cleanup = nullptr)
{
	StoreCleanup discarded;
	std::vector<bool> deleted_before;
	for (const auto& rule : rules)
	{
		deleted_before.push_back(rule.is_rule_deleted);
	}

	std::wistringstream input(answers);
	std::wstring attempted;
	std::vector<std::wstring> deleted_now;
	g_recorded_failures.clear();
	{
		SuppressStdout quiet;
		deleteRules(
		    rules,
		    input,
		    [&](PCWSTR rule_id) -> DWORD
		    {
			    attempted += rule_id;
			    attempted += L';';
			    if (failing_id && std::wstring_view(rule_id) == failing_id)
			    {
				    return ERROR_ACCESS_DENIED;
			    }
			    deleted_now.emplace_back(rule_id);
			    return ERROR_SUCCESS;
		    },
		    cleanup ? *cleanup : discarded);
	}

	bool marks_match = true;
	for (size_t index = 0; index < rules.size(); ++index)
	{
		const bool expected = deleted_before[index] ||
		                      std::ranges::find(deleted_now, rules[index].fw_rule->wszRuleId) != deleted_now.end();
		marks_match = marks_match && rules[index].is_rule_deleted == expected;
	}
	Check(marks_match, "exactly the rules deleted earlier or deleted without failure are marked deleted");
	return attempted;
}

//
// TestDeleteCleanupRules
//
// Checks, for DeleteMissingAppRules and DeleteUnresolvedUserAccountRules, which rules each answer
// deletes, that rules not checked, OK, or already deleted are never offered, that running out of input
// deletes nothing more, and that a failed deletion is recorded and leaves the rule unmarked.
//
void
TestDeleteCleanupRules()
{
	const auto fw_rules = MakeCleanupRules();
	for (const auto& [deleteRules, setResults, phase] :
	     {std::tuple{&DeleteMissingAppRules, &SetMissingAppResults, "missing application: "},
	      std::tuple{&DeleteUnresolvedUserAccountRules, &SetUnresolvedOwnerResults, "unresolved owner: "}})
	{
		const auto run = [&](const wchar_t* answers, const wchar_t* failing_id = nullptr)
		{
			auto rules = NormalizeRules(fw_rules);
			setResults(rules);
			return RunDeleteRules(deleteRules, rules, answers, failing_id);
		};
		const auto check = [&phase](bool condition, const char* description)
		{
			const auto text = std::string(phase) + description;
			Check(condition, text.c_str());
		};

		check(run(L"y\nn\ny\n") == L"{c1};{c7};", "'y' deletes the rule; 'n' keeps it and asks about the next");
		check(
		    run(L"n\nn\ny\n") == L"{c7};",
		    "rules not checked, OK, or already deleted are never offered, so the third answer is the third offer");
		check(run(L"n\na\n") == L"{c4};{c7};", "'a' deletes this and every remaining rule without asking again");
		check(run(L"y\ns\ny\n") == L"{c1};", "'s' deletes nothing more");
		check(run(L"Y\nx\nN\nS\n") == L"{c1};", "answers are case-insensitive; others ask again");
		check(run(L"") == L"", "no input deletes nothing");
		check(run(L"y\n") == L"{c1};", "running out of input counts as 's'");
		check(g_recorded_failures.empty(), "no failure is recorded when every deletion succeeds");

		check(run(L"a\n", L"{c4}") == L"{c1};{c4};{c7};", "a failed deletion does not stop the remaining deletions");
		check(
		    g_recorded_failures.size() == 1 && g_recorded_failures[0] == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
		    "a failed deletion is recorded as an HRESULT");
	}
}

//
// TestCleanupPhasesSkipRulesDeletedEarlier
//
// Checks that a rule with both a missing application and an unresolved owner, deleted by
// DeleteMissingAppRules, is not offered again by DeleteUnresolvedUserAccountRules, and that it is offered
// again when its deletion failed.
//
void
TestCleanupPhasesSkipRulesDeletedEarlier()
{
	auto fw_rules = MakeCleanupRules();
	fw_rules.resize(2);
	for (const auto failing_id : {static_cast<const wchar_t*>(nullptr), static_cast<const wchar_t*>(L"{c1}")})
	{
		auto rules = NormalizeRules(fw_rules);
		// {c1} offends both checks, {c2} only the owner check
		rules[0].local_application_exists = false;
		rules[1].local_application_exists = true;
		rules[0].successfully_resolved_user_name = false;
		rules[1].successfully_resolved_user_name = false;

		const auto app_attempted = RunDeleteRules(&DeleteMissingAppRules, rules, L"y\n", failing_id);
		const auto owner_attempted = RunDeleteRules(&DeleteUnresolvedUserAccountRules, rules, L"y\nn\n");
		if (!failing_id)
		{
			Check(
			    app_attempted == L"{c1};" && owner_attempted == L"{c2};",
			    "a rule deleted for its missing application is not offered again for its owner");
		}
		else
		{
			Check(
			    app_attempted == L"{c1};" && owner_attempted == L"{c1};",
			    "a rule whose deletion failed is offered again by the next phase");
		}
	}
}

//
// TestDuplicateDeletionWording
//
// Checks the header and prompt DeleteDuplicateRules prints: 'Y' and 'N' act on the duplicates of the
// rule prompted, 'A' on all duplicate rules, and the prompt asks about all duplicates of the rule.
//
void
TestDuplicateDeletionWording()
{
	const auto fw_rules = MakeDuplicateRules();
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	std::wistringstream input(L"n\nn\nn\n");
	std::string text;
	StoreCleanup cleanup;
	{
		CaptureStdout capture;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [](PCWSTR) -> DWORD
		    {
			    return ERROR_SUCCESS;
		    },
		    cleanup);
		text = capture.Finish();
	}

	const auto contains = [&text](std::string_view expected)
	{
		return text.find(expected) != std::string::npos;
	};
	Check(
	    contains("     Deleting duplicate rules - will prompt for input (y/n/s/a)\n"),
	    "duplicates: the header names the duplicate category");
	Check(
	    contains("     - indicate 'Y' to delete duplicates of the one rule prompted\n") &&
	        contains("     - indicate 'N' to not delete duplicates of the one rule prompted\n"),
	    "duplicates: 'Y' and 'N' act on the duplicates of the one rule prompted");
	Check(
	    contains("     - indicate 'A' to delete ALL duplicate rules from this store without further prompts\n"),
	    "duplicates: 'A' deletes all duplicate rules");
	Check(
	    contains("       Delete all duplicates of this rule (y/n/s/a)? ") && !contains("Delete this rule"),
	    "duplicates: the prompt asks about all duplicates of the rule");
}

wchar_t g_line_feed_name[] = L"Line\nBreak";
wchar_t g_backslash_n_name[] = L"Line\\nBreak";
wchar_t g_line_feed_id[] = L"{lf}";
wchar_t g_backslash_n_id[] = L"{bs}";

//
// TestDuplicateKeepPromptShowsRuleIds
//
// Checks that the keep-name prompt prints each choice with its rule ID, so two names that escape to the same
// console text (a real line feed and a literal backslash-n) can be told apart, and that the record keeps the
// unescaped names with their rule IDs.
//
void
TestDuplicateKeepPromptShowsRuleIds()
{
	std::vector<FW_RULE> fw_rules;
	for (const auto& [name, rule_id] :
	     {std::pair{g_backslash_n_name, g_backslash_n_id}, std::pair{g_line_feed_name, g_line_feed_id}})
	{
		auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fw_rule.wszName = name;
		fw_rule.wszRuleId = rule_id;
		fw_rules.push_back(fw_rule);
	}
	auto rules = NormalizeRules(fw_rules);
	const auto analysis = AnalyzeDuplicateRules(rules);
	std::wistringstream input(L"y\n1\n");
	std::string text;
	StoreCleanup cleanup;
	{
		CaptureStdout capture;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [](PCWSTR) -> DWORD
		    {
			    return ERROR_SUCCESS;
		    },
		    cleanup);
		text = capture.Finish();
	}

	// the choices are sorted, and a line feed sorts before a backslash
	Check(
	    text.find("       1. line\\nbreak [rule id: {lf}]\n") != std::string::npos &&
	        text.find("       2. line\\nbreak [rule id: {bs}]\n") != std::string::npos,
	    "keep choice: names that print the same are told apart by their rule IDs");
	Check(
	    cleanup.actions.size() == 1 && cleanup.actions[0].keepChoice &&
	        cleanup.actions[0].keepChoice->choices == std::vector<std::wstring>{L"line\nbreak", L"line\\nbreak"} &&
	        cleanup.actions[0].keepChoice->choiceRuleIds == std::vector<std::optional<std::wstring>>{L"{lf}", L"{bs}"},
	    "keep choice: the record keeps the unescaped names and the rule ID of each");
}

//
// TestSingleRuleDeletionWording
//
// Checks the header and prompt DeleteMissingAppRules and DeleteUnresolvedUserAccountRules print: 'Y'
// and 'N' act on the one rule prompted, 'A' on the phase's category, the prompt asks about this rule,
// and nothing mentions duplicates. Also checks the unresolved-SID phase's 's' message.
//
void
TestSingleRuleDeletionWording()
{
	const auto fw_rules = MakeCleanupRules();
	for (const auto& [deleteRules, setResults, heading, category, phase] :
	     {std::tuple{
	          &DeleteMissingAppRules,
	          &SetMissingAppResults,
	          "Deleting rules with an application exe referencing non-existing file",
	          "rules with an application exe referencing non-existing file",
	          "missing application: "},
	      std::tuple{
	          &DeleteUnresolvedUserAccountRules,
	          &SetUnresolvedOwnerResults,
	          "Deleting rules with unresolved SIDs or SIDs without local profiles",
	          "rules with unresolved SIDs or SIDs without local profiles",
	          "unresolved owner: "}})
	{
		auto rules = NormalizeRules(fw_rules);
		setResults(rules);
		std::wistringstream input(L"n\ns\n");
		std::string text;
		StoreCleanup cleanup;
		{
			CaptureStdout capture;
			deleteRules(
			    rules,
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
			text = capture.Finish();
		}

		const auto contains = [&text](std::string_view expected)
		{
			return text.find(expected) != std::string::npos;
		};
		const auto check = [&phase](bool condition, const char* description)
		{
			const auto full_description = std::string(phase) + description;
			Check(condition, full_description.c_str());
		};
		check(
		    contains(std::format("     {} - will prompt for input (y/n/s/a)\n", heading)),
		    "the header names the category on one line");
		check(
		    contains("     - indicate 'Y' to delete the one rule prompted\n") &&
		        contains("     - indicate 'N' to not delete the one rule prompted\n"),
		    "'Y' and 'N' act on the one rule prompted");
		check(
		    contains(
		        std::format(
		            "     - indicate 'A' to delete ALL {} from this store without further prompts\n",
		            category)),
		    "'A' deletes all rules of the category");
		check(
		    contains("       Delete this rule (y/n/s/a)? ") && !contains("Delete all duplicates"),
		    "the prompt asks about this rule");
		check(!contains("uplicate"), "nothing mentions duplicates");
	}
}

//
// TestUnresolvedOwnerSkipWording
//
// Checks the message DeleteUnresolvedUserAccountRules prints when the answer is 's'.
//
void
TestUnresolvedOwnerSkipWording()
{
	const auto fw_rules = MakeCleanupRules();
	auto rules = NormalizeRules(fw_rules);
	SetUnresolvedOwnerResults(rules);
	std::wistringstream input(L"s\n");
	std::string text;
	StoreCleanup cleanup;
	{
		CaptureStdout capture;
		DeleteUnresolvedUserAccountRules(
		    rules,
		    input,
		    [](PCWSTR) -> DWORD
		    {
			    return ERROR_SUCCESS;
		    },
		    cleanup);
		text = capture.Finish();
	}
	Check(
	    text.find("       - Skipping the remainder of the rules with unresolved SIDs in this store\n") !=
	        std::string::npos,
	    "unresolved owner: 's' prints the skip message with a space after the dash");
}

//
// DescribeCleanup
//
// Parameters:
//   cleanup [in] - the actions recorded by the deletion functions
//
// Returns:
//   One line per action: the decision, the approval source, then each rule's ID and outcome, e.g.
//   "yes prompt {c1}=deleted". "eoi" is EndOfInput, "none" NotPrompted, and "-" no source or no attempt.
//
std::wstring
DescribeCleanup(const StoreCleanup& cleanup)
{
	constexpr PCWSTR decisions[]{L"yes", L"no", L"skip", L"all", L"eoi", L"none"};
	constexpr PCWSTR sources[]{L"-", L"prompt", L"all"};
	constexpr PCWSTR outcomes[]{L"kept", L"deleted", L"failed", L"-"};
	std::wstring text;
	for (const auto& action : cleanup.actions)
	{
		text += decisions[static_cast<size_t>(action.decision)];
		text += L' ';
		text += sources[static_cast<size_t>(action.approvalSource)];
		for (const auto& record : action.rules)
		{
			text += std::format(
			    L" {}={}",
			    record.ruleId.value_or(L"(none)"),
			    outcomes[static_cast<size_t>(record.outcome)]);
		}
		text += L'\n';
	}
	return text;
}

//
// CountsAre
//
// Parameters:
//   counts [in] - the result of CountCleanup
//   the rest [in] - the expected counts, in the order CleanupCounts declares them
//
// Returns:
//   Whether every count matches, and the invariants candidate == attempted + declined + skipped and
//   attempted == succeeded + failed hold.
//
bool
CountsAre(
    const CleanupCounts& counts,
    size_t candidate,
    size_t attempted,
    size_t succeeded,
    size_t failed,
    size_t declined,
    size_t skipped)
{
	return counts.candidate == candidate && counts.attempted == attempted && counts.succeeded == succeeded &&
	       counts.failed == failed && counts.declined == declined && counts.skipped == skipped &&
	       counts.candidate == counts.attempted + counts.declined + counts.skipped &&
	       counts.attempted == counts.succeeded + counts.failed;
}

//
// TestCleanupActionsForSingleRules
//
// Checks the actions DeleteMissingAppRules and DeleteUnresolvedUserAccountRules record: one per rule
// offered or left unprompted, none for rules not checked, OK, or already deleted, with the decision,
// approval source, outcome, error, and reason of each answer, and the counts CountCleanup makes of them.
//
void
TestCleanupActionsForSingleRules()
{
	const auto fw_rules = MakeCleanupRules();
	for (const auto& [deleteRules, setResults, reasons, phase] :
	     {std::tuple{
	          &DeleteMissingAppRules,
	          &SetMissingAppResults,
	          std::array{
	              CleanupReason::MissingApplication,
	              CleanupReason::MissingApplication,
	              CleanupReason::MissingApplication},
	          "missing application: "},
	      std::tuple{
	          &DeleteUnresolvedUserAccountRules,
	          &SetUnresolvedOwnerResults,
	          std::array{
	              CleanupReason::UnresolvedUserOwner,
	              CleanupReason::MissingLocalProfile,
	              CleanupReason::UnresolvedUserOwner},
	          "unresolved owner: "}})
	{
		const auto run = [&](const wchar_t* answers, const wchar_t* failing_id = nullptr)
		{
			auto rules = NormalizeRules(fw_rules);
			setResults(rules);
			StoreCleanup cleanup;
			RunDeleteRules(deleteRules, rules, answers, failing_id, &cleanup);
			return cleanup;
		};
		const auto check = [&phase](bool condition, const char* description)
		{
			const auto text = std::string(phase) + description;
			Check(condition, text.c_str());
		};

		const auto yes_no = run(L"y\nn\ny\n");
		check(
		    DescribeCleanup(yes_no) == L"yes prompt {c1}=deleted\nno - {c4}=-\nyes prompt {c7}=deleted\n",
		    "'y' is approved by its prompt and deleted; 'n' is declined and not attempted");
		bool reasons_match = yes_no.actions.size() == reasons.size();
		bool single_rule_actions = true;
		for (size_t index = 0; reasons_match && index < reasons.size(); ++index)
		{
			const auto& action = yes_no.actions[index];
			reasons_match = action.reason == reasons[index];
			single_rule_actions = single_rule_actions && action.rules.size() == 1 && !action.keptRuleIndex &&
			                      !action.keepChoice && action.rules[0].error == S_OK;
		}
		check(reasons_match, "each action records why its rule was proposed");
		check(single_rule_actions, "each action holds one rule, with no kept rule, keep choice, or error");
		check(CountsAre(CountCleanup(yes_no), 3, 2, 2, 0, 1, 0), "the rule answered 'n' is counted as declined");

		const auto skip = run(L"y\ns\ny\n");
		check(
		    DescribeCleanup(skip) == L"yes prompt {c1}=deleted\nskip - {c4}=-\nnone - {c7}=-\n",
		    "after 's' the remaining rules are recorded as not prompted, not approved, and not attempted");
		check(CountsAre(CountCleanup(skip), 3, 1, 1, 0, 0, 2), "the rules after 's', and its own, are skipped");

		const auto all = run(L"n\na\n");
		check(
		    DescribeCleanup(all) == L"no - {c1}=-\nall prompt {c4}=deleted\nnone all {c7}=deleted\n",
		    "'a' is approved by its prompt; the rules after it are approved by that 'a' without a prompt");
		check(CountsAre(CountCleanup(all), 3, 2, 2, 0, 1, 0), "the rules deleted after 'a' are attempted");

		check(
		    DescribeCleanup(run(L"Y\nx\nN\nS\n")) == L"yes prompt {c1}=deleted\nno - {c4}=-\nskip - {c7}=-\n",
		    "case-insensitive answers record the same decisions; an invalid answer records nothing");

		const auto end_of_input = run(L"y\n");
		check(
		    DescribeCleanup(end_of_input) == L"yes prompt {c1}=deleted\neoi - {c4}=-\nnone - {c7}=-\n",
		    "the end of the input is recorded at the prompt it ended, and the rest are not prompted");
		check(CountsAre(CountCleanup(end_of_input), 3, 1, 1, 0, 0, 2), "rules left at the end of input are skipped");
		check(
		    DescribeCleanup(run(L"")) == L"eoi - {c1}=-\nnone - {c4}=-\nnone - {c7}=-\n",
		    "with no input at all, every rule is still recorded");

		const auto failed = run(L"a\n", L"{c4}");
		check(
		    DescribeCleanup(failed) == L"all prompt {c1}=deleted\nnone all {c4}=failed\nnone all {c7}=deleted\n",
		    "a failed deletion is recorded as failed");
		check(
		    failed.actions.size() == 3 && failed.actions[1].rules[0].error == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) &&
		        failed.actions[0].rules[0].error == S_OK && failed.actions[2].rules[0].error == S_OK,
		    "a failed deletion records the HRESULT of the delete function's error; the others record none");
		check(CountsAre(CountCleanup(failed), 3, 3, 2, 1, 0, 0), "a failed deletion is attempted and failed");
	}
}

//
// TestCleanupPromptEndOfInput
//
// Checks that the stream overload of PromptForDeletion reports the end of the input as EndOfInput, not
// as an answer, including after an invalid answer.
//
void
TestCleanupPromptEndOfInput()
{
	std::wistringstream empty(L"");
	std::wistringstream invalid(L"x\n");
	std::wistringstream yes(L"y\n");
	PromptResponse responses[3]{};
	{
		SuppressStdout quiet;
		responses[0] = PromptForDeletion(RuleDeletionPrompt, empty);
		responses[1] = PromptForDeletion(RuleDeletionPrompt, invalid);
		responses[2] = PromptForDeletion(RuleDeletionPrompt, yes);
	}
	Check(responses[0] == PromptResponse::EndOfInput, "no input returns EndOfInput");
	Check(responses[1] == PromptResponse::EndOfInput, "input ending after an invalid answer returns EndOfInput");
	Check(responses[2] == PromptResponse::Yes, "an answer is still returned");
}

//
// ReadToEndOfInput
//
// Reads a line from a stream that holds no input, leaving it at its end with eofbit and failbit set.
//
// Parameters:
//   input [in, out] - the stream to read; must hold no input
//
void
ReadToEndOfInput(std::wistringstream& input)
{
	std::wstring line;
	std::getline(input, line);
}

//
// TestAskAgainAtEndOfInput
//
// Checks that a prompt asks again at the end of the input only at the console, where the stream is cleared
// so a later answer can be read, and that a scripted stream is never treated as the console.
//
void
TestAskAgainAtEndOfInput()
{
	std::wistringstream console(L"");
	ReadToEndOfInput(console);
	bool consoleAsksAgain{};
	{
		SuppressStdout quiet;
		consoleAsksAgain = AskAgainAtEndOfInput(console, true);
	}
	Check(consoleAsksAgain, "the end of the input at the console asks again");
	Check(console.good(), "asking again at the console clears the stream");
	console.str(L"y\n");
	std::wstring answer;
	Check(static_cast<bool>(std::getline(console, answer)) && answer == L"y", "a later answer at the console is read");

	std::wistringstream redirected(L"");
	ReadToEndOfInput(redirected);
	Check(!AskAgainAtEndOfInput(redirected, false), "the end of redirected input does not ask again");
	Check(redirected.eof() && redirected.fail(), "redirected input is left ended and failed");

	std::wistringstream bad(L"");
	ReadToEndOfInput(bad);
	bad.setstate(std::ios_base::badbit);
	Check(!AskAgainAtEndOfInput(bad, true), "a bad stream does not ask again, even at the console");
	Check(bad.bad(), "a bad stream is left bad");

	std::wistringstream unread(L"y\n");
	Check(!AskAgainAtEndOfInput(unread, true), "a stream not at its end does not ask again");

	Check(!InputIsConsole(console), "a scripted stream is not the console");
}

//
// RunDuplicateCleanup
//
// Runs DeleteDuplicateRules with scripted answers and a fake delete function, recording its actions.
//
// Parameters:
//   fw_rules     [in] - MakeDuplicateRules or MakeRulesWithDeletedDuplicates
//   mark_deleted [in] - whether to apply MarkRulesDeleted before the analysis
//   answers      [in] - the user's input, one answer per line
//   failing_id   [in] - a rule ID the fake fails to delete with ERROR_ACCESS_DENIED, or nullptr
//
// Returns:
//   The actions recorded.
//
StoreCleanup
RunDuplicateCleanup(
    const std::vector<FW_RULE>& fw_rules,
    bool mark_deleted,
    const wchar_t* answers,
    const wchar_t* failing_id = nullptr)
{
	auto rules = NormalizeRules(fw_rules);
	if (mark_deleted)
	{
		MarkRulesDeleted(rules);
	}
	const auto analysis = AnalyzeDuplicateRules(rules);
	std::wistringstream input(answers);
	StoreCleanup cleanup;
	g_recorded_failures.clear();
	{
		SuppressStdout quiet;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&failing_id](PCWSTR rule_id) -> DWORD
		    {
			    return failing_id && std::wstring_view(rule_id) == failing_id ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
		    },
		    cleanup);
	}
	return cleanup;
}

//
// TestCleanupActionsForDuplicates
//
// Checks the actions DeleteDuplicateRules records, one per set in set order ({d5};{d6}, then {d3};{d4}
// whose names differ, then {d1};{d2}): the decision, approval source, and each rule's outcome; the kept
// rule's position; the keep choice, answered or ended by the input; a failed deletion; and that rules
// already deleted are not recorded.
//
void
TestCleanupActionsForDuplicates()
{
	const auto fw_rules = MakeDuplicateRules();

	const auto yes_no = RunDuplicateCleanup(fw_rules, false, L"y\nn\ny\n");
	Check(
	    DescribeCleanup(yes_no) ==
	        L"yes prompt {d5}=kept {d6}=deleted\nno - {d3}=- {d4}=-\nyes prompt {d1}=kept {d2}=deleted\n",
	    "duplicates: each set is one action; the kept rule is recorded as kept");
	Check(
	    yes_no.actions.size() == 3 && yes_no.actions[0].keptRuleIndex == size_t{0} &&
	        !yes_no.actions[1].keptRuleIndex && yes_no.actions[2].keptRuleIndex == size_t{0} &&
	        !yes_no.actions[0].keepChoice && !yes_no.actions[1].keepChoice && !yes_no.actions[2].keepChoice &&
	        yes_no.actions[0].reason == CleanupReason::Duplicate,
	    "duplicates: a declined set has no kept rule, and no keep choice is recorded when the names match");
	Check(
	    CountsAre(CountCleanup(yes_no), 3, 2, 2, 0, 1, 0),
	    "duplicates: every rule of a set but the one kept is counted");

	const auto chosen = RunDuplicateCleanup(fw_rules, false, L"a\n2\n");
	Check(
	    DescribeCleanup(chosen) == L"all prompt {d5}=kept {d6}=deleted\nnone all {d3}=deleted {d4}=kept\n"
	                               L"none all {d1}=kept {d2}=deleted\n",
	    "duplicates: the sets after 'a' are approved by it, and the rule chosen is kept");
	if (chosen.actions.size() == 3 && chosen.actions[1].keepChoice)
	{
		const auto& keepChoice = *chosen.actions[1].keepChoice;
		Check(
		    keepChoice.choices == std::vector<std::wstring>{L"another", L"beta-long-name"} && keepChoice.answer == 2u &&
		        chosen.actions[1].keptRuleIndex == size_t{1},
		    "duplicates: the keep choice records the names offered and the number entered");
		Check(
		    keepChoice.choiceRuleIds ==
		        std::vector<std::optional<std::wstring>>{g_duplicate_rule_ids[2], g_duplicate_rule_ids[3]},
		    "duplicates: the keep choice records the rule ID each choice keeps, in the order of the choices");
	}
	else
	{
		Check(false, "duplicates: a set whose names differ records its keep choice");
	}

	const auto keep_ended = RunDuplicateCleanup(fw_rules, false, L"n\ny\n");
	Check(
	    DescribeCleanup(keep_ended) == L"no - {d5}=- {d6}=-\nyes prompt {d3}=- {d4}=-\neoi - {d1}=- {d2}=-\n",
	    "duplicates: when the input ends at the keep choice no rule of the set is attempted or kept");
	Check(
	    keep_ended.actions.size() == 3 && keep_ended.actions[1].keepChoice &&
	        keep_ended.actions[1].keepChoice->choices.size() == 2 && !keep_ended.actions[1].keepChoice->answer &&
	        !keep_ended.actions[1].keptRuleIndex,
	    "duplicates: a keep choice the input ended records no answer and no kept rule");
	Check(
	    CountsAre(CountCleanup(keep_ended), 3, 0, 0, 0, 1, 2),
	    "duplicates: a set left at the keep choice is counted as skipped, not declined");

	Check(
	    DescribeCleanup(RunDuplicateCleanup(fw_rules, false, L"y\ns\n")) ==
	        L"yes prompt {d5}=kept {d6}=deleted\nskip - {d3}=- {d4}=-\nnone - {d1}=- {d2}=-\n",
	    "duplicates: after 's' the remaining sets are recorded as not prompted");
	Check(
	    DescribeCleanup(RunDuplicateCleanup(fw_rules, false, L"y\n")) ==
	        L"yes prompt {d5}=kept {d6}=deleted\neoi - {d3}=- {d4}=-\nnone - {d1}=- {d2}=-\n",
	    "duplicates: the end of the input is recorded at the prompt it ended");

	const auto failed = RunDuplicateCleanup(fw_rules, false, L"a\n1\n", L"{d4}");
	Check(
	    DescribeCleanup(failed) == L"all prompt {d5}=kept {d6}=deleted\nnone all {d3}=kept {d4}=failed\n"
	                               L"none all {d1}=kept {d2}=deleted\n",
	    "duplicates: a failed deletion is recorded as failed");
	Check(
	    failed.actions.size() == 3 && failed.actions[1].rules[1].error == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) &&
	        failed.actions[1].rules[0].error == S_OK,
	    "duplicates: a failed deletion records the HRESULT of the delete function's error");
	Check(CountsAre(CountCleanup(failed), 3, 3, 2, 1, 0, 0), "duplicates: a failed deletion is attempted and failed");

	const auto with_three = RunDuplicateCleanup(MakeRulesWithDeletedDuplicates(), false, L"a\n1\n", L"{d2}");
	const auto three_rule_set = std::ranges::find_if(
	    with_three.actions,
	    [](const CleanupAction& action)
	    {
		    return action.rules.size() == 3;
	    });
	Check(
	    three_rule_set != with_three.actions.end() &&
	        DescribeCleanup({{*three_rule_set}}) == L"none all {d0}=kept {d1}=deleted {d2}=failed\n",
	    "duplicates: a set partly deleted records each rule's own outcome");
	Check(
	    CountsAre(CountCleanup(with_three), 4, 4, 3, 1, 0, 0),
	    "duplicates: a set of three proposes two rules, one deleted and one failed");

	const auto after_earlier_phase = RunDuplicateCleanup(MakeRulesWithDeletedDuplicates(), true, L"a\n1\n");
	Check(
	    DescribeCleanup(after_earlier_phase) == L"all prompt {d3}=kept {d4}=deleted\nnone all {d1}=kept {d2}=deleted\n",
	    "duplicates: rules already deleted, and a set left with one live rule, are not recorded");
}

//
// TestCountCleanup
//
// Checks CountCleanup on hand-built actions: declined only for 'n', skipped for every other decision
// that attempted nothing, attempts counted from the outcomes, and every rule of a duplicate set but one.
//
void
TestCountCleanup()
{
	Check(CountsAre(CountCleanup({}), 0, 0, 0, 0, 0, 0), "no actions count nothing");

	const auto single = [](CleanupDecision decision, DeletionOutcome outcome = DeletionOutcome::NotAttempted)
	{
		CleanupAction action{.reason = CleanupReason::MissingApplication, .decision = decision};
		action.rules.push_back({.outcome = outcome});
		return action;
	};
	const auto duplicates = [](CleanupDecision decision, std::initializer_list<DeletionOutcome> outcomes)
	{
		CleanupAction action{.reason = CleanupReason::Duplicate, .decision = decision};
		for (const auto outcome : outcomes)
		{
			action.rules.push_back({.outcome = outcome});
		}
		return action;
	};
	constexpr auto none = DeletionOutcome::NotAttempted;

	Check(
	    CountsAre(CountCleanup({{single(CleanupDecision::No)}}), 1, 0, 0, 0, 1, 0),
	    "a rule answered 'n' is declined");
	bool skipped = true;
	for (const auto decision :
	     {CleanupDecision::SkipRemaining,
	      CleanupDecision::EndOfInput,
	      CleanupDecision::NotPrompted,
	      CleanupDecision::Yes,
	      CleanupDecision::DeleteAll})
	{
		skipped = skipped && CountsAre(CountCleanup({{single(decision)}}), 1, 0, 0, 0, 0, 1);
	}
	Check(skipped, "a rule not attempted for any reason but 'n' is skipped");
	Check(
	    CountsAre(CountCleanup({{duplicates(CleanupDecision::No, {none, none, none})}}), 2, 0, 0, 0, 2, 0),
	    "a declined set of three declines the two rules it proposed");
	Check(
	    CountsAre(CountCleanup({{duplicates(CleanupDecision::Yes, {none, none, none})}}), 2, 0, 0, 0, 0, 2),
	    "a set left at its keep choice skips the two rules it proposed");
	Check(
	    CountsAre(CountCleanup({{duplicates(CleanupDecision::Yes, {})}}), 0, 0, 0, 0, 0, 0),
	    "a set with no rules proposes nothing");

	StoreCleanup mixed;
	mixed.actions.push_back(single(CleanupDecision::Yes, DeletionOutcome::Succeeded));
	mixed.actions.push_back(single(CleanupDecision::NotPrompted, DeletionOutcome::Failed));
	mixed.actions.push_back(single(CleanupDecision::No));
	mixed.actions.push_back(single(CleanupDecision::SkipRemaining));
	mixed.actions.push_back(duplicates(
	    CleanupDecision::DeleteAll,
	    {DeletionOutcome::Kept, DeletionOutcome::Succeeded, DeletionOutcome::Failed}));
	mixed.actions.push_back(duplicates(CleanupDecision::No, {none, none}));
	Check(
	    CountsAre(CountCleanup(mixed), 7, 4, 2, 2, 2, 1),
	    "counts add up across actions, with declined and skipped kept apart");

	CleanupAction missingPkg{.reason = CleanupReason::MissingPackageFamilyName, .decision = CleanupDecision::Yes};
	missingPkg.rules.push_back({.outcome = DeletionOutcome::Succeeded});
	mixed.actions.push_back(std::move(missingPkg));
	mixed.packageNotConfirmed = PackageNotConfirmed{
	    .ruleCount = 4,
	    .coverage = AppContainerCoverage::Complete,
	    .coverageError = S_OK,
	    .ruleIds = {L"{nc1}", std::nullopt}};
	mixed.remainingDuplicates = RemainingDuplicateCounts{.setCount = 1, .ruleCount = 2};
	Check(
	    CountsAre(CountCleanup(mixed), 8, 5, 3, 2, 2, 1),
	    "MissingPackageFamilyName counts as a single-rule action, and packageNotConfirmed/remainingDuplicates do not "
	    "change CountCleanup");
}

//
// TestUserOwnerAnalysisSkipsDeletedRules
//
// Checks that AnalyzeUserOwnerRules neither counts nor flags rules already deleted by an earlier
// -clean-rules phase, whether their owner is unresolved or resolved without a local profile.
//
void
TestUserOwnerAnalysisSkipsDeletedRules()
{
	const auto fw_rules = MakeCleanupRules();
	auto rules = NormalizeRules(fw_rules);
	for (auto& rule : rules)
	{
		rule.successfully_resolved_user_name = false;
	}
	// {c4} resolved without a local profile, {c3} resolved with no profile check result yet
	rules[2].successfully_resolved_user_name = true;
	rules[3].successfully_resolved_user_name = true;
	rules[2].is_rule_deleted = true;
	rules[4].is_rule_deleted = true;

	const auto analysis = AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Completed});
	Check(analysis.localUserOwnerRuleCount == 5, "deleted rules are not counted as rules with an owner");
	Check(
	    analysis.unresolvedSidRules.size() == 4 && std::ranges::none_of(
	                                                   analysis.unresolvedSidRules,
	                                                   [](const auto& finding)
	                                                   {
		                                                   return std::wstring_view(finding.ruleId) == L"{c5}";
	                                                   }),
	    "a deleted rule with an unresolved owner is not reported");
	Check(!rules[4].unresolve_user_sid, "a deleted rule with an unresolved owner is not flagged");
	Check(
	    analysis.missingLocalProfileRules.size() == 1 && !rules[2].successfully_resolved_user_name_with_local_profile &&
	        rules[3].successfully_resolved_user_name_with_local_profile == false,
	    "a deleted rule without a local profile is neither reported nor flagged");
}

//
// TestCleanupConsoleTextAfterSkip
//
// Checks that recording the rules left after 's' or the end of input prints nothing: each deletion
// function's output ends with its skip message, and matches the output of a store where no rules were
// left. The missing-application output is also compared with the text printed before the actions were
// recorded.
//
void
TestCleanupConsoleTextAfterSkip()
{
	const auto capture_run = [](const auto& run)
	{
		CaptureStdout capture;
		run();
		return capture.Finish();
	};
	const auto ignore_deletions = [](PCWSTR) -> DWORD
	{
		return ERROR_SUCCESS;
	};

	const auto fw_rules = MakeCleanupRules();
	for (const auto& [deleteRules, setResults, uncheck, skipMessage, phase] :
	     {std::tuple{
	          &DeleteMissingAppRules,
	          &SetMissingAppResults,
	          +[](NormalizedFirewallRule& rule)
	          {
		          rule.local_application_exists.reset();
	          },
	          "       - Skipping the remainder of the rules with an application exe referencing non-existing file "
	          "in this store\n",
	          "missing application: "},
	      std::tuple{
	          &DeleteUnresolvedUserAccountRules,
	          &SetUnresolvedOwnerResults,
	          +[](NormalizedFirewallRule& rule)
	          {
		          rule.successfully_resolved_user_name.reset();
	          },
	          "       - Skipping the remainder of the rules with unresolved SIDs in this store\n",
	          "unresolved owner: "}})
	{
		for (const auto answers : {L"y\ns\n", L"y\n"})
		{
			const auto output = [&](bool last_rule_offered)
			{
				auto rules = NormalizeRules(fw_rules);
				setResults(rules);
				if (!last_rule_offered)
				{
					uncheck(rules[6]);
				}
				std::wistringstream input(answers);
				StoreCleanup cleanup;
				return capture_run(
				    [&]
				    {
					    deleteRules(rules, input, ignore_deletions, cleanup);
				    });
			};
			const auto text = output(true);
			const auto description = std::string(phase) + (answers[2] == L's' ? "'s'" : "the end of input") +
			                         " prints its skip message last, and nothing for the rules left";
			Check(text.ends_with(skipMessage) && text == output(false), description.c_str());
		}
	}

	auto rules = NormalizeRules(fw_rules);
	SetMissingAppResults(rules);
	std::wistringstream input(L"y\ns\n");
	StoreCleanup cleanup;
	const auto text = capture_run(
	    [&]
	    {
		    DeleteMissingAppRules(rules, input, ignore_deletions, cleanup);
	    });
	Check(
	    text == "     Deleting rules with an application exe referencing non-existing file - will prompt for input "
	            "(y/n/s/a)\n"
	            "     - indicate 'Y' to delete the one rule prompted\n"
	            "     - indicate 'N' to not delete the one rule prompted\n"
	            "     - indicate 'S' to SKIP deleting any more rules from this store\n"
	            "     - indicate 'A' to delete ALL rules with an application exe referencing non-existing file from "
	            "this store without further prompts\n"
	            "\n"
	            "     Application-exe:  'C:\\FwDiagnoseTest-missing\\app.exe'  [(no Rule Name) RuleId:  {c1}]\n"
	            "              Delete this rule (y/n/s/a)?        - Successfully deleted the firewall rule\n"
	            "\n"
	            "     Application-exe:  'C:\\FwDiagnoseTest-missing\\app.exe'  [(no Rule Name) RuleId:  {c4}]\n"
	            "              Delete this rule (y/n/s/a)?        - Skipping the remainder of the rules with an "
	            "application exe referencing non-existing file in this store\n",
	    "missing application: the output of an 's' run is the text printed before actions were recorded");

	for (const auto answers : {L"y\ns\n", L"y\n"})
	{
		const auto fw_duplicates = MakeDuplicateRules();
		auto duplicate_rules = NormalizeRules(fw_duplicates);
		const auto analysis = AnalyzeDuplicateRules(duplicate_rules);
		std::wistringstream duplicate_input(answers);
		StoreCleanup duplicate_cleanup;
		const auto duplicate_text = capture_run(
		    [&]
		    {
			    DeleteDuplicateRules(analysis, duplicate_input, ignore_deletions, duplicate_cleanup);
		    });
		const auto end_of_input = answers[2] != L's' ? "\n       - No more input\n" : "";
		Check(
		    duplicate_text.ends_with(
		        std::format(
		            "              Delete all duplicates of this rule (y/n/s/a)? {}"
		            "       - Skipping the remainder of the duplicate rules in this store\n",
		            end_of_input)) &&
		        duplicate_text.find("zz") == std::string::npos,
		    "duplicates: 's' or the end of input prints its skip message last, and nothing for the sets left");
	}
}

//
// TestCleanupRecordsSurviveReorderedRules
//
// Checks that the actions recorded by DeleteMissingAppRules and DeleteUnresolvedUserAccountRules still
// name the rules prompted after the store's rules are reordered, as AnalyzeDuplicateRules does in place
// between those phases and the JSON report.
//
void
TestCleanupRecordsSurviveReorderedRules()
{
	auto fw_rules = MakeCleanupRules();
	fw_rules[0].wszName = g_another_name;
	for (const auto& [deleteRules, setResults, phase] :
	     {std::tuple{&DeleteMissingAppRules, &SetMissingAppResults, "missing application: "},
	      std::tuple{&DeleteUnresolvedUserAccountRules, &SetUnresolvedOwnerResults, "unresolved owner: "}})
	{
		auto rules = NormalizeRules(fw_rules);
		setResults(rules);
		StoreCleanup cleanup;
		RunDeleteRules(deleteRules, rules, L"y\nn\ny\n", nullptr, &cleanup);

		std::ranges::reverse(rules);
		const auto analysis = AnalyzeDuplicateRules(rules);

		const auto check = [&phase](bool condition, const char* description)
		{
			const auto text = std::string(phase) + description;
			Check(condition, text.c_str());
		};
		check(
		    analysis.duplicateSets.size() == 1 && std::wstring_view(rules[0].fw_rule->wszRuleId) != L"{c1}",
		    "the duplicate analysis reordered the rules");
		check(
		    DescribeCleanup(cleanup) == L"yes prompt {c1}=deleted\nno - {c4}=-\nyes prompt {c7}=deleted\n",
		    "after the rules are reordered, each record still names the rule it was recorded for");
		if (cleanup.actions.size() == 3)
		{
			const auto& first = cleanup.actions[0].rules[0];
			const auto& second = cleanup.actions[1].rules[0];
			check(
			    first.name == L"Another" && !second.name.has_value(),
			    "the record keeps the rule's name, or no name when the rule has none");
			check(
			    first.application == g_missing_application && first.localUserOwnerSid == g_unmapped_sid,
			    "the record keeps the rule's application and owner SID");
		}
	}
}

// a family name longer than the 64 characters an app-container name can have
wchar_t g_long_package_family_name[] =
    L"Contoso.ThisPackageFamilyNameIsLongerThanAnAppContainerNameCanBe_8wekyb3d8bbwe";
wchar_t g_package_identity_rule_ids[2][20]{L"{IDENTITY-RULE-0}", L"{IDENTITY-RULE-1}"};
wchar_t g_unchecked_application[] = L"C:\\FwDiagnoseTest-unchecked\\app.exe";
wchar_t g_unchecked_rule_name[] = L"Unchecked rule";

//
// ExpectedPackageId
//
// Derives the app-container SID string for a package family name with the Windows API, for comparison with
// the package ID a rule derives.
//
// Parameters:
//   family_name [in]  - the package family name
//   error       [out] - S_OK, or the failure deriving or converting the SID
//
// Returns:
//   The SID string; empty when error is a failure.
//
std::wstring
ExpectedPackageId(PCWSTR family_name, HRESULT& error)
{
	wil::unique_sid sid;
	error = DeriveAppContainerSidFromAppContainerName(family_name, sid.addressof());
	if (FAILED(error))
	{
		return {};
	}
	wil::unique_hlocal_string text;
	if (!ConvertSidToStringSidW(sid.get(), text.addressof()))
	{
		error = HRESULT_FROM_WIN32(GetLastError());
		return {};
	}
	return text.get();
}

bool
SamePackageIdentity(const std::optional<RulePackageIdentity>& left, const std::optional<RulePackageIdentity>& right)
{
	if (!left.has_value() || !right.has_value())
	{
		return left.has_value() == right.has_value();
	}
	return left->packageId == right->packageId && left->packageIdSource == right->packageIdSource &&
	       left->packageFamilyName == right->packageFamilyName && left->packageIdFailure == right->packageIdFailure &&
	       left->packageIdFailedStep == right->packageIdFailedStep;
}

void
TestRulePackageIdentity()
{
	HRESULT expected_error{};
	const auto expected_id = ExpectedPackageId(g_package_family_name, expected_error);
	Check(SUCCEEDED(expected_error) && expected_id.starts_with(L"S-1-15-2-"), "the test derives an app-container SID");

	// MakeRule sets only a package family name
	const auto family_only = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	const NormalizedFirewallRule derived{&family_only, FW_BINARY_VERSION_33};
	Check(
	    derived.package_identity.has_value() && derived.package_identity->packageId == expected_id &&
	        derived.package_identity->packageIdSource == PackageIdSource::DerivedFromFamilyName &&
	        derived.package_identity->packageFamilyName == g_package_family_name &&
	        derived.package_identity->packageIdFailure == S_OK,
	    "a rule with only a package family name derives its package ID from it");
	Check(
	    SamePackageIdentity(
	        NormalizedFirewallRule{&family_only, FW_BINARY_VERSION_33}.package_identity,
	        derived.package_identity),
	    "the derived package ID is the same every time");

	auto empty_id = family_only;
	empty_id.wszPackageId = g_empty_string;
	Check(
	    SamePackageIdentity(
	        NormalizedFirewallRule{&empty_id, FW_BINARY_VERSION_33}.package_identity,
	        derived.package_identity),
	    "an empty package ID is derived from the family name");

	auto both = family_only;
	both.wszPackageId = g_package_id;
	const NormalizedFirewallRule from_rule{&both, FW_BINARY_VERSION_33};
	Check(
	    from_rule.package_identity.has_value() && from_rule.package_identity->packageId == g_package_id &&
	        from_rule.package_identity->packageIdSource == PackageIdSource::Rule &&
	        from_rule.package_identity->packageFamilyName == g_package_family_name &&
	        from_rule.package_identity->packageIdFailure == S_OK,
	    "a rule's own package ID is used rather than derived");

	auto id_only = both;
	id_only.wszPackageFamilyName = nullptr;
	const NormalizedFirewallRule without_family{&id_only, FW_BINARY_VERSION_33};
	Check(
	    without_family.package_identity.has_value() && without_family.package_identity->packageId == g_package_id &&
	        without_family.package_identity->packageIdSource == PackageIdSource::Rule &&
	        !without_family.package_identity->packageFamilyName.has_value(),
	    "a rule with only a package ID has no package family name");

	auto invalid = family_only;
	invalid.wszPackageFamilyName = g_long_package_family_name;
	ExpectedPackageId(g_long_package_family_name, expected_error);
	Check(FAILED(expected_error), "an app-container SID cannot be derived from a name longer than 64 characters");
	const NormalizedFirewallRule not_derived{&invalid, FW_BINARY_VERSION_33};
	Check(
	    not_derived.package_identity.has_value() && !not_derived.package_identity->packageId.has_value() &&
	        not_derived.package_identity->packageIdSource == PackageIdSource::DerivedFromFamilyName &&
	        not_derived.package_identity->packageFamilyName == g_long_package_family_name &&
	        not_derived.package_identity->packageIdFailure == expected_error &&
	        not_derived.package_identity->packageIdFailedStep == AppContainerSidStep::DeriveAppContainerSid,
	    "a package ID that cannot be derived is absent and keeps the failure");

	auto no_package = family_only;
	no_package.wszPackageFamilyName = nullptr;
	Check(
	    !NormalizedFirewallRule{&no_package, FW_BINARY_VERSION_33}.package_identity.has_value(),
	    "a rule without a package has no package identity");
	Check(
	    !NormalizedFirewallRule{&family_only, FW_BINARY_VERSION_31}.package_identity.has_value(),
	    "a package family name the requested schema version cannot carry is ignored");
}

//
// TestFindingsKeepPackageIdentity
//
// The findings and deletion records copy the rule's package identity, so each still describes its own rule
// after the store's rules are reordered.
//
void
TestFindingsKeepPackageIdentity()
{
	std::vector<FW_RULE> fw_rules(2, MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP));
	for (size_t index = 0; index < fw_rules.size(); ++index)
	{
		fw_rules[index].wszRuleId = g_package_identity_rule_ids[index];
		fw_rules[index].wszLocalApplication = g_missing_application;
	}
	// fw_rules[0] has a missing package family name, so its package ID is derived, and an owner that is not a
	// SID string; fw_rules[1] has a missing package ID and an owner without a local profile
	fw_rules[0].wszPackageFamilyName = g_missing_package_family_name;
	fw_rules[0].wszLocalUserOwner = g_invalid_sid;
	fw_rules[1].wszPackageId = g_missing_package_id;
	fw_rules[1].wszPackageFamilyName = nullptr;
	auto rules = NormalizeRules(fw_rules);
	// set after normalization so the test does not depend on an account lookup
	fw_rules[1].wszLocalUserOwner = g_no_profile_sid;
	rules[1].successfully_resolved_user_name = true;
	rules[1].local_user_domain_name = L"CONTOSO";
	rules[1].local_user_owner_name = L"alice";
	const auto identity0 = rules[0].package_identity;
	const auto identity1 = rules[1].package_identity;
	Check(
	    identity0.has_value() && identity0->packageIdSource == PackageIdSource::DerivedFromFamilyName &&
	        identity1.has_value() && identity1->packageIdSource == PackageIdSource::Rule,
	    "the rules have different package identities");

	size_t lookupCount = 0;
	const auto applications = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	const auto packages = AnalyzePackageRules(rules, S_OK, InstalledPackageLookups(lookupCount), {});
	const auto owners = AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Completed});
	const auto record0 = GetRuleDeletionRecord(rules[0]);
	const auto record1 = GetRuleDeletionRecord(rules[1]);
	std::ranges::reverse(rules);

	if (!RunningUnderWow64OnArm64())
	{
		Check(
		    applications.missingApplicationRules.size() == 2 &&
		        SamePackageIdentity(applications.missingApplicationRules[0].packageIdentity, identity0) &&
		        SamePackageIdentity(applications.missingApplicationRules[1].packageIdentity, identity1),
		    "the application findings keep their rules' package identities");
	}
	Check(
	    packages.missingPackageRules.size() == 2 &&
	        packages.missingPackageRules[0].reference == PackageReference::PackageFamilyName &&
	        SamePackageIdentity(packages.missingPackageRules[0].packageIdentity, identity0) &&
	        packages.missingPackageRules[1].reference == PackageReference::PackageId &&
	        SamePackageIdentity(packages.missingPackageRules[1].packageIdentity, identity1),
	    "the package findings keep their rules' package identities");
	Check(
	    owners.unresolvedSidRules.size() == 1 &&
	        SamePackageIdentity(owners.unresolvedSidRules[0].packageIdentity, identity0) &&
	        owners.missingLocalProfileRules.size() == 1 &&
	        SamePackageIdentity(owners.missingLocalProfileRules[0].packageIdentity, identity1),
	    "the SID-owner findings keep their rules' package identities");
	Check(
	    SamePackageIdentity(record0.packageIdentity, identity0) &&
	        SamePackageIdentity(record1.packageIdentity, identity1),
	    "the deletion records keep their rules' package identities");
}

//
// TestApplicationAnalysisWithUncheckedApplication
//
// ExpandEnvironmentStringsW cannot be made to fail here, so the rule's fields are set the way
// CheckIfLocalApplicationExists sets them when the expansion fails: the file is not checked.
//
void
TestApplicationAnalysisWithUncheckedApplication()
{
	auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fw_rule.wszLocalApplication = g_unchecked_application;
	fw_rule.wszName = g_unchecked_rule_name;
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	rules[0].local_application_exists.reset();
	rules[0].local_application_lookup_error = S_OK;
	rules[0].local_application_expand_error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
	rules[0].local_application_failure_string = "ExpandEnvironmentStringsW failed (0x80070008)";

	const auto analysis = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	Check(analysis.applicationRuleCount == 1, "an unchecked application rule is still an application rule");
	Check(analysis.missingApplicationRules.empty(), "an unchecked application is not counted as missing");
	if (analysis.uncheckedApplicationRules.size() == 1)
	{
		const auto& unchecked = analysis.uncheckedApplicationRules[0];
		Check(
		    unchecked.reason == ApplicationFindingReason::EnvironmentExpansionFailed &&
		        unchecked.error == HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY),
		    "an unchecked application keeps the expansion failure, not the lookup result");
	}
	else
	{
		Check(false, "the rule whose path could not be expanded is unchecked");
	}

	const std::wstring counts = std::wstring{ApplicationSummaryHeader} +
	                            L"   - count of rules with an application exe: 1\n" +
	                            L"   - count of rules with an application exe referencing non-existing file: 0\n";
	const std::wstring unchecked =
	    L"   - count of rules with an application exe that could not be checked: 1\n"
	    L"     Application-exe:  'C:\\FwDiagnoseTest-unchecked\\app.exe'  (ExpandEnvironmentStringsW failed "
	    L"(0x80070008)) [Rule Name:  unchecked rule]\n";
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Summary) == counts + unchecked,
	    "the summary prints the unchecked rules even when nothing is missing");
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Verbose) == counts + PerUserCountLine + L"0\n" + unchecked,
	    "verbose output prints the unchecked rules");
}

//
// TestFileLookupFailureKind
//
// Item 14.3: only the errors that say the file or its path is not there are an expected absence; every other
// FindFirstFileExW error, including an unreachable network path, means the file was not checked.
//
void
TestFileLookupFailureKind()
{
	for (const DWORD absent : {ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_INVALID_NAME})
	{
		Check(
		    GetFileLookupFailureKind(HRESULT_FROM_WIN32(absent)) == LookupFailureKind::ExpectedAbsence,
		    std::format("Win32 error {} from FindFirstFileExW is an expected absence", absent).c_str());
	}
	for (const HRESULT operational :
	     {HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
	      HRESULT_FROM_WIN32(ERROR_BAD_NETPATH),
	      HRESULT_FROM_WIN32(ERROR_NETNAME_DELETED),
	      HRESULT_FROM_WIN32(ERROR_BAD_NET_NAME),
	      HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION),
	      E_OUTOFMEMORY,
	      S_OK})
	{
		Check(
		    GetFileLookupFailureKind(operational) == LookupFailureKind::OperationalError,
		    std::format("0x{:08X} from FindFirstFileExW is an operational error", static_cast<uint32_t>(operational))
		        .c_str());
	}
}

//
// TestUserOwnerLookupFailureKind
//
// Item 14.3: an owner is unresolved only when ConvertStringSidToSidW rejects the string (ERROR_INVALID_SID or
// ERROR_INVALID_PARAMETER) or LookupAccountSidW finds no account (ERROR_NONE_MAPPED); any other error, or an
// expected error from the other step, means the owner was not checked.
//
void
TestUserOwnerLookupFailureKind()
{
	using enum UserOwnerResolveFailure;
	const std::tuple<UserOwnerResolveFailure, DWORD, LookupFailureKind> cases[]{
	    {InvalidSidString, ERROR_INVALID_SID, LookupFailureKind::ExpectedAbsence},
	    {InvalidSidString, ERROR_INVALID_PARAMETER, LookupFailureKind::ExpectedAbsence},
	    {InvalidSidString, RPC_S_CALL_FAILED, LookupFailureKind::OperationalError},
	    {AccountLookupFailed, ERROR_NONE_MAPPED, LookupFailureKind::ExpectedAbsence},
	    {AccountLookupFailed, ERROR_INVALID_PARAMETER, LookupFailureKind::OperationalError},
	    {AccountLookupFailed, RPC_S_SERVER_UNAVAILABLE, LookupFailureKind::OperationalError},
	    {AccountLookupFailed, RPC_S_CALL_FAILED, LookupFailureKind::OperationalError},
	    {AccountLookupFailed, ERROR_NOT_ENOUGH_MEMORY, LookupFailureKind::OperationalError},
	    {None, ERROR_NONE_MAPPED, LookupFailureKind::OperationalError}};
	for (const auto& [step, error, expected] : cases)
	{
		Check(
		    GetUserOwnerLookupFailureKind(step, HRESULT_FROM_WIN32(error)) == expected,
		    std::format(
		        "step {} with Win32 error {} is {}",
		        static_cast<int>(step),
		        error,
		        expected == LookupFailureKind::ExpectedAbsence ? "an expected absence" : "an operational error")
		        .c_str());
	}
	Check(
	    GetUserOwnerLookupFailureKind(InvalidSidString, E_OUTOFMEMORY) == LookupFailureKind::OperationalError,
	    "E_OUTOFMEMORY from ConvertStringSidToSidW is an operational error");
}

wchar_t g_operational_app_rule_id[] = L"{APP-OPERATIONAL}";
wchar_t g_absent_app_rule_id[] = L"{APP-ABSENT}";
wchar_t g_expand_app_rule_id[] = L"{APP-EXPAND}";
wchar_t g_unc_application[] = L"\\\\fwdiagnose-test-server\\share\\app.exe";
wchar_t g_operational_app_rule_name[] = L"Unchecked app rule";

//
// TestApplicationAnalysisOperationalLookupError
//
// Item 14.3: a rule whose FindFirstFileExW failed with an operational error is unchecked (FileLookupFailed, with
// that error), not missing; a rule whose file is absent stays missing; and a rule whose path could not be expanded
// stays unchecked with the expansion error. The summary prints the unchecked rules with the failed API.
//
void
TestApplicationAnalysisOperationalLookupError()
{
	std::vector<FW_RULE> fw_rules(3, MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP));
	fw_rules[0].wszRuleId = g_operational_app_rule_id;
	fw_rules[0].wszName = g_operational_app_rule_name;
	fw_rules[1].wszRuleId = g_absent_app_rule_id;
	fw_rules[1].wszLocalApplication = g_missing_application;
	fw_rules[2].wszRuleId = g_expand_app_rule_id;
	fw_rules[2].wszLocalApplication = g_unchecked_application;
	auto rules = NormalizeRules(fw_rules);
	// the UNC path is set after normalization, so the test does not reach for a network share
	fw_rules[0].wszLocalApplication = g_unc_application;
	RecordFileLookupFailure(rules[0], HRESULT_FROM_WIN32(ERROR_BAD_NETPATH));
	RecordFileLookupFailure(rules[1], HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
	rules[2].local_application_exists.reset();
	rules[2].local_application_lookup_error = S_OK;
	rules[2].local_application_expand_error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
	rules[2].local_application_failure_string = "ExpandEnvironmentStringsW failed (0x80070008)";

	Check(
	    !rules[0].local_application_exists.has_value() &&
	        rules[0].local_application_lookup_error == HRESULT_FROM_WIN32(ERROR_BAD_NETPATH) &&
	        rules[0].local_application_failure_string == "FindFirstFileExW failed (0x80070035)",
	    "an operational lookup error leaves the file unchecked, with the error and the failed API");
	Check(
	    rules[1].local_application_exists == false &&
	        rules[1].local_application_lookup_error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) &&
	        rules[1].local_application_failure_string == "Failed to find the file (0x80070002)",
	    "an absent file is recorded as missing, with the error");

	const auto analysis = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	Check(analysis.applicationRuleCount == 3, "every rule with an application is counted");
	const bool unchecked_match =
	    analysis.uncheckedApplicationRules.size() == 2 &&
	    std::wstring_view{analysis.uncheckedApplicationRules[0].ruleId} == g_operational_app_rule_id &&
	    analysis.uncheckedApplicationRules[0].reason == ApplicationFindingReason::FileLookupFailed &&
	    analysis.uncheckedApplicationRules[0].error == HRESULT_FROM_WIN32(ERROR_BAD_NETPATH) &&
	    std::wstring_view{analysis.uncheckedApplicationRules[1].ruleId} == g_expand_app_rule_id &&
	    analysis.uncheckedApplicationRules[1].reason == ApplicationFindingReason::EnvironmentExpansionFailed &&
	    analysis.uncheckedApplicationRules[1].error == HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
	Check(unchecked_match, "the operational lookup and the expansion failure are the unchecked rules, in order");
	Check(
	    analysis.missingApplicationRules.size() == 1 &&
	        std::wstring_view{analysis.missingApplicationRules[0].ruleId} == g_absent_app_rule_id &&
	        analysis.missingApplicationRules[0].reason == ApplicationFindingReason::FileLookupFailed &&
	        analysis.missingApplicationRules[0].error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	    "only the absent file is missing");

	const std::wstring counts = std::wstring{ApplicationSummaryHeader} +
	                            L"   - count of rules with an application exe: 3\n" +
	                            L"   - count of rules with an application exe referencing non-existing file: 1\n";
	const std::wstring unchecked =
	    L"   - count of rules with an application exe that could not be checked: 2\n"
	    L"     Application-exe:  '\\\\fwdiagnose-test-server\\share\\app.exe'  (FindFirstFileExW failed "
	    L"(0x80070035)) [Rule Name:  unchecked app rule]\n"
	    L"     Application-exe:  'C:\\FwDiagnoseTest-unchecked\\app.exe'  (ExpandEnvironmentStringsW failed "
	    L"(0x80070008)) [(no Rule Name) RuleId:  {APP-EXPAND}]\n";
	const std::wstring missing =
	    L"   - rules with an application exe referencing non-existing file:\n"
	    L"     Application-exe:  'C:\\FwDiagnoseTest-missing\\app.exe'  (Failed to find the file (0x80070002)) "
	    L"[(no Rule Name) RuleId:  {APP-ABSENT}]\n";
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Summary) == counts + unchecked,
	    "the summary prints the unchecked rules with the failed API, and does not list the missing rule");
	Check(
	    PrintApplicationAnalysis(analysis, AnalysisOutput::Verbose) ==
	        counts + PerUserCountLine + L"0\n" + unchecked + missing,
	    "verbose output prints the unchecked rules, then the missing rule");
}

//
// TestNormalizedRuleMissingApplicationIsMissing
//
// Item 14.3: through the public constructor and the real FindFirstFileExW, a file that is not in an existing
// folder, a path whose folder does not exist, and an existing folder written with a trailing '\' (Q10) are still
// missing (an expected absence), not unchecked.
//
void
TestNormalizedRuleMissingApplicationIsMissing()
{
	if (RunningUnderWow64OnArm64())
	{
		// the constructor does not look up files under WOW64 on ARM64 (NormalizedFirewallRule.cpp)
		return;
	}
	wchar_t system_directory[MAX_PATH + 1]{};
	const auto length = GetSystemDirectoryW(system_directory, ARRAYSIZE(system_directory));
	Check(length != 0 && length < ARRAYSIZE(system_directory), "the system directory is found");
	const std::wstring directory{system_directory};
	std::wstring missing_file = directory + L"\\fwdiagnose-does-not-exist-6b1f0a3e.exe";
	std::wstring missing_folder = directory + L"\\fwdiagnose-no-such-dir-6b1f0a3e\\";

	auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fw_rule.wszLocalApplication = missing_file.data();
	const NormalizedFirewallRule file_rule{&fw_rule, FW_BINARY_VERSION_33};
	Check(
	    file_rule.local_application_exists == false &&
	        file_rule.local_application_lookup_error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	    "a file that is not in an existing folder is missing, with ERROR_FILE_NOT_FOUND");

	fw_rule.wszLocalApplication = missing_folder.data();
	const NormalizedFirewallRule folder_rule{&fw_rule, FW_BINARY_VERSION_33};
	Check(
	    folder_rule.local_application_exists == false &&
	        (folder_rule.local_application_lookup_error == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) ||
	         folder_rule.local_application_lookup_error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)),
	    "a path whose folder does not exist is missing, with ERROR_PATH_NOT_FOUND or ERROR_FILE_NOT_FOUND");

	// Q10: an existing folder written with a trailing '\' is not an application file; it stays missing
	std::wstring existing_folder = directory + L"\\";
	fw_rule.wszLocalApplication = existing_folder.data();
	const NormalizedFirewallRule existing_folder_rule{&fw_rule, FW_BINARY_VERSION_33};
	Check(
	    existing_folder_rule.local_application_exists == false &&
	        GetFileLookupFailureKind(existing_folder_rule.local_application_lookup_error) ==
	            LookupFailureKind::ExpectedAbsence,
	    "an existing folder with a trailing backslash is missing, with an expected-absence error");

	std::vector<NormalizedFirewallRule> rules;
	fw_rule.wszLocalApplication = missing_file.data();
	rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	fw_rule.wszLocalApplication = existing_folder.data();
	rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33);
	const auto analysis = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	Check(
	    analysis.missingApplicationRules.size() == 2 && analysis.uncheckedApplicationRules.empty(),
	    "the analysis reports the missing file and the folder with a trailing backslash as missing, not unchecked");
}

wchar_t g_owner_rule_ids[5][16]{L"{OWN-LOOKUP}", L"{OWN-UNMAPPED}", L"{OWN-CONVERT}", L"{OWN-DELETED}", L"{OWN-NONE}"};
wchar_t g_unreachable_sid[] = L"S-1-5-21-1-2-3-3001";
wchar_t g_convert_failed_sid[] = L"S-1-5-21-1-2-3-3003";
wchar_t g_deleted_owner_sid[] = L"S-1-5-21-1-2-3-3004";
wchar_t g_not_looked_up_sid[] = L"S-1-5-21-1-2-3-3005";
wchar_t g_unchecked_owner_rule_name[] = L"Unchecked owner rule";

//
// SetOperationalOwnerResults
//
// Sets the owners of five rules, after normalization so no account is looked up, and records their lookups as
// production does: {OWN-LOOKUP} LookupAccountSidW failed with RPC_S_SERVER_UNAVAILABLE; {OWN-UNMAPPED} has no
// account (ERROR_NONE_MAPPED); {OWN-CONVERT} ConvertStringSidToSidW failed with E_OUTOFMEMORY; {OWN-DELETED} is
// {OWN-LOOKUP}'s state on a rule already deleted; {OWN-NONE} has an owner that was not looked up.
//
// Parameters:
//   fw_rules [in, out] - the rules; they must outlive rules
//   rules    [in, out] - fw_rules normalized
//   first    [in] - the index of the first of the five owner rules
//
void
SetOperationalOwnerResults(std::vector<FW_RULE>& fw_rules, std::vector<NormalizedFirewallRule>& rules, size_t first = 0)
{
	fw_rules[first].wszLocalUserOwner = g_unreachable_sid;
	fw_rules[first + 1].wszLocalUserOwner = g_unmapped_sid;
	fw_rules[first + 2].wszLocalUserOwner = g_convert_failed_sid;
	fw_rules[first + 3].wszLocalUserOwner = g_deleted_owner_sid;
	fw_rules[first + 4].wszLocalUserOwner = g_not_looked_up_sid;
	RecordUserOwnerLookupFailure(
	    rules[first],
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
	RecordUserOwnerLookupFailure(
	    rules[first + 1],
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
	RecordUserOwnerLookupFailure(rules[first + 2], UserOwnerResolveFailure::InvalidSidString, E_OUTOFMEMORY);
	RecordUserOwnerLookupFailure(
	    rules[first + 3],
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
	rules[first + 3].is_rule_deleted = true;
	rules[first + 4].successfully_resolved_user_name.reset();
	rules[first + 4].resolve_name_failure = UserOwnerResolveFailure::None;
}

//
// TestUserOwnerAnalysisOperationalLookupError
//
// Item 14.3: an owner whose LookupAccountSidW or ConvertStringSidToSidW failed operationally is unchecked, counted,
// and not flagged unresolved; an owner with no account stays unresolved; a deleted rule and an owner that was not
// looked up are not counted. The summary prints the unchecked owners with the failed API.
//
void
TestUserOwnerAnalysisOperationalLookupError()
{
	std::vector<FW_RULE> fw_rules(5, MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP));
	for (size_t index = 0; index < fw_rules.size(); ++index)
	{
		fw_rules[index].wszRuleId = g_owner_rule_ids[index];
	}
	// named before normalization, which resolves the name
	fw_rules[0].wszName = g_unchecked_owner_rule_name;
	auto rules = NormalizeRules(fw_rules);
	SetOperationalOwnerResults(fw_rules, rules);
	Check(
	    !rules[0].successfully_resolved_user_name.has_value() &&
	        rules[0].resolve_name_failure_string == "LookupAccountSidW failed (0x800706BA)" &&
	        !rules[2].successfully_resolved_user_name.has_value() &&
	        rules[2].resolve_name_failure_string == "ConvertStringSidToSidW failed (0x8007000E)",
	    "an operational owner lookup error leaves the owner unchecked, naming the failed API");
	Check(
	    rules[1].successfully_resolved_user_name == false &&
	        rules[1].resolve_name_failure_string == "Failed to lookup account SID (0x80070534)",
	    "an owner with no account is recorded as unresolved");

	const auto analysis = AnalyzeUserOwnerRules(rules, {});
	Check(analysis.localUserOwnerRuleCount == 3, "the unchecked and unresolved owners are counted, no others");
	Check(
	    analysis.uncheckedSidRules.size() == 2 &&
	        std::wstring_view{analysis.uncheckedSidRules[0].ruleId} == g_owner_rule_ids[0] &&
	        analysis.uncheckedSidRules[0].reason == UserOwnerResolveFailure::AccountLookupFailed &&
	        analysis.uncheckedSidRules[0].error == HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE) &&
	        std::wstring_view{analysis.uncheckedSidRules[1].ruleId} == g_owner_rule_ids[2] &&
	        analysis.uncheckedSidRules[1].reason == UserOwnerResolveFailure::InvalidSidString &&
	        analysis.uncheckedSidRules[1].error == E_OUTOFMEMORY,
	    "the two operational failures are the unchecked owners, with the failed step and error");
	Check(
	    analysis.unresolvedSidRules.size() == 1 &&
	        std::wstring_view{analysis.unresolvedSidRules[0].ruleId} == g_owner_rule_ids[1],
	    "only the owner with no account is unresolved");
	Check(
	    !rules[0].unresolve_user_sid && rules[1].unresolve_user_sid && !rules[2].unresolve_user_sid &&
	        !rules[3].unresolve_user_sid && !rules[4].unresolve_user_sid,
	    "only the unresolved owner is flagged on its rule");

	const std::wstring unchecked =
	    L"   - count of rules with LocalUserOwner SID that could not be checked: 2\n"
	    L"     Unchecked SID:  'S-1-5-21-1-2-3-3001'  (LookupAccountSidW failed (0x800706BA))  "
	    L"[Rule Name:  unchecked owner rule]\n"
	    L"     Unchecked SID:  'S-1-5-21-1-2-3-3003'  (ConvertStringSidToSidW failed (0x8007000E))  "
	    L"[(no Rule Name) RuleId:  {OWN-CONVERT}]\n";
	Check(
	    PrintUserOwnerAnalysis(analysis, AnalysisOutput::Summary) == UserOwnerCounts(3, 1) + unchecked,
	    "the summary prints the unchecked owners with the failed API, and does not list the unresolved owner");
	Check(
	    PrintUserOwnerAnalysis(analysis, AnalysisOutput::Verbose) ==
	        UserOwnerCounts(3, 1) + unchecked + L"   - rules with unresolved SIDs:\n" +
	            L"     Unresolved SID:  'S-1-5-21-1-2-3-1001'  (Failed to lookup account SID (0x80070534))  "
	            L"[(no Rule Name) RuleId:  {OWN-UNMAPPED}]\n",
	    "verbose output prints the unchecked owners, then the unresolved owner");

	// only the unchecked owners: the summary still prints them
	std::vector<FW_RULE> unchecked_only{fw_rules[0]};
	unchecked_only[0].wszLocalUserOwner = nullptr;
	auto unchecked_rules = NormalizeRules(unchecked_only);
	unchecked_only[0].wszLocalUserOwner = g_unreachable_sid;
	RecordUserOwnerLookupFailure(
	    unchecked_rules[0],
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
	const auto only_unchecked = AnalyzeUserOwnerRules(unchecked_rules, {.check = LocalProfileCheck::Completed});
	Check(
	    PrintUserOwnerAnalysis(only_unchecked, AnalysisOutput::Summary) ==
	        UserOwnerCounts(1, 0) + MissingProfileCount(0) +
	            L"   - count of rules with LocalUserOwner SID that could not be checked: 1\n"
	            L"     Unchecked SID:  'S-1-5-21-1-2-3-3001'  (LookupAccountSidW failed (0x800706BA))  "
	            L"[Rule Name:  unchecked owner rule]\n",
	    "the summary prints an unchecked owner when nothing else is reported");
}

//
// TestCleanupSkipsOperationalLookupFailures
//
// Item 14.3, the chain from classification to cleanup: rules recorded by RecordFileLookupFailure and
// RecordUserOwnerLookupFailure, analyzed, then answered 'a' by DeleteMissingAppRules and
// DeleteUnresolvedUserAccountRules. Only the absent file and the owner with no account are deleted; the rules
// whose lookup failed operationally are never prompted, printed or recorded as cleanup actions.
//
void
TestCleanupSkipsOperationalLookupFailures()
{
	// {APP-OPERATIONAL}, {APP-ABSENT}, then the five owner rules
	std::vector<FW_RULE> fw_rules(7, MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP));
	fw_rules[0].wszRuleId = g_operational_app_rule_id;
	fw_rules[0].wszName = g_operational_app_rule_name;
	fw_rules[1].wszRuleId = g_absent_app_rule_id;
	fw_rules[1].wszLocalApplication = g_missing_application;
	for (size_t index = 0; index < 5; ++index)
	{
		fw_rules[index + 2].wszRuleId = g_owner_rule_ids[index];
	}
	fw_rules[2].wszName = g_unchecked_owner_rule_name;
	auto rules = NormalizeRules(fw_rules);
	fw_rules[0].wszLocalApplication = g_unc_application;
	RecordFileLookupFailure(rules[0], HRESULT_FROM_WIN32(ERROR_BAD_NETPATH));
	RecordFileLookupFailure(rules[1], HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
	SetOperationalOwnerResults(fw_rules, rules, 2);

	const auto applications = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	const auto owners = AnalyzeUserOwnerRules(rules, {});
	Check(
	    applications.uncheckedApplicationRules.size() == 1 && applications.missingApplicationRules.size() == 1 &&
	        owners.uncheckedSidRules.size() == 2 && owners.unresolvedSidRules.size() == 1,
	    "the analyses find one unchecked and one missing application, two unchecked and one unresolved owner");

	std::wistringstream input(L"a\na\n");
	std::wstring attempted;
	StoreCleanup cleanup;
	const DeleteFirewallRuleFunction deleteRule = [&attempted](PCWSTR rule_id) -> DWORD
	{
		attempted += rule_id;
		attempted += L';';
		return ERROR_SUCCESS;
	};
	CaptureStdout capture;
	DeleteMissingAppRules(rules, input, deleteRule, cleanup);
	DeleteUnresolvedUserAccountRules(rules, input, deleteRule, cleanup);
	const auto printed = capture.Finish();

	Check(attempted == L"{APP-ABSENT};{OWN-UNMAPPED};", "only the absent file and the owner with no account are deleted");
	Check(
	    !rules[0].is_rule_deleted && !rules[2].is_rule_deleted && !rules[4].is_rule_deleted,
	    "the rules whose lookup failed operationally are not marked deleted");
	bool names_unchecked = false;
	for (const auto& action : cleanup.actions)
	{
		for (const auto& record : action.rules)
		{
			names_unchecked = names_unchecked || record.ruleId == g_operational_app_rule_id ||
			                  record.ruleId == g_owner_rule_ids[0] || record.ruleId == g_owner_rule_ids[2];
		}
	}
	Check(cleanup.actions.size() == 2 && !names_unchecked, "no cleanup action names a rule that was not checked");
	for (const auto* text :
	     {"unchecked app rule",
	      "fwdiagnose-test-server",
	      "FindFirstFileExW",
	      "unchecked owner rule",
	      "S-1-5-21-1-2-3-3001",
	      "S-1-5-21-1-2-3-3003",
	      "{OWN-CONVERT}",
	      "LookupAccountSidW",
	      "ConvertStringSidToSidW"})
	{
		Check(
		    printed.find(text) == std::string::npos,
		    std::format("the cleanup prompts do not mention '{}'", text).c_str());
	}
	Check(
	    printed.find("FwDiagnoseTest-missing") != std::string::npos && printed.find("S-1-5-21-1-2-3-1001") != std::string::npos,
	    "the cleanup prompts name the absent file and the owner with no account");
}

void
TestPackageAnalysisWithSidFailures()
{
	const AppContainerSidFailure familyFailure{L"Bad.Family_x", PackageNameKind::FamilyName, E_INVALIDARG};
	const AppContainerSidFailure secondFamilyFailure{L"Bad.SecondFamily_y", PackageNameKind::FamilyName, E_OUTOFMEMORY};
	const AppContainerSidFailure fullFailure{
	    L"Bad.Full_1.0.0.0_x64__x",
	    PackageNameKind::FullName,
	    HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER)};
	std::vector<NormalizedFirewallRule> none;
	size_t lookupCount = 0;

	const auto notLoaded =
	    AnalyzePackageRules(none, E_ACCESSDENIED, InstalledPackageLookups(lookupCount), {familyFailure, fullFailure});
	Check(notLoaded.sidFailures.empty(), "the SID failures are dropped when the installed packages were not loaded");
	const auto loaded =
	    AnalyzePackageRules(none, S_OK, InstalledPackageLookups(lookupCount), {fullFailure, familyFailure});
	Check(
	    loaded.sidFailures.size() == 1 && loaded.sidFailures[0].packageName == familyFailure.packageName &&
	        loaded.sidFailures[0].kind == PackageNameKind::FamilyName &&
	        loaded.sidFailures[0].error == familyFailure.error,
	    "AnalyzePackageRules keeps only the family-name SID failure and drops full-name failures");
	const auto orderedFamilies = AnalyzePackageRules(
	    none,
	    S_OK,
	    InstalledPackageLookups(lookupCount),
	    {familyFailure, fullFailure, secondFamilyFailure});
	Check(
	    orderedFamilies.sidFailures.size() == 2 &&
	        orderedFamilies.sidFailures[0].packageName == familyFailure.packageName &&
	        orderedFamilies.sidFailures[1].packageName == secondFamilyFailure.packageName,
	    "AnalyzePackageRules preserves input order of kept family-name SID failures");

	const auto counts = PackageCounts(0, 0, 0, 0);
	const std::wstring familyLine =
	    L"   - WARNING: count of installed packages whose app-container SID could not be derived from the family "
	    L"name (rules naming them by package ID are reported as referencing a non-existing package): 1\n";

	const auto familyOnly = AnalyzePackageRules(none, S_OK, InstalledPackageLookups(lookupCount), {familyFailure});
	Check(
	    PrintPackageAnalysis(familyOnly, AnalysisOutput::Summary) == counts + familyLine,
	    "the summary warns about a family-name failure without listing the packages");
	Check(
	    PrintPackageAnalysis(familyOnly, AnalysisOutput::Verbose) ==
	        counts + familyLine + L"     'Bad.Family_x'  (0x80070057)\n",
	    "verbose output lists the packages whose family-name SID could not be derived");

	const auto fullOnly = AnalyzePackageRules(none, S_OK, InstalledPackageLookups(lookupCount), {fullFailure});
	Check(fullOnly.sidFailures.empty(), "a full-name-only SID failure list is dropped by AnalyzePackageRules");
	Check(
	    PrintPackageAnalysis(fullOnly, AnalysisOutput::Summary) == counts,
	    "the summary does not mention a full-name failure");
	const auto fullOnlyVerbose = PrintPackageAnalysis(fullOnly, AnalysisOutput::Verbose);
	Check(
	    fullOnlyVerbose == counts && fullOnlyVerbose.find(L"derived from the full name") == std::wstring::npos,
	    "verbose output does not mention a full-name failure");

	const auto loadedVerbose = PrintPackageAnalysis(loaded, AnalysisOutput::Verbose);
	Check(
	    loadedVerbose == counts + familyLine + L"     'Bad.Family_x'  (0x80070057)\n" &&
	        loadedVerbose.find(L"derived from the full name") == std::wstring::npos,
	    "verbose output prints only the family-name failure and omits full-name failures");
}

// what a synthetic inbound rule targets
enum class InboundTestTarget : uint8_t
{
	Application,
	System,
	Service,
	None
};

FW_PORT_RANGE g_inbound_other_port[]{{7999, 7999}};
FW_PORT_RANGE g_inbound_remote_port[]{{443, 443}};
wchar_t g_inbound_application[] = L"C:\\FwDiagnoseTest-inbound\\app.exe";
wchar_t g_inbound_other_application[] = L"C:\\FwDiagnoseTest-inbound\\other.exe";
wchar_t g_inbound_description[] = L"a description the comparison ignores";

// owns the text and port ranges synthetic inbound rules point to; add every rule before normalizing
struct InboundTestRules
{
	std::deque<std::wstring> text;
	std::deque<FW_PORT_RANGE> ports;
	std::vector<FW_RULE> fw_rules;

	PWSTR
	Text(PCWSTR value)
	{
		return text.emplace_back(value).data();
	}

	//
	// Add
	//
	// Adds an enabled inbound TCP Allow rule for one local port.
	//
	// Parameters:
	//   rule_id    [in] - the rule ID
	//   name       [in] - the rule name, or nullptr
	//   profiles   [in] - the rule's FW_PROFILE_TYPE flags
	//   target     [in] - what the rule targets
	//   local_port [in] - the rule's only local port
	//
	// Returns:
	//   The rule, valid until the next Add.
	//
	FW_RULE&
	Add(PCWSTR rule_id, PCWSTR name, DWORD profiles, InboundTestTarget target, WORD local_port)
	{
		FW_RULE rule{};
		rule.wSchemaVersion = FW_BINARY_VERSION_33;
		rule.wszRuleId = Text(rule_id);
		rule.wszName = name ? Text(name) : nullptr;
		rule.Direction = FW_DIR_IN;
		rule.Action = FW_RULE_ACTION_ALLOW;
		rule.wIpProtocol = IPPROTO_TCP;
		rule.dwProfiles = profiles;
		rule.wFlags = FW_RULE_FLAGS_ACTIVE;
		rule.LocalPorts.Ports = {1, &ports.emplace_back(FW_PORT_RANGE{local_port, local_port})};
		switch (target)
		{
		case InboundTestTarget::Application:
			rule.wszLocalApplication = g_inbound_application;
			break;
		case InboundTestTarget::System:
			rule.wszLocalApplication = Text(L"System");
			break;
		case InboundTestTarget::Service:
			rule.wszLocalService = Text(L"FwDiagnoseTestService");
			break;
		case InboundTestTarget::None:
			break;
		}
		fw_rules.push_back(rule);
		return fw_rules.back();
	}

	std::vector<NormalizedFirewallRule>
	Normalize() const
	{
		return NormalizeRules(fw_rules);
	}
};

//
// DescribeInboundRule
//
// Parameters:
//   analysis [in] - the result of AnalyzeInboundProfiles
//   rule_id  [in] - the rule to describe
//
// Returns:
//   The JSON classification of the group listing the rule, then ";<rule ID>" for each matched Public rule
//   in order, with "~" after a match that ignored Local Subnet; "(not analyzed)" when no group lists it.
//
std::wstring
DescribeInboundRule(const InboundProfileAnalysis& analysis, std::wstring_view rule_id)
{
	for (const auto& group : analysis.groups)
	{
		for (const auto& entry : group.rules)
		{
			if (entry.rule->rule_id != rule_id)
			{
				continue;
			}
			std::wstring text = InboundClassificationJsonName(group.classification);
			for (const auto& match : entry.matchedPublicRules)
			{
				text += L';' + match.publicRule->rule_id + (match.matchIgnoredLocalSubnet ? L"~" : L"");
			}
			return text;
		}
	}
	return L"(not analyzed)";
}

//
// InboundGroupRuleIds
//
// Returns:
//   The rule IDs of a group in order, each followed by ';'.
//
std::wstring
InboundGroupRuleIds(const InboundProfileAnalysis& analysis, InboundProfileClassification classification)
{
	std::wstring ids;
	for (const auto& entry : analysis.Group(classification).rules)
	{
		ids += entry.rule->rule_id + L';';
	}
	return ids;
}

//
// AppearsInOrder
//
// Returns:
//   true when every piece is in text, each after the end of the one before.
//
bool
AppearsInOrder(const std::wstring& text, std::initializer_list<std::wstring> pieces)
{
	size_t next = 0;
	for (const auto& piece : pieces)
	{
		const auto position = text.find(piece, next);
		if (position == std::wstring::npos)
		{
			return false;
		}
		next = position + piece.size();
	}
	return true;
}

//
// ClassifyInboundPair
//
// Analyzes a candidate rule and one Public rule that start with the same content.
//
// Parameters:
//   candidate_profiles [in] - the candidate's profiles
//   change_candidate   [in] - changes the candidate before it is analyzed
//   change_public      [in] - changes the Public rule before it is analyzed
//
// Returns:
//   DescribeInboundRule for the candidate, whose ID is {c}; the Public rule's ID is {p}.
//
std::wstring
ClassifyInboundPair(DWORD candidate_profiles, void (*change_candidate)(FW_RULE&), void (*change_public)(FW_RULE&))
{
	InboundTestRules rules;
	change_candidate(rules.Add(L"{c}", L"Candidate", candidate_profiles, InboundTestTarget::None, 7000));
	change_public(rules.Add(L"{p}", L"Public", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000));
	const auto normalized = rules.Normalize();
	return DescribeInboundRule(AnalyzeInboundProfiles(normalized), L"{c}");
}

void
Unchanged(FW_RULE&)
{
}

//
// TestInboundClassification
//
// Checks which rules the inbound analysis counts, the profile group of each profile combination
// (Public takes precedence, and Domain|Private is a Domain rule), the target precedence, and the JSON names.
//
void
TestInboundClassification()
{
	InboundTestRules rules;
	rules.Add(L"{allow}", L"allow", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1);
	rules.Add(L"{bypass}", L"bypass", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1).Action =
	    FW_RULE_ACTION_ALLOW_BYPASS;
	rules.Add(L"{block}", L"block", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1).Action = FW_RULE_ACTION_BLOCK;
	rules.Add(L"{out}", L"out", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1).Direction = FW_DIR_OUT;
	const std::pair<DWORD, InboundProfileClassification> profiles[]{
	    {FW_PROFILE_TYPE_PRIVATE, InboundProfileClassification::PrivateOnly},
	    {FW_PROFILE_TYPE_DOMAIN, InboundProfileClassification::IncludesDomain},
	    {FW_PROFILE_TYPE_DOMAIN | FW_PROFILE_TYPE_PRIVATE, InboundProfileClassification::IncludesDomain},
	    {FW_PROFILE_TYPE_PUBLIC, InboundProfileClassification::IncludesPublic},
	    {FW_PROFILE_TYPE_PUBLIC | FW_PROFILE_TYPE_PRIVATE, InboundProfileClassification::IncludesPublic},
	    {FW_PROFILE_TYPE_PUBLIC | FW_PROFILE_TYPE_DOMAIN, InboundProfileClassification::IncludesPublic},
	    {FW_PROFILE_TYPE_ALL, InboundProfileClassification::IncludesPublic}};
	for (const auto& [profile, classification] : profiles)
	{
		rules.Add(L"{profile}", L"profile", profile, InboundTestTarget::None, 1);
	}
	auto& service_and_application = rules.Add(L"{svc}", L"svc", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::Service, 1);
	service_and_application.wszLocalApplication = rules.Text(L"System");
	rules.Add(L"{system}", L"system", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1).wszLocalApplication =
	    rules.Text(L"SYSTEM");
	rules.Add(L"{app}", L"app", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::Application, 1);
	rules.Add(L"{pfn}", L"pfn", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1).wszPackageFamilyName =
	    rules.Text(L"Contoso.Inbound_8wekyb3d8bbwe");
	rules.Add(L"{none}", L"none", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 1);
	const auto normalized = rules.Normalize();

	Check(IsInboundAllowRule(normalized[0]), "an inbound Allow rule is analyzed");
	Check(IsInboundAllowRule(normalized[1]), "an inbound Allow-bypass rule is analyzed");
	Check(!IsInboundAllowRule(normalized[2]), "an inbound Block rule is not analyzed");
	Check(!IsInboundAllowRule(normalized[3]), "an outbound Allow rule is not analyzed");
	for (size_t index = 0; index < std::size(profiles); ++index)
	{
		Check(
		    GetInboundProfileCategory(normalized[4 + index]) == profiles[index].second,
		    std::format("profiles 0x{:x} are in the expected group", profiles[index].first).c_str());
	}
	const auto first_target = 4 + std::size(profiles);
	Check(
	    GetInboundRuleTarget(normalized[first_target]) == InboundRuleTarget::Service,
	    "an NT service takes precedence over the System application");
	Check(
	    GetInboundRuleTarget(normalized[first_target + 1]) == InboundRuleTarget::System,
	    "the System application is matched without regard to case");
	Check(
	    GetInboundRuleTarget(normalized[first_target + 2]) == InboundRuleTarget::Application,
	    "an application path targets an application");
	Check(
	    GetInboundRuleTarget(normalized[first_target + 3]) == InboundRuleTarget::Application,
	    "a package family name targets an application");
	Check(
	    GetInboundRuleTarget(normalized[first_target + 4]) == InboundRuleTarget::NoApplicationOrService,
	    "a rule with no application or service targets neither");

	const auto analysis = AnalyzeInboundProfiles(normalized);
	Check(
	    DescribeInboundRule(analysis, L"{block}") == L"(not analyzed)" &&
	        DescribeInboundRule(analysis, L"{out}") == L"(not analyzed)" &&
	        analysis.totalRuleCount == normalized.size() - 2 && analysis.excludedDeletedRuleCount == 0,
	    "Block and outbound rules are neither analyzed nor counted as excluded");

	Check(
	    std::wstring_view(InboundClassificationJsonName(InboundProfileClassification::PrivateOnly)) ==
	            L"private_only" &&
	        std::wstring_view(InboundClassificationJsonName(InboundProfileClassification::IncludesDomain)) ==
	            L"includes_domain" &&
	        std::wstring_view(InboundClassificationJsonName(InboundProfileClassification::IncludesPublic)) ==
	            L"includes_public" &&
	        std::wstring_view(InboundClassificationJsonName(InboundProfileClassification::EquivalentToPublic)) ==
	            L"equivalent_to_public",
	    "the JSON classification names are the documented ones");
	Check(
	    std::wstring_view(InboundRuleTargetJsonName(InboundRuleTarget::Application)) == L"application" &&
	        std::wstring_view(InboundRuleTargetJsonName(InboundRuleTarget::System)) == L"system" &&
	        std::wstring_view(InboundRuleTargetJsonName(InboundRuleTarget::Service)) == L"service" &&
	        std::wstring_view(InboundRuleTargetJsonName(InboundRuleTarget::NoApplicationOrService)) ==
	            L"no_application_or_service",
	    "the JSON target names are the documented ones");
}

//
// TestInboundEquivalence
//
// Checks which Private-only and Domain rules are equivalent to a Public rule: rule ID, name, description,
// profiles, and the enabled state of either rule are ignored; Private-only rules also ignore the Local Subnet
// keyword on each local and remote IPv4 and IPv6 keyword field, and Domain rules do not; action, protocol,
// ports, and application must match.
//
void
TestInboundEquivalence()
{
	constexpr DWORD domain = FW_PROFILE_TYPE_DOMAIN;
	constexpr DWORD domain_private = FW_PROFILE_TYPE_DOMAIN | FW_PROFILE_TYPE_PRIVATE;
	constexpr DWORD private_only = FW_PROFILE_TYPE_PRIVATE;
	const std::wstring exact = L"equivalent_to_public;{p}";
	const std::wstring ignored_subnet = L"equivalent_to_public;{p}~";

	Check(ClassifyInboundPair(domain, Unchanged, Unchanged) == exact, "a Domain rule matches an equal Public rule");
	Check(
	    ClassifyInboundPair(domain_private, Unchanged, Unchanged) == exact,
	    "a Domain|Private rule matches an equal Public rule");
	Check(
	    ClassifyInboundPair(private_only, Unchanged, Unchanged) == exact,
	    "a Private-only rule matches an equal Public rule exactly");
	Check(
	    ClassifyInboundPair(FW_PROFILE_TYPE_PUBLIC | FW_PROFILE_TYPE_PRIVATE, Unchanged, Unchanged) ==
	        L"includes_public",
	    "a rule that includes Public is never moved to Equivalent to Public");
	Check(
	    ClassifyInboundPair(
	        domain,
	        [](FW_RULE& rule)
	        {
		        rule.wszDescription = g_inbound_description;
	        },
	        Unchanged) == exact,
	    "the description is ignored");

	using Change = void (*)(FW_RULE&);
	const std::pair<const char*, Change> disabled[]{
	    {"the candidate disabled",
	     [](FW_RULE& rule)
	     {
		     rule.wFlags = 0;
	     }},
	    {"enabled", Unchanged}};
	for (const auto& [candidate_name, change_candidate] : disabled)
	{
		for (const auto profiles : {domain, private_only})
		{
			Check(
			    ClassifyInboundPair(
			        profiles,
			        change_candidate,
			        [](FW_RULE& rule)
			        {
				        rule.wFlags = 0;
			        }) == exact,
			    std::format("a disabled Public rule is a match ({})", candidate_name).c_str());
		}
		Check(
		    ClassifyInboundPair(domain, change_candidate, Unchanged) == exact,
		    std::format("an enabled Public rule is a match ({})", candidate_name).c_str());
	}

	const std::pair<const char*, Change> subnet_fields[]{
	    {"local IPv4",
	     [](FW_RULE& rule)
	     {
		     rule.LocalAddresses.dwV4AddressKeywords |= FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	     }},
	    {"local IPv6",
	     [](FW_RULE& rule)
	     {
		     rule.LocalAddresses.dwV6AddressKeywords |= FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	     }},
	    {"remote IPv4",
	     [](FW_RULE& rule)
	     {
		     rule.RemoteAddresses.dwV4AddressKeywords |= FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	     }},
	    {"remote IPv6",
	     [](FW_RULE& rule)
	     {
		     rule.RemoteAddresses.dwV6AddressKeywords |= FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	     }}};
	for (const auto& [field, set_subnet] : subnet_fields)
	{
		Check(
		    ClassifyInboundPair(private_only, set_subnet, Unchanged) == ignored_subnet,
		    std::format("a Private-only rule with Local Subnet ({}) matches only by ignoring it", field).c_str());
		Check(
		    ClassifyInboundPair(private_only, Unchanged, set_subnet) == ignored_subnet,
		    std::format("a Public rule with Local Subnet ({}) matches a Private-only rule by ignoring it", field)
		        .c_str());
		Check(
		    ClassifyInboundPair(private_only, set_subnet, set_subnet) == exact,
		    std::format("Local Subnet ({}) on both rules is an exact match", field).c_str());
		for (const auto profiles : {domain, domain_private})
		{
			Check(
			    ClassifyInboundPair(profiles, set_subnet, Unchanged) == L"includes_domain",
			    std::format("a Domain rule does not ignore Local Subnet ({}) on itself", field).c_str());
			Check(
			    ClassifyInboundPair(profiles, Unchanged, set_subnet) == L"includes_domain",
			    std::format("a Domain rule does not ignore Local Subnet ({}) on the Public rule", field).c_str());
			Check(
			    ClassifyInboundPair(profiles, set_subnet, set_subnet) == exact,
			    std::format("Local Subnet ({}) on a Domain rule and the Public rule is an exact match", field).c_str());
		}
	}
	Check(
	    ClassifyInboundPair(
	        private_only,
	        [](FW_RULE& rule)
	        {
		        rule.LocalAddresses.dwV4AddressKeywords = FW_ADDRESS_KEYWORD_DNS;
	        },
	        Unchanged) == L"private_only",
	    "a Private-only rule does not ignore address keywords other than Local Subnet");
	Check(
	    ClassifyInboundPair(
	        private_only,
	        [](FW_RULE& rule)
	        {
		        rule.LocalAddresses.dwV4AddressKeywords = FW_ADDRESS_KEYWORD_DNS | FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	        },
	        [](FW_RULE& rule)
	        {
		        rule.LocalAddresses.dwV4AddressKeywords = FW_ADDRESS_KEYWORD_DNS;
	        }) == ignored_subnet,
	    "a Private-only rule ignores only the Local Subnet bit of a keyword field");

	const std::pair<const char*, Change> differences[]{
	    {"action",
	     [](FW_RULE& rule)
	     {
		     rule.Action = FW_RULE_ACTION_ALLOW_BYPASS;
	     }},
	    {"protocol",
	     [](FW_RULE& rule)
	     {
		     rule.wIpProtocol = IPPROTO_UDP;
	     }},
	    {"local port",
	     [](FW_RULE& rule)
	     {
		     rule.LocalPorts.Ports = {1, g_inbound_other_port};
	     }},
	    {"remote port",
	     [](FW_RULE& rule)
	     {
		     rule.RemotePorts.Ports = {1, g_inbound_remote_port};
	     }},
	    {"remote port keyword",
	     [](FW_RULE& rule)
	     {
		     rule.RemotePorts.wPortKeywords = FW_PORT_KEYWORD_DYNAMIC_RPC_PORTS;
	     }},
	    {"application",
	     [](FW_RULE& rule)
	     {
		     rule.wszLocalApplication = g_inbound_other_application;
	     }}};
	const auto application = [](FW_RULE& rule)
	{
		rule.wszLocalApplication = g_inbound_application;
	};
	for (const auto& [setting, change] : differences)
	{
		for (const auto profiles : {domain, private_only})
		{
			const std::wstring expected = profiles == domain ? L"includes_domain" : L"private_only";
			Check(
			    ClassifyInboundPair(profiles, change, application) == expected ||
			        std::string_view(setting) != "application",
			    std::format("rules with different {} are not equivalent", setting).c_str());
			if (std::string_view(setting) != "application")
			{
				Check(
				    ClassifyInboundPair(profiles, change, Unchanged) == expected,
				    std::format("rules with different {} are not equivalent", setting).c_str());
				Check(
				    ClassifyInboundPair(profiles, Unchanged, change) == expected,
				    std::format("rules with different {} are not equivalent (changed on Public)", setting).c_str());
			}
		}
	}
	Check(
	    ClassifyInboundPair(domain, application, application) == exact,
	    "rules with the same application are equivalent");
}

//
// TestInboundMatchesAreAllRecordedAndSorted
//
// Checks that every matching Public rule is recorded, including a disabled one, in alphabetical order of
// name (not shorter names first) and then rule ID, and that the rule lists are ordered by target, then name,
// then rule ID; the console lists the matches in the same order.
//
void
TestInboundMatchesAreAllRecordedAndSorted()
{
	InboundTestRules rules;
	rules.Add(L"{p2}", L"ZZ", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000);
	rules.Add(L"{c}", L"Candidate", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::None, 7000);
	rules.Add(L"{p5}", L"b", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000);
	rules.Add(L"{p0}", L"a", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7001);
	rules.Add(L"{c2}", L"Q", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7100);
	rules.Add(L"{p1}", L"zz", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000);
	rules.Add(L"{c3}", L"b", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7101);
	rules.Add(L"{p4}", L"Ab", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000).wFlags = 0;
	rules.Add(L"{c1}", L"q", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7102);
	rules.Add(L"{p3}", L"AA", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7000);
	rules.Add(L"{c4}", L"AA", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7103);
	rules.Add(L"{p6}", L"zzz", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::Service, 7000);
	const auto normalized = rules.Normalize();
	const auto analysis = AnalyzeInboundProfiles(normalized);

	Check(
	    DescribeInboundRule(analysis, L"{c}") == L"equivalent_to_public;{p3};{p4};{p5};{p1};{p2}",
	    "every match is recorded, including a disabled one, alphabetically by name and then by rule ID");
	Check(
	    analysis.Group(InboundProfileClassification::EquivalentToPublic).RuleCount() == 1 &&
	        analysis.Group(InboundProfileClassification::IncludesDomain).RuleCount() == 0 &&
	        analysis.totalRuleCount == normalized.size(),
	    "a rule with several matches is counted once");
	Check(
	    InboundGroupRuleIds(analysis, InboundProfileClassification::IncludesPublic) ==
	        L"{p6};{p0};{p3};{p4};{p5};{p1};{p2};",
	    "the Public list is ordered by target, then alphabetically by name, then by rule ID");
	Check(
	    InboundGroupRuleIds(analysis, InboundProfileClassification::PrivateOnly) == L"{c4};{c3};{c1};{c2};",
	    "the Private list is ordered alphabetically by name, then by rule ID");

	Check(
	    PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose)
	            .find(
	                L"           Equivalent to Public rules: 5\n"
	                L"             - Rule Name: aa, RuleId: {p3}, Enabled\n"
	                L"             - Rule Name: ab, RuleId: {p4}, Disabled\n"
	                L"             - Rule Name: b, RuleId: {p5}, Enabled\n"
	                L"             - Rule Name: zz, RuleId: {p1}, Enabled\n"
	                L"             - Rule Name: zz, RuleId: {p2}, Enabled\n") != std::wstring::npos,
	    "the console lists every match in the same order, with its enabled state");
}

//
// TestInboundLocalSubnetCount
//
// Checks decision A: a rule counts as equivalent only when Local Subnet is ignored when none of its matches is
// exact. A rule with an exact match and a match that ignored Local Subnet does not count, whatever the order
// of the rules (the old analysis counted it when the first match it found ignored Local Subnet).
//
void
TestInboundLocalSubnetCount()
{
	InboundTestRules rules;
	const auto set_subnet = [](FW_RULE& rule)
	{
		rule.LocalAddresses.dwV4AddressKeywords = FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	};
	set_subnet(rules.Add(L"{c1}", L"Mixed", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7001));
	set_subnet(rules.Add(L"{p1a}", L"Exact twin", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7001));
	rules.Add(L"{p1b}", L"Without subnet", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7001);
	set_subnet(rules.Add(L"{c2}", L"Ignored only", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7002));
	rules.Add(L"{p2}", L"Public 2", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7002);
	rules.Add(L"{c3}", L"Exact only", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7003);
	rules.Add(L"{p3}", L"Public 3", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7003);

	std::vector<size_t> order(rules.fw_rules.size());
	std::iota(order.begin(), order.end(), size_t{0});
	size_t permutations = 0;
	size_t failures = 0;
	do
	{
		std::vector<NormalizedFirewallRule> normalized;
		for (const auto index : order)
		{
			normalized.emplace_back(&rules.fw_rules[index], FW_BINARY_VERSION_33);
		}
		const auto analysis = AnalyzeInboundProfiles(normalized);
		const auto& equivalent = analysis.Group(InboundProfileClassification::EquivalentToPublic);
		const bool expected =
		    equivalent.onlyMatchesIgnoredLocalSubnetCount == 1 && equivalent.RuleCount() == 3 &&
		    DescribeInboundRule(analysis, L"{c1}") == L"equivalent_to_public;{p1a};{p1b}~" &&
		    DescribeInboundRule(analysis, L"{c2}") == L"equivalent_to_public;{p2}~" &&
		    DescribeInboundRule(analysis, L"{c3}") == L"equivalent_to_public;{p3}" &&
		    PrintInboundProfileAnalysis(analysis, AnalysisOutput::Summary)
		            .find(
		                L"  Equivalent to Public (Private or Domain rules that match a Public rule): 3\n"
		                L"   - Equivalent to Public only when the Local Subnet address keyword is ignored: 1\n") !=
		        std::wstring::npos;
		failures += expected ? 0 : 1;
		++permutations;
	} while (std::next_permutation(order.begin(), order.end()));
	Check(
	    permutations == 5040 && failures == 0,
	    "in every input order, only the rule without an exact match is counted as equivalent only when Local "
	    "Subnet is ignored");
}

//
// TestInboundDeletedRules
//
// Checks decision C: rules deleted earlier in the run are not analyzed, not matched as Public rules, and
// counted (inbound Allow and Allow-bypass rules only); the console prints the count only when it is not 0.
//
void
TestInboundDeletedRules()
{
	InboundTestRules rules;
	rules.Add(L"{d1}", L"Deleted private", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7001);
	rules.Add(L"{p1}", L"Deleted public", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7002);
	rules.Add(L"{c1}", L"Candidate 1", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::None, 7002);
	rules.Add(L"{p2}", L"Kept public", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7003).wFlags = 0;
	rules.Add(L"{p3}", L"Deleted twin", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7003);
	rules.Add(L"{c2}", L"Candidate 2", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::None, 7003);
	rules.Add(L"{d2}", L"Deleted bypass", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::None, 7004).Action =
	    FW_RULE_ACTION_ALLOW_BYPASS;
	rules.Add(L"{b1}", L"Deleted block", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7003).Action =
	    FW_RULE_ACTION_BLOCK;
	rules.Add(L"{o1}", L"Deleted outbound", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7003).Direction =
	    FW_DIR_OUT;
	auto normalized = rules.Normalize();
	for (auto& rule : normalized)
	{
		rule.is_rule_deleted = rule.rule_id.starts_with(L"{d") || rule.rule_id == L"{p1}" || rule.rule_id == L"{p3}" ||
		                       rule.rule_id == L"{b1}" || rule.rule_id == L"{o1}";
	}
	const auto analysis = AnalyzeInboundProfiles(normalized);
	Check(
	    analysis.excludedDeletedRuleCount == 4 && analysis.totalRuleCount == 3,
	    "deleted inbound Allow and Allow-bypass rules are counted as excluded; deleted Block and outbound rules "
	    "are not");
	Check(
	    DescribeInboundRule(analysis, L"{d1}") == L"(not analyzed)" &&
	        DescribeInboundRule(analysis, L"{p1}") == L"(not analyzed)" &&
	        DescribeInboundRule(analysis, L"{d2}") == L"(not analyzed)",
	    "deleted rules are not analyzed");
	Check(
	    DescribeInboundRule(analysis, L"{c1}") == L"includes_domain",
	    "a rule whose only match was deleted is not equivalent to Public");
	Check(
	    DescribeInboundRule(analysis, L"{c2}") == L"equivalent_to_public;{p2}",
	    "a deleted Public rule is not recorded as a match");
	const auto summary = PrintInboundProfileAnalysis(analysis, AnalysisOutput::Summary);
	Check(
	    summary.find(
	        L"Total Firewall rules allowing inbound connectivity: 3\n"
	        L"  Not analyzed because they were deleted earlier in this run: 4\n"
	        L"  Private profile only: 0\n") != std::wstring::npos,
	    "the console prints the excluded count after the total");
	Check(
	    PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose).find(L"deleted public") == std::wstring::npos,
	    "the verbose console does not list deleted rules");

	for (auto& rule : normalized)
	{
		rule.is_rule_deleted = false;
	}
	const auto kept = AnalyzeInboundProfiles(normalized);
	Check(
	    kept.excludedDeletedRuleCount == 0 &&
	        PrintInboundProfileAnalysis(kept, AnalysisOutput::Summary).find(L"Not analyzed") == std::wstring::npos,
	    "the console does not print the excluded count when it is 0");

	std::vector<NormalizedFirewallRule> only_deleted;
	only_deleted.emplace_back(&rules.fw_rules[0], FW_BINARY_VERSION_33);
	only_deleted[0].is_rule_deleted = true;
	Check(
	    PrintInboundProfileAnalysis(AnalyzeInboundProfiles(only_deleted), AnalysisOutput::Verbose) ==
	        L"\n  * Summary of inbound analysis of firewall rules:\n"
	        L"Total Firewall rules allowing inbound connectivity: 0\n"
	        L"  Not analyzed because they were deleted earlier in this run: 1\n",
	    "a store whose inbound rules were all deleted prints the total and the excluded count");
}

//
// TestFirewallProfileEnabledConsoleText
//
// Checks the Enabled setting of a firewall profile is worded as the Windows Firewall UI words it.
//
void
TestFirewallProfileEnabledConsoleText()
{
	Check(GetFirewallProfileEnabledConsoleText(1) == L"On", "Enabled 1 prints On");
	Check(GetFirewallProfileEnabledConsoleText(0) == L"Off", "Enabled 0 prints Off");
	Check(GetFirewallProfileEnabledConsoleText(2) == L"Not Configured", "Enabled 2 prints Not Configured");
	Check(
	    GetFirewallProfileEnabledConsoleText(7) == L"<Unknown Enabled value: 7>",
	    "an unknown positive Enabled value prints the value");
	Check(
	    GetFirewallProfileEnabledConsoleText(-1) == L"<Unknown Enabled value: -1>",
	    "an unknown negative Enabled value prints the value");
	Check(
	    GetFirewallProfileEnabledConsoleText(std::nullopt) == L"Unavailable",
	    "an Enabled value that could not be read prints Unavailable");
}

//
// TestInboundEquivalenceNoteText
//
// Checks the exact text of the Equivalent to Public note, and that PrintInboundProfileAnalysis prints it
// directly after the heading and before the total only when includeEquivalenceNote is true and
// totalRuleCount > 0.
//
void
TestInboundEquivalenceNoteText()
{
	const std::wstring expected =
	    L"\n"
	    L"Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to Public\n"
	    L"- Equivalent means the rules match on every setting except rule ID, name, description, schema version,\n"
	    L"  profiles, and enabled state; text settings are compared without regard to case, and only rules with the\n"
	    L"  same target (application, System, NT Service, or neither) are compared\n"
	    L"- Either rule may be disabled, so an equivalent rule is not necessarily allowed on the Public profile\n"
	    L"- When considering equivalency, Private profile comparisons also ignore the Local Subnet address keyword\n"
	    L"  (the security profile is not significantly different on-network or routed with > 1 hops in today's "
	    L"deployments)\n"
	    L"\n";
	Check(PrintInboundEquivalenceNote() == expected, "the note is the documented text with a blank line either side");

	const std::wstring heading = L"\n  * Summary of inbound analysis of firewall rules:\n";
	const std::vector<NormalizedFirewallRule> no_rules;
	const auto empty_analysis = AnalyzeInboundProfiles(no_rules);
	Check(
	    PrintInboundProfileAnalysis(empty_analysis, AnalysisOutput::Summary, true) ==
	        heading + L"Total Firewall rules allowing inbound connectivity: 0\n",
	    "a store with zero inbound rules omits the equivalence note even when includeEquivalenceNote is true");

	InboundTestRules rules;
	rules.Add(L"{n1}", L"Public App", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::Application, 7101);
	auto normalized = rules.Normalize();
	const auto analysis = AnalyzeInboundProfiles(normalized);
	for (const auto output : {AnalysisOutput::Summary, AnalysisOutput::Verbose})
	{
		Check(
		    PrintInboundProfileAnalysis(analysis, output, false).find(L"Note that if a Private") == std::wstring::npos,
		    "a store's inbound analysis omits the note when includeEquivalenceNote is false");
		const auto with_note = PrintInboundProfileAnalysis(analysis, output, true);
		Check(
		    with_note.starts_with(heading + expected + L"Total Firewall rules allowing inbound connectivity: 1\n"),
		    "the equivalence note prints directly after the heading and before the total when requested");
	}
}

//
// TestInboundConsoleText
//
// Checks the console text against the folded inbound section of -analyze-rules in COMMAND-LINE.md: the heading,
// summary, and group counts without -verbose (no Block count, no debug lines, zero counts left out where
// documented), the lists by target with -verbose, and that the not-installed line is never printed.
//
void
TestInboundConsoleText()
{
	const std::wstring heading = L"\n  * Summary of inbound analysis of firewall rules:\n";
	const std::vector<NormalizedFirewallRule> no_rules;
	const auto empty = PrintInboundProfileAnalysis(AnalyzeInboundProfiles(no_rules), AnalysisOutput::Verbose);
	Check(
	    empty == heading + L"Total Firewall rules allowing inbound connectivity: 0\n",
	    "a store with no inbound allow rules prints only the heading and the total");

	InboundTestRules rules;
	rules.Add(L"{r1}", L"Private App", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::Application, 7001);
	auto& domain_system = rules.Add(L"{r2}", L"Domain System", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::System, 7002);
	domain_system.wFlags = 0;
	domain_system.Action = FW_RULE_ACTION_ALLOW_BYPASS;
	domain_system.wszLocalUserAuthorizationList = rules.Text(L"O:LSD:(A;;CC;;;S-1-5-18)");
	rules.Add(L"{r3}", L"Public Service", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::Service, 7003);
	rules.Add(L"{r4}", L"Public None", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 7004).wFlags = 0;
	rules.Add(
	    L"{r5}",
	    L"Domain Private None",
	    FW_PROFILE_TYPE_DOMAIN | FW_PROFILE_TYPE_PRIVATE,
	    InboundTestTarget::None,
	    7004);
	rules.Add(L"{r6}", L"Private Subnet", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 7004)
	    .LocalAddresses.dwV6AddressKeywords = FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	auto normalized = rules.Normalize();
	// an earlier -analyze-rules phase may have marked the package missing; the inbound lists never say so
	normalized[0].missing_package_family_name = true;
	normalized[0].missing_package_id = true;
	const auto analysis = AnalyzeInboundProfiles(normalized);
	const auto summary = PrintInboundProfileAnalysis(analysis, AnalysisOutput::Summary);

	const std::wstring expected_summary =
	    heading +
	    L"Total Firewall rules allowing inbound connectivity: 6\n"
	    L"  Private profile only: 1\n"
	    L"  Domain profile (exclusive of the Public profile): 1\n"
	    L"  Public profiles (in combination with any other profile): 2\n"
	    L"  Equivalent to Public (Private or Domain rules that match a Public rule): 2\n"
	    L"   - Equivalent to Public only when the Local Subnet address keyword is ignored: 1\n"
	    L"\n"
	    L"Private profile only inbound allow rules: 1\n"
	    L"  Enabled rule count: 1\n"
	    L"  Disabled rule count: 0\n"
	    L"  Allow rule count: 1\n"
	    L"   - Targeting specific applications: 1\n"
	    L"   - Targeting System (drivers): 0\n"
	    L"   - Targeting an NT Service: 0\n"
	    L"\n"
	    L"Domain profile (exclusive of the Public profile) inbound allow rules: 1\n"
	    L"  Enabled rule count: 0\n"
	    L"  Disabled rule count: 1\n"
	    L"  Allow rule count: 0\n"
	    L"  Allow-bypass rule count: 1 (takes precedence over matching block rules)\n"
	    L"   - Targeting specific applications: 0\n"
	    L"   - Targeting System (drivers): 1\n"
	    L"   - Targeting an NT Service: 0\n"
	    L"   - Targeting an individual user: 1\n"
	    L"\n"
	    L"Public profiles (in combination with any other profile) inbound allow rules: 2\n"
	    L"  Enabled rule count: 1\n"
	    L"  Disabled rule count: 1\n"
	    L"  Allow rule count: 2\n"
	    L"   - Targeting specific applications: 0\n"
	    L"   - Targeting System (drivers): 0\n"
	    L"   - Targeting an NT Service: 1\n"
	    L"   - Targeting neither an application nor an NT Service: 1\n"
	    L"\n"
	    L"Equivalent to Public (Private or Domain rules that match a Public rule) inbound allow rules: 2\n"
	    L"  Enabled rule count: 2\n"
	    L"  Disabled rule count: 0\n"
	    L"  Allow rule count: 2\n"
	    L"   - Targeting specific applications: 0\n"
	    L"   - Targeting System (drivers): 0\n"
	    L"   - Targeting an NT Service: 0\n"
	    L"   - Targeting neither an application nor an NT Service: 2\n";
	Check(summary == expected_summary, "the console summary is the documented layout and counts");
	if (summary != expected_summary)
	{
		std::printf("Expected:\n%ls\nActual:\n%ls\n", expected_summary.c_str(), summary.c_str());
	}

	const auto verbose = PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose);
	for (const auto& text : {summary, verbose})
	{
		Check(
		    text.find(L"Block") == std::wstring::npos && text.find(L"block rule count") == std::wstring::npos,
		    "the console has no Block count");
		Check(text.find(L"<<-->>") == std::wstring::npos, "the console has no debug lines");
		Check(text.find(L"Analysis if") == std::wstring::npos, "the heading says Analysis of");
		Check(
		    text.find(L"not installed") == std::wstring::npos,
		    "the inbound output never prints the not-installed line");
		Check(
		    text.find(L"matched a Public rule") == std::wstring::npos,
		    "the fourth group is Equivalent to Public, not the old name");
	}
	Check(summary.find(L"Rule Name:") == std::wstring::npos, "the console summary lists no rules");

	// removing the verbose lines from the verbose text leaves the summary
	std::wstring verbose_without_lists;
	size_t line_start = 0;
	while (line_start < verbose.size())
	{
		const auto line_end = verbose.find(L'\n', line_start);
		const auto line = verbose.substr(line_start, line_end + 1 - line_start);
		line_start = line_end + 1;
		const bool rule_line = line.starts_with(L"       ") && line.find(L" : Rule Name: ") != std::wstring::npos;
		if (!line.starts_with(L"    Rules ") && !rule_line && !line.starts_with(L"           "))
		{
			verbose_without_lists += line;
		}
	}
	Check(verbose_without_lists == summary, "the verbose console adds only the rule lists to the summary");

	const auto block = [&](size_t index, size_t counter)
	{
		const auto& rule = normalized[index];
		return FormatRuleContents(rule, counter, GetRuleContentFields(rule), MissingPackageNotice::Omit);
	};
	const std::wstring allow = L"           Action: Allow (matching block rules take precedence)\n";
	Check(
	    AppearsInOrder(
	        verbose,
	        {L"\nPrivate profile only inbound allow rules: 1\n",
	         L"\n    Rules targeting specific applications:\n" + block(0, 1) + allow + L"           Status: Enabled\n",
	         L"\nDomain profile (exclusive of the Public profile) inbound allow rules: 1\n",
	         L"\n    Rules targeting System (drivers):\n" + block(1, 1) +
	             L"           Action: Allow bypass (takes precedence over matching block rules)\n"
	             L"           Status: Disabled\n",
	         L"\nPublic profiles (in combination with any other profile) inbound allow rules: 2\n",
	         L"\n    Rules targeting an NT Service:\n" + block(2, 1) + allow + L"           Status: Enabled\n" +
	             L"    Rules not targeting an application or service:\n" + block(3, 1) + allow +
	             L"           Status: Disabled\n",
	         L"\nEquivalent to Public (Private or Domain rules that match a Public rule) inbound allow rules: 2\n",
	         L"\n    Rules not targeting an application or service:\n" + block(4, 1) + allow +
	             L"           Status: Enabled\n"
	             L"           Equivalent to Public rules: 1\n"
	             L"             - Rule Name: public none, RuleId: {r4}, Disabled\n" +
	             block(5, 2) + allow +
	             L"           Status: Enabled\n"
	             L"           Equivalent to Public rules: 1\n"
	             L"             - Rule Name: public none, RuleId: {r4}, Disabled, matches only when the Local Subnet "
	             L"address keyword is ignored\n"}) &&
	        verbose.ends_with(L"address keyword is ignored\n"),
	    "the verbose console lists each group's rules by target, numbered from 1 in each list, with the action, "
	    "status, and matches");
	Check(
	    block(4, 1).starts_with(L"       1 : Rule Name: domain private none\n           Description: ") &&
	        block(4, 1).find(L"\n           Protocol: TCP\n") != std::wstring::npos &&
	        block(4, 1).find(L"\n           Local Ports: 7004\n") != std::wstring::npos,
	    "the verbose rule lines are the -analyze-rules rule lines");
}

//
// TestEscapedConsoleText
//
// Checks GetEscapedConsoleText against the escape set in JSON-OUTPUT.md, "Console and JSON agreement": line
// feed, carriage return, and tab print as \n, \r, and \t; other C0 controls, U+007F-U+009F, and U+2028/U+2029 print
// as \uXXXX with uppercase hex; backslashes, non-ASCII text, and Unicode format characters print unchanged.
//
void
TestEscapedConsoleText()
{
	Check(GetEscapedConsoleText(L"").empty(), "empty text escapes to empty text");

	const std::wstring_view unchanged[]{
	    L"Core Networking - DNS (UDP-Out)",
	    L"C:\\Program Files\\Contoso\\app.exe",
	    L"%SystemRoot%\\System32\\svchost.exe",
	    L"\\\\server\\share\\app.exe",
	    L"a literal \\n, \\r, \\t, and \\u000A are not control characters",
	    L"~ printable ASCII ends at the tilde",
	    L"\u00a0no-break space, \u00e9t\u00e9, \u03a9, \u4e2d\u6587, \U0001F600",
	    L"\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069 bidirectional marks",
	    L"\u200b\u200c\u200d\ufeff\u00ad\u061c format characters",
	    L"\u2027 and \u202a are next to the separators",
	    L"@FirewallAPI.dll,-25427"};
	for (size_t index = 0; index < std::size(unchanged); ++index)
	{
		Check(
		    GetEscapedConsoleText(unchanged[index]) == unchanged[index],
		    std::format("text with nothing to escape prints unchanged (case {})", index).c_str());
	}

	const std::pair<std::wstring_view, std::wstring_view> escaped[]{
	    {L"\n", L"\\n"},
	    {L"\r", L"\\r"},
	    {L"\t", L"\\t"},
	    {L"Rule\r\nForged line", L"Rule\\r\\nForged line"},
	    {L"\x01", L"\\u0001"},
	    {L"\x08", L"\\u0008"},
	    {L"\x0b", L"\\u000B"},
	    {L"\x0c", L"\\u000C"},
	    {L"\x1b[2J", L"\\u001B[2J"},
	    {L"\x1f", L"\\u001F"},
	    {L"\x7f", L"\\u007F"},
	    {L"\x80", L"\\u0080"},
	    {L"\x85", L"\\u0085"},
	    {L"\x9b", L"\\u009B"},
	    {L"\x9f", L"\\u009F"},
	    {L"\u2028", L"\\u2028"},
	    {L"\u2029", L"\\u2029"},
	    {L"C:\\a\tb\\c.exe", L"C:\\a\\tb\\c.exe"},
	    {L"\u202e\x1b\u4e2d\n", L"\u202e\\u001B\u4e2d\\n"}};
	for (const auto& [text, expected] : escaped)
	{
		const auto actual = GetEscapedConsoleText(text);
		Check(actual == expected, "a control character prints as its documented escape");
		if (actual != expected)
		{
			std::printf("  expected '%ls', got '%ls'\n", std::wstring{expected}.c_str(), actual.c_str());
		}
	}

	constexpr wchar_t embedded_null[]{L'a', L'\0', L'b'};
	Check(
	    GetEscapedConsoleText(std::wstring_view{embedded_null, std::size(embedded_null)}) == L"a\\u0000b",
	    "a NUL inside the text prints as \\u0000 and the text after it still prints");
	constexpr wchar_t trailing_null[]{L'a', L'b', L'\0'};
	Check(
	    GetEscapedConsoleText(std::wstring_view{trailing_null, std::size(trailing_null)}) == L"ab\\u0000",
	    "a NUL at the end of the view prints as \\u0000");
	Check(
	    GetEscapedConsoleText(std::wstring_view{embedded_null, 1}) == L"a",
	    "only the characters in the view are printed");

	// every UTF-16 code unit: each documented character prints as its escape, and every other one is unchanged
	constexpr std::wstring_view hex_digits = L"0123456789ABCDEF";
	size_t wrong_characters = 0;
	for (uint32_t code = 0; code <= 0xFFFF; ++code)
	{
		const auto ch = static_cast<wchar_t>(code);
		const bool control = code < 0x20 || (code >= 0x7F && code <= 0x9F) || code == 0x2028 || code == 0x2029;
		std::wstring expected{ch};
		if (code == L'\n' || code == L'\r' || code == L'\t')
		{
			expected = code == L'\n' ? L"\\n" : code == L'\r' ? L"\\r" : L"\\t";
		}
		else if (control)
		{
			expected = L"\\u";
			for (const auto shift : {12u, 8u, 4u, 0u})
			{
				expected += hex_digits[(code >> shift) & 0xF];
			}
		}
		if (GetEscapedConsoleText(std::wstring_view{&ch, 1}) != expected)
		{
			++wrong_characters;
			if (wrong_characters <= 5)
			{
				std::printf(
				    "  U+%04X prints as '%ls'\n",
				    code,
				    GetEscapedConsoleText(std::wstring_view{&ch, 1}).c_str());
			}
		}
	}
	Check(wrong_characters == 0, "exactly the documented characters are escaped, each in its documented form");
}

// whether a test rule's text holds console control characters
enum class RuleTextKind : uint8_t
{
	Hostile,
	Benign
};

// the control characters a hostile rule adds; lowercase so normalized (lowercase) names print it the same way
constexpr std::wstring_view HostileSuffix = L"\r\nforged: line\n\x1b[2j\u2028\x85\x7f\tend";
constexpr std::wstring_view EscapedHostileSuffix = L"\\r\\nforged: line\\n\\u001B[2j\\u2028\\u0085\\u007F\\tend";
// the same text with each control character replaced by a space, so the printed fields have the same shape
constexpr std::wstring_view BenignSuffix = L"  forged: line  [2j    end";

//
// GetRuleText
//
// Parameters:
//   base [in] - the start of the text
//   kind [in] - whether to add control characters
//
// Returns:
//   base followed by HostileSuffix or BenignSuffix.
//
std::wstring
GetRuleText(std::wstring_view base, RuleTextKind kind)
{
	return std::wstring{base} + std::wstring{kind == RuleTextKind::Hostile ? HostileSuffix : BenignSuffix};
}

//
// GetLineCount
//
// Returns:
//   The number of line feeds in text: the number of console lines it prints.
//
size_t
GetLineCount(std::wstring_view text)
{
	return static_cast<size_t>(std::ranges::count(text, L'\n'));
}

//
// GetUnescapedControlCount
//
// Returns:
//   The number of characters in text, other than line feed, that GetEscapedConsoleText must escape.
//
size_t
GetUnescapedControlCount(std::wstring_view text)
{
	return static_cast<size_t>(std::ranges::count_if(
	    text,
	    [](wchar_t ch)
	    {
		    return ch != L'\n' && (ch < 0x20 || (ch >= 0x7F && ch <= 0x9F) || ch == 0x2028 || ch == 0x2029);
	    }));
}

//
// GetSubstringCount
//
// Returns:
//   The number of times piece appears in text, not overlapping.
//
size_t
GetSubstringCount(std::wstring_view text, std::wstring_view piece)
{
	size_t count = 0;
	for (auto position = text.find(piece); position != std::wstring_view::npos;
	     position = text.find(piece, position + piece.size()))
	{
		++count;
	}
	return count;
}

//
// CheckNoForgedLines
//
// Checks that console text printed from hostile rules has the same lines as the text printed from the matching
// benign rules, no control character other than the line feeds the printer writes, and at least min_escapes
// escaped copies of the hostile text.
//
// Parameters:
//   printer     [in] - the printer the texts are from, for the failure messages
//   hostile     [in] - the text printed from the hostile rules
//   benign      [in] - the text printed from the benign rules
//   min_escapes [in] - the fewest escaped copies of HostileSuffix the hostile text must hold
//
void
CheckNoForgedLines(
    std::string_view printer, const std::wstring& hostile, const std::wstring& benign, size_t min_escapes)
{
	Check(
	    GetLineCount(hostile) == GetLineCount(benign),
	    std::format("{}: control characters in rule text add no console lines", printer).c_str());
	Check(
	    GetUnescapedControlCount(hostile) == 0,
	    std::format("{}: no control character in rule text reaches the console", printer).c_str());
	Check(
	    GetSubstringCount(hostile, EscapedHostileSuffix) >= min_escapes,
	    std::format("{}: the rule text prints with its control characters escaped", printer).c_str());
	if (GetLineCount(hostile) != GetLineCount(benign) || GetUnescapedControlCount(hostile) != 0)
	{
		std::printf("  %.*s printed:\n%ls\n", static_cast<int>(printer.size()), printer.data(), hostile.c_str());
	}
}

//
// TestRuleTextCannotForgeConsoleLines
//
// Checks SDL-1 end to end: a rule whose name, rule ID, description, or application path holds CR, LF, and other
// control characters prints no extra console lines from PrintRule, FormatRuleContents, RuleConsoleLabel, or the
// rule label in the application, user-owner, and duplicate analyses.
//
void
TestRuleTextCannotForgeConsoleLines()
{
	std::array<std::wstring, 2> texts[4];
	for (const auto kind : {RuleTextKind::Hostile, RuleTextKind::Benign})
	{
		const auto index = static_cast<size_t>(kind);
		texts[0][index] = GetRuleText(L"Evil Name", kind);
		texts[1][index] = GetRuleText(L"{evil-id}", kind);
		texts[2][index] = GetRuleText(L"Evil Description", kind);
		texts[3][index] = GetRuleText(L"C:\\evil\\app.exe", kind);
	}
	const auto text_of = [&](size_t field, RuleTextKind kind)
	{
		return texts[field][static_cast<size_t>(kind)].data();
	};
	constexpr auto hostile = RuleTextKind::Hostile;
	constexpr auto benign = RuleTextKind::Benign;

	// PrintRule and FormatRuleContents
	{
		std::array<FW_RULE, 2> fw_rules{};
		std::array<std::wstring, 2> printed;
		std::array<std::wstring, 2> contents;
		for (const auto kind : {hostile, benign})
		{
			const auto index = static_cast<size_t>(kind);
			fw_rules[index] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
			fw_rules[index].wszName = text_of(0, kind);
			fw_rules[index].wszRuleId = text_of(1, kind);
			fw_rules[index].wszDescription = text_of(2, kind);
			fw_rules[index].wszLocalApplication = text_of(3, kind);
			const NormalizedFirewallRule rule{&fw_rules[index], FW_BINARY_VERSION_33};
			printed[index] = rule.PrintRule();
			contents[index] = FormatRuleContents(rule, 1, GetRuleContentFields(rule), MissingPackageNotice::Omit);
		}
		CheckNoForgedLines("PrintRule", printed[0], printed[1], 4);
		const auto fields = ParsePrintedRule(printed[0]);
		Check(
		    ValueOf(fields, L"Rule Name") == std::wstring{L"Evil Name"} + std::wstring{EscapedHostileSuffix} &&
		        ValueOf(fields, L"Rule ID") == std::wstring{L"{evil-id}"} + std::wstring{EscapedHostileSuffix} &&
		        ValueOf(fields, L"Description") ==
		            std::wstring{L"Evil Description"} + std::wstring{EscapedHostileSuffix},
		    "PrintRule prints the escaped name, rule ID, and description on their own lines");
		CheckNoForgedLines("FormatRuleContents", contents[0], contents[1], 3);
		Check(
		    contents[0].starts_with(
		        std::wstring{L"       1 : Rule Name: evil name"} + std::wstring{EscapedHostileSuffix} + L'\n'),
		    "FormatRuleContents prints the escaped rule name on the rule's first line");
	}

	// RuleConsoleLabel, with a name and with only a rule ID
	CheckNoForgedLines(
	    "RuleConsoleLabel",
	    RuleConsoleLabel(text_of(0, hostile), text_of(1, hostile)) + RuleConsoleLabel(L"", text_of(1, hostile)),
	    RuleConsoleLabel(text_of(0, benign), text_of(1, benign)) + RuleConsoleLabel(L"", text_of(1, benign)),
	    2);
	Check(
	    RuleConsoleLabel(text_of(0, hostile), text_of(1, hostile)) ==
	        std::wstring{L"[Rule Name:  Evil Name"} + std::wstring{EscapedHostileSuffix} + L']',
	    "RuleConsoleLabel prints the escaped name");
	Check(
	    RuleConsoleLabel(nullptr, text_of(1, hostile)) ==
	        std::wstring{L"[(no Rule Name) RuleId:  {evil-id}"} + std::wstring{EscapedHostileSuffix} + L']',
	    "RuleConsoleLabel prints the escaped rule ID when the rule has no name");

	// the application analysis: every list that prints an application path and a rule label
	{
		std::array<std::wstring, 2> printed;
		for (const auto kind : {hostile, benign})
		{
			const ApplicationRuleFinding named{
			    .ruleId = text_of(1, kind),
			    .name = text_of(0, kind),
			    .application = text_of(3, kind),
			    .reason = ApplicationFindingReason::FileLookupFailed,
			    .error = HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
			    .displayName = text_of(0, kind),
			    .failureText = "Failed to find the file (0x80070003)",
			    .packageIdentity = std::nullopt};
			auto unnamed = named;
			unnamed.name = nullptr;
			unnamed.displayName = L"";
			ApplicationAnalysis analysis;
			analysis.applicationRuleCount = 6;
			analysis.missingApplicationRules = {named, unnamed};
			analysis.serviceProfileVariableRules = {named, unnamed};
			analysis.uncheckedApplicationRules = {named, unnamed};
			printed[static_cast<size_t>(kind)] = PrintApplicationAnalysis(analysis, AnalysisOutput::Verbose);
		}
		CheckNoForgedLines("PrintApplicationAnalysis", printed[0], printed[1], 12);
	}

	// the user-owner analysis: the owner SID, the domain and user, and the rule label
	{
		std::array<std::wstring, 2> printed;
		for (const auto kind : {hostile, benign})
		{
			UserOwnerAnalysis analysis;
			analysis.localProfileCheck = LocalProfileCheck::Completed;
			analysis.localUserOwnerRuleCount = 2;
			analysis.unresolvedSidRules.push_back(
			    {.ruleId = text_of(1, kind),
			     .name = text_of(0, kind),
			     .localUserOwnerSid = text_of(2, kind),
			     .reason = UserOwnerResolveFailure::InvalidSidString,
			     .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID),
			     .displayName = text_of(0, kind),
			     .failureText = "ConvertStringSidToSidW failed (0x80070539)",
			     .packageIdentity = std::nullopt});
			analysis.missingLocalProfileRules.push_back(
			    {.ruleId = text_of(1, kind),
			     .name = nullptr,
			     .localUserOwnerSid = text_of(2, kind),
			     .domain = text_of(3, kind),
			     .user = text_of(0, kind),
			     .displayName = L"",
			     .packageIdentity = std::nullopt});
			printed[static_cast<size_t>(kind)] = PrintUserOwnerAnalysis(analysis, AnalysisOutput::Verbose);
		}
		CheckNoForgedLines("PrintUserOwnerAnalysis", printed[0], printed[1], 6);
	}

	// the duplicate analysis: the first rule's name and application path
	{
		std::array<std::wstring, 2> printed;
		wchar_t rule_ids[2][8]{L"{dup-1}", L"{dup-2}"};
		for (const auto kind : {hostile, benign})
		{
			std::vector<FW_RULE> fw_rules;
			for (auto& rule_id : rule_ids)
			{
				auto fw_rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
				fw_rule.wszName = text_of(0, kind);
				fw_rule.wszRuleId = rule_id;
				fw_rule.wszLocalApplication = text_of(3, kind);
				fw_rules.push_back(fw_rule);
			}
			auto rules = NormalizeRules(fw_rules);
			const auto analysis = AnalyzeDuplicateRules(rules);
			Check(analysis.duplicateSets.size() == 1, "rules that differ only in rule ID are duplicates");
			printed[static_cast<size_t>(kind)] = PrintDuplicateAnalysis(analysis, AnalysisOutput::Verbose);
		}
		CheckNoForgedLines("PrintDuplicateAnalysis", printed[0], printed[1], 2);
	}
}

//
// TestInboundRuleTextCannotForgeConsoleLines
//
// Checks SDL-1 for the inbound section of -analyze-rules -verbose: a rule's name, description, and application
// path, and the name and rule ID of each Public rule it matches, print escaped, so a hostile rule adds no
// console lines.
//
void
TestInboundRuleTextCannotForgeConsoleLines()
{
	std::array<std::wstring, 2> printed;
	for (const auto kind : {RuleTextKind::Hostile, RuleTextKind::Benign})
	{
		InboundTestRules rules;
		const auto application = rules.Text(GetRuleText(L"C:\\evil\\app.exe", kind).c_str());
		auto& candidate = rules.Add(
		    GetRuleText(L"{candidate}", kind).c_str(),
		    GetRuleText(L"Candidate", kind).c_str(),
		    FW_PROFILE_TYPE_DOMAIN,
		    InboundTestTarget::Application,
		    7000);
		candidate.wszDescription = rules.Text(GetRuleText(L"Candidate description", kind).c_str());
		candidate.wszLocalApplication = application;
		auto& public_rule = rules.Add(
		    GetRuleText(L"{public}", kind).c_str(),
		    GetRuleText(L"Public", kind).c_str(),
		    FW_PROFILE_TYPE_PUBLIC,
		    InboundTestTarget::Application,
		    7000);
		public_rule.wszLocalApplication = application;
		const auto normalized = rules.Normalize();
		const auto analysis = AnalyzeInboundProfiles(normalized);
		Check(
		    analysis.Group(InboundProfileClassification::EquivalentToPublic).RuleCount() == 1 &&
		        analysis.Group(InboundProfileClassification::EquivalentToPublic).rules[0].matchedPublicRules.size() ==
		            1,
		    "the hostile Domain rule matches the hostile Public rule");
		printed[static_cast<size_t>(kind)] = PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose);
	}
	// each rule's name and application, the candidate's description, and the matched Public rule's name and ID
	CheckNoForgedLines("PrintInboundProfileAnalysis", printed[0], printed[1], 7);
	Check(
	    printed[0].find(
	        std::wstring{L"             - Rule Name: public"} + std::wstring{EscapedHostileSuffix} +
	        L", RuleId: {public}" + std::wstring{EscapedHostileSuffix} + L", Enabled\n") != std::wstring::npos,
	    "the matched Public rule's name and rule ID print escaped on one line");
}

//
// FakeStringResources
//
// A StringResourceLoader over synthetic modules, so string resource references resolve without loading a DLL.
// Paths: one containing "%FAIL%" fails to expand, "%EMPTY%" expands to nothing, and "%DIR%" expands to
// "C:\Fake". Modules: an expanded path naming no module fails to load, and "C:\Fake\null.dll" loads as a null
// module. Strings: an ID the module has no string for is not found. Counts every call, records the last path and
// ID asked for, and counts each module released when its last copy is destroyed.
//
struct FakeStringResources
{
	struct Module
	{
		std::wstring expandedPath;
		std::vector<std::pair<UINT, std::wstring>> strings;
	};

	std::deque<Module> modules;
	size_t expandCalls{};
	size_t loadCalls{};
	size_t stringCalls{};
	size_t loaded{};
	size_t released{};
	// false once loadString is called after every module handed out was released
	bool loadedForEveryString{true};
	std::wstring lastPath;
	std::optional<UINT> lastId;
	bool throwFromExpand{};
	bool throwFromString{};
	StringResourceLoader loader;

	FakeStringResources()
	{
		loader.expandPath = [this](const std::wstring& path, std::wstring& expanded) -> HRESULT
		{
			++expandCalls;
			lastPath = path;
			if (throwFromExpand)
			{
				throw std::bad_alloc{};
			}
			if (path.find(L"%FAIL%") != std::wstring::npos)
			{
				return HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND);
			}
			if (path == L"%EMPTY%")
			{
				expanded.clear();
				return S_OK;
			}
			expanded = path;
			if (const auto dir = expanded.find(L"%DIR%"); dir != std::wstring::npos)
			{
				expanded.replace(dir, 5, L"C:\\Fake");
			}
			return S_OK;
		};
		loader.loadModuleAsDataFile = [this](const std::wstring& expanded, StringResourceModule& module) -> HRESULT
		{
			++loadCalls;
			if (expanded == L"C:\\Fake\\null.dll")
			{
				module.reset();
				return S_OK;
			}
			for (auto& entry : modules)
			{
				if (entry.expandedPath == expanded)
				{
					++loaded;
					module = StringResourceModule{&entry, [this](void*) noexcept { ++released; }};
					return S_OK;
				}
			}
			return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
		};
		loader.loadString = [this](HMODULE module, UINT id, std::wstring& text) -> HRESULT
		{
			++stringCalls;
			lastId = id;
			loadedForEveryString = loadedForEveryString && released < loaded;
			if (throwFromString)
			{
				throw std::bad_alloc{};
			}
			const auto* entry = static_cast<const Module*>(static_cast<void*>(module));
			for (const auto& [string_id, string] : entry->strings)
			{
				if (string_id == id)
				{
					text = string;
					return S_OK;
				}
			}
			return HRESULT_FROM_WIN32(ERROR_RESOURCE_NAME_NOT_FOUND);
		};
	}

	FakeStringResources(const FakeStringResources&) = delete;
	FakeStringResources&
	operator=(const FakeStringResources&) = delete;

	void
	Add(std::wstring_view expanded_path, UINT id, std::wstring text)
	{
		auto entry = std::ranges::find(modules, expanded_path, &Module::expandedPath);
		if (entry == modules.end())
		{
			entry = modules.insert(modules.end(), Module{std::wstring{expanded_path}, {}});
		}
		entry->strings.emplace_back(id, std::move(text));
	}

	size_t
	Calls() const noexcept
	{
		return expandCalls + loadCalls + stringCalls;
	}

	void
	ResetCounts() noexcept
	{
		expandCalls = loadCalls = stringCalls = loaded = released = 0;
		loadedForEveryString = true;
		lastPath.clear();
		lastId.reset();
	}

	RuleTextResolution
	Resolve(PCWSTR raw) const
	{
		return GetResolvedRuleText(raw, loader);
	}

	RuleTextResolver
	Resolver() const
	{
		return [this](PCWSTR raw)
		{
			return GetResolvedRuleText(raw, loader);
		};
	}
};

// resolves to "Mixed\r\nCase Name": mixed case and a CR/LF, so the console's lowercase escaped name and the
// JSON's original-case text can both be checked against the same stored result
wchar_t g_text_mixed_name[] = L"@%DIR%\\res.dll,-100";
wchar_t g_text_missing_dll[] = L"@%DIR%\\missing.dll,-200";
wchar_t g_text_not_found[] = L"@%DIR%\\res.dll,999";
wchar_t g_text_mixed_description[] = L"@%DIR%\\res.dll,-121";
wchar_t g_text_plain_name[] = L"Plain Name";

//
// AddRuleTextStrings
//
// Adds the synthetic modules and strings the rule text tests resolve: C:\Fake\res.dll, C:\Fake\other.dll, and
// C:\Fake\a,b.dll (a path with a comma).
//
void
AddRuleTextStrings(FakeStringResources& fake)
{
	fake.Add(L"C:\\Fake\\res.dll", 100, L"Mixed\r\nCase Name");
	fake.Add(L"C:\\Fake\\res.dll", 101, std::wstring(L"before\0after", 12));
	fake.Add(L"C:\\Fake\\res.dll", 102, std::wstring(5000, L'x') + L"end");
	fake.Add(L"C:\\Fake\\res.dll", 103, L"");
	fake.Add(L"C:\\Fake\\res.dll", 110, L"Mixed\r\nCase App");
	fake.Add(L"C:\\Fake\\res.dll", 120, L"Mixed\r\nCase Inbound");
	fake.Add(L"C:\\Fake\\res.dll", 121, L"Mixed\r\nCase Description");
	fake.Add(L"C:\\Fake\\res.dll", 130, L"Shared Name");
	fake.Add(L"C:\\Fake\\res.dll", 140, L"@%DIR%\\missing.dll,9");
	fake.Add(L"C:\\Fake\\res.dll", 0, L"zero");
	fake.Add(L"C:\\Fake\\res.dll", 1001, L"one thousand one");
	fake.Add(L"C:\\Fake\\res.dll", 65535, L"largest");
	fake.Add(L"C:\\Fake\\other.dll", 131, L"SHARED name");
	fake.Add(L"C:\\Fake\\a,b.dll", 7, L"comma path");
}

//
// GetNormalizedRulesWithResolver
//
// Parameters:
//   fw_rules [in] - the rules to normalize; they must outlive the result, which points into them
//   resolver [in] - resolves each rule's name and description
//
// Returns:
//   One NormalizedFirewallRule per rule, in the same order.
//
std::vector<NormalizedFirewallRule>
GetNormalizedRulesWithResolver(const std::vector<FW_RULE>& fw_rules, const RuleTextResolver& resolver)
{
	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fw_rule : fw_rules)
	{
		rules.emplace_back(&fw_rule, FW_BINARY_VERSION_33, resolver);
	}
	return rules;
}

//
// DescribeResolution
//
// Returns:
//   The resolution as one line for comparison: "absent", "plain <text>", "appx <text>", "resolved <text>", or
//   "failed <raw> <failure> <error>", with the failure as invalid, expand, load, or string.
//
std::wstring
DescribeResolution(const RuleTextResolution& resolution)
{
	constexpr PCWSTR failures[]{L"none", L"invalid", L"expand", L"load", L"string"};
	switch (resolution.status)
	{
	case RuleTextStatus::Absent:
		return resolution.raw.has_value() || resolution.resolved.has_value() ? L"absent with text" : L"absent";
	case RuleTextStatus::NotIndirect:
		return L"plain " + resolution.resolved.value_or(L"<no resolved text>");
	case RuleTextStatus::AppxResource:
		return L"appx " + resolution.resolved.value_or(L"<no resolved text>");
	case RuleTextStatus::Resolved:
		return L"resolved " + resolution.resolved.value_or(L"<no resolved text>");
	case RuleTextStatus::Failed:
		return std::format(
		    L"failed {} {} {:#x}{}",
		    resolution.raw.value_or(L"<no raw text>"),
		    failures[static_cast<size_t>(resolution.failure)],
		    static_cast<uint32_t>(resolution.error),
		    resolution.resolved.has_value() ? L" with resolved text" : L"");
	}
	return L"<unknown status>";
}

//
// DescribeRuleText
//
// Returns:
//   The name's and the description's DescribeResolution, separated by " / ".
//
std::wstring
DescribeRuleText(const RuleText& rule_text)
{
	return DescribeResolution(rule_text.name) + L" / " + DescribeResolution(rule_text.description);
}

//
// TestResolvedRuleTextStatuses
//
// Checks GetResolvedRuleText for absent, plain, empty, and AppX text (no loader call), and for references that
// resolve: the text keeps its case, an embedded NUL, and its full length, an empty string is resolved, the
// path and ID are the ones in the reference, and the module is released once the string is copied.
//
void
TestResolvedRuleTextStatuses()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);

	const auto absent = fake.Resolve(nullptr);
	Check(
	    absent.status == RuleTextStatus::Absent && !absent.raw.has_value() && !absent.resolved.has_value() &&
	        absent.failure == RuleTextFailure::None && absent.error == S_OK,
	    "a null field is absent, with no raw or resolved text");
	Check(GetRuleTextForConsole(absent) == FirewallRuleNoValueText, "an absent field prints as (none)");

	for (const PCWSTR plain : {L"Plain Name", L"", L" @%DIR%\\res.dll,100", L"name@%DIR%\\res.dll,100"})
	{
		const auto resolution = fake.Resolve(plain);
		Check(
		    resolution.status == RuleTextStatus::NotIndirect && resolution.raw == plain &&
		        resolution.resolved == plain && resolution.failure == RuleTextFailure::None &&
		        resolution.error == S_OK,
		    "text not starting with '@' is not indirect and resolves to itself");
	}
	Check(
	    GetRuleTextForConsole(fake.Resolve(L"")) == FirewallRuleEmptyText,
	    "empty plain text prints as (empty), not as an absent field");

	constexpr PCWSTR appx = L"@{Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe?ms-resource://Contoso.App/Resources/Name}";
	const auto appx_resolution = fake.Resolve(appx);
	Check(
	    appx_resolution.status == RuleTextStatus::AppxResource && appx_resolution.raw == appx &&
	        appx_resolution.resolved == appx && appx_resolution.failure == RuleTextFailure::None &&
	        GetRuleTextFailureMarker(appx_resolution).empty(),
	    "an AppX resource reference is not resolved and has no diagnostic");
	Check(fake.Calls() == 0, "plain, empty, and AppX text never call the loader");

	const auto resolved = fake.Resolve(g_text_mixed_name);
	Check(
	    resolved.status == RuleTextStatus::Resolved && resolved.raw == g_text_mixed_name &&
	        resolved.resolved == L"Mixed\r\nCase Name" && resolved.failure == RuleTextFailure::None &&
	        resolved.error == S_OK,
	    "a reference resolves to the string in its original case, keeping the raw text");
	Check(
	    fake.lastPath == L"%DIR%\\res.dll" && fake.lastId == 100u && fake.expandCalls == 1 && fake.loadCalls == 1 &&
	        fake.stringCalls == 1,
	    "the path before the last comma is expanded and the ID after it, without its '-', is loaded");
	Check(
	    fake.loadedForEveryString && fake.loaded == 1 && fake.released == 1,
	    "the string is copied while the module is loaded, and the module is released afterwards");
	Check(GetRuleTextForConsole(resolved) == L"Mixed\r\nCase Name", "the console text is the resolved text");
	Check(GetRuleTextFailureMarker(resolved).empty(), "a resolved text has no failure marker");

	const auto with_nul = fake.Resolve(L"@%DIR%\\res.dll,-101");
	Check(
	    with_nul.status == RuleTextStatus::Resolved && with_nul.resolved.has_value() &&
	        with_nul.resolved->size() == 12 && with_nul.resolved.value() == std::wstring(L"before\0after", 12),
	    "a string with an embedded NUL keeps its full length");
	const auto long_text = fake.Resolve(L"@%DIR%\\res.dll,-102");
	Check(
	    long_text.status == RuleTextStatus::Resolved && long_text.resolved.has_value() &&
	        long_text.resolved->size() == 5003 && long_text.resolved->ends_with(L"xend"),
	    "a long string is not truncated");
	const auto empty_string = fake.Resolve(L"@%DIR%\\res.dll,-103");
	Check(
	    empty_string.status == RuleTextStatus::Resolved && empty_string.resolved == L"" &&
	        GetRuleTextForConsole(empty_string) == FirewallRuleEmptyText,
	    "an empty string from the module is resolved, and prints as (empty)");
	Check(fake.released == fake.loaded, "every module loaded is released");
}

//
// TestResolvedRuleTextFailureCodes
//
// Checks each failure GetResolvedRuleText reports, with the error of the call that failed; that an invalid
// reference is reported before any loader call, even when the path would fail to expand; the stable failure
// codes and the console marker; and that an exception from a loader call propagates, releasing the module.
//
void
TestResolvedRuleTextFailureCodes()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	const auto failed_with = [](const RuleTextResolution& resolution, RuleTextFailure failure, HRESULT error)
	{
		return resolution.status == RuleTextStatus::Failed && resolution.failure == failure &&
		       resolution.error == error && !resolution.resolved.has_value() && resolution.raw.has_value();
	};

	const auto expansion = fake.Resolve(L"@%FAIL%\\res.dll,-100");
	Check(
	    failed_with(expansion, RuleTextFailure::PathExpansionFailed, HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND)) &&
	        expansion.raw == L"@%FAIL%\\res.dll,-100" && fake.loadCalls == 0 && fake.stringCalls == 0,
	    "a path that cannot be expanded fails with the expansion's error, before loading anything");
	fake.ResetCounts();
	Check(
	    failed_with(fake.Resolve(L"@%EMPTY%,-100"), RuleTextFailure::PathExpansionFailed, E_UNEXPECTED) &&
	        fake.loadCalls == 0,
	    "a path that expands to nothing fails as a path expansion with E_UNEXPECTED");

	fake.ResetCounts();
	Check(
	    failed_with(
	        fake.Resolve(L"@%DIR%\\missing.dll,-100"),
	        RuleTextFailure::DllLoadFailed,
	        HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) &&
	        fake.stringCalls == 0,
	    "a module that cannot be loaded fails with the load's error, before loading the string");
	fake.ResetCounts();
	Check(
	    failed_with(fake.Resolve(L"@%DIR%\\null.dll,-100"), RuleTextFailure::DllLoadFailed, E_UNEXPECTED) &&
	        fake.stringCalls == 0,
	    "a load that succeeds without a module fails as a module load with E_UNEXPECTED");

	fake.ResetCounts();
	Check(
	    failed_with(
	        fake.Resolve(g_text_not_found),
	        RuleTextFailure::NotFound,
	        HRESULT_FROM_WIN32(ERROR_RESOURCE_NAME_NOT_FOUND)) &&
	        fake.lastId == 999u && fake.released == 1,
	    "a string the module does not have is not found, with the error, and the module is released");

	fake.ResetCounts();
	Check(
	    failed_with(fake.Resolve(L"@%FAIL%\\res.dll,abc"), RuleTextFailure::InvalidReference, S_OK) &&
	        fake.Calls() == 0,
	    "an invalid reference is reported first, with no error, and no loader callback is called");

	Check(
	    std::wstring_view{GetRuleTextFailureCode(RuleTextFailure::InvalidReference)} ==
	            L"string_resource_invalid_reference" &&
	        std::wstring_view{GetRuleTextFailureCode(RuleTextFailure::PathExpansionFailed)} ==
	            L"string_resource_path_expansion_failed" &&
	        std::wstring_view{GetRuleTextFailureCode(RuleTextFailure::DllLoadFailed)} ==
	            L"string_resource_dll_load_failed" &&
	        std::wstring_view{GetRuleTextFailureCode(RuleTextFailure::NotFound)} == L"string_resource_not_found" &&
	        std::wstring_view{GetRuleTextFailureCode(RuleTextFailure::None)}.empty(),
	    "each failure has its stable code, and no failure has none");
	const auto not_found = fake.Resolve(g_text_not_found);
	Check(
	    GetRuleTextFailureMarker(not_found) == L" (string resource resolution failed: string_resource_not_found)",
	    "the failure marker names the failure code");
	Check(
	    GetRuleTextForConsole(not_found) ==
	        L"@%DIR%\\res.dll,999 (string resource resolution failed: string_resource_not_found)",
	    "a failed text prints as the raw text in its original case, then the marker");

	fake.ResetCounts();
	fake.throwFromExpand = true;
	bool threw = false;
	try
	{
		(void)fake.Resolve(g_text_mixed_name);
	}
	catch (const std::bad_alloc&)
	{
		threw = true;
	}
	fake.throwFromExpand = false;
	Check(threw && fake.loadCalls == 0, "an exception from expanding the path propagates instead of a failure code");

	fake.ResetCounts();
	fake.throwFromString = true;
	threw = false;
	try
	{
		(void)fake.Resolve(g_text_mixed_name);
	}
	catch (const std::bad_alloc&)
	{
		threw = true;
	}
	fake.throwFromString = false;
	Check(
	    threw && fake.loaded == 1 && fake.released == 1,
	    "an exception from loading the string propagates, and the module is released");
}

//
// GetAsciiText
//
// Returns:
//   The text for a check's description: printable ASCII is kept and anything else is written as \uXXXX.
//
std::string
GetAsciiText(std::wstring_view text)
{
	std::string ascii;
	for (const auto character : text)
	{
		if (character >= 0x20 && character < 0x7f)
		{
			ascii += static_cast<char>(character);
		}
		else
		{
			ascii += std::format("\\u{:04X}", static_cast<unsigned>(character));
		}
	}
	return ascii;
}

//
// TestStringResourceReferenceSyntax
//
// Checks the "@<path>,<id>" syntax: the last comma splits the path from the ID, and the ID is an optional '-'
// then ASCII digits up to 65535. Each invalid reference fails as invalid without any loader call; each valid
// one is resolved with the path and ID it names.
//
void
TestStringResourceReferenceSyntax()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);

	const std::tuple<PCWSTR, PCWSTR, UINT> valid[]{
	    {L"@%DIR%\\res.dll,100", L"%DIR%\\res.dll", 100},
	    {L"@%DIR%\\res.dll,0", L"%DIR%\\res.dll", 0},
	    {L"@%DIR%\\res.dll,-0", L"%DIR%\\res.dll", 0},
	    {L"@%DIR%\\res.dll,65535", L"%DIR%\\res.dll", 65535},
	    {L"@%DIR%\\res.dll,-65535", L"%DIR%\\res.dll", 65535},
	    {L"@%DIR%\\res.dll,000065535", L"%DIR%\\res.dll", 65535},
	    {L"@%DIR%\\res.dll,-1001", L"%DIR%\\res.dll", 1001},
	    {L"@%DIR%\\a,b.dll,7", L"%DIR%\\a,b.dll", 7}};
	for (const auto& [raw, path, id] : valid)
	{
		fake.ResetCounts();
		const auto resolution = fake.Resolve(raw);
		const auto description = std::format("a valid reference is resolved: {}", GetAsciiText(raw));
		Check(
		    resolution.status == RuleTextStatus::Resolved && fake.lastPath == path && fake.lastId == id,
		    description.c_str());
	}

	constexpr PCWSTR invalid[]{
	    L"@",
	    L"@,",
	    L"@,1",
	    L"@,-1",
	    L"@%DIR%\\res.dll",
	    L"@%DIR%\\res.dll,",
	    L"@%DIR%\\res.dll,-",
	    L"@%DIR%\\res.dll,--1",
	    L"@%DIR%\\res.dll,+1",
	    L"@%DIR%\\res.dll, 1",
	    L"@%DIR%\\res.dll,1 ",
	    L"@%DIR%\\res.dll,\t1",
	    L"@%DIR%\\res.dll,100abc",
	    L"@%DIR%\\res.dll,65536",
	    L"@%DIR%\\res.dll,-65536",
	    L"@%DIR%\\res.dll,4294967297",
	    L"@%DIR%\\res.dll,18446744073709551617",
	    L"@%DIR%\\res.dll,99999999999999999999999999999999",
	    L"@%DIR%\\res.dll,0x10",
	    L"@%DIR%\\res.dll,1.5",
	    L"@%DIR%\\res.dll,\u0661",
	    L"@%DIR%\\res.dll,\uFF11",
	    L"@%DIR%\\res.dll,1,",
	    L"@{short}",
	    L"@{no-resource-uri,5}"};
	for (const auto raw : invalid)
	{
		fake.ResetCounts();
		const auto resolution = fake.Resolve(raw);
		const auto description = std::format(
		    "an invalid reference fails as invalid without calling the loader: {}",
		    GetAsciiText(raw));
		Check(
		    resolution.status == RuleTextStatus::Failed &&
		        resolution.failure == RuleTextFailure::InvalidReference && resolution.error == S_OK &&
		        resolution.raw == raw && !resolution.resolved.has_value() && fake.Calls() == 0,
		    description.c_str());
	}
}

//
// TestDefaultStringResourceLoader
//
// Checks the default loader's failures without depending on any system string: a module that does not exist
// (after expanding %SystemRoot%) fails to load, and a string ID this test executable does not have is not found.
// Only files are read; nothing is changed.
//
void
TestDefaultStringResourceLoader()
{
	const auto missing = GetResolvedRuleText(
	    L"@%SystemRoot%\\System32\\FwDiagnoseTest-missing.dll,-1",
	    GetDefaultStringResourceLoader());
	Check(
	    missing.status == RuleTextStatus::Failed && missing.failure == RuleTextFailure::DllLoadFailed &&
	        FAILED(missing.error),
	    "the default loader expands the path and reports a missing module as a load failure with its error");

	wchar_t path[MAX_PATH]{};
	const auto length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
	Check(length > 0 && length < ARRAYSIZE(path), "the test executable's path is read");
	const std::wstring own_string = std::wstring{L"@"} + path + L",-65535";
	const auto not_found = GetResolvedRuleText(own_string.c_str(), GetDefaultStringResourceLoader());
	Check(
	    not_found.status == RuleTextStatus::Failed && not_found.failure == RuleTextFailure::NotFound &&
	        FAILED(not_found.error),
	    "the default loader reports a string the module does not have as not found, with an error");
}

// owns the text of synthetic rules for the rule text tests; add every rule before normalizing
struct RuleTextTestRules
{
	std::deque<std::wstring> text;
	std::vector<FW_RULE> fw_rules;

	PWSTR
	Text(PCWSTR value)
	{
		return value ? text.emplace_back(value).data() : nullptr;
	}

	//
	// Add
	//
	// Adds a rule from MakeRule, so rules added are duplicates of each other unless changed.
	//
	// Returns:
	//   The rule, valid until the next Add.
	//
	FW_RULE&
	Add(PCWSTR rule_id, PCWSTR name, PCWSTR description)
	{
		auto rule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		rule.wszRuleId = Text(rule_id);
		rule.wszName = Text(name);
		rule.wszDescription = Text(description);
		fw_rules.push_back(rule);
		return fw_rules.back();
	}
};

//
// TestRuleTextForRules
//
// Checks a rule's resolved name and description: the resolver is called for the name, then the description;
// the key and description used for comparison are the resolved text, or the raw text on failure, never with the
// marker; and PrintRule and PrintRuleContents show the resolved text, or the raw text and the marker, escaped.
//
void
TestRuleTextForRules()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	RuleTextTestRules fixture;
	fixture.Add(L"{rt-1}", g_text_mixed_name, g_text_missing_dll);
	fixture.Add(L"{rt-2}", g_text_not_found, g_text_mixed_description);
	fixture.Add(L"{rt-3}", g_text_plain_name, nullptr);

	std::vector<std::wstring> asked;
	const RuleTextResolver recording = [&](PCWSTR raw)
	{
		asked.emplace_back(raw ? raw : L"<null>");
		return fake.Resolve(raw);
	};
	const auto rules = GetNormalizedRulesWithResolver(fixture.fw_rules, recording);
	Check(
	    asked == std::vector<std::wstring>{g_text_mixed_name, g_text_missing_dll, g_text_not_found,
	                                       g_text_mixed_description, g_text_plain_name, L"<null>"},
	    "the resolver is called once for each rule's name, then its description");

	const auto& resolved_name = rules[0];
	Check(
	    DescribeRuleText(resolved_name.rule_text) ==
	        L"resolved Mixed\r\nCase Name / failed @%DIR%\\missing.dll,-200 load 0x8007007e",
	    "a resolved name and a description whose module failed to load");
	Check(
	    resolved_name.rule_name.value == L"mixed\r\ncase name" &&
	        resolved_name.rule_description == L"@%DIR%\\missing.dll,-200",
	    "the key is the normalized resolved name; a failed description is kept as its raw text, without the marker");
	Check(resolved_name.GetRuleNameForConsole() == L"mixed\r\ncase name", "a resolved name has no console marker");

	const auto& failed_name = rules[1];
	Check(
	    DescribeRuleText(failed_name.rule_text) ==
	        L"failed @%DIR%\\res.dll,999 string 0x80070716 / resolved Mixed\r\nCase Description",
	    "a name whose string was not found and a resolved description");
	Check(
	    failed_name.rule_name.value == L"@%dir%\\res.dll,999" &&
	        failed_name.rule_description == L"Mixed\r\nCase Description",
	    "a failed name's key is its normalized raw text without the marker; the description keeps its case");
	Check(
	    failed_name.GetRuleNameForConsole() ==
	        L"@%dir%\\res.dll,999 (string resource resolution failed: string_resource_not_found)",
	    "a failed name's console name is the key followed by the marker");

	const auto& plain = rules[2];
	Check(
	    DescribeRuleText(plain.rule_text) == L"plain Plain Name / absent" && plain.rule_name.value == L"plain name" &&
	        plain.rule_description.empty(),
	    "plain text resolves to itself and a null description is absent");
	Check(
	    DescribeRuleText(NormalizedFirewallRule{&fixture.fw_rules[2], FW_BINARY_VERSION_33}.rule_text) ==
	        DescribeRuleText(plain.rule_text),
	    "the default resolver treats plain and absent text the same way");

	const auto printed_resolved = ParsePrintedRule(resolved_name.PrintRule());
	Check(
	    ValueOf(printed_resolved, L"Rule Name") == L"Mixed\\r\\nCase Name",
	    "PrintRule shows the resolved name in its original case, escaped");
	Check(
	    ValueOf(printed_resolved, L"Description") ==
	        L"@%DIR%\\missing.dll,-200 (string resource resolution failed: string_resource_dll_load_failed)",
	    "PrintRule shows a failed description as its raw text and the marker");
	const auto printed_failed = ParsePrintedRule(failed_name.PrintRule());
	Check(
	    ValueOf(printed_failed, L"Rule Name") ==
	            L"@%DIR%\\res.dll,999 (string resource resolution failed: string_resource_not_found)" &&
	        ValueOf(printed_failed, L"Description") == L"Mixed\\r\\nCase Description",
	    "PrintRule shows a failed name as its raw text and the marker, and the resolved description escaped");
	const auto printed_plain = ParsePrintedRule(plain.PrintRule());
	Check(
	    ValueOf(printed_plain, L"Rule Name") == L"Plain Name" &&
	        ValueOf(printed_plain, L"Description") == FirewallRuleNoValueText,
	    "PrintRule shows plain text unchanged and an absent description as (none)");

	const auto contents_resolved = PrintRuleContents(resolved_name, 1);
	Check(
	    contents_resolved.starts_with(L"       1 : Rule Name: mixed\\r\\ncase name\n") &&
	        contents_resolved.find(
	            L"           Description: @%DIR%\\missing.dll,-200 (string resource resolution failed: "
	            L"string_resource_dll_load_failed)\n") != std::wstring::npos,
	    "PrintRuleContents shows the escaped resolved name and the failed description with the marker");
	const auto contents_failed = PrintRuleContents(failed_name, 2);
	Check(
	    contents_failed.starts_with(
	        L"       2 : Rule Name: @%dir%\\res.dll,999 (string resource resolution failed: "
	        L"string_resource_not_found)\n") &&
	        contents_failed.find(L"           Description: Mixed\\r\\nCase Description\n") != std::wstring::npos,
	    "PrintRuleContents shows the failed name with the marker and the escaped resolved description");
}

wchar_t g_text_app_name[] = L"@%DIR%\\res.dll,-110";
wchar_t g_text_app_failed_name[] = L"@%DIR%\\missing.dll,-111";
constexpr std::wstring_view ResolvedAppLabel = L"[Rule Name:  mixed\\r\\ncase app]";
constexpr std::wstring_view FailedAppLabel =
    L"[Rule Name:  @%dir%\\missing.dll,-111 (string resource resolution failed: string_resource_dll_load_failed)]";

//
// TestRuleTextInFindingPrinters
//
// Checks the application, package, SID-owner, and duplicate findings and printers for a rule with a resolved
// name and a rule whose name failed: findings copy the rule's text, the console shows the escaped resolved name
// or the raw name and the marker, and the keep-choice labels have no marker.
//
void
TestRuleTextInFindingPrinters()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	RuleTextTestRules fixture;
	for (const auto& [rule_id, name] : {std::pair{L"{rt-app-1}", g_text_app_name}, std::pair{L"{rt-app-2}", g_text_app_failed_name}})
	{
		auto& fw_rule = fixture.Add(rule_id, name, nullptr);
		fw_rule.wszLocalApplication = g_unchecked_application;
		fw_rule.wszLocalUserOwner = g_invalid_sid;
		fw_rule.wszPackageFamilyName = g_missing_package_family_name;
	}
	auto rules = GetNormalizedRulesWithResolver(fixture.fw_rules, fake.Resolver());
	// set after normalization, the way the checks set them, so the test depends on no file or account lookup
	for (auto& rule : rules)
	{
		rule.local_application_exists.reset();
		rule.local_application_lookup_error = S_OK;
		rule.local_application_expand_error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
		rule.local_application_failure_string = "ExpandEnvironmentStringsW failed (0x80070008)";
		rule.successfully_resolved_user_name = false;
		rule.resolve_name_failure_string = "Not a SID string";
	}
	const auto expected_text = [](std::wstring_view rule_id)
	{
		return rule_id == L"{rt-app-1}" ? std::wstring{L"resolved Mixed\r\nCase App / absent"}
		                                : std::wstring{L"failed @%DIR%\\missing.dll,-111 load 0x8007007e / absent"};
	};

	const auto applications = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	const auto application_text = PrintApplicationAnalysis(applications, AnalysisOutput::Summary);
	Check(
	    applications.uncheckedApplicationRules.size() == 2 &&
	        DescribeRuleText(applications.uncheckedApplicationRules[0].ruleText) == expected_text(L"{rt-app-1}") &&
	        DescribeRuleText(applications.uncheckedApplicationRules[1].ruleText) == expected_text(L"{rt-app-2}"),
	    "the application findings copy their rules' text");
	Check(
	    AppearsInOrder(
	        application_text,
	        {std::wstring{ResolvedAppLabel} + L"\n", std::wstring{FailedAppLabel} + L"\n"}),
	    "the application lines show the escaped resolved name, or the raw name and the marker");

	size_t lookup_count = 0;
	const auto packages = AnalyzePackageRules(rules, S_OK, InstalledPackageLookups(lookup_count), {});
	Check(
	    packages.missingPackageRules.size() == 2 &&
	        DescribeRuleText(packages.missingPackageRules[0].ruleText) == expected_text(L"{rt-app-1}") &&
	        DescribeRuleText(packages.missingPackageRules[1].ruleText) == expected_text(L"{rt-app-2}") &&
	        packages.missingPackageRules[1].displayName ==
	            L"@%dir%\\missing.dll,-111 (string resource resolution failed: string_resource_dll_load_failed)",
	    "the package findings copy their rules' text and console name");
	Check(
	    AppearsInOrder(
	        PrintPackageAnalysis(packages, AnalysisOutput::Verbose),
	        {std::wstring{ResolvedAppLabel}, std::wstring{FailedAppLabel}}),
	    "the package lines show the escaped resolved name, or the raw name and the marker");

	const auto owners = AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Completed});
	Check(
	    owners.unresolvedSidRules.size() == 2 &&
	        DescribeRuleText(owners.unresolvedSidRules[0].ruleText) == expected_text(L"{rt-app-1}") &&
	        DescribeRuleText(owners.unresolvedSidRules[1].ruleText) == expected_text(L"{rt-app-2}"),
	    "the SID-owner findings copy their rules' text");
	Check(
	    AppearsInOrder(
	        PrintUserOwnerAnalysis(owners, AnalysisOutput::Verbose),
	        {L"(Not a SID string)  " + std::wstring{ResolvedAppLabel} + L"\n",
	         L"(Not a SID string)  " + std::wstring{FailedAppLabel} + L"\n"}),
	    "the SID-owner lines show the escaped resolved name, or the raw name and the marker");

	const auto analysis = AnalyzeDuplicateRules(rules);
	Check(
	    analysis.duplicateSets.size() == 1 && RuleIdsOf(analysis.duplicateSets[0]) == L"{rt-app-2};{rt-app-1};" &&
	        analysis.duplicateSets[0].nameCount == 2,
	    "the two rules are one set with two names, ordered by their keys");
	if (analysis.duplicateSets.size() != 1)
	{
		return;
	}
	Check(
	    PrintDuplicateAnalysis(analysis, AnalysisOutput::Verbose)
	            .find(
	                L"       [2 rules] Rule Name:  @%dir%\\missing.dll,-111 (string resource resolution failed: "
	                L"string_resource_dll_load_failed)  (Application-exe: 'C:\\FwDiagnoseTest-unchecked\\app.exe')  "
	                L"[2 different names]\n") != std::wstring::npos,
	    "the verbose duplicate set line shows the first rule's raw name and the marker");

	std::wistringstream input(L"y\n2\n");
	std::wstring attempted;
	StoreCleanup cleanup;
	std::string printed;
	{
		CaptureStdout capture;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&attempted](PCWSTR rule_id) -> DWORD
		    {
			    attempted += rule_id;
			    attempted += L';';
			    return ERROR_SUCCESS;
		    },
		    cleanup);
		printed = capture.Finish();
	}
	Check(
	    printed.find(
	        "     2 duplicates of this rule [Rule Name:  @%dir%\\missing.dll,-111 (string resource resolution failed: "
	        "string_resource_dll_load_failed)]\n") != std::string::npos &&
	        printed.find("       1. @%dir%\\missing.dll,-111 [rule id: {rt-app-2}]\n") != std::string::npos &&
	        printed.find("       2. mixed\\r\\ncase app [rule id: {rt-app-1}]\n") != std::string::npos &&
	        printed.find("        Keeping [Rule Name:  mixed\\r\\ncase app]\n") != std::string::npos,
	    "the deletion prompt shows the marker on rule lines and none on the keep choices");
	Check(attempted == L"{rt-app-2};", "the rule not chosen is deleted");
	if (cleanup.actions.size() == 1 && cleanup.actions[0].rules.size() == 2 && cleanup.actions[0].keepChoice)
	{
		const auto& action = cleanup.actions[0];
		Check(
		    action.keepChoice->choices ==
		            std::vector<std::wstring>{L"@%dir%\\missing.dll,-111", L"mixed\r\ncase app"} &&
		        action.keptRuleIndex == 1u,
		    "the recorded keep choices are the keys, without the marker");
		Check(
		    action.rules[0].ruleId == L"{rt-app-2}" &&
		        DescribeRuleText(action.rules[0].ruleText) == expected_text(L"{rt-app-2}") &&
		        action.rules[1].ruleId == L"{rt-app-1}" &&
		        DescribeRuleText(action.rules[1].ruleText) == expected_text(L"{rt-app-1}"),
		    "the deletion records copy their rules' text");
	}
	else
	{
		Check(false, "one duplicate action with a keep choice is recorded");
	}
}

//
// TestRuleTextInInboundConsole
//
// Checks the inbound section of -analyze-rules -verbose for a Domain rule with a resolved name and a description
// that was not found, matching a Public rule whose name failed: the rule lines show the escaped resolved name,
// the description and the Public rule's name show the raw text and the marker, and the description in the entry's
// contents (also written to the JSON) has no marker.
//
void
TestRuleTextInInboundConsole()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	InboundTestRules fixture;
	fixture.Add(L"{in-dom}", L"@%DIR%\\res.dll,-120", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::Application, 7100)
	    .wszDescription = fixture.Text(g_text_not_found);
	fixture.Add(
	    L"{in-pub}",
	    L"@%DIR%\\missing.dll,-122",
	    FW_PROFILE_TYPE_PUBLIC,
	    InboundTestTarget::Application,
	    7100);
	const auto rules = GetNormalizedRulesWithResolver(fixture.fw_rules, fake.Resolver());
	const auto analysis = AnalyzeInboundProfiles(rules);
	const auto& equivalent = analysis.Group(InboundProfileClassification::EquivalentToPublic);
	Check(
	    equivalent.RuleCount() == 1 && equivalent.rules[0].matchedPublicRules.size() == 1,
	    "the Domain rule matches the Public rule; names and descriptions are not compared");
	if (equivalent.RuleCount() != 1)
	{
		return;
	}
	const auto& contents = equivalent.rules[0].contents;
	const auto description = std::ranges::find_if(
	    contents,
	    [](const RuleContentField& field)
	    {
		    return field.jsonKey && std::wstring_view{field.jsonKey} == L"description";
	    });
	Check(
	    description != contents.end() && description->value == g_text_not_found,
	    "the description in the entry's contents is the raw text, without the marker");

	const auto printed = PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose);
	Check(
	    AppearsInOrder(
	        printed,
	        {L" : Rule Name: mixed\\r\\ncase inbound\n",
	         L"           Description: @%DIR%\\res.dll,999 (string resource resolution failed: "
	         L"string_resource_not_found)\n",
	         L"             - Rule Name: @%dir%\\missing.dll,-122 (string resource resolution failed: "
	         L"string_resource_dll_load_failed), RuleId: {in-pub}, Enabled\n"}),
	    "the inbound lists show the escaped resolved name, and failed text as raw text and the marker");
	Check(
	    printed.find(L"Case Inbound") == std::wstring::npos && printed.find(L"\r") == std::wstring::npos,
	    "the inbound console shows the lowercase key, escaped");
}

//
// TestRuleTextResolutionFailureList
//
// Checks the per-store list printed with and without -verbose: every failed name and description, including a
// failed description on a rule with nothing else wrong, sorted by rule ID without regard to case (a null rule ID
// first) and the name before the description; text escaped; the error only when there is one; empty when no
// text failed.
//
void
TestRuleTextResolutionFailureList()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	RuleTextTestRules fixture;
	fixture.Add(L"{Zed}", L"@Mixed\r\nRaw", nullptr);
	fixture.Add(L"{BETA}", L"@%DIR%\\missing.dll,2", L"@%FAIL%,3");
	fixture.Add(L"{healthy}", g_text_mixed_name, g_text_mixed_description);
	fixture.Add(nullptr, g_text_plain_name, g_text_not_found);
	fixture.Add(L"{alpha}", g_text_plain_name, L"@%DIR%\\missing.dll,1");
	auto rules = GetNormalizedRulesWithResolver(fixture.fw_rules, fake.Resolver());

	const auto failures = GetRuleTextResolutionFailures(rules);
	std::wstring described;
	for (const auto& failure : failures)
	{
		described += std::format(
		    L"{} {} {}\n",
		    failure.ruleId.value_or(L"<null>"),
		    failure.field == RuleTextField::Name ? L"name" : L"description",
		    DescribeResolution(failure.resolution));
	}
	Check(
	    described == L"<null> description failed @%DIR%\\res.dll,999 string 0x80070716\n"
	                 L"{alpha} description failed @%DIR%\\missing.dll,1 load 0x8007007e\n"
	                 L"{BETA} name failed @%DIR%\\missing.dll,2 load 0x8007007e\n"
	                 L"{BETA} description failed @%FAIL%,3 expand 0x800700cb\n"
	                 L"{Zed} name failed @Mixed\r\nRaw invalid 0x0\n",
	    "every failed text is listed, by rule ID without regard to case, a null ID first, the name first");

	const std::wstring expected =
	    L"  * Rule names or descriptions whose string resource could not be resolved: 5\n"
	    L"   - RuleId: (none)  Description: @%DIR%\\res.dll,999 (string resource resolution failed: "
	    L"string_resource_not_found) (0x80070716)\n"
	    L"   - RuleId: {alpha}  Description: @%DIR%\\missing.dll,1 (string resource resolution failed: "
	    L"string_resource_dll_load_failed) (0x8007007e)\n"
	    L"   - RuleId: {BETA}  Name: @%DIR%\\missing.dll,2 (string resource resolution failed: "
	    L"string_resource_dll_load_failed) (0x8007007e)\n"
	    L"   - RuleId: {BETA}  Description: @%FAIL%,3 (string resource resolution failed: "
	    L"string_resource_path_expansion_failed) (0x800700cb)\n"
	    L"   - RuleId: {Zed}  Name: @Mixed\\r\\nRaw (string resource resolution failed: "
	    L"string_resource_invalid_reference)\n";
	const auto printed = PrintRuleTextResolutionFailures(failures);
	if (printed != expected)
	{
		std::printf("Printed:\n%ls\n", printed.c_str());
	}
	Check(printed == expected, "the failure list prints each failure on one escaped line, with the error if any");

	// the list is a copy: it still describes the rules after they are reordered
	std::ranges::reverse(rules);
	Check(
	    PrintRuleTextResolutionFailures(GetRuleTextResolutionFailures(rules)) == printed,
	    "the list does not depend on the order of the rules");

	std::erase_if(rules, [](const NormalizedFirewallRule& rule) { return rule.rule_id != L"{healthy}"; });
	Check(
	    rules.size() == 1 && rules[0].rule_id == L"{healthy}" && GetRuleTextResolutionFailures(rules).empty() &&
	        PrintRuleTextResolutionFailures({}).empty(),
	    "nothing is listed or printed when every text resolved");
}

//
// TestRuleTextSurvivesReorder
//
// Checks that findings, deletion records, and the duplicate cleanup records still describe their own rule's
// name and description after AnalyzeDuplicateRules reorders the store's rules in place.
//
void
TestRuleTextSurvivesReorder()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	RuleTextTestRules fixture;
	fixture.Add(L"{ro-1}", L"@%DIR%\\res.dll,-130", L"@%DIR%\\missing.dll,-1");
	fixture.Add(L"{ro-2}", g_text_not_found, g_text_mixed_description);
	fixture.Add(L"{ro-3}", g_text_plain_name, nullptr);
	for (auto& fw_rule : fixture.fw_rules)
	{
		fw_rule.wszLocalApplication = g_unchecked_application;
		fw_rule.wszLocalUserOwner = g_invalid_sid;
	}
	auto rules = GetNormalizedRulesWithResolver(fixture.fw_rules, fake.Resolver());
	for (auto& rule : rules)
	{
		rule.local_application_exists.reset();
		rule.local_application_lookup_error = S_OK;
		rule.local_application_expand_error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
		rule.successfully_resolved_user_name = false;
	}
	const auto expected_text = [](std::wstring_view rule_id)
	{
		if (rule_id == L"{ro-1}")
		{
			return std::wstring{L"resolved Shared Name / failed @%DIR%\\missing.dll,-1 load 0x8007007e"};
		}
		if (rule_id == L"{ro-2}")
		{
			return std::wstring{L"failed @%DIR%\\res.dll,999 string 0x80070716 / resolved Mixed\r\nCase Description"};
		}
		return std::wstring{L"plain Plain Name / absent"};
	};

	const auto applications = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	const auto owners = AnalyzeUserOwnerRules(rules, {.check = LocalProfileCheck::Completed});
	std::vector<RuleDeletionRecord> records;
	for (const auto& rule : rules)
	{
		records.push_back(GetRuleDeletionRecord(rule));
	}

	const auto analysis = AnalyzeDuplicateRules(rules);
	Check(
	    analysis.duplicateSets.size() == 1 && rules[0].rule_id == L"{ro-2}" && rules[2].rule_id == L"{ro-1}",
	    "the duplicate analysis reordered the rules by their keys");

	bool findings_match = applications.uncheckedApplicationRules.size() == 3 && owners.unresolvedSidRules.size() == 3;
	for (size_t index = 0; findings_match && index < 3; ++index)
	{
		const auto& application = applications.uncheckedApplicationRules[index];
		const auto& owner = owners.unresolvedSidRules[index];
		findings_match = DescribeRuleText(application.ruleText) == expected_text(application.ruleId) &&
		                 DescribeRuleText(owner.ruleText) == expected_text(owner.ruleId) &&
		                 records[index].ruleId.has_value() &&
		                 DescribeRuleText(records[index].ruleText) == expected_text(records[index].ruleId.value());
	}
	Check(findings_match, "after the rules are reordered, each finding and record keeps its own rule's text");
	Check(
	    applications.uncheckedApplicationRules.size() == 3 &&
	        applications.uncheckedApplicationRules[0].displayName == L"shared name" &&
	        applications.uncheckedApplicationRules[1].displayName ==
	            L"@%dir%\\res.dll,999 (string resource resolution failed: string_resource_not_found)",
	    "each finding keeps its own rule's console name");
	if (analysis.duplicateSets.size() != 1)
	{
		return;
	}

	std::wistringstream input(L"y\n3\n");
	std::wstring attempted;
	StoreCleanup cleanup;
	{
		SuppressStdout quiet;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&attempted](PCWSTR rule_id) -> DWORD
		    {
			    attempted += rule_id;
			    attempted += L';';
			    return ERROR_SUCCESS;
		    },
		    cleanup);
	}
	Check(attempted == L"{ro-2};{ro-3};", "choosing the third name keeps {ro-1}");
	bool records_match = cleanup.actions.size() == 1 && cleanup.actions[0].rules.size() == 3 &&
	                     cleanup.actions[0].keptRuleIndex == 2u &&
	                     cleanup.actions[0].rules[2].ruleId == L"{ro-1}";
	for (size_t index = 0; records_match && index < 3; ++index)
	{
		const auto& record = cleanup.actions[0].rules[index];
		records_match = record.ruleId.has_value() && DescribeRuleText(record.ruleText) == expected_text(*record.ruleId);
	}
	Check(records_match, "the duplicate cleanup records, and the kept rule, keep their own rule's text");
}

// what the comparison and grouping keys produced for one set of rules
struct RuleTextKeyOutcome
{
	size_t setCount{};
	size_t nameCount{};
	std::wstring setRuleIds;
	// DescribeResolution of each rule's name, and its GetRuleNameForConsole, in set order, each followed by '|'
	std::wstring setNames;
	std::wstring consoleNames;
	std::vector<std::wstring> choiceLabels;
	std::vector<std::optional<std::wstring>> choiceRuleIds;
	std::optional<std::wstring> keptRuleId;
	std::wstring deleted;
	// "<ruleName>=<ruleCount>:<rule IDs>;" for each ranked name
	std::wstring ranked;
	std::vector<std::wstring> counted;
};

//
// GetRuleTextKeyOutcome
//
// Normalizes the rules with the resolver, ranks their names, finds their duplicates, and deletes all but one
// with scripted answers and a fake delete function.
//
// Parameters:
//   fw_rules [in] - rules that differ only in rule ID and name
//   resolver [in] - resolves each rule's name and description
//   answers  [in] - the user's input, one answer per line
//
// Returns:
//   What the keys produced; the counted names are sorted.
//
RuleTextKeyOutcome
GetRuleTextKeyOutcome(const std::vector<FW_RULE>& fw_rules, const RuleTextResolver& resolver, const wchar_t* answers)
{
	auto rules = GetNormalizedRulesWithResolver(fw_rules, resolver);
	RuleTextKeyOutcome outcome;
	const auto rankings = AnalyzeFilterRankings(
	    rules,
	    S_OK,
	    nullptr,
	    AnalysisOutput::Verbose,
	    [&outcome](const NormalizedString& name)
	    {
		    outcome.counted.push_back(name.value);
		    return FilterCounts{1, 1};
	    });
	std::ranges::sort(outcome.counted);
	for (const auto& ranked : rankings.byFilterCount)
	{
		outcome.ranked += std::format(L"{}={}:", ranked.ruleName, ranked.ruleCount);
		for (const auto rule_id : ranked.ruleIds)
		{
			outcome.ranked += FirewallRuleTextToString(rule_id) + L",";
		}
		outcome.ranked += L';';
	}

	const auto analysis = AnalyzeDuplicateRules(rules);
	outcome.setCount = analysis.duplicateSets.size();
	if (outcome.setCount != 1)
	{
		return outcome;
	}
	const auto& set = analysis.duplicateSets[0];
	outcome.nameCount = set.nameCount;
	outcome.setRuleIds = RuleIdsOf(set);
	for (auto rule = set.duplicate_rule_begin; rule != set.duplicate_rule_end; ++rule)
	{
		outcome.setNames += DescribeResolution(rule->rule_text.name) + L"|";
		outcome.consoleNames += rule->GetRuleNameForConsole() + L"|";
	}
	for (const auto& choice : GetDuplicateKeepChoices(set))
	{
		outcome.choiceLabels.push_back(choice.label);
	}

	std::wistringstream input(answers);
	StoreCleanup cleanup;
	{
		SuppressStdout quiet;
		DeleteDuplicateRules(
		    analysis,
		    input,
		    [&outcome](PCWSTR rule_id) -> DWORD
		    {
			    outcome.deleted += rule_id;
			    outcome.deleted += L';';
			    return ERROR_SUCCESS;
		    },
		    cleanup);
	}
	if (cleanup.actions.size() == 1)
	{
		const auto& action = cleanup.actions[0];
		if (action.keepChoice.has_value())
		{
			outcome.choiceRuleIds = action.keepChoice->choiceRuleIds;
		}
		if (action.keptRuleIndex.has_value())
		{
			outcome.keptRuleId = action.rules[*action.keptRuleIndex].ruleId;
		}
	}
	return outcome;
}

//
// TestRuleTextKeysIgnoreResolutionFailures
//
// Checks that the comparison and grouping keys are the resolved name, or the raw name when the resolution
// failed, and never depend on how it failed: the duplicate name count, the keep choices and the rule each keeps,
// the filter rankings, and the names the filter counter is asked for.
//
void
TestRuleTextKeysIgnoreResolutionFailures()
{
	FakeStringResources fake;
	AddRuleTextStrings(fake);
	using Ids = std::vector<std::optional<std::wstring>>;
	using Names = std::vector<std::wstring>;

	// two references that fail differently are two names
	RuleTextTestRules different_failures;
	different_failures.Add(L"{kf-a}", g_text_not_found, nullptr);
	different_failures.Add(L"{kf-b}", L"@%DIR%\\missing.dll,5", nullptr);
	const auto different = GetRuleTextKeyOutcome(different_failures.fw_rules, fake.Resolver(), L"y\n2\n");
	Check(
	    different.setCount == 1 && different.nameCount == 2 && different.setRuleIds == L"{kf-b};{kf-a};" &&
	        different.choiceLabels == Names{L"@%dir%\\missing.dll,5", L"@%dir%\\res.dll,999"} &&
	        different.choiceRuleIds == Ids{L"{kf-b}", L"{kf-a}"},
	    "two references that fail differently are two names, keyed by their raw text without the marker");
	Check(
	    different.keptRuleId == L"{kf-a}" && different.deleted == L"{kf-b};",
	    "the second choice keeps the rule with that raw name");
	Check(
	    different.ranked == L"@%dir%\\missing.dll,5=1:{kf-b},;@%dir%\\res.dll,999=1:{kf-a},;" &&
	        different.counted == Names{L"@%dir%\\missing.dll,5", L"@%dir%\\res.dll,999"},
	    "the filter rankings and counter use the raw names without the marker");

	// identical references with different injected failures are one name
	RuleTextTestRules identical_references;
	constexpr PCWSTR flaky = L"@%DIR%\\flaky.dll,7";
	identical_references.Add(L"{kg-a}", flaky, nullptr);
	identical_references.Add(L"{kg-b}", flaky, nullptr);
	std::deque<std::pair<RuleTextFailure, HRESULT>> injected{
	    {RuleTextFailure::DllLoadFailed, HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)},
	    {RuleTextFailure::NotFound, HRESULT_FROM_WIN32(ERROR_RESOURCE_NAME_NOT_FOUND)}};
	const RuleTextResolver injecting = [&](PCWSTR raw)
	{
		if (raw && std::wstring_view{raw} == flaky && !injected.empty())
		{
			RuleTextResolution failed{
			    .raw = raw,
			    .status = RuleTextStatus::Failed,
			    .failure = injected.front().first,
			    .error = injected.front().second};
			injected.pop_front();
			return failed;
		}
		return fake.Resolve(raw);
	};
	const auto identical = GetRuleTextKeyOutcome(identical_references.fw_rules, injecting, L"y\n");
	Check(
	    identical.setCount == 1 && identical.nameCount == 1 && identical.setRuleIds == L"{kg-a};{kg-b};" &&
	        identical.setNames == L"failed @%DIR%\\flaky.dll,7 load 0x8007007e|"
	                              L"failed @%DIR%\\flaky.dll,7 string 0x80070716|" &&
	        identical.choiceLabels == Names{L"@%dir%\\flaky.dll,7"} && identical.choiceRuleIds.empty(),
	    "identical references that failed differently are one name, so no keep choice is asked");
	Check(
	    identical.consoleNames ==
	        L"@%dir%\\flaky.dll,7 (string resource resolution failed: string_resource_dll_load_failed)|"
	        L"@%dir%\\flaky.dll,7 (string resource resolution failed: string_resource_not_found)|",
	    "each rule keeps its own failure for the console");
	Check(
	    identical.keptRuleId == L"{kg-a}" && identical.deleted == L"{kg-b};" &&
	        identical.ranked == L"@%dir%\\flaky.dll,7=2:{kg-a},{kg-b},;" &&
	        identical.counted == Names{L"@%dir%\\flaky.dll,7"},
	    "the first rule is kept, and the rankings count both rules under one name");

	// equal resolved names from different references are one name
	RuleTextTestRules equal_resolved;
	equal_resolved.Add(L"{ke-a}", L"@%DIR%\\other.dll,131", nullptr);
	equal_resolved.Add(L"{ke-b}", L"@%DIR%\\res.dll,-130", nullptr);
	const auto equal = GetRuleTextKeyOutcome(equal_resolved.fw_rules, fake.Resolver(), L"y\n");
	Check(
	    equal.setCount == 1 && equal.nameCount == 1 && equal.setRuleIds == L"{ke-a};{ke-b};" &&
	        equal.setNames == L"resolved SHARED name|resolved Shared Name|" &&
	        equal.choiceLabels == Names{L"shared name"} && equal.choiceRuleIds.empty() &&
	        equal.keptRuleId == L"{ke-a}" && equal.deleted == L"{ke-b};",
	    "resolved names differing only in case are one name, whatever reference they came from");
	Check(
	    equal.ranked == L"shared name=2:{ke-a},{ke-b},;" && equal.counted == Names{L"shared name"},
	    "the rankings count both rules under the resolved name");

	// a resolved name equal to another rule's raw fallback is the same name
	RuleTextTestRules raw_fallback;
	raw_fallback.Add(L"{kr-a}", L"@%DIR%\\missing.dll,9", nullptr);
	raw_fallback.Add(L"{kr-b}", L"@%DIR%\\res.dll,-140", nullptr);
	const auto fallback = GetRuleTextKeyOutcome(raw_fallback.fw_rules, fake.Resolver(), L"y\n");
	Check(
	    fallback.setCount == 1 && fallback.nameCount == 1 && fallback.setRuleIds == L"{kr-a};{kr-b};" &&
	        fallback.setNames == L"failed @%DIR%\\missing.dll,9 load 0x8007007e|resolved @%DIR%\\missing.dll,9|" &&
	        fallback.choiceLabels == Names{L"@%dir%\\missing.dll,9"} && fallback.choiceRuleIds.empty() &&
	        fallback.keptRuleId == L"{kr-a}" && fallback.deleted == L"{kr-b};",
	    "a resolved name equal to another rule's raw fallback is the same name: the marker is not in the key");
	Check(
	    fallback.consoleNames ==
	        L"@%dir%\\missing.dll,9 (string resource resolution failed: string_resource_dll_load_failed)|"
	        L"@%dir%\\missing.dll,9|",
	    "only the failed rule's console name has the marker");
	Check(
	    fallback.ranked == L"@%dir%\\missing.dll,9=2:{kr-a},{kr-b},;" &&
	        fallback.counted == Names{L"@%dir%\\missing.dll,9"},
	    "the rankings count both rules under the one name");
}

AppPackageRecord
MakeAppPackageTestRecord(PCWSTR familyName, PCWSTR fullName)
{
	AppPackageRecord record;
	record.name = L"TestPackage";
	record.familyName = familyName;
	record.fullName = fullName;
	record.publisher = L"Contoso";
	record.publisherId = L"8wekyb3d8bbwe";
	record.fullNameSid = L"S-1-15-2-1";
	record.familyNameSid = L"S-1-15-2-2";
	return record;
}

void
TestAppPackageInventoryOutcomes()
{
	const auto emptySuccess =
	    GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK);
	Check(
	    emptySuccess.status == AppPackageInventoryStatus::Completed && emptySuccess.packages.empty() &&
	        emptySuccess.diagnostics.empty() && emptySuccess.enumerationError == S_OK,
	    "successful empty package enumeration is completed, not a load failure");

	const auto emptyFailure =
	    GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Failed, E_ACCESSDENIED);
	Check(
	    emptyFailure.status == AppPackageInventoryStatus::Failed && emptyFailure.packages.empty() &&
	        emptyFailure.diagnostics.size() == 1 && emptyFailure.enumerationError == E_ACCESSDENIED &&
	        emptyFailure.diagnostics[0].code == L"app_package_enumeration_failed" &&
	        emptyFailure.diagnostics[0].operation == L"load_app_packages" &&
	        emptyFailure.diagnostics[0].subjectProperty == L"installedPackages" &&
	        emptyFailure.diagnostics[0].error == E_ACCESSDENIED &&
	        emptyFailure.diagnostics[0].severity == AppPackageInventoryDiagnosticSeverity::Error,
	    "an enumeration failure before any package is yielded remains distinct from empty success");

	auto yielded = MakeAppPackageTestRecord(L"Contoso.App_8wekyb3d8bbwe", L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe");
	const auto partial =
	    GetAppPackageInventoryResult({yielded}, AppPackageEnumerationStatus::Failed, E_ABORT);
	Check(
	    partial.status == AppPackageInventoryStatus::Partial && partial.packages.size() == 1 &&
	        partial.packages[0].fullName == yielded.fullName && partial.enumerationError == E_ABORT &&
	        partial.diagnostics.size() == 1 &&
	        partial.diagnostics[0].code == L"app_package_enumeration_failed",
	    "an enumeration failure after yielding a package retains that package in a partial result");
}

void
TestAppPackageInventorySidDiagnostics()
{
	constexpr HRESULT sidError = E_INVALIDARG;
	const auto valid = MakeAppPackageTestRecord(
	    L"Contoso.App_8wekyb3d8bbwe",
	    L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe");
	Check(
	    valid.fullNameSid == L"S-1-15-2-1" && valid.familyNameSid == L"S-1-15-2-2",
	    "successful full-name and family-name SID results are preserved");

	for (const bool familyName : {false, true})
	{
		auto record = valid;
		if (familyName)
		{
			record.familyNameSid.reset();
			record.familyNameSidError = sidError;
		}
		else
		{
			record.fullNameSid.reset();
			record.fullNameSidError = sidError;
		}
		const auto result =
		    GetAppPackageInventoryResult({record}, AppPackageEnumerationStatus::Completed, S_OK);
		Check(
		    result.status == (familyName ? AppPackageInventoryStatus::Partial : AppPackageInventoryStatus::Completed) &&
		        result.packages.size() == 1 && result.enumerationError == S_OK && result.diagnostics.size() == 1,
		    familyName ? "family-name SID failure makes the inventory partial with one diagnostic"
		               : "full-name SID failure alone leaves the inventory completed with one diagnostic");
		if (result.diagnostics.size() != 1)
		{
			continue;
		}
		const auto& diagnostic = result.diagnostics[0];
		Check(
		    diagnostic.code == L"app_container_sid_not_derived" &&
		        diagnostic.operation == L"DeriveAppContainerSidFromAppContainerName" && diagnostic.error == sidError &&
		        diagnostic.subjectProperty == (familyName ? L"packageFamilyName" : L"packageFullName") &&
		        diagnostic.packageName == (familyName ? valid.familyName : valid.fullName) &&
		        diagnostic.severity == (familyName ? AppPackageInventoryDiagnosticSeverity::Error
		                                           : AppPackageInventoryDiagnosticSeverity::Info),
		    familyName ? "family-name SID failure has its package-family subject and error severity"
		               : "full-name SID failure has its package-full-name subject and info severity");
	}

	for (const bool familyName : {false, true})
	{
		auto record = valid;
		if (familyName)
		{
			record.familyNameSid = L"";
			record.familyNameSidError = S_OK;
		}
		else
		{
			record.fullNameSid = L"";
			record.fullNameSidError = S_OK;
		}
		const auto result =
		    GetAppPackageInventoryResult({record}, AppPackageEnumerationStatus::Completed, S_OK);
		Check(result.packages.size() == 1, "an inventory of one package keeps that package");
		if (result.packages.size() != 1)
		{
			continue;
		}
		const auto& normalized = result.packages[0];
		Check(
		    result.status == (familyName ? AppPackageInventoryStatus::Partial : AppPackageInventoryStatus::Completed) &&
		        (familyName ? !normalized.familyNameSid.has_value() : !normalized.fullNameSid.has_value()) &&
		        (familyName ? normalized.familyNameSidError : normalized.fullNameSidError) == E_UNEXPECTED,
		    "an empty SID string is normalized to null and cannot masquerade as success");
	}

	// SID diagnostics follow package display order whatever the input order; packages keep the input order and
	// the enumeration failure stays last
	auto earlierFailed = MakeAppPackageTestRecord(L"alpha.App_8wekyb3d8bbwe", L"alpha.App_1.0.0.0_x64__8wekyb3d8bbwe");
	auto laterFailed = MakeAppPackageTestRecord(L"Zulu.App_8wekyb3d8bbwe", L"Zulu.App_1.0.0.0_x64__8wekyb3d8bbwe");
	for (auto* failed : {&earlierFailed, &laterFailed})
	{
		failed->fullNameSid.reset();
		failed->fullNameSidError = sidError;
		failed->familyNameSid.reset();
		failed->familyNameSidError = sidError;
	}
	const std::vector<std::wstring> expectedDiagnostics{
	    L"packageFullName alpha.App_1.0.0.0_x64__8wekyb3d8bbwe",
	    L"packageFamilyName alpha.App_8wekyb3d8bbwe",
	    L"packageFullName Zulu.App_1.0.0.0_x64__8wekyb3d8bbwe",
	    L"packageFamilyName Zulu.App_8wekyb3d8bbwe",
	    L"installedPackages "};
	for (const bool reversed : {true, false})
	{
		std::vector<AppPackageRecord> input{earlierFailed, laterFailed};
		if (reversed)
		{
			std::ranges::reverse(input);
		}
		const auto result = GetAppPackageInventoryResult(input, AppPackageEnumerationStatus::Failed, E_ABORT);
		std::vector<std::wstring> diagnostics;
		for (const auto& diagnostic : result.diagnostics)
		{
			diagnostics.push_back(diagnostic.subjectProperty + L' ' + diagnostic.packageName);
		}
		Check(
		    diagnostics == expectedDiagnostics && result.diagnostics.back().code == L"app_package_enumeration_failed",
		    reversed ? "SID diagnostics for packages given in reverse display order follow display order"
		             : "SID diagnostics for packages given in display order follow display order");
		Check(
		    result.status == AppPackageInventoryStatus::Partial && result.packages.size() == 2 &&
		        result.packages[0].fullName == input[0].fullName && result.packages[1].fullName == input[1].fullName,
		    "ordering the SID diagnostics leaves the inventory packages in input order");
	}
}

void
TestAppPackageDisplayOrdering()
{
	const auto laterFamily =
	    MakeAppPackageTestRecord(L"Zulu.App_8wekyb3d8bbwe", L"Zulu.App_1.0.0.0_x64__8wekyb3d8bbwe");
	const auto familyTieLaterFullName =
	    MakeAppPackageTestRecord(L"Contoso.App_8wekyb3d8bbwe", L"Contoso.App_2.0.0.0_x64__8wekyb3d8bbwe");
	const auto earlierFamily =
	    MakeAppPackageTestRecord(L"alpha.App_8wekyb3d8bbwe", L"alpha.App_1.0.0.0_x64__8wekyb3d8bbwe");
	const auto familyTieEarlierFullName =
	    MakeAppPackageTestRecord(L"Contoso.App_8wekyb3d8bbwe", L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe");
	const std::vector<AppPackageRecord> input{
	    laterFamily, familyTieLaterFullName, earlierFamily, familyTieEarlierFullName};
	const auto ordered = GetAppPackageRecordsInDisplayOrder(input);
	const auto reordered = GetAppPackageRecordsInDisplayOrder(
	    std::array{familyTieEarlierFullName, earlierFamily, laterFamily, familyTieLaterFullName});
	const auto fullNames = [](const auto& records)
	{
		std::vector<std::wstring> values;
		for (const auto& record : records)
		{
			values.push_back(record.fullName);
		}
		return values;
	};
	Check(
	    fullNames(ordered) == fullNames(reordered) && ordered.size() == input.size() &&
	        ordered[0].familyName == earlierFamily.familyName &&
	        ordered[1].fullName == familyTieEarlierFullName.fullName &&
	        ordered[2].fullName == familyTieLaterFullName.fullName &&
	        ordered[3].familyName == laterFamily.familyName,
	    "package display order is deterministic across input permutations and breaks family ties by full name");
	Check(
	    input[0].fullName == laterFamily.fullName && input[1].fullName == familyTieLaterFullName.fullName &&
	        input[2].fullName == earlierFamily.fullName,
	    "package display ordering sorts a copy and preserves the inventory collection order");
}

void
TestAppPackageReferenceClassificationAndOrdering()
{
	const std::vector<AppPackageRuleInput> inputs{
	    {L"{pf-id}", L"Contoso App", L"Contoso.App_8wekyb3d8bbwe", L"Package.Id"},
	    {L"{id-only}", L"Contoso App", std::nullopt, L"Package.Id"},
	    {L"{package-like}", L"@{Contoso.App_8wekyb3d8bbwe?ms-resource:AppName}", std::nullopt, std::nullopt},
	    {L"{resolved-resource}", L"Contoso App", std::nullopt, std::nullopt},
	    {L"{failed-name}", L"Contoso App", std::nullopt, std::nullopt},
	    {L"{precedence-id}", L"@{Contoso.App?ms-resource:AppName}", L"Family.Name", L"Package.Id"},
	    {std::nullopt, L"Same name", L"Family.Name", std::nullopt},
	    {L"{same-b}", L"Same name", L"Family.Name", std::nullopt},
	    {L"{same-a}", L"Same name", L"Family.Name", std::nullopt}};
	const auto analysis = GetAppPackageReferenceAnalysis(inputs);
	Check(
	    analysis.packageFamilyName.rules.size() == 5 &&
	        analysis.packageIdWithoutFamilyName.rules.size() == 1 &&
	        analysis.packageLikeName.rules.size() == 1,
	    "package reference precedence yields mutually exclusive PFN, package-ID, and package-like categories");
	std::vector<std::optional<std::wstring>> sameNameIds;
	for (const auto& rule : analysis.packageFamilyName.rules)
	{
		if (rule.classificationName == L"Same name")
		{
			sameNameIds.push_back(rule.ruleId);
		}
	}
	Check(
	    sameNameIds == std::vector<std::optional<std::wstring>>{std::nullopt, L"{same-a}", L"{same-b}"},
	    "reference entries sort by classification name and then null/ordinal rule ID");
	Check(
	    analysis.packageIdWithoutFamilyName.rules[0].ruleId == std::optional<std::wstring>{L"{id-only}"} &&
	        analysis.packageLikeName.rules[0].ruleId == std::optional<std::wstring>{L"{package-like}"} &&
	        analysis.packageLikeName.rules[0].classificationName ==
	            L"@{Contoso.App_8wekyb3d8bbwe?ms-resource:AppName}",
	    "package ID is the fallback without a PFN and raw unresolved package-like names are the final fallback");

	const auto reverseInputs = std::vector<AppPackageRuleInput>(inputs.rbegin(), inputs.rend());
	const auto permuted = GetAppPackageReferenceAnalysis(reverseInputs);
	const auto ruleIds = [](const auto& category)
	{
		std::vector<std::optional<std::wstring>> values;
		for (const auto& rule : category.rules)
		{
			values.push_back(rule.ruleId);
		}
		return values;
	};
	Check(
	    ruleIds(analysis.packageFamilyName) == ruleIds(permuted.packageFamilyName) &&
	        ruleIds(analysis.packageIdWithoutFamilyName) == ruleIds(permuted.packageIdWithoutFamilyName) &&
	        ruleIds(analysis.packageLikeName) == ruleIds(permuted.packageLikeName),
	    "reference categories and their IDs are stable across input order");
	Check(
	    std::wstring_view(GetAppPackageInventoryStatusName(AppPackageInventoryStatus::Completed)) == L"completed" &&
	        std::wstring_view(GetAppPackageInventoryStatusName(AppPackageInventoryStatus::Partial)) == L"partial" &&
	        std::wstring_view(GetAppPackageInventoryStatusName(AppPackageInventoryStatus::Failed)) == L"failed",
	    "inventory status names are stable for JSON");
}

void
TestPrintAppPackageReferenceLines()
{
	const std::vector<AppPackageRuleInput> inputs{
	    {L"{pfn-only}", L"Installed App", L"Contoso.App_8wekyb3d8bbwe", L"S-1-15-2-1", L"Installed App"},
	    {L"{id-\r\nbad}", L"Alpha\tId", std::nullopt, L"S-1-15-2-2", L"Alpha\r\nId\x1b"},
	    {std::nullopt, L"", std::nullopt, L"S-1-15-2-3", L""},
	    {L"{pkg-like}", L"@Contoso.App", std::nullopt, std::nullopt, L"@Contoso\tApp"}};
	const auto refAnalysis = GetAppPackageReferenceAnalysis(inputs);

	const std::wstring expectedSummary =
	    L"   - count of rules with a package ID and no package family name: 2\n"
	    L"   - count of rules with no package ID or package family name but a package-like name: 1\n";
	Check(
	    PrintAppPackageReferenceLines(refAnalysis, AnalysisOutput::Summary) == expectedSummary,
	    "PrintAppPackageReferenceLines summary prints the two folded reference count lines without rule IDs");

	const std::wstring expectedVerbose =
	    L"   - count of rules with a package ID and no package family name: 2\n"
	    L"     (no Rule Name) (RuleId: (none))\n"
	    L"     Alpha\\r\\nId\\u001B (RuleId: {id-\\r\\nbad})\n"
	    L"   - count of rules with no package ID or package family name but a package-like name: 1\n"
	    L"     @Contoso\\tApp (RuleId: {pkg-like})\n";
	Check(
	    PrintAppPackageReferenceLines(refAnalysis, AnalysisOutput::Verbose) == expectedVerbose,
	    "PrintAppPackageReferenceLines verbose prints escaped rule names and IDs with fallbacks");

	// package-load-failed path still prints the skip message followed by the two reference lines
	std::vector<NormalizedFirewallRule> noRules;
	size_t lookupCalls = 0;
	auto failedPackageAnalysis = AnalyzePackageRules(noRules, E_ACCESSDENIED, InstalledPackageLookups(lookupCalls), {});
	failedPackageAnalysis.packagesLoadOperation = L"PackageManager.FindPackages";
	const auto combined = PrintPackageAnalysis(failedPackageAnalysis, AnalysisOutput::Summary, &refAnalysis) +
	                      PrintAppPackageReferenceLines(refAnalysis, AnalysisOutput::Summary);
	Check(
	    combined == L"  * Skipping the app-package analysis: installed packages could not be loaded: "
	                L"PackageManager.FindPackages failed (0x80070005)\n" +
	                    expectedSummary,
	    "the two package-reference lines still print after the skip message when installed packages fail to load");
}

void
TestPackageFamilyNameVerboseListKept()
{
	InboundTestRules fixture;
	auto& rule =
	    fixture
	        .Add(L"{out-block-pfn}", L"Outbound Installed App", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 8443);
	rule.Direction = FW_DIR_OUT;
	rule.Action = FW_RULE_ACTION_BLOCK;
	rule.wszPackageFamilyName = g_package_family_name;

	auto normalized = fixture.Normalize();
	size_t lookupCalls = 0;
	const auto pkgAnalysis = AnalyzePackageRules(normalized, S_OK, InstalledPackageLookups(lookupCalls), {});
	Check(
	    pkgAnalysis.packageFamilyNameRuleCount == 1 &&
	        pkgAnalysis.MissingCount(PackageReference::PackageFamilyName) == 0,
	    "the outbound Block rule is counted as an installed package family name rule with zero missing packages");

	const auto inboundAnalysis = AnalyzeInboundProfiles(normalized);
	Check(inboundAnalysis.totalRuleCount == 0, "the outbound Block rule is outside the inbound Allow population");

	std::vector<AppPackageRuleInput> refInputs;
	refInputs.push_back(
	    {normalized[0].fw_rule->wszRuleId ? std::optional<std::wstring>(normalized[0].fw_rule->wszRuleId)
	                                      : std::nullopt,
	     normalized[0].rule_name.value,
	     normalized[0].PackageFamilyName() ? std::optional<std::wstring>(normalized[0].PackageFamilyName())
	                                       : std::nullopt,
	     std::nullopt,
	     normalized[0].GetRuleNameForConsole()});
	const auto refAnalysis = GetAppPackageReferenceAnalysis(refInputs);
	Check(
	    refAnalysis.packageFamilyName.rules.size() == 1 &&
	        refAnalysis.packageFamilyName.rules[0].ruleId == std::optional<std::wstring>{L"{out-block-pfn}"},
	    "packageReferenceAnalysis records the outbound Block rule under package_family_name");

	const auto summary = PrintPackageAnalysis(pkgAnalysis, AnalysisOutput::Summary, &refAnalysis);
	const auto verbose = PrintPackageAnalysis(pkgAnalysis, AnalysisOutput::Verbose, &refAnalysis);
	const std::wstring familyCountLine = L"   - count of rules with a package family name: 1\n";
	Check(
	    summary.find(L"{out-block-pfn}") == std::wstring::npos && summary.find(familyCountLine) != std::wstring::npos &&
	        summary.find(familyCountLine, summary.find(familyCountLine) + familyCountLine.size()) == std::wstring::npos,
	    "summary output prints the family-name count once and omits the verbose rule list");
	Check(
	    verbose.find(familyCountLine + L"     outbound installed app (RuleId: {out-block-pfn})\n") !=
	            std::wstring::npos &&
	        verbose.find(familyCountLine, verbose.find(familyCountLine) + familyCountLine.size()) == std::wstring::npos,
	    "verbose output prints the installed package-family-name rule directly under the family-name count with no "
	    "repeated count");
}

void
TestRuleTargetAnalysis()
{
	const std::vector<NormalizedFirewallRule> emptyRules;
	const auto emptyAnalysis = AnalyzeRuleTargets(emptyRules);
	Check(
	    PrintRuleTargetAnalysis(emptyAnalysis) == L"  * Summary of user analysis of firewall rules:\n"
	                                              L"   - count of rules: 0\n"
	                                              L"   - Targeting specific applications: 0\n"
	                                              L"   - Targeting System (drivers): 0\n"
	                                              L"   - Targeting an NT Service: 0\n"
	                                              L"   - Targeting neither an application nor an NT Service: 0\n"
	                                              L"   - Targeting an individual user: 0\n",
	    "an empty store prints all six user-analysis lines with zero counts");

	InboundTestRules fixture;
	// 1. Inbound Allow application rule with LocalUserAuthorizationList (overlaps Application and individual user)
	auto& appUserRule =
	    fixture.Add(L"{t-app-user}", L"App User", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::Application, 9001);
	appUserRule.wszLocalUserAuthorizationList = fixture.Text(L"O:LSD:(A;;CC;;;S-1-5-18)");
	// 2. Outbound Block package rule (counts as Application target, proves outbound + Block rules are counted)
	auto& outPkgRule =
	    fixture.Add(L"{t-out-pkg}", L"Outbound Package", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::None, 9002);
	outPkgRule.Direction = FW_DIR_OUT;
	outPkgRule.Action = FW_RULE_ACTION_BLOCK;
	outPkgRule.wszPackageFamilyName = g_package_family_name;
	// 3. Outbound Allow System rule
	auto& sysRule = fixture.Add(L"{t-sys}", L"System Out", FW_PROFILE_TYPE_DOMAIN, InboundTestTarget::System, 9003);
	sysRule.Direction = FW_DIR_OUT;
	// 4. Inbound Allow-bypass Service rule (Service takes precedence over Application)
	auto& svcRule =
	    fixture.Add(L"{t-svc}", L"Service Bypass", FW_PROFILE_TYPE_PUBLIC, InboundTestTarget::Service, 9004);
	svcRule.Action = FW_RULE_ACTION_ALLOW_BYPASS;
	svcRule.wszLocalApplication = g_inbound_application;
	// 5. Neither application nor service (with LocalUserOwner SID only: must NOT count as individual user)
	auto& noneRule = fixture.Add(L"{t-none}", L"Neither", FW_PROFILE_TYPE_PRIVATE, InboundTestTarget::None, 9005);
	noneRule.Direction = FW_DIR_MAX;
	noneRule.wszLocalUserOwner = fixture.Text(L"S-1-5-21-1-2-3-1001");

	const auto normalized = fixture.Normalize();
	const auto analysis = AnalyzeRuleTargets(normalized);
	const size_t targetSum = analysis.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::Application)] +
	                         analysis.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::System)] +
	                         analysis.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::Service)] +
	                         analysis.targetRuleCounts[static_cast<size_t>(InboundRuleTarget::NoApplicationOrService)];
	Check(
	    analysis.ruleCount == 5 && targetSum == analysis.ruleCount && analysis.localUserRuleCount == 1,
	    "AnalyzeRuleTargets counts all directions and actions, sums mutually exclusive targets to ruleCount, and "
	    "counts only LocalUserAuthorizationList for localUserRuleCount");

	const std::wstring expectedText = L"  * Summary of user analysis of firewall rules:\n"
	                                  L"   - count of rules: 5\n"
	                                  L"   - Targeting specific applications: 2\n"
	                                  L"   - Targeting System (drivers): 1\n"
	                                  L"   - Targeting an NT Service: 1\n"
	                                  L"   - Targeting neither an application nor an NT Service: 1\n"
	                                  L"   - Targeting an individual user: 1\n";
	Check(
	    PrintRuleTargetAnalysis(analysis) == expectedText,
	    "PrintRuleTargetAnalysis prints the exact six-line user summary");
}

constexpr GUID
WfpGuid(unsigned long id, unsigned short marker = 0) noexcept
{
	return GUID{id, marker, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
}

constexpr unsigned long WfpLayerA = 0xA1;
constexpr unsigned long WfpLayerB = 0xA2;

constexpr GUID WfpContosoCallout = WfpGuid(0x10);
constexpr GUID WfpBuiltInCallout = WfpGuid(0x20, WfpBuiltInMarker);
constexpr GUID WfpFabrikamCallout = WfpGuid(0x30);
constexpr GUID WfpWoodgroveCallout = WfpGuid(0x40);
constexpr GUID WfpMissingCallout = WfpGuid(0xDD);
constexpr GUID WfpBuiltInSublayer = WfpGuid(0x50, WfpBuiltInMarker);
constexpr GUID WfpContosoSublayer = WfpGuid(0x60);
constexpr GUID WfpEmptySublayer = WfpGuid(0x70);
constexpr GUID WfpUncollectedSublayer = WfpGuid(0xEE);
constexpr GUID WfpBuiltInProvider = WfpGuid(0x80, WfpBuiltInMarker);
constexpr GUID WfpContosoProvider = WfpGuid(0x90);
constexpr GUID WfpIdleProvider = WfpGuid(0xA0);

constexpr auto WfpCalloutsBanner =
    L"\n"
    L"**************************************************************************************\n"
    L"                                     WFP Callouts                                     \n"
    L"**************************************************************************************\n";
constexpr auto WfpSublayersBanner =
    L"\n"
    L"**************************************************************************************\n"
    L"                                     WFP Sublayers                                    \n"
    L"**************************************************************************************\n";
constexpr auto WfpProvidersBanner =
    L"\n"
    L"**************************************************************************************\n"
    L"                                     WFP Providers                                    \n"
    L"**************************************************************************************\n";
constexpr auto WfpFiltersBanner =
    L"\n"
    L"**************************************************************************************\n"
    L"                                     WFP Filters                                      \n"
    L"**************************************************************************************\n";

CalloutDetails
MakeWfpCallout(
    const GUID& key,
    uint32_t calloutId,
    unsigned long layer,
    std::wstring name,
    std::wstring driverName,
    bool nameIsNull = false)
{
	return CalloutDetails{
	    .callout_key = key,
	    .applicable_layer = WfpGuid(layer),
	    .callout_id = calloutId,
	    .layer = FwpmLayerToString(WfpGuid(layer)),
	    .name = std::move(name),
	    .name_is_null = nameIsNull,
	    .driver_name = std::move(driverName),
	    .is_third_party_callout = !IsBuiltInCalloutKey(key),
	};
}

FilterDetails
MakeWfpFilter(
    UINT64 filterId,
    const GUID& filterKey,
    std::wstring name,
    unsigned long layer,
    const GUID& subLayerKey,
    std::optional<GUID> calloutKey,
    UINT32 flags = 0,
    std::optional<GUID> providerKey = std::nullopt)
{
	FilterDetails filter{};
	filter.filterKey = filterKey;
	filter.filterId = filterId;
	filter.layerKey = WfpGuid(layer);
	filter.subLayerKey = subLayerKey;
	// set directly: NormalizedString::Create would lowercase the name
	filter.name.value = std::move(name);
	filter.flags = flags;
	filter.providerKey = providerKey;
	if (calloutKey.has_value())
	{
		filter.action_type.type = FWP_ACTION_CALLOUT_TERMINATING;
		filter.action_type.calloutKey = calloutKey.value();
	}
	else
	{
		filter.action_type.type = FWP_ACTION_PERMIT;
	}
	return filter;
}

struct WfpFixture
{
	std::vector<CalloutDetails> callouts;
	std::vector<SubLayerDetails> sublayers;
	std::vector<ProviderDetails> providers;
	std::vector<FilterDetails> filters;
};

// the fixture's filters in filter-ID order, then key order for the two with ID 30; filter names sort differently
std::vector<FilterDetails>
MakeWfpFiltersInIdOrder()
{
	std::vector<FilterDetails> filters;
	filters.push_back(MakeWfpFilter(
	    10,
	    WfpGuid(0x100),
	    L"zulu inspect",
	    WfpLayerB,
	    WfpBuiltInSublayer,
	    WfpContosoCallout,
	    FWPM_FILTER_FLAG_DISABLED | FWPM_FILTER_FLAG_PERSISTENT));
	filters.push_back(MakeWfpFilter(
	    20,
	    WfpGuid(0x200),
	    L"mid builtin",
	    WfpLayerB,
	    WfpBuiltInSublayer,
	    WfpBuiltInCallout,
	    0,
	    WfpBuiltInProvider));
	filters.push_back(MakeWfpFilter(
	    30,
	    WfpGuid(0x331),
	    L"zeta inspect",
	    WfpLayerA,
	    WfpContosoSublayer,
	    WfpContosoCallout,
	    0,
	    WfpContosoProvider));
	filters.push_back(
	    MakeWfpFilter(30, WfpGuid(0x332), L"theta inspect", WfpLayerA, WfpContosoSublayer, WfpContosoCallout));
	filters.push_back(
	    MakeWfpFilter(40, WfpGuid(0x400), L"woodgrove one", WfpLayerB, WfpUncollectedSublayer, WfpWoodgroveCallout));
	filters.push_back(MakeWfpFilter(
	    50,
	    WfpGuid(0x500),
	    L"plain permit",
	    WfpLayerA,
	    WfpBuiltInSublayer,
	    std::nullopt,
	    FWPM_FILTER_FLAG_PERSISTENT));
	filters.push_back(
	    MakeWfpFilter(60, WfpGuid(0x600), L"missing callout", WfpLayerA, WfpBuiltInSublayer, WfpMissingCallout));
	return filters;
}

// the filters moved into the given order of their current indexes
std::vector<FilterDetails>
ReorderWfpFilters(std::vector<FilterDetails> filters, std::initializer_list<size_t> order)
{
	std::vector<FilterDetails> reordered;
	for (const auto index : order)
	{
		reordered.push_back(std::move(filters[index]));
	}
	return reordered;
}

// the order SortFilterDetailsByName leaves the filters in for a combined run
std::vector<FilterDetails>
MakeWfpFiltersInNameOrder()
{
	// mid builtin, missing callout, plain permit, theta inspect, woodgrove one, zeta inspect, zulu inspect
	return ReorderWfpFilters(MakeWfpFiltersInIdOrder(), {1, 6, 5, 3, 4, 2, 0});
}

WfpFixture
MakeWfpFixture()
{
	WfpFixture fixture;
	fixture.callouts = {
	    MakeWfpCallout(WfpContosoCallout, 101, WfpLayerA, L"Contoso Inspect", L"contoso.sys"),
	    MakeWfpCallout(WfpBuiltInCallout, 102, WfpLayerB, L"Built-in callout", L"tcpip.sys"),
	    MakeWfpCallout(WfpFabrikamCallout, 103, WfpLayerB, L"Fabrikam Filter", L""),
	    MakeWfpCallout(WfpWoodgroveCallout, 104, WfpLayerA, L"Woodgrove", L"woodgrove.sys")};
	fixture.sublayers = {
	    SubLayerDetails{
	        .subLayerKey = WfpBuiltInSublayer,
	        .displayName = L"Built-in sublayer",
	        .filterCount = 3,
	        .disabledFilterCount = 1,
	        .weight = 0x8000},
	    SubLayerDetails{
	        .subLayerKey = WfpContosoSublayer,
	        .displayName = L"Contoso sublayer",
	        .filterCount = 2,
	        .persistentFilterCount = 1,
	        .weight = 0x100,
	        .is_third_party_sublayer = true},
	    SubLayerDetails{
	        .subLayerKey = WfpEmptySublayer,
	        .displayName = L"Empty sublayer",
	        .weight = 0x10,
	        .is_third_party_sublayer = true}};
	fixture.providers = {
	    ProviderDetails{.providerKey = WfpBuiltInProvider, .displayName = L"Built-in provider", .filterCount = 1},
	    ProviderDetails{
	        .providerKey = WfpContosoProvider,
	        .displayName = L"Contoso provider",
	        .serviceName = L"ContosoSvc",
	        .filterCount = 4,
	        .disabledFilterCount = 1,
	        .persistentFilterCount = 1,
	        .is_third_party_provider = true},
	    ProviderDetails{.providerKey = WfpIdleProvider, .displayName = L"Idle provider", .is_third_party_provider = true}};
	fixture.filters = MakeWfpFiltersInIdOrder();
	return fixture;
}

auto
NoDriverInfo()
{
	return [](const std::wstring&) -> WfpDriverInfo
	{
		return {};
	};
}

WfpAnalysisResult
AnalyzeWfpFixture(
    const WfpFixture& fixture,
    const WfpLoadResults& loadResults = {},
    std::function<WfpDriverInfo(const std::wstring& driverName)> lookupDriverInfo = NoDriverInfo())
{
	return AnalyzeWfp(
	    fixture.callouts,
	    fixture.sublayers,
	    fixture.providers,
	    fixture.filters,
	    loadResults,
	    std::move(lookupDriverInfo));
}

//
// CheckWfpLines
//
// Checks the console elements, and on a mismatch prints the first element that differs.
//
void
CheckWfpLines(
    const std::vector<std::wstring>& actual,
    const std::vector<std::wstring>& expected,
    const char* description)
{
	Check(actual == expected, description);
	if (actual == expected)
	{
		return;
	}
	const auto count = std::min(actual.size(), expected.size());
	for (size_t index = 0; index < count; ++index)
	{
		if (actual[index] != expected[index])
		{
			std::printf(
			    "  element %zu: actual [%ls] expected [%ls]\n",
			    index,
			    GetEscapedConsoleText(actual[index]).c_str(),
			    GetEscapedConsoleText(expected[index]).c_str());
			return;
		}
	}
	std::printf("  %zu elements, expected %zu\n", actual.size(), expected.size());
}

// the complete console text of the fixture, element by element
std::vector<std::wstring>
GetExpectedWfpFixtureLines(AnalysisOutput output)
{
	const bool verbose = output == AnalysisOutput::Verbose;
	std::vector<std::wstring> lines{
	    WfpCalloutsBanner,
	    L"  * Total callouts: 4\n  * Total 3rd party callouts: 3\n",
	    verbose ? L"       contoso.sys [display name unavailable]\n"
	              L"           image: (not found)\n"
	              L"           callout ids: 101\n"
	              L"           Contoso Inspect\n"
	            : L"       contoso.sys [display name unavailable]\n"
	              L"           Contoso Inspect\n",
	    verbose ? L"       woodgrove.sys [display name unavailable]\n"
	              L"           image: (not found)\n"
	              L"           callout ids: 104\n"
	              L"           Woodgrove\n"
	            : L"       woodgrove.sys [display name unavailable]\n"
	              L"           Woodgrove\n",
	    verbose ? L"       (hidden) [driver name unavailable]\n"
	              L"           callout ids: 103\n"
	              L"           Fabrikam Filter\n"
	            : L"       (hidden) [driver name unavailable]\n"
	              L"           Fabrikam Filter\n"};
	if (verbose)
	{
		// the layer header repeats whenever the count order changes layer
		lines.insert(
		    lines.end(),
		    {L"\n    LAYER_A1\n",
		     L"      callout-text Contoso Inspect\n",
		     L"\n    LAYER_A2\n",
		     L"      callout-text Built-in callout\n",
		     L"\n    LAYER_A1\n",
		     L"      callout-text Woodgrove\n",
		     L"\n    LAYER_A2\n",
		     L"      callout-text Fabrikam Filter\n"});
	}

	lines.insert(
	    lines.end(),
	    {WfpSublayersBanner,
	     L"  * Total sublayers: 3\n  * Total 3rd party sublayers: 2\n",
	     L"      Contoso sublayer [weight 256]\n",
	     L"      Empty sublayer [weight 16]\n"});
	if (verbose)
	{
		lines.insert(
		    lines.end(),
		    {L"    sublayer-text Built-in sublayer\n",
		     L"    sublayer-text Contoso sublayer\n",
		     L"    sublayer-text Empty sublayer\n",
		     L"\n"});
	}

	lines.insert(
	    lines.end(),
	    {WfpProvidersBanner,
	     L"  * Total Providers: 3\n  * Total 3rd party providers: 2\n",
	     L"      Contoso provider\n",
	     L"      Idle provider\n"});
	if (verbose)
	{
		lines.insert(
		    lines.end(),
		    {L"    provider-text Built-in provider\n",
		     L"    provider-text Contoso provider\n",
		     L"    provider-text Idle provider\n"});
	}

	lines.insert(
	    lines.end(),
	    {WfpFiltersBanner,
	     L"\n",
	     L"  * Total filters: 7\n",
	     L"    * Disabled filters: 1\n",
	     L"    * Persistent filters: 2\n"});
	if (verbose)
	{
		// sorted by total filter count; the empty sublayer and the idle provider are skipped
		lines.insert(
		    lines.end(),
		    {L"\n",
		     L"  * Filter counts per sublayer\n",
		     std::format(
		         L"    {} : [filter count: 3] FWPM_SUBLAYER_TEST (disabled filters: 1, persistent filters: 0)\n",
		         GuidToString(WfpBuiltInSublayer)),
		     std::format(
		         L"    {} : [filter count: 2] Contoso sublayer (disabled: 0, persistent: 1)\n",
		         GuidToString(WfpContosoSublayer)),
		     L"\n",
		     L"  * Filter counts per provider\n",
		     L"    * Filters without provider: 5\n",
		     std::format(
		         L"    {} : [filter count: 4] provider-text Contoso provider (disabled filters: 1, persistent filters: "
		         L"1)\n",
		         GuidToString(WfpContosoProvider)),
		     std::format(
		         L"    {} : [filter count: 1] provider-text Built-in provider (disabled filters: 0, persistent "
		         L"filters: 0)\n",
		         GuidToString(WfpBuiltInProvider))});
	}

	lines.push_back(
	    std::format(
	        L"  ** WARNING: Filter missing callout references a callout that is not present on the system: {}\n",
	        GuidToString(WfpMissingCallout)));
	if (verbose)
	{
		lines.emplace_back(L"\n");
	}
	lines.insert(
	    lines.end(),
	    {L"  * Total enabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): 4 [3rd party callout filters: "
	     L"3]\n",
	     L"  * Total disabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): 1 [3rd party callout filters: "
	     L"1]\n",
	     L"    * 3rd party callouts filters\n",
	     L"      callout id 101 : [2 filters enabled] [1 filters disabled] [callout name: Contoso Inspect] [driver "
	     L"name: contoso.sys]\n",
	     L"        - filter id 10 : [filter name: zulu inspect] [layer: LAYER_A2] [sublayer: Built-in sublayer]\n",
	     L"        - filter id 30 : [filter name: zeta inspect] [layer: LAYER_A1] [sublayer: Contoso sublayer]\n",
	     L"        - filter id 30 : [filter name: theta inspect] [layer: LAYER_A1] [sublayer: Contoso sublayer]\n",
	     L"      callout id 104 : [1 filters enabled] [0 filters disabled] [callout name: Woodgrove] [driver name: "
	     L"woodgrove.sys]\n",
	     L"        - filter id 40 : [filter name: woodgrove one] [layer: LAYER_A2] [sublayer: ]\n",
	     L"      callout id 103 : [0 filters enabled] [0 filters disabled] [callout name: Fabrikam Filter] [driver "
	     L"name: (hidden)]\n"});
	if (verbose)
	{
		lines.insert(
		    lines.end(),
		    {L"\n    * Filters per Callout\n",
		     std::format(
		         L"      {} : [2 filters enabled] [1 filters disabled] [callout name: Contoso Inspect]\n",
		         GuidToString(WfpContosoCallout)),
		     std::format(
		         L"      {} : [1 filters enabled] [0 filters disabled] [callout name: FWPM_CALLOUT_TEST]\n",
		         GuidToString(WfpBuiltInCallout)),
		     std::format(
		         L"      {} : [1 filters enabled] [0 filters disabled] [callout name: Woodgrove]\n",
		         GuidToString(WfpWoodgroveCallout))});
	}
	return lines;
}

std::vector<GUID>
GetWfpCalloutKeys(const WfpAnalysisResult& analysis)
{
	std::vector<GUID> keys;
	for (const auto& callout : analysis.callouts)
	{
		keys.push_back(callout.calloutKey);
	}
	return keys;
}

std::vector<std::pair<UINT64, GUID>>
GetWfpCalloutFilterIds(const WfpAnalysisResult& analysis)
{
	std::vector<std::pair<UINT64, GUID>> ids;
	for (const auto& filter : analysis.thirdPartyCalloutFilters)
	{
		ids.emplace_back(filter.filterId, filter.filterKey);
	}
	return ids;
}

const WfpCalloutEntry*
FindWfpCallout(const WfpAnalysisResult& analysis, const GUID& key)
{
	const auto found = std::ranges::find(analysis.callouts, key, &WfpCalloutEntry::calloutKey);
	return found == analysis.callouts.end() ? nullptr : &*found;
}

// the index of the element, or the element count when it is not there
size_t
FindWfpLine(const std::vector<std::wstring>& lines, std::wstring_view line)
{
	return static_cast<size_t>(std::ranges::find(lines, line) - lines.begin());
}

// T1: callout, third-party, filter, disabled, persistent and without-provider counts
void
TestWfpAnalysisCounts()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	Check(
	    analysis.callouts.size() == 4 && analysis.filterCount == 7 && analysis.disabledFilterCount == 1 &&
	        analysis.persistentFilterCount == 2 && analysis.filtersWithoutProviderCount == 5,
	    "WFP analysis counts the callouts, filters, disabled, persistent and provider-less filters");
	Check(
	    analysis.enabledCalloutFilterCount == 4 && analysis.thirdPartyEnabledCalloutFilterCount == 3 &&
	        analysis.disabledCalloutFilterCount == 1 && analysis.thirdPartyDisabledCalloutFilterCount == 1,
	    "WFP callout filter totals count disabled filters as disabled and ignore filters without a callout");
	const auto* contoso = FindWfpCallout(analysis, WfpContosoCallout);
	const auto* builtIn = FindWfpCallout(analysis, WfpBuiltInCallout);
	const auto* fabrikam = FindWfpCallout(analysis, WfpFabrikamCallout);
	const auto* woodgrove = FindWfpCallout(analysis, WfpWoodgroveCallout);
	Check(
	    contoso && builtIn && fabrikam && woodgrove && contoso->enabledFilterCount == 2 &&
	        contoso->disabledFilterCount == 1 && builtIn->enabledFilterCount == 1 && builtIn->disabledFilterCount == 0 &&
	        woodgrove->enabledFilterCount == 1 && fabrikam->enabledFilterCount == 0 &&
	        fabrikam->disabledFilterCount == 0,
	    "WFP analysis counts each callout's enabled and disabled filters");
	Check(
	    contoso && builtIn && fabrikam && woodgrove && contoso->isThirdParty && !builtIn->isThirdParty &&
	        fabrikam->isThirdParty && woodgrove->isThirdParty,
	    "WFP analysis classifies each callout by its key");
	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	Check(
	    FindWfpLine(lines, L"  * Total callouts: 4\n  * Total 3rd party callouts: 3\n") < lines.size(),
	    "the WFP console prints the callout and third-party callout counts");
}

// T2: callouts by enabled filter count descending, then by GuidToString, whatever the input order
void
TestWfpCalloutOrder()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	const std::vector<GUID> expected{WfpContosoCallout, WfpBuiltInCallout, WfpWoodgroveCallout, WfpFabrikamCallout};
	Check(GetWfpCalloutKeys(analysis) == expected, "WFP callouts are ordered by enabled filter count, then key");

	auto reversed = MakeWfpFixture();
	std::ranges::reverse(reversed.callouts);
	reversed.filters = ReorderWfpFilters(std::move(reversed.filters), {6, 5, 4, 3, 2, 1, 0});
	auto rotated = MakeWfpFixture();
	std::ranges::rotate(rotated.callouts, rotated.callouts.begin() + 2);
	for (const auto* fixture : {&reversed, &rotated})
	{
		const auto permuted = AnalyzeWfpFixture(*fixture);
		Check(GetWfpCalloutKeys(permuted) == expected, "WFP callout order does not depend on the input order");
		for (const auto output : {AnalysisOutput::Summary, AnalysisOutput::Verbose})
		{
			CheckWfpLines(
			    GetWfpAnalysisConsoleLines(permuted, output),
			    GetWfpAnalysisConsoleLines(analysis, output),
			    "the WFP console text does not depend on the callout or filter input order");
		}
	}

	// equal counts tie on the key string, which orders these two keys opposite to their bytes
	WfpFixture tie;
	const auto lowString = WfpGuid(0x140);
	const auto highString = WfpGuid(0x220);
	tie.callouts = {
	    MakeWfpCallout(highString, 2, WfpLayerA, L"high", L"high.sys"),
	    MakeWfpCallout(lowString, 1, WfpLayerA, L"low", L"low.sys")};
	tie.filters.push_back(MakeWfpFilter(1, WfpGuid(0x901), L"one", WfpLayerA, WfpContosoSublayer, highString));
	tie.filters.push_back(MakeWfpFilter(2, WfpGuid(0x902), L"two", WfpLayerA, WfpContosoSublayer, lowString));
	Check(
	    GetWfpCalloutKeys(AnalyzeWfpFixture(tie)) == std::vector<GUID>{lowString, highString},
	    "WFP callouts with equal enabled counts are ordered by GuidToString, not by GUID bytes");
}

// T3: filters by filter ID, then by filter key, in the analysis and in the console tail
void
TestWfpCalloutFilterOrder()
{
	const std::vector<std::pair<UINT64, GUID>> expected{
	    {10, WfpGuid(0x100)}, {30, WfpGuid(0x331)}, {30, WfpGuid(0x332)}, {40, WfpGuid(0x400)}};
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	Check(
	    GetWfpCalloutFilterIds(analysis) == expected,
	    "WFP third-party callout filters are ordered by filter ID, then filter key");

	auto permutedFixture = MakeWfpFixture();
	permutedFixture.filters = ReorderWfpFilters(std::move(permutedFixture.filters), {3, 6, 0, 4, 2, 5, 1});
	const auto permuted = AnalyzeWfpFixture(permutedFixture);
	Check(
	    GetWfpCalloutFilterIds(permuted) == expected,
	    "WFP third-party callout filter order does not depend on the filter input order");
	CheckWfpLines(
	    GetWfpAnalysisConsoleLines(permuted, AnalysisOutput::Summary),
	    GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary),
	    "the WFP console filter lines do not depend on the filter input order");
	const auto lines = GetWfpAnalysisConsoleLines(permuted, AnalysisOutput::Summary);
	const auto zeta = FindWfpLine(
	    lines,
	    L"        - filter id 30 : [filter name: zeta inspect] [layer: LAYER_A1] [sublayer: Contoso sublayer]\n");
	Check(
	    zeta + 1 < lines.size() && lines[zeta + 1] ==
	                                   L"        - filter id 30 : [filter name: theta inspect] [layer: LAYER_A1] "
	                                   L"[sublayer: Contoso sublayer]\n",
	    "two WFP filters with the same ID print in filter key order");
}

// T3b: a combined run leaves the filters in name order; the console text is the same as for filter-ID order
void
TestWfpCombinedRunFilterOrder()
{
	auto byName = MakeWfpFixture();
	byName.filters = MakeWfpFiltersInNameOrder();
	const auto byId = MakeWfpFixture();
	for (const auto output : {AnalysisOutput::Summary, AnalysisOutput::Verbose})
	{
		CheckWfpLines(
		    GetWfpAnalysisConsoleLines(AnalyzeWfpFixture(byName), output),
		    GetWfpAnalysisConsoleLines(AnalyzeWfpFixture(byId), output),
		    "the WFP console prints filters in filter-ID order when the filters are sorted by name");
	}
}

// T4: built-in callouts' filters are not listed; a third-party callout without filters has no filter lines
void
TestWfpThirdPartyCalloutSelection()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	Check(
	    std::ranges::none_of(
	        analysis.thirdPartyCalloutFilters,
	        [](const WfpCalloutFilterEntry& filter) noexcept
	        {
		        return filter.calloutKey == WfpBuiltInCallout;
	        }),
	    "a filter of a built-in callout is not a third-party callout filter");
	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	Check(
	    std::ranges::none_of(
	        lines,
	        [](const std::wstring& line)
	        {
		        return line.find(L"filter id 20 ") != std::wstring::npos ||
		               line.find(L"callout id 102 ") != std::wstring::npos;
	        }),
	    "the WFP console does not list a built-in callout or its filters in the third-party tail");
	const auto fabrikam = FindWfpLine(
	    lines,
	    L"      callout id 103 : [0 filters enabled] [0 filters disabled] [callout name: Fabrikam Filter] [driver "
	    L"name: (hidden)]\n");
	Check(fabrikam + 1 == lines.size(), "a third-party callout without filters is listed with no filter lines");
}

// T5: a filter whose callout was not collected is a WARNING line after the filter totals, and counted nowhere
void
TestWfpUnresolvedCalloutReference()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	Check(
	    analysis.unresolvedCalloutReferences.size() == 1 &&
	        analysis.unresolvedCalloutReferences[0].filterId == 60 &&
	        analysis.unresolvedCalloutReferences[0].filterKey == WfpGuid(0x600) &&
	        analysis.unresolvedCalloutReferences[0].filterName == L"missing callout" &&
	        analysis.unresolvedCalloutReferences[0].calloutKey == WfpMissingCallout &&
	        !analysis.unresolvedCalloutReferences[0].disabled,
	    "a filter whose callout was not collected is an unresolved reference");
	Check(
	    analysis.enabledCalloutFilterCount == 4 && FindWfpCallout(analysis, WfpMissingCallout) == nullptr,
	    "an unresolved reference is not counted in any callout");

	const auto warning = std::format(
	    L"  ** WARNING: Filter missing callout references a callout that is not present on the system: {}\n",
	    GuidToString(WfpMissingCallout));
	const auto summary = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	const auto summaryWarning = FindWfpLine(summary, warning);
	Check(
	    summaryWarning > 0 && summaryWarning + 1 < summary.size() &&
	        summary[summaryWarning - 1] == L"    * Persistent filters: 2\n" &&
	        summary[summaryWarning + 1].starts_with(L"  * Total enabled filters that invoke a callout"),
	    "the WFP WARNING follows the filter totals and precedes the callout totals");
	const auto verbose = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Verbose);
	const auto verboseWarning = FindWfpLine(verbose, warning);
	Check(
	    verboseWarning > 0 && verboseWarning + 1 < verbose.size() &&
	        verbose[verboseWarning - 1].find(L"provider-text Built-in provider (disabled") != std::wstring::npos &&
	        verbose[verboseWarning + 1] == L"\n",
	    "the verbose WFP WARNING follows the per-provider counts and precedes the blank line");

	WfpFixture unordered;
	unordered.filters.push_back(MakeWfpFilter(9, WfpGuid(0x909), L"nine", WfpLayerA, WfpContosoSublayer, WfpMissingCallout));
	unordered.filters.push_back(MakeWfpFilter(
	    3,
	    WfpGuid(0x903),
	    L"three",
	    WfpLayerA,
	    WfpContosoSublayer,
	    WfpMissingCallout,
	    FWPM_FILTER_FLAG_DISABLED));
	const auto references = AnalyzeWfpFixture(unordered).unresolvedCalloutReferences;
	Check(
	    references.size() == 2 && references[0].filterId == 3 && references[0].disabled &&
	        references[1].filterId == 9 && !references[1].disabled,
	    "unresolved references are ordered by filter ID and record whether the filter is disabled");
}

// T6: a callout without a driver name prints (hidden) in both lines; a driver name is escaped
void
TestWfpCalloutDriverName()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	Check(
	    FindWfpLine(lines, L"       (hidden) [driver name unavailable]\n           Fabrikam Filter\n") < lines.size() &&
	        lines.back().ends_with(L"[driver name: (hidden)]\n"),
	    "a callout without a driver name prints (hidden) in the callout list and the tail");

	WfpFixture escaped;
	escaped.callouts = {MakeWfpCallout(WfpContosoCallout, 7, WfpLayerA, L"Contoso", L"evil\r\nx.sys")};
	const auto escapedLines = GetWfpAnalysisConsoleLines(AnalyzeWfpFixture(escaped), AnalysisOutput::Summary);
	Check(
	    FindWfpLine(escapedLines, L"       evil\\r\\nx.sys [display name unavailable]\n           Contoso\n") <
	            escapedLines.size() &&
	        escapedLines.back() ==
	            L"      callout id 7 : [0 filters enabled] [0 filters disabled] [callout name: Contoso] [driver name: "
	            L"evil\\r\\nx.sys]\n",
	    "a callout's driver name is escaped in the callout list and the tail");
}

// T7: a filter's sublayer name is the first collected sublayer with its key, else empty (nullopt)
void
TestWfpFilterSublayerName()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	const auto& filters = analysis.thirdPartyCalloutFilters;
	Check(
	    filters.size() == 4 && filters[0].sublayerName == std::optional<std::wstring>{L"Built-in sublayer"} &&
	        filters[0].layerName == "LAYER_A2" && filters[3].filterId == 40 && !filters[3].sublayerName.has_value(),
	    "a filter's sublayer name comes from its sublayer, and is nullopt when the sublayer was not collected");
	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	Check(
	    FindWfpLine(lines, L"        - filter id 40 : [filter name: woodgrove one] [layer: LAYER_A2] [sublayer: ]\n") <
	        lines.size(),
	    "an uncollected sublayer prints an empty sublayer name");

	WfpFixture duplicate;
	duplicate.callouts = {MakeWfpCallout(WfpContosoCallout, 7, WfpLayerA, L"Contoso", L"contoso.sys")};
	duplicate.sublayers = {
	    SubLayerDetails{.subLayerKey = WfpContosoSublayer, .displayName = L"first"},
	    SubLayerDetails{.subLayerKey = WfpContosoSublayer, .displayName = L"second"}};
	duplicate.filters.push_back(MakeWfpFilter(1, WfpGuid(0x901), L"one", WfpLayerA, WfpContosoSublayer, WfpContosoCallout));
	const auto first = AnalyzeWfpFixture(duplicate);
	std::ranges::reverse(duplicate.sublayers);
	const auto second = AnalyzeWfpFixture(duplicate);
	Check(
	    first.thirdPartyCalloutFilters.size() == 1 && second.thirdPartyCalloutFilters.size() == 1 &&
	        first.thirdPartyCalloutFilters[0].sublayerName == std::optional<std::wstring>{L"first"} &&
	        second.thirdPartyCalloutFilters[0].sublayerName == std::optional<std::wstring>{L"second"},
	    "when two sublayers have the filter's key, the first in input order names it");
}

// T8: the exact console text in both modes
void
TestWfpConsoleText()
{
	const auto analysis = AnalyzeWfpFixture(MakeWfpFixture());
	CheckWfpLines(
	    GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary),
	    GetExpectedWfpFixtureLines(AnalysisOutput::Summary),
	    "the summary WFP console text is exact");
	CheckWfpLines(
	    GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Verbose),
	    GetExpectedWfpFixtureLines(AnalysisOutput::Verbose),
	    "the verbose WFP console text is exact");
}

// T9: external strings print escaped, each in one element that ends its own line
void
TestWfpConsoleTextIsEscaped()
{
	const std::wstring hostile =
	    std::wstring{L"x\r\n\t"} + L"\x7F" + L"\x85" + L"\u2028" + L"\u2029" + L"\x1B" + L"[0m" + L"end";
	WfpFixture fixture;
	fixture.callouts = {MakeWfpCallout(WfpContosoCallout, 7, WfpLayerA, L"callout " + hostile, L"driver " + hostile)};
	fixture.sublayers = {SubLayerDetails{
	    .subLayerKey = WfpContosoSublayer,
	    .displayName = L"sublayer " + hostile,
	    .filterCount = 1,
	    .weight = 1,
	    .is_third_party_sublayer = true}};
	fixture.providers = {ProviderDetails{
	    .providerKey = WfpContosoProvider,
	    .displayName = L"provider " + hostile,
	    .filterCount = 1,
	    .is_third_party_provider = true}};
	fixture.filters.push_back(
	    MakeWfpFilter(1, WfpGuid(0x901), L"filter " + hostile, WfpLayerA, WfpContosoSublayer, WfpContosoCallout));
	fixture.filters.push_back(
	    MakeWfpFilter(2, WfpGuid(0x902), L"orphan " + hostile, WfpLayerA, WfpContosoSublayer, WfpMissingCallout));
	const auto escaped = GetEscapedConsoleText(hostile);
	Check(escaped.find(L'\n') == std::wstring::npos, "the hostile WFP text escapes to one line");

	for (const auto output : {AnalysisOutput::Summary, AnalysisOutput::Verbose})
	{
		const auto lines = GetWfpAnalysisConsoleLines(AnalyzeWfpFixture(fixture), output);
		size_t hostileLines = 0;
		bool allEscaped = true;
		for (const auto& line : lines)
		{
			for (const auto character : line)
			{
				if ((character < 0x20 && character != L'\n') || (character >= 0x7F && character <= 0x9F) ||
				    character == 0x2028 || character == 0x2029)
				{
					allEscaped = false;
				}
			}
			if (line.find(L"end") != std::wstring::npos)
			{
				++hostileLines;
				allEscaped = allEscaped && line.ends_with(L'\n');
				if (line.starts_with(L"       driver "))
				{
					const auto expectedLineCount = output == AnalysisOutput::Verbose ? 4 : 2;
					allEscaped = allEscaped && std::ranges::count(line, L'\n') == expectedLineCount;
					size_t pos = 0;
					size_t hostileSublines = 0;
					while (pos < line.size())
					{
						const auto nl = line.find(L'\n', pos);
						const auto subline = std::wstring_view{line}.substr(pos, nl - pos);
						if (subline.find(L"end") != std::wstring_view::npos)
						{
							++hostileSublines;
							allEscaped = allEscaped && subline.find(escaped) != std::wstring_view::npos;
						}
						pos = nl + 1;
					}
					allEscaped = allEscaped && hostileSublines == 2;
				}
				else
				{
					allEscaped =
					    allEscaped && line.find(escaped) != std::wstring::npos && std::ranges::count(line, L'\n') == 1;
				}
			}
		}
		Check(allEscaped, "every WFP external string prints escaped, in an element that ends its own single line");
		// the callout, sublayer, provider, WARNING, tail callout and tail filter lines; verbose adds the callout,
		// sublayer and provider lists, the per-sublayer and per-provider counts and the filters per callout
		Check(
		    hostileLines == (output == AnalysisOutput::Verbose ? 12u : 6u),
		    "every WFP line with an external string was checked");
	}
}

// a description of every field AnalyzeWfp reads, in input order
std::vector<std::wstring>
DescribeWfpInputs(const WfpFixture& fixture)
{
	std::vector<std::wstring> described;
	for (const auto& callout : fixture.callouts)
	{
		described.push_back(
		    std::format(
		        L"callout {} {} {} {} {} {} {} {} {} {} {}",
		        GuidToString(callout.callout_key),
		        GuidToString(callout.applicable_layer),
		        callout.callout_id,
		        std::wstring(callout.layer.begin(), callout.layer.end()),
		        callout.name,
		        callout.description,
		        callout.driver_name,
		        callout.referenced_by_filter_count_enabled,
		        callout.referenced_by_filter_count_disabled,
		        callout.is_third_party_callout,
		        callout.name_is_non_ascii_string));
	}
	for (const auto& sublayer : fixture.sublayers)
	{
		described.push_back(
		    std::format(
		        L"sublayer {} {} {} {} {} {} {} {}",
		        GuidToString(sublayer.subLayerKey),
		        sublayer.displayName,
		        sublayer.description,
		        sublayer.filterCount,
		        sublayer.disabledFilterCount,
		        sublayer.persistentFilterCount,
		        sublayer.weight,
		        sublayer.is_third_party_sublayer));
	}
	for (const auto& provider : fixture.providers)
	{
		described.push_back(
		    std::format(
		        L"provider {} {} {} {} {} {} {}",
		        GuidToString(provider.providerKey),
		        provider.displayName,
		        provider.serviceName,
		        provider.filterCount,
		        provider.disabledFilterCount,
		        provider.persistentFilterCount,
		        provider.is_third_party_provider));
	}
	for (const auto& filter : fixture.filters)
	{
		described.push_back(
		    std::format(
		        L"filter {} {} {} {} {} {} {} {} {} {}",
		        GuidToString(filter.filterKey),
		        filter.filterId,
		        GuidToString(filter.layerKey),
		        GuidToString(filter.subLayerKey),
		        filter.name.value,
		        filter.flags,
		        filter.providerKey.has_value() ? GuidToString(filter.providerKey.value()) : L"none",
		        static_cast<uint32_t>(filter.action_type.type),
		        filter.InvokesCallout() ? GuidToString(filter.action_type.calloutKey) : L"none",
		        filter.numFilterConditions));
	}
	return described;
}

// T10: AnalyzeWfp does not modify its inputs
void
TestWfpAnalysisLeavesInputsUnchanged()
{
	auto fixture = MakeWfpFixture();
	// counts the loader left from an earlier analysis, which AnalyzeWfp must neither use nor reset
	fixture.callouts[0].referenced_by_filter_count_enabled = 99;
	fixture.callouts[0].referenced_by_filter_count_disabled = 98;
	fixture.filters = MakeWfpFiltersInNameOrder();
	const auto before = DescribeWfpInputs(fixture);
	const auto analysis = AnalyzeWfpFixture(fixture);
	Check(DescribeWfpInputs(fixture) == before, "AnalyzeWfp leaves its inputs, and their order, unchanged");
	const auto* contoso = FindWfpCallout(analysis, WfpContosoCallout);
	Check(
	    contoso && contoso->enabledFilterCount == 2 && contoso->disabledFilterCount == 1,
	    "AnalyzeWfp counts the filters itself rather than using the loader's counts");
}

// T16: after a failed callout enumeration the loader leaves every callout unclassified; the key still classifies it
void
TestWfpPartialCalloutEnumeration()
{
	WfpFixture fixture;
	fixture.callouts = {
	    MakeWfpCallout(WfpContosoCallout, 101, WfpLayerA, L"Contoso Inspect", L""),
	    MakeWfpCallout(WfpBuiltInCallout, 102, WfpLayerA, L"Built-in callout", L"")};
	for (auto& callout : fixture.callouts)
	{
		callout.is_third_party_callout = false;
	}
	fixture.sublayers = {SubLayerDetails{.subLayerKey = WfpContosoSublayer, .displayName = L"Contoso sublayer"}};
	fixture.filters.push_back(
	    MakeWfpFilter(1, WfpGuid(0x901), L"collected", WfpLayerA, WfpContosoSublayer, WfpContosoCallout));
	fixture.filters.push_back(
	    MakeWfpFilter(2, WfpGuid(0x902), L"uncollected", WfpLayerA, WfpContosoSublayer, WfpMissingCallout));
	fixture.filters.push_back(
	    MakeWfpFilter(3, WfpGuid(0x903), L"built-in", WfpLayerA, WfpContosoSublayer, WfpBuiltInCallout));

	const auto analysis = AnalyzeWfpFixture(
	    fixture,
	    WfpLoadResults{.callouts = {.error = HRESULT_FROM_WIN32(ERROR_GEN_FAILURE), .step = WfpLoadStep::Enumerate}});
	const auto* contoso = FindWfpCallout(analysis, WfpContosoCallout);
	Check(
	    contoso && contoso->isThirdParty && analysis.thirdPartyEnabledCalloutFilterCount == 1 &&
	        analysis.thirdPartyCalloutFilters.size() == 1 && analysis.thirdPartyCalloutFilters[0].filterId == 1,
	    "after a partial callout enumeration a collected third-party callout is classified by its key and counted");
	Check(!analysis.calloutInventoryComplete, "a failed callout enumeration leaves the callout inventory incomplete");
	Check(
	    analysis.unresolvedCalloutReferences.size() == 1 && analysis.unresolvedCalloutReferences[0].filterId == 2,
	    "after a partial callout enumeration a filter of an uncollected callout is an unresolved reference");
	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	const auto tail = FindWfpLine(
	    lines,
	    L"      callout id 101 : [1 filters enabled] [0 filters disabled] [callout name: Contoso Inspect] [driver "
	    L"name: (hidden)]\n");
	Check(
	    FindWfpLine(lines, L"  * Total callouts: 2\n  * Total 3rd party callouts: 1\n") < lines.size() &&
	        tail + 1 < lines.size() &&
	        lines[tail + 1] ==
	            L"        - filter id 1 : [filter name: collected] [layer: LAYER_A1] [sublayer: Contoso sublayer]\n",
	    "after a partial callout enumeration the console lists the third-party callout and its filters");
	const auto undetermined = std::format(
	    L"  ** WARNING: Filter uncollected references a callout that was not collected; whether it is present could "
	    L"not "
	    L"be determined: {}\n",
	    GuidToString(WfpMissingCallout));
	Check(
	    FindWfpLine(lines, undetermined) < lines.size() && std::ranges::none_of(
	                                                           lines,
	                                                           [](const std::wstring& line)
	                                                           {
		                                                           return line.find(L"not present on the system") !=
		                                                                  std::wstring::npos;
	                                                           }),
	    "after a partial callout enumeration the console does not claim an uncollected callout is absent");

	const auto driverNames = AnalyzeWfpFixture(
	    fixture,
	    WfpLoadResults{
	        .callouts = {.error = HRESULT_FROM_WIN32(ERROR_GEN_FAILURE), .step = WfpLoadStep::ReadDriverNames}});
	const auto atStart = AnalyzeWfpFixture(
	    fixture,
	    WfpLoadResults{.callouts = {.error = E_ACCESSDENIED, .step = WfpLoadStep::OpenEngine}});
	Check(
	    driverNames.calloutInventoryComplete && AnalyzeWfpFixture(fixture).calloutInventoryComplete &&
	        !atStart.calloutInventoryComplete,
	    "only a callout load that failed before enumeration finished leaves the callout inventory incomplete");
}

// N1: the console prints a null name, an empty name and a literal "(no name)" as "(no name)" (the earlier printf
// text), while the collected consoleName keeps the empty name empty
void
TestWfpCalloutNullEmptyAndLiteralNamesPrintTheSame()
{
	WfpFixture fixture;
	fixture.callouts = {
	    MakeWfpCallout(WfpGuid(0x810), 1, WfpLayerA, L"", L"null.sys", true),
	    MakeWfpCallout(WfpGuid(0x811), 2, WfpLayerA, L"", L"empty.sys"),
	    MakeWfpCallout(WfpGuid(0x812), 3, WfpLayerA, L"(no name)", L"literal.sys")};
	const auto analysis = AnalyzeWfpFixture(fixture);
	std::vector<std::pair<uint32_t, std::wstring>> consoleNames;
	for (const auto& callout : analysis.callouts)
	{
		consoleNames.emplace_back(callout.calloutId, callout.consoleName);
	}
	std::ranges::sort(consoleNames);
	Check(
	    consoleNames.size() == 3 && consoleNames[0].second == L"(no name)" && consoleNames[1].second.empty() &&
	        consoleNames[2].second == L"(no name)",
	    "N1: consoleName is (no name) for a null name, empty for an empty name, and the literal for a literal name");

	const auto lines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	std::wstring text;
	for (const auto& line : lines)
	{
		text += line;
	}
	Check(
	    text.contains(L"       empty.sys [display name unavailable]\n           (no name)\n") &&
	        text.contains(L"       literal.sys [display name unavailable]\n           (no name)\n") &&
	        text.contains(L"       null.sys [display name unavailable]\n           (no name)\n"),
	    "N1: a null, empty and literal callout name print the same grouped console lines");
}

// T17: printed through the C runtime, the elements give the same bytes as the 3bbf85e printf calls
void
TestWfpConsoleBytesMatchTheEarlierPrintfCalls()
{
	const auto callout = WfpGuid(0x710);
	const auto sublayer = WfpGuid(0x720);
	const auto missing = WfpGuid(0x7DD);
	const std::wstring calloutName = L"Caf\u00e9 callout";
	const std::wstring sublayerName = L"Sub \u4e2d layer";
	WfpFixture fixture;
	fixture.callouts = {MakeWfpCallout(callout, 7, WfpLayerA, calloutName, L"cafe.sys")};
	fixture.sublayers = {SubLayerDetails{
	    .subLayerKey = sublayer,
	    .displayName = sublayerName,
	    .weight = 5,
	    .is_third_party_sublayer = true}};
	fixture.providers = {
	    ProviderDetails{.providerKey = WfpGuid(0x730), .displayName = L"after provider", .is_third_party_provider = true}};
	fixture.filters.push_back(MakeWfpFilter(1, WfpGuid(0x741), L"filter \u4e2d one", WfpLayerA, sublayer, callout));
	fixture.filters.push_back(
	    MakeWfpFilter(2, WfpGuid(0x742), L"after filter", WfpLayerA, sublayer, callout, FWPM_FILTER_FLAG_DISABLED));
	fixture.filters.push_back(MakeWfpFilter(3, WfpGuid(0x743), L"missing \u4e2d", WfpLayerA, sublayer, missing));
	const auto lines = GetWfpAnalysisConsoleLines(AnalyzeWfpFixture(fixture), AnalysisOutput::Summary);

	std::string current;
	{
		CaptureStdout capture;
		for (const auto& line : lines)
		{
			std::printf("%ls", line.c_str());
		}
		current = capture.Finish();
	}

	// the 3bbf85e printf calls (WriteWfpCallouts, WriteWfpSubLayers, WriteWfpProviders, WriteWfpFilters,
	// UpdateCalloutsByFilterCounts and OutputWfpDetails) for the same fixture without -verbose
	std::string earlier;
	{
		CaptureStdout capture;
		std::printf(
		    "\n"
		    "**************************************************************************************\n"
		    "                                     WFP Callouts                                     \n"
		    "**************************************************************************************\n");
		std::printf(
		    "  * Total callouts: %zu\n"
		    "  * Total 3rd party callouts: %zd\n",
		    size_t{1},
		    ptrdiff_t{1});
		std::printf(
		    "       %ls [display name unavailable]\n"
		    "           %ls\n",
		    GetEscapedConsoleText(L"cafe.sys").c_str(),
		    GetEscapedConsoleText(calloutName).c_str());
		std::printf(
		    "\n"
		    "**************************************************************************************\n"
		    "                                     WFP Sublayers                                    \n"
		    "**************************************************************************************\n");
		std::printf(
		    "  * Total sublayers: %zu\n"
		    "  * Total 3rd party sublayers: %zd\n",
		    size_t{1},
		    ptrdiff_t{1});
		std::printf(
		    "      %ls [weight %hu]\n",
		    GetEscapedConsoleText(sublayerName).c_str(),
		    static_cast<unsigned short>(5));
		std::printf(
		    "\n"
		    "**************************************************************************************\n"
		    "                                     WFP Providers                                    \n"
		    "**************************************************************************************\n");
		std::printf(
		    "  * Total Providers: %zu\n"
		    "  * Total 3rd party providers: %zd\n",
		    size_t{1},
		    ptrdiff_t{1});
		std::printf("      %ls\n", GetEscapedConsoleText(L"after provider").c_str());
		std::printf(
		    "\n"
		    "**************************************************************************************\n"
		    "                                     WFP Filters                                      \n"
		    "**************************************************************************************\n");
		std::printf("\n");
		std::printf("  * Total filters: %zu\n", size_t{3});
		std::printf("    * Disabled filters: %zu\n", size_t{1});
		std::printf("    * Persistent filters: %zu\n", size_t{0});
		std::printf(
		    "  ** WARNING: Filter %ls references a callout that is not present on the system: %ls\n",
		    GetEscapedConsoleText(L"missing \u4e2d").c_str(),
		    GuidToString(missing).c_str());
		std::printf(
		    "  * Total enabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): %llu [3rd party callout filters: "
		    "%llu]\n",
		    1ull,
		    1ull);
		std::printf(
		    "  * Total disabled filters that invoke a callout (FWP_ACTION_FLAG_CALLOUT): %llu [3rd party callout "
		    "filters: %llu]\n",
		    1ull,
		    1ull);
		std::printf("    * 3rd party callouts filters\n");
		std::printf(
		    "      callout id %u : [%llu filters enabled] [%llu filters disabled] [callout name: %ls] [driver "
		    "name: %ls]\n",
		    7u,
		    1ull,
		    1ull,
		    GetEscapedConsoleText(calloutName).c_str(),
		    GetEscapedConsoleText(L"cafe.sys").c_str());
		std::printf(
		    "        - filter id %llu : [filter name: %ls] [layer: %hs] [sublayer: %ls]\n",
		    1ull,
		    GetEscapedConsoleText(L"filter \u4e2d one").c_str(),
		    FwpmLayerToString(WfpGuid(WfpLayerA)).c_str(),
		    GetEscapedConsoleText(sublayerName).c_str());
		std::printf(
		    "        - filter id %llu : [filter name: %ls] [layer: %hs] [sublayer: %ls]\n",
		    2ull,
		    GetEscapedConsoleText(L"after filter").c_str(),
		    FwpmLayerToString(WfpGuid(WfpLayerA)).c_str(),
		    GetEscapedConsoleText(sublayerName).c_str());
		earlier = capture.Finish();
	}

	Check(!current.empty() && current == earlier, "the WFP console bytes match the 3bbf85e printf calls");
	// U+4E2D has no C-locale conversion, so it cuts its own line; U+00E9 converts to one byte
	Check(
	    current.find("       cafe.sys [display name unavailable]\n           Caf\xE9 callout\n") != std::string::npos &&
	        current.find("layer [weight 5]") == std::string::npos,
	    "the C locale prints U+00E9 and cuts the line at U+4E2D");
	Check(
	    current.find("WFP Providers") != std::string::npos &&
	        current.find("  * Total enabled filters that invoke a callout") != std::string::npos &&
	        current.find("        - filter id 2 : [filter name: after filter] [layer: LAYER_A1] [sublayer: Sub ") !=
	            std::string::npos,
	    "the WFP element after each cut line is printed");
}

void
TestExtractWfpDriverServiceName()
{
	Check(
	    ExtractWfpDriverServiceName(L"\\Driver\\ilowfp") == L"ilowfp",
	    "ExtractWfpDriverServiceName strips leading \\Driver\\");
	Check(
	    ExtractWfpDriverServiceName(L"\\DRIVER\\WdNisDrv") == L"WdNisDrv",
	    "ExtractWfpDriverServiceName strips \\DRIVER\\ case-insensitively");
	Check(
	    ExtractWfpDriverServiceName(L"\\FileSystem\\fltMgr") == L"fltMgr",
	    "ExtractWfpDriverServiceName returns the segment after the last backslash");
	Check(
	    ExtractWfpDriverServiceName(L"myDrv") == L"myDrv",
	    "ExtractWfpDriverServiceName keeps a plain service name unchanged");
	Check(
	    ExtractWfpDriverServiceName(L"") == L"" && ExtractWfpDriverServiceName(L" \t\r\n ") == L"",
	    "ExtractWfpDriverServiceName returns empty for empty or whitespace input");
	Check(
	    ExtractWfpDriverServiceName(L"\\Driver\\") == L"" && ExtractWfpDriverServiceName(L"\\FileSystem\\") == L"" &&
	        ExtractWfpDriverServiceName(L"foo\\") == L"" && ExtractWfpDriverServiceName(L"\\") == L"",
	    "ExtractWfpDriverServiceName returns empty for a trailing backslash");
	Check(
	    ExtractWfpDriverServiceName(L"  \\Driver\\ilowfp\t ") == L"ilowfp",
	    "ExtractWfpDriverServiceName trims surrounding ASCII whitespace");
}

void
TestNormalizeDriverImagePath()
{
	Check(
	    NormalizeDriverImagePath(L"\\??\\C:\\Windows\\System32\\drivers\\foo.sys", L"C:\\Windows") ==
	        std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"},
	    "NormalizeDriverImagePath strips the \\??\\ prefix");
	Check(
	    NormalizeDriverImagePath(L"\\SystemRoot\\System32\\drivers\\foo.sys", L"C:\\Windows") ==
	        std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"},
	    "NormalizeDriverImagePath expands \\SystemRoot\\ with explicit systemRoot");
	Check(
	    NormalizeDriverImagePath(L"\\SYSTEMROOT\\System32\\drivers\\foo.sys", L"C:\\Windows\\") ==
	        std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"},
	    "NormalizeDriverImagePath expands \\SYSTEMROOT\\ case-insensitively and trims trailing slash on systemRoot");
	Check(
	    NormalizeDriverImagePath(L"System32\\drivers\\foo.sys", L"C:\\Windows") ==
	            std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"} &&
	        NormalizeDriverImagePath(L"System32\\drivers\\foo.sys", L"C:\\Windows\\") ==
	            std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"},
	    "NormalizeDriverImagePath expands System32\\ relative paths using systemRoot");
	Check(
	    NormalizeDriverImagePath(L"  \" C:\\Windows\\System32\\drivers\\foo.sys \" \t", L"C:\\Windows") ==
	        std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\foo.sys"},
	    "NormalizeDriverImagePath trims outer whitespace and matching quotes");
	Check(
	    !NormalizeDriverImagePath(L"", L"C:\\Windows").has_value() &&
	        !NormalizeDriverImagePath(L"   \t\r\n", L"C:\\Windows").has_value() &&
	        !NormalizeDriverImagePath(L"\"\"", L"C:\\Windows").has_value() &&
	        !NormalizeDriverImagePath(L"\\??\\", L"C:\\Windows").has_value(),
	    "NormalizeDriverImagePath rejects empty and whitespace-only paths");
	Check(
	    !NormalizeDriverImagePath(L"drivers\\foo.sys", L"C:\\Windows").has_value(),
	    "NormalizeDriverImagePath rejects relative paths outside System32\\");
	Check(
	    !NormalizeDriverImagePath(L"\u00C9:\\Windows\\System32\\drivers\\foo.sys", L"C:\\Windows").has_value(),
	    "NormalizeDriverImagePath rejects a non-ASCII drive letter");
	Check(
	    !NormalizeDriverImagePath(L"\\\\server\\share\\x.sys", L"C:\\Windows").has_value() &&
	        !NormalizeDriverImagePath(L"\\??\\UNC\\server\\share\\x.sys", L"C:\\Windows").has_value(),
	    "NormalizeDriverImagePath rejects UNC paths");
	Check(
	    !NormalizeDriverImagePath(L"\\SystemRoot\\System32\\drivers\\foo.sys", L"").has_value() &&
	        !NormalizeDriverImagePath(L"System32\\drivers\\foo.sys", L"").has_value(),
	    "NormalizeDriverImagePath returns nullopt when systemRoot is empty for SystemRoot/System32 paths");

	// 1-arg overload using the real system Windows directory
	std::wstring realSystemRoot;
	const UINT length = GetSystemWindowsDirectoryW(nullptr, 0);
	if (length > 0)
	{
		realSystemRoot.resize(length);
		const UINT written = GetSystemWindowsDirectoryW(realSystemRoot.data(), length);
		realSystemRoot.resize(written);
		while (!realSystemRoot.empty() && realSystemRoot.back() == L'\\')
		{
			realSystemRoot.pop_back();
		}
	}
	Check(!realSystemRoot.empty(), "GetSystemWindowsDirectoryW returned a non-empty system root");
	const auto expectedRealPath = realSystemRoot + L"\\System32\\drivers\\foo.sys";
	Check(
	    NormalizeDriverImagePath(L"\\SystemRoot\\System32\\drivers\\foo.sys") ==
	            std::optional<std::wstring>{expectedRealPath} &&
	        NormalizeDriverImagePath(L"System32\\drivers\\foo.sys") == std::optional<std::wstring>{expectedRealPath} &&
	        !NormalizeDriverImagePath(L"drivers\\foo.sys").has_value(),
	    "NormalizeDriverImagePath 1-arg overload resolves against the real system root");
}

bool
DriverInfoEquals(const WfpDriverInfo& lhs, const WfpDriverInfo& rhs) noexcept
{
	const auto sameStr = [](PCWSTR left, PCWSTR right) noexcept
	{
		if (left == nullptr || right == nullptr)
		{
			return left == right;
		}
		return std::wstring_view{left} == std::wstring_view{right};
	};
	return lhs.displayName == rhs.displayName && lhs.imagePath == rhs.imagePath &&
	       sameStr(lhs.imagePathSource, rhs.imagePathSource) && sameStr(lhs.operation, rhs.operation) &&
	       lhs.error == rhs.error && sameStr(lhs.imagePathOperation, rhs.imagePathOperation) &&
	       lhs.imagePathError == rhs.imagePathError;
}

bool
DriverGroupsEqual(const std::vector<WfpCalloutDriverGroup>& lhs, const std::vector<WfpCalloutDriverGroup>& rhs) noexcept
{
	if (lhs.size() != rhs.size())
	{
		return false;
	}
	for (size_t index = 0; index < lhs.size(); ++index)
	{
		if (lhs[index].driverName != rhs[index].driverName || !DriverInfoEquals(lhs[index].info, rhs[index].info) ||
		    lhs[index].calloutNames != rhs[index].calloutNames || lhs[index].calloutIds != rhs[index].calloutIds)
		{
			return false;
		}
	}
	return true;
}

void
TestWfpThirdPartyCalloutsGroupByDriver()
{
	const auto builtInKey = WfpGuid(0x500, WfpBuiltInMarker);
	WfpFixture fixture;
	fixture.callouts = {
	    // Alpha: mixed-case driver spellings; ID 10 has "\Driver\alpha" (lowest ID), ID 50 has "\Driver\Alpha"
	    MakeWfpCallout(WfpGuid(0x511), 50, WfpLayerA, L"Zulu Inspect", L"\\Driver\\Alpha"),
	    MakeWfpCallout(WfpGuid(0x512), 10, WfpLayerA, L"alpha filter", L"\\Driver\\alpha"),
	    MakeWfpCallout(WfpGuid(0x513), 30, WfpLayerA, L"Alpha Filter", L"\\Driver\\ALPHA"),
	    MakeWfpCallout(WfpGuid(0x514), 40, WfpLayerA, L"Zulu Inspect", L"\\Driver\\alpha"),
	    MakeWfpCallout(WfpGuid(0x515), 20, WfpLayerA, L"Bravo Inspect", L"\\Driver\\alpha"),
	    MakeWfpCallout(WfpGuid(0x516), 60, WfpLayerA, L"", L"\\Driver\\alpha", true),
	    MakeWfpCallout(WfpGuid(0x517), 70, WfpLayerA, L"", L"\\Driver\\alpha"),
	    MakeWfpCallout(WfpGuid(0x518), 80, WfpLayerA, L"(no name)", L"\\Driver\\alpha"),
	    // Gamma: display name failure + absent image path
	    MakeWfpCallout(WfpGuid(0x531), 301, WfpLayerA, L"Gamma Callout", L"\\Driver\\Gamma"),
	    // Hidden driver: must sort strictly last and never invoke lookupDriverInfo
	    MakeWfpCallout(WfpGuid(0x541), 405, WfpLayerB, L"Hidden Two", L""),
	    MakeWfpCallout(WfpGuid(0x542), 401, WfpLayerB, L"Hidden One", L""),
	    // Built-in callout with a non-empty driverName: gets driverImagePath via lookup, excluded from third-party groups
	    MakeWfpCallout(builtInKey, 5, WfpLayerB, L"Built-in TCP", L"\\Driver\\Tcpip")};

	// Beta: 12 callouts with IDs out of order to test sorting and 10-per-line wrap
	const std::array<uint32_t, 12> betaIds{212, 203, 201, 211, 205, 202, 210, 204, 209, 206, 208, 207};
	for (size_t index = 0; index < betaIds.size(); ++index)
	{
		fixture.callouts.push_back(MakeWfpCallout(
		    WfpGuid(static_cast<unsigned long>(0x520 + index)),
		    betaIds[index],
		    WfpLayerA,
		    L"Beta Callout",
		    L"\\Driver\\Beta"));
	}

	const auto makeLookup = [](std::vector<std::wstring>& calls)
	{
		return [&calls](const std::wstring& driverName) -> WfpDriverInfo
		{
			calls.push_back(driverName);
			if (driverName == L"\\Driver\\alpha")
			{
				return WfpDriverInfo{
				    .displayName = L"Alpha Firewall",
				    .imagePath = L"C:\\Windows\\System32\\drivers\\alpha.sys",
				    .imagePathSource = L"service_config"};
			}
			if (driverName == L"\\Driver\\Beta")
			{
				return WfpDriverInfo{
				    .displayName = L"Beta Filter",
				    .imagePath = L"C:\\Windows\\System32\\drivers\\beta.sys",
				    .imagePathSource = L"loaded_driver_list"};
			}
			if (driverName == L"\\Driver\\Gamma")
			{
				return WfpDriverInfo{
				    .displayName = std::nullopt,
				    .imagePath = std::nullopt,
				    .imagePathSource = nullptr,
				    .operation = L"OpenServiceW",
				    .error = HRESULT_FROM_WIN32(ERROR_SERVICE_DOES_NOT_EXIST),
				    .imagePathOperation = L"EnumDeviceDrivers",
				    .imagePathError = HRESULT_FROM_WIN32(ERROR_NOT_FOUND)};
			}
			if (driverName == L"\\Driver\\Tcpip")
			{
				return WfpDriverInfo{
				    .displayName = L"TCP/IP Protocol Driver",
				    .imagePath = L"C:\\Windows\\System32\\drivers\\tcpip.sys",
				    .imagePathSource = L"service_config"};
			}
			return {};
		};
	};

	std::vector<std::wstring> lookupCalls;
	const auto analysis = AnalyzeWfpFixture(fixture, {}, makeLookup(lookupCalls));

	Check(
	    lookupCalls ==
	        std::vector<std::wstring>{L"\\Driver\\alpha", L"\\Driver\\Beta", L"\\Driver\\Gamma", L"\\Driver\\Tcpip"},
	    "AnalyzeWfp looks up each distinct non-empty driver once in alphabetical order using lowest-ID spelling and "
	    "skips hidden drivers");

	const auto* builtIn = FindWfpCallout(analysis, builtInKey);
	Check(
	    builtIn != nullptr && !builtIn->isThirdParty &&
	        builtIn->driverImagePath == std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\tcpip.sys"},
	    "a built-in callout gets driverImagePath populated from the same driver lookup");

	Check(
	    analysis.thirdPartyCalloutDrivers.size() == 4,
	    "thirdPartyCalloutDrivers has three named third-party drivers plus the hidden group, excluding built-in "
	    "drivers");

	const auto& alpha = analysis.thirdPartyCalloutDrivers[0];
	const auto& beta = analysis.thirdPartyCalloutDrivers[1];
	const auto& gamma = analysis.thirdPartyCalloutDrivers[2];
	const auto& hidden = analysis.thirdPartyCalloutDrivers[3];
	Check(
	    alpha.driverName == L"\\Driver\\alpha" &&
	        alpha.info.displayName == std::optional<std::wstring>{L"Alpha Firewall"} &&
	        alpha.info.imagePath == std::optional<std::wstring>{L"C:\\Windows\\System32\\drivers\\alpha.sys"} &&
	        alpha.info.imagePathSource != nullptr &&
	        std::wstring_view{alpha.info.imagePathSource} == L"service_config" &&
	        alpha.calloutIds == std::vector<uint32_t>{10, 20, 30, 40, 50, 60, 70, 80} &&
	        alpha.calloutNames ==
	            std::vector<std::wstring>{
	                L"(no name)",
	                L"Alpha Filter",
	                L"alpha filter",
	                L"Bravo Inspect",
	                L"Zulu Inspect"},
	    "case-insensitive driver group uses lowest-ID spelling, sorts IDs, canonicalizes empty names before dedup, "
	    "deduplicates exact names, and preserves distinct-case names with ordinal tie-break");
	Check(
	    beta.driverName == L"\\Driver\\Beta" && beta.info.imagePathSource != nullptr &&
	        std::wstring_view{beta.info.imagePathSource} == L"loaded_driver_list" &&
	        beta.calloutIds == std::vector<uint32_t>{201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212} &&
	        beta.calloutNames == std::vector<std::wstring>{L"Beta Callout"},
	    "Beta driver group sorts 12 out-of-order callout IDs ascending and keeps loaded_driver_list imagePathSource");
	Check(
	    gamma.driverName == L"\\Driver\\Gamma" && !gamma.info.displayName.has_value() &&
	        !gamma.info.imagePath.has_value() && gamma.info.operation != nullptr &&
	        std::wstring_view{gamma.info.operation} == L"OpenServiceW" && gamma.info.imagePathOperation != nullptr &&
	        std::wstring_view{gamma.info.imagePathOperation} == L"EnumDeviceDrivers",
	    "Gamma driver group retains unavailable display name and image path metadata");
	Check(
	    hidden.driverName.empty() && !hidden.info.displayName.has_value() && !hidden.info.imagePath.has_value() &&
	        hidden.calloutIds == std::vector<uint32_t>{401, 405} &&
	        hidden.calloutNames == std::vector<std::wstring>{L"Hidden One", L"Hidden Two"},
	    "hidden driver group sorts strictly last with empty driverName and no lookup");

	// summary console output: no image: line and no callout ids: line
	const auto summaryLines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Summary);
	Check(
	    FindWfpLine(
	        summaryLines,
	        L"       \\Driver\\alpha [Alpha Firewall]\n"
	        L"           (no name)\n"
	        L"           Alpha Filter\n"
	        L"           alpha filter\n"
	        L"           Bravo Inspect\n"
	        L"           Zulu Inspect\n") < summaryLines.size() &&
	        FindWfpLine(
	            summaryLines,
	            L"       \\Driver\\Beta [Beta Filter]\n"
	            L"           Beta Callout\n") < summaryLines.size() &&
	        FindWfpLine(
	            summaryLines,
	            L"       \\Driver\\Gamma [display name unavailable]\n"
	            L"           Gamma Callout\n") < summaryLines.size() &&
	        FindWfpLine(
	            summaryLines,
	            L"       (hidden) [driver name unavailable]\n"
	            L"           Hidden One\n"
	            L"           Hidden Two\n") < summaryLines.size(),
	    "summary WFP console prints driver headers and distinct callout names without image or callout ids");
	Check(
	    std::ranges::none_of(
	        summaryLines,
	        [](const std::wstring& line)
	        {
		        return line.find(L"image:") != std::wstring::npos || line.find(L"callout ids:") != std::wstring::npos;
	        }),
	    "summary WFP console omits image: and callout ids: lines");

	// verbose console output: image: (absent for hidden) and 10-per-line wrapped callout ids:
	const auto verboseLines = GetWfpAnalysisConsoleLines(analysis, AnalysisOutput::Verbose);
	Check(
	    FindWfpLine(
	        verboseLines,
	        L"       \\Driver\\alpha [Alpha Firewall]\n"
	        L"           image: C:\\Windows\\System32\\drivers\\alpha.sys\n"
	        L"           callout ids: 10, 20, 30, 40, 50, 60, 70, 80\n"
	        L"           (no name)\n"
	        L"           Alpha Filter\n"
	        L"           alpha filter\n"
	        L"           Bravo Inspect\n"
	        L"           Zulu Inspect\n") < verboseLines.size() &&
	        FindWfpLine(
	            verboseLines,
	            L"       \\Driver\\Beta [Beta Filter]\n"
	            L"           image: C:\\Windows\\System32\\drivers\\beta.sys\n"
	            L"           callout ids: 201, 202, 203, 204, 205, 206, 207, 208, 209, 210\n"
	            L"                        211, 212\n"
	            L"           Beta Callout\n") < verboseLines.size() &&
	        FindWfpLine(
	            verboseLines,
	            L"       \\Driver\\Gamma [display name unavailable]\n"
	            L"           image: (not found)\n"
	            L"           callout ids: 301\n"
	            L"           Gamma Callout\n") < verboseLines.size() &&
	        FindWfpLine(
	            verboseLines,
	            L"       (hidden) [driver name unavailable]\n"
	            L"           callout ids: 401, 405\n"
	            L"           Hidden One\n"
	            L"           Hidden Two\n") < verboseLines.size(),
	    "verbose WFP console wraps 12 callout IDs at 10 per line with 11/24-space indent, prints image: or (not "
	    "found), and omits image: for hidden drivers");

	// escaping of CR/LF/TAB/ESC in driverName, displayName, imagePath, and calloutName
	{
		const std::wstring hostile = std::wstring{L"a\rb\nc\td"} + L"\x1B" + L"e";
		const std::wstring escaped = GetEscapedConsoleText(hostile);
		WfpFixture escFixture;
		escFixture.callouts = {
		    MakeWfpCallout(WfpGuid(0x560), 99, WfpLayerA, L"call" + hostile, L"\\Driver\\drv" + hostile)};
		const auto escAnalysis = AnalyzeWfpFixture(
		    escFixture,
		    {},
		    [&hostile](const std::wstring&) -> WfpDriverInfo
		    {
			    return WfpDriverInfo{
			        .displayName = L"disp" + hostile,
			        .imagePath = L"C:\\drv\\" + hostile + L".sys",
			        .imagePathSource = L"service_config"};
		    });
		const auto escSummary = GetWfpAnalysisConsoleLines(escAnalysis, AnalysisOutput::Summary);
		const auto escVerbose = GetWfpAnalysisConsoleLines(escAnalysis, AnalysisOutput::Verbose);
		Check(
		    FindWfpLine(
		        escSummary,
		        L"       \\Driver\\drv" + escaped + L" [disp" + escaped + L"]\n" + L"           call" + escaped +
		            L"\n") < escSummary.size() &&
		        FindWfpLine(
		            escVerbose,
		            L"       \\Driver\\drv" + escaped + L" [disp" + escaped + L"]\n" + L"           image: C:\\drv\\" +
		                escaped + L".sys\n" + L"           callout ids: 99\n" + L"           call" + escaped + L"\n") <
		            escVerbose.size(),
		    "driverName, displayName, imagePath, and calloutName are all console-escaped");
	}

	// order-independence: reversing input callouts produces identical groups, callouts, and console lines
	std::ranges::reverse(fixture.callouts);
	std::vector<std::wstring> reversedLookupCalls;
	const auto reversedAnalysis = AnalyzeWfpFixture(fixture, {}, makeLookup(reversedLookupCalls));
	Check(
	    reversedLookupCalls == lookupCalls &&
	        DriverGroupsEqual(reversedAnalysis.thirdPartyCalloutDrivers, analysis.thirdPartyCalloutDrivers) &&
	        GetWfpCalloutKeys(reversedAnalysis) == GetWfpCalloutKeys(analysis),
	    "reversing input callouts produces identical lookup order, driver groups, and callout order");
	bool calloutFieldsMatch = reversedAnalysis.callouts.size() == analysis.callouts.size();
	for (size_t index = 0; calloutFieldsMatch && index < analysis.callouts.size(); ++index)
	{
		const auto& lhs = reversedAnalysis.callouts[index];
		const auto& rhs = analysis.callouts[index];
		calloutFieldsMatch = lhs.calloutKey == rhs.calloutKey && lhs.calloutId == rhs.calloutId &&
		                     lhs.driverName == rhs.driverName && lhs.driverImagePath == rhs.driverImagePath &&
		                     lhs.consoleName == rhs.consoleName;
	}
	Check(calloutFieldsMatch, "reversing input callouts preserves every callout's driverImagePath and identity");
	CheckWfpLines(
	    GetWfpAnalysisConsoleLines(reversedAnalysis, AnalysisOutput::Summary),
	    summaryLines,
	    "reversing input callouts produces identical summary WFP console lines");
	CheckWfpLines(
	    GetWfpAnalysisConsoleLines(reversedAnalysis, AnalysisOutput::Verbose),
	    verboseLines,
	    "reversing input callouts produces identical verbose WFP console lines");
}

// one call the fake BlockAllInboundTraffic setter received
struct ShieldsUpSetterCall
{
	NET_FW_PROFILE_TYPE2 profile;
	bool enabled;

	bool
	operator==(const ShieldsUpSetterCall&) const = default;
};

ShieldsUpProfileChange
MakeShieldsUpProfileChange(
    NET_FW_PROFILE_TYPE2 profile,
    ShieldsUpSetStatus setStatus,
    HRESULT error,
    ShieldsUpSetOperation operation = ShieldsUpSetOperation::PutBlockAllInboundTraffic)
{
	ShieldsUpProfileChange change{};
	change.profile = profile;
	change.setStatus = setStatus;
	change.operation = operation;
	change.error = error;
	return change;
}

FirewallProfileData
MakeShieldsUpReadback(std::optional<std::wstring> name, std::optional<bool> blockAllInboundTraffic)
{
	FirewallProfileData profile;
	profile.name = std::move(name);
	profile.blockAllInboundTraffic = blockAllInboundTraffic;
	return profile;
}

// Shields Up behavior 1: one setter call per profile, in input order, with the requested value; each profile's
// outcome and HRESULT are what the setter returned for it
void
TestApplyShieldsUpChangeCallsTheSetterPerProfile()
{
	const auto denied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
	const auto unavailable = HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE);
	for (const auto enabled : {true, false})
	{
		// not the Public, Private, Domain order the command line builds, so the order comes from the input
		const std::vector<NET_FW_PROFILE_TYPE2> profiles{
		    NET_FW_PROFILE2_DOMAIN,
		    NET_FW_PROFILE2_PUBLIC,
		    NET_FW_PROFILE2_PRIVATE};
		const std::vector<HRESULT> returned{S_OK, denied, unavailable};
		std::vector<ShieldsUpSetterCall> calls;
		const auto result = ApplyShieldsUpChange(
		    profiles,
		    enabled,
		    S_OK,
		    [&](NET_FW_PROFILE_TYPE2 profile, bool requested) -> HRESULT
		    {
			    calls.push_back({profile, requested});
			    return calls.size() <= returned.size() ? returned[calls.size() - 1] : E_UNEXPECTED;
		    });
		const std::vector<ShieldsUpSetterCall> expectedCalls{
		    {NET_FW_PROFILE2_DOMAIN, enabled},
		    {NET_FW_PROFILE2_PUBLIC, enabled},
		    {NET_FW_PROFILE2_PRIVATE, enabled}};
		Check(
		    calls == expectedCalls,
		    "ApplyShieldsUpChange calls the setter once per profile, in order, with the request");
		Check(result.requestedState == enabled, "ApplyShieldsUpChange records the requested state");
		Check(result.profiles.size() == profiles.size(), "ApplyShieldsUpChange records one change per profile");
		if (result.profiles.size() != profiles.size())
		{
			continue;
		}
		for (size_t index = 0; index < profiles.size(); ++index)
		{
			const auto& change = result.profiles[index];
			Check(
			    change.profile == profiles[index] &&
			        change.operation == ShieldsUpSetOperation::PutBlockAllInboundTraffic &&
			        change.error == returned[index] &&
			        change.setStatus ==
			            (SUCCEEDED(returned[index]) ? ShieldsUpSetStatus::Succeeded : ShieldsUpSetStatus::Failed),
			    "each profile's set outcome and HRESULT are what the setter returned, in input order");
			Check(
			    change.observation == ShieldsUpObservation::NotCollected && !change.observedState.has_value(),
			    "ApplyShieldsUpChange does not invent a readback");
		}
	}

	// every set failing keeps each profile's own HRESULT
	std::vector<HRESULT> allFailed{E_ACCESSDENIED, E_UNEXPECTED};
	size_t callIndex = 0;
	const auto failed = ApplyShieldsUpChange(
	    {NET_FW_PROFILE2_PUBLIC, NET_FW_PROFILE2_PRIVATE},
	    true,
	    S_OK,
	    [&](NET_FW_PROFILE_TYPE2, bool) -> HRESULT
	    {
		    return callIndex < allFailed.size() ? allFailed[callIndex++] : S_OK;
	    });
	Check(
	    callIndex == 2 && failed.profiles.size() == 2 && failed.profiles[0].setStatus == ShieldsUpSetStatus::Failed &&
	        failed.profiles[0].error == E_ACCESSDENIED && failed.profiles[1].setStatus == ShieldsUpSetStatus::Failed &&
	        failed.profiles[1].error == E_UNEXPECTED,
	    "a failed set does not stop the next profile's set, and each failure keeps its own HRESULT");
}

// Shields Up behavior 2: when the policy object could not be created, nothing is set and every profile failed at
// CreatePolicy with the creation HRESULT
void
TestApplyShieldsUpChangePolicyCreationFailure()
{
	for (const auto enabled : {true, false})
	{
		size_t calls = 0;
		const auto result = ApplyShieldsUpChange(
		    {NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_PROFILE2_DOMAIN},
		    enabled,
		    REGDB_E_CLASSNOTREG,
		    [&](NET_FW_PROFILE_TYPE2, bool) -> HRESULT
		    {
			    ++calls;
			    return S_OK;
		    });
		Check(calls == 0, "a failed policy creation never calls the setter");
		Check(result.requestedState == enabled, "a failed policy creation keeps the requested state");
		const std::vector<NET_FW_PROFILE_TYPE2> expectedProfiles{
		    NET_FW_PROFILE2_PRIVATE,
		    NET_FW_PROFILE2_PUBLIC,
		    NET_FW_PROFILE2_DOMAIN};
		Check(result.profiles.size() == expectedProfiles.size(), "a failed policy creation records every profile");
		for (size_t index = 0; index < result.profiles.size() && index < expectedProfiles.size(); ++index)
		{
			const auto& change = result.profiles[index];
			Check(
			    change.profile == expectedProfiles[index] && change.setStatus == ShieldsUpSetStatus::Failed &&
			        change.operation == ShieldsUpSetOperation::CreatePolicy && change.error == REGDB_E_CLASSNOTREG,
			    "each profile failed at CreatePolicy with the creation HRESULT, in input order");
		}
	}
}

// Shields Up behavior 3: one set line per profile, in order, with the Public, Private and Domain names; a failure line
// names the API that failed, the same string the JSON report's operation carries
void
TestShieldsUpChangeConsoleLines()
{
	ShieldsUpChangeResult enabledResult;
	enabledResult.requestedState = true;
	enabledResult.profiles = {
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_PUBLIC, ShieldsUpSetStatus::Succeeded, S_OK),
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_PRIVATE, ShieldsUpSetStatus::Failed, E_UNEXPECTED),
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_DOMAIN, ShieldsUpSetStatus::Succeeded, S_OK)};
	const std::vector<std::wstring> expectedEnabled{
	    L" ** Successfully set BlockAllInboundTraffic to true for profile Public\n",
	    L" ** Failed to set BlockAllInboundTraffic for profile Private: INetFwPolicy2::put_BlockAllInboundTraffic "
	    L"failed (0x8000FFFF) **\n",
	    L" ** Successfully set BlockAllInboundTraffic to true for profile Domain\n"};
	Check(
	    GetShieldsUpChangeConsoleLines(enabledResult) == expectedEnabled,
	    "the Shields Up set lines for true name put_BlockAllInboundTraffic for a failed set");

	ShieldsUpChangeResult disabledResult;
	disabledResult.requestedState = false;
	disabledResult.profiles = {
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_DOMAIN, ShieldsUpSetStatus::Succeeded, S_OK),
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_PUBLIC, ShieldsUpSetStatus::Succeeded, S_OK),
	    MakeShieldsUpProfileChange(
	        NET_FW_PROFILE2_PRIVATE,
	        ShieldsUpSetStatus::Failed,
	        HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE))};
	const std::vector<std::wstring> expectedDisabled{
	    L" ** Successfully set BlockAllInboundTraffic to false for profile Domain\n",
	    L" ** Successfully set BlockAllInboundTraffic to false for profile Public\n",
	    L" ** Failed to set BlockAllInboundTraffic for profile Private: INetFwPolicy2::put_BlockAllInboundTraffic "
	    L"failed (0x800706BA) **\n"};
	Check(
	    GetShieldsUpChangeConsoleLines(disabledResult) == expectedDisabled,
	    "the Shields Up set lines for false keep the profile order");

	// a failed policy creation names CoCreateInstance, with the creation HRESULT, for every profile
	ShieldsUpChangeResult createFailed;
	createFailed.requestedState = true;
	for (const auto profile : {NET_FW_PROFILE2_PUBLIC, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_DOMAIN})
	{
		createFailed.profiles.push_back(MakeShieldsUpProfileChange(
		    profile,
		    ShieldsUpSetStatus::Failed,
		    REGDB_E_CLASSNOTREG,
		    ShieldsUpSetOperation::CreatePolicy));
	}
	const std::vector<std::wstring> expectedCreateFailed{
	    L" ** Failed to set BlockAllInboundTraffic for profile Public: CoCreateInstance(NetFwPolicy2) failed "
	    L"(0x80040154) **\n",
	    L" ** Failed to set BlockAllInboundTraffic for profile Private: CoCreateInstance(NetFwPolicy2) failed "
	    L"(0x80040154) **\n",
	    L" ** Failed to set BlockAllInboundTraffic for profile Domain: CoCreateInstance(NetFwPolicy2) failed "
	    L"(0x80040154) **\n"};
	Check(
	    GetShieldsUpChangeConsoleLines(createFailed) == expectedCreateFailed,
	    "a failed policy creation names CoCreateInstance for each profile");
	Check(GetShieldsUpChangeConsoleLines(ShieldsUpChangeResult{}).empty(), "no target profile prints no set line");
}

// Shields Up behavior 4: each target profile's readback comes from the first record with its name, ignoring case; a
// record without the value is unavailable, never false; no record (or only a nameless one) is not collected
void
TestShieldsUpChangeReadback()
{
	ShieldsUpChangeResult change;
	change.requestedState = true;
	change.profiles = {
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_PUBLIC, ShieldsUpSetStatus::Succeeded, S_OK),
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_PRIVATE, ShieldsUpSetStatus::Succeeded, S_OK),
	    MakeShieldsUpProfileChange(NET_FW_PROFILE2_DOMAIN, ShieldsUpSetStatus::Failed, E_ACCESSDENIED)};
	// a nameless record with a value must not stand in for the Domain profile, which has no record
	const std::vector<FirewallProfileData> readback{
	    MakeShieldsUpReadback(std::nullopt, true),
	    MakeShieldsUpReadback(L"PRIVATE", std::nullopt),
	    MakeShieldsUpReadback(L"public", false)};
	const auto result = GetShieldsUpChangeResult(change, readback);
	Check(
	    result.requestedState && result.profiles.size() == 3,
	    "the readback keeps the request and every target profile");
	if (result.profiles.size() == 3)
	{
		const auto& publicProfile = result.profiles[0];
		const auto& privateProfile = result.profiles[1];
		const auto& domainProfile = result.profiles[2];
		Check(
		    publicProfile.profile == NET_FW_PROFILE2_PUBLIC && privateProfile.profile == NET_FW_PROFILE2_PRIVATE &&
		        domainProfile.profile == NET_FW_PROFILE2_DOMAIN,
		    "the readback keeps the target order, not the readback order");
		Check(
		    publicProfile.observation == ShieldsUpObservation::Observed && publicProfile.observedState == false,
		    "a matched record's false value is observed as false, even though true was requested");
		Check(
		    privateProfile.observation == ShieldsUpObservation::Unavailable &&
		        !privateProfile.observedState.has_value(),
		    "a matched record without the value is unavailable with no value, never false");
		Check(
		    domainProfile.observation == ShieldsUpObservation::NotCollected && !domainProfile.observedState.has_value(),
		    "a profile with no record, beside a nameless record, is not collected");
		Check(
		    publicProfile.setStatus == ShieldsUpSetStatus::Succeeded && publicProfile.error == S_OK &&
		        domainProfile.setStatus == ShieldsUpSetStatus::Failed && domainProfile.error == E_ACCESSDENIED &&
		        domainProfile.operation == ShieldsUpSetOperation::PutBlockAllInboundTraffic,
		    "the readback keeps each profile's set outcome");
	}

	// profiles that were not targeted are ignored, and a matched true value is observed
	ShieldsUpChangeResult domainOnly;
	domainOnly.requestedState = false;
	domainOnly.profiles = {MakeShieldsUpProfileChange(NET_FW_PROFILE2_DOMAIN, ShieldsUpSetStatus::Succeeded, S_OK)};
	const auto domainResult = GetShieldsUpChangeResult(
	    domainOnly,
	    {MakeShieldsUpReadback(L"Public", false),
	     MakeShieldsUpReadback(L"Private", std::nullopt),
	     MakeShieldsUpReadback(L"dOmAiN", true)});
	Check(
	    !domainResult.requestedState && domainResult.profiles.size() == 1 &&
	        domainResult.profiles[0].profile == NET_FW_PROFILE2_DOMAIN &&
	        domainResult.profiles[0].observation == ShieldsUpObservation::Observed &&
	        domainResult.profiles[0].observedState == true,
	    "only the target profile is read back, matched by name in any case");

	// only nameless records, or none at all
	ShieldsUpChangeResult publicOnly;
	publicOnly.requestedState = true;
	publicOnly.profiles = {MakeShieldsUpProfileChange(NET_FW_PROFILE2_PUBLIC, ShieldsUpSetStatus::Succeeded, S_OK)};
	for (const auto& records :
	     {std::vector<FirewallProfileData>{MakeShieldsUpReadback(std::nullopt, true)},
	      std::vector<FirewallProfileData>{}})
	{
		const auto publicResult = GetShieldsUpChangeResult(publicOnly, records);
		Check(
		    publicResult.profiles.size() == 1 &&
		        publicResult.profiles[0].observation == ShieldsUpObservation::NotCollected &&
		        !publicResult.profiles[0].observedState.has_value(),
		    "a target with no named record is not collected");
	}
}

// synthetic rules for AnalyzeRuleStatus; each FW_RULE and its strings stay at a fixed address while the rules use them
struct RuleStatusFixture
{
	std::deque<std::wstring> text;
	std::deque<FW_RULE> fwRules;
	std::vector<NormalizedFirewallRule> rules;

	// name is nullptr for a rule with no name
	void
	Add(std::wstring_view ruleId, PCWSTR name, UINT32 status)
	{
		auto& fwRule = fwRules.emplace_back(MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP));
		fwRule.wszRuleId = text.emplace_back(ruleId).data();
		if (name)
		{
			fwRule.wszName = text.emplace_back(name).data();
		}
		fwRule.Status = static_cast<FW_RULE_STATUS>(status);
		rules.emplace_back(&fwRule, FW_BINARY_VERSION_33);
	}
};

void
CheckRuleStatusLines(
    const std::vector<std::wstring>& actual, const std::vector<std::wstring>& expected, const char* description)
{
	Check(actual == expected, description);
	if (actual != expected)
	{
		for (const auto& line : actual)
		{
			std::printf("  actual:   '%ls'\n", line.c_str());
		}
		for (const auto& line : expected)
		{
			std::printf("  expected: '%ls'\n", line.c_str());
		}
	}
}

//
// TestRuleStatusConsoleLines
//
// The -verbose rule-status lines for each of the six categories, checked against the text that
// CheckForRulesWithErrorStatus printed before the lines moved to GetRuleStatusConsoleLines. The input mixes the
// categories, named and unnamed rules, and names out of alphabetical order: each category keeps the input order.
// Rule names print normalized (lowercase); rule IDs print as stored.
//
void
TestRuleStatusConsoleLines()
{
	RuleStatusFixture fixture;
	fixture.Add(L"{rs-01}", L"zulu partial", 0x00020000);
	fixture.Add(L"{rs-02}", L"ok rule", 0x00010000);
	fixture.Add(L"{RS-Unnamed-Ignored}", nullptr, 0x00040000);
	fixture.Add(L"{rs-04}", L"yankee parsing", 0x0008000A);
	fixture.Add(L"{RS-Unnamed-Semantic}", nullptr, 0x00100020);
	fixture.Add(L"{rs-06}", L"x-ray runtime", 0x00200008);
	fixture.Add(L"{rs-07}", L"whiskey unknown", 0x00400000);
	fixture.Add(L"{RS-Unnamed-Partial}", nullptr, 0x00020000);
	fixture.Add(L"{rs-09}", L"alpha ignored", 0x00040000);
	fixture.Add(L"{RS-Unnamed-Parsing}", nullptr, 0x00080000);
	fixture.Add(L"{rs-11}", L"alpha semantic", 0x00100000);
	fixture.Add(L"{RS-Unnamed-Runtime}", nullptr, 0x00200000);
	fixture.Add(L"{RS-Unnamed-Unknown}", nullptr, 0x00000000);
	fixture.Add(L"{rs-14}", L"another ok", 0x00010000);
	const auto& rules = fixture.rules;

	const auto result = AnalyzeRuleStatus(rules);
	const auto& categories = result.categories;
	Check(result.noErrorCount == 2, "the OK rules are counted and not categorized");
	Check(
	    categories.partiallyIgnored.rules == std::vector{&rules[0], &rules[7]} &&
	        categories.ignored.rules == std::vector{&rules[2], &rules[8]} &&
	        categories.parsingError.rules == std::vector{&rules[3], &rules[9]} &&
	        categories.semanticError.rules == std::vector{&rules[4], &rules[10]} &&
	        categories.runtimeError.rules == std::vector{&rules[5], &rules[11]} &&
	        categories.unknown.rules == std::vector{&rules[6], &rules[12]},
	    "each category points at its input rules, in input order");

	const auto lines = GetRuleStatusConsoleLines(categories);
	CheckRuleStatusLines(
	    lines.partiallyIgnored,
	    {L"A rule has some fields that were not understood and ignored:  Rule Name:  zulu partial\n",
	     L"A rule has some fields that were not understood and ignored:  (no Rule Name) RuleId:  "
	     L"{RS-Unnamed-Partial}\n"},
	    "the partially ignored lines");
	CheckRuleStatusLines(
	    lines.ignored,
	    {L"A rule was completely ignored:  (no Rule Name) RuleId:  {RS-Unnamed-Ignored}\n",
	     L"A rule was completely ignored:  Rule Name:  alpha ignored\n"},
	    "the ignored lines");
	CheckRuleStatusLines(
	    lines.parsingError,
	    {L"A rule has parsing error (0x0008000A):  Rule Name:  yankee parsing\n",
	     L"A rule has parsing error (0x00080000):  (no Rule Name) RuleId:  {RS-Unnamed-Parsing}\n"},
	    "the parsing error lines, with the status as eight uppercase hex digits");
	CheckRuleStatusLines(
	    lines.semanticError,
	    {L"A rule has semantic error (0x00100020):  (no Rule Name) RuleId:  {RS-Unnamed-Semantic}\n",
	     L"A rule has semantic error (0x00100000):  Rule Name:  alpha semantic\n"},
	    "the semantic error lines");
	CheckRuleStatusLines(
	    lines.runtimeError,
	    {L"A rule has runtime error (0x00200008):  Rule Name:  x-ray runtime\n",
	     L"A rule has runtime error (0x00200000):  (no Rule Name) RuleId:  {RS-Unnamed-Runtime}\n"},
	    "the runtime error lines");
	CheckRuleStatusLines(
	    lines.unknown,
	    {L"    A rule has unknown error status (0x00400000):  Rule Name:  whiskey unknown\n",
	     L"    A rule has unknown error status (0x00000000):  (no Rule Name) RuleId:  {RS-Unnamed-Unknown}\n"},
	    "the unknown status lines, indented by four spaces");
}

//
// TestRuleStatusPrecedence
//
// When a status has several class bits, the first category in the order OK, partially ignored, ignored, parsing
// error, semantic error, runtime error wins; a status with none of them is unknown. The printed status is the whole
// value. Empty input has no counts and no lines.
//
void
TestRuleStatusPrecedence()
{
	RuleStatusFixture fixture;
	fixture.Add(L"{p-0}", L"ok and parsing", 0x00090000);
	fixture.Add(L"{p-1}", L"ok and unknown bit", 0x00410000);
	fixture.Add(L"{p-2}", L"partial and ignored", 0x00060000);
	fixture.Add(L"{p-3}", L"ignored and parsing", 0x000C0000);
	fixture.Add(L"{p-4}", L"parsing and semantic", 0x00180000);
	fixture.Add(L"{p-5}", L"semantic and runtime", 0x00300000);
	fixture.Add(L"{p-6}", L"runtime and unknown bit", 0x00600000);
	fixture.Add(L"{p-7}", L"high bit only", 0x80000000);
	const auto& rules = fixture.rules;

	const auto result = AnalyzeRuleStatus(rules);
	const auto& categories = result.categories;
	Check(result.noErrorCount == 2, "the OK bit wins over every other bit");
	Check(
	    categories.partiallyIgnored.rules == std::vector{&rules[2]} &&
	        categories.ignored.rules == std::vector{&rules[3]} &&
	        categories.parsingError.rules == std::vector{&rules[4]} &&
	        categories.semanticError.rules == std::vector{&rules[5]} &&
	        categories.runtimeError.rules == std::vector{&rules[6]} &&
	        categories.unknown.rules == std::vector{&rules[7]},
	    "the first matching category wins, and a status with no known class bit is unknown");

	const auto lines = GetRuleStatusConsoleLines(categories);
	CheckRuleStatusLines(
	    lines.partiallyIgnored,
	    {L"A rule has some fields that were not understood and ignored:  Rule Name:  partial and ignored\n"},
	    "partially ignored wins over ignored");
	CheckRuleStatusLines(
	    lines.ignored, {L"A rule was completely ignored:  Rule Name:  ignored and parsing\n"}, "ignored wins over parsing");
	CheckRuleStatusLines(
	    lines.parsingError,
	    {L"A rule has parsing error (0x00180000):  Rule Name:  parsing and semantic\n"},
	    "parsing wins over semantic and prints the whole status");
	CheckRuleStatusLines(
	    lines.semanticError,
	    {L"A rule has semantic error (0x00300000):  Rule Name:  semantic and runtime\n"},
	    "semantic wins over runtime and prints the whole status");
	CheckRuleStatusLines(
	    lines.runtimeError,
	    {L"A rule has runtime error (0x00600000):  Rule Name:  runtime and unknown bit\n"},
	    "runtime wins over an unknown bit and prints the whole status");
	CheckRuleStatusLines(
	    lines.unknown,
	    {L"    A rule has unknown error status (0x80000000):  Rule Name:  high bit only\n"},
	    "a status with no known class bit is unknown");

	const std::vector<NormalizedFirewallRule> noRules;
	const auto empty = AnalyzeRuleStatus(noRules);
	const auto emptyLines = GetRuleStatusConsoleLines(empty.categories);
	Check(
	    empty.noErrorCount == 0 && empty.categories.partiallyIgnored.rules.empty() &&
	        empty.categories.ignored.rules.empty() && empty.categories.parsingError.rules.empty() &&
	        empty.categories.semanticError.rules.empty() && empty.categories.runtimeError.rules.empty() &&
	        empty.categories.unknown.rules.empty(),
	    "empty input has no counts and no categorized rules");
	Check(
	    emptyLines.partiallyIgnored.empty() && emptyLines.ignored.empty() && emptyLines.parsingError.empty() &&
	        emptyLines.semanticError.empty() && emptyLines.runtimeError.empty() && emptyLines.unknown.empty(),
	    "empty input has no console lines");
}

//
// TestRuleStatusConsoleLinesAreEscaped
//
// Control characters in a rule name, or in the rule ID of a rule with no name, print as their console escapes, so
// rule text cannot break or forge a rule-status line.
//
void
TestRuleStatusConsoleLinesAreEscaped()
{
	RuleStatusFixture fixture;
	// U+000D U+000A: a carriage return and line feed that would start a forged line
	fixture.Add(L"{e-0}", L"evil\x000D\x000A" L"forged line", 0x00040000);
	// U+0007 (bell) and U+001B (escape)
	fixture.Add(L"{e-1}", L"bell\x0007" L"ring\x001B" L"[2m", 0x00080000);
	// U+0009 (tab) in the rule ID of a rule with no name
	fixture.Add(L"{id\x0009" L"tab}", nullptr, 0x00400000);

	const auto lines = GetRuleStatusConsoleLines(AnalyzeRuleStatus(fixture.rules).categories);
	CheckRuleStatusLines(
	    lines.ignored,
	    {L"A rule was completely ignored:  Rule Name:  evil\\r\\nforged line\n"},
	    "a carriage return and line feed in a rule name print escaped");
	CheckRuleStatusLines(
	    lines.parsingError,
	    {L"A rule has parsing error (0x00080000):  Rule Name:  bell\\u0007ring\\u001B[2m\n"},
	    "other control characters in a rule name print as \\uXXXX");
	CheckRuleStatusLines(
	    lines.unknown,
	    {L"    A rule has unknown error status (0x00400000):  (no Rule Name) RuleId:  {id\\ttab}\n"},
	    "a tab in the rule ID of an unnamed rule prints escaped");
}

//
// TestRuleStoreAccessAndLoadChecks
//
// The five stores that deny read/write access are opened read-only, and only a store that does not exist
// (file not found) is exempt from being reported as failing to load.
//
void
TestRuleStoreAccessAndLoadChecks()
{
	for (const auto storeType :
	     {FW_STORE_TYPE_GP_RSOP,
	      FW_STORE_TYPE_GPO,
	      FW_STORE_TYPE_MDM,
	      FW_STORE_TYPE_WSH_STATIC,
	      FW_STORE_TYPE_WSH_CONFIGURABLE})
	{
		Check(
		    StoreAllowsOnlyReadAccess(storeType),
		    std::format("store type {} is read-only", static_cast<int>(storeType)).c_str());
	}
	for (const auto storeType : {FW_STORE_TYPE_LOCAL, FW_STORE_TYPE_DYNAMIC, FW_STORE_TYPE_APP_ISO})
	{
		Check(
		    !StoreAllowsOnlyReadAccess(storeType),
		    std::format("store type {} is writable", static_cast<int>(storeType)).c_str());
	}

	FirewallPolicyObjects policy;
	const std::pair<HRESULT, bool> loadResults[]{
	    {S_OK, false},
	    {HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), false},
	    {HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), true},
	    {E_ACCESSDENIED, true},
	    {E_PENDING, true}};
	for (const auto& [loadResult, failed] : loadResults)
	{
		policy.load_result = loadResult;
		Check(
		    StoreFailedToLoad(policy) == failed,
		    std::format(
		        "load result 0x{:08X} {} a load failure", static_cast<unsigned>(loadResult), failed ? "is" : "is not")
		        .c_str());
	}
}

//
// TestReadOnlyStoreNote
//
// Each of the five read-only stores gets the exact two-line note naming the store and explaining that
// -clean-rules does not delete rules from it; nullptr is handled safely; writable stores are not read-only.
//
void
TestReadOnlyStoreNote()
{
	const std::pair<FW_STORE_TYPE, PCSTR> readOnlyStores[]{
	    {FW_STORE_TYPE_GP_RSOP, "Group Policy (RSOP)"},
	    {FW_STORE_TYPE_GPO, "Group Policy"},
	    {FW_STORE_TYPE_MDM, "MDM"},
	    {FW_STORE_TYPE_WSH_STATIC, "Windows Service Hardening (Static)"},
	    {FW_STORE_TYPE_WSH_CONFIGURABLE, "Windows Service Hardening (Configurable)"}};
	for (const auto& [storeType, storeName] : readOnlyStores)
	{
		Check(
		    StoreAllowsOnlyReadAccess(storeType),
		    std::format("read-only store '{}' reports read-only access", storeName).c_str());
		const std::wstring wideName(storeName, storeName + std::char_traits<char>::length(storeName));
		const std::wstring expected = L"  NOTE: The " + wideName +
		                              L" Firewall Policy Store cannot be modified locally.\n"
		                              L"        -clean-rules does not delete rules from this store, so the findings "
		                              L"below remain after it runs.\n";
		Check(
		    GetReadOnlyStoreNote(storeName) == expected,
		    std::format("GetReadOnlyStoreNote matches exact two-line wording for '{}'", storeName).c_str());
	}
	Check(
	    GetReadOnlyStoreNote(nullptr) == L"  NOTE: The  Firewall Policy Store cannot be modified locally.\n"
	                                     L"        -clean-rules does not delete rules from this store, so the findings "
	                                     L"below remain after it runs.\n",
	    "GetReadOnlyStoreNote handles nullptr safely");
	for (const auto storeType : {FW_STORE_TYPE_LOCAL, FW_STORE_TYPE_DYNAMIC, FW_STORE_TYPE_APP_ISO})
	{
		Check(
		    !StoreAllowsOnlyReadAccess(storeType),
		    std::format("writable store type {} does not trigger the read-only store note", static_cast<int>(storeType))
		        .c_str());
	}
}

void
TestIsPackageFamilyNameShape()
{
	// Valid MSIX package family names: Name [A-Za-z0-9.-]{3,50} + '_' + 13 Crockford base32 chars
	const std::wstring name50(50, L'A');
	const std::wstring validNames[]{
	    L"Microsoft.Copilot_8wekyb3d8bbwe",
	    L"Contoso.App_1234567890abc",
	    L"Contoso-App.123_0123456789aBc",
	    L"abc_0000000000000",
	    name50 + L"_8wekyb3d8bbwe",
	    L"All.Lower_0123456789abc",
	    L"All.Lower2_defghjkmnpqrs",
	    L"All.Lower3_tvwxyz0123456",
	    L"All.Upper_ABCDEFGHJKMNP",
	    L"All.Upper2_QRSTVWXYZ0123"};
	for (const auto& valid : validNames)
	{
		Check(IsPackageFamilyNameShape(valid), "valid package family name shape must pass");
	}

	// Embedded '_' splits at the last '_': any earlier '_' stays in Name and fails Name's [A-Za-z0-9.-] check,
	// and a trailing '_extra' splits at the last '_' leaving a non-13-char suffix.
	Check(
	    !IsPackageFamilyNameShape(L"Foo_Bar_8wekyb3d8bbwe"),
	    "embedded '_' in Name fails after splitting at the last '_'");
	Check(
	    !IsPackageFamilyNameShape(L"Foo.Bar_8wekyb3d8bbwe_extra"),
	    "splitting at the last '_' rejects trailing underscore segments");

	// Name length boundaries: 2 fails, 3 passes, 50 passes, 51 fails
	Check(!IsPackageFamilyNameShape(L"ab_8wekyb3d8bbwe"), "2-character Name must fail");
	Check(IsPackageFamilyNameShape(L"abc_8wekyb3d8bbwe"), "3-character Name must pass");
	Check(IsPackageFamilyNameShape(name50 + L"_8wekyb3d8bbwe"), "50-character Name must pass");
	Check(!IsPackageFamilyNameShape(std::wstring(51, L'a') + L"_8wekyb3d8bbwe"), "51-character Name must fail");

	// PublisherId length boundaries: 12 fails, 13 passes, 14 fails
	Check(!IsPackageFamilyNameShape(L"Contoso.App_1234567890ab"), "12-character PublisherId must fail");
	Check(IsPackageFamilyNameShape(L"Contoso.App_1234567890abc"), "13-character PublisherId must pass");
	Check(!IsPackageFamilyNameShape(L"Contoso.App_1234567890abcd"), "14-character PublisherId must fail");

	// Crockford base32 exclusions: i, I, l, L, o, O, u, U
	for (const wchar_t excluded : {L'i', L'I', L'l', L'L', L'o', L'O', L'u', L'U'})
	{
		std::wstring candidate = L"Contoso.App_8wekyb3d8bbw";
		candidate.push_back(excluded);
		Check(!IsPackageFamilyNameShape(candidate), "Crockford excluded letter in PublisherId must fail");
	}

	// Non-ASCII, Unicode, and UTF-16 surrogate pairs
	const std::wstring_view unicodeInvalid[]{
	    L"Contoso.\x00E9_8wekyb3d8bbwe",
	    L"Contoso.App_8wekyb3d8bbw\x00E9",
	    L"\xFF21\xFF22\xFF23_8wekyb3d8bbwe",
	    L"App\xD83D\xDE00_8wekyb3d8bbwe",
	    L"Contoso.App_8wekyb3d8bb\xD83D\xDE00"};
	for (const auto candidate : unicodeInvalid)
	{
		Check(!IsPackageFamilyNameShape(candidate), "non-ASCII or surrogate-pair name must fail");
	}

	// Structural invalids and known non-packaged AppContainer names
	const std::wstring_view otherInvalid[]{
	    L"",
	    L"_",
	    L"_8wekyb3d8bbwe",
	    L"Contoso.App_",
	    L"Contoso App_8wekyb3d8bbwe",
	    L"Contoso/App_8wekyb3d8bbwe",
	    L"Microsoft.AAD.BrokerPlugin",
	    L"windows_ie_ac_001",
	    L"cr.sb.cdmf5200eafd3ad904629cbb0f87a78a3c7211081fe",
	    L"defenderaiplatformhost",
	    L"lpacsensendr",
	    L"lpacsenseimdscollector",
	    L"sensebrowsercookiesparser",
	    L"microsoft.windows.fontdrvhost",
	    L"1_https___df.addin.insights.static.microsoft04aca5"};
	for (const auto candidate : otherInvalid)
	{
		Check(!IsPackageFamilyNameShape(candidate), "non-packaged AppContainer or malformed name must fail");
	}
}

void
TestPackageAnalysisShapeSubCount()
{
	wchar_t copilotPfn[] = L"Microsoft.Copilot_8wekyb3d8bbwe";
	wchar_t writingPfn[] = L"Microsoft.WritingAssistant_8wekyb3d8bbwe";
	wchar_t ieContainer[] = L"windows_ie_ac_001";
	wchar_t defenderContainer[] = L"defenderaiplatformhost";

	FW_RULE fwRules[5]{};
	for (size_t i = 0; i < std::size(fwRules); ++i)
	{
		fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fwRules[i].wszRuleId = g_package_rule_ids[i];
	}
	// [0]: installed shaped PFN
	fwRules[0].wszPackageFamilyName = g_package_family_name;
	// [1]: missing shaped PFN
	fwRules[1].wszPackageFamilyName = copilotPfn;
	// [2]: missing non-shaped AppContainer name
	fwRules[2].wszPackageFamilyName = ieContainer;
	// [3]: missing shaped PFN + missing package ID
	fwRules[3].wszPackageId = g_missing_package_id;
	fwRules[3].wszPackageFamilyName = writingPfn;
	// [4]: missing package ID only, non-shaped missing PFN absent
	fwRules[4].wszPackageId = g_missing_package_id;
	fwRules[4].wszPackageFamilyName = defenderContainer;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fwRule : fwRules)
	{
		rules.emplace_back(&fwRule, FW_BINARY_VERSION_33);
	}

	size_t lookupCount = 0;
	const auto analysis = AnalyzePackageRules(rules, S_OK, InstalledPackageLookups(lookupCount), {});
	Check(
	    analysis.packageIdRuleCount == 2 && analysis.MissingCount(PackageReference::PackageId) == 2 &&
	        analysis.packageFamilyNameRuleCount == 5 &&
	        analysis.MissingCount(PackageReference::PackageFamilyName) == 4 &&
	        analysis.missingPackageFamilyNameShapeRuleCount == 2,
	    "AnalyzePackageRules counts missingPackageFamilyNameShapeRuleCount separately from non-shaped PFNs and "
	    "missing package IDs");
	const auto expectedSummary = PackageCounts(2, 2, 5, 4, 2);
	Check(
	    PrintPackageAnalysis(analysis, AnalysisOutput::Summary) == expectedSummary,
	    "PrintPackageAnalysis summary prints the 03-3Q3 split counts");
	const auto verboseText = PrintPackageAnalysis(analysis, AnalysisOutput::Verbose);
	Check(
	    verboseText.starts_with(expectedSummary + L"   - rules referencing a non-existing package:\n"),
	    "PrintPackageAnalysis verbose prints the 03-3Q3 split counts before the missing-rule list");
}

void
TestIsLiveAppContainer()
{
	const std::vector<AppContainerEntry> empty;
	Check(
	    !IsLiveAppContainer(L"Contoso.Sandbox_1234567890abc", L"S-1-15-2-100-200", empty),
	    "empty container list matches nothing");

	const std::vector<AppContainerEntry> containers{
	    {.name = L"CONTOSO.SANDBOX_1234567890ABC", .sid = L"S-1-15-2-111-222", .userSid = L"S-1-5-21-1-2-3-1001"},
	    {.name = L"Other.Name_1234567890abc", .sid = L"S-1-15-2-333-444", .userSid = L"S-1-5-21-1-2-3-1002"},
	    {.name = L"", .sid = L"", .userSid = L""}};

	Check(
	    IsLiveAppContainer(L"Contoso.Sandbox_1234567890abc", L"S-1-15-2-999-999", containers),
	    "IsLiveAppContainer matches package family name case-insensitively");
	Check(
	    IsLiveAppContainer(L"Fabrikam.Tool_abcdefghjkmnp", L"s-1-15-2-333-444", containers),
	    "IsLiveAppContainer matches derived SID case-insensitively even when entry name differs");
	Check(
	    !IsLiveAppContainer(L"Fabrikam.Tool_abcdefghjkmnp", L"", containers),
	    "empty derived SID does not match an empty entry SID");
	Check(
	    !IsLiveAppContainer(L"", L"", containers),
	    "empty family name and empty derived SID do not match empty container fields");
	Check(
	    !IsLiveAppContainer(L"Uninstalled.App_8wekyb3d8bbwe", L"S-1-15-2-777-888", containers),
	    "non-matching name and non-matching SID return false");
}

void
TestPrintPackageNotConfirmed()
{
	Check(PrintPackageNotConfirmed(std::nullopt).empty(), "nullopt prints nothing");
	Check(PrintPackageNotConfirmed(PackageNotConfirmed{.ruleCount = 0}).empty(), "zero count prints nothing");
	Check(
	    PrintPackageNotConfirmed(PackageNotConfirmed{.ruleCount = 1}) ==
	        L"       - Not offered for deletion: 1 rule whose package family name could not be confirmed as a package "
	        L"that is not installed (AppContainer names of non-packaged apps, or the check failed)\n",
	    "count of 1 prints singular 'rule'");
	Check(
	    PrintPackageNotConfirmed(PackageNotConfirmed{.ruleCount = 30}) ==
	        L"       - Not offered for deletion: 30 rules whose package family name could not be confirmed as a "
	        L"package "
	        L"that is not installed (AppContainer names of non-packaged apps, or the check failed)\n",
	    "count > 1 prints plural 'rules'");
}

wchar_t g_pkg_clean_copilot[] = L"Microsoft.Copilot_8wekyb3d8bbwe";
wchar_t g_pkg_clean_writing[] = L"Microsoft.WritingAssistant_8wekyb3d8bbwe";
wchar_t g_pkg_clean_installed_recheck[] = L"Contoso.LiveContainer_1234567890abc";
wchar_t g_pkg_clean_non_shape[] = L"windows_ie_ac_001";
wchar_t g_pkg_clean_named_rule[] = L"Copilot rule";

// Builds 7 rules {c1}..{c7} for DeleteMissingPackageRules decision tests:
//   {c1}, {c4}, {c7}: missing shaped PFNs confirmed NotInstalled (offered)
//   {c2}: missing non-shaped PFN (not offered, counted in packageNotConfirmed)
//   {c3}: installed PFN (not flagged)
//   {c5}: missing shaped PFN, already deleted (skipped, not counted in packageNotConfirmed)
//   {c6}: missing shaped PFN, checker returns Installed (not offered, counted in packageNotConfirmed)
std::vector<FW_RULE>
MakeMissingPackageCleanupFwRules()
{
	auto fwRules = MakeCleanupRules();
	fwRules[0].wszPackageFamilyName = g_pkg_clean_copilot;
	fwRules[0].wszName = g_pkg_clean_named_rule;
	fwRules[1].wszPackageFamilyName = g_pkg_clean_non_shape;
	fwRules[2].wszPackageFamilyName = g_package_family_name;
	fwRules[3].wszPackageFamilyName = g_pkg_clean_writing;
	fwRules[4].wszPackageFamilyName = g_pkg_clean_copilot;
	fwRules[5].wszPackageFamilyName = g_pkg_clean_installed_recheck;
	fwRules[6].wszPackageFamilyName = g_pkg_clean_copilot;
	return fwRules;
}

void
SetMissingPackageResults(std::vector<NormalizedFirewallRule>& rules)
{
	const bool missing[7]{true, true, false, true, true, true, true};
	for (size_t i = 0; i < rules.size(); ++i)
	{
		rules[i].missing_package_family_name = missing[i];
	}
	rules[4].is_rule_deleted = true;
}

void
DeleteMissingPackageRulesCompleteForTest(
    std::vector<NormalizedFirewallRule>& rules,
    std::wistream& input,
    const DeleteFirewallRuleFunction& deleteRule,
    StoreCleanup& cleanup)
{
	const auto liveCheckName = NormalizedString::Create(g_pkg_clean_installed_recheck);
	DeleteMissingPackageRules(
	    rules,
	    S_OK,
	    [](HRESULT& error)
	    {
		    error = S_OK;
		    return AppContainerCoverage::Complete;
	    },
	    [&liveCheckName](const NormalizedString& familyName)
	    {
		    return familyName == liveCheckName ? PackageInstallCheck::Installed : PackageInstallCheck::NotInstalled;
	    },
	    input,
	    deleteRule,
	    cleanup);
}

void
TestDeleteMissingPackageRulesDecisionsAndWording()
{
	const auto fwRules = MakeMissingPackageCleanupFwRules();
	const auto run = [&](const wchar_t* answers, const wchar_t* failingId = nullptr, StoreCleanup* outCleanup = nullptr)
	{
		auto rules = NormalizeRules(fwRules);
		SetMissingPackageResults(rules);
		return RunDeleteRules(&DeleteMissingPackageRulesCompleteForTest, rules, answers, failingId, outCleanup);
	};

	StoreCleanup yesNoCleanup;
	Check(
	    run(L"y\nn\ny\n", nullptr, &yesNoCleanup) == L"{c1};{c7};",
	    "missing package: 'y' deletes the rule; 'n' declines and moves to the next");
	Check(
	    DescribeCleanup(yesNoCleanup) == L"yes prompt {c1}=deleted\nno - {c4}=-\nyes prompt {c7}=deleted\n",
	    "missing package: yes/no actions record exact decisions, approvals, and outcomes");
	Check(
	    yesNoCleanup.actions.size() == 3 && std::ranges::all_of(
	                                            yesNoCleanup.actions,
	                                            [](const CleanupAction& a)
	                                            {
		                                            return a.reason == CleanupReason::MissingPackageFamilyName &&
		                                                   a.rules.size() == 1 && !a.keptRuleIndex && !a.keepChoice;
	                                            }),
	    "missing package: every action has reason MissingPackageFamilyName and single rule");
	Check(
	    yesNoCleanup.packageNotConfirmed.has_value() && yesNoCleanup.packageNotConfirmed->ruleCount == 2 &&
	        yesNoCleanup.packageNotConfirmed->coverage == AppContainerCoverage::Complete &&
	        yesNoCleanup.packageNotConfirmed->coverageError == S_OK &&
	        yesNoCleanup.packageNotConfirmed->ruleIds == std::vector<std::optional<std::wstring>>{L"{c2}", L"{c6}"},
	    "missing package: non-shape {c2} and live {c6} go to packageNotConfirmed, skipping installed {c3} and deleted "
	    "{c5}");

	StoreCleanup skipCleanup;
	Check(run(L"y\ns\ny\n", nullptr, &skipCleanup) == L"{c1};", "missing package: 's' deletes nothing more");
	Check(
	    DescribeCleanup(skipCleanup) == L"yes prompt {c1}=deleted\nskip - {c4}=-\nnone - {c7}=-\n",
	    "missing package: 's' records remaining offered rules as not prompted");

	StoreCleanup allCleanup;
	Check(run(L"n\na\n", nullptr, &allCleanup) == L"{c4};{c7};", "missing package: 'a' deletes remaining rules");
	Check(
	    DescribeCleanup(allCleanup) == L"no - {c1}=-\nall prompt {c4}=deleted\nnone all {c7}=deleted\n",
	    "missing package: 'a' records prompt approval then DeleteAll approval");

	Check(run(L"Y\nx\nN\nS\n") == L"{c1};", "missing package: case-insensitive answers; invalid answer asks again");
	Check(run(L"") == L"", "missing package: empty input deletes nothing");
	StoreCleanup eofCleanup;
	Check(run(L"y\n", nullptr, &eofCleanup) == L"{c1};", "missing package: EOF stops deleting");
	Check(
	    DescribeCleanup(eofCleanup) == L"yes prompt {c1}=deleted\neoi - {c4}=-\nnone - {c7}=-\n",
	    "missing package: EOF records EndOfInput then NotPrompted");

	StoreCleanup failCleanup;
	Check(
	    run(L"a\n", L"{c4}", &failCleanup) == L"{c1};{c4};{c7};",
	    "missing package: failed deleteRule does not stop remaining deletions");
	Check(
	    g_recorded_failures.size() == 1 && g_recorded_failures[0] == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) &&
	        failCleanup.actions.size() == 3 && failCleanup.actions[1].rules[0].outcome == DeletionOutcome::Failed &&
	        std::wstring_view{failCleanup.actions[1].rules[0].operation} == c_deleteFirewallRuleOperation &&
	        failCleanup.actions[1].rules[0].error == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
	    "missing package: failed deleteRule records Failed, FWDeleteFirewallRule, and HRESULT");

	// Package-ID-only rules and 2.27 rules are never offered and never counted in packageNotConfirmed.
	{
		FW_RULE pkgIdOnly[3]{};
		for (size_t i = 0; i < 3; ++i)
		{
			pkgIdOnly[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
			pkgIdOnly[i].wszRuleId = g_clean_rule_ids[i];
			pkgIdOnly[i].wszPackageId = g_missing_package_id;
		}
		pkgIdOnly[0].wszPackageFamilyName = nullptr;
		pkgIdOnly[1].wszPackageFamilyName = g_empty_string;
		pkgIdOnly[2].wSchemaVersion = FW_BINARY_VERSION_27;
		pkgIdOnly[2].wszPackageFamilyName = g_pkg_clean_copilot;

		std::vector<NormalizedFirewallRule> rules;
		for (const auto& r : pkgIdOnly)
		{
			rules.emplace_back(&r, FW_BINARY_VERSION_33);
		}
		rules[0].missing_package_id = true;
		rules[1].missing_package_id = true;
		rules[1].missing_package_family_name = true; // empty family name: must still be ignored
		rules[2].missing_package_id = true;
		rules[2].missing_package_family_name = true; // 2.27 schema: PackageFamilyName() is nullptr

		size_t coverageCalls = 0;
		size_t checkCalls = 0;
		size_t deleteCalls = 0;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [&coverageCalls](HRESULT& err)
			    {
				    ++coverageCalls;
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [&checkCalls](const NormalizedString&)
			    {
				    ++checkCalls;
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [&deleteCalls](PCWSTR) -> DWORD
			    {
				    ++deleteCalls;
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    coverageCalls == 0 && checkCalls == 0 && deleteCalls == 0 && cleanup.actions.empty() &&
		        !cleanup.packageNotConfirmed.has_value(),
		    "package-ID-only, empty-PFN, and 2.27 rules are never offered and never counted in packageNotConfirmed");
	}

	// Console wording: header, named/unnamed Package-Family-Name prompt lines, skip/all messages, not-offered line.
	{
		auto rules = NormalizeRules(fwRules);
		SetMissingPackageResults(rules);
		std::wistringstream input(L"n\ns\n");
		StoreCleanup cleanup;
		std::string text;
		{
			CaptureStdout capture;
			DeleteMissingPackageRulesCompleteForTest(
			    rules,
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
			text = capture.Finish();
		}
		Check(
		    text.find(
		        "     Deleting rules with a package family name referencing a package that is not installed - "
		        "will prompt for input (y/n/s/a)\n") != std::string::npos &&
		        text.find(
		            "     Package-Family-Name:  'Microsoft.Copilot_8wekyb3d8bbwe'  [Rule Name:  copilot rule]\n") !=
		            std::string::npos &&
		        text.find(
		            "     Package-Family-Name:  'Microsoft.WritingAssistant_8wekyb3d8bbwe'  [(no Rule Name) "
		            "RuleId:  {c4}]\n") != std::string::npos &&
		        text.find(
		            "       - Skipping the remainder of the rules with a package family name referencing a "
		            "package that is not installed in this store\n") != std::string::npos &&
		        text.find(
		            "       - Not offered for deletion: 2 rules whose package family name could not be confirmed "
		            "as a package that is not installed (AppContainer names of non-packaged apps, or the check "
		            "failed)\n") != std::string::npos,
		    "missing package console wording matches header, named/unnamed labels, skip text, and not-offered line");
	}

	// Delete-all wording and absence of not-offered line when all flagged rules are confirmed.
	{
		std::vector<FW_RULE> singleFw{fwRules[0]};
		auto rules = NormalizeRules(singleFw);
		rules[0].missing_package_family_name = true;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		std::string text;
		{
			CaptureStdout capture;
			DeleteMissingPackageRulesCompleteForTest(
			    rules,
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
			text = capture.Finish();
		}
		Check(
		    text.find(
		        "       - Deleting all rules with a package family name referencing a package that is not "
		        "installed in this store\n") != std::string::npos &&
		        text.find("Not offered for deletion") == std::string::npos && !cleanup.packageNotConfirmed.has_value(),
		    "'a' prints delete-all wording and omits not-offered line when packageNotConfirmed is empty");
	}
}

void
TestCleanupPhasesSkipRulesDeletedEarlierWithPackages()
{
	auto fwRules = MakeMissingPackageCleanupFwRules();
	fwRules.resize(2);
	fwRules[0].wszPackageFamilyName = g_pkg_clean_copilot;
	fwRules[1].wszPackageFamilyName = g_pkg_clean_writing;

	for (const auto failingId : {static_cast<const wchar_t*>(nullptr), static_cast<const wchar_t*>(L"{c1}")})
	{
		// Missing app -> Missing package
		{
			auto rules = NormalizeRules(fwRules);
			rules[0].local_application_exists = false;
			rules[1].local_application_exists = true;
			rules[0].missing_package_family_name = true;
			rules[1].missing_package_family_name = true;

			const auto appAttempted = RunDeleteRules(&DeleteMissingAppRules, rules, L"y\n", failingId);
			const auto pkgAttempted = RunDeleteRules(&DeleteMissingPackageRulesCompleteForTest, rules, L"y\nn\n");
			if (!failingId)
			{
				Check(
				    appAttempted == L"{c1};" && pkgAttempted == L"{c2};",
				    "a rule deleted by DeleteMissingAppRules is not offered by DeleteMissingPackageRules");
			}
			else
			{
				Check(
				    appAttempted == L"{c1};" && pkgAttempted == L"{c1};",
				    "a rule whose app deletion failed is offered again by DeleteMissingPackageRules");
			}
		}

		// Missing package -> Unresolved owner
		{
			auto rules = NormalizeRules(fwRules);
			rules[0].missing_package_family_name = true;
			rules[1].missing_package_family_name = false;
			rules[0].successfully_resolved_user_name = false;
			rules[1].successfully_resolved_user_name = false;

			const auto pkgAttempted =
			    RunDeleteRules(&DeleteMissingPackageRulesCompleteForTest, rules, L"y\n", failingId);
			const auto ownerAttempted = RunDeleteRules(&DeleteUnresolvedUserAccountRules, rules, L"y\nn\n");
			if (!failingId)
			{
				Check(
				    pkgAttempted == L"{c1};" && ownerAttempted == L"{c2};",
				    "a rule deleted by DeleteMissingPackageRules is not offered by DeleteUnresolvedUserAccountRules");
			}
			else
			{
				Check(
				    pkgAttempted == L"{c1};" && ownerAttempted == L"{c1};",
				    "a rule whose package deletion failed is offered again by DeleteUnresolvedUserAccountRules");
			}
		}
	}
}

void
TestMissingPackageDeletionRevalidatesBeforeEachDeletion()
{
	wchar_t pfnFlipInstalled[] = L"Contoso.FlipInstalled_8wekyb3d8bbwe";
	wchar_t pfnFlipFailed[] = L"Contoso.FlipFailed_8wekyb3d8bbwe";
	wchar_t pfnStayMissing[] = L"Contoso.StayMissing_8wekyb3d8bbwe";
	wchar_t pfnAllFlipInstalled[] = L"Contoso.AllFlipInst_8wekyb3d8bbwe";
	wchar_t pfnAllFlipFailedNullId[] = L"Contoso.AllFlipFail_8wekyb3d8bbwe";

	FW_RULE fwRules[5]{};
	for (size_t i = 0; i < std::size(fwRules); ++i)
	{
		fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fwRules[i].wszRuleId = g_clean_rule_ids[i];
	}
	fwRules[0].wszPackageFamilyName = pfnFlipInstalled;
	fwRules[1].wszPackageFamilyName = pfnFlipFailed;
	fwRules[2].wszPackageFamilyName = pfnStayMissing;
	fwRules[3].wszPackageFamilyName = pfnAllFlipInstalled;
	fwRules[4].wszPackageFamilyName = pfnAllFlipFailedNullId;
	fwRules[4].wszRuleId = nullptr;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& r : fwRules)
	{
		rules.emplace_back(&r, FW_BINARY_VERSION_33);
	}
	for (auto& r : rules)
	{
		r.missing_package_family_name = true;
	}

	std::map<std::wstring, size_t> checkCounts;
	const auto keyInstalled = NormalizedString::Create(pfnFlipInstalled).value;
	const auto keyFailed = NormalizedString::Create(pfnFlipFailed).value;
	const auto keyStay = NormalizedString::Create(pfnStayMissing).value;
	const auto keyAllInstalled = NormalizedString::Create(pfnAllFlipInstalled).value;
	const auto keyAllFailed = NormalizedString::Create(pfnAllFlipFailedNullId).value;

	std::vector<std::wstring> deleteCalls;
	StoreCleanup cleanup;
	// Answers: 'y' for [0], 'y' for [1], 'a' for [2] (auto-approves [3] and [4] without prompts)
	std::wistringstream input(L"y\ny\na\n");
	std::string text;
	{
		CaptureStdout capture;
		DeleteMissingPackageRules(
		    rules,
		    S_OK,
		    [](HRESULT& err)
		    {
			    err = S_OK;
			    return AppContainerCoverage::Complete;
		    },
		    [&](const NormalizedString& familyName)
		    {
			    const size_t call = ++checkCounts[familyName.value];
			    if (call == 1)
			    {
				    return PackageInstallCheck::NotInstalled;
			    }
			    if (familyName.value == keyInstalled || familyName.value == keyAllInstalled)
			    {
				    return PackageInstallCheck::Installed;
			    }
			    if (familyName.value == keyFailed || familyName.value == keyAllFailed)
			    {
				    return PackageInstallCheck::CheckFailed;
			    }
			    return PackageInstallCheck::NotInstalled;
		    },
		    input,
		    [&deleteCalls](PCWSTR ruleId) -> DWORD
		    {
			    deleteCalls.emplace_back(ruleId ? ruleId : L"(null)");
			    return ERROR_SUCCESS;
		    },
		    cleanup);
		text = capture.Finish();
	}

	Check(
	    deleteCalls == std::vector<std::wstring>{L"{c3}"},
	    "only the rule that stayed NotInstalled on its second check is deleted");
	Check(
	    checkCounts[keyInstalled] == 2 && checkCounts[keyFailed] == 2 && checkCounts[keyStay] == 2 &&
	        checkCounts[keyAllInstalled] == 2 && checkCounts[keyAllFailed] == 2,
	    "every approved rule (both 'y' and 'a') gets a fresh second check immediately before deletion");
	Check(
	    !rules[0].is_rule_deleted && !rules[1].is_rule_deleted && rules[2].is_rule_deleted &&
	        !rules[3].is_rule_deleted && !rules[4].is_rule_deleted,
	    "only the deleted rule is marked is_rule_deleted");
	Check(
	    cleanup.actions.size() == 5 && cleanup.actions[0].rules[0].outcome == DeletionOutcome::NotAttempted &&
	        cleanup.actions[1].rules[0].outcome == DeletionOutcome::NotAttempted &&
	        cleanup.actions[2].rules[0].outcome == DeletionOutcome::Succeeded &&
	        cleanup.actions[3].rules[0].outcome == DeletionOutcome::NotAttempted &&
	        cleanup.actions[3].approvalSource == ApprovalSource::DeleteAll &&
	        cleanup.actions[4].rules[0].outcome == DeletionOutcome::NotAttempted &&
	        cleanup.actions[4].approvalSource == ApprovalSource::DeleteAll,
	    "rules withheld by the second check record DeletionOutcome::NotAttempted");
	Check(
	    CountsAre(CountCleanup(cleanup), 5, 1, 1, 0, 0, 4),
	    "rules withheld by the second check count as skipped in CountCleanup");

	constexpr std::string_view notDeletedLine =
	    "       - Not deleted: the package or AppContainer now exists, or the check failed\n";
	size_t notDeletedOccurrences = 0;
	for (size_t pos = 0; (pos = text.find(notDeletedLine, pos)) != std::string::npos; pos += notDeletedLine.size())
	{
		++notDeletedOccurrences;
	}
	Check(notDeletedOccurrences == 4, "console prints the 'Not deleted' line once for each failed second check");

	Check(
	    cleanup.packageNotConfirmed.has_value() && cleanup.packageNotConfirmed->ruleCount == 4 &&
	        cleanup.packageNotConfirmed->coverage == AppContainerCoverage::Complete &&
	        cleanup.packageNotConfirmed->coverageError == S_OK &&
	        cleanup.packageNotConfirmed->ruleIds ==
	            std::vector<std::optional<std::wstring>>{L"{c1}", L"{c2}", L"{c4}", std::nullopt},
	    "rules withheld by the second check are recorded in packageNotConfirmed with null wszRuleId preserved as "
	    "std::nullopt");
}

void
TestMissingPackageDeletionConfirmationGates()
{
	// (a) FAILED(packagesLoadResult): neither getAppContainerCoverage nor checkInstalled is called;
	//     flagged family-name rules go to packageNotConfirmed with coverage == NotNeeded; package-ID-only excluded.
	{
		FW_RULE fwRules[3]{};
		for (size_t i = 0; i < 3; ++i)
		{
			fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
			fwRules[i].wszRuleId = g_clean_rule_ids[i];
		}
		fwRules[0].wszPackageFamilyName = g_pkg_clean_copilot;
		fwRules[1].wszPackageFamilyName = g_pkg_clean_non_shape;
		fwRules[2].wszPackageId = g_missing_package_id;
		fwRules[2].wszPackageFamilyName = nullptr;

		std::vector<NormalizedFirewallRule> rules;
		for (const auto& r : fwRules)
		{
			rules.emplace_back(&r, FW_BINARY_VERSION_33);
		}
		rules[0].missing_package_family_name = true;
		rules[1].missing_package_family_name = true;
		rules[2].missing_package_id = true;

		size_t coverageCalls = 0;
		size_t checkCalls = 0;
		size_t deleteCalls = 0;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    E_ACCESSDENIED,
			    [&coverageCalls](HRESULT& err)
			    {
				    ++coverageCalls;
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [&checkCalls](const NormalizedString&)
			    {
				    ++checkCalls;
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [&deleteCalls](PCWSTR) -> DWORD
			    {
				    ++deleteCalls;
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    coverageCalls == 0 && checkCalls == 0 && deleteCalls == 0 && cleanup.actions.empty() &&
		        cleanup.packageNotConfirmed.has_value() && cleanup.packageNotConfirmed->ruleCount == 2 &&
		        cleanup.packageNotConfirmed->coverage == AppContainerCoverage::NotNeeded &&
		        cleanup.packageNotConfirmed->coverageError == S_OK &&
		        cleanup.packageNotConfirmed->ruleIds == std::vector<std::optional<std::wstring>>{L"{c1}", L"{c2}"},
		    "FAILED(packagesLoadResult) calls neither coverage probe nor checkInstalled and records NotNeeded");
	}

	// (b) No shape-passing candidates: neither getAppContainerCoverage nor checkInstalled is called;
	//     non-shape rules go to packageNotConfirmed with coverage == NotNeeded.
	{
		wchar_t defenderName[] = L"defenderaiplatformhost";
		FW_RULE fwRules[2]{};
		fwRules[0] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fwRules[0].wszRuleId = g_clean_rule_ids[0];
		fwRules[0].wszPackageFamilyName = g_pkg_clean_non_shape;
		fwRules[1] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fwRules[1].wszRuleId = g_clean_rule_ids[1];
		fwRules[1].wszPackageFamilyName = defenderName;

		std::vector<NormalizedFirewallRule> rules;
		for (const auto& r : fwRules)
		{
			rules.emplace_back(&r, FW_BINARY_VERSION_33);
		}
		rules[0].missing_package_family_name = true;
		rules[1].missing_package_family_name = true;

		size_t coverageCalls = 0;
		size_t checkCalls = 0;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [&coverageCalls](HRESULT& err)
			    {
				    ++coverageCalls;
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [&checkCalls](const NormalizedString&)
			    {
				    ++checkCalls;
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    coverageCalls == 0 && checkCalls == 0 && cleanup.actions.empty() &&
		        cleanup.packageNotConfirmed.has_value() && cleanup.packageNotConfirmed->ruleCount == 2 &&
		        cleanup.packageNotConfirmed->coverage == AppContainerCoverage::NotNeeded &&
		        cleanup.packageNotConfirmed->coverageError == S_OK &&
		        cleanup.packageNotConfirmed->ruleIds == std::vector<std::optional<std::wstring>>{L"{c1}", L"{c2}"},
		    "no shape-passing candidates never invokes coverage probe or checkInstalled and records NotNeeded");
	}

	// (c) AppContainerCoverage::Unresolved (both S_OK and a failed coverageError):
	//     getAppContainerCoverage called at most ONCE per store; checkInstalled never called;
	//     all flagged family-name rules go to packageNotConfirmed with Unresolved and coverageError preserved.
	for (const HRESULT expectedError : {S_OK, E_ACCESSDENIED})
	{
		FW_RULE fwRules[3]{};
		for (size_t i = 0; i < 3; ++i)
		{
			fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
			fwRules[i].wszRuleId = g_clean_rule_ids[i];
		}
		fwRules[0].wszPackageFamilyName = g_pkg_clean_copilot;
		fwRules[1].wszPackageFamilyName = g_pkg_clean_non_shape;
		fwRules[2].wszPackageFamilyName = g_pkg_clean_writing;

		std::vector<NormalizedFirewallRule> rules;
		for (const auto& r : fwRules)
		{
			rules.emplace_back(&r, FW_BINARY_VERSION_33);
		}
		for (auto& r : rules)
		{
			r.missing_package_family_name = true;
		}

		size_t coverageCalls = 0;
		size_t checkCalls = 0;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [&coverageCalls, expectedError](HRESULT& err)
			    {
				    ++coverageCalls;
				    err = expectedError;
				    return AppContainerCoverage::Unresolved;
			    },
			    [&checkCalls](const NormalizedString&)
			    {
				    ++checkCalls;
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    coverageCalls == 1 && checkCalls == 0 && cleanup.actions.empty() &&
		        cleanup.packageNotConfirmed.has_value() && cleanup.packageNotConfirmed->ruleCount == 3 &&
		        cleanup.packageNotConfirmed->coverage == AppContainerCoverage::Unresolved &&
		        cleanup.packageNotConfirmed->coverageError == expectedError &&
		        cleanup.packageNotConfirmed->ruleIds ==
		            std::vector<std::optional<std::wstring>>{L"{c1}", L"{c2}", L"{c3}"},
		    "Unresolved coverage calls probe once per store, never calls checkInstalled, and preserves coverageError");
	}

	// (d) Non-packaged package-shaped AppContainers (same user by name, another user by derived SID):
	//     neither is offered and both are counted in packageNotConfirmed.
	{
		wchar_t sandboxName[] = L"Contoso.Sandbox_1234567890abc";
		wchar_t otherUserTool[] = L"Fabrikam.Tool_abcdefghjkmnp";

		FW_RULE fwRules[3]{};
		for (size_t i = 0; i < 3; ++i)
		{
			fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
			fwRules[i].wszRuleId = g_clean_rule_ids[i];
		}
		fwRules[0].wszPackageFamilyName = sandboxName;
		fwRules[1].wszPackageFamilyName = otherUserTool;
		fwRules[2].wszPackageFamilyName = g_pkg_clean_copilot;

		std::vector<NormalizedFirewallRule> rules;
		for (const auto& r : fwRules)
		{
			rules.emplace_back(&r, FW_BINARY_VERSION_33);
		}
		for (auto& r : rules)
		{
			r.missing_package_family_name = true;
		}

		// rules[1] derives its AppContainer SID during normalization; use that SID in a container with another name
		const std::wstring derivedOtherUserSid = rules[1].package_identity.has_value()
		                                             ? rules[1].package_identity->packageId.value_or(std::wstring{})
		                                             : std::wstring{};
		Check(!derivedOtherUserSid.empty(), "synthetic other-user package-shaped rule derived an AppContainer SID");

		const std::vector<AppContainerEntry> liveContainers{
		    {.name = L"CONTOSO.SANDBOX_1234567890ABC", .sid = L"S-1-15-2-1-2-3", .userSid = L"S-1-5-21-1-2-3-1001"},
		    {.name = L"Different.Container_9999999999999",
		     .sid = derivedOtherUserSid,
		     .userSid = L"S-1-5-21-1-2-3-1002"}};

		std::vector<std::wstring> deleted;
		std::wistringstream input(L"y\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [](HRESULT& err)
			    {
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [&liveContainers, &derivedOtherUserSid, &otherUserTool](const NormalizedString& familyName)
			    {
				    const std::wstring_view derived = familyName == NormalizedString::Create(otherUserTool)
				                                          ? std::wstring_view{derivedOtherUserSid}
				                                          : std::wstring_view{};
				    return IsLiveAppContainer(familyName.value, derived, liveContainers)
				               ? PackageInstallCheck::Installed
				               : PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [&deleted](PCWSTR ruleId) -> DWORD
			    {
				    deleted.emplace_back(ruleId);
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    deleted == std::vector<std::wstring>{L"{c3}"} && cleanup.packageNotConfirmed.has_value() &&
		        cleanup.packageNotConfirmed->ruleCount == 2 &&
		        cleanup.packageNotConfirmed->coverage == AppContainerCoverage::Complete &&
		        cleanup.packageNotConfirmed->ruleIds == std::vector<std::optional<std::wstring>>{L"{c1}", L"{c2}"},
		    "package-shaped live AppContainers (same-user name match and other-user derived-SID match) are withheld");
	}
}

void
TestMissingPackageDeletionMidPhaseException()
{
	FW_RULE fwRules[2]{};
	fwRules[0] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fwRules[0].wszRuleId = g_clean_rule_ids[0];
	fwRules[0].wszPackageFamilyName = g_pkg_clean_non_shape;
	fwRules[1] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fwRules[1].wszRuleId = g_clean_rule_ids[1];
	fwRules[1].wszPackageFamilyName = g_pkg_clean_copilot;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& r : fwRules)
	{
		rules.emplace_back(&r, FW_BINARY_VERSION_33);
	}
	rules[0].missing_package_family_name = true;
	rules[1].missing_package_family_name = true;

	std::wistringstream input(L"y\n");
	StoreCleanup cleanup;
	bool threw = false;
	std::string text;
	{
		CaptureStdout capture;
		try
		{
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [](HRESULT& err)
			    {
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [](const NormalizedString&)
			    {
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [](PCWSTR) -> DWORD
			    {
				    throw std::runtime_error("simulated package delete interruption");
			    },
			    cleanup);
		}
		catch (const std::runtime_error&)
		{
			threw = true;
		}
		text = capture.Finish();
	}
	Check(threw, "mid-phase deleteRule exception propagates out of DeleteMissingPackageRules");
	Check(
	    !cleanup.packageNotConfirmed.has_value() && PrintPackageNotConfirmed(cleanup.packageNotConfirmed).empty() &&
	        text.find("Not offered for deletion") == std::string::npos,
	    "mid-phase deleteRule exception leaves cleanup.packageNotConfirmed unset and prints no Not offered line");
}

void
TestPackageAnalysisAppContainerMatchingAndFallback()
{
	wchar_t ruleIds[5][24]{L"{ac-pkgmgr}", L"{ac-id-only}", L"{ac-pfn-only}", L"{ac-both}", L"{ac-missing}"};
	wchar_t idRuleName[] = L"ID AppContainer\tRule";
	wchar_t pfnRuleName[] = L"PFN AppContainer";
	wchar_t bothRuleName[] = L"Both Matched";
	wchar_t missingRuleName[] = L"Truly Missing";
	wchar_t acIdOnly[] = L"S-1-15-2-7001";
	wchar_t acPfnOnly[] = L"Contoso.AppContainer_8wekyb3d8bbwe";
	wchar_t acBothId[] = L"S-1-15-2-7003";
	wchar_t acBothPfn[] = L"Contoso.Both_8wekyb3d8bbwe";
	wchar_t trulyMissingId[] = L"S-1-15-2-9999";
	wchar_t trulyMissingPfn[] = L"Truly.Missing_8wekyb3d8bbwe";

	FW_RULE fwRules[5]{};
	for (size_t i = 0; i < std::size(fwRules); ++i)
	{
		fwRules[i] = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
		fwRules[i].wszRuleId = ruleIds[i];
	}
	fwRules[0].wszPackageId = g_installed_package_id;
	fwRules[0].wszPackageFamilyName = g_package_family_name;

	fwRules[1].wszName = idRuleName;
	fwRules[1].wszPackageId = acIdOnly;
	fwRules[1].wszPackageFamilyName = nullptr;

	fwRules[2].wszName = pfnRuleName;
	fwRules[2].wszPackageFamilyName = acPfnOnly;

	fwRules[3].wszName = bothRuleName;
	fwRules[3].wszPackageId = acBothId;
	fwRules[3].wszPackageFamilyName = acBothPfn;

	fwRules[4].wszName = missingRuleName;
	fwRules[4].wszPackageId = trulyMissingId;
	fwRules[4].wszPackageFamilyName = trulyMissingPfn;

	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fwRule : fwRules)
	{
		rules.emplace_back(&fwRule, FW_BINARY_VERSION_33);
	}

	size_t findCalls = 0;
	bool packageManagerPrecedenceViolation = false;
	const PackageLookups lookups{
	    .packageIdExists =
	        [](PCWSTR sid)
	    {
		    return std::wstring_view{sid} == g_installed_package_id;
	    },
	    .packageFamilyNameExists =
	        [](const NormalizedString& pfn)
	    {
		    return pfn == NormalizedString::Create(std::wstring{g_package_family_name});
	    },
	    .appContainersLoadResult = S_OK,
	    .appContainersLoadOperation = nullptr,
	    .findAppContainer = [&](PCWSTR packageSid,
	                            const NormalizedString& pfn) -> std::optional<MatchedAppContainerInfo>
	    {
		    ++findCalls;
		    if ((packageSid && std::wstring_view{packageSid} == g_installed_package_id) ||
		        pfn == NormalizedString::Create(std::wstring{g_package_family_name}))
		    {
			    packageManagerPrecedenceViolation = true;
		    }
		    if (packageSid && std::wstring_view{packageSid} == acIdOnly)
		    {
			    return MatchedAppContainerInfo{
			        .appContainerName = L"nonpkg_id\nname",
			        .appContainerSid = L"S-1-15-2-7001\r",
			        .userSid = L"S-1-5-21-1-2-3-7001\x1B",
			        .packageFullName = std::nullopt,
			        .displayName = L"Non-packaged ID",
			        .binaries = {L"C:\\Apps\\z.exe", L"C:\\Apps\\a\tbin.exe"}};
		    }
		    if (pfn == NormalizedString::Create(std::wstring{acPfnOnly}))
		    {
			    return MatchedAppContainerInfo{
			        .appContainerName = L"Contoso.AppContainer_8wekyb3d8bbwe",
			        .appContainerSid = L"S-1-15-2-7002",
			        .userSid = std::nullopt,
			        .packageFullName = L"Contoso.AppContainer_1.0.0.0_x64__8wekyb3d8bbwe",
			        .displayName = L"Contoso AC",
			        .binaries = {}};
		    }
		    if ((packageSid && std::wstring_view{packageSid} == acBothId) ||
		        pfn == NormalizedString::Create(std::wstring{acBothPfn}))
		    {
			    return MatchedAppContainerInfo{
			        .appContainerName = L"Contoso.Both_8wekyb3d8bbwe",
			        .appContainerSid = L"S-1-15-2-7003",
			        .userSid = L"S-1-5-21-1-2-3-7003",
			        .packageFullName = L"Contoso.Both_1.0.0.0_x64__8wekyb3d8bbwe",
			        .displayName = std::nullopt,
			        .binaries = {L"C:\\Apps\\both.exe"}};
		    }
		    return std::nullopt;
	    }};

	const auto analysis = AnalyzePackageRules(rules, S_OK, lookups, {});
	Check(!packageManagerPrecedenceViolation, "PackageManager takes precedence over AppContainer lookups");
	Check(findCalls == 6, "findAppContainer is called only for references absent from PackageManager");
	Check(
	    analysis.packageIdRuleCount == 4 && analysis.packageFamilyNameRuleCount == 4 &&
	        analysis.MissingCount(PackageReference::PackageId) == 1 &&
	        analysis.MissingCount(PackageReference::PackageFamilyName) == 1 &&
	        analysis.missingPackageFamilyNameShapeRuleCount == 1 && analysis.matchedAppContainerRuleCount == 3 &&
	        analysis.matchedAppContainerRules.size() == 3,
	    "AppContainer-matched rules move out of missingPackageRules and missingPackageFamilyNameShapeRuleCount and "
	    "count distinct rules");
	Check(
	    !rules[1].missing_package_id && !rules[2].missing_package_family_name && !rules[3].missing_package_id &&
	        !rules[3].missing_package_family_name && rules[4].missing_package_id &&
	        rules[4].missing_package_family_name,
	    "AppContainer-matched rules are not flagged as missing while unmatched rules are");

	if (analysis.matchedAppContainerRules.size() == 3)
	{
		const auto& idMatch = analysis.matchedAppContainerRules[0];
		const auto& pfnMatch = analysis.matchedAppContainerRules[1];
		const auto& bothMatch = analysis.matchedAppContainerRules[2];
		Check(
		    idMatch.matchedReferences == std::vector<PackageReference>{PackageReference::PackageId} &&
		        idMatch.binaries == std::vector<std::wstring>{L"C:\\Apps\\a\tbin.exe", L"C:\\Apps\\z.exe"} &&
		        idMatch.userSid == std::optional<std::wstring>{L"S-1-5-21-1-2-3-7001\x1B"},
		    "ID-matched AppContainer entry sorts binaries and preserves userSid");
		Check(
		    pfnMatch.matchedReferences == std::vector<PackageReference>{PackageReference::PackageFamilyName} &&
		        !pfnMatch.userSid.has_value() && pfnMatch.binaries.empty() &&
		        pfnMatch.packageFullName ==
		            std::optional<std::wstring>{L"Contoso.AppContainer_1.0.0.0_x64__8wekyb3d8bbwe"},
		    "PFN-matched AppContainer entry preserves null userSid and packageFullName");
		Check(
		    bothMatch.matchedReferences ==
		        std::vector<PackageReference>{PackageReference::PackageId, PackageReference::PackageFamilyName},
		    "rule matched on both ID and PFN records both matchedReferences once");
	}

	const auto expectedSummary = PackageCounts(4, 1, 4, 1, 1, 3);
	Check(
	    PrintPackageAnalysis(analysis, AnalysisOutput::Summary) == expectedSummary,
	    "PrintPackageAnalysis summary prints matchedAppContainerRuleCount without listing matched rules");

	const auto verbose = PrintPackageAnalysis(analysis, AnalysisOutput::Verbose);
	Check(
	    verbose.starts_with(
	        expectedSummary + L"   - rules matching a registered AppContainer (not in PackageManager):\n"),
	    "PrintPackageAnalysis verbose prints matched AppContainer rules section");
	Check(
	    verbose.find(
	        L"     [Rule Name:  id appcontainer\\trule]  AppContainer: 'nonpkg_id\\nname' (SID: S-1-15-2-7001\\r, "
	        L"User SID: S-1-5-21-1-2-3-7001\\u001B, Binaries: C:\\Apps\\a\\tbin.exe, C:\\Apps\\z.exe)\n") !=
	        std::wstring::npos,
	    "PrintPackageAnalysis verbose escapes rule name, AppContainer name, SID, user SID, and binaries");
	Check(
	    verbose.find(
	        L"     [Rule Name:  pfn appcontainer]  AppContainer: 'Contoso.AppContainer_8wekyb3d8bbwe' "
	        L"(SID: S-1-15-2-7002, User SID: (none), Binaries: (none))\n") != std::wstring::npos,
	    "PrintPackageAnalysis verbose prints (none) for absent userSid and empty binaries");
	Check(
	    verbose.find(
	        L"   - rules referencing a non-existing package:\n"
	        L"     Package-ID:  'S-1-15-2-9999'  [Rule Name:  truly missing]\n"
	        L"     Package-Family-Name:  'Truly.Missing_8wekyb3d8bbwe'  [Rule Name:  truly missing]\n") !=
	        std::wstring::npos,
	    "PrintPackageAnalysis verbose keeps truly missing rules after AppContainer-matched rules");

	// FAILED(appContainersLoadResult) fallback while SUCCEEDED(packagesLoadResult)
	std::vector<NormalizedFirewallRule> fallbackRules;
	for (const auto& fwRule : fwRules)
	{
		fallbackRules.emplace_back(&fwRule, FW_BINARY_VERSION_33);
	}
	size_t fallbackFindCalls = 0;
	const PackageLookups failedAcLookups{
	    .packageIdExists = lookups.packageIdExists,
	    .packageFamilyNameExists = lookups.packageFamilyNameExists,
	    .appContainersLoadResult = E_ACCESSDENIED,
	    .appContainersLoadOperation = L"NetworkIsolationEnumAppContainers",
	    .findAppContainer = [&](PCWSTR, const NormalizedString&) -> std::optional<MatchedAppContainerInfo>
	    {
		    ++fallbackFindCalls;
		    return std::nullopt;
	    }};
	auto fallback = AnalyzePackageRules(fallbackRules, S_OK, failedAcLookups, {});
	Check(fallbackFindCalls == 0, "findAppContainer is not called when AppContainer enumeration failed");
	Check(
	    fallback.appContainersLoadResult == E_ACCESSDENIED &&
	        std::wstring_view{fallback.appContainersLoadOperation} == L"NetworkIsolationEnumAppContainers" &&
	        fallback.matchedAppContainerRuleCount == 0 && fallback.matchedAppContainerRules.empty() &&
	        fallback.MissingCount(PackageReference::PackageId) == 3 &&
	        fallback.MissingCount(PackageReference::PackageFamilyName) == 3 &&
	        fallback.missingPackageFamilyNameShapeRuleCount == 3,
	    "failed AppContainer enumeration leaves unmatched rules in missingPackageRules and records load error");

	const auto fallbackWarning =
	    L"   - WARNING: registered AppContainers could not be enumerated: NetworkIsolationEnumAppContainers failed "
	    L"(0x80070005); unmatched rules were not checked against registered AppContainers\n";
	const auto fallbackCounts = PackageCounts(4, 3, 4, 3, 3, 0);
	Check(
	    PrintPackageAnalysis(fallback, AnalysisOutput::Summary) == fallbackCounts + fallbackWarning,
	    "PrintPackageAnalysis summary prints the AppContainer enumeration failure warning");
	const auto fallbackVerbose = PrintPackageAnalysis(fallback, AnalysisOutput::Verbose);
	Check(
	    fallbackVerbose.starts_with(
	        fallbackCounts + fallbackWarning +
	        L"   - rules referencing a non-existing package (not checked against registered AppContainers):\n"),
	    "PrintPackageAnalysis verbose prints the unverified notice on the missing-package list header");

	fallback.appContainersLoadOperation = nullptr;
	Check(
	    PrintPackageAnalysis(fallback, AnalysisOutput::Summary).find(L"load_app_containers failed (0x80070005)") !=
	        std::wstring::npos,
	    "null appContainersLoadOperation falls back to load_app_containers");
}

void
TestAppContainerInventoryAndDisplayOrder()
{
	const auto emptySuccess = GetAppContainerInventoryResult({}, AppContainerEnumerationStatus::Completed, S_OK);
	Check(
	    emptySuccess.status == AppContainerEnumerationStatus::Completed && emptySuccess.enumerationError == S_OK &&
	        emptySuccess.enumerationOperation == nullptr && emptySuccess.containers.empty() &&
	        emptySuccess.diagnostics.empty(),
	    "empty completed AppContainer inventory has no diagnostics");

	const auto failedWithOp = GetAppContainerInventoryResult(
	    {},
	    AppContainerEnumerationStatus::Failed,
	    E_ACCESSDENIED,
	    L"NetworkIsolationEnumAppContainers");
	Check(
	    failedWithOp.status == AppContainerEnumerationStatus::Failed &&
	        failedWithOp.enumerationError == E_ACCESSDENIED &&
	        std::wstring_view{failedWithOp.enumerationOperation} == L"NetworkIsolationEnumAppContainers" &&
	        failedWithOp.containers.empty() && failedWithOp.diagnostics.size() == 1 &&
	        failedWithOp.diagnostics[0].code == L"app_container_enumeration_failed" &&
	        failedWithOp.diagnostics[0].operation == L"NetworkIsolationEnumAppContainers" &&
	        failedWithOp.diagnostics[0].subjectProperty == L"installedAppContainers" &&
	        failedWithOp.diagnostics[0].error == E_ACCESSDENIED,
	    "failed AppContainer inventory records diagnostic with API operation and error");

	const auto failedNoOp = GetAppContainerInventoryResult({}, AppContainerEnumerationStatus::Failed, S_OK, nullptr);
	Check(
	    failedNoOp.status == AppContainerEnumerationStatus::Failed && failedNoOp.enumerationError == E_UNEXPECTED &&
	        failedNoOp.diagnostics.size() == 1 && failedNoOp.diagnostics[0].operation == L"load_app_containers",
	    "failed AppContainer inventory without HRESULT/API normalizes to E_UNEXPECTED and load_app_containers");

	const auto failedOomNoOp =
	    GetAppContainerInventoryResult({}, AppContainerEnumerationStatus::Failed, E_OUTOFMEMORY, nullptr);
	Check(
	    failedOomNoOp.status == AppContainerEnumerationStatus::Failed &&
	        failedOomNoOp.enumerationError == E_OUTOFMEMORY && !failedOomNoOp.diagnostics.empty() &&
	        failedOomNoOp.diagnostics.size() == 1 &&
	        failedOomNoOp.diagnostics[0].code == L"app_container_enumeration_failed" &&
	        failedOomNoOp.diagnostics[0].operation == L"load_app_containers" &&
	        failedOomNoOp.diagnostics[0].subjectProperty == L"installedAppContainers" &&
	        failedOomNoOp.diagnostics[0].error == E_OUTOFMEMORY,
	    "failed AppContainer inventory with E_OUTOFMEMORY and null operation records non-empty "
	    "app_container_enumeration_failed diagnostic");

	Check(
	    !IsPackagedAppContainer(AppContainerRecord{.packageFullName = std::nullopt}) &&
	        !IsPackagedAppContainer(AppContainerRecord{.packageFullName = L""}) &&
	        IsPackagedAppContainer(AppContainerRecord{.packageFullName = L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe"}),
	    "IsPackagedAppContainer requires a non-empty packageFullName");
	Check(
	    std::wstring_view{GetAppContainerInventoryStatusName(AppContainerEnumerationStatus::Completed)} ==
	            L"completed" &&
	        std::wstring_view{GetAppContainerInventoryStatusName(AppContainerEnumerationStatus::Failed)} == L"failed" &&
	        std::wstring_view{GetPackageManagerRegistrationName(PackageManagerRegistration::Registered)} ==
	            L"registered" &&
	        std::wstring_view{GetPackageManagerRegistrationName(PackageManagerRegistration::NotRegistered)} ==
	            L"not_registered" &&
	        std::wstring_view{GetPackageManagerRegistrationName(PackageManagerRegistration::Unknown)} == L"unknown",
	    "AppContainer status and registration string helpers match contract");

	// Deterministic full-field tie-breaking across all serialized fields
	const auto makeRecord = [](PCWSTR name, PCWSTR sid)
	{
		return AppContainerRecord{
		    .appContainerName = name,
		    .appContainerSid = sid,
		    .userSid = L"S-1-5-21-1",
		    .packageFullName = L"Pkg_1.0",
		    .registeredWithPackageManager = PackageManagerRegistration::Registered,
		    .displayName = L"Disp",
		    .description = L"Desc",
		    .workingDirectory = L"C:\\Dir",
		    .binaries = {L"b.exe", L"a.exe"},
		    .capabilities = {
		        AppContainerCapabilityRecord{.sid = L"S-1-15-3-2", .attributes = 1},
		        AppContainerCapabilityRecord{.sid = L"S-1-15-3-1", .attributes = 4}}};
	};

	auto r0NameCaseA = makeRecord(L"Alpha", L"S-1-15-2-1");
	auto r1NameCasea = makeRecord(L"alpha", L"S-1-15-2-1");
	auto r2Sid = makeRecord(L"beta", L"S-1-15-2-1");
	auto r3UserNull = makeRecord(L"beta", L"S-1-15-2-2");
	r3UserNull.userSid = std::nullopt;
	auto r4PkgNull = makeRecord(L"beta", L"S-1-15-2-2");
	r4PkgNull.packageFullName = std::nullopt;
	auto r5RegNot = makeRecord(L"beta", L"S-1-15-2-2");
	r5RegNot.registeredWithPackageManager = PackageManagerRegistration::NotRegistered;
	auto r6Disp = makeRecord(L"beta", L"S-1-15-2-2");
	r6Disp.registeredWithPackageManager = PackageManagerRegistration::Unknown;
	r6Disp.displayName = L"Alpha";
	auto r7Desc = r6Disp;
	r7Desc.description = L"Zeta";
	auto r8Work = r7Desc;
	r8Work.workingDirectory = L"D:\\Dir";
	auto r9Bin = r8Work;
	r9Bin.binaries = {L"a.exe", L"b.exe", L"c.exe"};
	auto r10Cap = r9Bin;
	r10Cap.capabilities.push_back(AppContainerCapabilityRecord{.sid = L"S-1-15-3-3", .attributes = 2});

	const std::vector<AppContainerRecord> canonical{
	    r0NameCaseA,
	    r1NameCasea,
	    r2Sid,
	    r3UserNull,
	    r4PkgNull,
	    r5RegNot,
	    r6Disp,
	    r7Desc,
	    r8Work,
	    r9Bin,
	    r10Cap};
	std::vector<AppContainerRecord> reversed(canonical.rbegin(), canonical.rend());
	const auto orderedA = GetAppContainerRecordsInDisplayOrder(canonical);
	const auto orderedB = GetAppContainerRecordsInDisplayOrder(reversed);
	Check(orderedA.size() == canonical.size() && orderedB.size() == canonical.size(), "all records preserved");
	bool allEqual = true;
	for (size_t i = 0; i < orderedA.size(); ++i)
	{
		allEqual =
		    allEqual && orderedA[i].appContainerName == orderedB[i].appContainerName &&
		    orderedA[i].appContainerSid == orderedB[i].appContainerSid && orderedA[i].userSid == orderedB[i].userSid &&
		    orderedA[i].packageFullName == orderedB[i].packageFullName &&
		    orderedA[i].registeredWithPackageManager == orderedB[i].registeredWithPackageManager &&
		    orderedA[i].displayName == orderedB[i].displayName && orderedA[i].description == orderedB[i].description &&
		    orderedA[i].workingDirectory == orderedB[i].workingDirectory &&
		    orderedA[i].binaries == orderedB[i].binaries &&
		    orderedA[i].capabilities.size() == orderedB[i].capabilities.size();
	}
	Check(allEqual, "AppContainer display ordering is deterministic across all fields for permuted inputs");
	Check(
	    orderedA[0].binaries == std::vector<std::wstring>{L"a.exe", L"b.exe"} &&
	        orderedA[0].capabilities[0].sid == L"S-1-15-3-1" && orderedA[0].capabilities[1].sid == L"S-1-15-3-2",
	    "AppContainer display ordering sorts child binaries and capabilities");
	Check(
	    reversed[0].binaries == std::vector<std::wstring>{L"a.exe", L"b.exe", L"c.exe"} &&
	        canonical[0].binaries == std::vector<std::wstring>{L"b.exe", L"a.exe"},
	    "AppContainer display ordering does not mutate the caller's input span");
}

void
TestFormatAllAppPackagesOutputAndEscaping()
{
	const auto emptyPkg = GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK);
	const AppContainerRecord packaged{
	    .appContainerName = L"Contoso.Pkg\n_8wekyb3d8bbwe",
	    .appContainerSid = L"S-1-15-2-100\t",
	    .userSid = L"S-1-5-21-100\r",
	    .packageFullName = L"Contoso.Pkg_1.0.0.0_x64__8wekyb3d8bbwe\x1B",
	    .registeredWithPackageManager = PackageManagerRegistration::Registered,
	    .displayName = L"Contoso\nDisplay",
	    .description = L"Line1\r\nLine2",
	    .workingDirectory = L"C:\\Work\tDir",
	    .binaries = {L"C:\\Work\\z.exe", L"C:\\Work\\a\n.exe"},
	    .capabilities = {
	        AppContainerCapabilityRecord{.sid = L"S-1-15-3-2", .attributes = 0x4u},
	        AppContainerCapabilityRecord{.sid = L"S-1-15-3-1\x1B", .attributes = 0x2u}}};
	const AppContainerRecord nonPackagedNull{
	    .appContainerName = L"nonpkg_alpha",
	    .appContainerSid = L"S-1-15-2-200",
	    .userSid = std::nullopt,
	    .packageFullName = std::nullopt,
	    .registeredWithPackageManager = PackageManagerRegistration::NotRegistered,
	    .displayName = L"",
	    .description = std::nullopt,
	    .workingDirectory = L"",
	    .binaries = {},
	    .capabilities = {}};
	const AppContainerRecord nonPackagedEmpty{
	    .appContainerName = L"nonpkg_zulu",
	    .appContainerSid = L"S-1-15-2-300",
	    .userSid = L"",
	    .packageFullName = L"",
	    .registeredWithPackageManager = PackageManagerRegistration::Unknown,
	    .displayName = std::nullopt,
	    .description = L"",
	    .workingDirectory = std::nullopt,
	    .binaries = {},
	    .capabilities = {}};

	const auto acCompleted = GetAppContainerInventoryResult(
	    {nonPackagedEmpty, packaged, nonPackagedNull},
	    AppContainerEnumerationStatus::Completed,
	    S_OK);
	const auto formatted = FormatAllAppPackages(emptyPkg, acCompleted);
	const std::wstring expected = L"Packaged apps (PackageManager):\n"
	                              L"  Count: 0\n"
	                              L"\n"
	                              L"AppContainers (NetworkIsolationEnumAppContainers):\n"
	                              L"  Count: 3\n"
	                              L"\n"
	                              L"AppContainer: Contoso.Pkg\\n_8wekyb3d8bbwe [Packaged]\n"
	                              L"  PackageManager registration: registered\n"
	                              L"  AppContainer SID: S-1-15-2-100\\t\n"
	                              L"  User SID: S-1-5-21-100\\r\n"
	                              L"  PackageFullName: Contoso.Pkg_1.0.0.0_x64__8wekyb3d8bbwe\\u001B\n"
	                              L"  DisplayName: Contoso\\nDisplay\n"
	                              L"  Description: Line1\\r\\nLine2\n"
	                              L"  WorkingDirectory: C:\\Work\\tDir\n"
	                              L"  Binaries (2):\n"
	                              L"    C:\\Work\\a\\n.exe\n"
	                              L"    C:\\Work\\z.exe\n"
	                              L"  Capabilities (2):\n"
	                              L"    S-1-15-3-1\\u001B (Attributes: 0x00000002)\n"
	                              L"    S-1-15-3-2 (Attributes: 0x00000004)\n"
	                              L"\n"
	                              L"AppContainer: nonpkg_alpha [Non-packaged]\n"
	                              L"  PackageManager registration: not registered\n"
	                              L"  AppContainer SID: S-1-15-2-200\n"
	                              L"  User SID: (none)\n"
	                              L"  PackageFullName: (none)\n"
	                              L"  DisplayName: (empty)\n"
	                              L"  Description: (none)\n"
	                              L"  WorkingDirectory: (empty)\n"
	                              L"  Binaries (0):\n"
	                              L"  Capabilities (0):\n"
	                              L"\n"
	                              L"AppContainer: nonpkg_zulu [Non-packaged]\n"
	                              L"  PackageManager registration: unknown\n"
	                              L"  AppContainer SID: S-1-15-2-300\n"
	                              L"  User SID: (empty)\n"
	                              L"  PackageFullName: (empty)\n"
	                              L"  DisplayName: (none)\n"
	                              L"  Description: (empty)\n"
	                              L"  WorkingDirectory: (none)\n"
	                              L"  Binaries (0):\n"
	                              L"  Capabilities (0):\n";
	Check(
	    formatted == expected,
	    "FormatAllAppPackages prints escaped metadata, Packaged/Non-packaged, registration state, and null/empty "
	    "distinction");

	const auto acFailed = GetAppContainerInventoryResult(
	    {},
	    AppContainerEnumerationStatus::Failed,
	    E_ACCESSDENIED,
	    L"NetworkIsolationEnumAppContainers");
	Check(
	    FormatAllAppPackages(emptyPkg, acFailed) ==
	        L"Packaged apps (PackageManager):\n"
	        L"  Count: 0\n"
	        L"\n"
	        L"AppContainers (NetworkIsolationEnumAppContainers):\n"
	        L"  Failed to enumerate AppContainers: NetworkIsolationEnumAppContainers failed (0x80070005)\n",
	    "FormatAllAppPackages prints AppContainer failure with API name");

	const auto pkgFailed = GetAppPackageInventoryResult(
	    {},
	    AppPackageEnumerationStatus::Failed,
	    E_ACCESSDENIED,
	    L"IPackageManager::FindPackages");
	const auto acFailedNoOp = GetAppContainerInventoryResult({}, AppContainerEnumerationStatus::Failed, E_FAIL);
	Check(
	    FormatAllAppPackages(pkgFailed, acFailedNoOp) ==
	        L"Packaged apps (PackageManager):\n"
	        L"  Failed to load packaged apps: IPackageManager::FindPackages failed (0x80070005)\n"
	        L"\n"
	        L"AppContainers (NetworkIsolationEnumAppContainers):\n"
	        L"  Failed to enumerate AppContainers: load_app_containers failed (0x80004005)\n",
	    "FormatAllAppPackages prints both PackageManager and AppContainer failures cleanly");
}

void
TestMixedReferenceMatchedAppContainerSkipsDeletion()
{
	wchar_t mixedId[] = L"{mixed-ac-rule}";
	wchar_t mixedName[] = L"Mixed AC Rule";
	wchar_t mixedPkgId[] = L"S-1-15-2-7004";
	wchar_t mixedUnmatchedPfn[] = L"Contoso.MixedUnmatched_8wekyb3d8bbwe";
	wchar_t missingId[] = L"{mixed-truly-missing}";
	wchar_t missingName[] = L"Truly Missing PFN";
	wchar_t missingPfn[] = L"Contoso.TrulyMissing_8wekyb3d8bbwe";

	FW_RULE mixedFwRule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	mixedFwRule.wszRuleId = mixedId;
	mixedFwRule.wszName = mixedName;
	mixedFwRule.wszPackageId = mixedPkgId;
	mixedFwRule.wszPackageFamilyName = mixedUnmatchedPfn;

	FW_RULE missingFwRule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	missingFwRule.wszRuleId = missingId;
	missingFwRule.wszName = missingName;
	missingFwRule.wszPackageFamilyName = missingPfn;

	const PackageLookups lookups{
	    .packageIdExists =
	        [](PCWSTR)
	    {
		    return false;
	    },
	    .packageFamilyNameExists =
	        [](const NormalizedString&)
	    {
		    return false;
	    },
	    .appContainersLoadResult = S_OK,
	    .appContainersLoadOperation = nullptr,
	    .findAppContainer = [&](PCWSTR packageSid, const NormalizedString&) -> std::optional<MatchedAppContainerInfo>
	    {
		    if (packageSid && std::wstring_view{packageSid} == mixedPkgId)
		    {
			    return MatchedAppContainerInfo{
			        .appContainerName = L"nonpkg_mixed_7004",
			        .appContainerSid = L"S-1-15-2-7004",
			        .userSid = L"S-1-5-21-1-2-3-7004",
			        .packageFullName = std::nullopt,
			        .displayName = L"Mixed AC",
			        .binaries = {L"C:\\Apps\\mixed.exe"}};
		    }
		    return std::nullopt;
	    }};

	// Mixed-reference rule alone: matched on package_id, unmatched packageFamilyName kept in missingPackageRules,
	// matched_app_container set, and DeleteMissingPackageRules skips offering it for deletion.
	{
		std::vector<NormalizedFirewallRule> rules;
		rules.emplace_back(&mixedFwRule, FW_BINARY_VERSION_33);
		const auto analysis = AnalyzePackageRules(rules, S_OK, lookups, {});
		Check(
		    rules[0].matched_app_container && !rules[0].missing_package_id && rules[0].missing_package_family_name &&
		        analysis.matchedAppContainerRuleCount == 1 && analysis.matchedAppContainerRules.size() == 1 &&
		        analysis.matchedAppContainerRules[0].matchedReferences ==
		            std::vector<PackageReference>{PackageReference::PackageId} &&
		        analysis.MissingCount(PackageReference::PackageId) == 0 &&
		        analysis.MissingCount(PackageReference::PackageFamilyName) == 1 &&
		        analysis.missingPackageFamilyNameShapeRuleCount == 1 && analysis.missingPackageRules.size() == 1 &&
		        analysis.missingPackageRules[0].reference == PackageReference::PackageFamilyName &&
		        std::wstring_view{analysis.missingPackageRules[0].package} == mixedUnmatchedPfn,
		    "mixed-reference rule sets matched_app_container, records matchedAppContainerRules, and keeps unmatched "
		    "packageFamilyName in missingPackageRules");

		size_t coverageCalls = 0;
		size_t checkCalls = 0;
		size_t deleteCalls = 0;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [&](HRESULT& err)
			    {
				    ++coverageCalls;
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [&](const NormalizedString&)
			    {
				    ++checkCalls;
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [&](PCWSTR) -> DWORD
			    {
				    ++deleteCalls;
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    coverageCalls == 0 && checkCalls == 0 && deleteCalls == 0 && !rules[0].is_rule_deleted &&
		        cleanup.actions.empty() && !cleanup.packageNotConfirmed.has_value(),
		    "DeleteMissingPackageRules skips mixed-reference rule matched to an AppContainer");
	}

	// Mixed-reference rule alongside a truly missing package-shaped rule: only the truly missing rule is offered.
	{
		std::vector<NormalizedFirewallRule> rules;
		rules.emplace_back(&mixedFwRule, FW_BINARY_VERSION_33);
		rules.emplace_back(&missingFwRule, FW_BINARY_VERSION_33);
		const auto analysis = AnalyzePackageRules(rules, S_OK, lookups, {});
		Check(
		    rules[0].matched_app_container && !rules[1].matched_app_container &&
		        analysis.matchedAppContainerRuleCount == 1 &&
		        analysis.MissingCount(PackageReference::PackageFamilyName) == 2 &&
		        analysis.missingPackageFamilyNameShapeRuleCount == 2,
		    "mixed-reference + truly missing rules both count toward unmatched packageFamilyName before cleanup");

		std::vector<std::wstring> deleted;
		std::wistringstream input(L"a\n");
		StoreCleanup cleanup;
		{
			SuppressStdout quiet;
			DeleteMissingPackageRules(
			    rules,
			    S_OK,
			    [](HRESULT& err)
			    {
				    err = S_OK;
				    return AppContainerCoverage::Complete;
			    },
			    [](const NormalizedString&)
			    {
				    return PackageInstallCheck::NotInstalled;
			    },
			    input,
			    [&](PCWSTR ruleId) -> DWORD
			    {
				    deleted.emplace_back(ruleId ? ruleId : L"");
				    return ERROR_SUCCESS;
			    },
			    cleanup);
		}
		Check(
		    deleted == std::vector<std::wstring>{L"{mixed-truly-missing}"} && !rules[0].is_rule_deleted &&
		        rules[1].is_rule_deleted && cleanup.actions.size() == 1 && cleanup.actions[0].rules.size() == 1 &&
		        cleanup.actions[0].rules[0].ruleId == std::optional<std::wstring>{L"{mixed-truly-missing}"} &&
		        !cleanup.packageNotConfirmed.has_value(),
		    "DeleteMissingPackageRules deletes only the truly missing rule and skips the mixed-reference rule");
	}
}

void
TestResolveAppContainerCoverageForMachine()
{
	Check(
	    ResolveAppContainerCoverageForMachine(true, IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_AMD64) ==
	        AppContainerCoverage::Complete,
	    "native AMD64 process resolves AppContainerCoverage::Complete");
	Check(
	    ResolveAppContainerCoverageForMachine(true, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64) ==
	        AppContainerCoverage::Unresolved,
	    "emulated x64-on-ARM64 process resolves AppContainerCoverage::Unresolved");
	Check(
	    ResolveAppContainerCoverageForMachine(true, IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_ARM64) ==
	        AppContainerCoverage::Unresolved,
	    "native ARM64 process resolves AppContainerCoverage::Unresolved");
	Check(
	    ResolveAppContainerCoverageForMachine(true, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_AMD64) ==
	        AppContainerCoverage::Unresolved,
	    "x86 WOW64 on AMD64 process resolves AppContainerCoverage::Unresolved");
	Check(
	    ResolveAppContainerCoverageForMachine(true, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_ARM64) ==
	        AppContainerCoverage::Unresolved,
	    "x86 WOW64 on ARM64 process resolves AppContainerCoverage::Unresolved");
	Check(
	    ResolveAppContainerCoverageForMachine(false, IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_AMD64) ==
	        AppContainerCoverage::Unresolved,
	    "failed IsWow64Process2 call resolves AppContainerCoverage::Unresolved");

	HRESULT coverageError = E_FAIL;
	const auto coverage = GetAppContainerCoverage(coverageError);
	Check(coverageError == S_OK, "GetAppContainerCoverage returns S_OK");
#if defined(_M_IX86)
	Check(coverage == AppContainerCoverage::Unresolved, "x86 GetAppContainerCoverage resolves Unresolved");
#elif defined(_M_AMD64)
	USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
	USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
	const bool ok = IsWow64Process2(GetCurrentProcess(), &processMachine, &nativeMachine) != FALSE;
	const auto expected =
	    (ok && processMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_AMD64)
	        ? AppContainerCoverage::Complete
	        : AppContainerCoverage::Unresolved;
	Check(coverage == expected, "x64 GetAppContainerCoverage matches host machine");
#endif
}

void
TestExpandStringAsNativeAndSysnative()
{
	std::vector<std::wstring> queriedVars;
	const details::EnvVarLookupFn fakeLookup = [&queriedVars](PCWSTR name) -> std::optional<std::wstring>
	{
		queriedVars.emplace_back(name);
		const std::wstring_view key{name};
		if (key == L"ProgramW6432")
		{
			return std::wstring{L"C:\\Program Files"};
		}
		if (key == L"CommonProgramW6432")
		{
			return std::wstring{L"C:\\Program Files\\Common Files"};
		}
		if (key == L"PROCESSOR_ARCHITEW6432")
		{
			return std::wstring{L"AMD64"};
		}
		return std::nullopt;
	};

	// 1. All 3 mapped variables + case-insensitivity
	{
		HRESULT error = E_FAIL;
		queriedVars.clear();
		const auto expanded = details::ExpandStringAsNative(
		    L"%ProgramFiles%\\App|%CommonProgramFiles%\\Shared|%PROCESSOR_ARCHITECTURE%\\bin",
		    error,
		    fakeLookup);
		Check(
		    SUCCEEDED(error) &&
		        expanded == L"C:\\Program Files\\App|C:\\Program Files\\Common Files\\Shared|AMD64\\bin" &&
		        queriedVars ==
		            std::vector<std::wstring>{L"ProgramW6432", L"CommonProgramW6432", L"PROCESSOR_ARCHITEW6432"},
		    "ExpandStringAsNative maps ProgramFiles, CommonProgramFiles, and PROCESSOR_ARCHITECTURE to native names");

		queriedVars.clear();
		const auto lowerExpanded = details::ExpandStringAsNative(
		    L"%programfiles%\\a|%commonprogramfiles%\\b|%processor_architecture%\\c",
		    error,
		    fakeLookup);
		Check(
		    SUCCEEDED(error) && lowerExpanded == L"C:\\Program Files\\a|C:\\Program Files\\Common Files\\b|AMD64\\c" &&
		        queriedVars ==
		            std::vector<std::wstring>{L"ProgramW6432", L"CommonProgramW6432", L"PROCESSOR_ARCHITEW6432"},
		    "ExpandStringAsNative matches mapped WOW64 variable names case-insensitively");
	}

	// 2. Missing or empty native variable -> ERROR_ENVVAR_NOT_FOUND
	{
		HRESULT error = S_OK;
		const auto missingExpanded = details::ExpandStringAsNative(
		    L"%ProgramFiles%\\app.exe",
		    error,
		    [](PCWSTR) -> std::optional<std::wstring>
		    {
			    return std::nullopt;
		    });
		Check(
		    missingExpanded.empty() && error == HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND),
		    "ExpandStringAsNative returns ERROR_ENVVAR_NOT_FOUND when mapped native variable is missing");

		error = S_OK;
		const auto emptyExpanded = details::ExpandStringAsNative(
		    L"%CommonProgramFiles%\\app.exe",
		    error,
		    [](PCWSTR) -> std::optional<std::wstring>
		    {
			    return std::wstring{};
		    });
		Check(
		    emptyExpanded.empty() && error == HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND),
		    "ExpandStringAsNative returns ERROR_ENVVAR_NOT_FOUND when mapped native variable is empty");
	}

	// 3. Mapped value containing %TEMP% is NOT re-expanded
	{
		HRESULT error = E_FAIL;
		const auto expanded = details::ExpandStringAsNative(
		    L"%ProgramFiles%\\app.exe",
		    error,
		    [](PCWSTR) -> std::optional<std::wstring>
		    {
			    return std::wstring{L"C:\\Program Files\\%TEMP%"};
		    });
		Check(
		    SUCCEEDED(error) && expanded == L"C:\\Program Files\\%TEMP%\\app.exe",
		    "ExpandStringAsNative does not re-expand percent sequences inside mapped native values");
	}

	// 4. Unmapped variable expansion + %% + unterminated %
	{
		wchar_t sysRoot[MAX_PATH + 1]{};
		const DWORD sysRootLen = GetEnvironmentVariableW(L"SystemRoot", sysRoot, ARRAYSIZE(sysRoot));
		Check(sysRootLen > 0 && sysRootLen < ARRAYSIZE(sysRoot), "SystemRoot environment variable is present");

		HRESULT error = E_FAIL;
		queriedVars.clear();
		const auto mixed = details::ExpandStringAsNative(
		    L"%ProgramFiles%\\%SystemRoot%\\%%\\100%%\\tail%unterminated",
		    error,
		    fakeLookup);
		Check(
		    SUCCEEDED(error) && queriedVars == std::vector<std::wstring>{L"ProgramW6432"} &&
		        mixed == std::wstring{L"C:\\Program Files\\"} + sysRoot + L"\\%%\\100%%\\tail%unterminated",
		    "ExpandStringAsNative expands unmapped variables, preserves %%, and leaves unterminated % literal");
	}

	// 5. PathReferencesSysnative and FindFileAsNative(\Sysnative\)
	{
		Check(
		    details::PathReferencesSysnative(L"C:\\Windows\\Sysnative\\svchost.exe"),
		    "PathReferencesSysnative detects \\Sysnative\\ segment");
		Check(
		    details::PathReferencesSysnative(L"C:/Windows/sysnative/svchost.exe"),
		    "PathReferencesSysnative detects /sysnative/ case-insensitively");
		Check(
		    details::PathReferencesSysnative(L"C:\\Windows\\Sysnative"),
		    "PathReferencesSysnative detects trailing \\Sysnative");
		Check(
		    !details::PathReferencesSysnative(L"C:\\Windows\\SysnativeApp\\svchost.exe"),
		    "PathReferencesSysnative ignores \\SysnativeApp\\ prefix");
		Check(
		    !details::PathReferencesSysnative(L"Sysnative\\svchost.exe"),
		    "PathReferencesSysnative requires a leading separator before Sysnative");
		Check(
		    !details::PathReferencesSysnative(L"C:\\Windows\\System32\\svchost.exe"),
		    "PathReferencesSysnative returns false for System32");

		WIN32_FIND_DATAW findData{};
		HRESULT findError = S_OK;
		HANDLE found = details::FindFileAsNative(L"C:\\Windows\\Sysnative\\svchost.exe", findData, findError);
		Check(
		    found == INVALID_HANDLE_VALUE && findError == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
		    "FindFileAsNative rejects \\Sysnative\\ with ERROR_PATH_NOT_FOUND");
		if (found != INVALID_HANDLE_VALUE)
		{
			FindClose(found);
		}

		findError = S_OK;
		found = details::FindFileAsNative(L"", findData, findError);
		Check(
		    found == INVALID_HANDLE_VALUE && findError == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
		    "FindFileAsNative rejects empty path with ERROR_PATH_NOT_FOUND");
		if (found != INVALID_HANDLE_VALUE)
		{
			FindClose(found);
		}
	}
}

void
TestSystem32OnlyApplicationLookup()
{
	if (RunningUnderWow64OnArm64())
	{
		return;
	}

	wchar_t agentPath[] = L"%SystemRoot%\\System32\\agentservice.exe";
	auto fwRule = MakeRule(FW_BINARY_VERSION_33, IPPROTO_TCP);
	fwRule.wszLocalApplication = agentPath;
	std::vector<NormalizedFirewallRule> rules;
	rules.emplace_back(&fwRule, FW_BINARY_VERSION_33);

	Check(
	    rules[0].local_application_exists == true && SUCCEEDED(rules[0].local_application_lookup_error) &&
	        SUCCEEDED(rules[0].local_application_expand_error),
	    "NormalizedFirewallRule finds System32-only agentservice.exe on both x64 and x86 WOW64 on x64");

	const auto analysis = AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed);
	Check(
	    analysis.applicationRuleCount == 1 && analysis.missingApplicationRules.empty() &&
	        analysis.uncheckedApplicationRules.empty(),
	    "AnalyzeApplicationRules reports System32-only agentservice.exe as present");

	if (RunningUnderWow64())
	{
		wchar_t sysRoot[MAX_PATH + 1]{};
		const DWORD sysRootLen = GetEnvironmentVariableW(L"SystemRoot", sysRoot, ARRAYSIZE(sysRoot));
		if (sysRootLen > 0 && sysRootLen < ARRAYSIZE(sysRoot))
		{
			const std::wstring wow64Path = std::wstring{sysRoot} + L"\\SysWOW64\\agentservice.exe";
			WIN32_FIND_DATAW fd{};
			HANDLE h = FindFirstFileExW(wow64Path.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
			Check(
			    h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
			    "agentservice.exe is absent from SysWOW64, confirming WOW64 redirection was disabled during lookup");
			if (h != INVALID_HANDLE_VALUE)
			{
				FindClose(h);
			}
		}
	}
}
} // namespace
int
wmain()
{
	TestSameLabelsForEverySchemaVersionAndProtocol();
	TestPlaceholdersForFieldsTheSchemaVersionCannotCarry();
	TestPackageFamilyNameAccessor();
	TestEmptyAndNullText();
	TestEmptyConditionsPrintTheEffectivePolicy();
	TestPortsAndIcmpFollowTheProtocol();
	TestHexValues();
	TestPopulatedRulesPrintTheSameAcrossSchemaVersions();
	TestPrintRuleContentsValues();
	TestResolvedUserNameHasNoEmbeddedNull();
	TestApplicationAnalysisWithNoApplicationRules();
	TestApplicationAnalysisWithEveryKindOfApplicationRule();
	TestApplicationAnalysisWithNullFindingFields();
	TestPackageAnalysisWithNoPackageRules();
	TestPackageAnalysisWithEveryKindOfPackageRule();
	TestPackageAnalysisWithNullFindingFields();
	TestUserOwnerAnalysisWithNoOwnerRules();
	TestUserOwnerAnalysisWithEveryKindOfOwnerRule();
	TestUserOwnerAnalysisWithNullFindingFields();
	TestBuildLocalProfilesKeepsUnresolvedSids();
	TestBuildLocalProfilesEmpty();
	TestUserOwnerAnalysisLocalProfileNameFailure();
	TestUserOwnerAnalysisNameFailuresWithoutResolvedOwners();
	TestBuildLocalProfilesBakKeyIsTheSid();
	TestBuildLocalProfilesBakAndPlainKeysAreOneProfile();
	TestBuildLocalProfilesCaseOnlyKeysAreOneProfile();
	TestBuildLocalProfilesBakEdgeNames();
	TestBuildLocalProfilesBakConversionFailure();
	TestUserOwnerAnalysisBakProfileKey();
	TestFilterRankingsGroupAndOrderRuleNames();
	TestFilterRankingsWithoutFilters();
	TestRulesOrderedByNameThenId();
	TestFilterRankingsOrderSameNameRuleIds();
	TestDuplicateAnalysisFindsAndOrdersSets();
	TestDuplicateAnalysisWithoutDuplicates();
	TestDuplicateKeepChoices();
	TestDeleteDuplicateRules();
	TestDuplicateAnalysisSkipsDeletedRules();
	TestDeleteDuplicateRulesSkipsDeletedRules();
	TestDeleteCleanupRules();
	TestCleanupPhasesSkipRulesDeletedEarlier();
	TestDuplicateDeletionWording();
	TestDuplicateKeepPromptShowsRuleIds();
	TestSingleRuleDeletionWording();
	TestUnresolvedOwnerSkipWording();
	TestCleanupActionsForSingleRules();
	TestCleanupPromptEndOfInput();
	TestAskAgainAtEndOfInput();
	TestCleanupActionsForDuplicates();
	TestCountCleanup();
	TestUserOwnerAnalysisSkipsDeletedRules();
	TestCleanupConsoleTextAfterSkip();
	TestCleanupRecordsSurviveReorderedRules();
	TestRulePackageIdentity();
	TestFindingsKeepPackageIdentity();
	TestApplicationAnalysisWithUncheckedApplication();
	TestFileLookupFailureKind();
	TestUserOwnerLookupFailureKind();
	TestApplicationAnalysisOperationalLookupError();
	TestNormalizedRuleMissingApplicationIsMissing();
	TestUserOwnerAnalysisOperationalLookupError();
	TestCleanupSkipsOperationalLookupFailures();
	TestPackageAnalysisWithSidFailures();
	TestInboundClassification();
	TestInboundEquivalence();
	TestInboundMatchesAreAllRecordedAndSorted();
	TestInboundLocalSubnetCount();
	TestInboundDeletedRules();
	TestFirewallProfileEnabledConsoleText();
	TestInboundEquivalenceNoteText();
	TestInboundConsoleText();
	TestEscapedConsoleText();
	TestRuleTextCannotForgeConsoleLines();
	TestInboundRuleTextCannotForgeConsoleLines();
	TestResolvedRuleTextStatuses();
	TestResolvedRuleTextFailureCodes();
	TestStringResourceReferenceSyntax();
	TestDefaultStringResourceLoader();
	TestRuleTextForRules();
	TestRuleTextInFindingPrinters();
	TestRuleTextInInboundConsole();
	TestRuleTextResolutionFailureList();
	TestRuleTextSurvivesReorder();
	TestRuleTextKeysIgnoreResolutionFailures();
	TestAppPackageInventoryOutcomes();
	TestAppPackageInventorySidDiagnostics();
	TestAppPackageDisplayOrdering();
	TestAppPackageReferenceClassificationAndOrdering();
	TestPrintAppPackageReferenceLines();
	TestPackageFamilyNameVerboseListKept();
	TestRuleTargetAnalysis();
	TestWfpAnalysisCounts();
	TestWfpCalloutOrder();
	TestWfpCalloutFilterOrder();
	TestWfpCombinedRunFilterOrder();
	TestWfpThirdPartyCalloutSelection();
	TestWfpUnresolvedCalloutReference();
	TestWfpCalloutDriverName();
	TestWfpFilterSublayerName();
	TestWfpConsoleText();
	TestWfpConsoleTextIsEscaped();
	TestWfpAnalysisLeavesInputsUnchanged();
	TestWfpPartialCalloutEnumeration();
	TestWfpCalloutNullEmptyAndLiteralNamesPrintTheSame();
	TestWfpConsoleBytesMatchTheEarlierPrintfCalls();
	TestExtractWfpDriverServiceName();
	TestNormalizeDriverImagePath();
	TestWfpThirdPartyCalloutsGroupByDriver();
	TestApplyShieldsUpChangeCallsTheSetterPerProfile();
	TestApplyShieldsUpChangePolicyCreationFailure();
	TestShieldsUpChangeConsoleLines();
	TestShieldsUpChangeReadback();
	TestRuleStatusConsoleLines();
	TestRuleStatusPrecedence();
	TestRuleStatusConsoleLinesAreEscaped();
	TestRuleStoreAccessAndLoadChecks();
	TestReadOnlyStoreNote();
	TestIsPackageFamilyNameShape();
	TestPackageAnalysisShapeSubCount();
	TestIsLiveAppContainer();
	TestPrintPackageNotConfirmed();
	TestDeleteMissingPackageRulesDecisionsAndWording();
	TestCleanupPhasesSkipRulesDeletedEarlierWithPackages();
	TestMissingPackageDeletionRevalidatesBeforeEachDeletion();
	TestMissingPackageDeletionConfirmationGates();
	TestMissingPackageDeletionMidPhaseException();
	TestPackageAnalysisAppContainerMatchingAndFallback();
	TestMixedReferenceMatchedAppContainerSkipsDeletion();
	TestAppContainerInventoryAndDisplayOrder();
	TestFormatAllAppPackagesOutputAndEscaping();
	TestResolveAppContainerCoverageForMachine();
	TestExpandStringAsNativeAndSysnative();
	TestSystem32OnlyApplicationLookup();

	std::printf("%d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
