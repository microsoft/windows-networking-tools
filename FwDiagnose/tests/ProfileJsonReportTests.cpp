// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <Windows.h>
#include <objbase.h>
#include <sddl.h>
#include <wil/resource.h>

// set to make InitializeProfileJsonReport fail after it has opened the output and built the report
static bool g_failCreateGuid = false;

//
// GetTestGuid
//
// Stands in for CoCreateGuid in ProfileJsonReportCore.cpp so a test can fail InitializeProfileJsonReport partway.
//
// Returns:
//   E_FAIL when g_failCreateGuid is set; otherwise the result of CoCreateGuid.
//
static HRESULT
GetTestGuid(GUID* guid) noexcept
{
	return g_failCreateGuid ? E_FAIL : CoCreateGuid(guid);
}

#define CoCreateGuid GetTestGuid
#define FWDIAGNOSE_CHECK_JSON_KEY_ORDER
#include "..\ProfileJsonReportCore.cpp"
#include "..\ProfileJsonReportRules.cpp"
#include "..\ProfileJsonReportAppPackages.cpp"
#include "..\ProfileJsonReportWfp.cpp"
#include "..\ProfileJsonReportShieldsUp.cpp"
#undef CoCreateGuid
#include "..\ShieldsUpChange.h"
#include "..\FwDiagnose.h"

// sets run.verbose in the open report; the tests stub VerboseOutputEnabled to false, so the report's flag is the
// only verbosity the writers see
static void
SetReportVerbose(bool verbose)
{
	JsonReport::Active().Document().GetNamedObject(L"run").SetNamedValue(
	    L"verbose",
	    JsonValue::CreateBooleanValue(verbose));
}

// the open report's first command result
static JsonObject
FirstReportResult()
{
	return JsonReport::Active().Document().GetNamedArray(L"results").GetAt(0).GetObject();
}

#include <algorithm>
#include <array>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <numeric>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <tuple>

// NormalizedFirewallRule.cpp, compiled into this test, reads the command-line output flags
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

// the first failure the analysis modules compiled into this test report, kept as FwDiagnose.cpp keeps it for the
// exit code; each production-order scenario resets it
static HRESULT g_firstOperationFailure = S_OK;

void
RecordOperationFailure(HRESULT error) noexcept
{
	if (FAILED(error) && SUCCEEDED(g_firstOperationFailure))
	{
		g_firstOperationFailure = error;
	}
}

static void
Check(bool condition, const char* message)
{
	if (!condition)
	{
		throw std::runtime_error(message);
	}
}

// how tests\Test-FwDiagnoseJsonSchemas.ps1 validates a captured report (TESTING-PLAN.md, "JSON schemas"):
// a Conformance report is one a real command could write, and is validated against the full schema; a Helper
// report deliberately breaks one of the production write rules to test a writer, and is validated against the
// envelope only
enum class CaptureClass : uint8_t
{
	Conformance,
	Helper
};

// the folder FinishTestReport copies each finished report into, and how many reports it has copied there; an
// empty folder captures nothing
struct JsonCaptureSink
{
	std::filesystem::path folder;
	uint32_t written = 0;
};

// the collection sink, set from FWDIAGNOSE_JSON_CAPTURE_DIR at startup; empty when the variable is not set
static JsonCaptureSink g_captureSink;

//
// IsValidScenarioId
//
// Returns:
//   true when the ID matches ^[a-z0-9][a-z0-9-]{0,79}$, so it is a safe, case-unique part of a file name.
//
static bool
IsValidScenarioId(std::wstring_view scenarioId) noexcept
{
	if (scenarioId.empty() || scenarioId.size() > 80)
	{
		return false;
	}
	for (size_t index = 0; index < scenarioId.size(); ++index)
	{
		const auto character = scenarioId[index];
		const bool lowerOrDigit = (character >= L'a' && character <= L'z') || (character >= L'0' && character <= L'9');
		if (!lowerOrDigit && (index == 0 || character != L'-'))
		{
			return false;
		}
	}
	return true;
}

//
// FinishTestReport
//
// Finishes the open report with FinishProfileJsonReport, then, when the sink has a folder, copies the written
// report to <folder>\<NNNN>-<conformance|helper>-<scenarioId>.json, where NNNN is the sink's count of successful
// copies plus 1. A Finish that throws leaves the sink unchanged; a copy that fails, including onto an existing
// file, fails the test and leaves the count unchanged.
//
static void
FinishTestReport(
    int exitCode,
    ReportRunOutcome outcome,
    std::wstring_view scenarioId,
    CaptureClass captureClass,
    JsonCaptureSink& sink = g_captureSink)
{
	Check(IsValidScenarioId(scenarioId), "A capture scenario ID does not match ^[a-z0-9][a-z0-9-]{0,79}$.");

	// Finish closes the output, so its path is read first; a device with no final path is caught below
	std::optional<std::wstring> reportPath;
	if (JsonReport::Active().IsOpen())
	{
		const auto flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
		const auto length = GetFinalPathNameByHandleW(JsonReport::Active().OutputFile(), nullptr, 0, flags);
		if (length != 0)
		{
			std::wstring path(length, L'\0');
			const auto written =
			    GetFinalPathNameByHandleW(JsonReport::Active().OutputFile(), path.data(), length, flags);
			if (written != 0 && written < length)
			{
				path.resize(written);
				reportPath = std::move(path);
			}
		}
	}

	FinishProfileJsonReport(exitCode, outcome);
	if (sink.folder.empty())
	{
		return;
	}
	Check(reportPath.has_value(), "The path of a finished report could not be read for its capture.");
	const auto number = sink.written + 1;
	const auto target =
	    sink.folder / std::format(
	                      L"{:04}-{}-{}.json",
	                      number,
	                      captureClass == CaptureClass::Conformance ? L"conformance" : L"helper",
	                      scenarioId);
	Check(
	    CopyFileW(reportPath->c_str(), target.c_str(), TRUE) != FALSE,
	    "A finished report could not be copied into the capture folder.");
	sink.written = number;
}

//
// AppearsInOrder
//
// Returns:
//   true when every piece is in text, each after the end of the one before.
//
static bool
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
// MakeShieldsUpJsonProfile
//
// Returns:
//   One target profile of a Shields Up change: set at PutBlockAllInboundTraffic unless an operation is given,
//   succeeded when setError succeeded, with the given readback.
//
static ShieldsUpProfileChange
MakeShieldsUpJsonProfile(
    NET_FW_PROFILE_TYPE2 profile,
    HRESULT setError,
    ShieldsUpObservation observation,
    std::optional<bool> observedState,
    ShieldsUpSetOperation operation = ShieldsUpSetOperation::PutBlockAllInboundTraffic)
{
	ShieldsUpProfileChange change{};
	change.profile = profile;
	change.setStatus = SUCCEEDED(setError) ? ShieldsUpSetStatus::Succeeded : ShieldsUpSetStatus::Failed;
	change.operation = operation;
	change.error = setError;
	change.observedState = observedState;
	change.observation = observation;
	return change;
}

static ShieldsUpChangeResult
MakeShieldsUpJsonChange(bool requestedState, std::vector<ShieldsUpProfileChange> profiles)
{
	ShieldsUpChangeResult change;
	change.requestedState = requestedState;
	change.profiles = std::move(profiles);
	return change;
}

// what a synthetic inbound rule targets
enum class InboundFixtureTarget : uint8_t
{
	Application,
	System,
	Service,
	None
};

static wchar_t g_inboundFixtureApplication[] = L"C:\\FwDiagnoseTest-inbound\\app.exe";

// owns the text and port ranges synthetic inbound rules point to; add every rule before normalizing
struct InboundFixtureRules
{
	std::deque<std::wstring> text;
	std::deque<FW_PORT_RANGE> ports;
	std::vector<FW_RULE> fwRules;
	std::vector<std::wstring> deletedRuleIds;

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
	//   ruleId    [in] - the rule ID
	//   name      [in] - the rule name, or nullptr
	//   profiles  [in] - the rule's FW_PROFILE_TYPE flags
	//   target    [in] - what the rule targets
	//   localPort [in] - the rule's only local port
	//
	// Returns:
	//   The rule, valid until the next Add.
	//
	FW_RULE&
	Add(PCWSTR ruleId, PCWSTR name, DWORD profiles, InboundFixtureTarget target, WORD localPort)
	{
		FW_RULE rule{};
		rule.wSchemaVersion = FW_BINARY_VERSION_33;
		rule.wszRuleId = Text(ruleId);
		rule.wszName = name ? Text(name) : nullptr;
		rule.Direction = FW_DIR_IN;
		rule.Action = FW_RULE_ACTION_ALLOW;
		// IPPROTO_TCP; the Winsock headers are not included here
		rule.wIpProtocol = 6;
		rule.dwProfiles = profiles;
		rule.wFlags = FW_RULE_FLAGS_ACTIVE;
		rule.LocalPorts.Ports = {1, &ports.emplace_back(FW_PORT_RANGE{localPort, localPort})};
		switch (target)
		{
		case InboundFixtureTarget::Application:
			rule.wszLocalApplication = g_inboundFixtureApplication;
			break;
		case InboundFixtureTarget::System:
			rule.wszLocalApplication = Text(L"System");
			break;
		case InboundFixtureTarget::Service:
			rule.wszLocalService = Text(L"FwDiagnoseTestService");
			break;
		case InboundFixtureTarget::None:
			break;
		}
		fwRules.push_back(rule);
		return fwRules.back();
	}

	//
	// Normalize
	//
	// Parameters:
	//   order [in] - the indexes of fwRules in the order to normalize them
	//
	// Returns:
	//   The normalized rules in that order, with the rules in deletedRuleIds marked deleted earlier in the run.
	//
	std::vector<NormalizedFirewallRule>
	Normalize(const std::vector<size_t>& order) const
	{
		std::vector<NormalizedFirewallRule> rules;
		for (const auto index : order)
		{
			auto& rule = rules.emplace_back(&fwRules[index], FW_BINARY_VERSION_33);
			rule.is_rule_deleted = std::find(deletedRuleIds.begin(), deletedRuleIds.end(), fwRules[index].wszRuleId) !=
			                       deletedRuleIds.end();
		}
		return rules;
	}

	std::vector<size_t>
	InputOrder() const
	{
		std::vector<size_t> order(fwRules.size());
		std::iota(order.begin(), order.end(), size_t{0});
		return order;
	}
};

//
// AddInboundFixture
//
// Adds the rules the console and JSON agreement and order tests use: every group, every target, Allow-bypass,
// disabled rules, a rule targeting a local user, a rule with no name, several matches (one ignoring Local Subnet),
// a rule equivalent only when Local Subnet is ignored, deleted rules, and rules that are not analyzed.
//
// Expected: 15 rules analyzed, 2 excluded; Private only {i01} {i02} {i19}; Domain {i03} {i04} {i16};
// Public {i05} {i06} {i07} {i08} {i18}; Equivalent to Public {i09} {i10} {i11} {i17}, of which {i11} only when
// Local Subnet is ignored.
//
static void
AddInboundFixture(InboundFixtureRules& rules)
{
	constexpr DWORD privateProfile = FW_PROFILE_TYPE_PRIVATE;
	constexpr DWORD domainProfile = FW_PROFILE_TYPE_DOMAIN;
	constexpr DWORD publicProfile = FW_PROFILE_TYPE_PUBLIC;
	rules.Add(L"{i01}", L"Private App", privateProfile, InboundFixtureTarget::Application, 8001).wszDescription =
	    rules.Text(L"The description is listed");
	auto& bypass = rules.Add(L"{i02}", L"private two", privateProfile, InboundFixtureTarget::None, 8002);
	bypass.wFlags = 0;
	bypass.Action = FW_RULE_ACTION_ALLOW_BYPASS;
	rules.Add(L"{i03}", L"Domain System", domainProfile, InboundFixtureTarget::System, 8003)
	    .wszLocalUserAuthorizationList = rules.Text(L"O:LSD:(A;;CC;;;S-1-5-18)");
	rules.Add(L"{i04}", L"Domain Svc", domainProfile | privateProfile, InboundFixtureTarget::Service, 8004);
	rules.Add(L"{i05}", L"Pub A", publicProfile, InboundFixtureTarget::None, 8010);
	rules.Add(L"{i06}", L"pub b", publicProfile | privateProfile, InboundFixtureTarget::None, 8010).wFlags = 0;
	rules.Add(L"{i07}", L"b", publicProfile, InboundFixtureTarget::None, 8010).LocalAddresses.dwV4AddressKeywords =
	    FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	rules.Add(L"{i08}", L"Pub App", FW_PROFILE_TYPE_ALL, InboundFixtureTarget::Application, 8008);
	rules.Add(L"{i09}", L"Eq Private", privateProfile, InboundFixtureTarget::None, 8010);
	rules.Add(L"{i10}", L"Eq Domain", domainProfile, InboundFixtureTarget::None, 8010).wFlags = 0;
	rules.Add(L"{i11}", L"Eq Subnet Only", privateProfile, InboundFixtureTarget::Application, 8008)
	    .RemoteAddresses.dwV6AddressKeywords = FW_ADDRESS_KEYWORD_LOCAL_SUBNET;
	rules.Add(L"{i12}", L"Deleted Private", privateProfile, InboundFixtureTarget::None, 8012);
	rules.Add(L"{i13}", L"Public Block", publicProfile, InboundFixtureTarget::None, 8010).Action = FW_RULE_ACTION_BLOCK;
	rules.Add(L"{i14}", L"Deleted Public", publicProfile, InboundFixtureTarget::None, 8010);
	rules.Add(L"{i15}", L"Outbound", privateProfile, InboundFixtureTarget::None, 8015).Direction = FW_DIR_OUT;
	rules.Add(L"{i16}", nullptr, domainProfile, InboundFixtureTarget::None, 8016);
	rules.Add(L"{i17}", L"Eq Service", domainProfile, InboundFixtureTarget::Service, 8017);
	rules.Add(L"{i18}", L"Pub Service", publicProfile, InboundFixtureTarget::Service, 8017);
	rules.Add(L"{i19}", L"private two", privateProfile, InboundFixtureTarget::None, 8019);
	rules.deletedRuleIds = {L"{i12}", L"{i14}"};
}

static std::wstring
LowercaseAscii(std::wstring_view text)
{
	std::wstring lowercase(text);
	for (auto& character : lowercase)
	{
		character = static_cast<wchar_t>(std::towlower(character));
	}
	return lowercase;
}

//
// RenderInboundConsoleFromJson
//
// Writes the console text documented for -analyze-inbound-rules from an inboundRuleAnalysis section alone, so
// comparing it with PrintInboundProfileAnalysis checks that the console and JSON agree on every count, every
// listed rule, every match, and every rule content line.
//
// Parameters:
//   section [in] - the inboundRuleAnalysis section
//   verbose [in] - whether to write the rule lists, which the section must then have
//
// Returns:
//   The console text.
//
static std::wstring
RenderInboundConsoleFromJson(const winrt::Windows::Data::Json::JsonObject& section, bool verbose)
{
	using namespace winrt::Windows::Data::Json;
	const std::map<std::wstring, std::wstring, std::less<>> groupHeadings{
	    {L"private_only", L"Private profile only"},
	    {L"includes_domain", L"Domain profile (exclusive of the Public profile)"},
	    {L"includes_public", L"Public profiles (in combination with any other profile)"},
	    {L"equivalent_to_public", L"Equivalent to Public (Private or Domain rules that match a Public rule)"}};
	const std::map<std::wstring, std::wstring, std::less<>> listHeadings{
	    {L"application", L"Rules targeting specific applications"},
	    {L"system", L"Rules targeting System (drivers)"},
	    {L"service", L"Rules targeting an NT Service"},
	    {L"no_application_or_service", L"Rules not targeting an application or service"}};
	const std::pair<PCWSTR, PCWSTR> contentLabels[]{
	    {L"description", L"Description"},
	    {L"localService", L"Local Service"},
	    {L"application", L"Application"},
	    {L"packageFamilyName", L"Package Family Name"},
	    {L"packageId", L"Package ID"},
	    {L"user", L"User"},
	    {L"localUserAuthorizationList", L"Local User Authorization List"},
	    {L"localAddressConstraints", L"Local Addresses Constraints"},
	    {L"remoteAddressConstraints", L"Remote Addresses Constraints"},
	    {L"targetAddressConstraints", L"Target Address Constraints"},
	    {L"protocol", L"Protocol"},
	    {L"localPortConstraints", L"Local Port Constraints"},
	    {L"remotePortConstraints", L"Remote Port Constraints"},
	    {L"localPorts", L"Local Ports"},
	    {L"remotePorts", L"Remote Ports"},
	    {L"icmpTypeCodeConstraints", L"ICMP Type/Code Constraints"}};
	const auto count = [](const JsonObject& object, PCWSTR key)
	{
		return static_cast<size_t>(object.GetNamedNumber(key));
	};
	const auto consoleName = [](const IJsonValue& name)
	{
		const auto text = name.ValueType() == JsonValueType::Null ? std::wstring{} : LowercaseAscii(name.GetString());
		return text.empty() ? std::wstring(L"<empty>") : text;
	};

	std::wstring text = L"\nAnalysis of Firewall rules allowing inbound connectivity\n";
	const auto total = count(section, L"totalRuleCount");
	if (total > 0)
	{
		text +=
		    L"Note that if a Private or Domain rule is equivalent to a Public rule, it's counted as Equivalent to "
		    L"Public\n"
		    L"- Equivalent means the rules match on every setting except rule ID, name, description, schema "
		    L"version,\n"
		    L"  profiles, and enabled state; text settings are compared without regard to case, and only rules with "
		    L"the\n"
		    L"  same target (application, System, NT Service, or neither) are compared\n"
		    L"- Either rule may be disabled, so an equivalent rule is not necessarily allowed on the Public profile\n"
		    L"- When considering equivalency, Private profile comparisons also ignore the Local Subnet address "
		    L"keyword\n"
		    L"  (the security profile is not significantly different on-network or routed with > 1 hops in today's "
		    L"deployments)\n"
		    L"\n";
	}
	text += std::format(L"Total Firewall rules allowing inbound connectivity: {}\n", total);
	const auto excluded = count(section, L"excludedDeletedRuleCount");
	if (excluded > 0)
	{
		text += std::format(L"  Not analyzed because they were deleted earlier in this run: {}\n", excluded);
	}
	if (total == 0)
	{
		return text;
	}

	const auto groups = section.GetNamedArray(L"groups");
	Check(groups.Size() == 4, "The inbound analysis does not have four groups.");
	for (const auto& value : groups)
	{
		const auto group = value.GetObject();
		const auto classification = std::wstring(group.GetNamedString(L"classification"));
		text += std::format(L"  {}: {}\n", groupHeadings.at(classification), count(group, L"ruleCount"));
		if (classification == L"equivalent_to_public" && count(group, L"onlyMatchesIgnoredLocalSubnetCount") > 0)
		{
			text += std::format(
			    L"   - Equivalent to Public only when the Local Subnet address keyword is ignored: {}\n",
			    count(group, L"onlyMatchesIgnoredLocalSubnetCount"));
		}
	}

	for (const auto& value : groups)
	{
		const auto group = value.GetObject();
		const auto ruleCount = count(group, L"ruleCount");
		if (ruleCount == 0)
		{
			continue;
		}
		const auto classification = std::wstring(group.GetNamedString(L"classification"));
		text += std::format(L"\n{} inbound allow rules: {}\n", groupHeadings.at(classification), ruleCount);
		text += std::format(L"  Enabled rule count: {}\n", count(group, L"enabledRuleCount"));
		text += std::format(L"  Disabled rule count: {}\n", count(group, L"disabledRuleCount"));
		text += std::format(L"  Allow rule count: {}\n", count(group, L"allowRuleCount"));
		if (count(group, L"allowBypassRuleCount") > 0)
		{
			text += std::format(
			    L"  Allow-bypass rule count: {} (takes precedence over matching block rules)\n",
			    count(group, L"allowBypassRuleCount"));
		}
		text += std::format(L"   - Targeting specific applications: {}\n", count(group, L"applicationRuleCount"));
		text += std::format(L"   - Targeting System (drivers): {}\n", count(group, L"systemRuleCount"));
		text += std::format(L"   - Targeting an NT Service: {}\n", count(group, L"serviceRuleCount"));
		if (count(group, L"noApplicationOrServiceRuleCount") > 0)
		{
			text += std::format(
			    L"   - Targeting neither an application nor an NT Service: {}\n",
			    count(group, L"noApplicationOrServiceRuleCount"));
		}
		if (count(group, L"localUserRuleCount") > 0)
		{
			text += std::format(L"   - Targeting an individual user: {}\n", count(group, L"localUserRuleCount"));
		}
		if (!verbose)
		{
			continue;
		}

		for (const auto& listValue : group.GetNamedArray(L"ruleLists"))
		{
			const auto list = listValue.GetObject();
			text += L"    " + listHeadings.at(std::wstring(list.GetNamedString(L"target"))) + L":\n";
			size_t counter = 0;
			for (const auto& ruleValue : list.GetNamedArray(L"rules"))
			{
				const auto rule = ruleValue.GetObject();
				text +=
				    std::format(L"       {} : Rule Name: {}\n", ++counter, consoleName(rule.GetNamedValue(L"name")));
				const auto contents = rule.GetNamedObject(L"contents");
				uint32_t listedFields = 0;
				for (const auto& [key, label] : contentLabels)
				{
					if (contents.HasKey(key))
					{
						text += std::format(L"           {}: {}\n", label, contents.GetNamedString(key));
						++listedFields;
					}
				}
				Check(
				    listedFields == contents.Size(),
				    "An inbound rule's contents have a field the console has no label for.");
				text += rule.GetNamedString(L"action") == L"allow_bypass"
				            ? L"           Action: Allow bypass (takes precedence over matching block rules)\n"
				            : L"           Action: Allow (matching block rules take precedence)\n";
				text += rule.GetNamedBoolean(L"enabled") ? L"           Status: Enabled\n"
				                                         : L"           Status: Disabled\n";
				if (!rule.HasKey(L"matchedPublicRules"))
				{
					continue;
				}
				const auto matches = rule.GetNamedArray(L"matchedPublicRules");
				text += std::format(L"           Equivalent to Public rules: {}\n", matches.Size());
				for (const auto& matchValue : matches)
				{
					const auto match = matchValue.GetObject();
					text += std::format(
					    L"             - Rule Name: {}, RuleId: {}, {}{}\n",
					    consoleName(match.GetNamedValue(L"name")),
					    match.GetNamedString(L"ruleId"),
					    match.GetNamedBoolean(L"enabled") ? L"Enabled" : L"Disabled",
					    match.GetNamedBoolean(L"matchIgnoredLocalSubnet")
					        ? L", matches only when the Local Subnet address keyword is ignored"
					        : L"");
				}
			}
		}
	}
	return text;
}

//
// CheckInboundListsAgreeWithCounts
//
// Checks that each group's verbose rule lists have the rules its counts count: the rule count, the enabled,
// disabled, Allow, and Allow-bypass counts, the count of each target, the count of rules targeting a local user,
// and, for Equivalent to Public, the count of rules whose every match ignored Local Subnet.
//
// Parameters:
//   section [in] - a verbose inboundRuleAnalysis section
//
static void
CheckInboundListsAgreeWithCounts(const winrt::Windows::Data::Json::JsonObject& section)
{
	const std::pair<PCWSTR, PCWSTR> targetCounts[]{
	    {L"application", L"applicationRuleCount"},
	    {L"system", L"systemRuleCount"},
	    {L"service", L"serviceRuleCount"},
	    {L"no_application_or_service", L"noApplicationOrServiceRuleCount"}};
	size_t groupRules = 0;
	for (const auto& value : section.GetNamedArray(L"groups"))
	{
		const auto group = value.GetObject();
		const bool equivalent = group.GetNamedString(L"classification") == L"equivalent_to_public";
		std::map<std::wstring, size_t> listed;
		size_t rules = 0;
		size_t enabled = 0;
		size_t bypass = 0;
		size_t localUser = 0;
		size_t ignoredOnly = 0;
		std::wstring previousTarget;
		for (const auto& listValue : group.GetNamedArray(L"ruleLists"))
		{
			const auto list = listValue.GetObject();
			const std::wstring target(list.GetNamedString(L"target"));
			Check(
			    !listed.contains(target) && list.GetNamedArray(L"rules").Size() > 0,
			    "An inbound group lists a target twice or lists an empty target.");
			listed[target] = list.GetNamedArray(L"rules").Size();
			for (const auto& ruleValue : list.GetNamedArray(L"rules"))
			{
				const auto rule = ruleValue.GetObject();
				++rules;
				enabled += rule.GetNamedBoolean(L"enabled") ? 1 : 0;
				bypass += rule.GetNamedString(L"action") == L"allow_bypass" ? 1 : 0;
				localUser += rule.GetNamedBoolean(L"targetsLocalUser") ? 1 : 0;
				Check(
				    rule.HasKey(L"matchedPublicRules") == equivalent,
				    "Only Equivalent to Public rules have matchedPublicRules.");
				if (equivalent)
				{
					const auto matches = rule.GetNamedArray(L"matchedPublicRules");
					Check(matches.Size() > 0, "An Equivalent to Public rule has no match.");
					bool exact = false;
					for (const auto& match : matches)
					{
						exact = exact || !match.GetObject().GetNamedBoolean(L"matchIgnoredLocalSubnet");
					}
					ignoredOnly += exact ? 0 : 1;
				}
			}
		}
		const auto count = [&](PCWSTR key)
		{
			return static_cast<size_t>(group.GetNamedNumber(key));
		};
		Check(
		    count(L"ruleCount") == rules && count(L"enabledRuleCount") == enabled &&
		        count(L"disabledRuleCount") == rules - enabled && count(L"allowBypassRuleCount") == bypass &&
		        count(L"allowRuleCount") == rules - bypass && count(L"localUserRuleCount") == localUser,
		    "An inbound group's counts do not count the rules it lists.");
		for (const auto& [target, key] : targetCounts)
		{
			Check(
			    count(key) == (listed.contains(target) ? listed[target] : 0),
			    "An inbound group's target count does not count the rules listed for the target.");
		}
		Check(
		    !equivalent || count(L"onlyMatchesIgnoredLocalSubnetCount") == ignoredOnly,
		    "onlyMatchesIgnoredLocalSubnetCount does not count the rules with only Local Subnet matches.");
		groupRules += rules;
	}
	Check(
	    static_cast<size_t>(section.GetNamedNumber(L"totalRuleCount")) == groupRules,
	    "totalRuleCount is not the number of rules listed.");
}

//
// WriteInboundOutputs
//
// Analyzes the rules and returns everything the analysis writes: the console summary, the verbose console, and
// the store record JSON without and with -verbose. Every returned text is complete before the rules can change.
//
// Parameters:
//   rules [in] - the store's normalized rules
//   store [in] - the store the record is for
//
// Returns:
//   The four texts, in that order.
//
static std::array<std::wstring, 4>
WriteInboundOutputs(const std::vector<NormalizedFirewallRule>& rules, const FirewallPolicyObjects& store)
{
	using namespace winrt::Windows::Data::Json;
	const auto analysis = AnalyzeInboundProfiles(rules);
	std::array<std::wstring, 4> outputs{
	    PrintInboundProfileAnalysis(analysis, AnalysisOutput::Summary),
	    PrintInboundProfileAnalysis(analysis, AnalysisOutput::Verbose)};
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteInboundProfileAnalysisJson(store, analysis, JsonCommand::AnalyzeInboundRules);
		outputs[verbose ? 3 : 2] =
		    PrettifyJson(JsonReport::Active().FindStore(JsonCommand::AnalyzeInboundRules, store.store_type));
	}
	return outputs;
}

//
// TestInboundConsoleAndJsonAgree
//
// Checks the fixture's counts, that the console and JSON written from the same analysis agree (with and without
// -verbose), and that the verbose lists agree with the counts.
//
static void
TestInboundConsoleAndJsonAgree(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	InboundFixtureRules fixture;
	AddInboundFixture(fixture);
	const auto rules = fixture.Normalize(fixture.InputOrder());
	FirewallPolicyObjects store;
	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;

	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules", L"-verbose"});
	const auto outputs = WriteInboundOutputs(rules, store);
	const auto summarySection = JsonObject::Parse(outputs[2]).GetNamedObject(L"inboundRuleAnalysis");
	const auto verboseSection = JsonObject::Parse(outputs[3]).GetNamedObject(L"inboundRuleAnalysis");

	const auto groupCount = [&](size_t index, PCWSTR key)
	{
		return static_cast<size_t>(verboseSection.GetNamedArray(L"groups")
		                               .GetAt(static_cast<uint32_t>(index))
		                               .GetObject()
		                               .GetNamedNumber(key));
	};
	Check(
	    verboseSection.GetNamedNumber(L"totalRuleCount") == 15 &&
	        verboseSection.GetNamedNumber(L"excludedDeletedRuleCount") == 2 && groupCount(0, L"ruleCount") == 3 &&
	        groupCount(1, L"ruleCount") == 3 && groupCount(2, L"ruleCount") == 5 && groupCount(3, L"ruleCount") == 4 &&
	        groupCount(3, L"onlyMatchesIgnoredLocalSubnetCount") == 1,
	    "The inbound fixture's group counts are not the expected ones.");
	Check(
	    outputs[3].find(L"\"ruleId\": \"{i12}\"") == std::wstring::npos &&
	        outputs[3].find(L"\"ruleId\": \"{i13}\"") == std::wstring::npos &&
	        outputs[3].find(L"\"ruleId\": \"{i14}\"") == std::wstring::npos &&
	        outputs[3].find(L"\"ruleId\": \"{i15}\"") == std::wstring::npos,
	    "A deleted, Block, or outbound rule is listed in the inbound JSON.");

	const auto equivalentRules =
	    verboseSection.GetNamedArray(L"groups").GetAt(3).GetObject().GetNamedArray(L"ruleLists");
	std::wstring matches;
	for (const auto& list : equivalentRules)
	{
		for (const auto& rule : list.GetObject().GetNamedArray(L"rules"))
		{
			matches += std::wstring(rule.GetObject().GetNamedString(L"ruleId")) + L":";
			for (const auto& match : rule.GetObject().GetNamedArray(L"matchedPublicRules"))
			{
				matches += std::wstring(match.GetObject().GetNamedString(L"ruleId")) +
				           (match.GetObject().GetNamedBoolean(L"matchIgnoredLocalSubnet") ? L"~" : L"") +
				           (match.GetObject().GetNamedBoolean(L"enabled") ? L"" : L"(disabled)") + L",";
			}
			matches += L" ";
		}
	}
	Check(
	    matches == L"{i11}:{i08}~, {i17}:{i18}, {i10}:{i05},{i06}(disabled), {i09}:{i07}~,{i05},{i06}(disabled), ",
	    "The inbound JSON matches are not every match, in order by target, name, and rule ID.");

	Check(
	    RenderInboundConsoleFromJson(summarySection, false) == outputs[0],
	    "The console summary and the JSON without -verbose disagree.");
	Check(
	    RenderInboundConsoleFromJson(verboseSection, false) == outputs[0],
	    "The console summary and the verbose JSON counts disagree.");
	const auto rendered = RenderInboundConsoleFromJson(verboseSection, true);
	if (rendered != outputs[1])
	{
		std::fprintf(stderr, "Rendered from JSON:\n%ls\nConsole:\n%ls\n", rendered.c_str(), outputs[1].c_str());
	}
	Check(rendered == outputs[1], "The verbose console and the verbose JSON disagree.");
	CheckInboundListsAgreeWithCounts(verboseSection);

	// the shape: rule lists only with -verbose, the Local Subnet count only on Equivalent to Public, documented
	// key order
	for (const auto& [section, verbose] : {std::pair{summarySection, false}, std::pair{verboseSection, true}})
	{
		for (const auto& value : section.GetNamedArray(L"groups"))
		{
			const auto group = value.GetObject();
			Check(group.HasKey(L"ruleLists") == verbose, "Inbound rule lists are not exactly in verbose JSON.");
			Check(
			    group.HasKey(L"onlyMatchesIgnoredLocalSubnetCount") ==
			        (group.GetNamedString(L"classification") == L"equivalent_to_public"),
			    "onlyMatchesIgnoredLocalSubnetCount is not exactly on Equivalent to Public.");
		}
	}
	Check(
	    AppearsInOrder(
	        outputs[3],
	        {L"\"store\": \"local\"",
	         L"\"inboundRuleAnalysis\"",
	         L"\"status\": \"completed\"",
	         L"\"comparisonPolicy\"",
	         L"\"totalRuleCount\": 15",
	         L"\"excludedDeletedRuleCount\": 2",
	         L"\"groups\"",
	         L"\"classification\": \"private_only\"",
	         L"\"ruleCount\": 3",
	         L"\"enabledRuleCount\"",
	         L"\"disabledRuleCount\"",
	         L"\"allowRuleCount\"",
	         L"\"allowBypassRuleCount\"",
	         L"\"applicationRuleCount\"",
	         L"\"systemRuleCount\"",
	         L"\"serviceRuleCount\"",
	         L"\"noApplicationOrServiceRuleCount\"",
	         L"\"localUserRuleCount\"",
	         L"\"ruleLists\"",
	         L"\"target\": \"application\"",
	         L"\"rules\"",
	         L"\"ruleId\": \"{i01}\"",
	         L"\"name\": \"Private App\"",
	         L"\"enabled\": true",
	         L"\"action\": \"allow\"",
	         L"\"targetsLocalUser\": false",
	         L"\"contents\"",
	         L"\"description\": \"The description is listed\"",
	         L"\"localPorts\": \"8001\"",
	         L"\"classification\": \"equivalent_to_public\"",
	         L"\"onlyMatchesIgnoredLocalSubnetCount\": 1",
	         L"\"ruleLists\"",
	         L"\"matchedPublicRules\"",
	         L"\"matchIgnoredLocalSubnet\": true",
	         L"\"status\": \"completed\"",
	         L"\"diagnostics\": []"}),
	    "The verbose inbound store record is not in the documented order.");
	const auto noName = outputs[3].find(L"\"ruleId\": \"{i16}\"");
	Check(
	    noName != std::wstring::npos &&
	        outputs[3].find(L"\"name\": null", noName) < outputs[3].find(L"\"enabled\"", noName),
	    "A rule with no name does not have a null name in the inbound JSON.");
	// helper: WriteInboundOutputs rewrites run.verbose and writes the store a second time
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"inbound-console-and-json-agree", CaptureClass::Helper);
}

//
// TestInboundOutputIsIndependentOfRuleOrder
//
// Checks that the console text and JSON are the same, byte for byte, whatever the order the store returns the
// rules in: reversed, rotated, and shuffled with fixed seeds. Each order's outputs are written in full before the
// next order is built.
//
static void
TestInboundOutputIsIndependentOfRuleOrder(PCWSTR outputPath)
{
	InboundFixtureRules fixture;
	AddInboundFixture(fixture);
	FirewallPolicyObjects store;
	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;

	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules", L"-verbose"});
	const auto inputOrder = fixture.InputOrder();
	std::array<std::wstring, 4> expected;
	{
		const auto rules = fixture.Normalize(inputOrder);
		expected = WriteInboundOutputs(rules, store);
	}

	std::vector<std::vector<size_t>> orders;
	orders.emplace_back(inputOrder.rbegin(), inputOrder.rend());
	auto rotated = inputOrder;
	std::rotate(rotated.begin(), rotated.begin() + 7, rotated.end());
	orders.push_back(rotated);
	for (const uint32_t seed : {1u, 2u, 3u, 5u, 8u, 13u})
	{
		auto shuffled = inputOrder;
		std::shuffle(shuffled.begin(), shuffled.end(), std::mt19937(seed));
		orders.push_back(shuffled);
	}
	PCSTR const names[]{"console summary", "verbose console", "JSON", "verbose JSON"};
	for (const auto& order : orders)
	{
		std::array<std::wstring, 4> outputs;
		{
			const auto rules = fixture.Normalize(order);
			outputs = WriteInboundOutputs(rules, store);
		}
		for (size_t index = 0; index < outputs.size(); ++index)
		{
			Check(
			    outputs[index] == expected[index],
			    std::format("The inbound {} depends on the order of the rules.", names[index]).c_str());
		}
	}
	// helper: WriteInboundOutputs rewrites run.verbose and writes the store a second time
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"inbound-rule-order-independent", CaptureClass::Helper);
}

//
// ReadJsonReport
//
// Reads back and parses the report written to outputPath.
//
static winrt::Windows::Data::Json::JsonObject
ReadJsonReport(PCWSTR outputPath)
{
	std::ifstream file(outputPath, std::ios::binary);
	const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	return winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(text));
}

//
// GetOnlyResult
//
// Checks that the report has exactly one result, for the command, and returns it.
//
static winrt::Windows::Data::Json::JsonObject
GetOnlyResult(const winrt::Windows::Data::Json::JsonObject& report, std::wstring_view command)
{
	const auto results = report.GetNamedArray(L"results");
	Check(
	    results.Size() == 1 && results.GetAt(0).GetObject().GetNamedString(L"command") == command,
	    "the report does not have exactly one result for the command");
	return results.GetAt(0).GetObject();
}

//
// TestInboundStoreRecords
//
// Checks the -analyze-inbound-rules result and store records: an absent store is not_present with a zero-count
// analysis and no diagnostic and leaves the result completed; a store that could not be loaded is not analyzed;
// an interruption is store_analysis_interrupted with the inbound step that was running; and -analyze-rules with
// -analyze-inbound-rules writes two results.
//
static void
TestInboundStoreRecords(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const auto makeStore = [](FW_STORE_TYPE type, PCSTR name, HRESULT loadResult)
	{
		FirewallPolicyObjects store;
		store.store_type = type;
		store.store_type_string = name;
		store.load_result = loadResult;
		return store;
	};
	const auto local = makeStore(FW_STORE_TYPE_LOCAL, "Local", S_OK);
	const auto gpo = makeStore(FW_STORE_TYPE_GPO, "Group Policy", S_OK);
	const auto absentRsop =
	    makeStore(FW_STORE_TYPE_GP_RSOP, "Group Policy (RSOP)", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
	const std::vector<NormalizedFirewallRule> noRules;
	const auto emptyAnalysis = AnalyzeInboundProfiles(noRules);
	InboundFixtureRules fixture;
	AddInboundFixture(fixture);
	const auto rules = fixture.Normalize(fixture.InputOrder());
	const auto analysis = AnalyzeInboundProfiles(rules);

	// a store that is not present: zero counts, no diagnostic, and the result is completed
	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-inbound-rules", L"-verbose"}
		            : std::vector<PCWSTR>{L"-analyze-inbound-rules"});
		SetReportVerbose(verbose);
		WriteInboundProfileAnalysisJson(local, analysis, JsonCommand::AnalyzeInboundRules);
		WriteInboundProfileAnalysisJson(absentRsop, emptyAnalysis, JsonCommand::AnalyzeInboundRules);
		// ReportRuleTextResolutionFailures writes the failure lists for every inbound store; an absent store has no
		// rules to fill them, so they are left out
		WriteRuleTextResolutionFailuresJson(
		    absentRsop,
		    GetRuleTextResolutionFailures(noRules),
		    JsonCommand::AnalyzeInboundRules);
		WritePropertyFailuresJson(
		    absentRsop,
		    GetPropertyFailures(noRules, PropertyFailureScope::PackageIdAndLocalUserOwner),
		    JsonCommand::AnalyzeInboundRules);
		FinishTestReport(0, ReportRunOutcome::RanToEnd, std::format(L"inbound-store-not-present-{}", verbose ? L"verbose" : L"summary"), CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto results = report.GetNamedArray(L"results");
		Check(results.Size() == 1, "-analyze-inbound-rules did not write one result.");
		const auto result = results.GetAt(0).GetObject();
		const auto stores = result.GetNamedObject(L"data").GetNamedArray(L"stores");
		Check(
		    result.GetNamedString(L"command") == L"analyze_inbound_rules" &&
		        result.GetNamedString(L"status") == L"completed" && result.GetNamedArray(L"diagnostics").Size() == 0 &&
		        !result.GetNamedObject(L"data").HasKey(L"firewallProfiles") && stores.Size() == 2 &&
		        report.GetNamedObject(L"run").GetNamedString(L"status") == L"completed",
		    "An -analyze-inbound-rules result with an absent store is not completed.");
		const auto absent = stores.GetAt(1).GetObject();
		const auto absentSection = absent.GetNamedObject(L"inboundRuleAnalysis");
		Check(
		    absent.GetNamedString(L"store") == L"group_policy_rsop" &&
		        absent.GetNamedString(L"status") == L"not_present" &&
		        absent.GetNamedArray(L"diagnostics").Size() == 0 && !absent.HasKey(L"ruleTextResolutionFailures") &&
		        !absent.HasKey(L"propertyFailures") && absentSection.GetNamedString(L"status") == L"completed" &&
		        absentSection.GetNamedNumber(L"totalRuleCount") == 0 &&
		        absentSection.GetNamedNumber(L"excludedDeletedRuleCount") == 0 &&
		        absentSection.GetNamedArray(L"groups").Size() == 4,
		    "An absent store is not not_present with a zero-count inbound analysis, its diagnostics, and no failure "
		    "lists.");
		for (const auto& value : absentSection.GetNamedArray(L"groups"))
		{
			const auto group = value.GetObject();
			for (const auto& entry : group)
			{
				Check(
				    entry.Value().ValueType() != JsonValueType::Number || entry.Value().GetNumber() == 0,
				    "An absent store's inbound group has a count that is not 0.");
			}
			Check(
			    group.HasKey(L"ruleLists") == verbose && (!verbose || group.GetNamedArray(L"ruleLists").Size() == 0),
			    "An absent store's verbose inbound groups do not have empty rule lists.");
		}
		Check(
		    RenderInboundConsoleFromJson(absentSection, verbose) ==
		        PrintInboundProfileAnalysis(emptyAnalysis, verbose ? AnalysisOutput::Verbose : AnalysisOutput::Summary),
		    "The console and JSON disagree for an absent store.");
		Check(
		    stores.GetAt(0).GetObject().GetNamedString(L"status") == L"completed" &&
		        stores.GetAt(0).GetObject().GetNamedObject(L"inboundRuleAnalysis").GetNamedNumber(L"totalRuleCount") ==
		            15,
		    "The local store's inbound record is not completed.");
	}

	// stores that could not be loaded are not analyzed
	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules"});
	WriteInboundProfileAnalysisJson(local, analysis, JsonCommand::AnalyzeInboundRules);
	WriteInboundStoreUnavailableJson(
	    makeStore(FW_STORE_TYPE_GPO, "Group Policy", E_ACCESSDENIED),
	    JsonCommand::AnalyzeInboundRules);
	WriteInboundStoreUnavailableJson(makeStore(FW_STORE_TYPE_MDM, "MDM", E_PENDING), JsonCommand::AnalyzeInboundRules);
	const auto failedStore = JsonReport::Active().FindStore(JsonCommand::AnalyzeInboundRules, FW_STORE_TYPE_GPO);
	const auto pendingStore = JsonReport::Active().FindStore(JsonCommand::AnalyzeInboundRules, FW_STORE_TYPE_MDM);
	Check(
	    failedStore.GetNamedString(L"status") == L"failed" && !failedStore.HasKey(L"inboundRuleAnalysis") &&
	        failedStore.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"code") ==
	            L"firewall_store_collection_unavailable" &&
	        pendingStore.GetNamedString(L"status") == L"not_collected" &&
	        !pendingStore.HasKey(L"inboundRuleAnalysis") &&
	        pendingStore.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"code") ==
	            L"firewall_store_collection_unavailable",
	    "A store that could not be loaded is not failed or not_collected with no inbound analysis.");
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"inbound-store-unavailable", CaptureClass::Conformance);
	Check(
	    ReadJsonReport(outputPath).GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") ==
	        L"partial",
	    "A result with a store that could not be loaded is not partial.");

	// an exception during the analysis of a store
	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules"});
	WriteInboundProfileAnalysisJson(local, analysis, JsonCommand::AnalyzeInboundRules);
	WriteStoreInterruptedJson(
	    local,
	    JsonCommand::AnalyzeInboundRules,
	    L"report_rule_text_failures",
	    E_OUTOFMEMORY,
	    "bad allocation");
	WriteStoreInterruptedJson(gpo, JsonCommand::AnalyzeInboundRules, L"analyze_inbound_profiles", E_FAIL, nullptr);
	for (const auto& [type, status, hasSection, step] :
	     {std::tuple{FW_STORE_TYPE_LOCAL, L"partial", true, L"report_rule_text_failures"},
	      std::tuple{FW_STORE_TYPE_GPO, L"failed", false, L"analyze_inbound_profiles"}})
	{
		const auto interrupted = JsonReport::Active().FindStore(JsonCommand::AnalyzeInboundRules, type);
		const auto diagnostics = interrupted.GetNamedArray(L"diagnostics");
		const auto diagnostic = diagnostics.GetAt(diagnostics.Size() - 1).GetObject();
		Check(
		    interrupted.GetNamedString(L"status") == status &&
		        interrupted.HasKey(L"inboundRuleAnalysis") == hasSection &&
		        diagnostic.GetNamedString(L"code") == L"store_analysis_interrupted" &&
		        diagnostic.GetNamedString(L"operation") == step,
		    "An interrupted inbound analysis is not store_analysis_interrupted with the step that was running.");
	}
	FinishTestReport(1, ReportRunOutcome::RanToEnd, L"inbound-store-interrupted", CaptureClass::Conformance);
	Check(
	    ReadJsonReport(outputPath).GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") ==
	        L"partial",
	    "A result with an interrupted store is not partial.");

	// -analyze-rules with -analyze-inbound-rules: a separate result for each
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules", L"-analyze-inbound-rules"});
	WriteFirewallRuleStatusJson(local, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteInboundProfileAnalysisJson(local, analysis, JsonCommand::AnalyzeInboundRules);
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"inbound-with-analyze-rules", CaptureClass::Conformance);
	const auto combined = ReadJsonReport(outputPath).GetNamedArray(L"results");
	Check(
	    combined.Size() == 2 && combined.GetAt(0).GetObject().GetNamedString(L"command") == L"analyze_rules" &&
	        combined.GetAt(1).GetObject().GetNamedString(L"command") == L"analyze_inbound_rules",
	    "-analyze-rules with -analyze-inbound-rules does not write two results.");
	const auto analyzeRulesStore =
	    combined.GetAt(0).GetObject().GetNamedObject(L"data").GetNamedArray(L"stores").GetAt(0).GetObject();
	const auto inboundStore =
	    combined.GetAt(1).GetObject().GetNamedObject(L"data").GetNamedArray(L"stores").GetAt(0).GetObject();
	Check(
	    !analyzeRulesStore.HasKey(L"inboundRuleAnalysis") && inboundStore.HasKey(L"inboundRuleAnalysis") &&
	        !inboundStore.HasKey(L"ruleDetails") &&
	        combined.GetAt(0).GetObject().GetNamedObject(L"data").HasKey(L"firewallProfiles") &&
	        !combined.GetAt(1).GetObject().GetNamedObject(L"data").HasKey(L"firewallProfiles"),
	    "The inbound analysis is not only in the analyze_inbound_rules result.");
}

//
// TestInboundRuleTextIsEscapedOnlyOnTheConsole
//
// Checks SDL-1 for -analyze-inbound-rules -verbose: rule text with CR, LF, and other control characters prints
// escaped on the console, adding no console lines, while the JSON written from the same analysis holds the
// original text.
//
static void
TestInboundRuleTextIsEscapedOnlyOnTheConsole(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const std::wstring hostile = L"\r\nForged: line\n\x1b[2J\u2028\x85\tend";
	const std::wstring escaped = L"\\r\\nForged: line\\n\\u001B[2J\\u2028\\u0085\\tend";
	// the console prints rule names normalized to lowercase, then escaped
	const std::wstring escapedLowercaseName = L"\\r\\nforged: line\\n\\u001B[2j\\u2028\\u0085\\tend";
	InboundFixtureRules fixture;
	auto& candidate = fixture.Add(
	    (L"{e1}" + hostile).c_str(),
	    (L"Evil" + hostile).c_str(),
	    FW_PROFILE_TYPE_DOMAIN,
	    InboundFixtureTarget::Application,
	    8100);
	candidate.wszDescription = fixture.Text((L"Description" + hostile).c_str());
	candidate.wszLocalApplication = fixture.Text((L"C:\\evil\\app.exe" + hostile).c_str());
	auto& publicRule = fixture.Add(
	    (L"{e2}" + hostile).c_str(),
	    (L"Evil Public" + hostile).c_str(),
	    FW_PROFILE_TYPE_PUBLIC,
	    InboundFixtureTarget::Application,
	    8100);
	publicRule.wszLocalApplication = fixture.fwRules[0].wszLocalApplication;
	const auto rules = fixture.Normalize(fixture.InputOrder());
	FirewallPolicyObjects store;
	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;

	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules", L"-verbose"});
	const auto outputs = WriteInboundOutputs(rules, store);
	const auto& console = outputs[1];
	Check(
	    std::ranges::none_of(
	        console,
	        [](wchar_t ch)
	        {
		        return ch != L'\n' && (ch < 0x20 || (ch >= 0x7F && ch <= 0x9F) || ch == 0x2028 || ch == 0x2029);
	        }),
	    "A control character in rule text reaches the inbound console.");
	Check(
	    console.find(L"Rule Name: evil public" + escapedLowercaseName + L", RuleId: {e2}" + escaped + L", Enabled\n") !=
	        std::wstring::npos,
	    "The matched Public rule's name and rule ID are not escaped on one console line.");
	Check(
	    console.find(L"           Description: Description" + escaped + L'\n') != std::wstring::npos &&
	        console.find(L"           Application: C:\\evil\\app.exe" + escaped + L'\n') != std::wstring::npos,
	    "The description and application are not escaped on the inbound console.");

	const auto groups = JsonObject::Parse(outputs[3]).GetNamedObject(L"inboundRuleAnalysis").GetNamedArray(L"groups");
	const auto equivalent = groups.GetAt(3).GetObject();
	Check(
	    equivalent.GetNamedString(L"classification") == L"equivalent_to_public" &&
	        equivalent.GetNamedNumber(L"ruleCount") == 1,
	    "The hostile Domain rule is not equivalent to the hostile Public rule.");
	const auto rule = [&]()
	{
		for (const auto& list : equivalent.GetNamedArray(L"ruleLists"))
		{
			const auto listed = list.GetObject().GetNamedArray(L"rules");
			if (listed.Size() > 0)
			{
				return listed.GetAt(0).GetObject();
			}
		}
		throw std::runtime_error("The Equivalent to Public JSON lists no rule.");
	}();
	const auto contents = rule.GetNamedObject(L"contents");
	const auto match = rule.GetNamedArray(L"matchedPublicRules").GetAt(0).GetObject();
	Check(
	    rule.GetNamedString(L"ruleId") == L"{e1}" + hostile && rule.GetNamedString(L"name") == L"Evil" + hostile &&
	        contents.GetNamedString(L"description") == L"Description" + hostile &&
	        contents.GetNamedString(L"application") == L"C:\\evil\\app.exe" + hostile &&
	        match.GetNamedString(L"ruleId") == L"{e2}" + hostile &&
	        match.GetNamedString(L"name") == L"Evil Public" + hostile,
	    "The inbound JSON does not hold the original rule text.");
	Check(
	    outputs[3].find(escaped) == std::wstring::npos,
	    "The inbound JSON holds the console escape instead of the JSON escape.");
	// helper: WriteInboundOutputs rewrites run.verbose and writes the store a second time
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"inbound-rule-text-escaped", CaptureClass::Helper);
}

//
// GetFakeStringResourceLoader
//
// Returns:
//   A StringResourceLoader over one synthetic module, C:\Fake\res.dll, so string resource references resolve
//   without loading a DLL. A path containing "%FAIL%" fails to expand and "%DIR%" expands to "C:\Fake"; any other
//   module fails to load; an ID the module has no string for is not found.
//
static const StringResourceLoader&
GetFakeStringResourceLoader()
{
	static int module{};
	static const std::map<UINT, std::wstring> strings{
	    {100, L"Mixed\r\nCase Name"},
	    {121, L"Mixed\r\nCase Description"}};
	static const StringResourceLoader loader{
	    .expandPath = [](const std::wstring& path, std::wstring& expanded) -> HRESULT
	    {
		    if (path.find(L"%FAIL%") != std::wstring::npos)
		    {
			    return HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND);
		    }
		    expanded = path;
		    if (const auto dir = expanded.find(L"%DIR%"); dir != std::wstring::npos)
		    {
			    expanded.replace(dir, 5, L"C:\\Fake");
		    }
		    return S_OK;
	    },
	    .loadModuleAsDataFile = [](const std::wstring& expanded, StringResourceModule& loaded) -> HRESULT
	    {
		    if (expanded != L"C:\\Fake\\res.dll")
		    {
			    return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
		    }
		    loaded = StringResourceModule{&module, [](void*) noexcept {}};
		    return S_OK;
	    },
	    .loadString = [](HMODULE, UINT id, std::wstring& text) -> HRESULT
	    {
		    const auto found = strings.find(id);
		    if (found == strings.end())
		    {
			    return HRESULT_FROM_WIN32(ERROR_RESOURCE_NAME_NOT_FOUND);
		    }
		    text = found->second;
		    return S_OK;
	    }};
	return loader;
}

// a rule text failure's expected diagnostic
struct ExpectedRuleTextDiagnostic
{
	PCWSTR code{};
	PCWSTR operation{};
	// nullptr when the diagnostic has no error
	PCWSTR hex{};
};

// a rule's expected JSON rule text; a nullptr text is JSON null
struct ExpectedRuleTextJson
{
	PCWSTR ruleId{};
	PCWSTR name{};
	PCWSTR resolvedName{};
	PCWSTR description{};
	PCWSTR resolvedDescription{};
	std::optional<ExpectedRuleTextDiagnostic> nameFailure;
	std::optional<ExpectedRuleTextDiagnostic> descriptionFailure;
};

//
// RuleTextDiagnosticIs
//
// Returns:
//   true when the diagnostic is the warning expected for the property.
//
static bool
RuleTextDiagnosticIs(
    const winrt::Windows::Data::Json::JsonObject& diagnostic, PCWSTR property, const ExpectedRuleTextDiagnostic& expected)
{
	const bool errorIs = expected.hex == nullptr
	                         ? !diagnostic.HasKey(L"error")
	                         : diagnostic.HasKey(L"error") &&
	                               diagnostic.GetNamedObject(L"error").GetNamedString(L"domain") == L"hresult" &&
	                               diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == expected.hex &&
	                               std::format(
	                                   L"0x{:08X}",
	                                   static_cast<uint32_t>(
	                                       diagnostic.GetNamedObject(L"error").GetNamedNumber(L"code"))) == expected.hex;
	return diagnostic.GetNamedString(L"severity") == L"warning" &&
	       diagnostic.GetNamedString(L"code") == expected.code &&
	       diagnostic.GetNamedString(L"operation") == expected.operation &&
	       !diagnostic.GetNamedString(L"message").empty() &&
	       diagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == property && errorIs;
}

//
// RuleTextJsonIs
//
// Returns:
//   true when the rule's JSON entry has the expected raw name and description, resolved text, and failures.
//
static bool
RuleTextJsonIs(const winrt::Windows::Data::Json::JsonObject& entry, const ExpectedRuleTextJson& expected)
{
	using namespace winrt::Windows::Data::Json;
	const auto textIs = [&entry](PCWSTR key, PCWSTR value)
	{
		if (!entry.HasKey(key))
		{
			return false;
		}
		const auto member = entry.GetNamedValue(key);
		return value == nullptr ? member.ValueType() == JsonValueType::Null
		                        : member.ValueType() == JsonValueType::String && member.GetString() == value;
	};
	const auto resolutionIs = [&entry](PCWSTR key, PCWSTR property, const std::optional<ExpectedRuleTextDiagnostic>& failure)
	{
		if (!failure.has_value())
		{
			return !entry.HasKey(key);
		}
		if (!entry.HasKey(key))
		{
			return false;
		}
		const auto resolution = entry.GetNamedObject(key);
		return resolution.Size() == 2 && resolution.GetNamedString(L"status") == L"failed" &&
		       RuleTextDiagnosticIs(resolution.GetNamedObject(L"diagnostic"), property, *failure);
	};
	return textIs(L"ruleId", expected.ruleId) && textIs(L"name", expected.name) &&
	       textIs(L"resolvedName", expected.resolvedName) && textIs(L"description", expected.description) &&
	       textIs(L"resolvedDescription", expected.resolvedDescription) &&
	       resolutionIs(L"nameResolution", L"name", expected.nameFailure) &&
	       resolutionIs(L"descriptionResolution", L"description", expected.descriptionFailure);
}

//
// TestRuleTextResolutionJson
//
// Checks the resolved rule names and descriptions in the JSON report, with a fake string resource loader: every
// rule entry (rule status, findings, duplicate sets, cleanup records, inbound rules and matched Public rules) has
// the raw name and description, the resolved text, and a diagnostic for each failure, each from its own rule
// even after the rules are reordered; the inbound contents' description is unchanged; and the store's
// ruleTextResolutionFailures lists every failure without -verbose, agreeing with the console.
//
static void
TestRuleTextResolutionJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const RuleTextResolver resolver = [](PCWSTR raw)
	{
		return GetResolvedRuleText(raw, GetFakeStringResourceLoader());
	};
	InboundFixtureRules fixture;
	fixture.Add(L"{rt-dom}", L"@%DIR%\\res.dll,-100", FW_PROFILE_TYPE_DOMAIN, InboundFixtureTarget::Application, 7200)
	    .wszDescription = fixture.Text(L"@%DIR%\\missing.dll,-5");
	fixture.Add(L"{rt-pub}", L"@%DIR%\\res.dll,999", FW_PROFILE_TYPE_PUBLIC, InboundFixtureTarget::Application, 7200)
	    .wszDescription = fixture.Text(L"@%DIR%\\res.dll,-121");
	fixture.Add(L"{rt-plain}", L"Plain", FW_PROFILE_TYPE_DOMAIN, InboundFixtureTarget::Application, 7300);
	fixture.Add(L"{rt-bad}", L"@bad", FW_PROFILE_TYPE_PRIVATE, InboundFixtureTarget::Application, 7400)
	    .wszDescription = fixture.Text(L"@%FAIL%\\x.dll,1");
	std::vector<NormalizedFirewallRule> rules;
	for (const auto& fwRule : fixture.fwRules)
	{
		rules.emplace_back(&fwRule, FW_BINARY_VERSION_33, resolver);
	}
	FirewallPolicyObjects store;
	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;

	const ExpectedRuleTextDiagnostic dllLoadFailed{
	    L"string_resource_dll_load_failed",
	    L"LoadLibraryExW",
	    L"0x8007007E"};
	const ExpectedRuleTextDiagnostic notFound{L"string_resource_not_found", L"LoadStringW", L"0x80070716"};
	const ExpectedRuleTextDiagnostic invalidReference{
	    L"string_resource_invalid_reference", L"parse_string_resource_reference", nullptr};
	const ExpectedRuleTextDiagnostic pathExpansionFailed{
	    L"string_resource_path_expansion_failed",
	    L"ExpandEnvironmentStringsW",
	    L"0x800700CB"};
	const std::map<std::wstring, ExpectedRuleTextJson> expected{
	    {L"{rt-dom}",
	     {.ruleId = L"{rt-dom}",
	      .name = L"@%DIR%\\res.dll,-100",
	      .resolvedName = L"Mixed\r\nCase Name",
	      .description = L"@%DIR%\\missing.dll,-5",
	      .descriptionFailure = dllLoadFailed}},
	    {L"{rt-pub}",
	     {.ruleId = L"{rt-pub}",
	      .name = L"@%DIR%\\res.dll,999",
	      .description = L"@%DIR%\\res.dll,-121",
	      .resolvedDescription = L"Mixed\r\nCase Description",
	      .nameFailure = notFound}},
	    {L"{rt-plain}", {.ruleId = L"{rt-plain}", .name = L"Plain", .resolvedName = L"Plain"}},
	    {L"{rt-bad}",
	     {.ruleId = L"{rt-bad}",
	      .name = L"@bad",
	      .description = L"@%FAIL%\\x.dll,1",
	      .nameFailure = invalidReference,
	      .descriptionFailure = pathExpansionFailed}}};
	// every entry in the array is its own rule's text
	const auto entriesAre = [&expected](const JsonArray& entries, size_t count)
	{
		if (entries.Size() != count)
		{
			return false;
		}
		for (const auto& entry : entries)
		{
			const auto object = entry.GetObject();
			const auto found = expected.find(std::wstring{object.GetNamedString(L"ruleId")});
			if (found == expected.end() || !RuleTextJsonIs(object, found->second))
			{
				return false;
			}
		}
		return true;
	};
	const auto& dom = rules[0];
	const auto& pub = rules[1];
	const auto& plain = rules[2];
	const auto& bad = rules[3];

	// findings and records copy their rule's text; the rules are then reordered, as the duplicate analysis does
	ApplicationAnalysis applications;
	applications.applicationRuleCount = 1;
	applications.missingApplicationRules.push_back(
	    {.ruleId = L"{rt-dom}",
	     .name = L"@%DIR%\\res.dll,-100",
	     .application = g_inboundFixtureApplication,
	     .reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	     .ruleText = dom.rule_text});
	PackageAnalysis packages;
	packages.packageFamilyNameRuleCount = 1;
	packages.missingPackageRules.push_back(
	    {.ruleId = L"{rt-pub}",
	     .name = L"@%DIR%\\res.dll,999",
	     .reference = PackageReference::PackageFamilyName,
	     .package = L"Missing.App_x",
	     .ruleText = pub.rule_text});
	UserOwnerAnalysis owners;
	owners.localProfileCheck = LocalProfileCheck::Completed;
	owners.localUserOwnerRuleCount = 2;
	owners.unresolvedSidRules.push_back(
	    {.ruleId = L"{rt-bad}",
	     .name = L"@bad",
	     .localUserOwnerSid = L"not-a-sid",
	     .reason = UserOwnerResolveFailure::InvalidSidString,
	     .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID),
	     .ruleText = bad.rule_text});
	owners.missingLocalProfileRules.push_back(
	    {.ruleId = L"{rt-plain}",
	     .name = L"Plain",
	     .localUserOwnerSid = L"S-1-5-21-1-2-3-1002",
	     .domain = L"CONTOSO",
	     .user = L"alice",
	     .ruleText = plain.rule_text});
	auto domRecord = GetRuleDeletionRecord(dom);
	domRecord.outcome = DeletionOutcome::Succeeded;
	StoreCleanup cleanup;
	cleanup.actions.push_back(
	    {.reason = CleanupReason::MissingApplication,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {domRecord}});
	cleanup.actions.push_back(
	    {.reason = CleanupReason::Duplicate,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {GetRuleDeletionRecord(pub), GetRuleDeletionRecord(bad)},
	     .keptRuleIndex = 1});
	const auto failures = GetRuleTextResolutionFailures(rules);

	std::ranges::reverse(rules);
	RuleStatusCategories categories;
	for (const auto& rule : rules)
	{
		categories.partiallyIgnored.rules.push_back(&rule);
	}
	DuplicateAnalysis duplicates;
	duplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = rules.begin(), .duplicate_rule_end = rules.end(), .nameCount = 4});
	duplicates.duplicateRuleCount = 4;

	InitializeProfileJsonReport(outputPath, {L"-analyze-rules", L"-verbose"});
	WriteFirewallRuleStatusJson(store, 0, categories, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteApplicationAnalysisJson(store, applications, JsonCommand::AnalyzeRules);
	WritePackageAnalysisJson(store, packages, JsonCommand::AnalyzeRules);
	WriteUserOwnerAnalysisJson(store, owners, JsonCommand::AnalyzeRules);
	WriteDuplicateAnalysisJson(store, duplicates, JsonCommand::AnalyzeRules);
	WriteCleanupJson(store, cleanup, JsonCommand::AnalyzeRules, S_OK);
	WriteRuleTextResolutionFailuresJson(store, failures, JsonCommand::AnalyzeRules);
	const auto record = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL);

	Check(
	    entriesAre(
	        record.GetNamedObject(L"ruleDetails")
	            .GetNamedArray(L"categories")
	            .GetAt(0)
	            .GetObject()
	            .GetNamedArray(L"rules"),
	        4),
	    "A rule-status entry does not have its rule's raw and resolved name and description and failures.");
	Check(
	    entriesAre(
	        record.GetNamedObject(L"applicationAnalysis").GetNamedArray(L"missingApplicationRules"),
	        1) &&
	        entriesAre(record.GetNamedObject(L"packageAnalysis").GetNamedArray(L"missingPackageFamilyNameRules"), 1) &&
	        entriesAre(record.GetNamedObject(L"userOwnerAnalysis").GetNamedArray(L"unresolvedSidRules"), 1) &&
	        entriesAre(record.GetNamedObject(L"userOwnerAnalysis").GetNamedArray(L"missingLocalProfileRules"), 1),
	    "An application, package, or SID-owner finding does not have its rule's text after the rules were reordered.");
	Check(
	    entriesAre(
	        record.GetNamedObject(L"duplicateAnalysis")
	            .GetNamedArray(L"duplicateSets")
	            .GetAt(0)
	            .GetObject()
	            .GetNamedArray(L"rules"),
	        4),
	    "A duplicate set entry does not have its rule's text.");
	const auto actions = record.GetNamedObject(L"cleanup").GetNamedArray(L"actions");
	const auto duplicateAction = actions.GetAt(1).GetObject();
	Check(
	    RuleTextJsonIs(actions.GetAt(0).GetObject(), expected.at(L"{rt-dom}")) &&
	        entriesAre(duplicateAction.GetNamedArray(L"rules"), 2) &&
	        duplicateAction.GetNamedArray(L"rules").GetAt(0).GetObject().GetNamedString(L"ruleId") == L"{rt-pub}" &&
	        RuleTextJsonIs(duplicateAction.GetNamedObject(L"keptRule"), expected.at(L"{rt-bad}")),
	    "A cleanup action, its deletion records, or its kept rule does not have its own rule's text after the rules "
	    "were reordered.");
	Check(
	    record.GetNamedArray(L"ruleTextResolutionFailures").Size() == 4,
	    "The store does not list the four failed texts.");
	for (const auto* section :
	     {L"applicationAnalysis", L"packageAnalysis", L"userOwnerAnalysis", L"duplicateAnalysis", L"cleanup"})
	{
		const auto sectionJson = record.GetNamedObject(section);
		Check(
		    sectionJson.GetNamedString(L"status") == L"partial" && !sectionJson.HasKey(L"diagnostics"),
		    "A section that writes an entry whose rule text failed is not partial without a diagnostic.");
	}
	Check(record.GetNamedString(L"status") == L"partial", "A store with failed rule texts is not partial.");
	const auto storeText = PrettifyJson(record);
	const auto cleanupAt = storeText.find(L"\n  \"cleanup\":");
	const auto failuresAt = storeText.find(L"\n  \"ruleTextResolutionFailures\":");
	const auto ruleCountAt = storeText.find(L"\n  \"ruleCount\":");
	Check(
	    cleanupAt != std::wstring::npos && failuresAt != std::wstring::npos && cleanupAt < failuresAt &&
	        (ruleCountAt == std::wstring::npos || failuresAt < ruleCountAt),
	    "ruleTextResolutionFailures is not after cleanup and before ruleCount in the store record.");
	// helper: writes a cleanup section into an analyze_rules store
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"rule-text-resolution-verbose", CaptureClass::Helper);

	// without -verbose, the failures are listed, in the console's order, with the same text
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteRuleTextResolutionFailuresJson(store, failures, JsonCommand::AnalyzeRules);
	const auto summaryFailures = JsonReport::Active()
	                                 .FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL)
	                                 .GetNamedArray(L"ruleTextResolutionFailures");
	const std::tuple<PCWSTR, PCWSTR, PCWSTR, ExpectedRuleTextDiagnostic> expectedFailures[]{
	    {L"{rt-bad}", L"name", L"@bad", invalidReference},
	    {L"{rt-bad}", L"description", L"@%FAIL%\\x.dll,1", pathExpansionFailed},
	    {L"{rt-dom}", L"description", L"@%DIR%\\missing.dll,-5", dllLoadFailed},
	    {L"{rt-pub}", L"name", L"@%DIR%\\res.dll,999", notFound}};
	Check(summaryFailures.Size() == ARRAYSIZE(expectedFailures), "Without -verbose, not every failure is listed.");
	const auto console = PrintRuleTextResolutionFailures(failures);
	size_t consoleNext = 0;
	for (uint32_t index = 0; index < ARRAYSIZE(expectedFailures); ++index)
	{
		const auto& [ruleId, field, raw, diagnostic] = expectedFailures[index];
		const auto entry = summaryFailures.GetAt(index).GetObject();
		Check(
		    entry.Size() == 4 && entry.GetNamedString(L"ruleId") == ruleId && entry.GetNamedString(L"field") == field &&
		        entry.GetNamedString(L"raw") == raw &&
		        RuleTextDiagnosticIs(entry.GetNamedObject(L"diagnostic"), field, diagnostic),
		    "A ruleTextResolutionFailures entry is not the expected failure, in order.");
		// the console line for the same failure, with the same raw text and code
		const auto line = std::format(
		    L"   - RuleId: {}  {}: {} (string resource resolution failed: {})",
		    ruleId,
		    std::wstring_view{field} == L"name" ? L"Name" : L"Description",
		    raw,
		    diagnostic.code);
		const auto position = console.find(line, consoleNext);
		Check(position != std::wstring::npos, "The console failure list does not agree with the JSON.");
		consoleNext = position + line.size();
	}
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"rule-text-resolution-failures-summary", CaptureClass::Conformance);

	// a healthy store lists none; a rule with no ID lists a null ID
	FW_RULE noIdFwRule{};
	wchar_t noIdName[] = L"@bad";
	noIdFwRule.wszName = noIdName;
	std::vector<NormalizedFirewallRule> noIdRules;
	noIdRules.emplace_back(&noIdFwRule, FW_BINARY_VERSION_33, resolver);
	std::vector<NormalizedFirewallRule> healthyRules;
	healthyRules.emplace_back(&fixture.fwRules[2], FW_BINARY_VERSION_33, resolver);
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteRuleTextResolutionFailuresJson(store, GetRuleTextResolutionFailures(healthyRules), JsonCommand::AnalyzeRules);
	const auto healthyRecord = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL);
	Check(
	    healthyRecord.HasKey(L"ruleTextResolutionFailures") &&
	        healthyRecord.GetNamedArray(L"ruleTextResolutionFailures").Size() == 0,
	    "A store whose texts all resolved does not have an empty ruleTextResolutionFailures.");
	WriteRuleTextResolutionFailuresJson(store, GetRuleTextResolutionFailures(noIdRules), JsonCommand::AnalyzeRules);
	const auto noIdFailures = JsonReport::Active()
	                              .FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL)
	                              .GetNamedArray(L"ruleTextResolutionFailures");
	Check(
	    noIdFailures.Size() == 1 &&
	        noIdFailures.GetAt(0).GetObject().GetNamedValue(L"ruleId").ValueType() == JsonValueType::Null &&
	        noIdFailures.GetAt(0).GetObject().GetNamedString(L"raw") == L"@bad",
	    "A failure on a rule with no ID does not have a null ruleId.");
	// helper: writes ruleTextResolutionFailures twice for one store
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"rule-text-resolution-healthy-then-no-id", CaptureClass::Helper);

	// inbound: the rule and its matched Public rule have their text; the contents' description is unchanged
	InitializeProfileJsonReport(outputPath, {L"-analyze-inbound-rules", L"-verbose"});
	const auto outputs = WriteInboundOutputs(rules, store);
	const auto equivalent = JsonObject::Parse(outputs[3])
	                            .GetNamedObject(L"inboundRuleAnalysis")
	                            .GetNamedArray(L"groups")
	                            .GetAt(3)
	                            .GetObject();
	Check(equivalent.GetNamedNumber(L"ruleCount") == 1, "The Domain rule is not equivalent to the Public rule.");
	const auto inboundRule =
	    equivalent.GetNamedArray(L"ruleLists").GetAt(0).GetObject().GetNamedArray(L"rules").GetAt(0).GetObject();
	const auto match = inboundRule.GetNamedArray(L"matchedPublicRules").GetAt(0).GetObject();
	Check(
	    RuleTextJsonIs(inboundRule, expected.at(L"{rt-dom}")) && RuleTextJsonIs(match, expected.at(L"{rt-pub}")),
	    "The inbound rule or its matched Public rule does not have its raw and resolved text and failures.");
	Check(
	    inboundRule.GetNamedObject(L"contents").GetNamedString(L"description") == L"@%DIR%\\missing.dll,-5",
	    "The inbound contents' description is not the rule's description, without the marker.");
	Check(
	    AppearsInOrder(
	        outputs[1],
	        {L" : Rule Name: mixed\\r\\ncase name\n",
	         L"           Description: @%DIR%\\missing.dll,-5 (string resource resolution failed: "
	         L"string_resource_dll_load_failed)\n",
	         L"             - Rule Name: @%dir%\\res.dll,999 (string resource resolution failed: "
	         L"string_resource_not_found), RuleId: {rt-pub}, Enabled\n"}),
	    "The inbound console does not show the same resolved and failed text as the JSON.");
	// helper: WriteInboundOutputs rewrites run.verbose and writes the store a second time
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"rule-text-resolution-inbound", CaptureClass::Helper);
}

//
// IsProfileJsonReportClosed
//
// Returns:
//   true when no output file is open and no report objects are held.
//
static bool
IsProfileJsonReportClosed() noexcept
{
	return !ProfileJsonReportEnabled() && !JsonReport::Active().Document();
}

//
// TestFailedInitializeLeavesNoReportOpen
//
// Checks that InitializeProfileJsonReport, when it cannot open the output or fails after opening it, throws and
// leaves no report open, and that a later report on a valid path is written.
//
static void
TestFailedInitializeLeavesNoReportOpen(PCWSTR outputPath)
{
	const auto initializeThrows = [](PCWSTR path)
	{
		try
		{
			InitializeProfileJsonReport(path, {L"-analyze-rules"});
		}
		catch (const wil::ResultException&)
		{
			return true;
		}
		return false;
	};

	// the output file is a file, not a folder, so a path under it can never be opened
	Check(
	    initializeThrows((std::wstring{outputPath} + L"\\report.json").c_str()),
	    "An output path that cannot be opened did not throw.");
	Check(IsProfileJsonReportClosed(), "An output path that cannot be opened left a report open.");

	g_failCreateGuid = true;
	const auto failedGuid = initializeThrows(outputPath);
	g_failCreateGuid = false;
	Check(failedGuid, "A failure after the output was opened did not throw.");
	Check(IsProfileJsonReportClosed(), "A failure after the output was opened left a report open.");

	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"failed-initialize-then-valid-report", CaptureClass::Conformance);
	Check(IsProfileJsonReportClosed(), "A finished report was left open.");
	std::ifstream file(outputPath, std::ios::binary);
	const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	Check(
	    winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(text)).GetNamedString(L"tool") == L"FwDiagnose",
	    "The report after a failed initialization was not written.");
}

//
// TestFailedFinishClosesReport
//
// Checks that FinishProfileJsonReport, when the output cannot be flushed (the NUL device does not support it),
// throws and still closes the report.
//
static void
TestFailedFinishClosesReport()
{
	InitializeProfileJsonReport(L"NUL", {L"-analyze-rules"});
	bool threw = false;
	try
	{
		FinishProfileJsonReport(0, ReportRunOutcome::RanToEnd);
	}
	catch (const wil::ResultException&)
	{
		threw = true;
	}
	Check(threw, "A report that could not be flushed did not throw.");
	Check(IsProfileJsonReportClosed(), "A report that could not be written was left open.");
}

static AppPackageRecord
MakeAppPackageJsonTestRecord(PCWSTR familyName, PCWSTR fullName)
{
	AppPackageRecord record;
	record.name = L"TestPackage";
	record.familyName = familyName;
	record.fullName = fullName;
	record.architecture = L"x64";
	record.publisher = L"Contoso";
	record.publisherId = L"8wekyb3d8bbwe";
	record.fullNameSid = L"S-1-15-2-1";
	record.familyNameSid = L"S-1-15-2-2";
	record.version = {1, 2, 3, 4};
	return record;
}

static void
TestAppPackageInventoryJsonStatuses(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;

	auto valid = MakeAppPackageJsonTestRecord(
	    L"Contoso.App_8wekyb3d8bbwe",
	    L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe");
	auto fullSidFailure = valid;
	fullSidFailure.fullNameSid.reset();
	fullSidFailure.fullNameSidError = E_INVALIDARG;
	auto familySidFailure = valid;
	familySidFailure.familyNameSid.reset();
	familySidFailure.familyNameSidError = E_INVALIDARG;
	auto nullAndEmptySid = valid;
	nullAndEmptySid.fullNameSid.reset();
	nullAndEmptySid.fullNameSidError = E_ACCESSDENIED;
	nullAndEmptySid.familyNameSid = L"";
	nullAndEmptySid.familyNameSidError = S_OK;

	struct Scenario
	{
		AppPackageInventoryResult inventory;
		PCWSTR expectedInventoryStatus;
		PCWSTR expectedResultStatus;
		HRESULT expectedEnumerationError{S_OK};
		PCWSTR expectedEnumerationOperation{};
	};
	const std::array scenarios{
	    Scenario{
	        GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK),
	        L"completed",
	        L"completed"},
	    Scenario{
	        GetAppPackageInventoryResult(
	            {},
	            AppPackageEnumerationStatus::Failed,
	            E_ACCESSDENIED,
	            L"IPackageManager::FindPackages"),
	        L"failed",
	        L"failed",
	        E_ACCESSDENIED,
	        L"IPackageManager::FindPackages"},
	    Scenario{
	        GetAppPackageInventoryResult({valid}, AppPackageEnumerationStatus::Failed, E_ABORT),
	        L"partial",
	        L"partial",
	        E_ABORT,
	        L"load_app_packages"},
	    Scenario{
	        GetAppPackageInventoryResult({fullSidFailure}, AppPackageEnumerationStatus::Completed, S_OK),
	        L"completed",
	        L"completed"},
	    Scenario{
	        GetAppPackageInventoryResult({familySidFailure}, AppPackageEnumerationStatus::Completed, S_OK),
	        L"partial",
	        L"partial"},
	    Scenario{
	        GetAppPackageInventoryResult({nullAndEmptySid}, AppPackageEnumerationStatus::Completed, S_OK),
	        L"partial",
	        L"partial"},
	    Scenario{
	        GetAppPackageInventoryResult(
	            {MakeAppPackageJsonTestRecord(L"Zulu.App_8wekyb3d8bbwe", L"Zulu.App_1.0.0.0_x64__8wekyb3d8bbwe"),
	             MakeAppPackageJsonTestRecord(L"alpha.App_8wekyb3d8bbwe", L"alpha.App_1.0.0.0_x64__8wekyb3d8bbwe")},
	            AppPackageEnumerationStatus::Completed,
	            S_OK),
	        L"completed",
	        L"completed"}};
	constexpr std::array<PCWSTR, std::tuple_size_v<decltype(scenarios)>> scenarioIds{
	    L"list-app-packages-verbose-completed-empty",
	    L"list-app-packages-verbose-failed",
	    L"list-app-packages-verbose-partial-enumeration",
	    L"list-app-packages-verbose-full-sid-failure",
	    L"list-app-packages-verbose-family-sid-failure",
	    L"list-app-packages-verbose-null-and-empty-sid",
	    L"list-app-packages-verbose-two-packages"};
	size_t scenarioIndex = 0;

	for (const auto& scenario : scenarios)
	{
		InitializeProfileJsonReport(outputPath, {L"-list-app-packages", L"-verbose"});
		WriteAppPackageInventoryJson(scenario.inventory, JsonCommand::ListAppPackages);
		const auto exitCode =
		    scenario.expectedInventoryStatus == std::wstring_view{L"failed"} ? E_ACCESSDENIED : S_OK;
		FinishTestReport(exitCode, ReportRunOutcome::RanToEnd, scenarioIds[scenarioIndex++], CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto run = report.GetNamedObject(L"run");
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto inventory = result.GetNamedObject(L"data").GetNamedObject(L"inventory");
		const auto expectedRunStatus = scenario.expectedResultStatus == std::wstring_view{L"completed"} ? L"completed"
		                               : scenario.expectedResultStatus == std::wstring_view{L"failed"} ? L"failed"
		                                                                                                : L"partial";
		Check(
		    run.GetNamedString(L"status") == expectedRunStatus &&
		        run.HasKey(L"finishedAt") && run.GetNamedNumber(L"exitCode") == exitCode &&
		        run.GetNamedArray(L"requestedCommands").Size() == 1 &&
		        run.GetNamedArray(L"requestedCommands").GetAt(0).GetString() == L"list_app_packages" &&
		        result.GetNamedString(L"command") == L"list_app_packages" &&
		        result.GetNamedString(L"status") == scenario.expectedResultStatus &&
		        inventory.GetNamedString(L"status") == scenario.expectedInventoryStatus &&
		        inventory.GetNamedNumber(L"packageCount") == scenario.inventory.packages.size() &&
		        inventory.GetNamedArray(L"packages").Size() == scenario.inventory.packages.size() &&
		        inventory.GetNamedArray(L"diagnostics").Size() == scenario.inventory.diagnostics.size(),
		    "package inventory result, final status, or command identity is incorrect");
		if (FAILED(scenario.expectedEnumerationError))
		{
			const auto diagnostics = inventory.GetNamedArray(L"diagnostics");
			Check(diagnostics.Size() > 0, "an enumeration failure has no JSON diagnostic");
			const auto diagnostic = diagnostics.GetAt(diagnostics.Size() - 1).GetObject();
			const auto subject = diagnostic.GetNamedObject(L"subject");
			const auto error = diagnostic.GetNamedObject(L"error");
			Check(
			    diagnostic.GetNamedString(L"code") == L"app_package_enumeration_failed" &&
			        diagnostic.GetNamedString(L"operation") == scenario.expectedEnumerationOperation &&
			        diagnostic.GetNamedString(L"severity") == L"error" && subject.Size() == 1 &&
			        subject.GetNamedString(L"property") == L"installedPackages" &&
			        error.GetNamedString(L"domain") == L"hresult" &&
			        error.GetNamedNumber(L"code") == static_cast<uint32_t>(scenario.expectedEnumerationError) &&
			        error.GetNamedString(L"hex") ==
			            std::format(L"0x{:08X}", static_cast<uint32_t>(scenario.expectedEnumerationError)),
			    "the enumeration-failure JSON diagnostic has the wrong code, operation, subject, severity, or error");
		}
		if (scenario.inventory.packages.size() == 2)
		{
			const auto packages = inventory.GetNamedArray(L"packages");
			Check(
			    packages.GetAt(0).GetObject().GetNamedString(L"familyName") == L"alpha.App_8wekyb3d8bbwe" &&
			        packages.GetAt(1).GetObject().GetNamedString(L"familyName") == L"Zulu.App_8wekyb3d8bbwe",
			    "JSON inventory uses deterministic package display order without changing collection data");
		}
	}

	InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
	WriteAppPackageInventoryJson(scenarios[4].inventory, JsonCommand::ListAppPackages);
	FinishTestReport(S_OK, ReportRunOutcome::StoppedEarly, L"list-app-packages-stopped-early", CaptureClass::Conformance);
	const auto stopped = ReadJsonReport(outputPath);
	Check(
	    stopped.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
	        stopped.GetNamedObject(L"run").GetNamedString(L"finishedAt").size() > 0 &&
	        stopped.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"partial",
	    "a package-report command stopped early after collecting an inventory finalizes a partial run and result");

	InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
	WriteAppPackageInventoryJson(scenarios[3].inventory, JsonCommand::ListAppPackages);
	const auto serializedFullFailure = FirstReportResult().GetNamedObject(L"data").GetNamedObject(L"inventory");
	const auto fullPackage = serializedFullFailure.GetNamedArray(L"packages").GetAt(0).GetObject();
	const auto fullDiagnostic = serializedFullFailure.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    fullPackage.GetNamedValue(L"fullNameSid").ValueType() == JsonValueType::Null &&
	        fullPackage.GetNamedString(L"familyNameSid") == L"S-1-15-2-2" &&
	        fullDiagnostic.GetNamedString(L"code") == L"app_container_sid_not_derived" &&
	        fullDiagnostic.GetNamedString(L"operation") == L"DeriveAppContainerSidFromAppContainerName" &&
	        fullDiagnostic.GetNamedString(L"severity") == L"info" &&
	        fullDiagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == L"installedPackages" &&
	        fullDiagnostic.GetNamedObject(L"subject").GetNamedString(L"packageFullName") == valid.fullName,
	    "full-name SID failure serializes as null with its existing informational diagnostic");
	FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, L"list-app-packages-full-sid-failure", CaptureClass::Conformance);

	InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
	WriteAppPackageInventoryJson(scenarios[4].inventory, JsonCommand::ListAppPackages);
	const auto serializedFamilyFailure = FirstReportResult().GetNamedObject(L"data").GetNamedObject(L"inventory");
	const auto familyPackage = serializedFamilyFailure.GetNamedArray(L"packages").GetAt(0).GetObject();
	const auto familyDiagnostic = serializedFamilyFailure.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    familyPackage.GetNamedValue(L"familyNameSid").ValueType() == JsonValueType::Null &&
	        familyPackage.GetNamedString(L"fullNameSid") == L"S-1-15-2-1" &&
	        familyDiagnostic.GetNamedString(L"code") == L"app_container_sid_not_derived" &&
	        familyDiagnostic.GetNamedString(L"operation") == L"DeriveAppContainerSidFromAppContainerName" &&
	        familyDiagnostic.GetNamedString(L"severity") == L"error" &&
	        familyDiagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == L"installedPackages" &&
	        familyDiagnostic.GetNamedObject(L"subject").GetNamedString(L"packageFamilyName") == valid.familyName,
	    "family-name SID failure serializes as null with its existing error diagnostic");
	FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, L"list-app-packages-family-sid-failure", CaptureClass::Conformance);

	InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
	WriteAppPackageInventoryJson(scenarios[5].inventory, JsonCommand::ListAppPackages);
	const auto serializedNullAndEmpty = FirstReportResult().GetNamedObject(L"data").GetNamedObject(L"inventory");
	const auto nullAndEmptyPackage = serializedNullAndEmpty.GetNamedArray(L"packages").GetAt(0).GetObject();
	Check(
	    nullAndEmptyPackage.GetNamedValue(L"fullNameSid").ValueType() == JsonValueType::Null &&
	        nullAndEmptyPackage.GetNamedValue(L"familyNameSid").ValueType() == JsonValueType::Null &&
	        serializedNullAndEmpty.GetNamedArray(L"diagnostics").Size() == 2,
	    "failed and empty SID values serialize as JSON null, never as an empty string");
	FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, L"list-app-packages-null-and-empty-sid", CaptureClass::Conformance);

	// a family-name SID that was derived but could not be converted to a string names ConvertSidToStringSidW
	auto convertFailure = valid;
	convertFailure.familyNameSid.reset();
	convertFailure.familyNameSidError = E_OUTOFMEMORY;
	convertFailure.familyNameSidFailedStep = AppContainerSidStep::ConvertSidToString;
	InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
	WriteAppPackageInventoryJson(
	    GetAppPackageInventoryResult({convertFailure}, AppPackageEnumerationStatus::Completed, S_OK),
	    JsonCommand::ListAppPackages);
	const auto serializedConvertFailure = FirstReportResult().GetNamedObject(L"data").GetNamedObject(L"inventory");
	const auto convertDiagnostics = serializedConvertFailure.GetNamedArray(L"diagnostics");
	Check(
	    convertDiagnostics.Size() == 1 && serializedConvertFailure.GetNamedString(L"status") == L"partial",
	    "A family-name SID conversion failure does not leave the inventory partial with one diagnostic.");
	const auto convertDiagnostic = convertDiagnostics.GetAt(0).GetObject();
	Check(
	    convertDiagnostic.GetNamedString(L"code") == L"app_container_sid_not_derived" &&
	        convertDiagnostic.GetNamedString(L"operation") == L"ConvertSidToStringSidW" &&
	        convertDiagnostic.GetNamedString(L"severity") == L"error" &&
	        convertDiagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x8007000E",
	    "A family-name SID conversion failure does not name ConvertSidToStringSidW.");
	FinishTestReport(
	    S_OK,
	    ReportRunOutcome::RanToEnd,
	    L"list-app-packages-family-sid-conversion-failure",
	    CaptureClass::Conformance);
}

static void
TestAppPackageReferenceJsonStores(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const std::vector<AppPackageRuleInput> references{
	    {L"{rule-pfn}", L"Contoso App", L"Contoso.App_8wekyb3d8bbwe", L"Package.Id"},
	    {L"{rule-id}", L"Package App", std::nullopt, L"Package.Id"},
	    {L"{rule-like}", L"@{Contoso.App?ms-resource:AppName}", std::nullopt, std::nullopt}};
	const auto analysis = GetAppPackageReferenceAnalysis(references);
	const AppPackageReferenceAnalysisResult emptyAnalysis{};
	const auto failedInventory =
	    GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Failed, E_ACCESSDENIED);
	struct StoreInput
	{
		FW_STORE_TYPE type;
		PCSTR displayName;
		HRESULT loadResult;
		const AppPackageReferenceAnalysisResult* analysis;
		PCWSTR expectedStatus;
	};
	const std::array<StoreInput, 10> stores{{
	    {FW_STORE_TYPE_LOCAL, "Local", S_OK, &emptyAnalysis, L"completed"},
	    {FW_STORE_TYPE_GPO, "Group Policy", S_OK, &analysis, L"completed"},
	    {FW_STORE_TYPE_GP_RSOP, "Group Policy (RSOP)", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), nullptr, L"not_present"},
	    {FW_STORE_TYPE_WSH_STATIC, "Windows Service Hardening (Static)", E_ACCESSDENIED, nullptr, L"failed"},
	    {FW_STORE_TYPE_WSH_CONFIGURABLE, "Windows Service Hardening (Configurable)", S_OK, &emptyAnalysis, L"completed"},
	    {FW_STORE_TYPE_IF_ISO, "Interface-Isolation", S_OK, &emptyAnalysis, L"completed"},
	    {FW_STORE_TYPE_IF_ISO_DYNAMIC, "Interface-Isolation (Dynamic)", S_OK, &emptyAnalysis, L"completed"},
	    {FW_STORE_TYPE_APP_ISO, "Application-Isolation", S_OK, &emptyAnalysis, L"completed"},
	    {FW_STORE_TYPE_MDM, "Mobile-Device-Management (MDM)", E_ACCESSDENIED, nullptr, L"failed"},
	    {FW_STORE_TYPE_TENANT_RESTRICTIONS, "Tenant Restrictions", S_OK, &emptyAnalysis, L"completed"}}};

	InitializeProfileJsonReport(outputPath, {L"-analyze-app-package-rules", L"-verbose"});
	WriteAppPackageInventoryJson(failedInventory, JsonCommand::AnalyzeAppPackageRules);
	for (const auto& input : stores)
	{
		FirewallPolicyObjects policy;
		policy.store_type = input.type;
		policy.store_type_string = input.displayName;
		policy.load_result = input.loadResult;
		WriteAppPackageReferenceStoreJson(policy, input.analysis, JsonCommand::AnalyzeAppPackageRules);
	}
	FinishTestReport(E_ACCESSDENIED, ReportRunOutcome::RanToEnd, L"app-package-rules-failed-inventory-verbose", CaptureClass::Conformance);

	const auto report = ReadJsonReport(outputPath);
	const auto run = report.GetNamedObject(L"run");
	const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
	const auto data = result.GetNamedObject(L"data");
	const auto inventory = data.GetNamedObject(L"appPackageInventory");
	const auto outputStores = data.GetNamedArray(L"stores");
	Check(
	    run.GetNamedString(L"status") == L"partial" &&
	        run.GetNamedArray(L"requestedCommands").GetAt(0).GetString() == L"analyze_app_package_rules" &&
	        result.GetNamedString(L"status") == L"partial" && !data.HasKey(L"packageAnalysis") &&
	        inventory.GetNamedString(L"status") == L"failed" && outputStores.Size() == stores.size(),
	    "reference classification remains a separate result when package inventory loading fails");

	for (uint32_t index = 0; index < outputStores.Size(); ++index)
	{
		const auto store = outputStores.GetAt(index).GetObject();
		Check(
		    store.GetNamedString(L"status") == stores[index].expectedStatus &&
		        store.GetNamedString(L"displayName") == winrt::to_hstring(stores[index].displayName),
		    "the reference report does not preserve each configured store's identity and load status");
		if (stores[index].loadResult == S_OK)
		{
			const auto categories = store.GetNamedObject(L"packageReferenceAnalysis").GetNamedArray(L"categories");
			Check(categories.Size() == 3, "a loaded store does not report all three reference categories");
			Check(!store.HasKey(L"diagnostics"), "a completed package-reference store has a diagnostics key");
			if (index == 1)
			{
				Check(
				    categories.GetAt(0).GetObject().GetNamedNumber(L"count") == 1 &&
				        categories.GetAt(1).GetObject().GetNamedNumber(L"count") == 1 &&
				        categories.GetAt(2).GetObject().GetNamedNumber(L"count") == 1 &&
				        categories.GetAt(0).GetObject().GetNamedArray(L"ruleIds").GetAt(0).GetString() == L"{rule-pfn}" &&
				        categories.GetAt(1).GetObject().GetNamedArray(L"ruleIds").GetAt(0).GetString() == L"{rule-id}" &&
				        categories.GetAt(2).GetObject().GetNamedArray(L"ruleIds").GetAt(0).GetString() == L"{rule-like}",
				    "verbose reference categories include the matching sorted IDs");
				Check(
				    categories.GetAt(0).GetObject().GetNamedString(L"category") == L"package_family_name" &&
				        categories.GetAt(1).GetObject().GetNamedString(L"category") ==
				            L"package_id_without_family_name" &&
				        categories.GetAt(2).GetObject().GetNamedString(L"category") == L"package_like_name",
				    "reference JSON preserves the fixed PFN, package-ID, and package-like category order");
			}
			else
			{
				for (const auto& value : categories)
				{
					const auto category = value.GetObject();
					Check(
					    category.GetNamedNumber(L"count") == 0 &&
					        category.GetNamedArray(L"ruleIds").Size() == 0,
					    "a zero-match store has zero counts and verbose empty ID lists");
				}
			}

			InitializeProfileJsonReport(outputPath, {L"-analyze-app-package-rules"});
			FirewallPolicyObjects emptyStore;
			emptyStore.store_type = FW_STORE_TYPE_LOCAL;
			emptyStore.store_type_string = "Local";
			emptyStore.load_result = S_OK;
			WriteAppPackageReferenceStoreJson(emptyStore, &emptyAnalysis, JsonCommand::AnalyzeAppPackageRules);
			const auto nonVerboseCategories = FirstReportResult()
			                                      .GetNamedObject(L"data")
			                                      .GetNamedArray(L"stores")
			                                      .GetAt(0)
			                                      .GetObject()
			                                      .GetNamedObject(L"packageReferenceAnalysis")
			                                      .GetNamedArray(L"categories");
			Check(
			    nonVerboseCategories.Size() == 3 &&
			        nonVerboseCategories.GetAt(0).GetObject().GetNamedNumber(L"count") == 0 &&
			        !nonVerboseCategories.GetAt(0).GetObject().HasKey(L"ruleIds"),
			    "non-verbose reference JSON retains zero counts but omits rule ID arrays");
			// helper: writes a store with no inventory; production writes the inventory before the stores
			FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, std::format(L"app-package-rules-no-inventory-{}", index), CaptureClass::Helper);

			InitializeProfileJsonReport(outputPath, {L"-analyze-app-package-rules"});
			const auto completedInventory =
			    GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK);
			WriteAppPackageInventoryJson(completedInventory, JsonCommand::AnalyzeAppPackageRules);
			WriteAppPackageReferenceStoreJson(emptyStore, &emptyAnalysis, JsonCommand::AnalyzeAppPackageRules);
			FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, std::format(L"app-package-rules-completed-{}", index), CaptureClass::Conformance);
			const auto completedReport = ReadJsonReport(outputPath);
			Check(
			    completedReport.GetNamedObject(L"run").GetNamedString(L"status") == L"completed" &&
			        completedReport.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"completed" &&
			        completedReport.GetNamedObject(L"run").HasKey(L"finishedAt"),
			    "a completed app-package reference command finalizes its result and run status");

			InitializeProfileJsonReport(outputPath, {L"-analyze-app-package-rules"});
			WriteAppPackageInventoryJson(failedInventory, JsonCommand::AnalyzeAppPackageRules);
			FirewallPolicyObjects failedStore;
			failedStore.store_type = FW_STORE_TYPE_GPO;
			failedStore.store_type_string = "Group Policy";
			failedStore.load_result = E_ACCESSDENIED;
			WriteAppPackageReferenceStoreJson(failedStore, nullptr, JsonCommand::AnalyzeAppPackageRules);
			FinishTestReport(E_ACCESSDENIED, ReportRunOutcome::StoppedEarly, std::format(L"app-package-rules-stopped-{}", index), CaptureClass::Conformance);
			const auto stoppedReport = ReadJsonReport(outputPath);
			Check(
			    stoppedReport.GetNamedObject(L"run").GetNamedString(L"status") == L"failed" &&
			        stoppedReport.GetNamedObject(L"run").GetNamedNumber(L"exitCode") == E_ACCESSDENIED &&
			        stoppedReport.GetNamedObject(L"run").HasKey(L"finishedAt") &&
			        stoppedReport.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"failed",
			    "an interrupted package-reference command with no inventory and no store collected is failed");
		}
		else
		{
			Check(
			    !store.HasKey(L"packageReferenceAnalysis") &&
			        store.HasKey(L"diagnostics") == (stores[index].expectedStatus != std::wstring_view{L"not_present"}) &&
			        (!store.HasKey(L"diagnostics") || store.GetNamedArray(L"diagnostics").Size() >= 1),
			    "an absent store has no diagnostics, and a failed store has at least one and no fabricated categories");
		}
	}
}

static void
TestAppPackageJsonOptionsAndPreflight(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	for (const auto& [argument, expectedCommand, verbose] :
	     {std::tuple{L"-list-app-packages", L"list_app_packages", false},
	      std::tuple{L"-list-app-packages", L"list_app_packages", true},
	      std::tuple{L"-analyze-app-package-rules", L"analyze_app_package_rules", false},
	      std::tuple{L"-analyze-app-package-rules", L"analyze_app_package_rules", true}})
	{
		const std::vector<PCWSTR> arguments =
		    verbose ? std::vector<PCWSTR>{argument, L"-verbose"} : std::vector<PCWSTR>{argument};
		InitializeProfileJsonReport(outputPath, arguments);
		const auto run = JsonReport::Active().Document().GetNamedObject(L"run");
		Check(
		    run.GetNamedArray(L"requestedCommands").Size() == 1 &&
		        run.GetNamedArray(L"requestedCommands").GetAt(0).GetString() == expectedCommand &&
		        run.GetNamedBoolean(L"verbose") == verbose,
		    "a supported package JSON command and optional verbose flag produce the expected request token");
		FinishTestReport(S_OK, ReportRunOutcome::RanToEnd, std::format(L"package-options-{}-{}", argument + 1, verbose ? L"verbose" : L"summary"), CaptureClass::Conformance);
	}

	{
		std::ofstream sentinel(outputPath, std::ios::binary | std::ios::trunc);
		sentinel << "existing output must survive preflight rejection";
	}
	const std::array<std::vector<PCWSTR>, 4> invalidArguments{{
	    {L"-list-app-packages", L"-analyze-app-package-rules"},
	    {L"-list-app-packages", L"-analyze-rules"},
	    {L"-analyze-app-package-rules", L"-analyze-inbound-rules"},
	    {L"-analyze-app-package-rules", L"-list-app-packages", L"-verbose"}}};
	for (const auto& arguments : invalidArguments)
	{
		bool rejected = false;
		try
		{
			InitializeProfileJsonReport(outputPath, arguments);
		}
		catch (const wil::ResultException&)
		{
			rejected = true;
		}
		Check(rejected && IsProfileJsonReportClosed(), "an incompatible package-command combination is rejected");
		std::ifstream file(outputPath, std::ios::binary);
		const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
		Check(
		    text == "existing output must survive preflight rejection",
		    "package-command validation happens before output truncation");
	}
}

static constexpr GUID
WfpJsonGuid(unsigned long id, unsigned short marker = 0) noexcept
{
	return GUID{id, marker, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
}

//
// GetTopLevelJsonKeys
//
// Returns:
//   The keys of the object in the order the report writes them.
//
static std::vector<std::wstring>
GetTopLevelJsonKeys(const winrt::Windows::Data::Json::JsonObject& object)
{
	std::vector<std::wstring> keys;
	const auto text = PrettifyJson(object);
	size_t start = 0;
	while (start < text.size())
	{
		auto end = text.find(L'\n', start);
		if (end == std::wstring::npos)
		{
			end = text.size();
		}
		const std::wstring_view line(text.data() + start, end - start);
		if (line.starts_with(L"  \""))
		{
			keys.emplace_back(line.substr(3, line.find(L'"', 3) - 3));
		}
		start = end + 1;
	}
	return keys;
}

// a WFP analysis with built-in and third-party objects of each type, given in an order the JSON reorders
static WfpAnalysisResult
MakeWfpJsonAnalysis()
{
	WfpAnalysisResult analysis;
	analysis.callouts = {
	    WfpCalloutEntry{
	        .calloutKey = WfpJsonGuid(0x10),
	        .calloutId = 101,
	        .layerKey = WfpJsonGuid(0xA1),
	        .layerName = "LAYER_A1",
	        .name = L"Contoso Inspect",
	        .driverName = L"contoso.sys",
	        .isThirdParty = true,
	        .enabledFilterCount = 2,
	        .disabledFilterCount = 1},
	    WfpCalloutEntry{
	        .calloutKey = WfpJsonGuid(0x20, 1),
	        .calloutId = 102,
	        .layerKey = WfpJsonGuid(0xA2),
	        .layerName = "LAYER_A2",
	        .name = L"Built-in callout",
	        .symbolicName = L"FWPM_CALLOUT_X",
	        .enabledFilterCount = 1},
	    WfpCalloutEntry{
	        .calloutKey = WfpJsonGuid(0x30),
	        .calloutId = 103,
	        .layerKey = WfpJsonGuid(0xA2),
	        .layerName = "LAYER_A2",
	        .name = L"Fabrikam Filter",
	        .isThirdParty = true}};
	analysis.sublayers = {
	    WfpSublayerEntry{
	        .details =
	            SubLayerDetails{
	                .subLayerKey = WfpJsonGuid(0x61),
	                .displayName = L"Zeta sublayer",
	                .weight = 0x100,
	                .is_third_party_sublayer = true}},
	    WfpSublayerEntry{
	        .details =
	            SubLayerDetails{
	                .subLayerKey = WfpJsonGuid(0x60),
	                .displayName = L"Contoso sublayer",
	                .description = L"Contoso description",
	                .filterCount = 2,
	                .persistentFilterCount = 1,
	                .weight = 0x100,
	                .is_third_party_sublayer = true}},
	    WfpSublayerEntry{
	        .details =
	            SubLayerDetails{
	                .subLayerKey = WfpJsonGuid(0x50, 1),
	                .displayName = L"Built-in sublayer",
	                .filterCount = 3,
	                .disabledFilterCount = 1,
	                .weight = 0x8000},
	        .symbolicName = L"FWPM_SUBLAYER_X"}};
	analysis.providers = {
	    WfpProviderEntry{
	        .details =
	            ProviderDetails{
	                .providerKey = WfpJsonGuid(0x91),
	                .displayName = L"Alpha provider",
	                .is_third_party_provider = true}},
	    WfpProviderEntry{
	        .details =
	            ProviderDetails{
	                .providerKey = WfpJsonGuid(0x90),
	                .displayName = L"Alpha provider",
	                .serviceName = L"AlphaSvc",
	                .filterCount = 4,
	                .disabledFilterCount = 1,
	                .persistentFilterCount = 1,
	                .is_third_party_provider = true}},
	    WfpProviderEntry{
	        .details = ProviderDetails{.providerKey = WfpJsonGuid(0x80, 1), .displayName = L"Zed built-in", .filterCount = 1},
	        .symbolicName = L"FWPM_PROVIDER_X"}};
	analysis.thirdPartyCalloutCount = 2;
	analysis.thirdPartySublayerCount = 2;
	analysis.thirdPartyProviderCount = 2;
	analysis.filterCount = 5;
	analysis.disabledFilterCount = 1;
	analysis.persistentFilterCount = 2;
	analysis.filtersWithoutProviderCount = 3;
	analysis.enabledCalloutFilterCount = 3;
	analysis.thirdPartyEnabledCalloutFilterCount = 2;
	analysis.disabledCalloutFilterCount = 1;
	analysis.thirdPartyDisabledCalloutFilterCount = 1;
	analysis.thirdPartyCalloutFilters = {
	    WfpCalloutFilterEntry{
	        .filterId = 12,
	        .filterKey = WfpJsonGuid(0x112),
	        .name = L"disabled one",
	        .layerKey = WfpJsonGuid(0xA1),
	        .layerName = "LAYER_A1",
	        .subLayerKey = WfpJsonGuid(0xEE),
	        .calloutKey = WfpJsonGuid(0x10),
	        .disabled = true},
	    WfpCalloutFilterEntry{
	        .filterId = 9007199254740993,
	        .filterKey = WfpJsonGuid(0x113),
	        .name = L"big id",
	        .layerKey = WfpJsonGuid(0xA1),
	        .layerName = "LAYER_A1",
	        .subLayerKey = WfpJsonGuid(0x60),
	        .sublayerName = L"Contoso sublayer",
	        .calloutKey = WfpJsonGuid(0x10)}};
	return analysis;
}

//
// WriteWfpJsonReport
//
// Runs the production -analyze-wfp JSON sequence on the analysis and reads back the written report.
//
static winrt::Windows::Data::Json::JsonObject
WriteWfpJsonReport(
    PCWSTR outputPath,
    const WfpAnalysisResult& analysis,
    bool verbose,
    std::wstring_view scenarioId,
    CaptureClass captureClass = CaptureClass::Conformance)
{
	InitializeProfileJsonReport(
	    outputPath,
	    verbose ? std::vector<PCWSTR>{L"-analyze-wfp", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-wfp"});
	StartWfpAnalysisJson();
	WriteWfpAnalysisJson(analysis, verbose);
	FinishTestReport(0, ReportRunOutcome::RanToEnd, scenarioId, captureClass);
	Check(IsProfileJsonReportClosed(), "a finished WFP report was left open");
	return ReadJsonReport(outputPath);
}

static std::vector<std::wstring>
GetJsonStrings(const winrt::Windows::Data::Json::JsonArray& entries, PCWSTR key)
{
	std::vector<std::wstring> values;
	for (const auto& entry : entries)
	{
		values.emplace_back(entry.GetObject().GetNamedString(key));
	}
	return values;
}

//
// TestWfpJsonShapeAndOrder
//
// T11: the analyze_wfp data keys and their order, string filter IDs, integer weights, canonical GUIDs, tool
// classifications and the null values of absent strings.
//
static void
TestWfpJsonShapeAndOrder(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const auto analysis = MakeWfpJsonAnalysis();
	const auto report = WriteWfpJsonReport(outputPath, analysis, false, L"wfp-shape-and-order");
	const auto result = GetOnlyResult(report, L"analyze_wfp");
	Check(
	    result.GetNamedString(L"status") == L"completed" &&
	        report.GetNamedObject(L"run").GetNamedString(L"status") == L"completed",
	    "a WFP analysis with every object type collected is completed");
	const auto data = result.GetNamedObject(L"data");
	Check(
	    GetTopLevelJsonKeys(data) == std::vector<std::wstring>{L"collection", L"summary"},
	    "the WFP data has the collection and the summary, in that order");
	const auto collection = data.GetNamedObject(L"collection");
	Check(
	    GetTopLevelJsonKeys(collection) == std::vector<std::wstring>{L"status", L"diagnostics"} &&
	        collection.GetNamedString(L"status") == L"completed" &&
	        collection.GetNamedArray(L"diagnostics").Size() == 0,
	    "a complete WFP collection is completed with no diagnostics");

	const auto summary = data.GetNamedObject(L"summary");
	Check(
	    GetTopLevelJsonKeys(summary) ==
	        std::vector<std::wstring>{
	            L"calloutCount",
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
	            L"filters"},
	    "the WFP summary keys are in the documented order");
	Check(
	    summary.GetNamedNumber(L"calloutCount") == 3 && summary.GetNamedNumber(L"thirdPartyCalloutCount") == 2 &&
	        summary.GetNamedNumber(L"sublayerCount") == 3 && summary.GetNamedNumber(L"thirdPartySublayerCount") == 2 &&
	        summary.GetNamedNumber(L"providerCount") == 3 && summary.GetNamedNumber(L"thirdPartyProviderCount") == 2 &&
	        summary.GetNamedNumber(L"filterCount") == 5 && summary.GetNamedNumber(L"disabledFilterCount") == 1 &&
	        summary.GetNamedNumber(L"persistentFilterCount") == 2 &&
	        summary.GetNamedNumber(L"enabledCalloutFilterCount") == 3 &&
	        summary.GetNamedNumber(L"thirdPartyEnabledCalloutFilterCount") == 2 &&
	        summary.GetNamedNumber(L"disabledCalloutFilterCount") == 1 &&
	        summary.GetNamedNumber(L"thirdPartyDisabledCalloutFilterCount") == 1,
	    "the WFP summary counts are the analysis counts");
	Check(
	    summary.GetNamedNumber(L"thirdPartyCalloutCount") == static_cast<double>(analysis.thirdPartyCalloutCount) &&
	        summary.GetNamedNumber(L"thirdPartySublayerCount") ==
	            static_cast<double>(analysis.thirdPartySublayerCount) &&
	        summary.GetNamedNumber(L"thirdPartyProviderCount") == static_cast<double>(analysis.thirdPartyProviderCount),
	    "the WFP summary third-party counts are the analysis third-party counts");

	const auto callouts = summary.GetNamedArray(L"thirdPartyCallouts");
	Check(
	    GetJsonStrings(callouts, L"calloutKey") ==
	        std::vector<std::wstring>{GuidToString(WfpJsonGuid(0x10)), GuidToString(WfpJsonGuid(0x30))},
	    "the WFP summary lists the third-party callouts in analysis order");
	const auto contoso = callouts.GetAt(0).GetObject();
	Check(
	    GetTopLevelJsonKeys(contoso) ==
	        std::vector<std::wstring>{
	            L"calloutKey",
	            L"calloutId",
	            L"name",
	            L"driverName",
	            L"layerKey",
	            L"layerName",
	            L"toolClassification",
	            L"enabledFilterCount",
	            L"disabledFilterCount"} &&
	        contoso.GetNamedNumber(L"calloutId") == 101 &&
	        contoso.GetNamedString(L"driverName") == L"contoso.sys" &&
	        contoso.GetNamedString(L"layerKey") == GuidToString(WfpJsonGuid(0xA1)) &&
	        contoso.GetNamedString(L"layerName") == L"LAYER_A1" &&
	        contoso.GetNamedString(L"toolClassification") == L"third_party" &&
	        contoso.GetNamedNumber(L"enabledFilterCount") == 2 && contoso.GetNamedNumber(L"disabledFilterCount") == 1,
	    "a WFP callout with a driver name has no driverNameResolution");
	const auto fabrikam = callouts.GetAt(1).GetObject();
	Check(
	    GetTopLevelJsonKeys(fabrikam) ==
	        std::vector<std::wstring>{
	            L"calloutKey",
	            L"calloutId",
	            L"name",
	            L"driverName",
	            L"driverNameResolution",
	            L"layerKey",
	            L"layerName",
	            L"toolClassification",
	            L"enabledFilterCount",
	            L"disabledFilterCount"} &&
	        fabrikam.GetNamedValue(L"driverName").ValueType() == JsonValueType::Null,
	    "a WFP callout without a driver name has a null driverName and a driverNameResolution");
	const auto resolution = fabrikam.GetNamedObject(L"driverNameResolution");
	const auto resolutionDiagnostic = resolution.GetNamedObject(L"diagnostic");
	Check(
	    resolution.GetNamedString(L"status") == L"unavailable" &&
	        resolutionDiagnostic.GetNamedString(L"severity") == L"info" &&
	        resolutionDiagnostic.GetNamedString(L"code") == L"wfp_callout_driver_name_unavailable" &&
	        resolutionDiagnostic.GetNamedString(L"operation") == L"read_callout_driver_names" &&
	        resolutionDiagnostic.GetNamedObject(L"subject").GetNamedString(L"calloutKey") ==
	            GuidToString(WfpJsonGuid(0x30)) &&
	        resolutionDiagnostic.GetNamedObject(L"subject").GetNamedNumber(L"calloutId") == 103 &&
	        resolutionDiagnostic.GetNamedValue(L"error").ValueType() == JsonValueType::Null,
	    "the driverNameResolution diagnostic names the callout");

	const auto sublayers = summary.GetNamedArray(L"thirdPartySublayers");
	Check(
	    GetJsonStrings(sublayers, L"sublayerKey") ==
	            std::vector<std::wstring>{GuidToString(WfpJsonGuid(0x60)), GuidToString(WfpJsonGuid(0x61))} &&
	        GetTopLevelJsonKeys(sublayers.GetAt(0).GetObject()) ==
	            std::vector<std::wstring>{L"sublayerKey", L"displayName", L"weight"} &&
	        sublayers.GetAt(0).GetObject().GetNamedValue(L"weight").Stringify() == L"256",
	    "the WFP summary lists third-party sublayers by weight, then key, with an integer weight");
	const auto providers = summary.GetNamedArray(L"thirdPartyProviders");
	Check(
	    GetJsonStrings(providers, L"providerKey") ==
	            std::vector<std::wstring>{GuidToString(WfpJsonGuid(0x90)), GuidToString(WfpJsonGuid(0x91))} &&
	        GetTopLevelJsonKeys(providers.GetAt(0).GetObject()) ==
	            std::vector<std::wstring>{L"providerKey", L"displayName", L"serviceName"} &&
	        providers.GetAt(0).GetObject().GetNamedString(L"serviceName") == L"AlphaSvc" &&
	        providers.GetAt(1).GetObject().GetNamedValue(L"serviceName").ValueType() == JsonValueType::Null,
	    "the WFP summary lists third-party providers by name, then key, with a null empty service name");

	const auto filters = summary.GetNamedArray(L"filters");
	const std::vector<std::wstring> filterKeys{
	    L"filterId",
	    L"filterKey",
	    L"name",
	    L"layerKey",
	    L"layerName",
	    L"sublayerKey",
	    L"sublayerName",
	    L"calloutKey",
	    L"enabled"};
	Check(
	    filters.Size() == 2 && GetTopLevelJsonKeys(filters.GetAt(0).GetObject()) == filterKeys &&
	        GetTopLevelJsonKeys(filters.GetAt(1).GetObject()) == filterKeys,
	    "the WFP filter keys are in the documented order");
	const auto disabled = filters.GetAt(0).GetObject();
	const auto big = filters.GetAt(1).GetObject();
	Check(
	    disabled.GetNamedString(L"filterId") == L"12" && !disabled.GetNamedBoolean(L"enabled") &&
	        disabled.GetNamedValue(L"sublayerName").ValueType() == JsonValueType::Null &&
	        disabled.GetNamedString(L"sublayerKey") == GuidToString(WfpJsonGuid(0xEE)) &&
	        disabled.GetNamedString(L"calloutKey") == GuidToString(WfpJsonGuid(0x10)) &&
	        big.GetNamedString(L"filterId") == L"9007199254740993" && big.GetNamedBoolean(L"enabled") &&
	        big.GetNamedString(L"sublayerName") == L"Contoso sublayer" &&
	        big.GetNamedString(L"filterKey") == GuidToString(WfpJsonGuid(0x113)),
	    "a WFP filter ID is an exact string and an uncollected sublayer name is null");
	const auto canonical = GuidToString(WfpJsonGuid(0x113));
	Check(
	    canonical.size() == 38 && canonical.front() == L'{' && canonical.back() == L'}' &&
	        std::ranges::none_of(
	            canonical,
	            [](wchar_t character) noexcept
	            {
		            return character >= L'a' && character <= L'f';
	            }),
	    "WFP GUIDs are canonical, braced and upper case");
}

//
// TestWfpJsonVerbosity
//
// T12: the inventories and filtersWithoutProviderCount are absent without -verbose and present with it, in their
// JSON order, and empty arrays when nothing was collected.
//
static void
TestWfpJsonVerbosity(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	const auto verbose =
	    GetOnlyResult(WriteWfpJsonReport(outputPath, MakeWfpJsonAnalysis(), true, L"wfp-verbose"), L"analyze_wfp");
	const auto data = verbose.GetNamedObject(L"data");
	Check(
	    GetTopLevelJsonKeys(data) ==
	        std::vector<std::wstring>{
	            L"collection",
	            L"summary",
	            L"callouts",
	            L"sublayers",
	            L"providers",
	            L"filtersWithoutProviderCount"} &&
	        data.GetNamedNumber(L"filtersWithoutProviderCount") == 3,
	    "verbose WFP data adds the inventories and filtersWithoutProviderCount, in order");

	const auto callouts = data.GetNamedArray(L"callouts");
	Check(
	    GetJsonStrings(callouts, L"calloutKey") ==
	            std::vector<std::wstring>{
	                GuidToString(WfpJsonGuid(0x10)),
	                GuidToString(WfpJsonGuid(0x20, 1)),
	                GuidToString(WfpJsonGuid(0x30))} &&
	        GetJsonStrings(callouts, L"toolClassification") ==
	            std::vector<std::wstring>{L"third_party", L"built_in", L"third_party"} &&
	        callouts.GetAt(1).GetObject().GetNamedString(L"symbolicName") == L"FWPM_CALLOUT_X" &&
	        callouts.GetAt(1).GetObject().HasKey(L"driverNameResolution"),
	    "verbose WFP callouts list every callout in analysis order");

	const auto sublayers = data.GetNamedArray(L"sublayers");
	Check(
	    GetJsonStrings(sublayers, L"sublayerKey") ==
	        std::vector<std::wstring>{
	            GuidToString(WfpJsonGuid(0x50, 1)),
	            GuidToString(WfpJsonGuid(0x60)),
	            GuidToString(WfpJsonGuid(0x61))},
	    "verbose WFP sublayers are ordered by weight, then key, not input order");
	const auto builtInSublayer = sublayers.GetAt(0).GetObject();
	const auto contosoSublayer = sublayers.GetAt(1).GetObject();
	Check(
	    GetTopLevelJsonKeys(builtInSublayer) ==
	            std::vector<std::wstring>{
	                L"sublayerKey",
	                L"displayName",
	                L"description",
	                L"symbolicName",
	                L"weight",
	                L"toolClassification",
	                L"filterCount",
	                L"disabledFilterCount",
	                L"persistentFilterCount"} &&
	        builtInSublayer.GetNamedString(L"symbolicName") == L"FWPM_SUBLAYER_X" &&
	        builtInSublayer.GetNamedString(L"toolClassification") == L"built_in" &&
	        builtInSublayer.GetNamedValue(L"weight").Stringify() == L"32768" &&
	        builtInSublayer.GetNamedNumber(L"filterCount") == 3 &&
	        builtInSublayer.GetNamedNumber(L"disabledFilterCount") == 1 &&
	        contosoSublayer.GetNamedValue(L"symbolicName").ValueType() == JsonValueType::Null &&
	        contosoSublayer.GetNamedString(L"description") == L"Contoso description" &&
	        contosoSublayer.GetNamedString(L"toolClassification") == L"third_party" &&
	        contosoSublayer.GetNamedNumber(L"persistentFilterCount") == 1,
	    "a verbose WFP sublayer has its symbolic name, classification and filter counts");

	const auto providers = data.GetNamedArray(L"providers");
	Check(
	    GetJsonStrings(providers, L"providerKey") ==
	        std::vector<std::wstring>{
	            GuidToString(WfpJsonGuid(0x80, 1)),
	            GuidToString(WfpJsonGuid(0x90)),
	            GuidToString(WfpJsonGuid(0x91))},
	    "verbose WFP providers are built-in first, then by name, then key");
	const auto builtInProvider = providers.GetAt(0).GetObject();
	const auto alphaProvider = providers.GetAt(1).GetObject();
	Check(
	    GetTopLevelJsonKeys(builtInProvider) ==
	            std::vector<std::wstring>{
	                L"providerKey",
	                L"displayName",
	                L"serviceName",
	                L"symbolicName",
	                L"toolClassification",
	                L"filterCount",
	                L"disabledFilterCount",
	                L"persistentFilterCount"} &&
	        builtInProvider.GetNamedString(L"symbolicName") == L"FWPM_PROVIDER_X" &&
	        builtInProvider.GetNamedValue(L"serviceName").ValueType() == JsonValueType::Null &&
	        builtInProvider.GetNamedString(L"toolClassification") == L"built_in" &&
	        alphaProvider.GetNamedValue(L"symbolicName").ValueType() == JsonValueType::Null &&
	        alphaProvider.GetNamedString(L"toolClassification") == L"third_party" &&
	        alphaProvider.GetNamedNumber(L"filterCount") == 4 &&
	        alphaProvider.GetNamedNumber(L"disabledFilterCount") == 1 &&
	        alphaProvider.GetNamedNumber(L"persistentFilterCount") == 1,
	    "a verbose WFP provider has its symbolic name, classification and filter counts");

	const auto empty =
	    GetOnlyResult(WriteWfpJsonReport(outputPath, WfpAnalysisResult{}, true, L"wfp-empty-verbose"), L"analyze_wfp");
	const auto emptyData = empty.GetNamedObject(L"data");
	Check(
	    emptyData.GetNamedArray(L"callouts").Size() == 0 && emptyData.GetNamedArray(L"sublayers").Size() == 0 &&
	        emptyData.GetNamedArray(L"providers").Size() == 0 &&
	        emptyData.GetNamedNumber(L"filtersWithoutProviderCount") == 0 &&
	        empty.GetNamedString(L"status") == L"completed",
	    "verbose WFP data with nothing to list has empty arrays");
}

struct WfpStatusScenario
{
	PCSTR name;
	WfpLoadResults loadResults;
	PCWSTR expectedStatus;
	// the codes of the collection's error diagnostics, in callouts, sublayers, providers, filters order
	std::vector<std::wstring> expectedCodes;
	std::vector<std::wstring> expectedOperations;
};

//
// CheckWfpStatusScenario
//
// Runs the production JSON sequence for one set of load results and checks the collection and result status, the
// run status and the error diagnostics.
//
static void
CheckWfpStatusScenario(PCWSTR outputPath, const WfpStatusScenario& scenario, std::wstring_view scenarioId)
{
	auto analysis = MakeWfpJsonAnalysis();
	analysis.loadResults = scenario.loadResults;
	const auto report = WriteWfpJsonReport(outputPath, analysis, false, scenarioId);
	const auto result = GetOnlyResult(report, L"analyze_wfp");
	const auto data = result.GetNamedObject(L"data");
	const auto collection = data.GetNamedObject(L"collection");
	const std::wstring expectedStatus{scenario.expectedStatus};
	const auto message = std::string("WFP status: ") + scenario.name;
	Check(collection.GetNamedString(L"status") == expectedStatus, (message + ": collection status").c_str());
	Check(result.GetNamedString(L"status") == expectedStatus, (message + ": result status").c_str());
	Check(
	    report.GetNamedObject(L"run").GetNamedString(L"status") == expectedStatus,
	    (message + ": run status").c_str());
	Check(
	    data.HasKey(L"summary") && data.GetNamedObject(L"summary").GetNamedNumber(L"calloutCount") == 3,
	    (message + ": the collected data is still reported").c_str());

	const auto diagnostics = collection.GetNamedArray(L"diagnostics");
	Check(diagnostics.Size() == scenario.expectedCodes.size(), (message + ": diagnostic count").c_str());
	const std::pair<PCWSTR, const WfpObjectLoadResult*> loads[]{
	    {L"callouts", &scenario.loadResults.callouts},
	    {L"sublayers", &scenario.loadResults.sublayers},
	    {L"providers", &scenario.loadResults.providers},
	    {L"filters", &scenario.loadResults.filters}};
	uint32_t index = 0;
	for (const auto& [objectType, load] : loads)
	{
		if (SUCCEEDED(load->error))
		{
			continue;
		}
		const auto diagnostic = diagnostics.GetAt(index).GetObject();
		const auto subject = diagnostic.GetNamedObject(L"subject");
		const bool atStart = load->step == WfpLoadStep::OpenEngine || load->step == WfpLoadStep::CreateEnumHandle;
		Check(
		    diagnostic.GetNamedString(L"severity") == L"error" &&
		        diagnostic.GetNamedString(L"code") == scenario.expectedCodes[index] &&
		        diagnostic.GetNamedString(L"operation") == scenario.expectedOperations[index] &&
		        subject.GetNamedString(L"objectType") == objectType &&
		        subject.GetNamedString(L"inventory") == (atStart ? L"unavailable" : L"incomplete") &&
		        diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") ==
		            std::format(L"0x{:08X}", static_cast<uint32_t>(load->error)) &&
		        !diagnostic.GetNamedString(L"message").empty(),
		    (message + ": diagnostic").c_str());
		++index;
	}
}

constexpr HRESULT WfpAccessDenied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
constexpr HRESULT WfpRpcUnavailable = HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE);
constexpr HRESULT WfpGenFailure = HRESULT_FROM_WIN32(ERROR_GEN_FAILURE);

//
// TestWfpJsonStatus
//
// T13: the collection, result and run status for each kind of load failure (decision Q7: partial when any WFP
// inventory was collected, failed only when access denial prevented collection overall), the error diagnostics,
// and the unresolved-callout warnings.
//
static void
TestWfpJsonStatus(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	// the loads record the API that failed, which is the operation; a load without one (one scenario) reports its step
	const std::vector<WfpStatusScenario> scenarios{
	    {"all collected", {}, L"completed", {}, {}},
	    {"callouts access denied at open",
	     {.callouts = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"}},
	     L"partial",
	     {L"wfp_access_denied"},
	     {L"FwpmEngineOpen0"}},
	    {"filters access denied at the enum handle",
	     {.filters = {WfpAccessDenied, WfpLoadStep::CreateEnumHandle, L"FwpmFilterCreateEnumHandle0"}},
	     L"partial",
	     {L"wfp_access_denied"},
	     {L"FwpmFilterCreateEnumHandle0"}},
	    {"sublayers access denied during enumeration",
	     {.sublayers = {WfpAccessDenied, WfpLoadStep::Enumerate, L"FwpmSubLayerEnum0"}},
	     L"partial",
	     {L"wfp_object_enumeration_failed"},
	     {L"FwpmSubLayerEnum0"}},
	    {"providers RPC failure at open",
	     {.providers = {WfpRpcUnavailable, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"}},
	     L"partial",
	     {L"wfp_object_enumeration_failed"},
	     {L"FwpmEngineOpen0"}},
	    {"callout driver names",
	     {.callouts = {WfpGenFailure, WfpLoadStep::ReadDriverNames, L"StartTraceW"}},
	     L"partial",
	     {L"wfp_callout_driver_names_unavailable"},
	     {L"StartTraceW"}},
	    {"every type failed at start without a recorded API, one access denied",
	     {.callouts = {WfpRpcUnavailable, WfpLoadStep::OpenEngine},
	      .sublayers = {WfpAccessDenied, WfpLoadStep::OpenEngine},
	      .providers = {WfpRpcUnavailable, WfpLoadStep::CreateEnumHandle},
	      .filters = {WfpRpcUnavailable, WfpLoadStep::OpenEngine}},
	     L"failed",
	     {L"wfp_object_enumeration_failed",
	      L"wfp_access_denied",
	      L"wfp_object_enumeration_failed",
	      L"wfp_object_enumeration_failed"},
	     {L"open_wfp_engine", L"open_wfp_engine", L"create_wfp_enum_handle", L"open_wfp_engine"}},
	    {"every type access denied at start",
	     {.callouts = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .sublayers = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .providers = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .filters = {WfpAccessDenied, WfpLoadStep::CreateEnumHandle, L"FwpmFilterCreateEnumHandle0"}},
	     L"failed",
	     {L"wfp_access_denied", L"wfp_access_denied", L"wfp_access_denied", L"wfp_access_denied"},
	     {L"FwpmEngineOpen0", L"FwpmEngineOpen0", L"FwpmEngineOpen0", L"FwpmFilterCreateEnumHandle0"}},
	    {"every type failed, one after collection started",
	     {.callouts = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .sublayers = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .providers = {WfpAccessDenied, WfpLoadStep::OpenEngine, L"FwpmEngineOpen0"},
	      .filters = {WfpAccessDenied, WfpLoadStep::Enumerate, L"FwpmFilterEnum0"}},
	     L"partial",
	     {L"wfp_access_denied", L"wfp_access_denied", L"wfp_access_denied", L"wfp_object_enumeration_failed"},
	     {L"FwpmEngineOpen0", L"FwpmEngineOpen0", L"FwpmEngineOpen0", L"FwpmFilterEnum0"}},
	    {"a failure during enumeration that is not an API's",
	     {.providers = {E_OUTOFMEMORY, WfpLoadStep::Enumerate}},
	     L"partial",
	     {L"wfp_object_enumeration_failed"},
	     {L"enumerate_wfp_objects"}}};
	for (size_t index = 0; index < scenarios.size(); ++index)
	{
		CheckWfpStatusScenario(outputPath, scenarios[index], std::format(L"wfp-status-{}", index));
	}

	// a filter whose callout was not collected is a warning, which does not change the status
	auto unresolved = MakeWfpJsonAnalysis();
	unresolved.unresolvedCalloutReferences = {WfpUnresolvedCalloutReference{
	    .filterId = 9007199254740993,
	    .filterKey = WfpJsonGuid(0x600),
	    .filterName = L"missing callout",
	    .calloutKey = WfpJsonGuid(0xDD),
	    .disabled = true}};
	const auto found = GetOnlyResult(
	    WriteWfpJsonReport(outputPath, unresolved, false, L"wfp-unresolved-callout-found"),
	    L"analyze_wfp");
	const auto foundCollection = found.GetNamedObject(L"data").GetNamedObject(L"collection");
	const auto foundDiagnostics = foundCollection.GetNamedArray(L"diagnostics");
	Check(
	    found.GetNamedString(L"status") == L"completed" && foundCollection.GetNamedString(L"status") == L"completed" &&
	        foundDiagnostics.Size() == 1,
	    "an unresolved callout reference alone leaves the WFP result completed");
	const auto warning = foundDiagnostics.GetAt(0).GetObject();
	const auto subject = warning.GetNamedObject(L"subject");
	Check(
	    warning.GetNamedString(L"severity") == L"warning" &&
	        warning.GetNamedString(L"code") == L"referenced_callout_not_found" &&
	        warning.GetNamedString(L"operation") == L"resolve_callout" &&
	        warning.GetNamedValue(L"error").ValueType() == JsonValueType::Null &&
	        GetTopLevelJsonKeys(subject) ==
	            std::vector<std::wstring>{L"filterId", L"filterKey", L"filterName", L"calloutKey", L"enabled"} &&
	        subject.GetNamedString(L"filterId") == L"9007199254740993" &&
	        subject.GetNamedString(L"filterKey") == GuidToString(WfpJsonGuid(0x600)) &&
	        subject.GetNamedString(L"filterName") == L"missing callout" &&
	        subject.GetNamedString(L"calloutKey") == GuidToString(WfpJsonGuid(0xDD)) &&
	        !subject.GetNamedBoolean(L"enabled"),
	    "an unresolved callout reference is a referenced_callout_not_found warning naming the filter");

	// with the callout inventory incomplete the callout may exist; the warning follows the load error
	unresolved.calloutInventoryComplete = false;
	unresolved.loadResults.callouts = {WfpGenFailure, WfpLoadStep::Enumerate};
	const auto notCollected = GetOnlyResult(
	    WriteWfpJsonReport(outputPath, unresolved, false, L"wfp-unresolved-callout-not-collected"),
	    L"analyze_wfp");
	const auto notCollectedDiagnostics =
	    notCollected.GetNamedObject(L"data").GetNamedObject(L"collection").GetNamedArray(L"diagnostics");
	Check(
	    notCollected.GetNamedString(L"status") == L"partial" && notCollectedDiagnostics.Size() == 2 &&
	        notCollectedDiagnostics.GetAt(0).GetObject().GetNamedString(L"code") == L"wfp_object_enumeration_failed" &&
	        notCollectedDiagnostics.GetAt(1).GetObject().GetNamedString(L"code") ==
	            L"referenced_callout_not_collected",
	    "with an incomplete callout inventory an unresolved reference is referenced_callout_not_collected");
}

//
// TestWfpJsonPreflight
//
// T14: -analyze-wfp is accepted alone and with -verbose, and rejected with any other report command, in either
// order, or twice, before the output is opened.
//
static void
TestWfpJsonPreflight(PCWSTR outputPath)
{
	for (const auto verbose : {false, true})
	{
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-verbose", L"-analyze-wfp"} : std::vector<PCWSTR>{L"-analyze-wfp"});
		const auto run = JsonReport::Active().Document().GetNamedObject(L"run");
		Check(
		    run.GetNamedArray(L"requestedCommands").Size() == 1 &&
		        run.GetNamedArray(L"requestedCommands").GetAt(0).GetString() == L"analyze_wfp" &&
		        run.GetNamedBoolean(L"verbose") == verbose,
		    "-analyze-wfp, with or without -verbose, requests analyze_wfp");
		CloseProfileJsonReport();
	}

	{
		std::ofstream sentinel(outputPath, std::ios::binary | std::ios::trunc);
		sentinel << "existing output must survive preflight rejection";
	}
	std::vector<std::vector<PCWSTR>> invalidArguments{{L"-analyze-wfp", L"-analyze-wfp"}};
	for (const auto* other :
	     {L"-analyze-rules",
	      L"-clean-rules",
	      L"-analyze-inbound-rules",
	      L"-list-app-packages",
	      L"-analyze-app-package-rules",
	      L"-enable-shields-up",
	      L"-disable-shields-up:public"})
	{
		invalidArguments.push_back({L"-analyze-wfp", other});
		invalidArguments.push_back({other, L"-verbose", L"-analyze-wfp"});
	}
	for (const auto& arguments : invalidArguments)
	{
		HRESULT error = S_OK;
		try
		{
			InitializeProfileJsonReport(outputPath, arguments);
		}
		catch (const wil::ResultException& exception)
		{
			error = exception.GetErrorCode();
		}
		Check(
		    error == E_INVALIDARG && IsProfileJsonReportClosed(),
		    "-analyze-wfp with another report command, or twice, is rejected");
		std::ifstream file(outputPath, std::ios::binary);
		const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
		Check(
		    text == "existing output must survive preflight rejection",
		    "-analyze-wfp validation happens before output truncation");
	}
}

//
// TestWfpJsonEarlyFailure
//
// T15: a throw after StartWfpAnalysisJson, handled as wmain's catch handles it, leaves one analyze_wfp result
// that is not completed, with empty data; after the admin check failed, the result is failed.
//
static void
TestWfpJsonEarlyFailure(PCWSTR outputPath, bool verbose)
{
	for (const bool adminCheckFailed : {false, true})
	{
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-wfp", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-wfp"});
		StartWfpAnalysisJson();
		if (adminCheckFailed)
		{
			RecordWfpAnalysisFailure(
			    WfpAccessDenied,
			    c_firewallAdminAccessOperation,
			    L"Administrative privileges are required to read the WFP configuration.");
		}
		RecordReportJsonFailure(adminCheckFailed ? WfpAccessDenied : E_OUTOFMEMORY, L"analyze_wfp", "test failure");
		FinishTestReport(
		    adminCheckFailed ? WfpAccessDenied : E_OUTOFMEMORY,
		    ReportRunOutcome::StoppedEarly,
		    std::format(
		        L"wfp-early-failure-{}{}",
		        adminCheckFailed ? L"admin-denied" : L"stopped",
		        verbose ? L"-verbose" : L""),
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto result = GetOnlyResult(report, L"analyze_wfp");
		const auto diagnostics = result.GetNamedArray(L"diagnostics");
		Check(
		    result.GetNamedObject(L"data").Size() == 0 &&
		        report.GetNamedObject(L"run").GetNamedString(L"status") == L"failed" &&
		        report.GetNamedArray(L"diagnostics").Size() == 1,
		    "a WFP run that stopped early has empty data and a failed run");
		const auto runDiagnostic = report.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
		Check(
		    runDiagnostic.GetNamedString(L"code") == L"run_interrupted" &&
		        runDiagnostic.GetNamedString(L"operation") == L"analyze_wfp",
		    "an exception that ended the run is run_interrupted, against the step that was running");
		if (adminCheckFailed)
		{
			Check(
			    result.GetNamedString(L"status") == L"failed" && diagnostics.Size() == 1 &&
			        diagnostics.GetAt(0).GetObject().GetNamedString(L"code") == L"firewall_admin_access_denied" &&
			        diagnostics.GetAt(0).GetObject().GetNamedString(L"operation") == L"FWOpenPolicyStore",
			    "a failed WFP admin check leaves the result failed with firewall_admin_access_denied");
		}
		else
		{
			Check(
			    result.GetNamedString(L"status") == L"failed" && diagnostics.Size() == 0,
			    "a throw after StartWfpAnalysisJson collected nothing, so the WFP result is failed (scenario W8)");
		}
	}
}

//
// TestWfpJsonDataIsPublishedOnce
//
// The analyze_wfp data is replaced whole by WriteWfpAnalysisJson: until then the result has empty data and cannot
// be completed, and afterwards it has both the collection and the summary.
//
static void
TestWfpJsonDataIsPublishedOnce(PCWSTR outputPath)
{
	InitializeProfileJsonReport(outputPath, {L"-analyze-wfp"});
	StartWfpAnalysisJson();
	auto result = JsonReport::Active().Result(JsonCommand::AnalyzeWfp);
	Check(
	    result.GetNamedObject(L"data").Size() == 0 && !IsJsonResultComplete(JsonCommand::AnalyzeWfp, result),
	    "a registered WFP result has empty data and is not complete");
	WriteWfpAnalysisJson(MakeWfpJsonAnalysis(), false);
	result = JsonReport::Active().Result(JsonCommand::AnalyzeWfp);
	Check(
	    JsonReport::Active().Document().GetNamedArray(L"results").Size() == 1 &&
	        result.GetNamedObject(L"data").HasKey(L"collection") && result.GetNamedObject(L"data").HasKey(L"summary") &&
	        IsJsonResultComplete(JsonCommand::AnalyzeWfp, result),
	    "the written WFP data has the collection and the summary together");
	CloseProfileJsonReport();
}

//
// TestWfpJsonNothingCollectedIsFailed
//
// User decision 2026-12-05: when no WFP inventory was collected for any reason, the result is failed; partial
// requires some collected data. Every type failing at collection start without access denial collected nothing.
//
static void
TestWfpJsonNothingCollectedIsFailed(PCWSTR outputPath)
{
	CheckWfpStatusScenario(
	    outputPath,
	    {"every type failed at start, none access denied",
	     {.callouts = {WfpRpcUnavailable, WfpLoadStep::OpenEngine},
	      .sublayers = {WfpRpcUnavailable, WfpLoadStep::OpenEngine},
	      .providers = {WfpRpcUnavailable, WfpLoadStep::CreateEnumHandle},
	      .filters = {WfpRpcUnavailable, WfpLoadStep::OpenEngine}},
	     L"failed",
	     {L"wfp_object_enumeration_failed",
	      L"wfp_object_enumeration_failed",
	      L"wfp_object_enumeration_failed",
	      L"wfp_object_enumeration_failed"},
	     {L"open_wfp_engine", L"open_wfp_engine", L"create_wfp_enum_handle", L"open_wfp_engine"}},
    L"wfp-status-nothing-collected");
}

// what RecordProfileJsonFailure adds to a Shields Up report, relative to the change
enum class ShieldsUpRecordedFailure : uint8_t
{
	None,
	BeforeChange,
	AfterChange
};

//
// WriteShieldsUpJsonReport
//
// Writes a shields_up_change report in the order ProcessShieldsUp writes it: a completed readback record for each
// profile, then the change; optionally records a failure on the result first or last.
//
// Returns:
//   The report read back from the output file.
//
static winrt::Windows::Data::Json::JsonObject
WriteShieldsUpJsonReport(
    PCWSTR outputPath,
    const ShieldsUpChangeResult& change,
    int exitCode,
    std::wstring_view scenarioId,
    ShieldsUpRecordedFailure recordedFailure = ShieldsUpRecordedFailure::None,
    CaptureClass captureClass = CaptureClass::Conformance,
    bool verbose = false)
{
	InitializeProfileJsonReport(
	    outputPath,
	    verbose ? std::vector<PCWSTR>{change.requestedState ? L"-enable-shields-up" : L"-disable-shields-up", L"-verbose"}
	            : std::vector<PCWSTR>{change.requestedState ? L"-enable-shields-up" : L"-disable-shields-up"});
	for (const auto* name : {L"Public", L"Private", L"Domain"})
	{
		FirewallProfileData readback;
		readback.name = name;
		readback.blockAllInboundTraffic = change.requestedState;
		WriteFirewallProfileJson(readback, JsonCommand::ShieldsUpChange);
	}
	if (recordedFailure == ShieldsUpRecordedFailure::BeforeChange)
	{
		RecordProfileJsonFailure(
		    JsonCommand::ShieldsUpChange,
		    E_ACCESSDENIED,
		    L"IWbemServices::ExecQuery",
		    "Profiles could not be read.");
	}
	WriteShieldsUpChangeJson(change);
	if (recordedFailure == ShieldsUpRecordedFailure::AfterChange)
	{
		RecordProfileJsonFailure(
		    JsonCommand::ShieldsUpChange,
		    E_ACCESSDENIED,
		    L"IWbemServices::ExecQuery",
		    "Profiles could not be read.");
	}
	FinishTestReport(exitCode, ReportRunOutcome::RanToEnd, scenarioId, captureClass);
	return ReadJsonReport(outputPath);
}

// the expected JSON entry of one target profile
struct ExpectedShieldsUpJsonProfile
{
	PCWSTR profile;
	PCWSTR setStatus;
	PCWSTR operation;
	HRESULT error;
	PCWSTR observedStateStatus;
	// nullopt when observedState must be null
	std::optional<bool> observedState;
};

static void
CheckShieldsUpJsonProfiles(
    const winrt::Windows::Data::Json::JsonObject& change,
    const std::vector<ExpectedShieldsUpJsonProfile>& expected,
    const std::string& message)
{
	using namespace winrt::Windows::Data::Json;
	const auto targets = change.GetNamedArray(L"targetProfiles");
	const auto profiles = change.GetNamedArray(L"profiles");
	const bool requestedState = change.GetNamedBoolean(L"requestedState");
	Check(
	    targets.Size() == expected.size() && profiles.Size() == expected.size(),
	    (message + ": one target and one profile entry per target profile").c_str());
	for (uint32_t index = 0; index < expected.size(); ++index)
	{
		const auto& want = expected[index];
		const auto entry = profiles.GetAt(index).GetObject();
		const auto setOutcome = entry.GetNamedObject(L"setOutcome");
		Check(
		    targets.GetAt(index).GetString() == want.profile && entry.GetNamedString(L"profile") == want.profile,
		    (message + ": targetProfiles and profiles are lowercase, in target order").c_str());
		Check(
		    setOutcome.GetNamedString(L"status") == want.setStatus &&
		        setOutcome.GetNamedString(L"operation") == want.operation,
		    (message + ": setOutcome status and operation").c_str());
		if (SUCCEEDED(want.error))
		{
			Check(
			    setOutcome.GetNamedValue(L"error").ValueType() == JsonValueType::Null,
			    (message + ": a succeeded set has a null error").c_str());
		}
		else
		{
			const auto error = setOutcome.GetNamedObject(L"error");
			Check(
			    error.GetNamedString(L"domain") == L"hresult" &&
			        error.GetNamedNumber(L"code") == static_cast<uint32_t>(want.error) &&
			        error.GetNamedString(L"hex") == std::format(L"0x{:08X}", static_cast<uint32_t>(want.error)),
			    (message + ": a failed set has the hresult error object").c_str());
		}
		Check(
		    entry.GetNamedString(L"observedStateStatus") == want.observedStateStatus,
		    (message + ": observedStateStatus").c_str());
		const auto observedState = entry.GetNamedValue(L"observedState");
		Check(
		    want.observedState.has_value() ? observedState.ValueType() == JsonValueType::Boolean &&
		                                         observedState.GetBoolean() == *want.observedState
		                                   : observedState.ValueType() == JsonValueType::Null,
		    (message + ": observedState is the observed value, and null unless observed").c_str());
		const auto matches = entry.GetNamedValue(L"observedMatchesRequest");
		const bool observedAndKnown =
		    std::wstring_view{want.observedStateStatus} == L"observed" && want.observedState.has_value();
		Check(
		    GetTopLevelJsonKeys(entry) ==
		            std::vector<std::wstring>{
		                L"profile",
		                L"setOutcome",
		                L"observedState",
		                L"observedStateStatus",
		                L"observedMatchesRequest"} &&
		        (observedAndKnown ? matches.ValueType() == JsonValueType::Boolean &&
		                                matches.GetBoolean() == (*want.observedState == requestedState)
		                          : matches.ValueType() == JsonValueType::Null),
		    (message + ": observedMatchesRequest compares the observed state with the request, and is null unless observed")
		        .c_str());
	}
}

//
// TestShieldsUpChangeJsonShape
//
// Shields Up behaviors 5 and 6: requestedState, the lowercase targetProfiles in order, and one entry per target with
// its set outcome and readback. observedState is null unless observedStateStatus is observed, even if the change
// carries a value, and an observed false stays false.
//
static void
TestShieldsUpChangeJsonShape(PCWSTR outputPath)
{
	constexpr auto putOperation = L"INetFwPolicy2::put_BlockAllInboundTraffic";
	constexpr auto createOperation = L"CoCreateInstance(NetFwPolicy2)";
	const auto denied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);

	const auto enabled = MakeShieldsUpJsonChange(
	    true,
	    {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::Observed, true),
	     MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PRIVATE, denied, ShieldsUpObservation::Observed, false),
	     MakeShieldsUpJsonProfile(NET_FW_PROFILE2_DOMAIN, S_OK, ShieldsUpObservation::Unavailable, true)});
	const auto enabledChange =
	    GetOnlyResult(WriteShieldsUpJsonReport(outputPath, enabled, denied, L"shields-up-enable"), L"shields_up_change")
	        .GetNamedObject(L"data")
	        .GetNamedObject(L"change");
	Check(
	    enabledChange.GetNamedValue(L"requestedState").ValueType() ==
	            winrt::Windows::Data::Json::JsonValueType::Boolean &&
	        enabledChange.GetNamedBoolean(L"requestedState"),
	    "an enable request has requestedState true");
	CheckShieldsUpJsonProfiles(
	    enabledChange,
	    {{L"public", L"succeeded", putOperation, S_OK, L"observed", true},
	     {L"private", L"failed", putOperation, denied, L"observed", false},
	     {L"domain", L"succeeded", putOperation, S_OK, L"unavailable", std::nullopt}},
	    "Shields Up enable");

	const auto disabled = MakeShieldsUpJsonChange(
	    false,
	    {MakeShieldsUpJsonProfile(
	         NET_FW_PROFILE2_DOMAIN,
	         REGDB_E_CLASSNOTREG,
	         ShieldsUpObservation::NotCollected,
	         false,
	         ShieldsUpSetOperation::CreatePolicy),
	     MakeShieldsUpJsonProfile(
	         NET_FW_PROFILE2_PUBLIC,
	         REGDB_E_CLASSNOTREG,
	         ShieldsUpObservation::Observed,
	         false,
	         ShieldsUpSetOperation::CreatePolicy),
	     MakeShieldsUpJsonProfile(
	         NET_FW_PROFILE2_PRIVATE,
	         REGDB_E_CLASSNOTREG,
	         ShieldsUpObservation::NotCollected,
	         std::nullopt,
	         ShieldsUpSetOperation::CreatePolicy)});
	const auto disabledChange =
	    GetOnlyResult(
	        WriteShieldsUpJsonReport(outputPath, disabled, REGDB_E_CLASSNOTREG, L"shields-up-disable"),
	        L"shields_up_change")
	        .GetNamedObject(L"data")
	        .GetNamedObject(L"change");
	Check(
	    disabledChange.GetNamedValue(L"requestedState").ValueType() ==
	            winrt::Windows::Data::Json::JsonValueType::Boolean &&
	        !disabledChange.GetNamedBoolean(L"requestedState"),
	    "a disable request has requestedState false");
	CheckShieldsUpJsonProfiles(
	    disabledChange,
	    {{L"domain", L"failed", createOperation, REGDB_E_CLASSNOTREG, L"not_collected", std::nullopt},
	     {L"public", L"failed", createOperation, REGDB_E_CLASSNOTREG, L"observed", false},
	     {L"private", L"failed", createOperation, REGDB_E_CLASSNOTREG, L"not_collected", std::nullopt}},
	    "Shields Up disable after a failed policy creation");
}

struct ShieldsUpStatusScenario
{
	PCSTR name;
	std::vector<ShieldsUpProfileChange> profiles;
	HRESULT exitCode;
	ShieldsUpRecordedFailure recordedFailure;
	PCWSTR changeStatus;
	PCWSTR resultStatus;
	PCWSTR runStatus;
};

//
// TestShieldsUpChangeJsonStatus
//
// Shields Up behavior 7: the change, result and run status for each set and readback outcome. A failed change
// stays failed after FinishProfileJsonReport, and so does a result RecordProfileJsonFailure marked failed.
//
static void
TestShieldsUpChangeJsonStatus(PCWSTR outputPath)
{
	const auto denied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
	const auto observed = [](NET_FW_PROFILE_TYPE2 profile, HRESULT setError)
	{
		return MakeShieldsUpJsonProfile(profile, setError, ShieldsUpObservation::Observed, true);
	};
	const auto createFailed = [](NET_FW_PROFILE_TYPE2 profile)
	{
		return MakeShieldsUpJsonProfile(
		    profile,
		    REGDB_E_CLASSNOTREG,
		    ShieldsUpObservation::NotCollected,
		    std::nullopt,
		    ShieldsUpSetOperation::CreatePolicy);
	};
	const std::vector<ShieldsUpStatusScenario> scenarios{
	    {"every set succeeded and was observed",
	     {observed(NET_FW_PROFILE2_PUBLIC, S_OK), observed(NET_FW_PROFILE2_PRIVATE, S_OK)},
	     0,
	     ShieldsUpRecordedFailure::None,
	     L"completed",
	     L"completed",
	     L"completed"},
	    {"one set failed",
	     {observed(NET_FW_PROFILE2_PUBLIC, S_OK), observed(NET_FW_PROFILE2_PRIVATE, denied)},
	     denied,
	     ShieldsUpRecordedFailure::None,
	     L"partial",
	     L"partial",
	     L"partial"},
	    {"every set failed",
	     {observed(NET_FW_PROFILE2_PUBLIC, denied), observed(NET_FW_PROFILE2_PRIVATE, E_UNEXPECTED)},
	     denied,
	     ShieldsUpRecordedFailure::None,
	     L"failed",
	     L"failed",
	     L"partial"},
	    {"the policy could not be created",
	     {createFailed(NET_FW_PROFILE2_PUBLIC), createFailed(NET_FW_PROFILE2_PRIVATE)},
	     REGDB_E_CLASSNOTREG,
	     ShieldsUpRecordedFailure::None,
	     L"failed",
	     L"failed",
	     L"partial"},
	    {"a readback was unavailable",
	     {observed(NET_FW_PROFILE2_PUBLIC, S_OK),
	      MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PRIVATE, S_OK, ShieldsUpObservation::Unavailable, std::nullopt)},
	     0,
	     ShieldsUpRecordedFailure::None,
	     L"partial",
	     L"partial",
	     L"partial"},
	    {"a readback was not collected",
	     {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::NotCollected, std::nullopt),
	      observed(NET_FW_PROFILE2_PRIVATE, S_OK)},
	     0,
	     ShieldsUpRecordedFailure::None,
	     L"partial",
	     L"partial",
	     L"partial"},
	    {"the profile query failed before the change was written",
	     {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::NotCollected, std::nullopt)},
	     denied,
	     ShieldsUpRecordedFailure::BeforeChange,
	     L"partial",
	     L"failed",
	     L"partial"},
	    {"a failure was recorded after a completed change",
	     {observed(NET_FW_PROFILE2_PUBLIC, S_OK)},
	     denied,
	     ShieldsUpRecordedFailure::AfterChange,
	     L"completed",
	     L"failed",
	     L"partial"},
	};
	for (size_t index = 0; index < scenarios.size(); ++index)
	{
		const auto& scenario = scenarios[index];
		const auto message = std::string("Shields Up status: ") + scenario.name;
		const auto report = WriteShieldsUpJsonReport(
		    outputPath,
		    MakeShieldsUpJsonChange(true, scenario.profiles),
		    scenario.exitCode,
		    std::format(L"shields-up-status-{}", index),
		    scenario.recordedFailure);
		const auto result = GetOnlyResult(report, L"shields_up_change");
		Check(
		    result.GetNamedObject(L"data").GetNamedObject(L"change").GetNamedString(L"status") == scenario.changeStatus,
		    (message + ": change status").c_str());
		Check(result.GetNamedString(L"status") == scenario.resultStatus, (message + ": result status").c_str());
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == scenario.runStatus,
		    (message + ": run status").c_str());
	}
}

//
// TestShieldsUpChangeJsonWriterException
//
// Shields Up behavior 9: a profile outside Public, Private and Domain makes WriteShieldsUpChangeJson throw before it
// publishes the change. Handled as the RunFwDiagnose catch handles it, the report is still written: the result is
// partial with no change, and the run, which stopped early, is failed. The WinRT-to-WIL translation in the writer
// has no test: Windows.Data.Json cannot be made to throw on demand.
//
static void
TestShieldsUpChangeJsonWriterException(PCWSTR outputPath)
{
	const auto change = MakeShieldsUpJsonChange(
	    true,
	    {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::Observed, true),
	     MakeShieldsUpJsonProfile(static_cast<NET_FW_PROFILE_TYPE2>(0x8), S_OK, ShieldsUpObservation::Observed, true)});
	InitializeProfileJsonReport(outputPath, {L"-enable-shields-up"});
	FirewallProfileData readback;
	readback.name = L"Public";
	readback.blockAllInboundTraffic = true;
	WriteFirewallProfileJson(readback, JsonCommand::ShieldsUpChange);
	HRESULT error = S_OK;
	try
	{
		WriteShieldsUpChangeJson(change);
	}
	catch (const wil::ResultException& exception)
	{
		error = exception.GetErrorCode();
		RecordReportJsonFailure(exception.GetErrorCode(), L"change_shields_up", exception.what());
	}
	Check(FAILED(error), "a profile outside Public, Private and Domain makes the writer throw a WIL exception");
	FinishTestReport(error, ReportRunOutcome::StoppedEarly, L"shields-up-writer-exception", CaptureClass::Conformance);

	const auto report = ReadJsonReport(outputPath);
	const auto result = GetOnlyResult(report, L"shields_up_change");
	const auto data = result.GetNamedObject(L"data");
	Check(
	    result.GetNamedString(L"status") == L"partial" && !data.HasKey(L"change") &&
	        data.GetNamedArray(L"firewallProfiles").Size() == 1,
	    "a Shields Up writer that threw leaves the result partial, with the readback and no change");
	// Batch C section 1.2: the readback was collected, so a run stopped early after it is partial, not failed
	Check(
	    report.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
	        report.GetNamedArray(L"diagnostics").Size() == 1,
	    "a run stopped by a Shields Up writer exception is partial, with the recorded diagnostic");
}

//
// TestBatchCWfpFailureScenarios
//
// Batch C W1-W5d: the WFP report for an empty collection, a callout with no name and no driver, and each type
// failing at each step. The failed type's data is cleared the way the collectors leave it. The analyses are
// synthetic: WfpAnalysis.cpp is not part of this test, so AnalyzeWfp itself is not run (coverage gap).
//
static void
TestBatchCWfpFailureScenarios(PCWSTR outputPath)
{
	const auto empty = WriteWfpJsonReport(outputPath, WfpAnalysisResult{}, false, L"wfp-empty");
	const auto emptyResult = GetOnlyResult(empty, L"analyze_wfp");
	Check(
	    emptyResult.GetNamedString(L"status") == L"completed" &&
	        GetTopLevelJsonKeys(emptyResult.GetNamedObject(L"data")) == std::vector<std::wstring>{L"collection", L"summary"},
	    "W1: an empty non-verbose WFP collection is completed with only the collection and summary");

	// W2: a callout with an empty name and no driver reports driverNameResolution; a null name is not reported
	auto namelessAnalysis = MakeWfpJsonAnalysis();
	namelessAnalysis.callouts[0].name = L"";
	namelessAnalysis.callouts[0].driverName = L"";
	const auto nameless = GetOnlyResult(WriteWfpJsonReport(outputPath, namelessAnalysis, true, L"wfp-nameless-callout-verbose"), L"analyze_wfp");
	bool foundNameless = false;
	for (const auto& value : nameless.GetNamedObject(L"data").GetNamedArray(L"callouts"))
	{
		const auto callout = value.GetObject();
		if (callout.GetNamedString(L"name").empty())
		{
			foundNameless = true;
			Check(callout.HasKey(L"driverNameResolution"), "W2: a nameless callout without a driver has driverNameResolution");
		}
	}
	Check(foundNameless, "W2: the empty callout name is kept as an empty string");

	struct ObjectType
	{
		PCWSTR name;
		WfpObjectLoadResult WfpLoadResults::*load;
		PCWSTR api;
	};
	const std::array<ObjectType, 4> types{{
	    {L"callouts", &WfpLoadResults::callouts, L"FwpmCallout"},
	    {L"sublayers", &WfpLoadResults::sublayers, L"FwpmSubLayer"},
	    {L"providers", &WfpLoadResults::providers, L"FwpmProvider"},
	    {L"filters", &WfpLoadResults::filters, L"FwpmFilter"}}};

	const auto clearType = [](WfpAnalysisResult& analysis, std::wstring_view name)
	{
		if (name == L"callouts")
		{
			analysis.callouts.clear();
			analysis.calloutInventoryComplete = false;
		}
		else if (name == L"sublayers")
		{
			analysis.sublayers.clear();
			analysis.sublayersByFilterCount.clear();
		}
		else if (name == L"providers")
		{
			analysis.providers.clear();
			analysis.providersByFilterCount.clear();
		}
	};

	// the load results keep pointers to their operation names, so the names outlive every report written below
	std::deque<std::wstring> apiNames;
	// each case: the failing step, the error, the API suffix, the expected code, the inventory state
	struct Case
	{
		PCWSTR id;
		WfpLoadStep step;
		HRESULT error;
		PCWSTR apiSuffix;
		PCWSTR code;
		PCWSTR inventory;
	};
	const std::array<Case, 3> cases{{
	    {L"wfp-enumerate-failed", WfpLoadStep::Enumerate, WfpGenFailure, L"Enum0", L"wfp_object_enumeration_failed", L"incomplete"},
	    {L"wfp-enum-handle-failed", WfpLoadStep::CreateEnumHandle, WfpRpcUnavailable, L"CreateEnumHandle0", L"wfp_object_enumeration_failed", L"unavailable"},
	    {L"wfp-open-denied", WfpLoadStep::OpenEngine, WfpAccessDenied, L"Open0", L"wfp_access_denied", L"unavailable"}}};

	for (const auto& testCase : cases)
	{
		const bool allTypes = testCase.step == WfpLoadStep::OpenEngine;
		for (size_t failing = 0; failing < (allTypes ? 1u : types.size() + 1u); ++failing)
		{
			// the last pass fails every type for the enum-handle case (W5a-d, all four); open-denied always fails all four
			const bool failAll = allTypes || failing == types.size();
			if (failAll && testCase.step == WfpLoadStep::Enumerate)
			{
				continue;
			}
			auto analysis = MakeWfpJsonAnalysis();
			std::wstring id{testCase.id};
			std::vector<std::wstring> failedNames;
			for (size_t index = 0; index < types.size(); ++index)
			{
				if (!failAll && index != failing)
				{
					continue;
				}
				const std::wstring api = failAll && testCase.step == WfpLoadStep::OpenEngine
				                             ? std::wstring{L"FwpmEngineOpen0"}
				                             : std::wstring{types[index].api} + testCase.apiSuffix;
				apiNames.push_back(api);
				analysis.loadResults.*(types[index].load) =
				    WfpObjectLoadResult{testCase.error, testCase.step, apiNames.back().c_str()};
				clearType(analysis, types[index].name);
				failedNames.emplace_back(types[index].name);
			}
			id += failAll ? L"-all" : std::format(L"-{}", types[failing].name);
			const bool anyCollected = !failAll;
			const auto report = WriteWfpJsonReport(outputPath, analysis, false, id);
			const auto result = GetOnlyResult(report, L"analyze_wfp");
			const auto collection = result.GetNamedObject(L"data").GetNamedObject(L"collection");
			const std::wstring expectedStatus = anyCollected ? L"partial" : L"failed";
			const auto message = std::string("WFP failure scenario: ") + winrt::to_string(id);
			Check(
			    collection.GetNamedString(L"status") == expectedStatus && result.GetNamedString(L"status") == expectedStatus &&
			        report.GetNamedObject(L"run").GetNamedString(L"status") == expectedStatus,
			    (message + ": collection, result and run status").c_str());
			const auto diagnostics = collection.GetNamedArray(L"diagnostics");
			Check(diagnostics.Size() == failedNames.size(), (message + ": one diagnostic per failed type").c_str());
			for (uint32_t index = 0; index < diagnostics.Size(); ++index)
			{
				const auto diagnostic = diagnostics.GetAt(index).GetObject();
				const auto subject = diagnostic.GetNamedObject(L"subject");
				Check(
				    diagnostic.GetNamedString(L"code") == testCase.code &&
				        subject.GetNamedString(L"objectType") == failedNames[index] &&
				        subject.GetNamedString(L"inventory") == testCase.inventory &&
				        diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") ==
				            std::format(L"0x{:08X}", static_cast<uint32_t>(testCase.error)),
				    (message + ": diagnostic code, subject and error").c_str());
			}
		}
	}

	// W4: a driver-name failure keeps the callouts and reports the names as incomplete
	for (const auto& [operation, idSuffix] : {std::pair{L"StartTraceW", L"start-trace"},
	                                          std::pair{L"EnableTraceEx", L"enable-trace"},
	                                          std::pair{L"ControlTraceW", L"control-trace"}})
	{
		auto analysis = MakeWfpJsonAnalysis();
		analysis.loadResults.callouts = {WfpGenFailure, WfpLoadStep::ReadDriverNames, operation};
		const auto report = WriteWfpJsonReport(outputPath, analysis, false, std::format(L"wfp-driver-names-{}", idSuffix));
		const auto result = GetOnlyResult(report, L"analyze_wfp");
		const auto diagnostics = result.GetNamedObject(L"data").GetNamedObject(L"collection").GetNamedArray(L"diagnostics");
		Check(
		    result.GetNamedString(L"status") == L"partial" && diagnostics.Size() == 1 &&
		        diagnostics.GetAt(0).GetObject().GetNamedString(L"code") == L"wfp_callout_driver_names_unavailable" &&
		        diagnostics.GetAt(0).GetObject().GetNamedString(L"operation") == operation &&
		        diagnostics.GetAt(0).GetObject().GetNamedObject(L"subject").GetNamedString(L"inventory") == L"incomplete" &&
		        result.GetNamedObject(L"data").GetNamedObject(L"summary").GetNamedNumber(L"calloutCount") == 3,
		    "W4: a driver-name failure leaves the result partial with the callouts still counted");
	}
}

//
// TestBatchCPackageAndShieldsUpScenarios
//
// Batch C L1-L3, I1, S2, S7: the non-verbose package inventory, the interrupted package and Shields Up commands,
// and a Shields Up readback that does not match the request.
//
static void
TestBatchCPackageAndShieldsUpScenarios(PCWSTR outputPath)
{
	const auto valid = MakeAppPackageJsonTestRecord(L"Contoso.App_8wekyb3d8bbwe", L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe");
	struct Inventory
	{
		PCWSTR id;
		AppPackageInventoryResult inventory;
		PCWSTR status;
	};
	const std::array<Inventory, 3> inventories{{
	    {L"list-app-packages-completed-empty", GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK), L"completed"},
	    {L"list-app-packages-failed",
	     GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Failed, E_ACCESSDENIED, L"IPackageManager::FindPackages"),
	     L"failed"},
	    {L"list-app-packages-partial-enumeration",
	     GetAppPackageInventoryResult({valid}, AppPackageEnumerationStatus::Failed, E_ABORT),
	     L"partial"}}};
	for (const auto& scenario : inventories)
	{
		InitializeProfileJsonReport(outputPath, {L"-list-app-packages"});
		WriteAppPackageInventoryJson(scenario.inventory, JsonCommand::ListAppPackages);
		FinishTestReport(
		    scenario.status == std::wstring_view{L"completed"} ? S_OK : E_ACCESSDENIED,
		    ReportRunOutcome::RanToEnd,
		    scenario.id,
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = GetOnlyResult(report, L"list_app_packages");
		const auto inventory = result.GetNamedObject(L"data").GetNamedObject(L"inventory");
		Check(
		    result.GetNamedString(L"status") == scenario.status && report.GetNamedObject(L"run").GetNamedString(L"status") == scenario.status &&
		        inventory.GetNamedString(L"status") == scenario.status,
		    "L1-L3: a non-verbose package inventory has the status of its enumeration");
	}

	// I1: both package commands interrupted before any inventory was written
	for (const auto command : {L"list_app_packages", L"analyze_app_package_rules"})
	{
		const bool listing = command == std::wstring_view{L"list_app_packages"};
		InitializeProfileJsonReport(outputPath, {listing ? L"-list-app-packages" : L"-analyze-app-package-rules"});
		RecordReportJsonFailure(E_OUTOFMEMORY, command, "test failure");
		FinishTestReport(
		    E_OUTOFMEMORY,
		    ReportRunOutcome::StoppedEarly,
		    listing ? L"list-app-packages-interrupted" : L"app-package-rules-interrupted",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		// production creates a package result only when the inventory is written, so nothing exists to fail
		Check(
		    report.GetNamedArray(L"results").Size() == 0 && report.GetNamedObject(L"run").GetNamedString(L"status") == L"failed" &&
		        report.GetNamedArray(L"diagnostics").Size() == 1,
		    "I1: an interrupted package command that wrote nothing has no result and a failed run");
	}

	// P: a store whose load was still pending is not_collected, with its load diagnostic
	{
		InitializeProfileJsonReport(outputPath, {L"-analyze-app-package-rules"});
		WriteAppPackageInventoryJson(
		    GetAppPackageInventoryResult({}, AppPackageEnumerationStatus::Completed, S_OK), JsonCommand::AnalyzeAppPackageRules);
		FirewallPolicyObjects pendingStore;
		pendingStore.store_type = FW_STORE_TYPE_GPO;
		pendingStore.store_type_string = "Group Policy";
		pendingStore.load_result = E_PENDING;
		WriteAppPackageReferenceStoreJson(pendingStore, nullptr, JsonCommand::AnalyzeAppPackageRules);
		FinishTestReport(E_PENDING, ReportRunOutcome::RanToEnd, L"app-package-rules-store-not-collected", CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto store = GetOnlyResult(report, L"analyze_app_package_rules")
		                       .GetNamedObject(L"data")
		                       .GetNamedArray(L"stores")
		                       .GetAt(0)
		                       .GetObject();
		Check(
		    store.GetNamedString(L"status") == L"not_collected" && store.GetNamedArray(L"diagnostics").Size() >= 1 &&
		        !store.HasKey(L"packageReferenceAnalysis"),
		    "P: a pending store is not_collected with a diagnostic and no categories");
	}

	// S2: an observed state that differs from the request
	const auto mismatch = WriteShieldsUpJsonReport(
	    outputPath,
	    MakeShieldsUpJsonChange(
	        true,
	        {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::Observed, false)}),
	    0,
	    L"shields-up-observed-mismatch");
	const auto mismatchProfile = GetOnlyResult(mismatch, L"shields_up_change")
	                                 .GetNamedObject(L"data")
	                                 .GetNamedObject(L"change")
	                                 .GetNamedArray(L"profiles")
	                                 .GetAt(0)
	                                 .GetObject();
	Check(
	    mismatchProfile.GetNamedBoolean(L"observedState") == false &&
	        mismatchProfile.GetNamedBoolean(L"observedMatchesRequest") == false,
	    "S2: observedMatchesRequest is false when the observed state differs from the request");

	// the same change in a verbose run
	const auto verboseReport = WriteShieldsUpJsonReport(
	    outputPath,
	    MakeShieldsUpJsonChange(
	        true,
	        {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::Observed, true)}),
	    0,
	    L"shields-up-verbose",
	    ShieldsUpRecordedFailure::None,
	    CaptureClass::Conformance,
	    true);
	Check(
	    GetOnlyResult(verboseReport, L"shields_up_change").GetNamedString(L"status") == L"completed" &&
	        verboseReport.GetNamedObject(L"run").GetNamedBoolean(L"verbose"),
	    "S: a verbose Shields Up change is completed");

	// S7: interrupted after the set was requested, before any readback
	InitializeProfileJsonReport(outputPath, {L"-enable-shields-up"});
	RecordReportJsonFailure(E_OUTOFMEMORY, L"change_shields_up", "test failure");
	FinishTestReport(E_OUTOFMEMORY, ReportRunOutcome::StoppedEarly, L"shields-up-interrupted", CaptureClass::Conformance);
	const auto interrupted = ReadJsonReport(outputPath);
	Check(
	    interrupted.GetNamedArray(L"results").Size() == 0 &&
	        interrupted.GetNamedObject(L"run").GetNamedString(L"status") == L"failed",
	    "S7: an interrupted Shields Up command that wrote no readback has no result and a failed run");
}

//
// TestUserOwnerNameFailureJson
//
// Item 14.0: each local profile whose SID did not resolve to an account is an info diagnostic in the
// userOwnerAnalysis section, in summary and verbose, naming the failed API and the profile SID, with the error.
// The section, store, result and run stay completed, and the profiles still count, so there is no missing
// local profile.
//
static void
TestUserOwnerNameFailureJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	FirewallPolicyObjects store;
	store.store_type = FW_STORE_TYPE_APP_ISO;
	store.store_type_string = "Application-Isolation";
	store.load_result = S_OK;
	UserOwnerAnalysis owners;
	owners.localProfileCheck = LocalProfileCheck::Completed;
	owners.localUserOwnerRuleCount = 1;
	owners.localProfileNameFailures.push_back(
	    {.sid = L"S-1-5-21-1-2-3-2002",
	     .step = UserOwnerResolveFailure::AccountLookupFailed,
	     .error = HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE)});
	owners.localProfileNameFailures.push_back(
	    {.sid = L"NotASid-2003",
	     .step = UserOwnerResolveFailure::InvalidSidString,
	     .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID)});
	const std::tuple<PCWSTR, PCWSTR, PCWSTR> expected[]{
	    {L"LookupAccountSidW", L"S-1-5-21-1-2-3-2002", L"0x800706BA"},
	    {L"ConvertStringSidToSidW", L"NotASid-2003", L"0x80070539"}};
	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		WriteFirewallRuleStatusJson(store, 0, {}, command, RuleStatusAnalysis::Performed);
		WriteUserOwnerAnalysisJson(store, owners, command);
		const auto section =
		    JsonReport::Active().FindStore(command, FW_STORE_TYPE_APP_ISO).GetNamedObject(L"userOwnerAnalysis");
		Check(
		    section.GetNamedString(L"status") == L"completed" &&
		        section.GetNamedString(L"localProfileCheck") == L"completed" &&
		        section.GetNamedNumber(L"localUserOwnerRuleCount") == 1 &&
		        section.GetNamedNumber(L"missingLocalProfileRuleCount") == 0,
		    "A SID-owner analysis with local profile name failures is not completed, or has a missing profile.");
		const auto diagnostics = section.GetNamedArray(L"diagnostics");
		Check(diagnostics.Size() == ARRAYSIZE(expected), "Not every local profile name failure is a diagnostic.");
		for (uint32_t index = 0; index < ARRAYSIZE(expected) && index < diagnostics.Size(); ++index)
		{
			const auto& [operation, sid, hex] = expected[index];
			const auto diagnostic = diagnostics.GetAt(index).GetObject();
			const auto subject = diagnostic.GetNamedObject(L"subject");
			Check(
			    diagnostic.GetNamedString(L"severity") == L"info" &&
			        diagnostic.GetNamedString(L"code") == L"local_profile_name_not_resolved" &&
			        diagnostic.GetNamedString(L"operation") == operation &&
			        !diagnostic.GetNamedString(L"message").empty() && subject.Size() == 2 &&
			        subject.GetNamedString(L"property") == L"localProfiles" &&
			        subject.GetNamedString(L"localProfileSid") == sid &&
			        diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == hex,
			    "A local_profile_name_not_resolved diagnostic is not the failure, in order.");
		}
		// helper: writes only the rule-status and SID-owner sections of a store, with no profiles
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"user-owner-name-failure-verbose" : L"user-owner-name-failure-summary",
		    CaptureClass::Helper);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto record = result.GetNamedObject(L"data").GetNamedArray(L"stores").GetAt(0).GetObject();
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"completed" &&
		        result.GetNamedString(L"status") == L"completed" && record.GetNamedString(L"status") == L"completed",
		    "An info diagnostic for a local profile name failure does not leave the run, result and store completed.");
	}
}

//
// ProductionOrderStore
//
// A store for the production-order reports, with the FW_RULEs and strings it owns. Rule text is resolved with the
// fake string resource loader, so a name of @bad is an invalid reference, as in TestRuleTextResolutionJson.
//
struct ProductionOrderStore
{
	FirewallPolicyObjects policy;
	std::deque<std::wstring> text;
	std::deque<FW_RULE> fwRules;

	ProductionOrderStore(FW_STORE_TYPE storeType, PCSTR storeTypeString, HRESULT loadResult = S_OK)
	{
		policy.store_type = storeType;
		policy.store_type_string = storeTypeString;
		policy.load_result = loadResult;
	}

	ProductionOrderStore(const ProductionOrderStore&) = delete;
	ProductionOrderStore&
	operator=(const ProductionOrderStore&) = delete;

	//
	// Own
	//
	// Returns:
	//   A copy of value that the store owns, for a FW_RULE string field; nullptr when value is nullptr.
	//
	PWSTR
	Own(PCWSTR value)
	{
		return value ? text.emplace_back(value).data() : nullptr;
	}

	//
	// Add
	//
	// Adds a rule to the store. ruleId, name and application may be nullptr. customize, when given, sets more fields
	// of the FW_RULE before it is normalized; strings it sets must come from Own.
	//
	void
	Add(PCWSTR ruleId,
	    PCWSTR name,
	    FW_RULE_STATUS status,
	    PCWSTR application = nullptr,
	    const std::function<void(FW_RULE&)>& customize = {})
	{
		FW_RULE rule{};
		rule.wSchemaVersion = FW_BINARY_VERSION_33;
		rule.wszRuleId = Own(ruleId);
		rule.wszName = Own(name);
		rule.wszLocalApplication = Own(application);
		rule.Direction = FW_DIR_IN;
		rule.Action = FW_RULE_ACTION_ALLOW;
		rule.Status = status;
		if (customize)
		{
			customize(rule);
		}
		policy.normalizedRules.emplace_back(
		    &fwRules.emplace_back(rule),
		    FW_BINARY_VERSION_33,
		    [](PCWSTR raw)
		    {
			    return GetResolvedRuleText(raw, GetFakeStringResourceLoader());
		    });
	}

	// the rule's ID, as a finding holds it
	PCWSTR
	Id(size_t index) const
	{
		return policy.normalizedRules[index].fw_rule->wszRuleId;
	}

	PCWSTR
	Name(size_t index) const
	{
		return policy.normalizedRules[index].fw_rule->wszName;
	}

	const RuleText&
	Text(size_t index) const
	{
		return policy.normalizedRules[index].rule_text;
	}
};

//
// MakeCollectedProfile
//
// Returns:
//   A profile with every setting read, as GetFirewallProfiles records it (FirewallRules.cpp) when no read fails.
//
static FirewallProfileData
MakeCollectedProfile(PCWSTR name)
{
	FirewallProfileData profile;
	profile.name = name;
	profile.enabled = 1;
	profile.blockAllInboundTraffic = false;
	profile.defaultInboundAction = 4;
	profile.defaultOutboundAction = 2;
	profile.allowInboundRules = 1;
	profile.allowLocalFirewallRules = 1;
	profile.allowUserApps = 2;
	profile.allowUserPorts = 2;
	profile.allowUnicastResponseToMulticast = 1;
	profile.disabledInterfaceAliases.emplace();
	return profile;
}

// the positions in AddProductionOrderStores of the stores the tests fill
constexpr size_t LocalStoreIndex = 0;
constexpr size_t GroupPolicyStoreIndex = 1;
constexpr size_t RsopStoreIndex = 2;
constexpr size_t AppIsoStoreIndex = 7;
constexpr size_t TenantRestrictionsStoreIndex = 9;

//
// AddProductionOrderStores
//
// Adds the ten stores ProcessFirewallRules visits, in its order and with its display names (g_policy_objects,
// FirewallRules.cpp:52-94). Each is loaded and has no rules.
//
static void
AddProductionOrderStores(std::deque<ProductionOrderStore>& stores)
{
	stores.emplace_back(FW_STORE_TYPE_LOCAL, "Local");
	stores.emplace_back(FW_STORE_TYPE_GPO, "Group Policy");
	stores.emplace_back(FW_STORE_TYPE_GP_RSOP, "Group Policy (RSOP)");
	stores.emplace_back(FW_STORE_TYPE_WSH_STATIC, "Windows Service Hardening (Static)");
	stores.emplace_back(FW_STORE_TYPE_WSH_CONFIGURABLE, "Windows Service Hardening (Configurable)");
	stores.emplace_back(FW_STORE_TYPE_IF_ISO, "Interface-Isolation");
	stores.emplace_back(FW_STORE_TYPE_IF_ISO_DYNAMIC, "Interface-Isolation (Dynamic)");
	stores.emplace_back(FW_STORE_TYPE_APP_ISO, "Application-Isolation");
	stores.emplace_back(FW_STORE_TYPE_MDM, "Mobile-Device-Management (MDM)");
	stores.emplace_back(FW_STORE_TYPE_TENANT_RESTRICTIONS, "Tenant Restrictions");
}

// what -clean-rules reads its answers from and how it deletes a rule, for WriteProductionOrderStoreJson
struct ProductionOrderCleanup
{
	std::wistream& input;
	DeleteFirewallRuleFunction deleteRule;
};

//
// WriteProductionOrderStoreJson
//
// Analyzes one store and writes it to the open report as ProcessFirewallRules does (FirewallRules.cpp:1140-1365),
// with the analysis modules production calls producing every section. A store -clean-rules cannot modify gets its
// record and its skipped entry; a store that is not loaded or has no rules gets only its record. Otherwise the
// rules are sorted, and the rule status, rule text, property failure, application, package, owner, filter ranking and
// duplicate sections are written in production order; with cleanup, the deletion functions run between them, the
// owner failures of rules deleted for a missing application are appended after the owner analysis, and the cleanup
// section is written last. Every package is installed but the one named, and no owner has a local profile unless
// isolationProfiles lists it.
//
// Parameters:
//   store        [in, out] - the store; its rules are sorted and marked deleted as production does
//   verbose      [in] - whether the report was started with -verbose; selects the ranking limit
//   fileCheck    [in] - SkippedWow64Redirection for a 32-bit build on 64-bit Windows, otherwise Completed
//   countFilters [in] - the WFP filter counts for a rule name
//   cleanup      [in] - nullptr for -analyze-rules
//   missingFamily [in] - the lowercase package family name of the one package that is not installed, or empty
//   isolationProfiles [in] - the local profiles CheckUnresolvedUserAccountRules reads for an Application-Isolation
//                            or Interface-Isolation store; nullptr for a completed read with no profiles
//
static void
WriteProductionOrderStoreJson(
    ProductionOrderStore& store,
    bool verbose,
    ApplicationFileCheck fileCheck,
    const FilterCounter& countFilters,
    const ProductionOrderCleanup* cleanup,
    std::wstring_view missingFamily = {},
    const LocalProfiles* isolationProfiles = nullptr)
{
	const auto command = cleanup ? JsonCommand::CleanRules : JsonCommand::AnalyzeRules;
	auto& policy = store.policy;
	auto& rules = policy.normalizedRules;
	const auto storeType = policy.store_type;

	if (cleanup && StoreAllowsOnlyReadAccess(storeType))
	{
		WriteFirewallRuleStatusJson(policy, 0, {}, command, RuleStatusAnalysis::NotPerformed);
		WriteCleanupSkippedStoreJson(policy, command);
		return;
	}

	const bool failedToLoad = StoreFailedToLoad(policy);
	if (failedToLoad || rules.empty())
	{
		if (failedToLoad)
		{
			RecordOperationFailure(policy.load_result);
		}
		WriteFirewallRuleStatusJson(policy, 0, {}, command, RuleStatusAnalysis::NotPerformed);
		return;
	}

	SortRulesByName(rules);
	const auto status = AnalyzeRuleStatus(rules);
	WriteFirewallRuleStatusJson(policy, status.noErrorCount, status.categories, command, RuleStatusAnalysis::Performed);
	WriteRuleTextResolutionFailuresJson(policy, GetRuleTextResolutionFailures(rules), command);
	WritePropertyFailuresJson(policy, GetPropertyFailures(rules, PropertyFailureScope::PackageId), command);
	WriteApplicationAnalysisJson(policy, AnalyzeApplicationRules(rules, fileCheck), command);
	const PackageLookups lookups{
	    [](PCWSTR)
	    {
		    return true;
	    },
	    [missingFamily](const NormalizedString& packageFamilyName)
	    {
		    return packageFamilyName.value != missingFamily;
	    }};
	WritePackageAnalysisJson(policy, AnalyzePackageRules(rules, S_OK, lookups, {}), command);

	StoreCleanup storeCleanup;
	if (cleanup)
	{
		DeleteMissingAppRules(rules, cleanup->input, cleanup->deleteRule, storeCleanup);
	}

	// CheckUnresolvedUserAccountRules checks local profiles only for these stores (FirewallRules.cpp:342-345)
	LocalProfiles localProfiles;
	if (storeType == FW_STORE_TYPE_APP_ISO || storeType == FW_STORE_TYPE_IF_ISO)
	{
		localProfiles.check = LocalProfileCheck::Completed;
		if (isolationProfiles)
		{
			localProfiles = *isolationProfiles;
		}
	}
	WriteUserOwnerAnalysisJson(policy, AnalyzeUserOwnerRules(rules, localProfiles), command);
	if (cleanup)
	{
		// the owners of rules DeleteMissingAppRules deleted, which AnalyzeUserOwnerRules skipped
		WritePropertyFailuresJson(
		    policy,
		    GetPropertyFailures(rules, PropertyFailureScope::DeletedRuleLocalUserOwner),
		    command);
		DeleteUnresolvedUserAccountRules(rules, cleanup->input, cleanup->deleteRule, storeCleanup);
	}

	WriteFilterRankingsJson(
	    policy,
	    AnalyzeFilterRankings(
	        rules,
	        S_OK,
	        nullptr,
	        verbose ? AnalysisOutput::Verbose : AnalysisOutput::Summary,
	        countFilters),
	    command);
	const auto duplicates = AnalyzeDuplicateRules(rules);
	WriteDuplicateAnalysisJson(policy, duplicates, command);
	if (cleanup)
	{
		DeleteDuplicateRules(duplicates, cleanup->input, cleanup->deleteRule, storeCleanup);
		WriteCleanupJson(policy, storeCleanup, command, S_OK);
	}
}

//
// WithProtocol
//
// Returns:
//   A ProductionOrderStore::Add customization that sets the rule's IP protocol, so rules that differ only in name,
//   status or rule ID are not duplicates of each other.
//
static std::function<void(FW_RULE&)>
WithProtocol(UINT16 protocol)
{
	return [protocol](FW_RULE& rule)
	{
		rule.wIpProtocol = protocol;
	};
}

//
// SetApplicationLookupFailure
//
// Gives a rule of the store an application after it was normalized, so no file is looked up, and records the
// FindFirstFileExW error as CheckIfLocalApplicationExists records it.
//
static void
SetApplicationLookupFailure(ProductionOrderStore& store, size_t index, PCWSTR application, HRESULT error)
{
	store.fwRules[index].wszLocalApplication = store.Own(application);
	RecordFileLookupFailure(store.policy.normalizedRules[index], error);
}

//
// SetOwnerLookupFailure
//
// Gives a rule of the store an owner after it was normalized, so no account is looked up, and records the failed
// step and error as ProcessLocalUserSid records them.
//
static void
SetOwnerLookupFailure(
    ProductionOrderStore& store, size_t index, PCWSTR sid, UserOwnerResolveFailure step, HRESULT error)
{
	store.fwRules[index].wszLocalUserOwner = store.Own(sid);
	RecordUserOwnerLookupFailure(store.policy.normalizedRules[index], step, error);
}

//
// SetResolvedOwner
//
// Gives a rule of the store an owner after it was normalized, so no account is looked up, resolved to CONTOSO\user
// as ProcessLocalUserSid records a resolved account.
//
static void
SetResolvedOwner(ProductionOrderStore& store, size_t index, PCWSTR sid, PCWSTR user)
{
	store.fwRules[index].wszLocalUserOwner = store.Own(sid);
	auto& rule = store.policy.normalizedRules[index];
	rule.successfully_resolved_user_name = true;
	rule.local_user_domain_name = L"CONTOSO";
	rule.local_user_owner_name = user;
}

//
// GetProductionOrderStores
//
// Returns:
//   The stores array of the report's only result.
//
static winrt::Windows::Data::Json::JsonArray
GetProductionOrderStores(const winrt::Windows::Data::Json::JsonObject& report)
{
	const auto results = report.GetNamedArray(L"results");
	Check(results.Size() == 1, "A production-order report does not have one result.");
	return results.GetAt(0).GetObject().GetNamedObject(L"data").GetNamedArray(L"stores");
}

//
// GetDiagnosticCodes
//
// Returns:
//   The codes of the object's diagnostics, in order; empty when it has none.
//
static std::vector<std::wstring>
GetDiagnosticCodes(const winrt::Windows::Data::Json::JsonObject& owner)
{
	std::vector<std::wstring> codes;
	if (owner.HasKey(L"diagnostics"))
	{
		for (const auto& diagnostic : owner.GetNamedArray(L"diagnostics"))
		{
			codes.emplace_back(diagnostic.GetObject().GetNamedString(L"code"));
		}
	}
	return codes;
}

//
// GetProductionOrderStoreNames
//
// Returns:
//   The store names of the stores array, in order.
//
static std::vector<std::wstring>
GetProductionOrderStoreNames(const winrt::Windows::Data::Json::JsonArray& stores)
{
	std::vector<std::wstring> names;
	for (const auto& store : stores)
	{
		names.emplace_back(store.GetObject().GetNamedString(L"store"));
	}
	return names;
}

// the stores array of a report that wrote every store, in production order
static const std::vector<std::wstring> AllProductionOrderStoreNames{
    L"local",
    L"group_policy",
    L"group_policy_rsop",
    L"service_hardening_static",
    L"service_hardening_configurable",
    L"interface_isolation",
    L"interface_isolation_dynamic",
    L"application_isolation",
    L"mdm",
    L"tenant_restrictions"};

//
// WriteProductionOrderStoresJson
//
// Writes the ten stores in production order: a store writeByHand writes (it returns true) keeps the sections it
// wrote; every other store is written by WriteProductionOrderStoreJson with no WFP filters, the application file
// check completed, and every package installed.
//
// Parameters:
//   stores      [in, out] - the stores from AddProductionOrderStores
//   verbose     [in] - whether the report was started with -verbose
//   cleanup     [in] - nullptr for -analyze-rules
//   writeByHand [in] - called with each store's index; writes that store and returns true, or returns false
//
static void
WriteProductionOrderStoresJson(
    std::deque<ProductionOrderStore>& stores,
    bool verbose,
    const ProductionOrderCleanup* cleanup,
    const std::function<bool(size_t index)>& writeByHand)
{
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	for (size_t index = 0; index < stores.size(); ++index)
	{
		if (!writeByHand(index))
		{
			WriteProductionOrderStoreJson(stores[index], verbose, ApplicationFileCheck::Completed, noFilters, cleanup);
		}
	}
}

//
// TestAnalyzeRulesProductionOrderJson
//
// Gap fill G1: -analyze-rules reports of all ten stores, written in the order ProcessFirewallPolicy and
// ProcessFirewallRules write them (FirewallRules.cpp:999-1365), each in summary and verbose, so the schemas see
// production-shaped analyze_rules stores: (a) a store with every finding kind and no failure, (b) degraded sections
// and interrupted stores, (c) a profile failure before the stores, (d) a profile failure and no store collected,
// and a store whose only failure is a rule name that could not be resolved, on a rule of a duplicate set.
//
static void
TestAnalyzeRulesProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	const auto arguments = [](bool verbose)
	{
		return verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"};
	};
	const auto statusOf = [](const JsonObject& object)
	{
		return std::wstring(object.GetNamedString(L"status"));
	};

	// (a) every finding kind in an Application-Isolation store, each on a rule that has it; RSOP is not present
	std::deque<ProductionOrderStore> completeStores;
	AddProductionOrderStores(completeStores);
	completeStores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
	auto& complete = completeStores[AppIsoStoreIndex];
	complete.Add(L"{g1-app}", L"Missing app rule", FW_RULE_STATUS_OK, L"C:\\missing\\app.exe", WithProtocol(1));
	complete.Add(
	    L"{g1-per-user}",
	    L"Per-user rule",
	    FW_RULE_STATUS_PARTIALLY_IGNORED,
	    L"%HOMEPATH%\\app.exe",
	    WithProtocol(2));
	complete.Add(nullptr, L"Service rule", FW_RULE_STATUS_PARSING_ERROR, L"%APPDATA%\\app.exe", WithProtocol(3));
	complete.Add(
	    L"{g1-package-id}",
	    L"Package ID rule",
	    FW_RULE_STATUS_OK,
	    nullptr,
	    [&complete](FW_RULE& rule)
	    {
		    rule.wIpProtocol = 4;
		    rule.wszPackageId = complete.Own(L"S-1-15-2-1");
	    });
	complete.Add(
	    L"{g1-family}",
	    L"Family rule",
	    FW_RULE_STATUS_OK,
	    nullptr,
	    [&complete](FW_RULE& rule)
	    {
		    rule.wIpProtocol = 5;
		    rule.wszPackageFamilyName = complete.Own(L"Missing.App_8wekyb3d8bbwe");
	    });
	complete.Add(L"{g1-owner}", L"Owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(6));
	complete.Add(L"{g1-profile}", L"Profile rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(7));
	complete.Add(L"{g1-dup-a}", L"Dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(8));
	complete.Add(L"{g1-dup-b}", L"Dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(8));
	SetApplicationLookupFailure(complete, 0, L"C:\\missing\\app.exe", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
	SetOwnerLookupFailure(
	    complete,
	    5,
	    L"S-1-5-21-1-2-3-1001",
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
	SetResolvedOwner(complete, 6, L"S-1-5-21-1-2-3-1002", L"alice");
	auto& completeRules = complete.policy.normalizedRules;
	RuleStatusCategories completeCategories;
	completeCategories.partiallyIgnored.rules.push_back(&completeRules[1]);
	completeCategories.parsingError.rules.push_back(&completeRules[2]);
	const auto completeFailures = GetRuleTextResolutionFailures(completeRules);
	const auto completePropertyFailures = GetPropertyFailures(completeRules, PropertyFailureScope::PackageId);
	Check(
	    completeFailures.empty() && completePropertyFailures.empty(),
	    "G1(a): a rule of the complete store has a rule-text or property failure.");
	ApplicationAnalysis completeApplications;
	completeApplications.applicationRuleCount = 3;
	completeApplications.perUserVariableRuleCount = 1;
	completeApplications.missingApplicationRules.push_back(
	    {.ruleId = complete.Id(0),
	     .name = complete.Name(0),
	     .application = L"C:\\missing\\app.exe",
	     .reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	     .ruleText = complete.Text(0)});
	completeApplications.missingApplicationRules.push_back(
	    {.ruleId = complete.Id(1),
	     .name = complete.Name(1),
	     .application = L"%HOMEPATH%\\app.exe",
	     .reason = ApplicationFindingReason::PerUserEnvironmentVariable,
	     .ruleText = complete.Text(1)});
	completeApplications.serviceProfileVariableRules.push_back(
	    {.ruleId = complete.Id(2),
	     .name = complete.Name(2),
	     .application = L"%APPDATA%\\app.exe",
	     .reason = ApplicationFindingReason::ServiceProfileEnvironmentVariable,
	     .ruleText = complete.Text(2)});
	PackageAnalysis completePackages;
	completePackages.packageIdRuleCount = 1;
	completePackages.packageFamilyNameRuleCount = 1;
	completePackages.missingPackageRules.push_back(
	    {.ruleId = complete.Id(3),
	     .name = complete.Name(3),
	     .reference = PackageReference::PackageId,
	     .package = L"S-1-15-2-1",
	     .packageIdentity = completeRules[3].package_identity,
	     .ruleText = complete.Text(3)});
	completePackages.missingPackageRules.push_back(
	    {.ruleId = complete.Id(4),
	     .name = complete.Name(4),
	     .reference = PackageReference::PackageFamilyName,
	     .package = L"Missing.App_8wekyb3d8bbwe",
	     .packageIdentity = completeRules[4].package_identity,
	     .ruleText = complete.Text(4)});
	UserOwnerAnalysis completeOwners;
	completeOwners.localProfileCheck = LocalProfileCheck::Completed;
	completeOwners.localUserOwnerRuleCount = 2;
	completeOwners.unresolvedSidRules.push_back(
	    {.ruleId = complete.Id(5),
	     .name = complete.Name(5),
	     .localUserOwnerSid = L"S-1-5-21-1-2-3-1001",
	     .reason = UserOwnerResolveFailure::AccountLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_NONE_MAPPED),
	     .ruleText = complete.Text(5)});
	completeOwners.missingLocalProfileRules.push_back(
	    {.ruleId = complete.Id(6),
	     .name = complete.Name(6),
	     .localUserOwnerSid = L"S-1-5-21-1-2-3-1002",
	     .domain = L"CONTOSO",
	     .user = L"alice",
	     .ruleText = complete.Text(6)});
	// the rule with no ID is ranked with a null ID
	const RankedRuleName sharedName{
	    .ruleName = L"dup",
	    .ruleCount = 2,
	    .filterCount = 4,
	    .filterConditionCount = 8,
	    .ruleIds = {complete.Id(7), complete.Id(8)}};
	const RankedRuleName noIdName{
	    .ruleName = L"service rule",
	    .ruleCount = 1,
	    .filterCount = 2,
	    .filterConditionCount = 0,
	    .ruleIds = {nullptr}};
	DuplicateAnalysis completeDuplicates;
	completeDuplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = completeRules.begin() + 7, .duplicate_rule_end = completeRules.end(), .nameCount = 1});
	completeDuplicates.duplicateRuleCount = 2;
	for (const bool verbose : {false, true})
	{
		FilterRankings completeRankings;
		completeRankings.limit = verbose ? 10 : 3;
		completeRankings.byFilterCount = {sharedName, noIdName};
		completeRankings.byFilterConditionCount = {sharedName};
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		WriteProductionOrderStoresJson(
		    completeStores,
		    verbose,
		    nullptr,
		    [&](size_t index)
		    {
			    if (index != AppIsoStoreIndex)
			    {
				    return false;
			    }
			    WriteFirewallRuleStatusJson(
			        complete.policy,
			        7,
			        completeCategories,
			        command,
			        RuleStatusAnalysis::Performed);
			    WriteRuleTextResolutionFailuresJson(complete.policy, completeFailures, command);
			    WritePropertyFailuresJson(complete.policy, completePropertyFailures, command);
			    WriteApplicationAnalysisJson(complete.policy, completeApplications, command);
			    WritePackageAnalysisJson(complete.policy, completePackages, command);
			    WriteUserOwnerAnalysisJson(complete.policy, completeOwners, command);
			    WriteFilterRankingsJson(complete.policy, completeRankings, command);
			    WriteDuplicateAnalysisJson(complete.policy, completeDuplicates, command);
			    return true;
		    });
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-complete-verbose" : L"analyze-rules-production-complete-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto stores = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(stores) == AllProductionOrderStoreNames,
		    "G1(a): the report does not have the ten stores in production order.");
		const auto store = stores.GetAt(AppIsoStoreIndex).GetObject();
		const auto rankingIds = store.GetNamedObject(L"filterRankings").GetNamedArray(L"byFilterCount");
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"completed" &&
		        statusOf(report.GetNamedArray(L"results").GetAt(0).GetObject()) == L"completed" &&
		        statusOf(stores.GetAt(RsopStoreIndex).GetObject()) == L"not_present" &&
		        statusOf(store) == L"completed" && store.GetNamedArray(L"diagnostics").Size() == 0,
		    "G1(a): a production-order report with every finding kind is not completed.");
		for (uint32_t index = 0; index < stores.Size(); ++index)
		{
			const auto emptyStore = stores.GetAt(index).GetObject();
			Check(
			    index == RsopStoreIndex || index == AppIsoStoreIndex ||
			        (statusOf(emptyStore) == L"completed" && emptyStore.GetNamedNumber(L"ruleCount") == 0 &&
			         !emptyStore.HasKey(L"diagnostics")),
			    "G1(a): a store with no rules is not completed with a ruleCount of 0 and no diagnostics.");
		}
		for (const auto* section :
		     {L"applicationAnalysis", L"packageAnalysis", L"userOwnerAnalysis", L"filterRankings", L"duplicateAnalysis"})
		{
			Check(statusOf(store.GetNamedObject(section)) == L"completed", "G1(a): a store section is not completed.");
		}
		Check(
		    store.GetNamedArray(L"ruleTextResolutionFailures").Size() == 0 &&
		        store.GetNamedArray(L"propertyFailures").Size() == 0 &&
		        store.GetNamedObject(L"duplicateAnalysis").GetNamedNumber(L"duplicateRuleCount") == 2 &&
		        store.GetNamedObject(L"userOwnerAnalysis").GetNamedString(L"localProfileCheck") == L"completed" &&
		        store.GetNamedObject(L"filterRankings").GetNamedNumber(L"limit") == (verbose ? 10 : 3),
		    "G1(a): the failure lists, duplicates, local profile check or ranking limit is not the one written.");
		if (verbose)
		{
			Check(
			    rankingIds.Size() == 2 &&
			        rankingIds.GetAt(1).GetObject().GetNamedArray(L"ruleIds").GetAt(0).ValueType() == JsonValueType::Null,
			    "G1(a): the ranking of the rule with no ID does not have a null ID.");
		}
	}

	// a rule name that could not be resolved is the store's only failure; the rule is one of a duplicate set, so the
	// duplicate analysis writes an entry for it
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> textStores;
		AddProductionOrderStores(textStores);
		textStores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		textStores[AppIsoStoreIndex].Add(L"{g1-text-bad}", L"@bad", FW_RULE_STATUS_OK);
		textStores[AppIsoStoreIndex].Add(L"{g1-text-good}", L"Good rule", FW_RULE_STATUS_OK);
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		WriteProductionOrderStoresJson(
		    textStores,
		    verbose,
		    nullptr,
		    [](size_t)
		    {
			    return false;
		    });
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-rule-text-verbose" : L"analyze-rules-production-rule-text-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto store = GetProductionOrderStores(report).GetAt(AppIsoStoreIndex).GetObject();
		const auto failures = store.GetNamedArray(L"ruleTextResolutionFailures");
		const auto duplicates = store.GetNamedObject(L"duplicateAnalysis");
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" && statusOf(result) == L"partial" &&
		        GetDiagnosticCodes(result).empty() && statusOf(store) == L"partial" &&
		        GetDiagnosticCodes(store).empty() && failures.Size() == 1 &&
		        failures.GetAt(0).GetObject().GetNamedString(L"ruleId") == L"{g1-text-bad}" &&
		        store.GetNamedArray(L"propertyFailures").Size() == 0,
		    "G1: a store whose only failure is a rule name is not partial through its failure list, with the "
		    "result and run partial and no new diagnostic.");
		Check(
		    statusOf(duplicates) == L"partial" && GetDiagnosticCodes(duplicates).empty() &&
		        duplicates.GetNamedNumber(L"duplicateRuleCount") == 2,
		    "G1: a duplicate set with a rule whose name failed is not partial, with no diagnostic.");
		for (const auto* section :
		     {L"applicationAnalysis", L"packageAnalysis", L"userOwnerAnalysis", L"filterRankings"})
		{
			Check(
			    statusOf(store.GetNamedObject(section)) == L"completed",
			    "G1: a section with no entry for the rule whose name failed is not completed.");
		}
		if (verbose)
		{
			const auto rules = duplicates.GetNamedArray(L"duplicateSets").GetAt(0).GetObject().GetNamedArray(L"rules");
			bool hasNameResolution = false;
			for (const auto& rule : rules)
			{
				hasNameResolution = hasNameResolution || rule.GetObject().HasKey(L"nameResolution");
			}
			Check(hasNameResolution, "G1: the verbose duplicate set does not have the entry with nameResolution.");
		}
	}

	// (b) a Group Policy store stopped before its record, then a degraded Application-Isolation store stopped at
	// check_duplicates; the Public profile has a diagnostic
	std::deque<ProductionOrderStore> degradedStores;
	AddProductionOrderStores(degradedStores);
	degradedStores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
	auto& stoppedGpo = degradedStores[GroupPolicyStoreIndex];
	stoppedGpo.Add(L"{g1-gpo}", L"Gpo rule", FW_RULE_STATUS_OK);
	auto& degraded = degradedStores[AppIsoStoreIndex];
	degraded.Add(L"{g1-unchecked}", L"Unchecked rule", FW_RULE_STATUS_OK, L"%TEST%\\app.exe");
	degraded.Add(L"{g1-family}", L"Family rule", FW_RULE_STATUS_OK);
	ApplicationAnalysis degradedApplications;
	degradedApplications.applicationRuleCount = 1;
	degradedApplications.uncheckedApplicationRules.push_back(
	    {.ruleId = degraded.Id(0),
	     .name = degraded.Name(0),
	     .application = L"%TEST%\\app.exe",
	     .reason = ApplicationFindingReason::EnvironmentExpansionFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY),
	     .ruleText = degraded.Text(0)});
	PackageAnalysis degradedPackages;
	degradedPackages.packageFamilyNameRuleCount = 1;
	degradedPackages.sidFailures = {
	    {L"Bad.Family_x", PackageNameKind::FamilyName, E_INVALIDARG},
	    {L"Bad.Full_1.0.0.0_x64__x", PackageNameKind::FullName, E_INVALIDARG},
	    {L"Bad.Convert_x", PackageNameKind::FamilyName, E_OUTOFMEMORY, AppContainerSidStep::ConvertSidToString}};
	UserOwnerAnalysis degradedOwners;
	degradedOwners.localProfileCheck = LocalProfileCheck::Failed;
	degradedOwners.localProfilesReadResult = E_ACCESSDENIED;
	degradedOwners.localProfilesReadOperation = L"RegEnumKeyExW";
	FirewallProfileData unreadPublic = MakeCollectedProfile(L"Public");
	unreadPublic.blockAllInboundTraffic.reset();
	unreadPublic.diagnostics.push_back(
	    {.property = L"blockAllInboundTraffic",
	     .operation = L"INetFwPolicy2::get_BlockAllInboundTraffic",
	     .message = L"Could not read the Shields-Up setting.",
	     .error = E_ACCESSDENIED});
	for (const bool verbose : {false, true})
	{
		FilterRankings degradedRankings;
		degradedRankings.filtersLoadResult = E_ACCESSDENIED;
		degradedRankings.filtersLoadOperation = L"FwpmFilterEnum0";
		degradedRankings.limit = verbose ? 10 : 3;
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		WriteFirewallProfileJson(MakeCollectedProfile(L"Domain"), command);
		WriteFirewallProfileJson(MakeCollectedProfile(L"Private"), command);
		WriteFirewallProfileJson(unreadPublic, command);
		WriteProductionOrderStoresJson(
		    degradedStores,
		    verbose,
		    nullptr,
		    [&](size_t index)
		    {
			    if (index == GroupPolicyStoreIndex)
			    {
				    WriteStoreInterruptedJson(
				        stoppedGpo.policy,
				        command,
				        L"check_rule_status",
				        E_OUTOFMEMORY,
				        "bad allocation");
				    return true;
			    }
			    if (index != AppIsoStoreIndex)
			    {
				    return false;
			    }
			    WriteFirewallRuleStatusJson(degraded.policy, 2, {}, command, RuleStatusAnalysis::Performed);
			    WriteRuleTextResolutionFailuresJson(
			        degraded.policy,
			        GetRuleTextResolutionFailures(degraded.policy.normalizedRules),
			        command);
			    WritePropertyFailuresJson(
			        degraded.policy,
			        GetPropertyFailures(degraded.policy.normalizedRules, PropertyFailureScope::PackageId),
			        command);
			    WriteApplicationAnalysisJson(degraded.policy, degradedApplications, command);
			    WritePackageAnalysisJson(degraded.policy, degradedPackages, command);
			    WriteUserOwnerAnalysisJson(degraded.policy, degradedOwners, command);
			    WriteFilterRankingsJson(degraded.policy, degradedRankings, command);
			    WriteStoreInterruptedJson(degraded.policy, command, L"check_duplicates", E_OUTOFMEMORY, nullptr);
			    return true;
		    });
		FinishTestReport(
		    E_OUTOFMEMORY,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-degraded-verbose" : L"analyze-rules-production-degraded-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto stores = GetProductionOrderStores(report);
		const auto gpo = stores.GetAt(GroupPolicyStoreIndex).GetObject();
		const auto store = stores.GetAt(AppIsoStoreIndex).GetObject();
		const auto profiles =
		    report.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedObject(L"data").GetNamedArray(L"firewallProfiles");
		Check(
		    GetProductionOrderStoreNames(stores) == AllProductionOrderStoreNames,
		    "G1(b): the report does not have the ten stores in production order.");
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" &&
		        statusOf(report.GetNamedArray(L"results").GetAt(0).GetObject()) == L"partial" &&
		        statusOf(profiles.GetAt(2).GetObject()) == L"partial",
		    "G1(b): a report with degraded sections, interrupted stores and an unread profile is not partial.");
		Check(
		    statusOf(gpo) == L"failed" &&
		        GetDiagnosticCodes(gpo) == std::vector<std::wstring>{L"store_analysis_interrupted"},
		    "G1(b): a store stopped before its record is not a failed record with one store_analysis_interrupted.");
		Check(
		    statusOf(store) == L"partial" &&
		        GetDiagnosticCodes(store) == std::vector<std::wstring>{L"store_analysis_interrupted"} &&
		        !store.HasKey(L"duplicateAnalysis"),
		    "G1(b): a store stopped at check_duplicates is not partial, or has a section after the stop.");
		Check(
		    statusOf(store.GetNamedObject(L"applicationAnalysis")) == L"partial" &&
		        statusOf(store.GetNamedObject(L"packageAnalysis")) == L"partial" &&
		        statusOf(store.GetNamedObject(L"filterRankings")) == L"failed" &&
		        GetDiagnosticCodes(store.GetNamedObject(L"packageAnalysis")) ==
		            std::vector<std::wstring>{
		                L"app_container_sid_not_derived",
		                L"app_container_sid_not_derived",
		                L"app_container_sid_not_derived"} &&
		        GetDiagnosticCodes(store.GetNamedObject(L"userOwnerAnalysis")) ==
		            std::vector<std::wstring>{L"local_profiles_not_read"} &&
		        GetDiagnosticCodes(store.GetNamedObject(L"filterRankings")) ==
		            std::vector<std::wstring>{L"wfp_filters_not_loaded"},
		    "G1(b): a degraded section does not have its status or diagnostic.");
	}

	// (c) the profile query failed after one profile, then a Local store whose packages were not loaded
	std::deque<ProductionOrderStore> profileFailureStores;
	AddProductionOrderStores(profileFailureStores);
	profileFailureStores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
	auto& local = profileFailureStores[LocalStoreIndex];
	local.Add(L"{g1-local}", L"Local rule", FW_RULE_STATUS_OK);
	PackageAnalysis packagesNotLoaded;
	packagesNotLoaded.packagesLoadResult = E_ACCESSDENIED;
	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		WriteFirewallProfileJson(MakeCollectedProfile(L"Domain"), command);
		RecordProfileJsonFailure(command, E_ACCESSDENIED, L"IWbemServices::ExecQuery", "Profiles could not be read.");
		WriteProductionOrderStoresJson(
		    profileFailureStores,
		    verbose,
		    nullptr,
		    [&](size_t index)
		    {
			    if (index != LocalStoreIndex)
			    {
				    return false;
			    }
			    WriteFirewallRuleStatusJson(local.policy, 1, {}, command, RuleStatusAnalysis::Performed);
			    WriteRuleTextResolutionFailuresJson(
			        local.policy,
			        GetRuleTextResolutionFailures(local.policy.normalizedRules),
			        command);
			    WritePropertyFailuresJson(
			        local.policy,
			        GetPropertyFailures(local.policy.normalizedRules, PropertyFailureScope::PackageId),
			        command);
			    WriteApplicationAnalysisJson(local.policy, ApplicationAnalysis{}, command);
			    WritePackageAnalysisJson(local.policy, packagesNotLoaded, command);
			    WriteUserOwnerAnalysisJson(local.policy, UserOwnerAnalysis{}, command);
			    WriteFilterRankingsJson(local.policy, FilterRankings{.limit = verbose ? 10u : 3u}, command);
			    WriteDuplicateAnalysisJson(local.policy, DuplicateAnalysis{}, command);
			    return true;
		    });
		FinishTestReport(
		    E_ACCESSDENIED,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-profile-failure-verbose"
		            : L"analyze-rules-production-profile-failure-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto store = GetProductionOrderStores(report).GetAt(LocalStoreIndex).GetObject();
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" && statusOf(result) == L"partial" &&
		        GetDiagnosticCodes(result) == std::vector<std::wstring>{L"firewall_profile_collection_failed"} &&
		        result.GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").Size() == 1,
		    "G1(c): a profile failure after one profile, with stores collected, does not make the result partial.");
		Check(
		    statusOf(store) == L"partial" && statusOf(store.GetNamedObject(L"packageAnalysis")) == L"failed" &&
		        GetDiagnosticCodes(store.GetNamedObject(L"packageAnalysis")) ==
		            std::vector<std::wstring>{L"app_packages_not_loaded"},
		    "G1(c): a store whose packages were not loaded does not have a failed packageAnalysis, rolled up to a "
		    "partial store.");
	}

	// (d) the profile query failed before any profile, and no store was loaded: RSOP is not present and every other
	// store failed to load, each naming the API its load failed in (or load_firewall_rules when none was recorded)
	const std::array<PCWSTR, 5>
	    loadOperations{L"FWOpenPolicyStore", L"FWEnumFirewallRules", L"LoadLibraryW", L"GetProcAddress", nullptr};
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> unloadedStores;
		AddProductionOrderStores(unloadedStores);
		for (size_t index = 0; index < unloadedStores.size(); ++index)
		{
			unloadedStores[index].policy.load_result = E_ACCESSDENIED;
			unloadedStores[index].policy.load_operation = loadOperations[index % loadOperations.size()];
		}
		unloadedStores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		RecordProfileJsonFailure(command, E_ACCESSDENIED, L"IWbemServices::ExecQuery", "Profiles could not be read.");
		WriteProductionOrderStoresJson(
		    unloadedStores,
		    verbose,
		    nullptr,
		    [](size_t)
		    {
			    return false;
		    });
		FinishTestReport(
		    E_ACCESSDENIED,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-no-store-collected-verbose"
		            : L"analyze-rules-production-no-store-collected-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto stores = GetProductionOrderStores(report);
		for (uint32_t index = 0; index < stores.Size(); ++index)
		{
			Check(
			    statusOf(stores.GetAt(index).GetObject()) == (index == RsopStoreIndex ? L"not_present" : L"failed"),
			    "G1(d): a store that was not loaded is not failed, or RSOP is not not_present.");
			if (index != RsopStoreIndex)
			{
				const auto* expected = loadOperations[index % loadOperations.size()];
				const auto diagnostic =
				    stores.GetAt(index).GetObject().GetNamedArray(L"diagnostics").GetAt(0).GetObject();
				Check(
				    diagnostic.GetNamedString(L"code") == L"firewall_store_collection_unavailable" &&
				        diagnostic.GetNamedString(L"operation") == (expected ? expected : L"load_firewall_rules"),
				    "G1(d): a store that was not loaded does not name the API its load failed in.");
			}
		}
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"failed" && statusOf(result) == L"failed" &&
		        GetDiagnosticCodes(result) == std::vector<std::wstring>{L"firewall_profile_collection_failed"},
		    "G1(d): a profile failure with no profile and no store collected does not make the result and run failed.");
	}
}

//
// TestCleanRulesProductionOrderJson
//
// Gap fill G2: -clean-rules reports of all ten stores, written in the order ProcessFirewallRules writes them
// (FirewallRules.cpp:1140-1365), in summary and verbose: a cleaned Local store with each deletion kind and one failed
// deletion, a Group Policy store skipped because it cannot be modified locally, and an Application-Isolation store
// whose cleanup was interrupted at delete_duplicates. Every finding and action follows from its rule: the missing
// application was not found and the rule deleted, the owner is not a SID string, and the owner with no local profile
// resolved to an account and the rule deleted. A second pair has one failed deletion and no other failure.
//
static void
TestCleanRulesProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::CleanRules;
	const auto arguments = [](bool verbose)
	{
		return verbose ? std::vector<PCWSTR>{L"-clean-rules", L"-verbose"} : std::vector<PCWSTR>{L"-clean-rules"};
	};
	const auto statusOf = [](const JsonObject& object)
	{
		return std::wstring(object.GetNamedString(L"status"));
	};
	const auto recordOf = [](const NormalizedFirewallRule& rule, DeletionOutcome outcome, HRESULT error = S_OK)
	{
		auto record = GetRuleDeletionRecord(rule);
		record.outcome = outcome;
		record.error = error;
		return record;
	};
	// the stores written by WriteProductionOrderStoreJson have no rules, or cannot be modified, so nothing is read
	// or deleted
	std::wistringstream noInput;
	const ProductionOrderCleanup noCleanup{
	    .input = noInput,
	    .deleteRule = [](PCWSTR) -> DWORD
	    {
		    return ERROR_SUCCESS;
	    }};

	std::deque<ProductionOrderStore> stores;
	AddProductionOrderStores(stores);
	auto& local = stores[LocalStoreIndex];
	local.Add(L"{g2-app}", L"Missing app rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(1));
	local.Add(L"{g2-owner}", L"Owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
	local.Add(L"{g2-dup-a}", L"Dup", FW_RULE_STATUS_OK);
	local.Add(L"{g2-dup-b}", L"Dup", FW_RULE_STATUS_OK);
	SetApplicationLookupFailure(local, 0, L"C:\\missing\\app.exe", HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
	SetOwnerLookupFailure(
	    local,
	    1,
	    L"not-a-sid",
	    UserOwnerResolveFailure::InvalidSidString,
	    HRESULT_FROM_WIN32(ERROR_INVALID_SID));
	auto& localRules = local.policy.normalizedRules;
	localRules[0].is_rule_deleted = true;
	ApplicationAnalysis localApplications;
	localApplications.applicationRuleCount = 1;
	localApplications.missingApplicationRules.push_back(
	    {.ruleId = local.Id(0),
	     .name = local.Name(0),
	     .application = L"C:\\missing\\app.exe",
	     .reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	     .ruleText = local.Text(0)});
	UserOwnerAnalysis localOwners;
	localOwners.localUserOwnerRuleCount = 1;
	localOwners.unresolvedSidRules.push_back(
	    {.ruleId = local.Id(1),
	     .name = local.Name(1),
	     .localUserOwnerSid = L"not-a-sid",
	     .reason = UserOwnerResolveFailure::InvalidSidString,
	     .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID),
	     .ruleText = local.Text(1)});
	DuplicateAnalysis localDuplicates;
	localDuplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = localRules.begin() + 2, .duplicate_rule_end = localRules.end(), .nameCount = 1});
	localDuplicates.duplicateRuleCount = 2;
	StoreCleanup localCleanup;
	localCleanup.actions.push_back(
	    {.reason = CleanupReason::MissingApplication,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {recordOf(localRules[0], DeletionOutcome::Succeeded)}});
	localCleanup.actions.push_back(
	    {.reason = CleanupReason::UnresolvedUserOwner,
	     .decision = CleanupDecision::No,
	     .rules = {recordOf(localRules[1], DeletionOutcome::NotAttempted)}});
	localCleanup.actions.push_back(
	    {.reason = CleanupReason::Duplicate,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules =
	         {recordOf(localRules[2], DeletionOutcome::Kept),
	          recordOf(localRules[3], DeletionOutcome::Failed, HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))},
	     .keptRuleIndex = 0});

	stores[GroupPolicyStoreIndex].Add(L"{g2-gpo}", L"Gpo rule", FW_RULE_STATUS_OK);

	auto& appIso = stores[AppIsoStoreIndex];
	appIso.Add(L"{g2-profile}", L"Profile rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(1));
	appIso.Add(L"{g2-iso-dup-a}", L"Iso dup", FW_RULE_STATUS_OK);
	appIso.Add(L"{g2-iso-dup-b}", L"Iso dup", FW_RULE_STATUS_OK);
	SetResolvedOwner(appIso, 0, L"S-1-5-21-1-2-3-1002", L"alice");
	auto& appIsoRules = appIso.policy.normalizedRules;
	appIsoRules[0].is_rule_deleted = true;
	UserOwnerAnalysis appIsoOwners;
	appIsoOwners.localProfileCheck = LocalProfileCheck::Completed;
	appIsoOwners.localUserOwnerRuleCount = 1;
	appIsoOwners.missingLocalProfileRules.push_back(
	    {.ruleId = appIso.Id(0),
	     .name = appIso.Name(0),
	     .localUserOwnerSid = L"S-1-5-21-1-2-3-1002",
	     .domain = L"CONTOSO",
	     .user = L"alice",
	     .ruleText = appIso.Text(0)});
	DuplicateAnalysis appIsoDuplicates;
	appIsoDuplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = appIsoRules.begin() + 1, .duplicate_rule_end = appIsoRules.end(), .nameCount = 1});
	appIsoDuplicates.duplicateRuleCount = 2;
	// the error stopped DeleteDuplicateRules before it recorded the duplicate action
	StoreCleanup appIsoCleanup;
	appIsoCleanup.actions.push_back(
	    {.reason = CleanupReason::MissingLocalProfile,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {recordOf(appIsoRules[0], DeletionOutcome::Succeeded)}});

	// writes the sections of an analyzed store by hand, as WriteProductionOrderStoreJson writes them
	const auto writeAnalyzedStore = [&](ProductionOrderStore& store,
	                                    size_t ruleCount,
	                                    const ApplicationAnalysis& applications,
	                                    const UserOwnerAnalysis& owners,
	                                    const DuplicateAnalysis& duplicates,
	                                    bool verbose)
	{
		auto& rules = store.policy.normalizedRules;
		WriteFirewallRuleStatusJson(store.policy, ruleCount, {}, command, RuleStatusAnalysis::Performed);
		WriteRuleTextResolutionFailuresJson(store.policy, GetRuleTextResolutionFailures(rules), command);
		WritePropertyFailuresJson(store.policy, GetPropertyFailures(rules, PropertyFailureScope::PackageId), command);
		WriteApplicationAnalysisJson(store.policy, applications, command);
		WritePackageAnalysisJson(store.policy, PackageAnalysis{}, command);
		WriteUserOwnerAnalysisJson(store.policy, owners, command);
		WritePropertyFailuresJson(
		    store.policy,
		    GetPropertyFailures(rules, PropertyFailureScope::DeletedRuleLocalUserOwner),
		    command);
		WriteFilterRankingsJson(store.policy, FilterRankings{.limit = verbose ? 10u : 3u}, command);
		WriteDuplicateAnalysisJson(store.policy, duplicates, command);
	};

	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		WriteProductionOrderStoresJson(
		    stores,
		    verbose,
		    &noCleanup,
		    [&](size_t index)
		    {
			    if (index == LocalStoreIndex)
			    {
				    writeAnalyzedStore(local, 4, localApplications, localOwners, localDuplicates, verbose);
				    WriteCleanupJson(local.policy, localCleanup, command, S_OK);
				    return true;
			    }
			    if (index == AppIsoStoreIndex)
			    {
				    writeAnalyzedStore(appIso, 3, ApplicationAnalysis{}, appIsoOwners, appIsoDuplicates, verbose);
				    WriteCleanupJson(appIso.policy, appIsoCleanup, command, E_ACCESSDENIED);
				    WriteStoreInterruptedJson(appIso.policy, command, L"delete_duplicates", E_ACCESSDENIED, nullptr);
				    return true;
			    }
			    return false;
		    });

		FinishTestReport(
		    E_ACCESSDENIED,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"clean-rules-production-verbose" : L"clean-rules-production-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" && statusOf(result) == L"partial" &&
		        GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "G2: a -clean-rules report of the ten stores with an interrupted cleanup is not partial.");

		const auto cleaned = storesJson.GetAt(LocalStoreIndex).GetObject();
		const auto cleanedSection = cleaned.GetNamedObject(L"cleanup");
		const auto actions = cleanedSection.GetNamedArray(L"actions");
		std::vector<std::wstring> kinds;
		for (const auto& action : actions)
		{
			kinds.emplace_back(action.GetObject().GetNamedString(L"action"));
		}
		Check(
		    kinds == std::vector<std::wstring>{L"delete_rule", L"delete_rule", L"delete_duplicates"},
		    "G2: the cleaned store does not have a delete_rule action for each finding and a delete_duplicates "
		    "action.");
		Check(
		    statusOf(cleaned) == L"partial" && statusOf(cleanedSection) == L"partial" &&
		        !cleanedSection.HasKey(L"diagnostics") && GetDiagnosticCodes(cleaned).empty() &&
		        cleanedSection.GetNamedObject(L"counts").GetNamedNumber(L"failedCount") == 1,
		    "G2: the cleanup with a failed deletion is not partial without a diagnostic, rolled up to its store.");
		Check(
		    cleaned.GetNamedArray(L"propertyFailures").Size() == 0 &&
		        statusOf(cleaned.GetNamedObject(L"userOwnerAnalysis")) == L"completed",
		    "G2: an owner that is not a SID string is not an expected outcome, with no property failure.");

		const auto skipped = storesJson.GetAt(GroupPolicyStoreIndex).GetObject();
		Check(
		    statusOf(skipped) == L"skipped" &&
		        skipped.GetNamedString(L"reason") == L"store_cannot_be_modified_locally" &&
		        !skipped.HasKey(L"cleanup") && !skipped.HasKey(L"diagnostics"),
		    "G2: the Group Policy store is not skipped with its reason and no diagnostics.");

		const auto interrupted = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		const auto interruptedSection = interrupted.GetNamedObject(L"cleanup");
		Check(
		    statusOf(interrupted) == L"partial" && statusOf(interruptedSection) == L"partial" &&
		        GetDiagnosticCodes(interruptedSection) == std::vector<std::wstring>{L"cleanup_interrupted"} &&
		        GetDiagnosticCodes(interrupted) == std::vector<std::wstring>{L"store_analysis_interrupted"} &&
		        interruptedSection.GetNamedArray(L"actions").Size() == 1,
		    "G2: the interrupted cleanup is not partial with cleanup_interrupted after its one action.");

		const auto summary = result.GetNamedObject(L"data").GetNamedObject(L"cleanupSummary");
		const auto skippedStores = summary.GetNamedArray(L"skippedStores");
		Check(
		    summary.GetNamedNumber(L"cleanedStoreCount") == 2 && skippedStores.Size() == 1 &&
		        skippedStores.GetAt(0).GetObject().GetNamedString(L"store") == L"group_policy",
		    "G2: cleanupSummary does not count the two cleaned stores and list the skipped one.");
	}

	// one failed deletion of a duplicate is the only failure: the cleanup, store, result and run are partial
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> failedStores;
		AddProductionOrderStores(failedStores);
		failedStores[LocalStoreIndex].Add(L"{g2f-dup-a}", L"Dup", FW_RULE_STATUS_OK);
		failedStores[LocalStoreIndex].Add(L"{g2f-dup-b}", L"Dup", FW_RULE_STATUS_OK);
		std::wistringstream input(L"y\n");
		std::vector<std::wstring> deleted;
		const ProductionOrderCleanup cleanup{
		    .input = input,
		    .deleteRule = [&deleted](PCWSTR ruleId) -> DWORD
		    {
			    deleted.emplace_back(ruleId);
			    return ERROR_ACCESS_DENIED;
		    }};
		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(outputPath, arguments(verbose));
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		WriteProductionOrderStoresJson(
		    failedStores,
		    verbose,
		    &cleanup,
		    [](size_t)
		    {
			    return false;
		    });
		Check(deleted.size() == 1, "The cleanup did not try to delete the one duplicate the answer approves.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"clean-rules-production-failed-deletion-verbose"
		            : L"clean-rules-production-failed-deletion-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto localJson = GetProductionOrderStores(report).GetAt(LocalStoreIndex).GetObject();
		const auto section = localJson.GetNamedObject(L"cleanup");
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" && statusOf(result) == L"partial" &&
		        statusOf(localJson) == L"partial" && GetDiagnosticCodes(localJson).empty() &&
		        statusOf(section) == L"partial" && !section.HasKey(L"diagnostics") &&
		        section.GetNamedObject(L"counts").GetNamedNumber(L"failedCount") == 1,
		    "A cleanup whose only failure is a failed deletion is not partial without a diagnostic, rolled up to the "
		    "store, result and run.");
		for (const auto* name :
		     {L"applicationAnalysis",
		      L"packageAnalysis",
		      L"userOwnerAnalysis",
		      L"filterRankings",
		      L"duplicateAnalysis"})
		{
			Check(
			    statusOf(localJson.GetNamedObject(name)) == L"completed",
			    "A section of the store with only a failed deletion is not completed.");
		}
	}
}

//
// TestProfileDiagnosticsProductionOrderJson
//
// Behavior 10: an -analyze-rules report whose profile has the two diagnostics ReadFirewallProfileProperty
// records (FirewallRules.cpp:921-965), an unrecognized value and a failed read, written as ProcessFirewallPolicy
// and ProcessFirewallRules write them, in summary and verbose. The Local store has no rules, so production writes
// its record without analysis and stops there. A second pair has a profile whose Name could not be read, so its name
// and Shields-Up setting are null, with an unrecognized Enabled code and unconfigured default actions, and a profile
// that is off.
//
static void
TestProfileDiagnosticsProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	auto domain = MakeCollectedProfile(L"Domain");
	domain.defaultInboundAction = 7;
	domain.diagnostics.push_back(
	    {.property = L"defaultInboundAction",
	     .operation = L"IWbemClassObject::Get",
	     .message = L"The policy value is not recognized; its raw code is preserved.",
	     .sourceProperty = L"DefaultInboundAction",
	     .unknownValue = 7});
	domain.allowUserPorts.reset();
	domain.diagnostics.push_back(
	    {.property = L"allowUserPorts",
	     .operation = L"IWbemClassObject::Get",
	     .message = L"Could not read firewall profile property AllowUserPorts.",
	     .sourceProperty = L"AllowUserPorts",
	     .error = E_ACCESSDENIED});
	ProductionOrderStore emptyLocal(FW_STORE_TYPE_LOCAL, "Local");
	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		WriteFirewallProfileJson(domain, command);
		WriteFirewallProfileJson(MakeCollectedProfile(L"Private"), command);
		WriteFirewallProfileJson(MakeCollectedProfile(L"Public"), command);
		WriteFirewallRuleStatusJson(emptyLocal.policy, 0, {}, command, RuleStatusAnalysis::NotPerformed);
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-profile-values-verbose"
		            : L"analyze-rules-production-profile-values-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto profile =
		    result.GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").GetAt(0).GetObject();
		const auto diagnostics = profile.GetNamedArray(L"diagnostics");
		Check(
		    profile.GetNamedString(L"status") == L"partial" && result.GetNamedString(L"status") == L"partial" &&
		        GetDiagnosticCodes(profile) ==
		            std::vector<std::wstring>{L"unknown_policy_value", L"policy_property_read_failed"},
		    "A profile with an unrecognized value and a failed read does not have both diagnostics.");
		const auto unknown = diagnostics.GetAt(0).GetObject();
		Check(
		    unknown.GetNamedString(L"severity") == L"warning" && !unknown.HasKey(L"error") &&
		        unknown.GetNamedObject(L"subject").GetNamedNumber(L"value") == 7 &&
		        unknown.GetNamedObject(L"subject").GetNamedString(L"sourceProperty") == L"DefaultInboundAction" &&
		        unknown.GetNamedObject(L"subject").GetNamedString(L"profile") == L"domain",
		    "The unknown_policy_value diagnostic does not have its value, source property and profile.");
		const auto local = GetProductionOrderStores(report).GetAt(0).GetObject();
		Check(
		    local.GetNamedString(L"status") == L"completed" && local.GetNamedNumber(L"ruleCount") == 0 &&
		        !local.HasKey(L"ruleDetails"),
		    "A Local store with no rules is not a completed record with no analysis.");
	}

	// a profile whose Name could not be read, so ReadShieldsUp fails with E_INVALIDARG in
	// resolve_firewall_profile_type before it creates INetFwPolicy2, with an unrecognized Enabled code and
	// unconfigured default actions; the diagnostics are in the order ProcessFirewallPolicy reads the properties. The
	// Private profile's Shields-Up read failed creating INetFwPolicy2, so it names CoCreateInstance(NetFwPolicy2)
	// rather than the get_BlockAllInboundTraffic call it never made.
	auto unnamed = MakeCollectedProfile(L"Domain");
	unnamed.name.reset();
	unnamed.diagnostics.push_back(
	    {.property = L"profile",
	     .operation = L"IWbemClassObject::Get",
	     .message = L"Could not read firewall profile property Name.",
	     .sourceProperty = L"Name",
	     .error = E_ACCESSDENIED});
	unnamed.enabled = 3;
	unnamed.diagnostics.push_back(
	    {.property = L"enabled",
	     .operation = L"IWbemClassObject::Get",
	     .message = L"The policy value is not recognized; its raw code is preserved.",
	     .sourceProperty = L"Enabled",
	     .unknownValue = 3});
	unnamed.defaultInboundAction = 0;
	unnamed.defaultOutboundAction = 0;
	auto disabled = MakeCollectedProfile(L"Private");
	disabled.enabled = 0;
	disabled.blockAllInboundTraffic.reset();
	disabled.diagnostics.push_back(
	    {.property = L"blockAllInboundTraffic",
	     .operation = L"CoCreateInstance(NetFwPolicy2)",
	     .message = L"Could not read the Shields-Up setting.",
	     .error = REGDB_E_CLASSNOTREG});
	unnamed.blockAllInboundTraffic.reset();
	unnamed.diagnostics.push_back(
	    {.property = L"blockAllInboundTraffic",
	     .operation = L"resolve_firewall_profile_type",
	     .message = L"Could not read the Shields-Up setting.",
	     .error = E_INVALIDARG});
	for (const bool verbose : {false, true})
	{
		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		WriteFirewallProfileJson(unnamed, command);
		WriteFirewallProfileJson(disabled, command);
		WriteFirewallProfileJson(MakeCollectedProfile(L"Public"), command);
		ProductionOrderStore local(FW_STORE_TYPE_LOCAL, "Local");
		WriteProductionOrderStoreJson(local, verbose, ApplicationFileCheck::Completed, {}, nullptr);
		// a failed profile read is not an operation failure
		Check(SUCCEEDED(g_firstOperationFailure), "An unnamed profile recorded an operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-profile-unnamed-verbose"
		            : L"analyze-rules-production-profile-unnamed-summary",
		    CaptureClass::Conformance);
		const auto report = ReadJsonReport(outputPath);
		const auto profiles = report.GetNamedArray(L"results")
		                          .GetAt(0)
		                          .GetObject()
		                          .GetNamedObject(L"data")
		                          .GetNamedArray(L"firewallProfiles");
		const auto profile = profiles.GetAt(0).GetObject();
		Check(
		    profile.GetNamedValue(L"profile").ValueType() == JsonValueType::Null &&
		        profile.GetNamedValue(L"displayName").ValueType() == JsonValueType::Null &&
		        GetDiagnosticCodes(profile) ==
		            std::vector<std::wstring>{
		                L"policy_property_read_failed",
		                L"unknown_policy_value",
		                L"policy_property_read_failed"},
		    "A profile whose Name could not be read does not have a null name and its three diagnostics.");
		const auto shieldsUpOperation = [](const JsonObject& record)
		{
			const auto diagnostics = record.GetNamedArray(L"diagnostics");
			return diagnostics.GetAt(diagnostics.Size() - 1).GetObject().GetNamedString(L"operation");
		};
		Check(
		    shieldsUpOperation(profile) == L"resolve_firewall_profile_type" &&
		        shieldsUpOperation(profiles.GetAt(1).GetObject()) == L"CoCreateInstance(NetFwPolicy2)",
		    "A Shields-Up read failure does not name the step or API it failed in.");
		Check(
		    profile.GetNamedObject(L"enabled").GetNamedString(L"state") == L"unknown" &&
		        profile.GetNamedObject(L"defaultInboundAction").GetNamedString(L"state") == L"not_configured" &&
		        profile.GetNamedObject(L"defaultOutboundAction").GetNamedString(L"state") == L"not_configured" &&
		        profiles.GetAt(1).GetObject().GetNamedObject(L"enabled").GetNamedString(L"state") == L"false",
		    "A profile's off, unrecognized or unconfigured setting does not have its state.");
	}
}

//
// TestAnalyzeRulesAllStoresProductionOrderJson
//
// An -analyze-rules report of all ten stores, in summary and verbose, written as ProcessFirewallRules writes it
// (FirewallRules.cpp:1140-1365) by the 32-bit build on 64-bit Windows, which skips the application file check
// (FirewallRules.cpp:303-308). The RSOP store is not present and every store but Local has no rules. The Local rules
// have the ignored, runtime-error, semantic-error and an unknown status, a package ID set in the rule and one derived
// from a package family name that is not installed, and an application path with a per-user variable, which is reported missing with or
// without WOW64 (NormalizedFirewallRule.cpp:1447-1453).
//
static void
TestAnalyzeRulesAllStoresProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	// a status class bit that none of the six classes AnalyzeRuleStatus tests has
	// (FW_RULE_STATUS_ALL is 0xFFFF0000)
	constexpr auto unknownStatus = static_cast<FW_RULE_STATUS>(0x00400000);
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& local = stores[LocalStoreIndex];
		local.Add(L"{b-app}", L"App rule", FW_RULE_STATUS_OK, L"%HOMEPATH%\\app.exe", WithProtocol(2));
		local.Add(
		    L"{b-ignored}",
		    L"Ignored rule",
		    FW_RULE_STATUS_IGNORED,
		    nullptr,
		    [&local](FW_RULE& rule)
		    {
			    rule.wIpProtocol = 3;
			    rule.wszPackageId = local.Own(L"S-1-15-2-1-2-3-4-5-6-7");
		    });
		local.Add(L"{b-runtime}", L"Runtime rule", FW_RULE_STATUS_RUNTIME_ERROR, nullptr, WithProtocol(4));
		local.Add(
		    L"{b-semantic}",
		    L"Semantic rule",
		    FW_RULE_STATUS_SEMANTIC_ERROR_PORTS,
		    nullptr,
		    [&local](FW_RULE& rule)
		    {
			    rule.wIpProtocol = 5;
			    rule.wszPackageFamilyName = local.Own(L"Contoso.App_8wekyb3d8bbwe");
		    });
		local.Add(L"{b-unknown}", L"Unknown rule", unknownStatus, nullptr, WithProtocol(7));

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(
			    store,
			    verbose,
			    ApplicationFileCheck::SkippedWow64Redirection,
			    noFilters,
			    nullptr,
			    L"contoso.app_8wekyb3d8bbwe");
		}
		Check(SUCCEEDED(g_firstOperationFailure), "An analysis of all stores recorded an operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-production-all-stores-verbose" : L"analyze-rules-production-all-stores-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A report of all stores does not have the ten stores in production order.");
		for (uint32_t index = 1; index < storesJson.Size(); ++index)
		{
			const auto store = storesJson.GetAt(index).GetObject();
			Check(
			    index == RsopStoreIndex
			        ? store.GetNamedString(L"status") == L"not_present"
			        : store.GetNamedString(L"status") == L"completed" && store.GetNamedNumber(L"ruleCount") == 0,
			    "A store with no rules is not a completed record with a ruleCount of 0, or RSOP is not not_present.");
		}

		const auto localJson = storesJson.GetAt(LocalStoreIndex).GetObject();
		std::vector<std::wstring> categoryNames;
		std::vector<std::wstring> packageIdSources;
		for (const auto& category : localJson.GetNamedObject(L"ruleDetails").GetNamedArray(L"categories"))
		{
			categoryNames.emplace_back(category.GetObject().GetNamedString(L"category"));
			if (verbose)
			{
				for (const auto& rule : category.GetObject().GetNamedArray(L"rules"))
				{
					if (rule.GetObject().HasKey(L"packageIdSource"))
					{
						packageIdSources.emplace_back(rule.GetObject().GetNamedString(L"packageIdSource"));
					}
				}
			}
		}
		Check(
		    categoryNames == std::vector<std::wstring>{L"ignored", L"semantic_error", L"runtime_error", L"unknown"},
		    "The Local rules are not in the ignored, semantic_error, runtime_error and unknown categories.");
		Check(
		    !verbose || packageIdSources == std::vector<std::wstring>{L"rule", L"derived_from_family_name"},
		    "The verbose Local rules do not have a package ID from the rule and one derived from the family name.");
		const auto packages = localJson.GetNamedObject(L"packageAnalysis");
		Check(
		    !verbose || packages.GetNamedArray(L"missingPackageFamilyNameRules").Size() == 1,
		    "The verbose Local package analysis does not have the rule whose package family is not installed.");

		const auto applications = localJson.GetNamedObject(L"applicationAnalysis");
		Check(
		    applications.GetNamedString(L"status") == L"skipped" &&
		        applications.GetNamedString(L"reason") == L"wow64_redirection",
		    "The application analysis of a 32-bit build on 64-bit Windows is not skipped for wow64_redirection.");
	}
}

//
// TestLocalProfileNameFailureProductionOrderJson
//
// Item 14.0: an -analyze-rules report of all ten stores, in summary and verbose, written as ProcessFirewallRules
// writes it (FirewallRules.cpp:1140-1365) with the analysis modules production calls. The RSOP store is not
// present, and only the Application-Isolation store has rules. Its ProfileList has a key that resolves, a key whose
// account lookup fails, and a key that is not a SID string; the local profiles are built by BuildLocalProfiles, as
// CheckUnresolvedUserAccountRules builds them, with a fake resolver in place of ConvertStringSidToSidW and
// LookupAccountSidW. One rule is owned by the profile whose lookup failed, which still counts as a local profile;
// the other is owned by a SID with no profile.
//
static void
TestLocalProfileNameFailureProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	const auto profiles = BuildLocalProfiles(
	    {L"S-1-5-21-1-2-3-2001", L"S-1-5-21-1-2-3-2002", L"NotASid-2003"},
	    [](PCWSTR sid) -> std::optional<LocalProfileNameError>
	    {
		    if (std::wstring_view{sid} == L"S-1-5-21-1-2-3-2002")
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::AccountLookupFailed,
			        .error = HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE)};
		    }
		    if (std::wstring_view{sid} == L"NotASid-2003")
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::InvalidSidString,
			        .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID)};
		    }
		    return std::nullopt;
	    });
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& appIso = stores[AppIsoStoreIndex];
		appIso.Add(L"{n-profile}", L"Profile owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		appIso.Add(L"{n-no-profile}", L"No profile owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(3));
		// the owners are set after normalization so the report does not depend on account lookups
		const auto setOwner = [&appIso](size_t index, PCWSTR sid, PCWSTR user)
		{
			appIso.fwRules[index].wszLocalUserOwner = appIso.Own(sid);
			auto& rule = appIso.policy.normalizedRules[index];
			rule.successfully_resolved_user_name = true;
			rule.local_user_domain_name = L"CONTOSO";
			rule.local_user_owner_name = user;
		};
		setOwner(0, L"S-1-5-21-1-2-3-2002", L"alice");
		setOwner(1, L"S-1-5-21-1-2-3-2004", L"bob");

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(
			    store,
			    verbose,
			    ApplicationFileCheck::Completed,
			    noFilters,
			    nullptr,
			    {},
			    &profiles);
		}
		Check(SUCCEEDED(g_firstOperationFailure), "A local profile name failure recorded an operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-local-profile-name-not-resolved-verbose"
		            : L"analyze-rules-local-profile-name-not-resolved-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A report of all stores does not have the ten stores in production order.");
		const auto appIsoJson = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		const auto owners = appIsoJson.GetNamedObject(L"userOwnerAnalysis");
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"completed" &&
		        report.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"completed" &&
		        appIsoJson.GetNamedString(L"status") == L"completed" &&
		        (!appIsoJson.HasKey(L"diagnostics") || appIsoJson.GetNamedArray(L"diagnostics").Size() == 0) &&
		        owners.GetNamedString(L"status") == L"completed",
		    "Local profile name failures do not leave the report completed.");
		Check(
		    owners.GetNamedString(L"localProfileCheck") == L"completed" &&
		        owners.GetNamedNumber(L"localUserOwnerRuleCount") == 2 &&
		        owners.GetNamedNumber(L"missingLocalProfileRuleCount") == 1,
		    "Only the rule owned by a SID with no profile is missing a local profile.");
		Check(
		    !verbose ||
		        (owners.GetNamedArray(L"missingLocalProfileRules").Size() == 1 &&
		         owners.GetNamedArray(L"missingLocalProfileRules").GetAt(0).GetObject().GetNamedString(L"ruleId") ==
		             L"{n-no-profile}"),
		    "The verbose missing local profile list is not only the rule owned by a SID with no profile.");
		std::vector<std::wstring> operations;
		std::vector<std::wstring> sids;
		if (owners.HasKey(L"diagnostics"))
		{
			for (const auto& diagnostic : owners.GetNamedArray(L"diagnostics"))
			{
				operations.emplace_back(diagnostic.GetObject().GetNamedString(L"operation"));
				sids.emplace_back(diagnostic.GetObject().GetNamedObject(L"subject").GetNamedString(L"localProfileSid"));
			}
		}
		Check(
		    GetDiagnosticCodes(owners) ==
		            std::vector<std::wstring>{L"local_profile_name_not_resolved", L"local_profile_name_not_resolved"} &&
		        operations == std::vector<std::wstring>{L"LookupAccountSidW", L"ConvertStringSidToSidW"} &&
		        sids == std::vector<std::wstring>{L"S-1-5-21-1-2-3-2002", L"NotASid-2003"},
		    "The SID-owner section does not have one local_profile_name_not_resolved diagnostic for each failed step.");
		Check(
		    appIsoJson.GetNamedObject(L"filterRankings").GetNamedNumber(L"limit") == (verbose ? 10 : 3),
		    "The filter-ranking limit is not production's for the verbosity.");
	}
}

//
// TestLocalProfileBakKeyProductionOrderJson
//
// Item 14.0: an -analyze-rules report of all ten stores, in summary and verbose, written as ProcessFirewallRules
// writes it (FirewallRules.cpp:1140-1365) with the analysis modules production calls. The RSOP store is not
// present, and only the Application-Isolation store has rules. Its ProfileList has a key named <SID>.bak, a key
// named <SID2> and a key named NotASid.bak; the local profiles are built by BuildLocalProfiles, as
// CheckUnresolvedUserAccountRules builds them, with the real ConvertStringSidToSidW and a fake LookupAccountSidW
// that resolves every SID, as it resolved the rule owners. One rule is owned by <SID>, which has a local profile;
// the other is owned by a SID with no profile. The one diagnostic is ConvertStringSidToSidW failing for NotASid,
// the key name without .bak.
//
static void
TestLocalProfileBakKeyProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	constexpr PCWSTR bakSid = L"S-1-5-21-1-2-3-3001";
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	std::vector<std::wstring> resolved;
	const auto profiles = BuildLocalProfiles(
	    {L"S-1-5-21-1-2-3-3001.bak", L"S-1-5-21-1-2-3-3002", L"NotASid.bak"},
	    [&resolved](PCWSTR sid) -> std::optional<LocalProfileNameError>
	    {
		    resolved.emplace_back(sid);
		    wil::unique_any_psid binarySid;
		    if (!ConvertStringSidToSidW(sid, binarySid.addressof()))
		    {
			    return LocalProfileNameError{
			        .step = UserOwnerResolveFailure::InvalidSidString,
			        .error = HRESULT_FROM_WIN32(GetLastError())};
		    }
		    return std::nullopt;
	    });
	Check(
	    resolved == std::vector<std::wstring>{bakSid, L"S-1-5-21-1-2-3-3002", L"NotASid"},
	    "The resolver is not called with each key name without .bak.");
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& appIso = stores[AppIsoStoreIndex];
		appIso.Add(L"{bak-profile}", L"Bak profile owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		appIso.Add(L"{bak-no-profile}", L"Bak no profile owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(3));
		// the owners are set after normalization so the report does not depend on account lookups
		const auto setOwner = [&appIso](size_t index, PCWSTR sid, PCWSTR user)
		{
			appIso.fwRules[index].wszLocalUserOwner = appIso.Own(sid);
			auto& rule = appIso.policy.normalizedRules[index];
			rule.successfully_resolved_user_name = true;
			rule.local_user_domain_name = L"CONTOSO";
			rule.local_user_owner_name = user;
		};
		setOwner(0, bakSid, L"carol");
		setOwner(1, L"S-1-5-21-1-2-3-3003", L"dave");

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(
			    store,
			    verbose,
			    ApplicationFileCheck::Completed,
			    noFilters,
			    nullptr,
			    {},
			    &profiles);
		}
		Check(
		    SUCCEEDED(g_firstOperationFailure),
		    "A NotASid.bak local profile name failure recorded an operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"analyze-rules-local-profile-bak-key-verbose" : L"analyze-rules-local-profile-bak-key-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A report of all stores does not have the ten stores in production order.");
		const auto appIsoJson = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		const auto owners = appIsoJson.GetNamedObject(L"userOwnerAnalysis");
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"completed" &&
		        appIsoJson.GetNamedString(L"status") == L"completed" &&
		        owners.GetNamedString(L"status") == L"completed",
		    "A NotASid.bak local profile name failure does not leave the report completed.");
		Check(
		    owners.GetNamedString(L"localProfileCheck") == L"completed" &&
		        owners.GetNamedNumber(L"localUserOwnerRuleCount") == 2 &&
		        owners.GetNamedNumber(L"missingLocalProfileRuleCount") == 1,
		    "The rule owned by <SID> with a <SID>.bak key is counted as missing a local profile.");
		Check(
		    !verbose ||
		        (owners.GetNamedArray(L"missingLocalProfileRules").Size() == 1 &&
		         owners.GetNamedArray(L"missingLocalProfileRules").GetAt(0).GetObject().GetNamedString(L"ruleId") ==
		             L"{bak-no-profile}"),
		    "The verbose missing local profile list is not only the rule owned by a SID with no profile.");
		std::vector<std::wstring> operations;
		std::vector<std::wstring> sids;
		if (owners.HasKey(L"diagnostics"))
		{
			for (const auto& diagnostic : owners.GetNamedArray(L"diagnostics"))
			{
				operations.emplace_back(diagnostic.GetObject().GetNamedString(L"operation"));
				sids.emplace_back(diagnostic.GetObject().GetNamedObject(L"subject").GetNamedString(L"localProfileSid"));
			}
		}
		Check(
		    GetDiagnosticCodes(owners) == std::vector<std::wstring>{L"local_profile_name_not_resolved"} &&
		        operations == std::vector<std::wstring>{L"ConvertStringSidToSidW"} &&
		        sids == std::vector<std::wstring>{L"NotASid"},
		    "The SID-owner section does not have one local_profile_name_not_resolved diagnostic for NotASid.");
	}
}

//
// TestCleanRulesPromptsProductionOrderJson
//
// A -clean-rules report of all ten stores, in summary and verbose, written as ProcessFirewallRules writes it
// (FirewallRules.cpp:1140-1365), with the analyses and deletions done by the modules production calls, reading
// scripted answers from one stream as production reads std::wcin. A delete fails for two of the rules.
//   Local: missing-application rules answered 'a', so the two after it are deleted without asking; a set of
//          duplicates with different names answered 'y' and then 2 for the name to keep; a set of three answered
//          'y', of which one delete fails; a partially ignored rule; and two rule names with WFP filters.
//   Application-Isolation: missing-application rules answered 's'; a set with different names answered 'y' whose
//          name to keep is not answered before the input ends; and a set whose prompt the input never reaches.
//   Tenant Restrictions: a missing-application rule, whose prompt the input has already ended before.
//   Group Policy has a rule and is skipped; the other read-only stores and the other stores have no rules.
//
static void
TestCleanRulesPromptsProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::CleanRules;
	const FilterCounter countFilters = [](const NormalizedString& ruleName)
	{
		if (ruleName.value == L"gamma dup")
		{
			return FilterCounts{.filterCount = 2, .filterConditionCount = 3};
		}
		if (ruleName.value == L"alpha dup")
		{
			return FilterCounts{.filterCount = 1, .filterConditionCount = 0};
		}
		return FilterCounts{};
	};
	const auto statusOf = [](const JsonObject& object)
	{
		return std::wstring(object.GetNamedString(L"status"));
	};
	const auto actionsOf = [](const JsonObject& store)
	{
		std::vector<std::tuple<std::wstring, std::wstring, std::wstring>> actions;
		for (const auto& action : store.GetNamedObject(L"cleanup").GetNamedArray(L"actions"))
		{
			const auto entry = action.GetObject();
			const auto approval = entry.GetNamedValue(L"approvalSource");
			actions.emplace_back(
			    entry.GetNamedString(L"decision"),
			    approval.ValueType() == JsonValueType::Null ? std::wstring(L"null")
			                                                : std::wstring(approval.GetString()),
			    entry.GetNamedString(L"outcome"));
		}
		return actions;
	};

	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[GroupPolicyStoreIndex].Add(L"{c-gpo}", L"Gpo rule", FW_RULE_STATUS_OK);
		auto& local = stores[LocalStoreIndex];
		local.Add(L"{c-alpha}", L"Alpha dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(47));
		local.Add(L"{c-app-1}", L"App rule 1", FW_RULE_STATUS_OK, L"%HOMEPATH%\\app1.exe");
		local.Add(L"{c-app-2}", L"App rule 2", FW_RULE_STATUS_OK, L"%HOMEPATH%\\app2.exe");
		local.Add(L"{c-app-3}", L"App rule 3", FW_RULE_STATUS_OK, L"%HOMEPATH%\\app3.exe");
		local.Add(L"{c-beta}", L"Beta dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(47));
		local.Add(L"{c-gamma-1}", L"Gamma dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(50));
		local.Add(L"{c-gamma-2}", L"Gamma dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(50));
		local.Add(L"{c-gamma-3}", L"Gamma dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(50));
		local.Add(L"{c-partial}", L"Partial rule", FW_RULE_STATUS_PARTIALLY_IGNORED, nullptr, WithProtocol(3));
		auto& appIso = stores[AppIsoStoreIndex];
		appIso.Add(L"{c-delta}", L"Delta dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(51));
		appIso.Add(L"{c-epsilon}", L"Epsilon dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(51));
		appIso.Add(L"{c-iso-app-1}", L"Iso app rule 1", FW_RULE_STATUS_OK, L"%HOMEPATH%\\iso1.exe");
		appIso.Add(L"{c-iso-app-2}", L"Iso app rule 2", FW_RULE_STATUS_OK, L"%HOMEPATH%\\iso2.exe");
		appIso.Add(L"{c-zeta-1}", L"Zeta dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(132));
		appIso.Add(L"{c-zeta-2}", L"Zeta dup", FW_RULE_STATUS_OK, nullptr, WithProtocol(132));
		stores[TenantRestrictionsStoreIndex]
		    .Add(L"{c-tenant-app}", L"Tenant app rule", FW_RULE_STATUS_OK, L"%HOMEPATH%\\tenant.exe");

		// Local: 'a' for the missing applications, 'y' and 2 for alpha/beta, 'y' for gamma; Application-Isolation:
		// 's' for the missing applications, 'y' for delta/epsilon, then the input ends at the name to keep
		std::wistringstream input(L"a\ny\n2\ny\ns\ny\n");
		std::vector<std::wstring> deleted;
		const ProductionOrderCleanup cleanup{
		    .input = input,
		    .deleteRule = [&deleted](PCWSTR ruleId) -> DWORD
		    {
			    deleted.emplace_back(ruleId);
			    const std::wstring_view id(ruleId);
			    return id == L"{c-app-2}" || id == L"{c-gamma-3}" ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
		    }};

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-clean-rules", L"-verbose"} : std::vector<PCWSTR>{L"-clean-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(store, verbose, ApplicationFileCheck::Completed, countFilters, &cleanup);
		}
		Check(
		    deleted ==
		        std::vector<std::wstring>{
		            L"{c-app-1}",
		            L"{c-app-2}",
		            L"{c-app-3}",
		            L"{c-alpha}",
		            L"{c-gamma-2}",
		            L"{c-gamma-3}"},
		    "The cleanup did not delete the rules the scripted answers approve, in order.");
		Check(
		    g_firstOperationFailure == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),
		    "The first failed delete is not the operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"clean-rules-production-prompts-verbose" : L"clean-rules-production-prompts-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A -clean-rules report of all stores does not have the ten stores in production order.");
		Check(
		    statusOf(storesJson.GetAt(GroupPolicyStoreIndex).GetObject()) == L"skipped",
		    "The Group Policy store with a rule is not skipped.");

		using Action = std::tuple<std::wstring, std::wstring, std::wstring>;
		const auto localJson = storesJson.GetAt(LocalStoreIndex).GetObject();
		Check(
		    actionsOf(localJson) ==
		        std::vector<Action>{
		            {L"delete_all", L"prompt", L"succeeded"},
		            {L"not_prompted", L"delete_all", L"failed"},
		            {L"not_prompted", L"delete_all", L"succeeded"},
		            {L"yes", L"prompt", L"succeeded"},
		            {L"yes", L"prompt", L"partial"}},
		    "The Local cleanup actions do not have the decisions, approvals and outcomes of the answers.");
		const auto localActions = localJson.GetNamedObject(L"cleanup").GetNamedArray(L"actions");
		Check(
		    localActions.GetAt(1).GetObject().GetNamedValue(L"error").ValueType() == JsonValueType::Object,
		    "A failed delete_rule action has no error.");
		Check(
		    statusOf(localJson.GetNamedObject(L"cleanup")) == L"partial" && statusOf(localJson) == L"partial" &&
		        !localJson.GetNamedObject(L"cleanup").HasKey(L"diagnostics"),
		    "A cleanup with failed deletions is not partial without a diagnostic, rolled up to its store.");
		const auto chosen = localActions.GetAt(3).GetObject().GetNamedObject(L"keepChoice");
		Check(
		    chosen.GetNamedString(L"result") == L"chosen" && chosen.GetNamedNumber(L"answer") == 2 &&
		        chosen.GetNamedArray(L"choices").GetAt(0).GetString() == L"alpha dup" &&
		        chosen.GetNamedArray(L"choices").GetAt(1).GetString() == L"beta dup" &&
		        localActions.GetAt(3).GetObject().GetNamedObject(L"keptRule").GetNamedString(L"ruleId") == L"{c-beta}",
		    "The duplicate set with different names does not keep the chosen name.");
		Check(
		    localActions.GetAt(4).GetObject().GetNamedValue(L"keepChoice").ValueType() == JsonValueType::Null,
		    "A duplicate set whose rules share a name has a keep choice.");

		const auto appIsoJson = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		Check(
		    actionsOf(appIsoJson) ==
		        std::vector<Action>{
		            {L"skip_remaining", L"null", L"not_attempted"},
		            {L"not_prompted", L"null", L"not_attempted"},
		            {L"yes", L"prompt", L"not_attempted"},
		            {L"end_of_input", L"null", L"not_attempted"}},
		    "The Application-Isolation cleanup actions do not have the decisions of 's' and the end of input.");
		const auto ended = appIsoJson.GetNamedObject(L"cleanup").GetNamedArray(L"actions").GetAt(2).GetObject();
		Check(
		    ended.GetNamedObject(L"keepChoice").GetNamedString(L"result") == L"end_of_input" &&
		        ended.GetNamedObject(L"keepChoice").GetNamedValue(L"answer").ValueType() == JsonValueType::Null &&
		        ended.GetNamedValue(L"keptRule").ValueType() == JsonValueType::Null,
		    "A keep choice ended by the input does not have a null answer and no kept rule.");
		Check(
		    actionsOf(storesJson.GetAt(TenantRestrictionsStoreIndex).GetObject()) ==
		        std::vector<Action>{{L"end_of_input", L"null", L"not_attempted"}},
		    "A missing-application prompt after the input ended does not have the end_of_input decision.");

		const auto summary = result.GetNamedObject(L"data").GetNamedObject(L"cleanupSummary");
		Check(
		    summary.GetNamedNumber(L"cleanedStoreCount") == 3 && summary.GetNamedArray(L"skippedStores").Size() == 1,
		    "cleanupSummary does not count the three cleaned stores and the one skipped store.");
		const auto rankings = localJson.GetNamedObject(L"filterRankings");
		Check(
		    rankings.GetNamedNumber(L"limit") == (verbose ? 10 : 3) &&
		        rankings.GetNamedArray(L"byFilterCount").Size() == 2 &&
		        rankings.GetNamedArray(L"byFilterConditionCount").Size() == 1,
		    "The Local filter rankings do not rank the two rule names with filters.");
		if (verbose)
		{
			const auto categories = localJson.GetNamedObject(L"ruleDetails").GetNamedArray(L"categories");
			Check(
			    categories.Size() == 1 && categories.GetAt(0).GetObject().GetNamedArray(L"rules").Size() == 1 &&
			        rankings.GetNamedArray(L"byFilterCount").GetAt(0).GetObject().HasKey(L"ruleIds") &&
			        rankings.GetNamedArray(L"byFilterConditionCount").GetAt(0).GetObject().HasKey(L"ruleIds"),
			    "The verbose Local store does not have its categorized rule and ranked rule IDs.");
		}
	}
}

// a rule entry of a findings list: its rule ID, operation (empty when there is none) and error hex (empty when
// there is none)
using LookupEntry = std::tuple<std::wstring, std::wstring, std::wstring>;

//
// GetLookupEntries
//
// Returns:
//   The rule ID, operation and error hex of each entry of the array, in order.
//
static std::vector<LookupEntry>
GetLookupEntries(const winrt::Windows::Data::Json::JsonArray& entries)
{
	std::vector<LookupEntry> result;
	for (const auto& value : entries)
	{
		const auto entry = value.GetObject();
		result.emplace_back(
		    entry.GetNamedString(L"ruleId"),
		    entry.HasKey(L"operation") ? std::wstring(entry.GetNamedString(L"operation")) : std::wstring{},
		    entry.HasKey(L"error") ? std::wstring(entry.GetNamedObject(L"error").GetNamedString(L"hex"))
		                           : std::wstring{});
	}
	return result;
}

//
// TestUncheckedLookupJson
//
// Item 14.3: a rule whose FindFirstFileExW failed operationally is an uncheckedApplicationRules entry naming
// FindFirstFileExW, between its reason and error; an expansion failure names no operation. An owner whose
// ConvertStringSidToSidW or LookupAccountSidW failed operationally is an uncheckedSidRules entry with the operation
// and error and no reason, in summary and verbose, and leaves the section, result and run partial. A SID-owner
// section with nothing unchecked still has uncheckedSidRuleCount 0 and an empty uncheckedSidRules.
//
static void
TestUncheckedLookupJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	for (const bool verbose : {false, true})
	{
		ProductionOrderStore store(FW_STORE_TYPE_LOCAL, "Local");
		store.Add(L"{u-app-net}", L"Network app rule", FW_RULE_STATUS_OK);
		store.Add(L"{u-app-absent}", L"Absent app rule", FW_RULE_STATUS_OK, L"C:\\FwDiagnoseTest-missing\\app.exe");
		store.Add(L"{u-app-expand}", L"Expand app rule", FW_RULE_STATUS_OK, L"C:\\FwDiagnoseTest-unchecked\\app.exe");
		store.Add(L"{u-own-lookup}", L"Lookup owner rule", FW_RULE_STATUS_OK);
		store.Add(L"{u-own-convert}", L"Convert owner rule", FW_RULE_STATUS_OK);
		store.Add(L"{u-own-unmapped}", L"Unmapped owner rule", FW_RULE_STATUS_OK);
		SetApplicationLookupFailure(
		    store,
		    0,
		    L"\\\\fwdiagnose-test-server\\share\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_BAD_NETPATH));
		SetApplicationLookupFailure(
		    store,
		    1,
		    L"C:\\FwDiagnoseTest-missing\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
		auto& expand = store.policy.normalizedRules[2];
		expand.local_application_exists.reset();
		expand.local_application_lookup_error = S_OK;
		expand.local_application_expand_error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
		expand.local_application_failure_string = "ExpandEnvironmentStringsW failed (0x80070008)";
		SetOwnerLookupFailure(
		    store,
		    3,
		    L"S-1-5-21-1-2-3-3001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
		SetOwnerLookupFailure(store, 4, L"S-1-5-21-1-2-3-3003", UserOwnerResolveFailure::InvalidSidString, E_OUTOFMEMORY);
		SetOwnerLookupFailure(
		    store,
		    5,
		    L"S-1-5-21-1-2-3-1001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
		auto& rules = store.policy.normalizedRules;

		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		WriteFirewallRuleStatusJson(store.policy, 0, {}, command, RuleStatusAnalysis::Performed);
		WriteApplicationAnalysisJson(store.policy, AnalyzeApplicationRules(rules, ApplicationFileCheck::Completed), command);
		WriteUserOwnerAnalysisJson(store.policy, AnalyzeUserOwnerRules(rules, {}), command);
		const auto storeJson = JsonReport::Active().FindStore(command, FW_STORE_TYPE_LOCAL);
		const auto applications = storeJson.GetNamedObject(L"applicationAnalysis");
		const auto owners = storeJson.GetNamedObject(L"userOwnerAnalysis");

		const auto uncheckedApplications = applications.GetNamedArray(L"uncheckedApplicationRules");
		Check(
		    applications.GetNamedString(L"status") == L"partial" &&
		        applications.GetNamedNumber(L"uncheckedApplicationRuleCount") == 2 &&
		        applications.GetNamedNumber(L"missingApplicationRuleCount") == 1 &&
		        GetLookupEntries(uncheckedApplications) ==
		            std::vector<LookupEntry>{
		                {L"{u-app-net}", L"FindFirstFileExW", L"0x80070035"},
		                {L"{u-app-expand}", L"ExpandEnvironmentStringsW", L"0x80070008"}},
		    "The unchecked application entries are not the failed lookup, naming FindFirstFileExW, and the expansion "
		    "failure, naming ExpandEnvironmentStringsW.");
		const auto lookupText = PrettifyJson(uncheckedApplications.GetAt(0).GetObject());
		Check(
		    uncheckedApplications.GetAt(0).GetObject().GetNamedString(L"reason") == L"file_lookup_failed" &&
		        lookupText.find(L"\"reason\"") < lookupText.find(L"\"operation\"") &&
		        lookupText.find(L"\"operation\"") < lookupText.find(L"\"error\""),
		    "The unchecked file_lookup_failed entry does not have its reason, operation and error in order.");
		Check(
		    uncheckedApplications.GetAt(1).GetObject().GetNamedString(L"reason") == L"environment_expansion_failed" &&
		        uncheckedApplications.GetAt(1).GetObject().GetNamedString(L"operation") == L"ExpandEnvironmentStringsW",
		    "The expansion failure is not an environment_expansion_failed entry naming ExpandEnvironmentStringsW.");
		Check(
		    !verbose || GetLookupEntries(applications.GetNamedArray(L"missingApplicationRules")) ==
		                    std::vector<LookupEntry>{{L"{u-app-absent}", L"FindFirstFileExW", L"0x80070003"}},
		    "The verbose missing list is not only the absent file, naming FindFirstFileExW.");

		const auto uncheckedOwners = owners.GetNamedArray(L"uncheckedSidRules");
		Check(
		    owners.GetNamedString(L"status") == L"partial" &&
		        owners.GetNamedString(L"localProfileCheck") == L"not_applicable" &&
		        owners.GetNamedNumber(L"localUserOwnerRuleCount") == 3 &&
		        owners.GetNamedNumber(L"unresolvedSidRuleCount") == 1 &&
		        owners.GetNamedNumber(L"uncheckedSidRuleCount") == 2 &&
		        GetLookupEntries(uncheckedOwners) ==
		            std::vector<LookupEntry>{
		                {L"{u-own-lookup}", L"LookupAccountSidW", L"0x800706BA"},
		                {L"{u-own-convert}", L"ConvertStringSidToSidW", L"0x8007000E"}},
		    "The SID-owner section is not partial with the two unchecked owners, each naming the failed API.");
		for (const auto& value : uncheckedOwners)
		{
			const auto entry = value.GetObject();
			Check(
			    !entry.HasKey(L"reason") &&
			        std::wstring_view(entry.GetNamedString(L"localUserOwnerSid")).starts_with(L"S-1-5-21-1-2-3-300"),
			    "An unchecked owner entry has a reason, or not its owner SID.");
		}
		Check(
		    !verbose || GetLookupEntries(owners.GetNamedArray(L"unresolvedSidRules")).size() == 1,
		    "The verbose unresolved list is not only the owner with no account.");

		// a store with nothing unchecked still writes the count and the empty list
		ProductionOrderStore empty(FW_STORE_TYPE_GPO, "Group Policy");
		WriteFirewallRuleStatusJson(empty.policy, 0, {}, command, RuleStatusAnalysis::Performed);
		WriteUserOwnerAnalysisJson(empty.policy, AnalyzeUserOwnerRules(empty.policy.normalizedRules, {}), command);
		const auto emptyOwners =
		    JsonReport::Active().FindStore(command, FW_STORE_TYPE_GPO).GetNamedObject(L"userOwnerAnalysis");
		Check(
		    emptyOwners.GetNamedString(L"status") == L"completed" &&
		        emptyOwners.GetNamedNumber(L"uncheckedSidRuleCount") == 0 &&
		        emptyOwners.GetNamedArray(L"uncheckedSidRules").Size() == 0,
		    "A SID-owner section with nothing unchecked does not have uncheckedSidRuleCount 0 and an empty list.");

		// helper: writes only the rule-status, application and SID-owner sections of two stores, with no profiles
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"unchecked-lookups-verbose" : L"unchecked-lookups-summary",
		    CaptureClass::Helper);
		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto record = result.GetNamedObject(L"data").GetNamedArray(L"stores").GetAt(0).GetObject();
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        result.GetNamedString(L"status") == L"partial" && record.GetNamedString(L"status") == L"partial",
		    "Rules that could not be checked do not leave the store, its partial sections rolled up, and the result "
		    "and run partial.");
	}
}

//
// TestUncheckedLookupsProductionOrderJson
//
// Item 14.3: -analyze-rules reports of all ten stores, written as ProcessFirewallRules writes them
// (FirewallRules.cpp:1140-1365) with the analysis modules production calls. The RSOP store is not present. The
// lookups are recorded by RecordFileLookupFailure and RecordUserOwnerLookupFailure, as the normalized rule records
// them, after the rules are normalized so no file or account is looked up:
//   (a) analyze-rules-unchecked-lookups, summary and verbose: Local has a FindFirstFileExW that failed with
//       ERROR_BAD_NETPATH, an absent file, and a ConvertStringSidToSidW that failed with ERROR_NOT_ENOUGH_MEMORY (the
//       owner check is not_applicable there); Application-Isolation has a LookupAccountSidW that failed with
//       RPC_S_SERVER_UNAVAILABLE (the owner check completed).
//   (b) analyze-rules-unchecked-owner-profiles-failed, summary: the Application-Isolation owner of (a), and the
//       ProfileList could not be read (E_ACCESSDENIED), which CheckUnresolvedUserAccountRules records as an
//       operation failure.
//   (c) analyze-rules-unchecked-owner-profiles-not-applicable, verbose: only Local has rules, an owner of each
//       failed step.
//
static void
TestUncheckedLookupsProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeRules;
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	enum class Scenario : uint8_t
	{
		Lookups,
		ProfilesFailed,
		NotApplicable
	};
	const std::tuple<Scenario, bool, PCWSTR> scenarios[]{
	    {Scenario::Lookups, false, L"analyze-rules-unchecked-lookups-summary"},
	    {Scenario::Lookups, true, L"analyze-rules-unchecked-lookups-verbose"},
	    {Scenario::ProfilesFailed, false, L"analyze-rules-unchecked-owner-profiles-failed"},
	    {Scenario::NotApplicable, true, L"analyze-rules-unchecked-owner-profiles-not-applicable"}};
	const LocalProfiles profilesNotRead{.check = LocalProfileCheck::Failed, .readResult = E_ACCESSDENIED};
	for (const auto& [scenario, verbose, scenarioId] : scenarios)
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& local = stores[LocalStoreIndex];
		auto& appIso = stores[AppIsoStoreIndex];
		if (scenario == Scenario::Lookups)
		{
			local.Add(L"{l-app-net}", L"Network app rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
			local.Add(
			    L"{l-app-absent}",
			    L"Absent app rule",
			    FW_RULE_STATUS_OK,
			    L"C:\\FwDiagnoseTest-missing\\app.exe",
			    WithProtocol(3));
			local.Add(L"{l-own-convert}", L"Convert owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(4));
			SetApplicationLookupFailure(
			    local,
			    0,
			    L"\\\\fwdiagnose-test-server\\share\\app.exe",
			    HRESULT_FROM_WIN32(ERROR_BAD_NETPATH));
			SetApplicationLookupFailure(
			    local,
			    1,
			    L"C:\\FwDiagnoseTest-missing\\app.exe",
			    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
			SetOwnerLookupFailure(
			    local,
			    2,
			    L"S-1-5-21-1-2-3-3003",
			    UserOwnerResolveFailure::InvalidSidString,
			    HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY));
		}
		else if (scenario == Scenario::NotApplicable)
		{
			local.Add(L"{l-own-lookup}", L"Lookup owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
			local.Add(L"{l-own-convert}", L"Convert owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(4));
			SetOwnerLookupFailure(
			    local,
			    0,
			    L"S-1-5-21-1-2-3-3001",
			    UserOwnerResolveFailure::AccountLookupFailed,
			    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
			SetOwnerLookupFailure(
			    local,
			    1,
			    L"S-1-5-21-1-2-3-3003",
			    UserOwnerResolveFailure::InvalidSidString,
			    HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY));
		}
		if (scenario != Scenario::NotApplicable)
		{
			appIso.Add(L"{i-own-lookup}", L"Isolation owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
			SetOwnerLookupFailure(
			    appIso,
			    0,
			    L"S-1-5-21-1-2-3-3001",
			    UserOwnerResolveFailure::AccountLookupFailed,
			    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
		}

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			const bool profilesFail = scenario == Scenario::ProfilesFailed && &store == &appIso;
			if (profilesFail)
			{
				// CheckUnresolvedUserAccountRules records the failed ProfileList read (FirewallRules.cpp)
				RecordOperationFailure(E_ACCESSDENIED);
			}
			WriteProductionOrderStoreJson(
			    store,
			    verbose,
			    ApplicationFileCheck::Completed,
			    noFilters,
			    nullptr,
			    {},
			    profilesFail ? &profilesNotRead : nullptr);
		}
		Check(
		    g_firstOperationFailure == (scenario == Scenario::ProfilesFailed ? E_ACCESSDENIED : S_OK),
		    "Rules that could not be checked recorded an operation failure.");
		FinishTestReport(g_firstOperationFailure, ReportRunOutcome::RanToEnd, scenarioId, CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A report of all stores does not have the ten stores in production order.");
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        report.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"partial",
		    "Rules that could not be checked do not leave the result and run partial.");

		const auto localJson = storesJson.GetAt(LocalStoreIndex).GetObject();
		const auto appIsoJson = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		if (scenario == Scenario::Lookups)
		{
			const auto applications = localJson.GetNamedObject(L"applicationAnalysis");
			Check(
			    applications.GetNamedString(L"status") == L"partial" &&
			        applications.GetNamedNumber(L"missingApplicationRuleCount") == 1 &&
			        GetLookupEntries(applications.GetNamedArray(L"uncheckedApplicationRules")) ==
			            std::vector<LookupEntry>{{L"{l-app-net}", L"FindFirstFileExW", L"0x80070035"}},
			    "The Local unchecked application is not the failed lookup, naming FindFirstFileExW.");
			Check(
			    !verbose || GetLookupEntries(applications.GetNamedArray(L"missingApplicationRules")) ==
			                    std::vector<LookupEntry>{{L"{l-app-absent}", L"FindFirstFileExW", L"0x80070003"}},
			    "The verbose Local missing list is not the absent file, naming FindFirstFileExW.");
		}
		// Local has no rules, so no SID-owner section, when only Application-Isolation has an owner
		const std::vector<LookupEntry> expectedLocalOwners =
		    scenario == Scenario::Lookups
		        ? std::vector<LookupEntry>{{L"{l-own-convert}", L"ConvertStringSidToSidW", L"0x80070008"}}
		    : scenario == Scenario::NotApplicable
		        ? std::vector<
		              LookupEntry>{{L"{l-own-convert}", L"ConvertStringSidToSidW", L"0x80070008"}, {L"{l-own-lookup}", L"LookupAccountSidW", L"0x800706BA"}}
		        : std::vector<LookupEntry>{};
		if (!expectedLocalOwners.empty())
		{
			const auto localOwners = localJson.GetNamedObject(L"userOwnerAnalysis");
			Check(
			    localOwners.GetNamedString(L"status") == L"partial" &&
			        localOwners.GetNamedString(L"localProfileCheck") == L"not_applicable" &&
			        localOwners.GetNamedNumber(L"unresolvedSidRuleCount") == 0 &&
			        localOwners.GetNamedNumber(L"uncheckedSidRuleCount") == static_cast<double>(expectedLocalOwners.size()) &&
			        GetLookupEntries(localOwners.GetNamedArray(L"uncheckedSidRules")) == expectedLocalOwners,
			    "The Local SID-owner section is not partial with its unchecked owners, sorted by name.");
		}
		if (scenario != Scenario::NotApplicable)
		{
			const auto isolationOwners = appIsoJson.GetNamedObject(L"userOwnerAnalysis");
			Check(
			    isolationOwners.GetNamedString(L"status") == L"partial" &&
			        isolationOwners.GetNamedString(L"localProfileCheck") ==
			            (scenario == Scenario::ProfilesFailed ? L"failed" : L"completed") &&
			        isolationOwners.GetNamedNumber(L"unresolvedSidRuleCount") == 0 &&
			        GetLookupEntries(isolationOwners.GetNamedArray(L"uncheckedSidRules")) ==
			            std::vector<LookupEntry>{{L"{i-own-lookup}", L"LookupAccountSidW", L"0x800706BA"}},
			    "The Application-Isolation SID-owner section is not partial with the unchecked owner.");
			Check(
			    scenario != Scenario::ProfilesFailed ||
			        GetDiagnosticCodes(isolationOwners) == std::vector<std::wstring>{L"local_profiles_not_read"},
			    "The Application-Isolation SID-owner section does not have the local_profiles_not_read diagnostic.");
		}
	}
}

//
// TestCleanRulesUncheckedLookupsProductionOrderJson
//
// Item 14.3: a -clean-rules report of all ten stores, in summary and verbose, written as ProcessFirewallRules
// writes it (FirewallRules.cpp:1140-1365), answering 'a' to every prompt. Local has a FindFirstFileExW that failed
// with ERROR_BAD_NETPATH, an absent file, a ConvertStringSidToSidW that failed with ERROR_NOT_ENOUGH_MEMORY and an
// owner with no account (ERROR_NONE_MAPPED); Application-Isolation has a LookupAccountSidW that failed with
// RPC_S_SERVER_UNAVAILABLE. Only the absent file and the owner with no account are deleted; no cleanup action
// names a rule that could not be checked, and those rules are still reported as unchecked.
//
static void
TestCleanRulesUncheckedLookupsProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::CleanRules;
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& local = stores[LocalStoreIndex];
		local.Add(L"{k-app-net}", L"Network app rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		local.Add(
		    L"{k-app-absent}",
		    L"Absent app rule",
		    FW_RULE_STATUS_OK,
		    L"C:\\FwDiagnoseTest-missing\\app.exe",
		    WithProtocol(3));
		local.Add(L"{k-own-convert}", L"Convert owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(4));
		local.Add(L"{k-own-unmapped}", L"Unmapped owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(5));
		SetApplicationLookupFailure(
		    local,
		    0,
		    L"\\\\fwdiagnose-test-server\\share\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_BAD_NETPATH));
		SetApplicationLookupFailure(
		    local,
		    1,
		    L"C:\\FwDiagnoseTest-missing\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
		SetOwnerLookupFailure(
		    local,
		    2,
		    L"S-1-5-21-1-2-3-3003",
		    UserOwnerResolveFailure::InvalidSidString,
		    HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY));
		SetOwnerLookupFailure(
		    local,
		    3,
		    L"S-1-5-21-1-2-3-1001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
		auto& appIso = stores[AppIsoStoreIndex];
		appIso.Add(L"{k-iso-own-lookup}", L"Isolation owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		SetOwnerLookupFailure(
		    appIso,
		    0,
		    L"S-1-5-21-1-2-3-3001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));

		// Local: 'a' for the missing applications, 'a' for the unresolved owners; Application-Isolation asks nothing
		std::wistringstream input(L"a\na\n");
		std::vector<std::wstring> deleted;
		const ProductionOrderCleanup cleanup{
		    .input = input,
		    .deleteRule = [&deleted](PCWSTR ruleId) -> DWORD
		    {
			    deleted.emplace_back(ruleId);
			    return ERROR_SUCCESS;
		    }};

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-clean-rules", L"-verbose"} : std::vector<PCWSTR>{L"-clean-rules"});
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), command);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(store, verbose, ApplicationFileCheck::Completed, noFilters, &cleanup);
		}
		Check(
		    deleted == std::vector<std::wstring>{L"{k-app-absent}", L"{k-own-unmapped}"},
		    "The cleanup did not delete only the absent file and the owner with no account.");
		Check(SUCCEEDED(g_firstOperationFailure), "A cleanup of unchecked rules recorded an operation failure.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"clean-rules-unchecked-lookups-verbose" : L"clean-rules-unchecked-lookups-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		Check(
		    GetProductionOrderStoreNames(storesJson) == AllProductionOrderStoreNames,
		    "A -clean-rules report of all stores does not have the ten stores in production order.");
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        report.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"partial",
		    "Rules that could not be checked do not leave the -clean-rules result and run partial.");
		const auto localJson = storesJson.GetAt(LocalStoreIndex).GetObject();
		const auto appIsoJson = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		const auto localCleanup = localJson.GetNamedObject(L"cleanup");
		const auto cleanupText = std::wstring(localCleanup.Stringify()) +
		                         std::wstring(appIsoJson.GetNamedObject(L"cleanup").Stringify());
		Check(
		    localCleanup.GetNamedArray(L"actions").Size() == 2 &&
		        appIsoJson.GetNamedObject(L"cleanup").GetNamedArray(L"actions").Size() == 0,
		    "The cleanup actions are not the absent file and the owner with no account.");
		for (const auto* ruleId : {L"{k-app-net}", L"{k-own-convert}", L"{k-iso-own-lookup}"})
		{
			Check(
			    cleanupText.find(ruleId) == std::wstring::npos,
			    "A cleanup action names a rule that could not be checked.");
		}
		Check(
		    GetLookupEntries(
		        localJson.GetNamedObject(L"applicationAnalysis").GetNamedArray(L"uncheckedApplicationRules")) ==
		            std::vector<LookupEntry>{{L"{k-app-net}", L"FindFirstFileExW", L"0x80070035"}} &&
		        GetLookupEntries(localJson.GetNamedObject(L"userOwnerAnalysis").GetNamedArray(L"uncheckedSidRules")) ==
		            std::vector<LookupEntry>{{L"{k-own-convert}", L"ConvertStringSidToSidW", L"0x80070008"}} &&
		        GetLookupEntries(appIsoJson.GetNamedObject(L"userOwnerAnalysis").GetNamedArray(L"uncheckedSidRules")) ==
		            std::vector<LookupEntry>{{L"{k-iso-own-lookup}", L"LookupAccountSidW", L"0x800706BA"}},
		    "The rules that could not be checked are not reported as unchecked in the -clean-rules report.");
	}
}

//
// TestDerivationFailureHelpers
//
// Batch A: EntryHasDerivationFailure, RuleHasDerivationFailure and GetPropertyFailures decide which entries and
// stores are partial and what a store's propertyFailures lists. A rule text or package ID that could not be derived
// is a derivation failure; an owner lookup is one only when it failed operationally. Each scope collects only its
// properties and rules, the packageId entries first.
//
static void
TestDerivationFailureHelpers()
{
	const auto textWith = [](RuleTextStatus nameStatus, RuleTextStatus descriptionStatus)
	{
		RuleText text;
		text.name.status = nameStatus;
		text.description.status = descriptionStatus;
		return text;
	};
	const auto plainText = textWith(RuleTextStatus::NotIndirect, RuleTextStatus::Absent);
	const RulePackageIdentity derived{
	    .packageId = L"S-1-15-2-1",
	    .packageIdSource = PackageIdSource::DerivedFromFamilyName,
	    .packageFamilyName = L"Contoso.App_8wekyb3d8bbwe",
	    .packageIdFailure = S_OK,
	    .packageIdFailedStep = AppContainerSidStep::DeriveAppContainerSid};
	auto notDerived = derived;
	notDerived.packageId.reset();
	notDerived.packageIdFailure = E_INVALIDARG;
	Check(
	    !EntryHasDerivationFailure(std::nullopt, plainText) &&
	        !EntryHasDerivationFailure(
	            std::nullopt,
	            textWith(RuleTextStatus::AppxResource, RuleTextStatus::Resolved)) &&
	        !EntryHasDerivationFailure(derived, plainText),
	    "An entry whose text and package ID were derived has a derivation failure.");
	Check(
	    EntryHasDerivationFailure(std::nullopt, textWith(RuleTextStatus::Failed, RuleTextStatus::Absent)) &&
	        EntryHasDerivationFailure(std::nullopt, textWith(RuleTextStatus::NotIndirect, RuleTextStatus::Failed)) &&
	        EntryHasDerivationFailure(notDerived, plainText),
	    "An entry whose name, description or package ID failed has no derivation failure.");

	static constexpr PCWSTR underivableFamily =
	    L"Contoso.ThisPackageFamilyNameIsLongerThanAnAppContainerNameCanBe_8wekyb3d8bbwe";
	ProductionOrderStore store(FW_STORE_TYPE_LOCAL, "Local");
	store.Add(L"{d-text}", L"@bad", FW_RULE_STATUS_OK);
	store.Add(L"{d-plain}", L"Plain rule", FW_RULE_STATUS_OK);
	store.Add(L"{d-owner-operational}", L"Operational owner rule", FW_RULE_STATUS_OK);
	store.Add(L"{d-owner-unmapped}", L"Unmapped owner rule", FW_RULE_STATUS_OK);
	store.Add(L"{d-owner-invalid}", L"Invalid owner rule", FW_RULE_STATUS_OK);
	store.Add(
	    L"{d-family}",
	    L"Family rule",
	    FW_RULE_STATUS_OK,
	    nullptr,
	    [&store](FW_RULE& rule)
	    {
		    rule.wszPackageFamilyName = store.Own(underivableFamily);
	    });
	SetOwnerLookupFailure(
	    store,
	    2,
	    L"S-1-5-21-1-2-3-3001",
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
	SetOwnerLookupFailure(
	    store,
	    3,
	    L"S-1-5-21-1-2-3-1001",
	    UserOwnerResolveFailure::AccountLookupFailed,
	    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
	SetOwnerLookupFailure(
	    store,
	    4,
	    L"not-a-sid",
	    UserOwnerResolveFailure::InvalidSidString,
	    HRESULT_FROM_WIN32(ERROR_INVALID_SID));
	auto& rules = store.policy.normalizedRules;
	const auto& familyIdentity = rules[5].package_identity;
	Check(
	    familyIdentity.has_value() && !familyIdentity->packageId.has_value() &&
	        FAILED(familyIdentity->packageIdFailure),
	    "A package family name longer than an app-container name was derived to a package ID.");
	Check(
	    RuleHasDerivationFailure(rules[0]) && !RuleHasDerivationFailure(rules[1]) &&
	        RuleHasDerivationFailure(rules[2]) && !RuleHasDerivationFailure(rules[3]) &&
	        !RuleHasDerivationFailure(rules[4]) && RuleHasDerivationFailure(rules[5]),
	    "RuleHasDerivationFailure does not report exactly the failed text, the operational owner failure and the "
	    "underived package ID.");

	const auto isPackageIdFailure = [&](const PropertyFailure& failure)
	{
		return failure.ruleId == std::optional<std::wstring>{L"{d-family}"} &&
		       failure.property == DerivedProperty::PackageId && failure.raw == underivableFamily &&
		       std::wstring_view{failure.operation} == L"DeriveAppContainerSidFromAppContainerName" &&
		       failure.error == familyIdentity->packageIdFailure;
	};
	const auto isOwnerFailure = [](const PropertyFailure& failure)
	{
		return failure.ruleId == std::optional<std::wstring>{L"{d-owner-operational}"} &&
		       failure.property == DerivedProperty::LocalUserOwner && failure.raw == L"S-1-5-21-1-2-3-3001" &&
		       std::wstring_view{failure.operation} == L"LookupAccountSidW" &&
		       failure.error == HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE);
	};
	const auto packageOnly = GetPropertyFailures(rules, PropertyFailureScope::PackageId);
	Check(
	    packageOnly.size() == 1 && isPackageIdFailure(packageOnly[0]),
	    "The PackageId scope does not collect only the underived package ID.");
	const auto inbound = GetPropertyFailures(rules, PropertyFailureScope::PackageIdAndLocalUserOwner);
	Check(
	    inbound.size() == 2 && isPackageIdFailure(inbound[0]) && isOwnerFailure(inbound[1]),
	    "The PackageIdAndLocalUserOwner scope does not collect the package ID and then the operational owner "
	    "failure, leaving out the expected owner outcomes.");
	Check(
	    GetPropertyFailures(rules, PropertyFailureScope::DeletedRuleLocalUserOwner).empty(),
	    "The DeletedRuleLocalUserOwner scope collects a rule that was not deleted.");
	rules[3].is_rule_deleted = true;
	rules[4].is_rule_deleted = true;
	rules[5].is_rule_deleted = true;
	Check(
	    GetPropertyFailures(rules, PropertyFailureScope::DeletedRuleLocalUserOwner).empty(),
	    "The DeletedRuleLocalUserOwner scope collects an expected owner outcome or a package ID.");
	rules[2].is_rule_deleted = true;
	const auto deleted = GetPropertyFailures(rules, PropertyFailureScope::DeletedRuleLocalUserOwner);
	Check(
	    deleted.size() == 1 && isOwnerFailure(deleted[0]),
	    "The DeletedRuleLocalUserOwner scope does not collect the deleted rule's operational owner failure.");
}

//
// TestRollUpJsonStoreStatus
//
// Batch A 14.1: a completed store becomes partial when a section is partial or failed, or a failure list is not
// empty; a completed section or an empty list leaves it completed. A store that is skipped, not_present,
// not_collected, failed or already partial never changes.
//
static void
TestRollUpJsonStoreStatus()
{
	using namespace winrt::Windows::Data::Json;
	const auto rolledUp = [](PCWSTR storeStatus, const std::function<void(JsonObject&)>& fill)
	{
		JsonObject store;
		store.SetNamedValue(L"status", JsonValue::CreateStringValue(storeStatus));
		fill(store);
		RollUpJsonStoreStatus(store);
		return std::wstring(store.GetNamedString(L"status"));
	};
	const auto withSection = [](PCWSTR sectionStatus)
	{
		return [sectionStatus](JsonObject& store)
		{
			JsonObject section;
			section.SetNamedValue(L"status", JsonValue::CreateStringValue(sectionStatus));
			store.SetNamedValue(L"applicationAnalysis", section);
			store.SetNamedValue(L"ruleTextResolutionFailures", JsonArray{});
			store.SetNamedValue(L"propertyFailures", JsonArray{});
		};
	};
	const auto withList = [](PCWSTR key)
	{
		return [key](JsonObject& store)
		{
			JsonArray list;
			list.Append(JsonObject{});
			store.SetNamedValue(key, list);
		};
	};
	Check(
	    rolledUp(L"completed", withSection(L"completed")) == L"completed",
	    "A completed store with only completed sections and empty failure lists was lowered.");
	Check(
	    rolledUp(L"completed", withSection(L"partial")) == L"partial" &&
	        rolledUp(L"completed", withSection(L"failed")) == L"partial",
	    "A completed store with a partial or failed section is not partial.");
	Check(
	    rolledUp(L"completed", withList(L"ruleTextResolutionFailures")) == L"partial" &&
	        rolledUp(L"completed", withList(L"propertyFailures")) == L"partial",
	    "A completed store with a failure list that is not empty is not partial.");
	for (const auto* status : {L"skipped", L"not_present", L"not_collected", L"failed", L"partial"})
	{
		Check(
		    rolledUp(status, withSection(L"failed")) == status &&
		        rolledUp(status, withList(L"propertyFailures")) == status,
		    "The roll-up changed a store that was not completed.");
	}
}

//
// TestDerivationFailureSectionsProductionOrderJson
//
// Batch A section rules, through the production order: a section that writes an entry whose name, description or
// package ID could not be derived is partial with no new diagnostic, and so is its store; the result and run follow.
// A cleanup that deleted such a rule is partial with no failed deletion. A rule deleted for its missing application
// whose owner lookup failed operationally is reported once, in the store's propertyFailures, and not in
// uncheckedSidRules. A store that was skipped or has no rules keeps its status and has no diagnostics array.
//
static void
TestDerivationFailureSectionsProductionOrderJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	static constexpr PCWSTR underivableFamily =
	    L"Contoso.ThisPackageFamilyNameIsLongerThanAnAppContainerNameCanBe_8wekyb3d8bbwe";
	const FilterCounter noFilters = [](const NormalizedString&)
	{
		return FilterCounts{};
	};
	const auto statusOf = [](const JsonObject& object)
	{
		return std::wstring(object.GetNamedString(L"status"));
	};

	// -analyze-rules: an Application-Isolation store whose every finding section has an entry with a failed
	// derivation
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& appIso = stores[AppIsoStoreIndex];
		appIso.Add(L"{s-app}", L"@bad", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		appIso.Add(
		    L"{s-package}",
		    L"@bad",
		    FW_RULE_STATUS_OK,
		    nullptr,
		    [&appIso](FW_RULE& rule)
		    {
			    rule.wIpProtocol = 3;
			    rule.wszPackageFamilyName = appIso.Own(L"Missing.App_8wekyb3d8bbwe");
		    });
		appIso.Add(L"{s-owner}", L"@bad", FW_RULE_STATUS_OK, nullptr, WithProtocol(4));
		for (const auto* ruleId : {L"{s-dup-1}", L"{s-dup-2}"})
		{
			appIso.Add(
			    ruleId,
			    L"Dup rule",
			    FW_RULE_STATUS_OK,
			    nullptr,
			    [&appIso](FW_RULE& rule)
			    {
				    rule.wIpProtocol = 5;
				    rule.wszPackageFamilyName = appIso.Own(underivableFamily);
			    });
		}
		SetApplicationLookupFailure(
		    appIso,
		    0,
		    L"C:\\FwDiagnoseTest-missing\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
		SetOwnerLookupFailure(
		    appIso,
		    2,
		    L"not-a-sid",
		    UserOwnerResolveFailure::InvalidSidString,
		    HRESULT_FROM_WIN32(ERROR_INVALID_SID));
		// the second duplicate's package ID failed at the convert step, so packageIdFailures names that call
		auto& convertedIdentity = appIso.policy.normalizedRules[4].package_identity;
		Check(
		    convertedIdentity.has_value() && FAILED(convertedIdentity->packageIdFailure),
		    "The underivable family name did not record a package ID failure.");
		convertedIdentity->packageIdFailure = E_OUTOFMEMORY;
		convertedIdentity->packageIdFailedStep = AppContainerSidStep::ConvertSidToString;

		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-rules", L"-verbose"} : std::vector<PCWSTR>{L"-analyze-rules"});
		SetReportVerbose(verbose);
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), JsonCommand::AnalyzeRules);
		}
		WriteProductionOrderStoresJson(
		    stores,
		    verbose,
		    nullptr,
		    [&](size_t index)
		    {
			    if (index != AppIsoStoreIndex)
			    {
				    return false;
			    }
			    WriteProductionOrderStoreJson(
			        appIso,
			        verbose,
			        ApplicationFileCheck::Completed,
			        noFilters,
			        nullptr,
			        L"missing.app_8wekyb3d8bbwe");
			    return true;
		    });
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"section-rule-analyze-verbose" : L"section-rule-analyze-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		const auto store = storesJson.GetAt(AppIsoStoreIndex).GetObject();
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" &&
		        statusOf(report.GetNamedArray(L"results").GetAt(0).GetObject()) == L"partial",
		    "Sections with entries whose derivation failed do not leave the result and run partial.");
		Check(
		    statusOf(store) == L"partial" && store.GetNamedArray(L"diagnostics").Size() == 0,
		    "A store with sections partial from derivation failures is not partial with an empty diagnostics array.");
		for (const auto* section :
		     {L"applicationAnalysis", L"packageAnalysis", L"userOwnerAnalysis", L"duplicateAnalysis"})
		{
			Check(
			    statusOf(store.GetNamedObject(section)) == L"partial",
			    "A section that writes an entry whose derivation failed is not partial.");
		}
		for (const auto* section : {L"applicationAnalysis", L"userOwnerAnalysis", L"duplicateAnalysis"})
		{
			Check(
			    GetDiagnosticCodes(store.GetNamedObject(section)).empty(),
			    "A section partial only from a derivation failure has a diagnostic.");
		}
		const auto propertyFailures = store.GetNamedArray(L"propertyFailures");
		Check(
		    store.GetNamedArray(L"ruleTextResolutionFailures").Size() == 3 && propertyFailures.Size() == 2,
		    "The store does not list the three failed names and the two underived package IDs.");
		// sorted by name, then ID: {s-dup-1} failed deriving, {s-dup-2} failed converting
		uint32_t failureIndex = 0;
		for (const auto& value : propertyFailures)
		{
			const auto failure = value.GetObject();
			const auto diagnostic = failure.GetNamedObject(L"diagnostic");
			const bool converted = failureIndex++ == 1;
			Check(
			    failure.GetNamedString(L"property") == L"packageId" &&
			        failure.GetNamedString(L"raw") == underivableFamily &&
			        failure.GetNamedString(L"ruleId") == (converted ? L"{s-dup-2}" : L"{s-dup-1}") &&
			        diagnostic.GetNamedString(L"code") == L"package_id_not_derived" &&
			        diagnostic.GetNamedString(L"operation") ==
			            (converted ? L"ConvertSidToStringSidW" : L"DeriveAppContainerSidFromAppContainerName") &&
			        (!converted || diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x8007000E"),
			    "A propertyFailures entry is not the underived package ID of a duplicate, naming the call that "
			    "failed.");
		}
		Check(
		    statusOf(storesJson.GetAt(RsopStoreIndex).GetObject()) == L"not_present",
		    "A store that is not present does not keep its status.");
		const auto empty = storesJson.GetAt(LocalStoreIndex).GetObject();
		Check(
		    statusOf(empty) == L"completed" && !empty.HasKey(L"diagnostics"),
		    "A store with no rules is not completed with no diagnostics array.");
	}

	// -clean-rules: two rules deleted for a missing application, one with a name that failed and one whose owner
	// lookup failed operationally, and a kept rule with the same owner failure
	for (const bool verbose : {false, true})
	{
		std::deque<ProductionOrderStore> stores;
		AddProductionOrderStores(stores);
		stores[RsopStoreIndex].policy.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		auto& local = stores[LocalStoreIndex];
		local.Add(L"{c-app}", L"@bad", FW_RULE_STATUS_OK, nullptr, WithProtocol(2));
		local.Add(L"{c-owner-deleted}", L"Deleted owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(3));
		local.Add(L"{c-owner-kept}", L"Kept owner rule", FW_RULE_STATUS_OK, nullptr, WithProtocol(4));
		SetApplicationLookupFailure(
		    local,
		    0,
		    L"C:\\FwDiagnoseTest-missing\\app.exe",
		    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
		SetApplicationLookupFailure(
		    local,
		    1,
		    L"C:\\FwDiagnoseTest-missing\\other.exe",
		    HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
		SetOwnerLookupFailure(
		    local,
		    1,
		    L"S-1-5-21-1-2-3-3001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
		SetOwnerLookupFailure(
		    local,
		    2,
		    L"S-1-5-21-1-2-3-3002",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));

		// 'a' for the missing applications; nothing else is asked
		std::wistringstream input(L"a\n");
		std::vector<std::wstring> deleted;
		const ProductionOrderCleanup cleanup{
		    .input = input,
		    .deleteRule = [&deleted](PCWSTR ruleId) -> DWORD
		    {
			    deleted.emplace_back(ruleId);
			    return ERROR_SUCCESS;
		    }};

		g_firstOperationFailure = S_OK;
		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-clean-rules", L"-verbose"} : std::vector<PCWSTR>{L"-clean-rules"});
		SetReportVerbose(verbose);
		for (const auto* name : {L"Domain", L"Private", L"Public"})
		{
			WriteFirewallProfileJson(MakeCollectedProfile(name), JsonCommand::CleanRules);
		}
		for (auto& store : stores)
		{
			WriteProductionOrderStoreJson(store, verbose, ApplicationFileCheck::Completed, noFilters, &cleanup);
		}
		Check(
		    deleted == std::vector<std::wstring>{L"{c-app}", L"{c-owner-deleted}"},
		    "The cleanup did not delete only the two rules with a missing application.");
		FinishTestReport(
		    g_firstOperationFailure,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"section-rule-clean-verbose" : L"section-rule-clean-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto storesJson = GetProductionOrderStores(report);
		const auto localJson = storesJson.GetAt(LocalStoreIndex).GetObject();
		const auto localCleanup = localJson.GetNamedObject(L"cleanup");
		const auto counts = localCleanup.GetNamedObject(L"counts");
		Check(
		    statusOf(report.GetNamedObject(L"run")) == L"partial" &&
		        statusOf(report.GetNamedArray(L"results").GetAt(0).GetObject()) == L"partial" &&
		        statusOf(localJson) == L"partial" && localJson.GetNamedArray(L"diagnostics").Size() == 0,
		    "A -clean-rules store with derivation failures does not leave the store, result and run partial.");
		Check(
		    statusOf(localCleanup) == L"partial" && !localCleanup.HasKey(L"diagnostics") &&
		        counts.GetNamedNumber(L"succeededCount") == 2 && counts.GetNamedNumber(L"failedCount") == 0,
		    "A cleanup that deleted a rule whose name failed is not partial with no failed deletion or diagnostic.");
		Check(
		    GetLookupEntries(localJson.GetNamedObject(L"userOwnerAnalysis").GetNamedArray(L"uncheckedSidRules")) ==
		        std::vector<LookupEntry>{{L"{c-owner-kept}", L"LookupAccountSidW", L"0x800706BA"}},
		    "The owner analysis does not list only the kept rule whose owner lookup failed.");
		const auto propertyFailures = localJson.GetNamedArray(L"propertyFailures");
		Check(
		    propertyFailures.Size() == 1,
		    "The deleted rule's owner failure is not the store's one property failure.");
		const auto failure = propertyFailures.GetAt(0).GetObject();
		const auto diagnostic = failure.GetNamedObject(L"diagnostic");
		Check(
		    failure.GetNamedString(L"ruleId") == L"{c-owner-deleted}" &&
		        failure.GetNamedString(L"property") == L"localUserOwner" &&
		        failure.GetNamedString(L"raw") == L"S-1-5-21-1-2-3-3001" &&
		        diagnostic.GetNamedString(L"code") == L"local_user_owner_not_resolved" &&
		        diagnostic.GetNamedString(L"operation") == L"LookupAccountSidW" &&
		        diagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x800706BA",
		    "The deleted rule's owner failure is not a localUserOwner property failure naming LookupAccountSidW.");
		for (uint32_t index = 0; index < storesJson.Size(); ++index)
		{
			const auto other = storesJson.GetAt(index).GetObject();
			if (index == LocalStoreIndex || index == RsopStoreIndex)
			{
				continue;
			}
			Check(
			    (statusOf(other) == L"skipped" || statusOf(other) == L"completed") && !other.HasKey(L"diagnostics"),
			    "A skipped store or a store with no rules has a status change or a diagnostics array.");
		}
	}
}

//
// TestInboundUserResolutionJson
//
// Batch A: an examined inbound rule whose owner lookup failed operationally leaves inboundRuleAnalysis and the store
// partial with no new diagnostic, is listed in the store's propertyFailures, and its verbose entry has a failed
// userResolution after localUserOwnerSid; an owner with an expected outcome has localUserOwnerSid only.
//
static void
TestInboundUserResolutionJson(PCWSTR outputPath)
{
	using namespace winrt::Windows::Data::Json;
	constexpr auto command = JsonCommand::AnalyzeInboundRules;
	const auto publicActive = [](UINT16 protocol)
	{
		return [protocol](FW_RULE& rule)
		{
			rule.wIpProtocol = protocol;
			rule.dwProfiles = FW_PROFILE_TYPE_PUBLIC;
			rule.wFlags = FW_RULE_FLAGS_ACTIVE;
		};
	};
	for (const bool verbose : {false, true})
	{
		ProductionOrderStore local(FW_STORE_TYPE_LOCAL, "Local");
		local.Add(L"{u-operational}", L"Operational owner rule", FW_RULE_STATUS_OK, nullptr, publicActive(6));
		local.Add(L"{u-expected}", L"Expected owner rule", FW_RULE_STATUS_OK, nullptr, publicActive(17));
		local.Add(L"{u-convert}", L"Convert owner rule", FW_RULE_STATUS_OK, nullptr, publicActive(47));
		SetOwnerLookupFailure(
		    local,
		    0,
		    L"S-1-5-21-1-2-3-3001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE));
		SetOwnerLookupFailure(
		    local,
		    1,
		    L"S-1-5-21-1-2-3-1001",
		    UserOwnerResolveFailure::AccountLookupFailed,
		    HRESULT_FROM_WIN32(ERROR_NONE_MAPPED));
		SetOwnerLookupFailure(
		    local,
		    2,
		    L"S-1-5-21-1-2-3-3002",
		    UserOwnerResolveFailure::InvalidSidString,
		    E_OUTOFMEMORY);
		const auto& rules = local.policy.normalizedRules;

		InitializeProfileJsonReport(
		    outputPath,
		    verbose ? std::vector<PCWSTR>{L"-analyze-inbound-rules", L"-verbose"}
		            : std::vector<PCWSTR>{L"-analyze-inbound-rules"});
		SetReportVerbose(verbose);
		WriteInboundProfileAnalysisJson(local.policy, AnalyzeInboundProfiles(rules), command);
		WriteRuleTextResolutionFailuresJson(local.policy, GetRuleTextResolutionFailures(rules), command);
		WritePropertyFailuresJson(
		    local.policy,
		    GetPropertyFailures(rules, PropertyFailureScope::PackageIdAndLocalUserOwner),
		    command);
		FinishTestReport(
		    0,
		    ReportRunOutcome::RanToEnd,
		    verbose ? L"inbound-user-resolution-verbose" : L"inbound-user-resolution-summary",
		    CaptureClass::Conformance);

		const auto report = ReadJsonReport(outputPath);
		const auto result = report.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto store = result.GetNamedObject(L"data").GetNamedArray(L"stores").GetAt(0).GetObject();
		const auto section = store.GetNamedObject(L"inboundRuleAnalysis");
		Check(
		    report.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        result.GetNamedString(L"status") == L"partial" && store.GetNamedString(L"status") == L"partial" &&
		        store.GetNamedArray(L"diagnostics").Size() == 0 && section.GetNamedString(L"status") == L"partial" &&
		        GetDiagnosticCodes(section).empty(),
		    "An examined rule whose owner lookup failed does not leave the inbound section, store, result and run "
		    "partial with no new diagnostic.");
		const auto propertyFailures = store.GetNamedArray(L"propertyFailures");
		const auto failureIs = [&](uint32_t index, PCWSTR ruleId, PCWSTR operation)
		{
			const auto failure = propertyFailures.GetAt(index).GetObject();
			return failure.GetNamedString(L"ruleId") == ruleId &&
			       failure.GetNamedString(L"property") == L"localUserOwner" &&
			       failure.GetNamedObject(L"diagnostic").GetNamedString(L"operation") == operation;
		};
		Check(
		    propertyFailures.Size() == 2 && failureIs(0, L"{u-convert}", L"ConvertStringSidToSidW") &&
		        failureIs(1, L"{u-operational}", L"LookupAccountSidW"),
		    "The inbound store does not list only the two operational owner failures, by name, naming the call "
		    "that failed.");
		if (!verbose)
		{
			continue;
		}

		std::map<std::wstring, JsonObject> entries;
		for (const auto& group : section.GetNamedArray(L"groups"))
		{
			for (const auto& ruleList : group.GetObject().GetNamedArray(L"ruleLists"))
			{
				for (const auto& rule : ruleList.GetObject().GetNamedArray(L"rules"))
				{
					entries.insert_or_assign(
					    std::wstring(rule.GetObject().GetNamedString(L"ruleId")),
					    rule.GetObject());
				}
			}
		}
		Check(
		    entries.contains(L"{u-operational}") && entries.contains(L"{u-expected}"),
		    "The verbose inbound groups do not list both owner rules.");
		const auto& operational = entries.at(L"{u-operational}");
		const auto& expected = entries.at(L"{u-expected}");
		Check(
		    operational.GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-3001" &&
		        operational.HasKey(L"userResolution"),
		    "The operational owner's verbose entry has no userResolution.");
		const auto resolution = operational.GetNamedObject(L"userResolution");
		const auto diagnostic = resolution.GetNamedObject(L"diagnostic");
		Check(
		    resolution.GetNamedString(L"status") == L"failed" &&
		        diagnostic.GetNamedString(L"code") == L"local_user_owner_not_resolved" &&
		        diagnostic.GetNamedString(L"operation") == L"LookupAccountSidW" &&
		        diagnostic.GetNamedObject(L"subject").GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-3001",
		    "The operational owner's userResolution is not a failed local_user_owner_not_resolved naming "
		    "LookupAccountSidW.");
		const std::wstring text(PrettifyJson(operational));
		Check(
		    text.find(L"\"localUserOwnerSid\"") < text.find(L"\"userResolution\"") &&
		        text.find(L"\"userResolution\"") < text.find(L"\"enabled\""),
		    "userResolution is not between localUserOwnerSid and enabled.");
		Check(
		    expected.GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-1001" &&
		        !expected.HasKey(L"userResolution"),
		    "An owner with an expected outcome has a userResolution.");
	}
}

//
// TestCaptureHook
//
// Behavior 21: FinishTestReport through an isolated sink over its own temp folder, never the collection sink.
// A Finish that throws writes nothing; a copy is numbered from the sink's count of successful copies; a copy onto
// an existing file fails and leaves the count; an invalid scenario ID fails before Finish; an empty sink writes
// nothing.
//
static void
TestCaptureHook(PCWSTR outputPath)
{
	wchar_t temporaryDirectory[MAX_PATH + 1]{};
	Check(GetTempPathW(ARRAYSIZE(temporaryDirectory), temporaryDirectory) != 0, "Could not find the temp directory.");
	JsonCaptureSink sink{
	    .folder = std::filesystem::path(temporaryDirectory) / std::format(L"fwd-capture-test-{}", GetCurrentProcessId())};
	Check(
	    CreateDirectoryW(sink.folder.c_str(), nullptr) != FALSE,
	    "The capture hook test folder could not be created, or already exists.");
	const std::wstring longId(80, L'a');
	const auto copied = sink.folder / L"0001-helper-hook-copy.json";
	const auto existing = sink.folder / L"0002-conformance-hook-duplicate.json";
	const auto longCopy = sink.folder / std::format(L"0002-conformance-{}.json", longId);
	const auto removeFolder = wil::scope_exit(
	    [&]() noexcept
	    {
		    CloseProfileJsonReport();
		    for (const auto& file : {copied, existing, longCopy})
		    {
			    DeleteFileW(file.c_str());
		    }
		    RemoveDirectoryW(sink.folder.c_str());
	    });
	const auto fileCount = [&]()
	{
		return std::distance(std::filesystem::directory_iterator(sink.folder), std::filesystem::directory_iterator{});
	};
	const auto collectionWritten = g_captureSink.written;

	// a Finish that throws (the NUL device cannot be flushed) writes no file and leaves the count
	InitializeProfileJsonReport(L"NUL", {L"-analyze-rules"});
	bool threw = false;
	try
	{
		FinishTestReport(0, ReportRunOutcome::RanToEnd, L"hook-finish-throws", CaptureClass::Conformance, sink);
	}
	catch (const wil::ResultException&)
	{
		threw = true;
	}
	Check(
	    threw && sink.written == 0 && fileCount() == 0 && IsProfileJsonReportClosed(),
	    "A Finish that threw was captured, or did not throw through the hook.");

	// a successful copy is 0001, with the class and ID in the name, and the same bytes as the report
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"hook-copy", CaptureClass::Helper, sink);
	const auto readBytes = [](const std::filesystem::path& path)
	{
		std::ifstream file(path, std::ios::binary);
		return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	};
	Check(
	    sink.written == 1 && fileCount() == 1 && std::filesystem::exists(copied) &&
	        readBytes(copied) == readBytes(outputPath),
	    "A successful capture is not 0001-helper-hook-copy.json with the report's bytes.");

	// a copy onto an existing file fails the test and leaves the file and the count
	const std::string sentinel = "pre-existing capture";
	{
		std::ofstream file(existing, std::ios::binary);
		file << sentinel;
	}
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	bool duplicateFailed = false;
	try
	{
		FinishTestReport(0, ReportRunOutcome::RanToEnd, L"hook-duplicate", CaptureClass::Conformance, sink);
	}
	catch (const std::runtime_error&)
	{
		duplicateFailed = true;
	}
	Check(
	    duplicateFailed && sink.written == 1 && readBytes(existing) == sentinel && IsProfileJsonReportClosed(),
	    "A capture onto an existing file did not fail, or changed the file or the count.");

	// an invalid scenario ID fails before Finish and leaves the count
	for (const std::wstring& invalidId :
	     {std::wstring(L"Upper-case"),
	      std::wstring(L"back\\slash"),
	      std::wstring(L"co:lon"),
	      std::wstring(L"has space"),
	      std::wstring(81, L'a'),
	      std::wstring(),
	      std::wstring(L"-leading-hyphen")})
	{
		InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
		bool rejected = false;
		try
		{
			FinishTestReport(0, ReportRunOutcome::RanToEnd, invalidId, CaptureClass::Conformance, sink);
		}
		catch (const std::runtime_error&)
		{
			rejected = true;
		}
		CloseProfileJsonReport();
		Check(rejected && sink.written == 1 && fileCount() == 2, "An invalid capture scenario ID was accepted.");
	}

	// an 80-character ID is the longest accepted
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(0, ReportRunOutcome::RanToEnd, longId, CaptureClass::Conformance, sink);
	Check(
	    sink.written == 2 && std::filesystem::exists(longCopy) && fileCount() == 3,
	    "An 80-character capture scenario ID was not accepted.");

	// an empty sink captures nothing
	JsonCaptureSink empty;
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"hook-empty-sink", CaptureClass::Conformance, empty);
	Check(empty.written == 0 && fileCount() == 3, "An empty capture sink captured a report.");
	Check(g_captureSink.written == collectionWritten, "The isolated hook tests advanced the collection sink.");
}
// pauses the key-order drift check for a test that adds an unlisted key on purpose
[[nodiscard]] static auto
PauseKeyOrderCheck()
{
	auto* const drift = std::exchange(g_jsonKeyOrderDrift, nullptr);
	return wil::scope_exit(
	    [drift]() noexcept
	    {
		    g_jsonKeyOrderDrift = drift;
	    });
}

int
wmain(int argc, wchar_t** argv)
try
{
	const auto init = wil::CoInitializeEx();
	Check(argc <= 2, "Expected at most one output path.");

	std::vector<std::wstring> keyOrderDrift;
	g_jsonKeyOrderDrift = &keyOrderDrift;
	const auto stopKeyOrderCheck = wil::scope_exit(
	    []() noexcept
	    {
		    g_jsonKeyOrderDrift = nullptr;
	    });

	// the output path is optional, so the test can run with no arguments from the solution
	wchar_t temporaryPath[MAX_PATH + 1]{};
	if (argc < 2)
	{
		wchar_t temporaryDirectory[MAX_PATH + 1]{};
		Check(
		    GetTempPathW(ARRAYSIZE(temporaryDirectory), temporaryDirectory) != 0,
		    "Could not find the temp directory.");
		Check(GetTempFileNameW(temporaryDirectory, L"fwd", 0, temporaryPath) != 0, "Could not create a temp file.");
	}
	const auto deleteTemporaryFile = wil::scope_exit(
	    [&]
	    {
		    if (temporaryPath[0] != L'\0')
		    {
			    DeleteFileW(temporaryPath);
		    }
	    });
	// a failed check leaves the report open; close it before the temp file is deleted, and release its JSON
	// objects before CoUninitialize unloads their DLL, so static destruction does not call into freed code
	const auto closeReport = wil::scope_exit(
	    []() noexcept
	    {
		    CloseProfileJsonReport();
	    });
	PCWSTR const outputPath = argc == 2 ? argv[1] : temporaryPath;

	// FWDIAGNOSE_JSON_CAPTURE_DIR names an empty folder for tests\Test-FwDiagnoseJsonSchemas.ps1 to validate; the
	// folder is created when it does not exist
	std::wstring captureFolder(32768, L'\0');
	const auto captureFolderLength =
	    GetEnvironmentVariableW(L"FWDIAGNOSE_JSON_CAPTURE_DIR", captureFolder.data(), static_cast<DWORD>(captureFolder.size()));
	if (captureFolderLength != 0)
	{
		Check(captureFolderLength < captureFolder.size(), "FWDIAGNOSE_JSON_CAPTURE_DIR is too long.");
		captureFolder.resize(captureFolderLength);
		g_captureSink.folder = std::filesystem::absolute(captureFolder);
		std::filesystem::create_directories(g_captureSink.folder);
		Check(std::filesystem::is_empty(g_captureSink.folder), "FWDIAGNOSE_JSON_CAPTURE_DIR is not an empty folder.");
	}

	using namespace winrt::Windows::Data::Json;
	Check(IsShieldsCommand(L"-enable-shields-up:public", L"-enable-shields-up"), "Profile suffix rejected.");
	Check(
	    IsShieldsCommand(L"-disable-shields-up:PRIVATE", L"-disable-shields-up"),
	    "Case insensitive suffix rejected.");
	Check(!IsShieldsCommand(L"-enable-shields-up:invalid", L"-enable-shields-up"), "Invalid suffix accepted.");
	Check(!IsShieldsCommand(L"-enable-shields-up-extra", L"-enable-shields-up"), "Invalid command prefix accepted.");

	const auto unavailable = GetJsonCodedValueObject(std::nullopt, PolicyValueKind::Boolean);
	Check(unavailable.GetNamedValue(L"code").ValueType() == JsonValueType::Null, "Unavailable code not null.");
	Check(unavailable.GetNamedString(L"state") == L"unavailable", "Unavailable state incorrect.");
	Check(
	    GetJsonCodedValueObject(2, PolicyValueKind::Boolean).GetNamedString(L"state") == L"not_configured",
	    "Not configured lost.");
	Check(
	    GetJsonCodedValueObject(999, PolicyValueKind::Action).GetNamedNumber(L"code") == 999,
	    "Unknown raw code lost.");
	JsonObject escaped;
	escaped.SetNamedValue(L"text", String(L"quote\" slash\\ newline\n \u03a9 \u4e2d"));
	const auto formatted = PrettifyJson(escaped);
	Check(
	    JsonObject::Parse(formatted).GetNamedString(L"text") == L"quote\" slash\\ newline\n \u03a9 \u4e2d",
	    "Unicode or escaping failed round trip.");
	Check(
	    PrettifyJson(GetJsonCodedValueObject(1, PolicyValueKind::Boolean)) == L"{ \"code\": 1, \"state\": \"true\" }",
	    "Coded pair not inline.");
	JsonObject category;
	JsonArray ruleDetails;
	ruleDetails.Append(String(L"example-rule"));
	category.SetNamedValue(L"rules", ruleDetails);
	category.SetNamedValue(L"count", JsonValue::CreateNumberValue(1));
	category.SetNamedValue(L"category", String(L"parsing_error"));
	Check(
	    PrettifyJson(category) ==
	        L"{\n  \"category\": \"parsing_error\",\n  \"count\": 1,\n  \"rules\": [\n    \"example-rule\"\n  ]\n}",
	    "Category fields are not in category/count/rules order.");
	category.Remove(L"rules");
	Check(
	    PrettifyJson(category) == L"{\n  \"category\": \"parsing_error\",\n  \"count\": 1\n}",
	    "Nonverbose category fields are not in category/count order.");
	category.SetNamedValue(L"extraField", String(L"preserved"));
	{
		const auto pauseKeyOrderCheck = PauseKeyOrderCheck();
		Check(
		    JsonObject::Parse(PrettifyJson(category)).GetNamedString(L"extraField") == L"preserved",
		    "Ordered formatting dropped an additional category field.");
	}
	JsonObject analysis;
	analysis.SetNamedValue(L"categories", JsonArray{});
	analysis.SetNamedValue(L"errorRuleCount", JsonValue::CreateNumberValue(0));
	analysis.SetNamedValue(L"totalRuleCount", JsonValue::CreateNumberValue(733));
	Check(
	    PrettifyJson(analysis) == L"{\n  \"totalRuleCount\": 733,\n  \"errorRuleCount\": 0,\n  \"categories\": []\n}",
	    "Status analysis fields are not in total/error/categories order.");
	analysis.SetNamedValue(L"extraField", String(L"preserved"));
	{
		const auto pauseKeyOrderCheck = PauseKeyOrderCheck();
		Check(
		    JsonObject::Parse(PrettifyJson(analysis)).GetNamedString(L"extraField") == L"preserved",
		    "Ordered formatting dropped an additional status analysis field.");
	}

	FirewallProfileData profile;
	profile.disabledInterfaceAliases.emplace();
	for (const auto* property :
	     {L"profile",
	      L"enabled",
	      L"defaultInboundAction",
	      L"defaultOutboundAction",
	      L"allowInboundRules",
	      L"allowLocalFirewallRules",
	      L"allowUserApps",
	      L"allowUserPorts",
	      L"allowUnicastResponseToMulticast",
	      L"blockAllInboundTraffic"})
	{
		profile.diagnostics.push_back(
		    {.property = property,
		     .operation = L"test_collection",
		     .message = L"Property read failed.",
		     .error = E_ACCESSDENIED});
	}
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	WriteFirewallProfileJson(profile, JsonCommand::AnalyzeRules);
	const auto output =
	    FirstReportResult().GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").GetAt(0).GetObject();
	Check(output.GetNamedValue(L"profile").ValueType() == JsonValueType::Null, "Missing name not null.");
	Check(output.GetNamedObject(L"enabled").GetNamedString(L"state") == L"unavailable", "Missing enabled defaulted.");
	Check(
	    output.GetNamedObject(L"blockAllInboundTraffic").GetNamedValue(L"value").ValueType() == JsonValueType::Null,
	    "Failed Shields Up read defaulted.");
	Check(output.GetNamedArray(L"diagnostics").Size() == 10, "Missing property diagnostics incomplete.");
	Check(output.GetNamedArray(L"disabledInterfaceAliases").Size() == 0, "Documented null aliases not empty.");
	Check(output.GetNamedString(L"status") == L"partial", "Failures reported completed.");

	Check(
	    output.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedObject(L"error").GetNamedNumber(L"code") ==
	        static_cast<uint32_t>(E_ACCESSDENIED),
	    "Collected failure code not preserved.");
	FirewallProfileData collected;
	collected.name = L"Public";
	collected.enabled = 999;
	collected.blockAllInboundTraffic = false;
	collected.defaultInboundAction = 2;
	collected.defaultOutboundAction = 4;
	collected.allowInboundRules = 0;
	collected.allowLocalFirewallRules = 1;
	collected.allowUserApps = 2;
	collected.allowUserPorts = 1;
	collected.allowUnicastResponseToMulticast = 0;
	collected.disabledInterfaceAliases = {L"test-interface"};
	collected.diagnostics.push_back(
	    {.property = L"enabled",
	     .operation = L"IWbemClassObject::Get",
	     .message = L"Unknown policy value.",
	     .sourceProperty = L"Enabled",
	     .unknownValue = 999});
	WriteFirewallProfileJson(collected, JsonCommand::AnalyzeRules);
	const auto collectedOutput =
	    FirstReportResult().GetNamedObject(L"data").GetNamedArray(L"firewallProfiles").GetAt(1).GetObject();
	Check(collectedOutput.GetNamedString(L"profile") == L"public", "Collected profile name lost.");
	Check(collectedOutput.GetNamedObject(L"enabled").GetNamedNumber(L"code") == 999, "Collected unknown code lost.");
	Check(
	    !collectedOutput.GetNamedObject(L"blockAllInboundTraffic").GetNamedBoolean(L"value"),
	    "False Shields Up lost.");
	Check(
	    collectedOutput.GetNamedObject(L"defaultInboundAction").GetNamedString(L"state") == L"allow",
	    "Collected action lost.");
	Check(
	    collectedOutput.GetNamedObject(L"defaultOutboundAction").GetNamedNumber(L"code") == 4,
	    "Outbound action lost.");
	Check(collectedOutput.GetNamedObject(L"allowInboundRules").GetNamedNumber(L"code") == 0, "False setting lost.");
	Check(
	    collectedOutput.GetNamedObject(L"allowLocalFirewallRules").GetNamedNumber(L"code") == 1,
	    "True setting lost.");
	Check(
	    collectedOutput.GetNamedObject(L"allowUserApps").GetNamedString(L"state") == L"not_configured",
	    "Not configured lost.");
	Check(collectedOutput.GetNamedObject(L"allowUserPorts").GetNamedNumber(L"code") == 1, "User port setting lost.");
	Check(
	    collectedOutput.GetNamedObject(L"allowUnicastResponseToMulticast").GetNamedNumber(L"code") == 0,
	    "Multicast setting lost.");
	Check(
	    collectedOutput.GetNamedArray(L"disabledInterfaceAliases").GetAt(0).GetString() == L"test-interface",
	    "Collected alias lost.");
	const auto warning = collectedOutput.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    warning.GetNamedString(L"severity") == L"warning" && !warning.HasKey(L"error"),
	    "Unknown value warning absent.");
	Check(warning.GetNamedObject(L"subject").GetNamedString(L"sourceProperty") == L"Enabled", "Source property lost.");
	const auto profileText = PrettifyJson(collectedOutput);
	size_t nextField = 0;
	for (const auto* key :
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
	      L"diagnostics"})
	{
		const auto position = profileText.find(std::wstring(L"\n  \"") + key + L"\":", nextField);
		Check(position != std::wstring::npos, "Firewall profile fields are not in the required order.");
		nextField = position + 1;
	}
	Check(JsonObject::Parse(profileText).Size() == collectedOutput.Size(), "Ordered formatting lost profile fields.");
	collectedOutput.SetNamedValue(L"extraField", String(L"preserved"));
	{
		const auto pauseKeyOrderCheck = PauseKeyOrderCheck();
		Check(
		    JsonObject::Parse(PrettifyJson(collectedOutput)).GetNamedString(L"extraField") == L"preserved",
		    "Ordered formatting dropped an additional profile field.");
		collectedOutput.Remove(L"extraField");
		Check(
		    JsonObject::Parse(PrettifyJson(output)).GetNamedValue(L"profile").ValueType() == JsonValueType::Null,
		    "Ordered formatting lost unavailable profile values.");
	}

	FirewallPolicyObjects store;
	const RuleStatusCategories categories;
	Check(
	    std::wstring_view(categories.partiallyIgnored.name) == L"partially_ignored",
	    "Partially ignored category name incorrect.");
	Check(std::wstring_view(categories.ignored.name) == L"ignored", "Ignored category name incorrect.");
	Check(std::wstring_view(categories.parsingError.name) == L"parsing_error", "Parsing category name incorrect.");
	Check(std::wstring_view(categories.semanticError.name) == L"semantic_error", "Semantic category name incorrect.");
	Check(std::wstring_view(categories.runtimeError.name) == L"runtime_error", "Runtime category name incorrect.");
	Check(std::wstring_view(categories.unknown.name) == L"unknown", "Unknown category name incorrect.");
	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::NotPerformed);
	const auto stores = FirstReportResult().GetNamedObject(L"data").GetNamedArray(L"stores");
	Check(stores.GetAt(0).GetObject().GetNamedString(L"status") == L"completed", "Empty store not completed.");
	Check(stores.GetAt(0).GetObject().GetNamedNumber(L"ruleCount") == 0, "Empty store count missing.");
	Check(!stores.GetAt(0).GetObject().HasKey(L"ruleDetails"), "Empty store has details that were not collected.");
	store.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::NotPerformed);
	Check(stores.GetAt(1).GetObject().GetNamedString(L"status") == L"not_present", "Absent store treated as empty.");
	Check(
	    stores.GetAt(1).GetObject().GetNamedArray(L"diagnostics").Size() == 1,
	    "Unexpected missing-store diagnostic suppressed.");
	store.load_result = E_ACCESSDENIED;
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::NotPerformed);
	const auto failedStore = stores.GetAt(2).GetObject();
	Check(failedStore.GetNamedString(L"status") == L"failed", "Access denial treated as empty.");
	Check(
	    failedStore.GetNamedArray(L"diagnostics")
	            .GetAt(0)
	            .GetObject()
	            .GetNamedObject(L"error")
	            .GetNamedNumber(L"code") == static_cast<uint32_t>(E_ACCESSDENIED),
	    "Store error code lost.");
	store.load_result = S_OK;
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	Check(
	    stores.GetAt(3).GetObject().GetNamedObject(L"ruleDetails").GetNamedArray(L"categories").Size() == 0,
	    "Nonverbose zero categories were not omitted.");
	const auto normalAnalysis = stores.GetAt(3).GetObject().GetNamedObject(L"ruleDetails");
	const auto normalStore = stores.GetAt(3).GetObject();
	Check(!normalStore.HasKey(L"statusAnalysis"), "Old store analysis field retained.");
	const auto storeText = PrettifyJson(normalStore);
	size_t nextStoreField = 0;
	for (const auto* key : {L"store", L"displayName", L"ruleDetails", L"status", L"diagnostics"})
	{
		const auto position = storeText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreField);
		Check(position != std::wstring::npos, "Store fields are not in the required order.");
		nextStoreField = position + 1;
	}
	Check(JsonObject::Parse(storeText).Size() == normalStore.Size(), "Ordered formatting lost store fields.");
	Check(
	    normalAnalysis.GetNamedNumber(L"totalRuleCount") == 0 && normalAnalysis.GetNamedNumber(L"errorRuleCount") == 0,
	    "Nonverbose error count incorrect.");
	Check(!normalAnalysis.HasKey(L"noErrorRuleCount"), "Old nonverbose no-error count retained.");
	SetReportVerbose(true);
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	const auto verboseCategories =
	    stores.GetAt(4).GetObject().GetNamedObject(L"ruleDetails").GetNamedArray(L"categories");
	const auto verboseAnalysis = stores.GetAt(4).GetObject().GetNamedObject(L"ruleDetails");
	Check(!stores.GetAt(4).GetObject().HasKey(L"statusAnalysis"), "Old verbose store analysis field retained.");
	Check(
	    verboseAnalysis.GetNamedNumber(L"totalRuleCount") == 0 &&
	        verboseAnalysis.GetNamedNumber(L"errorRuleCount") == 0,
	    "Verbose error count incorrect.");
	Check(!verboseAnalysis.HasKey(L"noErrorRuleCount"), "Old verbose no-error count retained.");
	Check(verboseCategories.Size() == 0, "Error-free verbose analysis contains zero-count categories.");
	store.store_type = FW_STORE_TYPE_GP_RSOP;
	store.store_type_string = "Group Policy (RSOP)";
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		store.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::NotPerformed);
		const auto absent = stores.GetAt(stores.Size() - 1).GetObject();
		Check(absent.GetNamedString(L"store") == L"group_policy_rsop", "Absent RSOP identity lost.");
		Check(absent.GetNamedString(L"status") == L"not_present", "Absent RSOP status incorrect.");
		Check(!absent.HasKey(L"diagnostics"), "Expected RSOP absence produced diagnostics.");
		Check(!absent.HasKey(L"ruleDetails") && !absent.HasKey(L"ruleCount"), "Absent RSOP treated as empty.");
		store.load_result = E_ACCESSDENIED;
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::NotPerformed);
		const auto denied = stores.GetAt(stores.Size() - 1).GetObject();
		Check(denied.GetNamedString(L"status") == L"failed", "RSOP access denial treated as absence.");
		Check(
		    denied.GetNamedArray(L"diagnostics")
		            .GetAt(0)
		            .GetObject()
		            .GetNamedObject(L"error")
		            .GetNamedNumber(L"code") == static_cast<uint32_t>(E_ACCESSDENIED),
		    "RSOP access denial diagnostic lost.");
	}

	store.store_type = FW_STORE_TYPE_LOCAL;
	store.store_type_string = "Local";
	store.load_result = S_OK;
	ApplicationAnalysis applications;
	applications.applicationRuleCount = 5;
	applications.perUserVariableRuleCount = 1;
	applications.missingApplicationRules.push_back(
	    {L"per-user-rule",
	     L"Per-user rule",
	     L"%LOCALUSERPROFILE%\\app.exe",
	     ApplicationFindingReason::PerUserEnvironmentVariable,
	     S_OK});
	applications.missingApplicationRules.push_back(
	    {L"missing-rule",
	     nullptr,
	     L"C:\\missing\\app.exe",
	     ApplicationFindingReason::FileLookupFailed,
	     HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)});
	applications.serviceProfileVariableRules.push_back(
	    {L"service-rule",
	     L"Service rule",
	     L"%APPDATA%\\app.exe",
	     ApplicationFindingReason::ServiceProfileEnvironmentVariable,
	     S_OK});
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteApplicationAnalysisJson(store, applications, JsonCommand::AnalyzeRules);
		const auto applicationStore = stores.GetAt(stores.Size() - 1).GetObject();
		const auto section = applicationStore.GetNamedObject(L"applicationAnalysis");
		Check(section.GetNamedString(L"status") == L"completed" && !section.HasKey(L"reason"), "File check status.");
		Check(section.GetNamedNumber(L"applicationRuleCount") == 5, "Application rule count lost.");
		Check(section.GetNamedNumber(L"missingApplicationRuleCount") == 2, "Missing application count lost.");
		Check(section.GetNamedNumber(L"perUserVariableRuleCount") == 1, "Per-user count lost.");
		Check(section.GetNamedNumber(L"serviceProfileVariableRuleCount") == 1, "Service-profile count lost.");
		const auto serviceRule = section.GetNamedArray(L"serviceProfileVariableRules").GetAt(0).GetObject();
		Check(
		    serviceRule.GetNamedString(L"application") == L"%APPDATA%\\app.exe" && !serviceRule.HasKey(L"reason"),
		    "Service-profile rule entry incorrect.");
		// item 14.3: only a file lookup names the API that failed
		Check(!serviceRule.HasKey(L"operation"), "A service-profile rule entry names an operation.");
		Check(section.HasKey(L"missingApplicationRules") == verbose, "Missing rules not limited to verbose output.");

		size_t nextStoreKey = 0;
		const auto applicationStoreText = PrettifyJson(applicationStore);
		for (const auto* key : {L"store", L"displayName", L"ruleDetails", L"applicationAnalysis", L"status"})
		{
			const auto position = applicationStoreText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreKey);
			Check(position != std::wstring::npos, "Application analysis is not after ruleDetails.");
			nextStoreKey = position + 1;
		}

		size_t nextKey = 0;
		const auto sectionText = PrettifyJson(section);
		for (const auto* key :
		     {L"status",
		      L"applicationRuleCount",
		      L"missingApplicationRuleCount",
		      L"uncheckedApplicationRuleCount",
		      L"perUserVariableRuleCount",
		      L"serviceProfileVariableRuleCount",
		      L"serviceProfileVariableRules",
		      L"uncheckedApplicationRules",
		      L"missingApplicationRules"})
		{
			const auto position = sectionText.find(std::wstring(L"\n  \"") + key + L"\":", nextKey);
			Check(
			    position != std::wstring::npos || (!verbose && std::wstring_view(key) == L"missingApplicationRules"),
			    "Application analysis fields are missing or not in the required order.");
			if (position != std::wstring::npos)
			{
				nextKey = position + 1;
			}
		}
		Check(JsonObject::Parse(sectionText).Size() == section.Size(), "Ordered formatting lost analysis fields.");
		if (verbose)
		{
			const auto missing = section.GetNamedArray(L"missingApplicationRules");
			const auto perUser = missing.GetAt(0).GetObject();
			Check(
			    perUser.GetNamedString(L"reason") == L"per_user_environment_variable" && !perUser.HasKey(L"error"),
			    "Per-user missing rule entry incorrect.");
			Check(!perUser.HasKey(L"operation"), "A per-user missing rule entry names an operation.");
			const auto lookup = missing.GetAt(1).GetObject();
			Check(lookup.GetNamedValue(L"name").ValueType() == JsonValueType::Null, "Absent rule name not null.");
			Check(lookup.GetNamedString(L"reason") == L"file_lookup_failed", "Lookup failure reason incorrect.");
			Check(
			    lookup.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070003",
			    "Lookup failure error lost.");
			const auto lookupText = PrettifyJson(lookup);
			Check(
			    lookupText.find(L"\"ruleId\"") < lookupText.find(L"\"name\"") &&
			        lookupText.find(L"\"name\"") < lookupText.find(L"\"application\"") &&
			        lookupText.find(L"\"application\"") < lookupText.find(L"\"reason\"") &&
			        lookupText.find(L"\"reason\"") < lookupText.find(L"\"error\""),
			    "Application rule entry fields are not in the required order.");
			// item 14.3: a missing file_lookup_failed entry names the API, between the reason and the error
			Check(
			    lookup.HasKey(L"operation") && lookup.GetNamedString(L"operation") == L"FindFirstFileExW" &&
			        lookupText.find(L"\"reason\"") < lookupText.find(L"\"operation\"") &&
			        lookupText.find(L"\"operation\"") < lookupText.find(L"\"error\""),
			    "A missing file_lookup_failed entry does not name FindFirstFileExW between the reason and the error.");
			Check(
			    lookupText.find(L"\"domain\"") < lookupText.find(L"\"code\"") &&
			        lookupText.find(L"\"code\"") < lookupText.find(L"\"hex\""),
			    "Error fields are not in domain/code/hex order.");
		}
	}
	applications.fileCheck = ApplicationFileCheck::SkippedWow64Redirection;
	WriteApplicationAnalysisJson(store, applications, JsonCommand::AnalyzeRules);
	const auto skipped = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"applicationAnalysis");
	Check(
	    skipped.GetNamedString(L"status") == L"skipped" && skipped.GetNamedString(L"reason") == L"wow64_redirection",
	    "WOW64 skip not reported.");
	Check(
	    stores.GetAt(stores.Size() - 2).GetObject().GetNamedObject(L"applicationAnalysis").GetNamedString(L"status") ==
	        L"completed",
	    "Application analysis written to an older store record.");

	// a store with no application rules still has the section, with zero counts and empty lists
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteApplicationAnalysisJson(store, ApplicationAnalysis{}, JsonCommand::AnalyzeRules);
		const auto empty = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"applicationAnalysis");
		Check(empty.GetNamedString(L"status") == L"completed", "Empty analysis not completed.");
		for (const auto* key :
		     {L"applicationRuleCount",
		      L"missingApplicationRuleCount",
		      L"uncheckedApplicationRuleCount",
		      L"perUserVariableRuleCount",
		      L"serviceProfileVariableRuleCount"})
		{
			Check(empty.GetNamedNumber(key) == 0, "Empty analysis count not zero.");
		}
		Check(empty.GetNamedArray(L"serviceProfileVariableRules").Size() == 0, "Empty warning list not empty.");
		Check(empty.GetNamedArray(L"uncheckedApplicationRules").Size() == 0, "Empty unchecked list not written.");
		Check(
		    verbose ? empty.GetNamedArray(L"missingApplicationRules").Size() == 0
		            : !empty.HasKey(L"missingApplicationRules"),
		    "Empty missing-rule list incorrect for the verbosity.");
		Check(JsonObject::Parse(PrettifyJson(empty)).Size() == empty.Size(), "Empty analysis lost fields.");
	}

	// every string field of a finding can be absent
	ApplicationAnalysis nullFields;
	nullFields.applicationRuleCount = 1;
	nullFields.missingApplicationRules.push_back(
	    {.reason = ApplicationFindingReason::FileLookupFailed, .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)});
	WriteApplicationAnalysisJson(store, nullFields, JsonCommand::AnalyzeRules);
	const auto nullEntry = stores.GetAt(stores.Size() - 1)
	                           .GetObject()
	                           .GetNamedObject(L"applicationAnalysis")
	                           .GetNamedArray(L"missingApplicationRules")
	                           .GetAt(0)
	                           .GetObject();
	for (const auto* key : {L"ruleId", L"name", L"application"})
	{
		Check(nullEntry.GetNamedValue(key).ValueType() == JsonValueType::Null, "Absent finding field not null.");
	}
	Check(
	    JsonObject::Parse(PrettifyJson(nullEntry)).GetNamedValue(L"ruleId").ValueType() == JsonValueType::Null,
	    "Ordered formatting lost a null rule ID.");
	PackageAnalysis packages;
	packages.packageIdRuleCount = 2;
	packages.packageFamilyNameRuleCount = 3;
	// a rule missing both references appears in both lists
	packages.missingPackageRules.push_back(
	    {L"both-rule", L"Both rule", PackageReference::PackageId, L"S-1-15-2-999", L"both rule"});
	packages.missingPackageRules.push_back(
	    {L"both-rule", L"Both rule", PackageReference::PackageFamilyName, L"Missing.App_x", L"both rule"});
	packages.missingPackageRules.push_back(
	    {L"family-rule", nullptr, PackageReference::PackageFamilyName, L"Missing.App_x", L""});
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteApplicationAnalysisJson(store, applications, JsonCommand::AnalyzeRules);
		WritePackageAnalysisJson(store, packages, JsonCommand::AnalyzeRules);
		const auto packageStore = stores.GetAt(stores.Size() - 1).GetObject();
		const auto section = packageStore.GetNamedObject(L"packageAnalysis");
		Check(section.GetNamedString(L"status") == L"completed", "Package analysis status incorrect.");
		Check(section.GetNamedNumber(L"packageIdRuleCount") == 2, "Package ID rule count lost.");
		Check(section.GetNamedNumber(L"missingPackageIdRuleCount") == 1, "Missing package ID count incorrect.");
		Check(section.GetNamedNumber(L"packageFamilyNameRuleCount") == 3, "Package family name rule count lost.");
		Check(
		    section.GetNamedNumber(L"missingPackageFamilyNameRuleCount") == 2,
		    "Missing package family name count incorrect.");
		Check(!section.HasKey(L"diagnostics"), "Completed package analysis has diagnostics.");
		Check(
		    section.HasKey(L"missingPackageIdRules") == verbose &&
		        section.HasKey(L"missingPackageFamilyNameRules") == verbose,
		    "Missing package rules not limited to verbose output.");

		size_t nextStoreKey = 0;
		const auto packageStoreText = PrettifyJson(packageStore);
		for (const auto* key :
		     {L"store", L"displayName", L"ruleDetails", L"applicationAnalysis", L"packageAnalysis", L"status"})
		{
			const auto position = packageStoreText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreKey);
			Check(position != std::wstring::npos, "Package analysis is not after applicationAnalysis.");
			nextStoreKey = position + 1;
		}

		size_t nextKey = 0;
		const auto sectionText = PrettifyJson(section);
		for (const auto* key :
		     {L"status",
		      L"packageIdRuleCount",
		      L"missingPackageIdRuleCount",
		      L"packageFamilyNameRuleCount",
		      L"missingPackageFamilyNameRuleCount",
		      L"missingPackageIdRules",
		      L"missingPackageFamilyNameRules"})
		{
			const auto position = sectionText.find(std::wstring(L"\n  \"") + key + L"\":", nextKey);
			Check(
			    position != std::wstring::npos || (!verbose && std::wstring_view(key).starts_with(L"missingPackage") &&
			                                       std::wstring_view(key).ends_with(L"Rules")),
			    "Package analysis fields are missing or not in the required order.");
			if (position != std::wstring::npos)
			{
				nextKey = position + 1;
			}
		}
		Check(JsonObject::Parse(sectionText).Size() == section.Size(), "Ordered formatting lost package fields.");
		if (verbose)
		{
			const auto idRules = section.GetNamedArray(L"missingPackageIdRules");
			Check(idRules.Size() == 1, "Missing package ID list incorrect.");
			const auto idRule = idRules.GetAt(0).GetObject();
			Check(
			    idRule.GetNamedString(L"ruleId") == L"both-rule" && idRule.GetNamedString(L"name") == L"Both rule" &&
			        idRule.GetNamedString(L"packageId") == L"S-1-15-2-999" && idRule.Size() == 6,
			    "Missing package ID entry incorrect.");
			const auto familyRules = section.GetNamedArray(L"missingPackageFamilyNameRules");
			Check(familyRules.Size() == 2, "A rule missing both references is not in both lists.");
			const auto familyRule = familyRules.GetAt(1).GetObject();
			Check(
			    familyRule.GetNamedString(L"ruleId") == L"family-rule" &&
			        familyRule.GetNamedValue(L"name").ValueType() == JsonValueType::Null &&
			        familyRule.GetNamedString(L"packageFamilyName") == L"Missing.App_x" && familyRule.Size() == 6,
			    "Missing package family name entry incorrect.");
			const auto familyText = PrettifyJson(familyRule);
			Check(
			    familyText.find(L"\"ruleId\"") < familyText.find(L"\"name\"") &&
			        familyText.find(L"\"name\"") < familyText.find(L"\"packageFamilyName\""),
			    "Package rule entry fields are not in the required order.");
		}
	}

	// a store with no package rules still has the section, with zero counts and empty lists
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WritePackageAnalysisJson(store, PackageAnalysis{}, JsonCommand::AnalyzeRules);
		const auto empty = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"packageAnalysis");
		Check(empty.GetNamedString(L"status") == L"completed", "Empty package analysis not completed.");
		for (const auto* key :
		     {L"packageIdRuleCount",
		      L"missingPackageIdRuleCount",
		      L"packageFamilyNameRuleCount",
		      L"missingPackageFamilyNameRuleCount"})
		{
			Check(empty.GetNamedNumber(key) == 0, "Empty package analysis count not zero.");
		}
		Check(
		    verbose ? empty.GetNamedArray(L"missingPackageIdRules").Size() == 0 &&
		                  empty.GetNamedArray(L"missingPackageFamilyNameRules").Size() == 0
		            : !empty.HasKey(L"missingPackageIdRules") && !empty.HasKey(L"missingPackageFamilyNameRules"),
		    "Empty package lists incorrect for the verbosity.");
	}

	// the installed packages could not be loaded: no counts, one diagnostic with the error
	PackageAnalysis notLoaded;
	notLoaded.packagesLoadResult = E_ACCESSDENIED;
	notLoaded.packagesLoadOperation = L"IPackageManager::FindPackages";
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WritePackageAnalysisJson(store, notLoaded, JsonCommand::AnalyzeRules);
	const auto failedPackages = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"packageAnalysis");
	Check(
	    failedPackages.GetNamedString(L"status") == L"failed" && failedPackages.Size() == 2 &&
	        !failedPackages.HasKey(L"packageIdRuleCount"),
	    "Failed package analysis has counts.");
	const auto packageDiagnostic = failedPackages.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    packageDiagnostic.GetNamedString(L"code") == L"app_packages_not_loaded" &&
	        packageDiagnostic.GetNamedString(L"operation") == L"IPackageManager::FindPackages" &&
	        packageDiagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070005",
	    "Package load failure diagnostic incorrect.");
	const auto failedText = PrettifyJson(failedPackages);
	Check(failedText.find(L"\"status\"") < failedText.find(L"\"diagnostics\""), "Failed package fields out of order.");

	// every string field of a finding can be absent
	PackageAnalysis nullPackageFields;
	nullPackageFields.packageIdRuleCount = 1;
	nullPackageFields.missingPackageRules.push_back({.reference = PackageReference::PackageId});
	WritePackageAnalysisJson(store, nullPackageFields, JsonCommand::AnalyzeRules);
	const auto nullPackageEntry = stores.GetAt(stores.Size() - 1)
	                                  .GetObject()
	                                  .GetNamedObject(L"packageAnalysis")
	                                  .GetNamedArray(L"missingPackageIdRules")
	                                  .GetAt(0)
	                                  .GetObject();
	for (const auto* key : {L"ruleId", L"name", L"packageId"})
	{
		Check(nullPackageEntry.GetNamedValue(key).ValueType() == JsonValueType::Null, "Absent package field not null.");
	}
	// SID-owner analysis: two unresolved owners and two owners without a local profile
	UserOwnerAnalysis owners;
	owners.localProfileCheck = LocalProfileCheck::Completed;
	owners.localUserOwnerRuleCount = 5;
	owners.unresolvedSidRules.push_back(
	    {L"bad-sid-rule",
	     L"Bad SID rule",
	     L"not-a-sid",
	     UserOwnerResolveFailure::InvalidSidString,
	     HRESULT_FROM_WIN32(ERROR_INVALID_SID)});
	owners.unresolvedSidRules.push_back(
	    {L"unknown-rule",
	     nullptr,
	     L"S-1-5-21-1-2-3-1001",
	     UserOwnerResolveFailure::AccountLookupFailed,
	     HRESULT_FROM_WIN32(ERROR_NONE_MAPPED)});
	owners.missingLocalProfileRules.push_back(
	    {L"no-profile-rule", L"No profile rule", L"S-1-5-21-1-2-3-1002", L"CONTOSO", L"alice"});
	owners.missingLocalProfileRules.push_back({L"no-domain-rule", nullptr, L"S-1-5-21-1-2-3-1003", L"", L"bob"});
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WritePackageAnalysisJson(store, PackageAnalysis{}, JsonCommand::AnalyzeRules);
		WriteUserOwnerAnalysisJson(store, owners, JsonCommand::AnalyzeRules);
		const auto ownerStore = stores.GetAt(stores.Size() - 1).GetObject();
		const auto section = ownerStore.GetNamedObject(L"userOwnerAnalysis");
		Check(
		    section.GetNamedString(L"status") == L"completed" &&
		        section.GetNamedString(L"localProfileCheck") == L"completed" &&
		        section.GetNamedBoolean(L"missingLocalProfileRulesRecreated"),
		    "SID-owner analysis status incorrect.");
		Check(
		    section.GetNamedNumber(L"localUserOwnerRuleCount") == 5 &&
		        section.GetNamedNumber(L"unresolvedSidRuleCount") == 2 &&
		        section.GetNamedNumber(L"missingLocalProfileRuleCount") == 2,
		    "SID-owner analysis counts incorrect.");
		Check(!section.HasKey(L"diagnostics"), "Completed SID-owner analysis has diagnostics.");
		Check(
		    section.HasKey(L"unresolvedSidRules") == verbose && section.HasKey(L"missingLocalProfileRules") == verbose,
		    "SID-owner rule lists not limited to verbose output.");

		size_t nextStoreKey = 0;
		const auto ownerStoreText = PrettifyJson(ownerStore);
		for (const auto* key : {L"store", L"displayName", L"packageAnalysis", L"userOwnerAnalysis", L"status"})
		{
			const auto position = ownerStoreText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreKey);
			Check(position != std::wstring::npos, "SID-owner analysis is not after packageAnalysis.");
			nextStoreKey = position + 1;
		}

		size_t nextKey = 0;
		const auto sectionText = PrettifyJson(section);
		for (const auto* key :
		     {L"status",
		      L"localUserOwnerRuleCount",
		      L"unresolvedSidRuleCount",
		      L"localProfileCheck",
		      L"missingLocalProfileRulesRecreated",
		      L"missingLocalProfileRuleCount",
		      L"unresolvedSidRules",
		      L"missingLocalProfileRules"})
		{
			const auto position = sectionText.find(std::wstring(L"\n  \"") + key + L"\":", nextKey);
			Check(
			    position != std::wstring::npos || (!verbose && std::wstring_view(key).ends_with(L"Rules")),
			    "SID-owner analysis fields are missing or not in the required order.");
			if (position != std::wstring::npos)
			{
				nextKey = position + 1;
			}
		}
		Check(JsonObject::Parse(sectionText).Size() == section.Size(), "Ordered formatting lost SID-owner fields.");
		if (verbose)
		{
			const auto unresolved = section.GetNamedArray(L"unresolvedSidRules");
			Check(unresolved.Size() == 2, "Unresolved SID list incorrect.");
			const auto invalid = unresolved.GetAt(0).GetObject();
			Check(
			    invalid.GetNamedString(L"ruleId") == L"bad-sid-rule" &&
			        invalid.GetNamedString(L"name") == L"Bad SID rule" &&
			        invalid.GetNamedString(L"localUserOwnerSid") == L"not-a-sid" &&
			        invalid.GetNamedString(L"reason") == L"invalid_sid_string" &&
			        invalid.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070539" && invalid.Size() == 8,
			    "Invalid SID entry incorrect.");
			const auto lookup = unresolved.GetAt(1).GetObject();
			Check(
			    lookup.GetNamedValue(L"name").ValueType() == JsonValueType::Null &&
			        lookup.GetNamedString(L"reason") == L"account_lookup_failed" &&
			        lookup.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070534",
			    "Account lookup failure entry incorrect.");
			const auto lookupText = PrettifyJson(lookup);
			Check(
			    lookupText.find(L"\"ruleId\"") < lookupText.find(L"\"name\"") &&
			        lookupText.find(L"\"name\"") < lookupText.find(L"\"localUserOwnerSid\"") &&
			        lookupText.find(L"\"localUserOwnerSid\"") < lookupText.find(L"\"reason\"") &&
			        lookupText.find(L"\"reason\"") < lookupText.find(L"\"error\""),
			    "Unresolved SID entry fields are not in the required order.");

			const auto missing = section.GetNamedArray(L"missingLocalProfileRules");
			Check(missing.Size() == 2, "Missing local profile list incorrect.");
			const auto withDomain = missing.GetAt(0).GetObject();
			Check(
			    withDomain.GetNamedString(L"ruleId") == L"no-profile-rule" &&
			        withDomain.GetNamedString(L"name") == L"No profile rule" &&
			        withDomain.GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-1002" &&
			        withDomain.GetNamedString(L"domain") == L"CONTOSO" &&
			        withDomain.GetNamedString(L"user") == L"alice" && withDomain.Size() == 8,
			    "Missing local profile entry incorrect.");
			const auto withoutDomain = missing.GetAt(1).GetObject();
			Check(
			    withoutDomain.GetNamedString(L"domain").empty() && withoutDomain.GetNamedString(L"user") == L"bob",
			    "An account without a domain is not an empty domain.");
			const auto missingText = PrettifyJson(withDomain);
			Check(
			    missingText.find(L"\"localUserOwnerSid\"") < missingText.find(L"\"domain\"") &&
			        missingText.find(L"\"domain\"") < missingText.find(L"\"user\""),
			    "Missing local profile entry fields are not in the required order.");
		}
	}

	// a store with no owner rules still has the section; the local-profile check does not apply to it
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteUserOwnerAnalysisJson(store, UserOwnerAnalysis{}, JsonCommand::AnalyzeRules);
		const auto empty = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"userOwnerAnalysis");
		Check(
		    empty.GetNamedString(L"status") == L"completed" &&
		        empty.GetNamedString(L"localProfileCheck") == L"not_applicable" &&
		        !empty.GetNamedBoolean(L"missingLocalProfileRulesRecreated") &&
		        empty.GetNamedNumber(L"localUserOwnerRuleCount") == 0 &&
		        empty.GetNamedNumber(L"unresolvedSidRuleCount") == 0 && !empty.HasKey(L"missingLocalProfileRuleCount"),
		    "Empty SID-owner analysis incorrect.");
		Check(
		    verbose ? empty.GetNamedArray(L"unresolvedSidRules").Size() == 0 &&
		                  empty.GetNamedArray(L"missingLocalProfileRules").Size() == 0
		            : !empty.HasKey(L"unresolvedSidRules") && !empty.HasKey(L"missingLocalProfileRules"),
		    "Empty SID-owner lists incorrect for the verbosity.");
	}

	// the local profiles could not be read: the unresolved-SID check still ran
	UserOwnerAnalysis profilesNotRead;
	profilesNotRead.localProfileCheck = LocalProfileCheck::Failed;
	profilesNotRead.localProfilesReadResult = E_ACCESSDENIED;
	profilesNotRead.localProfilesReadOperation = L"RegOpenKeyExW";
	profilesNotRead.localUserOwnerRuleCount = 3;
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteUserOwnerAnalysisJson(store, profilesNotRead, JsonCommand::AnalyzeRules);
	const auto partialOwners = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"userOwnerAnalysis");
	Check(
	    partialOwners.GetNamedString(L"status") == L"partial" &&
	        partialOwners.GetNamedString(L"localProfileCheck") == L"failed" &&
	        partialOwners.GetNamedBoolean(L"missingLocalProfileRulesRecreated") &&
	        partialOwners.GetNamedNumber(L"localUserOwnerRuleCount") == 3 &&
	        !partialOwners.HasKey(L"missingLocalProfileRuleCount"),
	    "Partial SID-owner analysis incorrect.");
	const auto profileDiagnostic = partialOwners.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    profileDiagnostic.GetNamedString(L"code") == L"local_profiles_not_read" &&
	        profileDiagnostic.GetNamedString(L"operation") == L"RegOpenKeyExW" &&
	        profileDiagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == L"localProfiles" &&
	        profileDiagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070005",
	    "Local profile read failure diagnostic incorrect.");
	const auto partialText = PrettifyJson(partialOwners);
	Check(
	    partialText.find(L"\"localProfileCheck\"") < partialText.find(L"\"unresolvedSidRules\"") &&
	        partialText.find(L"\"missingLocalProfileRules\"") < partialText.find(L"\"diagnostics\""),
	    "Partial SID-owner fields out of order.");

	// every string field of a finding can be absent
	UserOwnerAnalysis nullOwnerFields;
	nullOwnerFields.localProfileCheck = LocalProfileCheck::Completed;
	nullOwnerFields.unresolvedSidRules.push_back({});
	nullOwnerFields.missingLocalProfileRules.push_back({.domain = nullptr, .user = nullptr});
	WriteUserOwnerAnalysisJson(store, nullOwnerFields, JsonCommand::AnalyzeRules);
	const auto nullOwners = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"userOwnerAnalysis");
	const auto nullUnresolved = nullOwners.GetNamedArray(L"unresolvedSidRules").GetAt(0).GetObject();
	for (const auto* key : {L"ruleId", L"name", L"localUserOwnerSid"})
	{
		Check(nullUnresolved.GetNamedValue(key).ValueType() == JsonValueType::Null, "Absent SID-owner field not null.");
	}
	const auto nullMissing = nullOwners.GetNamedArray(L"missingLocalProfileRules").GetAt(0).GetObject();
	for (const auto* key : {L"ruleId", L"name", L"localUserOwnerSid", L"domain", L"user"})
	{
		Check(nullMissing.GetNamedValue(key).ValueType() == JsonValueType::Null, "Absent profile field not null.");
	}

	// filter rankings: one rule name shared by two rules (one without an ID), and one single-rule name
	FilterRankings rankings;
	rankings.limit = 3;
	const RankedRuleName shared{
	    .ruleName = L"microsoft edge (mdns-in)",
	    .ruleCount = 2,
	    .filterCount = 396,
	    .filterConditionCount = 1452,
	    .ruleIds = {L"{edge-1}", nullptr}};
	const RankedRuleName single{
	    .ruleName = L"game bar",
	    .ruleCount = 1,
	    .filterCount = 108,
	    .filterConditionCount = 0,
	    .ruleIds = {L"{game}"}};
	rankings.byFilterCount = {shared, single};
	rankings.byFilterConditionCount = {shared};
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteUserOwnerAnalysisJson(store, UserOwnerAnalysis{}, JsonCommand::AnalyzeRules);
		WriteFilterRankingsJson(store, rankings, JsonCommand::AnalyzeRules);
		const auto rankingStore = stores.GetAt(stores.Size() - 1).GetObject();
		const auto section = rankingStore.GetNamedObject(L"filterRankings");
		Check(
		    section.GetNamedString(L"status") == L"completed" &&
		        section.GetNamedString(L"correlationMethod") == L"rule_name" &&
		        section.GetNamedString(L"filterScope") == L"all_wfp_filters" && section.GetNamedNumber(L"limit") == 3 &&
		        !section.HasKey(L"diagnostics"),
		    "Filter ranking fields incorrect.");
		const auto byFilters = section.GetNamedArray(L"byFilterCount");
		const auto byConditions = section.GetNamedArray(L"byFilterConditionCount");
		Check(byFilters.Size() == 2 && byConditions.Size() == 1, "Filter ranking lists incorrect.");
		const auto sharedEntry = byFilters.GetAt(0).GetObject();
		Check(
		    sharedEntry.GetNamedString(L"ruleName") == L"microsoft edge (mdns-in)" &&
		        sharedEntry.GetNamedNumber(L"ruleCount") == 2 && sharedEntry.GetNamedNumber(L"filterCount") == 396 &&
		        sharedEntry.GetNamedNumber(L"filterConditionCount") == 1452 &&
		        sharedEntry.Size() == (verbose ? 5u : 4u),
		    "Ranked rule name entry incorrect.");
		Check(
		    byFilters.GetAt(1).GetObject().GetNamedNumber(L"filterConditionCount") == 0,
		    "A rule name without conditions does not report a zero condition count.");
		Check(sharedEntry.HasKey(L"ruleIds") == verbose, "Ranked rule IDs not limited to verbose output.");
		if (verbose)
		{
			const auto ruleIds = sharedEntry.GetNamedArray(L"ruleIds");
			Check(
			    ruleIds.Size() == 2 && ruleIds.GetAt(0).GetString() == L"{edge-1}" &&
			        ruleIds.GetAt(1).ValueType() == JsonValueType::Null,
			    "Ranked rule IDs incorrect; an absent ID must be null.");
		}

		size_t nextStoreKey = 0;
		const auto rankingStoreText = PrettifyJson(rankingStore);
		for (const auto* key : {L"store", L"displayName", L"userOwnerAnalysis", L"filterRankings", L"status"})
		{
			const auto position = rankingStoreText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreKey);
			Check(position != std::wstring::npos, "Filter rankings are not after userOwnerAnalysis.");
			nextStoreKey = position + 1;
		}

		size_t nextKey = 0;
		const auto sectionText = PrettifyJson(section);
		for (const auto* key :
		     {L"status", L"correlationMethod", L"filterScope", L"limit", L"byFilterCount", L"byFilterConditionCount"})
		{
			const auto position = sectionText.find(std::wstring(L"\n  \"") + key + L"\":", nextKey);
			Check(position != std::wstring::npos, "Filter ranking fields are missing or not in the required order.");
			nextKey = position + 1;
		}
		Check(
		    JsonObject::Parse(sectionText).Size() == section.Size(),
		    "Ordered formatting lost filter ranking fields.");
		const auto entryText = PrettifyJson(sharedEntry);
		Check(
		    entryText.find(L"\"ruleName\"") < entryText.find(L"\"ruleCount\"") &&
		        entryText.find(L"\"ruleCount\"") < entryText.find(L"\"filterCount\"") &&
		        entryText.find(L"\"filterCount\"") < entryText.find(L"\"filterConditionCount\"") &&
		        (!verbose || entryText.find(L"\"filterConditionCount\"") < entryText.find(L"\"ruleIds\"")),
		    "Ranked rule name fields are not in the required order.");
	}

	// no rule name has filters: the lists are present and empty
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteFilterRankingsJson(store, FilterRankings{.limit = 10}, JsonCommand::AnalyzeRules);
	const auto emptyRankings = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"filterRankings");
	Check(
	    emptyRankings.GetNamedString(L"status") == L"completed" && emptyRankings.GetNamedNumber(L"limit") == 10 &&
	        emptyRankings.GetNamedArray(L"byFilterCount").Size() == 0 &&
	        emptyRankings.GetNamedArray(L"byFilterConditionCount").Size() == 0,
	    "Empty filter rankings incorrect.");

	// the WFP filters could not be read: nothing was ranked
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteFilterRankingsJson(
	    store,
	    FilterRankings{.filtersLoadResult = E_ACCESSDENIED, .filtersLoadOperation = L"FwpmFilterEnum0", .limit = 3},
	    JsonCommand::AnalyzeRules);
	const auto failedRankings = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"filterRankings");
	Check(
	    failedRankings.GetNamedString(L"status") == L"failed" &&
	        failedRankings.GetNamedString(L"correlationMethod") == L"rule_name" && !failedRankings.HasKey(L"limit") &&
	        !failedRankings.HasKey(L"byFilterCount") && !failedRankings.HasKey(L"byFilterConditionCount"),
	    "Failed filter rankings incorrect.");
	const auto filterDiagnostic = failedRankings.GetNamedArray(L"diagnostics").GetAt(0).GetObject();
	Check(
	    filterDiagnostic.GetNamedString(L"code") == L"wfp_filters_not_loaded" &&
	        filterDiagnostic.GetNamedString(L"operation") == L"FwpmFilterEnum0" &&
	        filterDiagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == L"wfpFilters" &&
	        filterDiagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070005",
	    "WFP filter read failure diagnostic incorrect.");
	const auto failedRankingText = PrettifyJson(failedRankings);
	Check(
	    failedRankingText.find(L"\"filterScope\"") < failedRankingText.find(L"\"diagnostics\""),
	    "Failed filter ranking fields out of order.");

	// duplicate analysis: a set of two named rules, and a set of two rules with an application but no name
	// or ID; the writer reads only the FW_RULE of each normalized rule
	wchar_t duplicateIdA[] = L"{dup-a}";
	wchar_t duplicateIdB[] = L"{dup-b}";
	wchar_t duplicateNameA[] = L"Alpha";
	wchar_t duplicateNameB[] = L"alpha copy";
	wchar_t duplicateApplication[] = L"%SystemRoot%\\System32\\svchost.exe";
	FW_RULE duplicateFwRules[4]{};
	duplicateFwRules[0].wszRuleId = duplicateIdA;
	duplicateFwRules[0].wszName = duplicateNameA;
	duplicateFwRules[1].wszRuleId = duplicateIdB;
	duplicateFwRules[1].wszName = duplicateNameB;
	duplicateFwRules[2].wszLocalApplication = duplicateApplication;
	duplicateFwRules[3].wszLocalApplication = duplicateApplication;
	std::vector<NormalizedFirewallRule> duplicateRules;
	for (const auto& fwRule : duplicateFwRules)
	{
		duplicateRules.emplace_back(&fwRule, FW_BINARY_VERSION_33);
	}
	DuplicateAnalysis duplicates;
	duplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = duplicateRules.begin(),
	     .duplicate_rule_end = duplicateRules.begin() + 2,
	     .nameCount = 2});
	duplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = duplicateRules.begin() + 2,
	     .duplicate_rule_end = duplicateRules.end(),
	     .nameCount = 1});
	duplicates.duplicateRuleCount = 4;
	for (const bool verbose : {false, true})
	{
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WriteFilterRankingsJson(store, FilterRankings{.limit = 10}, JsonCommand::AnalyzeRules);
		WriteDuplicateAnalysisJson(store, duplicates, JsonCommand::AnalyzeRules);
		const auto duplicateStore = stores.GetAt(stores.Size() - 1).GetObject();
		const auto section = duplicateStore.GetNamedObject(L"duplicateAnalysis");
		const auto ignored = section.GetNamedArray(L"ignoredFields");
		Check(
		    section.GetNamedString(L"status") == L"completed" && ignored.Size() == 4 &&
		        ignored.GetAt(0).GetString() == L"ruleId" && ignored.GetAt(1).GetString() == L"name" &&
		        ignored.GetAt(2).GetString() == L"description" && ignored.GetAt(3).GetString() == L"schemaVersion" &&
		        section.GetNamedNumber(L"duplicateSetCount") == 2 && section.GetNamedNumber(L"duplicateRuleCount") == 4,
		    "Duplicate analysis fields incorrect.");
		Check(section.HasKey(L"duplicateSets") == verbose, "Duplicate sets not limited to verbose output.");
		if (verbose)
		{
			const auto sets = section.GetNamedArray(L"duplicateSets");
			Check(sets.Size() == 2, "Duplicate set count incorrect.");
			const auto named = sets.GetAt(0).GetObject();
			const auto namedRules = named.GetNamedArray(L"rules");
			Check(
			    named.GetNamedNumber(L"ruleCount") == 2 &&
			        named.GetNamedValue(L"application").ValueType() == JsonValueType::Null && namedRules.Size() == 2 &&
			        namedRules.GetAt(0).GetObject().GetNamedString(L"ruleId") == L"{dup-a}" &&
			        namedRules.GetAt(0).GetObject().GetNamedString(L"name") == L"Alpha" &&
			        namedRules.GetAt(1).GetObject().GetNamedString(L"ruleId") == L"{dup-b}" &&
			        namedRules.GetAt(1).GetObject().GetNamedString(L"name") == L"alpha copy",
			    "Named duplicate set incorrect; names must keep their original case.");
			const auto unnamed = sets.GetAt(1).GetObject();
			const auto unnamedRules = unnamed.GetNamedArray(L"rules");
			Check(
			    unnamed.GetNamedNumber(L"ruleCount") == 2 &&
			        unnamed.GetNamedString(L"application") == L"%SystemRoot%\\System32\\svchost.exe" &&
			        unnamedRules.Size() == 2,
			    "Duplicate set with an application incorrect.");
			for (const auto& rule : unnamedRules)
			{
				Check(
				    rule.GetObject().GetNamedValue(L"ruleId").ValueType() == JsonValueType::Null &&
				        rule.GetObject().GetNamedValue(L"name").ValueType() == JsonValueType::Null,
				    "An absent rule ID or name must be null.");
			}
			const auto setText = PrettifyJson(named);
			Check(
			    setText.find(L"\"ruleCount\"") < setText.find(L"\"application\"") &&
			        setText.find(L"\"application\"") < setText.find(L"\"rules\"") &&
			        setText.find(L"\"ruleId\"") < setText.find(L"\"name\""),
			    "Duplicate set fields are not in the required order.");
		}

		size_t nextStoreKey = 0;
		const auto duplicateStoreText = PrettifyJson(duplicateStore);
		for (const auto* key : {L"store", L"filterRankings", L"duplicateAnalysis", L"status"})
		{
			const auto position = duplicateStoreText.find(std::wstring(L"\n  \"") + key + L"\":", nextStoreKey);
			Check(position != std::wstring::npos, "Duplicate analysis is not after filterRankings.");
			nextStoreKey = position + 1;
		}

		size_t nextKey = 0;
		const auto sectionText = PrettifyJson(section);
		for (const auto* key : {L"status", L"ignoredFields", L"duplicateSetCount", L"duplicateRuleCount"})
		{
			const auto position = sectionText.find(std::wstring(L"\n  \"") + key + L"\":", nextKey);
			Check(
			    position != std::wstring::npos,
			    "Duplicate analysis fields are missing or not in the required order.");
			nextKey = position + 1;
		}
		Check(
		    !verbose || sectionText.find(L"\"duplicateRuleCount\"") < sectionText.find(L"\"duplicateSets\""),
		    "Duplicate sets are not after the counts.");
		Check(
		    JsonObject::Parse(sectionText).Size() == section.Size(),
		    "Ordered formatting lost duplicate analysis fields.");
	}

	// no duplicates: the counts are zero and verbose output has an empty list
	WriteFirewallRuleStatusJson(store, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteDuplicateAnalysisJson(store, DuplicateAnalysis{}, JsonCommand::AnalyzeRules);
	const auto noDuplicates = stores.GetAt(stores.Size() - 1).GetObject().GetNamedObject(L"duplicateAnalysis");
	Check(
	    noDuplicates.GetNamedString(L"status") == L"completed" &&
	        noDuplicates.GetNamedNumber(L"duplicateSetCount") == 0 &&
	        noDuplicates.GetNamedNumber(L"duplicateRuleCount") == 0 &&
	        noDuplicates.GetNamedArray(L"duplicateSets").Size() == 0,
	    "Empty duplicate analysis incorrect.");
	// helper: rewrites run.verbose, and the same store's sections, section by section
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"analyze-rules-sections", CaptureClass::Helper);

	const auto readRunStatus = [&]()
	{
		return std::wstring(ReadJsonReport(outputPath).GetNamedObject(L"run").GetNamedString(L"status"));
	};
	Check(readRunStatus() == L"partial", "A run whose stores failed or were not collected not reported as partial.");

	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(E_ACCESSDENIED, ReportRunOutcome::RanToEnd, L"analyze-rules-empty-access-denied", CaptureClass::Conformance);
	// Batch C section 1.2: the run rule applies to every run, so a run with no results collected nothing and is failed
	// (it was partial under the pre-Batch C rule, ITEM14-DESIGN.md section 2.6)
	Check(readRunStatus() == L"failed", "A run with no results and a recorded failure was not reported as failed.");

	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	FinishTestReport(E_ACCESSDENIED, ReportRunOutcome::StoppedEarly, L"analyze-rules-empty-stopped-early", CaptureClass::Conformance);
	Check(readRunStatus() == L"failed", "A run that stopped early was not reported as failed.");

	// -clean-rules: one action of each kind, with null and present fields, every outcome, and a keep choice
	// answered and one ended by the input
	const auto keysInOrder = [](const std::wstring& text, std::initializer_list<PCWSTR> keys)
	{
		size_t next = 0;
		for (const auto* key : keys)
		{
			const auto position = text.find(std::wstring(L"\n  \"") + key + L"\":", next);
			if (position == std::wstring::npos)
			{
				return false;
			}
			next = position + 1;
		}
		return true;
	};
	const auto record = [](std::optional<std::wstring> ruleId,
	                       std::optional<std::wstring> name,
	                       DeletionOutcome outcome,
	                       HRESULT error = S_OK)
	{
		return RuleDeletionRecord{
		    .ruleId = std::move(ruleId),
		    .name = std::move(name),
		    .application = L"C:\\missing\\app.exe",
		    .localUserOwnerSid = L"S-1-5-21-1-2-3-1001",
		    .outcome = outcome,
		    .error = error};
	};
	const auto accessDenied = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
	StoreCleanup cleanup;
	cleanup.actions.push_back(
	    {.reason = CleanupReason::MissingApplication,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {record(L"{c1}", L"App rule", DeletionOutcome::Succeeded)}});
	cleanup.actions.push_back(
	    {.reason = CleanupReason::UnresolvedUserOwner,
	     .decision = CleanupDecision::NotPrompted,
	     .approvalSource = ApprovalSource::DeleteAll,
	     .rules = {record(std::nullopt, std::nullopt, DeletionOutcome::Failed, accessDenied)}});
	cleanup.actions.push_back(
	    {.reason = CleanupReason::Duplicate,
	     .decision = CleanupDecision::DeleteAll,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules =
	         {record(L"{d1}", L"Alpha", DeletionOutcome::Succeeded),
	          record(L"{d2}", L"alpha copy", DeletionOutcome::Kept),
	          record(L"{d3}", std::nullopt, DeletionOutcome::Failed, accessDenied)},
	     .keptRuleIndex = 1,
	     .keepChoice = DuplicateKeepRecord{
	         .choices = {L"alpha", L"alpha copy"},
	         .choiceRuleIds = {L"{d1}", L"{d2}"},
	         .answer = 2}});
	auto endedKeepChoice = CleanupAction{
	    .reason = CleanupReason::Duplicate,
	    .decision = CleanupDecision::Yes,
	    .approvalSource = ApprovalSource::Prompt,
	    .rules =
	        {record(L"{d4}", L"beta", DeletionOutcome::NotAttempted),
	         record(L"{d5}", L"gamma", DeletionOutcome::NotAttempted)},
	    .keepChoice = DuplicateKeepRecord{
	        .choices = {L"beta", L"gamma"},
	        .choiceRuleIds = {std::nullopt, L"{d5}"},
	        .answer = std::nullopt}};
	for (auto& ruleRecord : endedKeepChoice.rules)
	{
		ruleRecord.application = L"";
	}
	cleanup.actions.push_back(endedKeepChoice);
	cleanup.actions.push_back(
	    {.reason = CleanupReason::Duplicate,
	     .decision = CleanupDecision::No,
	     .rules = {
	         record(L"{d6}", L"delta", DeletionOutcome::NotAttempted),
	         record(L"{d7}", L"delta", DeletionOutcome::NotAttempted)}});
	cleanup.actions.push_back(
	    {.reason = CleanupReason::MissingLocalProfile,
	     .decision = CleanupDecision::No,
	     .rules = {record(L"{c4}", std::nullopt, DeletionOutcome::NotAttempted)}});

	const auto cleanupStores = []()
	{
		return FirstReportResult().GetNamedObject(L"data").GetNamedArray(L"stores");
	};
	FirewallPolicyObjects cleanedStore;
	cleanedStore.store_type = FW_STORE_TYPE_LOCAL;
	cleanedStore.store_type_string = "Local";
	cleanedStore.load_result = S_OK;
	std::wstring cleanupText[2];
	for (const bool verbose : {false, true})
	{
		InitializeProfileJsonReport(outputPath, {L"-clean-rules"});
		SetReportVerbose(verbose);
		WriteFirewallRuleStatusJson(cleanedStore, 0, {}, JsonCommand::CleanRules, RuleStatusAnalysis::Performed);
		WriteCleanupJson(cleanedStore, cleanup, JsonCommand::CleanRules, S_OK);
		cleanupText[verbose] = PrettifyJson(cleanupStores().GetAt(0).GetObject().GetNamedObject(L"cleanup"));
		if (!verbose)
		{
			// helper: writes the cleanup straight after the rule status of a store with no rules; production
			// analyzes only a store with rules and writes its cleanup after every analysis section
			FinishTestReport(0, ReportRunOutcome::RanToEnd, L"clean-rules-actions-summary", CaptureClass::Helper);
		}
	}
	Check(cleanupText[0] == cleanupText[1], "The cleanup section differs with -verbose.");

	const auto cleanedStoreRecord = cleanupStores().GetAt(0).GetObject();
	Check(
	    keysInOrder(PrettifyJson(cleanedStoreRecord), {L"store", L"cleanup", L"status"}),
	    "The cleanup section is not after the analyses and before the store status.");
	const auto section = cleanedStoreRecord.GetNamedObject(L"cleanup");
	Check(
	    section.GetNamedString(L"status") == L"partial" && !section.HasKey(L"diagnostics") &&
	        keysInOrder(cleanupText[0], {L"status", L"counts", L"actions"}) &&
	        JsonObject::Parse(cleanupText[0]).Size() == section.Size(),
	    "A cleanup section with failed deletions is not partial without a diagnostic, or its fields are out of "
	    "order.");
	const auto counts = section.GetNamedObject(L"counts");
	Check(
	    counts.GetNamedNumber(L"candidateRuleCount") == 7 && counts.GetNamedNumber(L"attemptedCount") == 4 &&
	        counts.GetNamedNumber(L"succeededCount") == 2 && counts.GetNamedNumber(L"failedCount") == 2 &&
	        counts.GetNamedNumber(L"declinedCount") == 2 && counts.GetNamedNumber(L"skippedCount") == 1,
	    "Cleanup counts incorrect.");
	Check(
	    keysInOrder(
	        PrettifyJson(counts),
	        {L"candidateRuleCount",
	         L"attemptedCount",
	         L"succeededCount",
	         L"failedCount",
	         L"declinedCount",
	         L"skippedCount"}),
	    "Cleanup counts out of order.");

	const auto actions = section.GetNamedArray(L"actions");
	Check(actions.Size() == 6, "One cleanup action per rule or set expected.");
	const auto isNull = [](const JsonObject& object, PCWSTR key)
	{
		return object.HasKey(key) && object.GetNamedValue(key).ValueType() == JsonValueType::Null;
	};
	const auto isAccessDenied = [](const JsonObject& error)
	{
		return error.GetNamedString(L"domain") == L"hresult" && error.GetNamedNumber(L"code") == 2147942405.0 &&
		       error.GetNamedString(L"hex") == L"0x80070005";
	};

	const auto deleted = actions.GetAt(0).GetObject();
	Check(
	    deleted.GetNamedString(L"action") == L"delete_rule" &&
	        deleted.GetNamedString(L"reason") == L"missing_application" &&
	        deleted.GetNamedString(L"ruleId") == L"{c1}" && deleted.GetNamedString(L"name") == L"App rule" &&
	        deleted.GetNamedString(L"application") == L"C:\\missing\\app.exe" &&
	        !deleted.HasKey(L"localUserOwnerSid") && deleted.GetNamedString(L"decision") == L"yes" &&
	        deleted.GetNamedString(L"approvalSource") == L"prompt" &&
	        deleted.GetNamedString(L"outcome") == L"succeeded" && isNull(deleted, L"operation") &&
	        isNull(deleted, L"error") && deleted.Size() == 13,
	    "Deleted missing-application action incorrect.");
	Check(
	    keysInOrder(
	        PrettifyJson(deleted),
	        {L"action",
	         L"reason",
	         L"ruleId",
	         L"name",
	         L"application",
	         L"decision",
	         L"approvalSource",
	         L"outcome",
	         L"operation",
	         L"error"}),
	    "Single-rule action fields out of order.");

	const auto failed = actions.GetAt(1).GetObject();
	Check(
	    failed.GetNamedString(L"reason") == L"unresolved_user_owner" && isNull(failed, L"ruleId") &&
	        isNull(failed, L"name") && failed.GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-1001" &&
	        !failed.HasKey(L"application") && failed.GetNamedString(L"decision") == L"not_prompted" &&
	        failed.GetNamedString(L"approvalSource") == L"delete_all" &&
	        failed.GetNamedString(L"outcome") == L"failed" &&
	        failed.GetNamedString(L"operation") == L"FWDeleteFirewallRule" &&
	        isAccessDenied(failed.GetNamedObject(L"error")),
	    "Failed unresolved-owner action incorrect; a missing rule ID or name must be null, and the failed deletion "
	    "must name FWDeleteFirewallRule.");
	Check(
	    keysInOrder(PrettifyJson(failed), {L"ruleId", L"name", L"localUserOwnerSid", L"decision"}),
	    "The owner SID is not where the application would be.");

	const auto partial = actions.GetAt(2).GetObject();
	const auto keepChoice = partial.GetNamedObject(L"keepChoice");
	const auto choices = keepChoice.GetNamedArray(L"choices");
	const auto keptRule = partial.GetNamedObject(L"keptRule");
	Check(
	    partial.GetNamedString(L"action") == L"delete_duplicates" &&
	        partial.GetNamedString(L"reason") == L"duplicate" && partial.GetNamedNumber(L"ruleCount") == 3 &&
	        partial.GetNamedString(L"application") == L"C:\\missing\\app.exe" && !partial.HasKey(L"ruleId") &&
	        partial.GetNamedString(L"decision") == L"delete_all" &&
	        partial.GetNamedString(L"approvalSource") == L"prompt" && choices.Size() == 2 &&
	        choices.GetAt(0).GetString() == L"alpha" && choices.GetAt(1).GetString() == L"alpha copy" &&
	        keepChoice.GetNamedString(L"result") == L"chosen" && keepChoice.GetNamedNumber(L"answer") == 2 &&
	        keptRule.GetNamedString(L"ruleId") == L"{d2}" && keptRule.GetNamedString(L"name") == L"alpha copy" &&
	        partial.GetNamedString(L"outcome") == L"partial",
	    "Partly deleted duplicate action incorrect.");
	const auto partialRules = partial.GetNamedArray(L"rules");
	Check(
	    partialRules.Size() == 3 && partialRules.GetAt(0).GetObject().GetNamedString(L"outcome") == L"succeeded" &&
	        isNull(partialRules.GetAt(0).GetObject(), L"operation") &&
	        isNull(partialRules.GetAt(0).GetObject(), L"error") &&
	        partialRules.GetAt(1).GetObject().GetNamedString(L"outcome") == L"kept" &&
	        isNull(partialRules.GetAt(1).GetObject(), L"operation") &&
	        isNull(partialRules.GetAt(1).GetObject(), L"error") &&
	        partialRules.GetAt(2).GetObject().GetNamedString(L"outcome") == L"failed" &&
	        isNull(partialRules.GetAt(2).GetObject(), L"name") &&
	        partialRules.GetAt(2).GetObject().GetNamedString(L"operation") == L"FWDeleteFirewallRule" &&
	        isAccessDenied(partialRules.GetAt(2).GetObject().GetNamedObject(L"error")),
	    "Duplicate rule outcomes incorrect; only the failed rule has an operation and an error.");
	Check(
	    keysInOrder(
	        PrettifyJson(partial),
	        {L"action",
	         L"reason",
	         L"ruleCount",
	         L"application",
	         L"decision",
	         L"approvalSource",
	         L"keepChoice",
	         L"keptRule",
	         L"outcome",
	         L"rules"}) &&
	        keysInOrder(PrettifyJson(keepChoice), {L"choices", L"choiceRuleIds", L"result", L"answer"}) &&
	        keysInOrder(PrettifyJson(keptRule), {L"ruleId", L"name"}) &&
	        keysInOrder(
	            PrettifyJson(partialRules.GetAt(2).GetObject()),
	            {L"ruleId", L"name", L"outcome", L"operation", L"error"}),
	    "Duplicate action fields out of order.");

	const auto ended = actions.GetAt(3).GetObject();
	const auto endedChoice = ended.GetNamedObject(L"keepChoice");
	Check(
	    endedChoice.GetNamedString(L"result") == L"end_of_input" && isNull(endedChoice, L"answer") &&
	        endedChoice.GetNamedArray(L"choices").Size() == 2 && isNull(ended, L"keptRule") &&
	        isNull(ended, L"application") && ended.GetNamedString(L"outcome") == L"not_attempted",
	    "A keep choice ended by the input must have a null answer and no kept rule.");

	// choiceRuleIds is parallel to choices: the same length and order, with null where a rule ID is missing
	const auto chosenIds = keepChoice.GetNamedArray(L"choiceRuleIds");
	const auto endedIds = endedChoice.GetNamedArray(L"choiceRuleIds");
	Check(
	    chosenIds.Size() == choices.Size() && chosenIds.GetAt(0).GetString() == L"{d1}" &&
	        chosenIds.GetAt(1).GetString() == L"{d2}",
	    "The keep choice rule IDs are not in the order of the choices.");
	Check(
	    endedIds.Size() == endedChoice.GetNamedArray(L"choices").Size() &&
	        endedIds.GetAt(0).ValueType() == JsonValueType::Null && endedIds.GetAt(1).GetString() == L"{d5}",
	    "A keep choice whose rule ID is missing must have a null rule ID in its place.");

	const auto declined = actions.GetAt(4).GetObject();
	Check(
	    declined.GetNamedString(L"decision") == L"no" && isNull(declined, L"approvalSource") &&
	        isNull(declined, L"keepChoice") && isNull(declined, L"keptRule") &&
	        declined.GetNamedString(L"outcome") == L"not_attempted",
	    "A declined set must have null keepChoice, keptRule, and approvalSource.");
	const auto noProfile = actions.GetAt(5).GetObject();
	Check(
	    noProfile.GetNamedString(L"reason") == L"missing_local_profile" &&
	        noProfile.GetNamedString(L"localUserOwnerSid") == L"S-1-5-21-1-2-3-1001" &&
	        noProfile.GetNamedString(L"decision") == L"no",
	    "Missing-local-profile action incorrect.");

	Check(
	    FirstReportResult().GetNamedArray(L"diagnostics").Size() == 0,
	    "-clean-rules is fully exported, so its result must have no json_export_incomplete diagnostic.");

	// cleanupSummary across stores: the cleaned store above, a store interrupted after one deletion, a store
	// with nothing to clean, a store skipped because it cannot be modified locally, and one not skipped
	FW_RULE skippedFwRule{};
	FirewallPolicyObjects interruptedStore;
	interruptedStore.store_type = FW_STORE_TYPE_GPO;
	interruptedStore.store_type_string = "Group Policy";
	interruptedStore.load_result = S_OK;
	FirewallPolicyObjects emptyStore;
	emptyStore.store_type = FW_STORE_TYPE_MDM;
	emptyStore.store_type_string = "MDM";
	emptyStore.load_result = S_OK;
	FirewallPolicyObjects skippedStore;
	skippedStore.store_type = FW_STORE_TYPE_GP_RSOP;
	skippedStore.store_type_string = "Group Policy (RSOP)";
	skippedStore.load_result = S_OK;
	skippedStore.normalizedRules.emplace_back(&skippedFwRule, FW_BINARY_VERSION_33);
	FirewallPolicyObjects emptyUnmodifiableStore;
	emptyUnmodifiableStore.store_type = FW_STORE_TYPE_WSH_STATIC;
	emptyUnmodifiableStore.store_type_string = "Service Hardening (static)";
	emptyUnmodifiableStore.load_result = S_OK;

	StoreCleanup interrupted;
	interrupted.actions.push_back(cleanup.actions[0]);
	WriteFirewallRuleStatusJson(interruptedStore, 0, {}, JsonCommand::CleanRules, RuleStatusAnalysis::Performed);
	WriteCleanupJson(interruptedStore, interrupted, JsonCommand::CleanRules, E_ACCESSDENIED);
	WriteFirewallRuleStatusJson(emptyStore, 0, {}, JsonCommand::CleanRules, RuleStatusAnalysis::Performed);
	WriteCleanupJson(emptyStore, StoreCleanup{}, JsonCommand::CleanRules, S_OK);
	WriteFirewallRuleStatusJson(skippedStore, 0, {}, JsonCommand::CleanRules, RuleStatusAnalysis::NotPerformed);
	WriteCleanupSkippedStoreJson(skippedStore, JsonCommand::CleanRules);
	WriteFirewallRuleStatusJson(
	    emptyUnmodifiableStore,
	    0,
	    {},
	    JsonCommand::CleanRules,
	    RuleStatusAnalysis::NotPerformed);
	WriteCleanupSkippedStoreJson(emptyUnmodifiableStore, JsonCommand::CleanRules);

	const auto interruptedSection = cleanupStores().GetAt(1).GetObject().GetNamedObject(L"cleanup");
	const auto interruptedDiagnostics = interruptedSection.GetNamedArray(L"diagnostics");
	Check(
	    interruptedSection.GetNamedString(L"status") == L"partial" && interruptedDiagnostics.Size() == 1 &&
	        interruptedSection.GetNamedArray(L"actions").Size() == 1 &&
	        keysInOrder(PrettifyJson(interruptedSection), {L"status", L"counts", L"actions", L"diagnostics"}),
	    "An interrupted cleanup must be partial with one diagnostic after its actions.");
	const auto interruption = interruptedDiagnostics.GetAt(0).GetObject();
	Check(
	    interruption.GetNamedString(L"code") == L"cleanup_interrupted" &&
	        interruption.GetNamedString(L"severity") == L"error" &&
	        interruption.GetNamedString(L"operation") == L"clean_rules" &&
	        interruption.GetNamedObject(L"subject").GetNamedString(L"property") == L"cleanup" &&
	        interruption.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070005",
	    "The cleanup_interrupted diagnostic is incorrect.");

	const auto emptySection = cleanupStores().GetAt(2).GetObject().GetNamedObject(L"cleanup");
	const auto emptyCounts = emptySection.GetNamedObject(L"counts");
	bool allZero = emptyCounts.Size() == 6;
	for (const auto* key :
	     {L"candidateRuleCount",
	      L"attemptedCount",
	      L"succeededCount",
	      L"failedCount",
	      L"declinedCount",
	      L"skippedCount"})
	{
		allZero = allZero && emptyCounts.GetNamedNumber(key) == 0;
	}
	Check(
	    emptySection.GetNamedString(L"status") == L"completed" && emptySection.GetNamedArray(L"actions").Size() == 0 &&
	        allZero,
	    "A store with nothing to clean must have no actions and zero counts.");
	Check(
	    cleanupStores().GetAt(3).GetObject().GetNamedString(L"status") == L"skipped" &&
	        !cleanupStores().GetAt(3).GetObject().HasKey(L"cleanup") &&
	        cleanupStores().GetAt(4).GetObject().GetNamedString(L"status") == L"completed",
	    "Store statuses for the skipped-store test incorrect.");

	const auto data = FirstReportResult().GetNamedObject(L"data");
	const auto summary = data.GetNamedObject(L"cleanupSummary");
	const auto totals = summary.GetNamedObject(L"counts");
	Check(
	    summary.GetNamedNumber(L"cleanedStoreCount") == 3 && totals.GetNamedNumber(L"candidateRuleCount") == 8 &&
	        totals.GetNamedNumber(L"attemptedCount") == 5 && totals.GetNamedNumber(L"succeededCount") == 3 &&
	        totals.GetNamedNumber(L"failedCount") == 2 && totals.GetNamedNumber(L"declinedCount") == 2 &&
	        totals.GetNamedNumber(L"skippedCount") == 1,
	    "cleanupSummary totals do not add the cleaned stores' counts.");
	const auto skippedStores = summary.GetNamedArray(L"skippedStores");
	Check(
	    skippedStores.Size() == 1 &&
	        skippedStores.GetAt(0).GetObject().GetNamedString(L"store") == L"group_policy_rsop" &&
	        skippedStores.GetAt(0).GetObject().GetNamedString(L"reason") == L"store_cannot_be_modified_locally" &&
	        keysInOrder(PrettifyJson(skippedStores.GetAt(0).GetObject()), {L"store", L"reason"}),
	    "skippedStores must list only stores whose status is skipped.");
	const auto summaryText = PrettifyJson(summary);
	Check(
	    keysInOrder(summaryText, {L"cleanedStoreCount", L"counts", L"skippedStores"}) &&
	        JsonObject::Parse(summaryText).Size() == summary.Size(),
	    "cleanupSummary fields out of order.");
	Check(
	    keysInOrder(PrettifyJson(data), {L"firewallProfiles", L"stores", L"cleanupSummary"}),
	    "cleanupSummary is not after the stores.");
	// helper: finishes the second pass, which set run.verbose to true under arguments without -verbose
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"clean-rules-summary-across-stores", CaptureClass::Helper);
	Check(
	    ReadJsonReport(outputPath).GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") ==
	        L"partial",
	    "A -clean-rules result with an interrupted cleanup is not partial.");

	// result and run status: a result is completed only when everything it reports finished
	FirewallProfileData completedProfile;
	completedProfile.name = L"Public";
	// production analyzes only a store with rules (FirewallRules.cpp:1228-1244)
	ProductionOrderStore statusLocal(FW_STORE_TYPE_LOCAL, "Local");
	statusLocal.Add(L"{status-rule}", L"Status rule", FW_RULE_STATUS_OK);
	const auto& statusStore = statusLocal.policy;
	FirewallPolicyObjects absentRsop;
	absentRsop.store_type = FW_STORE_TYPE_GP_RSOP;
	absentRsop.store_type_string = "Group Policy (RSOP)";
	absentRsop.load_result = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
	FirewallPolicyObjects gpoStatusStore;
	gpoStatusStore.store_type = FW_STORE_TYPE_GPO;
	gpoStatusStore.store_type_string = "Group Policy";
	gpoStatusStore.load_result = S_OK;
	FW_RULE statusSkippedFwRule{};
	FirewallPolicyObjects skippedStatusStore;
	skippedStatusStore.store_type = FW_STORE_TYPE_GP_RSOP;
	skippedStatusStore.store_type_string = "Group Policy (RSOP)";
	skippedStatusStore.load_result = S_OK;
	skippedStatusStore.normalizedRules.emplace_back(&statusSkippedFwRule, FW_BINARY_VERSION_33);
	// a profile, a Local store with every analysis (and, for clean_rules, its cleanup), an optional Group Policy
	// store that was not loaded, and an RSOP store that is not present, in ProcessFirewallRules' order
	const auto writeCompletedResult = [&](JsonCommand command, const FirewallPolicyObjects* unloadedGpo = nullptr)
	{
		const bool clean = command == JsonCommand::CleanRules;
		WriteFirewallProfileJson(completedProfile, command);
		WriteFirewallRuleStatusJson(statusStore, 1, {}, command, RuleStatusAnalysis::Performed);
		WriteRuleTextResolutionFailuresJson(statusStore, GetRuleTextResolutionFailures(statusStore.normalizedRules), command);
		WriteApplicationAnalysisJson(statusStore, ApplicationAnalysis{}, command);
		WritePackageAnalysisJson(statusStore, PackageAnalysis{}, command);
		WriteUserOwnerAnalysisJson(statusStore, UserOwnerAnalysis{}, command);
		WriteFilterRankingsJson(statusStore, FilterRankings{.limit = 10}, command);
		WriteDuplicateAnalysisJson(statusStore, DuplicateAnalysis{}, command);
		if (clean)
		{
			WriteCleanupJson(statusStore, StoreCleanup{}, command, S_OK);
		}
		if (unloadedGpo)
		{
			WriteFirewallRuleStatusJson(*unloadedGpo, 0, {}, command, RuleStatusAnalysis::NotPerformed);
		}
		WriteFirewallRuleStatusJson(absentRsop, 0, {}, command, RuleStatusAnalysis::NotPerformed);
		if (clean)
		{
			WriteCleanupSkippedStoreJson(absentRsop, command);
		}
	};
	// runs a report and returns the first result's status and the run's status
	const auto reportStatus = [&](std::wstring_view scenarioId,
	                              CaptureClass captureClass,
	                              const std::vector<PCWSTR>& arguments,
	                              const auto& write,
	                              int exitCode = 0,
	                              ReportRunOutcome outcome = ReportRunOutcome::RanToEnd)
	{
		InitializeProfileJsonReport(outputPath, arguments);
		write();
		FinishTestReport(exitCode, outcome, scenarioId, captureClass);
		const auto report = ReadJsonReport(outputPath);
		return std::pair{
		    std::wstring(report.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status")),
		    std::wstring(report.GetNamedObject(L"run").GetNamedString(L"status"))};
	};
	using StatusPair = std::pair<std::wstring, std::wstring>;
	const StatusPair allCompleted{L"completed", L"completed"};
	const StatusPair resultPartial{L"partial", L"partial"};
	const StatusPair runPartial{L"completed", L"partial"};
	const auto analyzeCompleted = [&]()
	{
		writeCompletedResult(JsonCommand::AnalyzeRules);
	};
	Check(
	    reportStatus(L"status-analyze-completed", CaptureClass::Conformance, {L"-analyze-rules"}, analyzeCompleted) == allCompleted,
	    "A fully exported -analyze-rules run is not completed.");
	Check(
	    ReadJsonReport(outputPath)
	            .GetNamedArray(L"results")
	            .GetAt(0)
	            .GetObject()
	            .GetNamedArray(L"diagnostics")
	            .Size() == 0,
	    "An -analyze-rules result has a diagnostic.");
	Check(
	    reportStatus(
	        L"status-clean-completed",
	        CaptureClass::Conformance,
	        {L"-clean-rules"},
	        [&]()
	        {
		        writeCompletedResult(JsonCommand::CleanRules);
	        }) == allCompleted,
	    "A fully exported -clean-rules run is not completed.");
	Check(
	    ReadJsonReport(outputPath)
	            .GetNamedArray(L"results")
	            .GetAt(0)
	            .GetObject()
	            .GetNamedArray(L"diagnostics")
	            .Size() == 0,
	    "A -clean-rules result has a diagnostic.");
	Check(
	    reportStatus(L"status-analyze-exit-nonzero", CaptureClass::Conformance, {L"-analyze-rules"}, analyzeCompleted, 1) == runPartial,
	    "A nonzero exit code must make only the run partial.");
	Check(
	    reportStatus(
	        L"status-analyze-stopped-early",
	        CaptureClass::Conformance,
	        {L"-analyze-rules"},
	        analyzeCompleted,
	        1,
	        ReportRunOutcome::StoppedEarly) == StatusPair{L"completed", L"partial"},
	    "A run that stopped early after collecting data must be partial.");
	// helper: writes RuleStatusAnalysis::NotPerformed under analyze_rules, which production writes only for clean_rules, and a second RSOP store
	Check(
	    reportStatus(
	        L"status-analyze-skipped-store",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        WriteFirewallRuleStatusJson(
		            skippedStatusStore,
		            0,
		            {},
		            JsonCommand::AnalyzeRules,
		            RuleStatusAnalysis::NotPerformed);
	        }) == allCompleted,
	    "A skipped store must not make the result partial.");
	for (const auto loadResult : {E_ACCESSDENIED, E_PENDING, HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)})
	{
		Check(
		    reportStatus(
		        std::format(L"status-analyze-gpo-load-{}", loadResult == E_ACCESSDENIED ? L"access-denied" : loadResult == E_PENDING ? L"pending" : L"file-not-found"),
		        CaptureClass::Conformance,
		        {L"-analyze-rules"},
		        [&]()
		        {
			        gpoStatusStore.load_result = loadResult;
			        writeCompletedResult(JsonCommand::AnalyzeRules, &gpoStatusStore);
			        gpoStatusStore.load_result = S_OK;
		        }) == resultPartial,
		    "A failed, not-collected, or not-present store with an error must make the result partial.");
	}
	for (const auto* severity : {L"error", L"warning"})
	{
		// helper: appends a hand-built diagnostic, with the non-production operation test, straight to a store
		Check(
		    reportStatus(
		        std::format(L"status-analyze-store-diagnostic-{}", severity),
		        CaptureClass::Helper,
		        {L"-analyze-rules"},
		        [&]()
		        {
			        analyzeCompleted();
			        auto diagnostic =
			            JsonDiagnostic{
			                DiagnosticSeverity::Error,
			                L"policy_property_read_failed",
			                L"Test diagnostic.",
			                L"test",
			                JsonSubject({{L"property", String(L"rules")}}),
			                DiagnosticError::Of(E_FAIL)}
			                .ToJson();
			        diagnostic.SetNamedValue(L"severity", String(severity));
			        JsonReport::Active()
			            .FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL)
			            .GetNamedArray(L"diagnostics")
			            .Append(diagnostic);
		        }) == (std::wstring_view(severity) == L"error" ? resultPartial : allCompleted),
		    "Only an error diagnostic on a store may make the result partial.");
	}
	ApplicationAnalysis uncheckedApplications;
	uncheckedApplications.applicationRuleCount = 1;
	uncheckedApplications.uncheckedApplicationRules.push_back(
	    {.ruleId = L"unchecked-rule",
	     .name = L"Unchecked rule",
	     .application = L"%TEST%\\app.exe",
	     .reason = ApplicationFindingReason::EnvironmentExpansionFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY)});
	// helper: writes applicationAnalysis a second time for the store
	Check(
	    reportStatus(
	        L"status-analyze-unchecked-applications",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        WriteApplicationAnalysisJson(statusStore, uncheckedApplications, JsonCommand::AnalyzeRules);
	        }) == resultPartial,
	    "A partial store section must make the result partial.");
	PackageAnalysis packagesNotLoaded;
	packagesNotLoaded.packagesLoadResult = E_ACCESSDENIED;
	// helper: writes packageAnalysis a second time for the store
	Check(
	    reportStatus(
	        L"status-analyze-packages-not-loaded",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        WritePackageAnalysisJson(statusStore, packagesNotLoaded, JsonCommand::AnalyzeRules);
	        }) == resultPartial,
	    "A failed store section must make the result partial.");
	const AppContainerSidFailure familySidFailure{L"Bad.Family_x", PackageNameKind::FamilyName, E_INVALIDARG};
	const AppContainerSidFailure fullSidFailure{L"Bad.Full_1.0.0.0_x64__x", PackageNameKind::FullName, E_INVALIDARG};
	const AppContainerSidFailure convertSidFailure{
	    L"Bad.Convert_x",
	    PackageNameKind::FamilyName,
	    E_OUTOFMEMORY,
	    AppContainerSidStep::ConvertSidToString};
	for (const auto& sidFailure : {familySidFailure, fullSidFailure, convertSidFailure})
	{
		const bool converted = sidFailure.step == AppContainerSidStep::ConvertSidToString;
		PCWSTR scenarioId = L"status-analyze-sid-failure-full";
		if (converted)
		{
			scenarioId = L"status-analyze-sid-failure-convert";
		}
		else if (sidFailure.kind == PackageNameKind::FamilyName)
		{
			scenarioId = L"status-analyze-sid-failure-family";
		}
		PackageAnalysis withSidFailure;
		withSidFailure.sidFailures = {sidFailure};
		// helper: writes packageAnalysis a second time for the store
		Check(
		    reportStatus(
		        scenarioId,
		        CaptureClass::Helper,
		        {L"-analyze-rules"},
		        [&]()
		        {
			        analyzeCompleted();
			        WritePackageAnalysisJson(statusStore, withSidFailure, JsonCommand::AnalyzeRules);
		        }) == (sidFailure.kind == PackageNameKind::FamilyName ? resultPartial : allCompleted),
		    "Only a family-name SID failure may make the result partial.");
		// the diagnostic names the call that failed: ConvertSidToStringSidW, or the derivation as a whole
		bool namesOperation = false;
		const auto sidResult = ReadJsonReport(outputPath).GetNamedArray(L"results").GetAt(0).GetObject();
		for (const auto& value : sidResult.GetNamedObject(L"data").GetNamedArray(L"stores"))
		{
			const auto sidStore = value.GetObject();
			if (sidStore.GetNamedString(L"store") != L"local" ||
			    !sidStore.GetNamedObject(L"packageAnalysis").HasKey(L"diagnostics"))
			{
				continue;
			}
			for (const auto& diagnostic : sidStore.GetNamedObject(L"packageAnalysis").GetNamedArray(L"diagnostics"))
			{
				const PCWSTR operation =
				    converted ? L"ConvertSidToStringSidW" : L"DeriveAppContainerSidFromAppContainerName";
				namesOperation = namesOperation || diagnostic.GetObject().GetNamedString(L"operation") == operation;
			}
		}
		Check(namesOperation, "A package SID failure's diagnostic does not name the call that failed.");
	}
	// helper: marks the store interrupted after every section completed, at a step production does not name
	Check(
	    reportStatus(
	        L"status-analyze-store-interrupted",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        WriteStoreInterruptedJson(
		            statusStore,
		            JsonCommand::AnalyzeRules,
		            L"analyze_duplicates",
		            E_OUTOFMEMORY,
		            nullptr);
	        }) == resultPartial,
	    "An interrupted store must make the result partial.");
	// helper: writes the profile a second time, after the stores
	Check(
	    reportStatus(
	        L"status-analyze-profile-diagnostics",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        WriteFirewallProfileJson(profile, JsonCommand::AnalyzeRules);
	        }) == resultPartial,
	    "A profile with diagnostics must make the result partial.");
	// helper: records the profile failure after the stores; production records it before them
	Check(
	    reportStatus(
	        L"status-analyze-profile-failure",
	        CaptureClass::Helper,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        RecordProfileJsonFailure(
		            JsonCommand::AnalyzeRules,
		            E_ACCESSDENIED,
		            L"IWbemServices::ExecQuery",
		            "Profiles could not be read.");
	        }) == resultPartial,
	    "A result RecordProfileJsonFailure marked failed must become partial when stores were collected.");
	Check(
	    reportStatus(
	        L"status-analyze-run-diagnostic",
	        CaptureClass::Conformance,
	        {L"-analyze-rules"},
	        [&]()
	        {
		        analyzeCompleted();
		        RecordReportJsonFailure(E_ACCESSDENIED, L"analyze_rules", "The run stopped.");
	        }) == runPartial,
	    "A report diagnostic must keep the run from being completed.");

	// a Shields Up change with -analyze-rules: two results, each with its own status (Shields Up behaviors 8 and 10)
	const auto shieldsSucceeded = MakeShieldsUpJsonChange(
	    true,
	    {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, S_OK, ShieldsUpObservation::Observed, true)});
	const auto shieldsFailed = MakeShieldsUpJsonChange(
	    true,
	    {MakeShieldsUpJsonProfile(NET_FW_PROFILE2_PUBLIC, E_ACCESSDENIED, ShieldsUpObservation::Observed, false)});
	// runs -analyze-rules with a Shields Up change and returns the report
	const auto shieldsWithAnalyze =
	    [&](const auto& writeAnalyze,
	        const ShieldsUpChangeResult& change,
	        int exitCode,
	        std::wstring_view scenarioId,
	        CaptureClass captureClass) -> JsonObject
	{
		InitializeProfileJsonReport(outputPath, {L"-analyze-rules", L"-enable-shields-up:public"});
		writeAnalyze();
		WriteFirewallProfileJson(completedProfile, JsonCommand::ShieldsUpChange);
		WriteShieldsUpChangeJson(change);
		FinishTestReport(exitCode, ReportRunOutcome::RanToEnd, scenarioId, captureClass);
		return ReadJsonReport(outputPath);
	};
	const auto shieldsReport = shieldsWithAnalyze(
	    analyzeCompleted, shieldsSucceeded, 0, L"analyze-rules-with-shields-up-succeeded", CaptureClass::Conformance);
	const auto shieldsResults = shieldsReport.GetNamedArray(L"results");
	Check(shieldsResults.Size() == 2, "One result per command expected.");
	const auto shieldsResult = shieldsResults.GetAt(1).GetObject();
	const auto shieldsData = shieldsResult.GetNamedObject(L"data");
	Check(
	    shieldsResult.GetNamedString(L"command") == L"shields_up_change" &&
	        shieldsResult.GetNamedString(L"status") == L"completed" &&
	        shieldsResult.GetNamedArray(L"diagnostics").Size() == 0,
	    "A completed Shields Up change must be completed, with no json_export_incomplete diagnostic.");
	Check(
	    !shieldsData.HasKey(L"stores") && shieldsData.Size() == 2 &&
	        keysInOrder(PrettifyJson(shieldsData), {L"firewallProfiles", L"change"}),
	    "A Shields Up result's data must be firewallProfiles then change, with no stores.");
	// the change and profile-entry key order, the setting names, and the one-line setOutcome (Shields Up behavior 6)
	const auto shieldsChange = shieldsData.GetNamedObject(L"change");
	Check(
	    shieldsChange.Size() == 6 &&
	        keysInOrder(
	            PrettifyJson(shieldsChange),
	            {L"status", L"setting", L"friendlyName", L"requestedState", L"targetProfiles", L"profiles"}),
	    "A Shields Up change must be status, setting, friendlyName, requestedState, targetProfiles, profiles.");
	Check(
	    shieldsChange.GetNamedString(L"setting") == L"blockAllInboundTraffic" &&
	        shieldsChange.GetNamedString(L"friendlyName") == L"Shields-Up",
	    "A Shields Up change must name the setting blockAllInboundTraffic and the friendly name Shields-Up.");
	const auto shieldsEntryText = PrettifyJson(shieldsChange.GetNamedArray(L"profiles").GetAt(0).GetObject());
	Check(
	    keysInOrder(shieldsEntryText, {L"profile", L"setOutcome", L"observedState", L"observedStateStatus"}),
	    "A Shields Up profile entry must be profile, setOutcome, observedState, observedStateStatus.");
	Check(
	    shieldsEntryText.find(
	        L"\n  \"setOutcome\": { \"status\": \"succeeded\", \"operation\": "
	        L"\"INetFwPolicy2::put_BlockAllInboundTraffic\", \"error\": null },\n") != std::wstring::npos,
	    "A succeeded Shields Up setOutcome must be on one line, with a null error.");
	Check(
	    shieldsResults.GetAt(0).GetObject().GetNamedString(L"command") == L"analyze_rules" &&
	        shieldsResults.GetAt(0).GetObject().GetNamedString(L"status") == L"completed" &&
	        shieldsReport.GetNamedObject(L"run").GetNamedString(L"status") == L"completed",
	    "A completed Shields Up change with a completed -analyze-rules must make the run completed.");

	const auto failedShieldsReport = shieldsWithAnalyze(
	    analyzeCompleted, shieldsFailed, E_ACCESSDENIED, L"analyze-rules-with-shields-up-failed", CaptureClass::Conformance);
	const auto failedShieldsResults = failedShieldsReport.GetNamedArray(L"results");
	Check(
	    failedShieldsResults.Size() == 2 &&
	        failedShieldsResults.GetAt(0).GetObject().GetNamedString(L"status") == L"completed" &&
	        failedShieldsResults.GetAt(1).GetObject().GetNamedString(L"status") == L"failed" &&
	        failedShieldsReport.GetNamedObject(L"run").GetNamedString(L"status") == L"partial",
	    "A failed Shields Up change must not change the -analyze-rules result.");
	Check(
	    PrettifyJson(failedShieldsResults.GetAt(1)
	                     .GetObject()
	                     .GetNamedObject(L"data")
	                     .GetNamedObject(L"change")
	                     .GetNamedArray(L"profiles")
	                     .GetAt(0)
	                     .GetObject())
	            .find(
	                L"\n  \"setOutcome\": { \"status\": \"failed\", \"operation\": "
	                L"\"INetFwPolicy2::put_BlockAllInboundTraffic\", \"error\": { \"domain\": \"hresult\", \"code\": "
	                L"2147942405, \"hex\": \"0x80070005\" } },\n") != std::wstring::npos,
	    "A failed Shields Up setOutcome must be on one line, with the hresult error object.");

	const auto partialAnalyzeReport = shieldsWithAnalyze(
	    [&]()
	    {
		    analyzeCompleted();
		    WriteStoreInterruptedJson(
		        statusStore,
		        JsonCommand::AnalyzeRules,
		        L"analyze_duplicates",
		        E_OUTOFMEMORY,
		        nullptr);
	    },
	    shieldsSucceeded,
	    0,
	    L"analyze-rules-partial-with-shields-up",
	    // helper: marks the store interrupted after every section completed, at a step production does not name
	    CaptureClass::Helper);
	const auto partialAnalyzeResults = partialAnalyzeReport.GetNamedArray(L"results");
	Check(
	    partialAnalyzeResults.Size() == 2 &&
	        partialAnalyzeResults.GetAt(0).GetObject().GetNamedString(L"status") == L"partial" &&
	        partialAnalyzeResults.GetAt(1).GetObject().GetNamedString(L"status") == L"completed" &&
	        partialAnalyzeReport.GetNamedObject(L"run").GetNamedString(L"status") == L"partial",
	    "A partial -analyze-rules result must not change the Shields Up result.");

	// an error that stopped a store's analysis
	const std::wstring interruptedMessage =
	    L"An error stopped the analysis of this store; the sections written before it are kept.";
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	WriteFirewallRuleStatusJson(statusStore, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteApplicationAnalysisJson(statusStore, ApplicationAnalysis{}, JsonCommand::AnalyzeRules);
	WriteStoreInterruptedJson(
	    statusStore,
	    JsonCommand::AnalyzeRules,
	    L"analyze_packages",
	    E_OUTOFMEMORY,
	    "bad allocation");
	const auto interruptedLocal = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL);
	const auto interruptedLocalDiagnostics = interruptedLocal.GetNamedArray(L"diagnostics");
	Check(
	    interruptedLocal.GetNamedString(L"status") == L"partial" && interruptedLocal.HasKey(L"applicationAnalysis") &&
	        interruptedLocalDiagnostics.Size() == 1,
	    "An interrupted store must be partial and keep the sections written before the error.");
	const auto storeInterruption = interruptedLocalDiagnostics.GetAt(0).GetObject();
	Check(
	    storeInterruption.GetNamedString(L"code") == L"store_analysis_interrupted" &&
	        storeInterruption.GetNamedString(L"severity") == L"error" &&
	        storeInterruption.GetNamedString(L"operation") == L"analyze_packages" &&
	        storeInterruption.GetNamedObject(L"subject").GetNamedString(L"property") == L"store" &&
	        storeInterruption.GetNamedObject(L"subject").GetNamedString(L"store") == L"local" &&
	        storeInterruption.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x8007000E" &&
	        storeInterruption.GetNamedString(L"message") == interruptedMessage + L" bad allocation",
	    "The store_analysis_interrupted diagnostic is incorrect.");
	WriteStoreInterruptedJson(gpoStatusStore, JsonCommand::AnalyzeRules, L"load_firewall_rules", E_FAIL, nullptr);
	const auto interruptedGpo = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_GPO);
	Check(
	    interruptedGpo && interruptedGpo.GetNamedString(L"store") == L"group_policy" &&
	        interruptedGpo.GetNamedString(L"displayName") == L"Group Policy" &&
	        interruptedGpo.GetNamedString(L"status") == L"failed" &&
	        interruptedGpo.GetNamedArray(L"diagnostics").Size() == 1 &&
	        interruptedGpo.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"message") ==
	            interruptedMessage,
	    "A store interrupted before its record was written must get a failed record.");
	WriteStoreInterruptedJson(gpoStatusStore, JsonCommand::AnalyzeRules, L"load_firewall_rules", E_FAIL, nullptr);
	Check(
	    interruptedGpo.GetNamedString(L"status") == L"failed" &&
	        interruptedGpo.GetNamedArray(L"diagnostics").Size() == 2 &&
	        JsonReport::Active()
	                .Result(JsonCommand::AnalyzeRules)
	                .GetNamedObject(L"data")
	                .GetNamedArray(L"stores")
	                .Size() == 2,
	    "A second interruption must add a diagnostic to the same failed record.");
	WriteFirewallRuleStatusJson(absentRsop, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteStoreInterruptedJson(absentRsop, JsonCommand::AnalyzeRules, L"analyze_rules", E_FAIL, nullptr);
	const auto interruptedRsop = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_GP_RSOP);
	Check(
	    interruptedRsop.GetNamedString(L"status") == L"not_present" &&
	        interruptedRsop.GetNamedArray(L"diagnostics").Size() == 1,
	    "A store record without diagnostics must get a diagnostics array.");
	// helper: interrupts one store twice, at steps production does not name
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"analyze-rules-interrupted-stores", CaptureClass::Helper);
	const auto interruptedReport = ReadJsonReport(outputPath);
	Check(
	    interruptedReport.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedString(L"status") == L"partial" &&
	        interruptedReport.GetNamedObject(L"run").GetNamedString(L"status") == L"partial",
	    "A report with an interrupted store must be partial.");
	WriteStoreInterruptedJson(statusStore, JsonCommand::AnalyzeRules, L"analyze_packages", E_FAIL, nullptr);
	Check(!ProfileJsonReportEnabled(), "Writing an interruption after the report finished enabled the report.");

	// the package identity is added to every rule entry
	const RulePackageIdentity fromRuleIdentity{
	    .packageId = L"S-1-15-2-1",
	    .packageIdSource = PackageIdSource::Rule,
	    .packageFamilyName = L"Contoso.App_8wekyb3d8bbwe"};
	const RulePackageIdentity derivedIdentity{
	    .packageId = L"S-1-15-2-2",
	    .packageIdSource = PackageIdSource::DerivedFromFamilyName,
	    .packageFamilyName = L"Derived.App_x"};
	const RulePackageIdentity notDerivedIdentity{
	    .packageId = std::nullopt,
	    .packageIdSource = PackageIdSource::DerivedFromFamilyName,
	    .packageFamilyName = L"Not.Derived_x",
	    .packageIdFailure = E_INVALIDARG,
	    .packageIdFailedStep = AppContainerSidStep::DeriveAppContainerSid};
	const RulePackageIdentity idOnlyIdentity{.packageId = L"S-1-15-2-3", .packageFamilyName = std::nullopt};
	const auto optionalStringIs = [&](const JsonObject& entry, PCWSTR key, const std::optional<std::wstring>& value)
	{
		return value.has_value() ? entry.HasKey(key) && std::wstring_view(entry.GetNamedString(key)) == *value
		                         : isNull(entry, key);
	};
	// a failed derivation is a {status, diagnostic} object like nameResolution, with package_id_not_derived
	const auto packageIdFailuresAre = [](const JsonObject& entry, HRESULT error)
	{
		if (!entry.HasKey(L"packageIdFailures"))
		{
			return false;
		}
		const auto failures = entry.GetNamedObject(L"packageIdFailures");
		const auto diagnostic = failures.GetNamedObject(L"diagnostic");
		return failures.Size() == 2 && failures.GetNamedString(L"status") == L"failed" &&
		       diagnostic.GetNamedString(L"code") == L"package_id_not_derived" &&
		       diagnostic.GetNamedString(L"severity") == L"warning" &&
		       diagnostic.GetNamedString(L"operation") == L"DeriveAppContainerSidFromAppContainerName" &&
		       diagnostic.GetNamedObject(L"subject").GetNamedString(L"property") == L"packageId" &&
		       diagnostic.GetNamedObject(L"error").GetNamedNumber(L"code") == static_cast<uint32_t>(error);
	};
	const auto hasIdentity = [&](const JsonObject& entry, const std::optional<RulePackageIdentity>& identity)
	{
		if (!identity.has_value())
		{
			return !entry.HasKey(L"packageId") && !entry.HasKey(L"packageIdSource") &&
			       !entry.HasKey(L"packageIdFailures") && !entry.HasKey(L"packageFamilyName");
		}
		return optionalStringIs(entry, L"packageId", identity->packageId) &&
		       entry.GetNamedString(L"packageIdSource") ==
		           (identity->packageIdSource == PackageIdSource::Rule ? L"rule" : L"derived_from_family_name") &&
		       (FAILED(identity->packageIdFailure) ? packageIdFailuresAre(entry, identity->packageIdFailure)
		                                           : !entry.HasKey(L"packageIdFailures")) &&
		       optionalStringIs(entry, L"packageFamilyName", identity->packageFamilyName);
	};

	FW_RULE identityFwRules[3]{};
	wchar_t identityRuleIds[3][8]{L"{id-0}", L"{id-1}", L"{id-2}"};
	std::vector<NormalizedFirewallRule> identityRules;
	for (size_t index = 0; index < ARRAYSIZE(identityFwRules); ++index)
	{
		identityFwRules[index].wszRuleId = identityRuleIds[index];
		identityRules.emplace_back(&identityFwRules[index], FW_BINARY_VERSION_33);
	}
	identityRules[0].package_identity = derivedIdentity;
	identityRules[1].package_identity = fromRuleIdentity;
	RuleStatusCategories identityCategories;
	identityCategories.partiallyIgnored.rules = {&identityRules[0], &identityRules[2]};
	FirewallPolicyObjects identityStore;
	identityStore.store_type = FW_STORE_TYPE_LOCAL;
	identityStore.store_type_string = "Local";
	identityStore.load_result = S_OK;

	ApplicationAnalysis identityApplications;
	identityApplications.applicationRuleCount = 4;
	identityApplications.serviceProfileVariableRules.push_back(
	    {.ruleId = L"service-rule",
	     .application = L"%APPDATA%\\app.exe",
	     .reason = ApplicationFindingReason::ServiceProfileEnvironmentVariable,
	     .packageIdentity = fromRuleIdentity});
	identityApplications.uncheckedApplicationRules.push_back(
	    {.ruleId = L"unchecked-rule",
	     .application = L"%TEST%\\app.exe",
	     .reason = ApplicationFindingReason::EnvironmentExpansionFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY),
	     .packageIdentity = derivedIdentity});
	identityApplications.missingApplicationRules.push_back(
	    {.ruleId = L"missing-rule",
	     .name = L"Missing rule",
	     .application = L"C:\\missing\\app.exe",
	     .reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
	     .packageIdentity = notDerivedIdentity});
	identityApplications.missingApplicationRules.push_back(
	    {.ruleId = L"no-package-rule",
	     .application = L"C:\\missing\\other.exe",
	     .reason = ApplicationFindingReason::FileLookupFailed,
	     .error = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)});
	PackageAnalysis identityPackages;
	identityPackages.packageIdRuleCount = 1;
	identityPackages.packageFamilyNameRuleCount = 1;
	identityPackages.missingPackageRules.push_back(
	    {.ruleId = L"id-rule",
	     .reference = PackageReference::PackageId,
	     .package = L"S-1-15-2-1",
	     .packageIdentity = fromRuleIdentity});
	identityPackages.missingPackageRules.push_back(
	    {.ruleId = L"family-rule",
	     .reference = PackageReference::PackageFamilyName,
	     .package = L"Derived.App_x",
	     .packageIdentity = derivedIdentity});
	UserOwnerAnalysis identityOwners;
	identityOwners.localProfileCheck = LocalProfileCheck::Completed;
	identityOwners.localUserOwnerRuleCount = 2;
	identityOwners.unresolvedSidRules.push_back(
	    {.ruleId = L"bad-sid-rule",
	     .localUserOwnerSid = L"not-a-sid",
	     .reason = UserOwnerResolveFailure::InvalidSidString,
	     .error = HRESULT_FROM_WIN32(ERROR_INVALID_SID),
	     .packageIdentity = notDerivedIdentity});
	identityOwners.missingLocalProfileRules.push_back(
	    {.ruleId = L"no-profile-rule",
	     .localUserOwnerSid = L"S-1-5-21-1-2-3-1002",
	     .domain = L"CONTOSO",
	     .user = L"alice",
	     .packageIdentity = idOnlyIdentity});
	DuplicateAnalysis identityDuplicates;
	identityDuplicates.duplicateSets.push_back(
	    {.duplicate_rule_begin = identityRules.begin(), .duplicate_rule_end = identityRules.end(), .nameCount = 1});
	identityDuplicates.duplicateRuleCount = 3;
	auto identityRecord = [](PCWSTR ruleId, const std::optional<RulePackageIdentity>& identity)
	{
		return RuleDeletionRecord{
		    .ruleId = ruleId,
		    .application = L"C:\\missing\\app.exe",
		    .localUserOwnerSid = L"not-a-sid",
		    .packageIdentity = identity,
		    .outcome = DeletionOutcome::Succeeded};
	};
	StoreCleanup identityCleanup;
	identityCleanup.actions.push_back(
	    {.reason = CleanupReason::MissingApplication,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {identityRecord(L"{c1}", derivedIdentity)}});
	identityCleanup.actions.push_back(
	    {.reason = CleanupReason::UnresolvedUserOwner,
	     .decision = CleanupDecision::Yes,
	     .approvalSource = ApprovalSource::Prompt,
	     .rules = {identityRecord(L"{c2}", notDerivedIdentity)}});
	identityCleanup.actions.push_back(
	    {.reason = CleanupReason::Duplicate,
	     .decision = CleanupDecision::No,
	     .rules = {identityRecord(L"{d1}", fromRuleIdentity), identityRecord(L"{d2}", std::nullopt)}});

	InitializeProfileJsonReport(outputPath, {L"-analyze-rules", L"-verbose"});
	WriteFirewallRuleStatusJson(
	    identityStore,
	    0,
	    identityCategories,
	    JsonCommand::AnalyzeRules,
	    RuleStatusAnalysis::Performed);
	WriteApplicationAnalysisJson(identityStore, identityApplications, JsonCommand::AnalyzeRules);
	WritePackageAnalysisJson(identityStore, identityPackages, JsonCommand::AnalyzeRules);
	WriteUserOwnerAnalysisJson(identityStore, identityOwners, JsonCommand::AnalyzeRules);
	WriteDuplicateAnalysisJson(identityStore, identityDuplicates, JsonCommand::AnalyzeRules);
	WriteCleanupJson(identityStore, identityCleanup, JsonCommand::AnalyzeRules, S_OK);
	const auto identityStoreRecord = JsonReport::Active().FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL);

	const auto statusRules = identityStoreRecord.GetNamedObject(L"ruleDetails")
	                             .GetNamedArray(L"categories")
	                             .GetAt(0)
	                             .GetObject()
	                             .GetNamedArray(L"rules");
	Check(
	    statusRules.Size() == 2 && hasIdentity(statusRules.GetAt(0).GetObject(), derivedIdentity) &&
	        hasIdentity(statusRules.GetAt(1).GetObject(), std::nullopt),
	    "Rule-status entries do not have their package identity.");
	Check(
	    keysInOrder(
	        PrettifyJson(statusRules.GetAt(0).GetObject()),
	        {L"ruleId", L"name", L"packageId", L"packageIdSource", L"packageFamilyName", L"status", L"statusHex"}),
	    "Rule-status entry package fields out of order.");

	const auto identityApplicationSection = identityStoreRecord.GetNamedObject(L"applicationAnalysis");
	const auto identityMissingApplications = identityApplicationSection.GetNamedArray(L"missingApplicationRules");
	Check(
	    hasIdentity(
	        identityApplicationSection.GetNamedArray(L"serviceProfileVariableRules").GetAt(0).GetObject(),
	        fromRuleIdentity) &&
	        hasIdentity(
	            identityApplicationSection.GetNamedArray(L"uncheckedApplicationRules").GetAt(0).GetObject(),
	            derivedIdentity) &&
	        hasIdentity(identityMissingApplications.GetAt(0).GetObject(), notDerivedIdentity) &&
	        hasIdentity(identityMissingApplications.GetAt(1).GetObject(), std::nullopt),
	    "Application entries do not have their package identity.");
	Check(
	    keysInOrder(
	        PrettifyJson(identityMissingApplications.GetAt(0).GetObject()),
	        {L"ruleId",
	         L"name",
	         L"application",
	         L"packageId",
	         L"packageIdSource",
	         L"packageIdFailures",
	         L"packageFamilyName",
	         L"reason",
	         L"error"}),
	    "Application entry package fields out of order.");

	const auto identityPackageSection = identityStoreRecord.GetNamedObject(L"packageAnalysis");
	Check(
	    hasIdentity(
	        identityPackageSection.GetNamedArray(L"missingPackageIdRules").GetAt(0).GetObject(),
	        fromRuleIdentity) &&
	        hasIdentity(
	            identityPackageSection.GetNamedArray(L"missingPackageFamilyNameRules").GetAt(0).GetObject(),
	            derivedIdentity),
	    "Package entries do not have their package identity.");

	const auto identityOwnerSection = identityStoreRecord.GetNamedObject(L"userOwnerAnalysis");
	const auto identityUnresolved = identityOwnerSection.GetNamedArray(L"unresolvedSidRules").GetAt(0).GetObject();
	const auto identityNoProfile = identityOwnerSection.GetNamedArray(L"missingLocalProfileRules").GetAt(0).GetObject();
	Check(
	    hasIdentity(identityUnresolved, notDerivedIdentity) && hasIdentity(identityNoProfile, idOnlyIdentity),
	    "SID-owner entries do not have their package identity.");
	Check(
	    keysInOrder(
	        PrettifyJson(identityUnresolved),
	        {L"ruleId",
	         L"name",
	         L"packageId",
	         L"packageIdSource",
	         L"packageIdFailures",
	         L"packageFamilyName",
	         L"localUserOwnerSid",
	         L"reason",
	         L"error"}) &&
	        keysInOrder(
	            PrettifyJson(identityNoProfile),
	            {L"packageId", L"packageIdSource", L"packageFamilyName", L"localUserOwnerSid", L"domain", L"user"}),
	    "SID-owner entry package fields out of order.");

	const auto identitySetRules = identityStoreRecord.GetNamedObject(L"duplicateAnalysis")
	                                  .GetNamedArray(L"duplicateSets")
	                                  .GetAt(0)
	                                  .GetObject()
	                                  .GetNamedArray(L"rules");
	Check(
	    identitySetRules.Size() == 3 && hasIdentity(identitySetRules.GetAt(0).GetObject(), derivedIdentity) &&
	        hasIdentity(identitySetRules.GetAt(1).GetObject(), fromRuleIdentity) &&
	        hasIdentity(identitySetRules.GetAt(2).GetObject(), std::nullopt),
	    "Duplicate set entries do not have their package identity.");

	const auto identityActions = identityStoreRecord.GetNamedObject(L"cleanup").GetNamedArray(L"actions");
	const auto identityOwnerAction = identityActions.GetAt(1).GetObject();
	const auto identityDuplicateRules = identityActions.GetAt(2).GetObject().GetNamedArray(L"rules");
	Check(
	    hasIdentity(identityActions.GetAt(0).GetObject(), derivedIdentity) &&
	        hasIdentity(identityOwnerAction, notDerivedIdentity) &&
	        hasIdentity(identityDuplicateRules.GetAt(0).GetObject(), fromRuleIdentity) &&
	        hasIdentity(identityDuplicateRules.GetAt(1).GetObject(), std::nullopt),
	    "Cleanup actions do not have their rules' package identity.");
	Check(
	    keysInOrder(
	        PrettifyJson(identityOwnerAction),
	        {L"action",
	         L"reason",
	         L"ruleId",
	         L"name",
	         L"packageId",
	         L"packageIdSource",
	         L"packageIdFailures",
	         L"packageFamilyName",
	         L"localUserOwnerSid",
	         L"decision",
	         L"outcome",
	         L"error"}),
	    "Cleanup action package fields out of order.");
	// helper: writes a cleanup section into an analyze_rules store
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"analyze-rules-package-identity", CaptureClass::Helper);

	// a rule whose application path could not be expanded is listed even without -verbose, and not counted
	// as missing
	InitializeProfileJsonReport(outputPath, {L"-analyze-rules"});
	WriteFirewallRuleStatusJson(statusStore, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
	WriteApplicationAnalysisJson(statusStore, uncheckedApplications, JsonCommand::AnalyzeRules);
	const auto uncheckedSection = JsonReport::Active()
	                                  .FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL)
	                                  .GetNamedObject(L"applicationAnalysis");
	const auto uncheckedRules = uncheckedSection.GetNamedArray(L"uncheckedApplicationRules");
	Check(
	    uncheckedSection.GetNamedString(L"status") == L"partial" &&
	        uncheckedSection.GetNamedNumber(L"uncheckedApplicationRuleCount") == 1 &&
	        uncheckedSection.GetNamedNumber(L"missingApplicationRuleCount") == 0 &&
	        !uncheckedSection.HasKey(L"missingApplicationRules") && uncheckedRules.Size() == 1,
	    "An unchecked application must make the section partial and be listed without -verbose.");
	const auto uncheckedEntry = uncheckedRules.GetAt(0).GetObject();
	Check(
	    uncheckedEntry.GetNamedString(L"ruleId") == L"unchecked-rule" &&
	        uncheckedEntry.GetNamedString(L"reason") == L"environment_expansion_failed" &&
	        uncheckedEntry.GetNamedString(L"operation") == L"ExpandEnvironmentStringsW" &&
	        uncheckedEntry.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070008",
	    "The unchecked application entry is incorrect.");

	// SID failures: a family-name failure is an error that makes the section partial; a full-name failure
	// is informational
	for (const auto& sidFailure : {familySidFailure, fullSidFailure})
	{
		const bool familyName = sidFailure.kind == PackageNameKind::FamilyName;
		PackageAnalysis withSidFailure;
		withSidFailure.sidFailures = {sidFailure};
		WriteFirewallRuleStatusJson(statusStore, 0, {}, JsonCommand::AnalyzeRules, RuleStatusAnalysis::Performed);
		WritePackageAnalysisJson(statusStore, withSidFailure, JsonCommand::AnalyzeRules);
		const auto sidSection = JsonReport::Active()
		                            .FindStore(JsonCommand::AnalyzeRules, FW_STORE_TYPE_LOCAL)
		                            .GetNamedObject(L"packageAnalysis");
		const auto sidDiagnostics = sidSection.GetNamedArray(L"diagnostics");
		Check(
		    sidSection.GetNamedString(L"status") == (familyName ? L"partial" : L"completed") &&
		        sidDiagnostics.Size() == 1 &&
		        keysInOrder(
		            PrettifyJson(sidSection),
		            {L"status", L"missingPackageFamilyNameRuleCount", L"diagnostics"}),
		    "The package section status for a SID failure is incorrect.");
		const auto sidDiagnostic = sidDiagnostics.GetAt(0).GetObject();
		const auto sidSubject = sidDiagnostic.GetNamedObject(L"subject");
		Check(
		    sidDiagnostic.GetNamedString(L"severity") == (familyName ? L"error" : L"info") &&
		        sidDiagnostic.GetNamedString(L"code") == L"app_container_sid_not_derived" &&
		        sidDiagnostic.GetNamedString(L"operation") == L"DeriveAppContainerSidFromAppContainerName" &&
		        sidDiagnostic.GetNamedObject(L"error").GetNamedString(L"hex") == L"0x80070057" &&
		        sidSubject.GetNamedString(L"property") == L"installedPackages" &&
		        sidSubject.GetNamedString(familyName ? L"packageFamilyName" : L"packageFullName") ==
		            sidFailure.packageName &&
		        !sidSubject.HasKey(familyName ? L"packageFullName" : L"packageFamilyName"),
		    "The app_container_sid_not_derived diagnostic is incorrect.");
	}
	// helper: rewrites the same store's sections in a loop
	FinishTestReport(0, ReportRunOutcome::RanToEnd, L"analyze-rules-unchecked-and-sid-failures", CaptureClass::Helper);

	TestInboundConsoleAndJsonAgree(outputPath);
	TestInboundOutputIsIndependentOfRuleOrder(outputPath);
	TestInboundStoreRecords(outputPath);
	TestInboundRuleTextIsEscapedOnlyOnTheConsole(outputPath);
	TestRuleTextResolutionJson(outputPath);
	TestFailedInitializeLeavesNoReportOpen(outputPath);
	TestFailedFinishClosesReport();
	TestAppPackageInventoryJsonStatuses(outputPath);
	TestAppPackageReferenceJsonStores(outputPath);
	TestAppPackageJsonOptionsAndPreflight(outputPath);
	TestWfpJsonShapeAndOrder(outputPath);
	TestWfpJsonVerbosity(outputPath);
	TestWfpJsonStatus(outputPath);
	TestWfpJsonPreflight(outputPath);
	TestWfpJsonEarlyFailure(outputPath, false);
	TestWfpJsonDataIsPublishedOnce(outputPath);
	TestWfpJsonNothingCollectedIsFailed(outputPath);
	TestShieldsUpChangeJsonShape(outputPath);
	TestShieldsUpChangeJsonStatus(outputPath);
	TestShieldsUpChangeJsonWriterException(outputPath);
	TestCaptureHook(outputPath);
	TestUserOwnerNameFailureJson(outputPath);
	TestAnalyzeRulesProductionOrderJson(outputPath);
	TestCleanRulesProductionOrderJson(outputPath);
	TestProfileDiagnosticsProductionOrderJson(outputPath);
	TestAnalyzeRulesAllStoresProductionOrderJson(outputPath);
	TestLocalProfileNameFailureProductionOrderJson(outputPath);
	TestLocalProfileBakKeyProductionOrderJson(outputPath);
	TestCleanRulesPromptsProductionOrderJson(outputPath);
	TestUncheckedLookupJson(outputPath);
	TestUncheckedLookupsProductionOrderJson(outputPath);
	TestCleanRulesUncheckedLookupsProductionOrderJson(outputPath);
	TestDerivationFailureHelpers();
	TestRollUpJsonStoreStatus();
	TestDerivationFailureSectionsProductionOrderJson(outputPath);
	TestInboundUserResolutionJson(outputPath);
	// Batch C scenarios run last so the numbering of the earlier captures stays comparable with the base
	TestWfpJsonEarlyFailure(outputPath, true);
	TestBatchCWfpFailureScenarios(outputPath);
	TestBatchCPackageAndShieldsUpScenarios(outputPath);

	// every report the collection sink copied is in the folder, and nothing else; none when it is not set
	if (g_captureSink.folder.empty())
	{
		Check(g_captureSink.written == 0, "Reports were captured with no capture folder.");
	}
	else
	{
		const auto captured = std::distance(
		    std::filesystem::directory_iterator(g_captureSink.folder), std::filesystem::directory_iterator{});
		Check(
		    captured == static_cast<std::ptrdiff_t>(g_captureSink.written),
		    "The capture folder does not hold exactly the reports the tests captured.");
		std::printf("Captured %u reports in %ls.\n", g_captureSink.written, g_captureSink.folder.c_str());
	}

	// every object a test wrote must have a key order that lists all its keys, so a new key cannot fall back to
	// JsonObject's own order
	std::ranges::sort(keyOrderDrift);
	const auto [firstRepeat, repeatEnd] = std::ranges::unique(keyOrderDrift);
	keyOrderDrift.erase(firstRepeat, repeatEnd);
	for (const auto& drift : keyOrderDrift)
	{
		std::fprintf(stderr, "key order drift: %ls\n", drift.c_str());
	}
	Check(keyOrderDrift.empty(), "PrettifyJson wrote an object whose keys its key order does not list.");

	std::printf("Profile, rule-status, application-analysis, package-analysis, SID-owner-analysis, filter-ranking, "
	            "duplicate-analysis, -clean-rules, package-identity, inbound-analysis, package inventory/reference, "
	            "WFP analysis, result-status, and key-order JSON tests passed.\n");
	return 0;
}
catch (const std::exception& ex)
{
	std::fprintf(stderr, "%s\n", ex.what());
	return 1;
}
catch (const winrt::hresult_error& ex)
{
	std::fprintf(stderr, "WinRT error 0x%08lx: %ls\n", static_cast<unsigned long>(ex.code()), ex.message().c_str());
	return 1;
}
