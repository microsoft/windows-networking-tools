// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <Windows.h>
#include <objbase.h>
#include <wil/resource.h>

#define NETDROP_CHECK_JSON_KEY_ORDER
#include "..\EventJsonReportCore.cpp"
#include "..\EventJsonReportEvents.cpp"
#include "..\CommandLine.h"
#include "..\NetDrop.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

bool
VerboseOutputEnabled() noexcept
{
	return false;
}

static void
Check(bool condition, const char* message)
{
	if (!condition)
	{
		throw std::runtime_error(message);
	}
}

enum class CaptureClass : uint8_t
{
	Conformance,
	Helper
};

struct JsonCaptureSink
{
	std::filesystem::path folder;
	uint32_t written = 0;
};

static JsonCaptureSink g_captureSink;
static JsonCaptureSink g_jsonlCaptureSink;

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

static void
CaptureEventJsonReport(
    const std::filesystem::path& reportPath,
    std::wstring_view scenarioId,
    CaptureClass captureClass = CaptureClass::Conformance,
    JsonCaptureSink& sink = g_captureSink)
{
	Check(IsValidScenarioId(scenarioId), "An event capture scenario ID does not match ^[a-z0-9][a-z0-9-]{0,79}$.");
	if (sink.folder.empty())
	{
		return;
	}
	const auto number = sink.written + 1;
	const auto target = sink.folder / std::format(
	                                      L"{:04}-{}-{}.json",
	                                      number,
	                                      captureClass == CaptureClass::Conformance ? L"conformance" : L"helper",
	                                      scenarioId);
	Check(
	    CopyFileW(reportPath.c_str(), target.c_str(), TRUE) != FALSE,
	    "An assembled event report could not be copied into the capture folder.");
	sink.written = number;
}

static void
CaptureEventJsonlStream(
    const std::filesystem::path& jsonlPath, std::wstring_view scenarioId, JsonCaptureSink& sink = g_jsonlCaptureSink)
{
	Check(IsValidScenarioId(scenarioId), "A JSONL capture scenario ID does not match ^[a-z0-9][a-z0-9-]{0,79}$.");
	if (sink.folder.empty())
	{
		return;
	}
	const auto number = sink.written + 1;
	const auto target = sink.folder / std::format(L"{:04}-conformance-{}.jsonl", number, scenarioId);
	Check(
	    CopyFileW(jsonlPath.c_str(), target.c_str(), TRUE) != FALSE,
	    "A JSONL stream could not be copied into the JSONL capture folder.");
	sink.written = number;
}

static ParsedCommandLine
ParseTestCommandLine(const std::vector<PCWSTR>& arguments)
{
	std::vector<PCWSTR> argv{L"NetDrop.exe"};
	argv.insert(argv.end(), arguments.begin(), arguments.end());
	return ParseCommandLine(static_cast<int>(argv.size()), argv.data());
}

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

static bool
SameArguments(const std::vector<PCWSTR>& actual, const std::vector<PCWSTR>& expected)
{
	return std::ranges::equal(
	    actual,
	    expected,
	    [](const auto* left, const auto* right)
	    {
		    return std::wcscmp(left, right) == 0;
	    });
}

// Batch 6B: Live Event JSON (-json spool-and-assemble + -jsonl streaming)
// ============================================================================

static FILETIME
MakeEventTestFileTime() noexcept
{
	SYSTEMTIME st{};
	st.wYear = 2026;
	st.wMonth = 6;
	st.wDay = 15;
	st.wHour = 14;
	st.wMinute = 30;
	st.wSecond = 45;
	st.wMilliseconds = 123;
	FILETIME ft{};
	Check(::SystemTimeToFileTime(&st, &ft) != FALSE, "SystemTimeToFileTime failed in event test.");
	return ft;
}

static std::string
ReadFileBytes(const std::filesystem::path& path)
{
	std::ifstream file(path, std::ios::binary);
	Check(file.good(), "Could not open file to read bytes.");
	return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

static void
WriteFileBytes(const std::filesystem::path& path, std::string_view bytes)
{
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	Check(file.good(), "Could not open file to write bytes.");
	file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
	Check(file.good(), "Could not write file bytes.");
}

static std::vector<winrt::Windows::Data::Json::JsonObject>
ParseJsonlFile(const std::filesystem::path& path)
{
	using namespace winrt::Windows::Data::Json;
	const std::string raw = ReadFileBytes(path);
	Check(!raw.empty() && raw.back() == '\n', "JSONL file must end with LF.");
	std::vector<JsonObject> result;
	size_t start = 0;
	while (start < raw.size())
	{
		const size_t nl = raw.find('\n', start);
		Check(nl != std::string::npos, "JSONL line missing LF terminator.");
		const std::string line = raw.substr(start, nl - start);
		Check(!line.empty() && line.find('\r') == std::string::npos, "JSONL line must be non-empty without CR.");
		JsonObject obj{nullptr};
		Check(JsonObject::TryParse(winrt::to_hstring(line), obj) && obj != nullptr, "JSONL line failed to parse.");
		result.push_back(std::move(obj));
		start = nl + 1;
	}
	return result;
}

static std::filesystem::path
CreateUniqueEventTestDir(std::wstring_view tag)
{
	wchar_t tempDir[MAX_PATH + 1]{};
	Check(::GetTempPathW(ARRAYSIZE(tempDir), tempDir) != 0, "GetTempPathW failed for event test dir.");
	GUID guid{};
	Check(SUCCEEDED(::CoCreateGuid(&guid)), "CoCreateGuid failed for event test dir.");
	const auto dir =
	    std::filesystem::path(tempDir) / std::format(L"netdrop-json-{}-{:08x}{:04x}", tag, guid.Data1, guid.Data2);
	std::filesystem::create_directories(dir);
	return dir;
}

static void
TestEventJsonCommandLineMatrix(const std::filesystem::path& workDir)
{
	// 1. Valid -jsonl combinations (including repeated event commands and -verbose)
	{
		const auto parsed = ParseTestCommandLine({L"-jsonl", L"events.jsonl", L"-wfp"});
		Check(
		    parsed.options.jsonlPath != nullptr && std::wstring_view(parsed.options.jsonlPath) == L"events.jsonl" &&
		        parsed.options.jsonPath == nullptr && parsed.options.wfpEvents && !parsed.options.tcpipEvents &&
		        SameArguments(parsed.options.jsonlArguments, {L"-wfp"}),
		    "-jsonl with -wfp did not parse as expected.");
	}
	{
		const auto parsed = ParseTestCommandLine({L"-jsonl", L"events.jsonl", L"-tcpip"});
		Check(
		    parsed.options.jsonlPath != nullptr && !parsed.options.wfpEvents && parsed.options.tcpipEvents &&
		        SameArguments(parsed.options.jsonlArguments, {L"-tcpip"}),
		    "-jsonl with -tcpip did not parse as expected.");
	}
	{
		const auto parsed = ParseTestCommandLine({L"-jsonl", L"events.jsonl", L"-wfp", L"-tcpip", L"-verbose"});
		Check(
		    parsed.options.jsonlPath != nullptr && parsed.options.wfpEvents && parsed.options.tcpipEvents &&
		        parsed.options.verbose &&
		        SameArguments(parsed.options.jsonlArguments, {L"-wfp", L"-tcpip", L"-verbose"}),
		    "-jsonl with both event commands and -verbose did not parse as expected.");
	}
	{
		const auto parsed = ParseTestCommandLine({L"-jsonl", L"events.jsonl", L"-wfp", L"-wfp", L"-tcpip"});
		Check(
		    parsed.options.jsonlPath != nullptr && parsed.options.wfpEvents && parsed.options.tcpipEvents,
		    "-jsonl with repeated -wfp did not parse.");
	}

	// 2. Valid -json combinations, help/usage, and empty command line
	{
		const auto p1 = ParseTestCommandLine({L"-json", L"events.json", L"-wfp"});
		const auto p2 = ParseTestCommandLine({L"-json", L"events.json", L"-tcpip"});
		const auto p3 = ParseTestCommandLine({L"-json", L"events.json", L"-tcpip", L"-wfp", L"-tcpip", L"-verbose"});
		Check(
		    p1.options.jsonPath != nullptr && p1.options.wfpEvents && !p1.options.tcpipEvents &&
		        SameArguments(p1.options.jsonArguments, {L"-wfp"}) && p2.options.tcpipEvents &&
		        SameArguments(p2.options.jsonArguments, {L"-tcpip"}) && p3.options.wfpEvents &&
		        p3.options.tcpipEvents && p3.options.verbose &&
		        SameArguments(p3.options.jsonArguments, {L"-tcpip", L"-wfp", L"-tcpip", L"-verbose"}),
		    "-json live-event combinations did not parse as expected.");

		const auto empty = ParseTestCommandLine({});
		Check(
		    empty.action == CommandLineAction::ShowUsage && !empty.options.wfpEvents && !empty.options.tcpipEvents,
		    "Empty command line should show usage.");

		const auto help = ParseTestCommandLine({L"-?"});
		Check(help.action == CommandLineAction::ShowUsage, "-? should show usage.");

		const auto bogus = ParseTestCommandLine({L"-bogus"});
		Check(
		    bogus.action == CommandLineAction::Reject &&
		        bogus.rejection == CommandLineRejection::UnrecognizedArguments &&
		        SameArguments(bogus.unrecognizedArguments, {L"-bogus"}),
		    "Unrecognized option without -json/-jsonl should reject with unrecognizedArguments.");
	}

	// 3. Rejection matrix for -json and -jsonl
	struct ThrowingCase
	{
		std::vector<PCWSTR> arguments;
		std::string message;
	};
	const std::string onlyEventsJsonlMsg = "-jsonl supports only -wfp and -tcpip (plus -verbose).";
	const std::string onlyEventsJsonMsg = "-json supports only -wfp and -tcpip (plus -verbose).";
	const std::vector<ThrowingCase> throwingCases{
	    {{L"-json", L"a.json", L"-jsonl", L"b.jsonl", L"-wfp"}, "-json and -jsonl cannot be specified together."},
	    {{L"-json"}, "-json requires an output path."},
	    {{L"-json", L"-wfp"}, "-json requires an output path."},
	    {{L"-json", L"", L"-wfp"}, "-json requires an output path."},
	    {{L"-wfp", L"-json"}, "-json requires an output path."},
	    {{L"-json", L"a.json", L"-json", L"b.json", L"-wfp"}, "-json cannot be specified more than once."},
	    {{L"-json", L"a.json"}, "-json requires -wfp and/or -tcpip."},
	    {{L"-json", L"a.json", L"-verbose"}, "-json requires -wfp and/or -tcpip."},
	    {{L"-json", L"a.json", L"-wfp", L"-bogus"}, onlyEventsJsonMsg},
	    {{L"-jsonl"}, "-jsonl requires an output path."},
	    {{L"-jsonl", L"-wfp"}, "-jsonl requires an output path."},
	    {{L"-jsonl", L"", L"-wfp"}, "-jsonl requires an output path."},
	    {{L"-wfp", L"-jsonl"}, "-jsonl requires an output path."},
	    {{L"-jsonl", L"a.jsonl", L"-jsonl", L"b.jsonl", L"-wfp"}, "-jsonl cannot be specified more than once."},
	    {{L"-jsonl", L"a.jsonl"}, "-jsonl requires -wfp and/or -tcpip."},
	    {{L"-jsonl", L"a.jsonl", L"-verbose"}, "-jsonl requires -wfp and/or -tcpip."},
	    {{L"-jsonl", L"a.jsonl", L"-wfp", L"-bogus"}, onlyEventsJsonlMsg}};

	for (const auto& tc : throwingCases)
	{
		bool threw = false;
		try
		{
			static_cast<void>(ParseTestCommandLine(tc.arguments));
		}
		catch (const wil::ResultException& ex)
		{
			threw = ex.GetErrorCode() == E_INVALIDARG &&
			        std::string_view(ex.what()).find(tc.message) != std::string_view::npos;
			if (!threw)
			{
				std::fprintf(stderr, "unexpected event CLI exception: %s\n", ex.what());
			}
		}
		Check(
		    threw,
		    "An invalid -json/-jsonl event command line did not throw E_INVALIDARG with its expected message.");
	}

	// 4. Parsing -jsonl and -json event commands must create no files on disk
	const auto noFileJsonl = workDir / L"parse-only.jsonl";
	const auto noFileJson = workDir / L"parse-only.json";
	static_cast<void>(ParseTestCommandLine({L"-jsonl", noFileJsonl.c_str(), L"-wfp"}));
	static_cast<void>(ParseTestCommandLine({L"-json", noFileJson.c_str(), L"-tcpip"}));
	Check(
	    !std::filesystem::exists(noFileJsonl) && !std::filesystem::exists(noFileJson),
	    "Parsing -jsonl / -json live-event command lines must not create output files.");
}
static WfpEventRecord
MakeSampleWfpClassifyDropRecord(bool withDiagnostics)
{
	constexpr UINT8 c_protoTcp = 6;
	// NL profile IDs: 1=Public, 2=Private, 3=Domain
	constexpr UINT32 c_profilePrivate = 2;
	constexpr UINT32 c_profileDomain = 3;
	constexpr UINT32 c_fwpDirectionIn = 0x00003900U;
	constexpr UINT32 c_ifTypeEthernet = 6;
	constexpr GUID c_layerGuid = {0x11223344, 0x5566, 0x7788, {0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}};
	constexpr GUID c_sublayerGuid = {0xAABBCCDD, 0x1122, 0x3344, {0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}};
	constexpr GUID c_calloutGuid = {0x01020304, 0x0506, 0x0708, {0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}};

	WfpEventRecord rec{};
	rec.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
	rec.header.timeStamp = MakeEventTestFileTime();
	rec.header.flags =
	    FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET |
	    FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET |
	    FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_USER_ID_SET | FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET |
	    FWPM_NET_EVENT_FLAG_ENTERPRISE_ID_SET | FWPM_NET_EVENT_FLAG_POLICY_FLAGS_SET |
	    FWPM_NET_EVENT_FLAG_EFFECTIVE_NAME_SET | FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET;
	rec.header.ipVersion = FWP_IP_VERSION_V4;
	rec.header.ipProtocol = c_protoTcp;
	rec.header.localAddrBytes = {192, 0, 2, 10};
	rec.header.remoteAddrBytes = {198, 51, 100, 20};
	rec.header.localPort = 443;
	rec.header.remotePort = 54321;
	const std::wstring appPath = L"\\device\\harddiskvolume1\\app.exe";
	rec.header.hasAppId = true;
	rec.header.appIdBlob.resize((appPath.size() + 1) * sizeof(wchar_t));
	std::memcpy(rec.header.appIdBlob.data(), appPath.c_str(), rec.header.appIdBlob.size());
	rec.header.hasUserId = true;
	rec.header.userIdSid = L"S-1-5-21-1-2-3-1001";
	if (withDiagnostics)
	{
		rec.header.userLookupError = HRESULT_FROM_WIN32(ERROR_NONE_MAPPED);
		rec.header.userLookupFailedFirstCall = true;
	}
	else
	{
		rec.header.userDomain = L"CONTOSO";
		rec.header.userName = L"alice";
	}
	rec.header.hasPackageSid = true;
	rec.header.packageSid = L"S-1-15-2-100-200-300";
	rec.header.hasEnterpriseId = true;
	rec.header.enterpriseId = L"contoso.com";
	rec.header.policyFlags = 0x10;
	const std::wstring effName = L"EffectiveApp";
	rec.header.hasEffectiveName = true;
	rec.header.effectiveNameBlob.resize((effName.size() + 1) * sizeof(wchar_t));
	std::memcpy(rec.header.effectiveNameBlob.data(), effName.c_str(), rec.header.effectiveNameBlob.size());

	InterfaceAnnotation ann{};
	ann.kind = InterfaceAnnotation::Kind::L2;
	ann.isIpv6 = false;
	ann.luid = 0x6000001000000ULL;
	ann.index = 12;
	ann.guid = c_layerGuid;
	ann.ifType = c_ifTypeEthernet;
	ann.alias = L"Ethernet0";
	ann.description = L"Test Adapter";
	ann.ifTypeName = "ETHERNET";
	rec.header.localInterface = ann;

	WfpClassifyDropDetail drop{};
	drop.filterId = 54321;
	drop.layerId = 44;
	drop.reauthReason = 1U | 4U; // POLICY_CHANGE | NEW_NEXTHOP_INTERFACE
	drop.originalProfile = c_profilePrivate;
	drop.currentProfile = c_profileDomain;
	drop.msFwpDirection = c_fwpDirectionIn;
	drop.isLoopback = true;
	drop.vSwitchId = {0xDE, 0xAD, 0xBE, 0xEF};
	drop.vSwitchSourcePort = 12;
	drop.vSwitchDestinationPort = 34;
	rec.details = drop;

	rec.classifyDropContext.attempted = true;
	rec.classifyDropContext.filterId = 54321;
	rec.classifyDropContext.filterName = L"Block Test Filter";
	rec.classifyDropContext.filterDescription = L"Blocks test traffic";
	rec.classifyDropContext.invokesCallout = true;
	rec.classifyDropContext.calloutKey = c_calloutGuid;
	rec.classifyDropContext.calloutText = L"Test Callout";
	rec.classifyDropContext.layerKey = c_layerGuid;
	rec.classifyDropContext.layerName = "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4";
	rec.classifyDropContext.sublayerKey = c_sublayerGuid;
	rec.classifyDropContext.sublayerText = L"Universal Sublayer";
	return rec;
}

static std::vector<WfpEventRecord>
MakeAllWfpEventVariantRecords()
{
	constexpr UINT8 c_protoIcmp = 1;
	constexpr UINT8 c_protoTcp = 6;
	constexpr UINT8 c_protoUdp = 17;
	constexpr UINT32 c_ifTypeTunnel = 131;
	constexpr UINT32 c_tunnelTypeTeredo = 14;
	constexpr GUID c_guid1 = {0x11223344, 0x5566, 0x7788, {0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}};
	constexpr GUID c_guid2 = {0xAABBCCDD, 0x1122, 0x3344, {0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}};
	constexpr HRESULT c_fwpErrFilterNotFound = static_cast<HRESULT>(0x80320003L);
	constexpr HRESULT c_fwpErrSublayerNotFound = static_cast<HRESULT>(0x80320007L);

	const FILETIME validTs = MakeEventTestFileTime();
	std::vector<WfpEventRecord> records;

	// 1. IKEEXT_MM_FAILURE
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                   FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET |
		                   FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
		rec.header.ipVersion = FWP_IP_VERSION_V4;
		rec.header.ipProtocol = c_protoUdp;
		rec.header.localAddrBytes = {10, 0, 0, 1};
		rec.header.remoteAddrBytes = {10, 0, 0, 2};
		rec.header.localPort = 500;
		rec.header.remotePort = 500;

		WfpIkeMmFailureDetail mm{};
		mm.failureErrorCode = ERROR_ACCESS_DENIED;
		mm.failurePoint = IPSEC_FAILURE_ME;
		mm.flags = 0x12;
		mm.keyingModuleType = IKEEXT_KEY_MODULE_IKEV2;
		mm.mmState = IKEEXT_MM_SA_STATE_SA_SENT;
		mm.saRole = IKEEXT_SA_ROLE_RESPONDER;
		mm.mmAuthMethod = IKEEXT_CERTIFICATE;
		for (size_t i = 0; i < mm.endCertHash.size(); ++i)
		{
			mm.endCertHash[i] = static_cast<UINT8>(i);
		}
		mm.mmId = 42;
		mm.mmFilterId = 9001;
		mm.localPrincipalNameForAuth = L"local@contoso.com";
		mm.remotePrincipalNameForAuth = L"remote@contoso.com";
		mm.numLocalPrincipalGroupSids = 2;
		mm.localPrincipalGroupSids = {L"S-1-5-11", std::nullopt};
		mm.providerContextKey = c_guid1;
		rec.details = mm;
		records.push_back(std::move(rec));
	}

	// 2. IKEEXT_QM_FAILURE (with IPv6 RFC 5952 compression, scopeId, L2 Tunnel interface, userId without domain)
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                   FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET |
		                   FWPM_NET_EVENT_FLAG_USER_ID_SET;
		rec.header.ipVersion = FWP_IP_VERSION_V6;
		rec.header.addressFamily = FWP_AF_INET6;
		rec.header.ipProtocol = c_protoUdp;
		rec.header.localAddrBytes = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
		rec.header.remoteAddrBytes = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
		rec.header.scopeId = 7;
		rec.header.hasUserId = true;
		rec.header.userIdSid = L"S-1-5-18";
		rec.header.userDomain = L"";
		rec.header.userName = L"SYSTEM";
		InterfaceAnnotation tunnel{};
		tunnel.kind = InterfaceAnnotation::Kind::L2;
		tunnel.isIpv6 = true;
		tunnel.luid = 0x83000002000000ULL;
		tunnel.index = 25;
		tunnel.guid = c_guid2;
		tunnel.ifType = c_ifTypeTunnel;
		tunnel.tunnelType = c_tunnelTypeTeredo;
		tunnel.alias = L"Teredo";
		tunnel.description = L"Microsoft Teredo Tunneling Adapter";
		tunnel.ifTypeName = "TUNNEL";
		tunnel.tunnelTypeName = "TEREDO";
		rec.header.localInterface = tunnel;

		WfpIkeQmFailureDetail qm{};
		qm.failureErrorCode = ERROR_INVALID_PARAMETER;
		qm.failurePoint = IPSEC_FAILURE_PEER;
		qm.keyingModuleType = IKEEXT_KEY_MODULE_AUTHIP;
		qm.qmState = IKEEXT_QM_SA_STATE_INITIAL;
		qm.saRole = IKEEXT_SA_ROLE_INITIATOR;
		qm.saTrafficType = IPSEC_TRAFFIC_TYPE_TUNNEL;
		qm.qmFilterId = 777;
		qm.mmSaLuid = 888;
		qm.mmProviderContextKey = c_guid2;
		rec.details = qm;
		records.push_back(std::move(rec));
	}

	// 3. IKEEXT_EM_FAILURE (with L3 interface + S-1-0-0 null PackageSid)
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET |
		                   FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET;
		rec.header.ipVersion = FWP_IP_VERSION_V4;
		rec.header.localAddrBytes = {192, 0, 2, 33};
		rec.header.hasPackageSid = true;
		rec.header.packageSid = L"S-1-0-0";
		InterfaceAnnotation l3{};
		l3.kind = InterfaceAnnotation::Kind::L3;
		l3.isIpv6 = false;
		l3.luid = 0x100ULL;
		l3.index = 5;
		rec.header.localInterface = l3;

		WfpIkeEmFailureDetail em{};
		em.failureErrorCode = ERROR_LOGON_FAILURE;
		em.failurePoint = IPSEC_FAILURE_ME;
		em.flags = 0x10;
		em.emState = IKEEXT_EM_SA_STATE_SENT_ATTS;
		em.saRole = IKEEXT_SA_ROLE_INITIATOR;
		em.emAuthMethod = IKEEXT_KERBEROS;
		em.endCertHash[0] = 0xAB;
		em.endCertHash[IKEEXT_CERT_HASH_LEN - 1] = 0xCD;
		em.mmId = 100;
		em.qmFilterId = 200;
		em.localPrincipalNameForAuth = L"user@contoso.com";
		em.saTrafficType = IPSEC_TRAFFIC_TYPE_TRANSPORT;
		rec.details = em;
		records.push_back(std::move(rec));
	}

	// 4. CLASSIFY_DROP (full resolved header + classifyDropContext)
	records.push_back(MakeSampleWfpClassifyDropRecord(/*withDiagnostics=*/false));

	// 4b. CLASSIFY_DROP with filter lookup failure + user lookup failure + callback error
	{
		auto rec = MakeSampleWfpClassifyDropRecord(/*withDiagnostics=*/true);
		rec.classifyDropContext.filterName = std::nullopt;
		rec.classifyDropContext.filterDescription = std::nullopt;
		rec.classifyDropContext.invokesCallout = false;
		rec.classifyDropContext.calloutKey = std::nullopt;
		rec.classifyDropContext.calloutText = std::nullopt;
		rec.classifyDropContext.layerKey = std::nullopt;
		rec.classifyDropContext.layerName = std::nullopt;
		rec.classifyDropContext.sublayerKey = std::nullopt;
		rec.classifyDropContext.sublayerText = std::nullopt;
		rec.classifyDropContext.filterLookupError = c_fwpErrFilterNotFound;
		rec.classifyDropContext.filterLookupErrorMessage = "filter 54321 not found";
		rec.captureErrorMessage = "synthetic callback error";
		records.push_back(std::move(rec));
	}

	// 4c. CLASSIFY_DROP with sublayer lookup failure + invalid timestamp
	{
		auto rec = MakeSampleWfpClassifyDropRecord(/*withDiagnostics=*/false);
		rec.header.timeStamp = FILETIME{}; // triggers event_timestamp_invalid
		rec.classifyDropContext.sublayerText = std::nullopt;
		rec.classifyDropContext.sublayerLookupError = c_fwpErrSublayerNotFound;
		rec.classifyDropContext.sublayerLookupErrorMessage = "sublayer not found";
		records.push_back(std::move(rec));
	}

	// 5. IPSEC_KERNEL_DROP
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP;
		rec.header.timeStamp = validTs;
		WfpIpSecKernelDropDetail kdrop{};
		kdrop.failureStatus = static_cast<LONG>(0xC0000225L);
		kdrop.direction = FWP_DIRECTION_INBOUND;
		kdrop.spi = 0x12345678U;
		kdrop.filterId = 1111;
		kdrop.layerId = 22;
		rec.details = kdrop;
		records.push_back(std::move(rec));
	}

	// 6a. IPSEC_DOSP_DROP (IPv4 — 05-Q7 host byte order 0xC0000201U -> "192.0.2.1", 0x0A000005U -> "10.0.0.5")
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP;
		rec.header.timeStamp = validTs;
		WfpIpSecDosDropDetail dos{};
		dos.ipVersion = FWP_IP_VERSION_V4;
		dos.publicHostV4Addr = 0xC0000201U;
		dos.internalHostV4Addr = 0x0A000005U;
		dos.failureStatus = static_cast<LONG>(0xC0000022L);
		dos.direction = FWP_DIRECTION_INBOUND;
		rec.details = dos;
		records.push_back(std::move(rec));
	}

	// 6b. IPSEC_DOSP_DROP (IPv6) + 6c (unknown/none)
	{
		WfpEventRecord recV6{};
		recV6.type = FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP;
		recV6.header.timeStamp = validTs;
		WfpIpSecDosDropDetail dosV6{};
		dosV6.ipVersion = FWP_IP_VERSION_V6;
		dosV6.publicHostV6Addr = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
		dosV6.internalHostV6Addr = {0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05};
		dosV6.failureStatus = static_cast<LONG>(0xC0000022L);
		dosV6.direction = FWP_DIRECTION_OUTBOUND;
		recV6.details = dosV6;
		records.push_back(std::move(recV6));

		WfpEventRecord recNone{};
		recNone.type = FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP;
		recNone.header.timeStamp = validTs;
		WfpIpSecDosDropDetail dosNone{};
		dosNone.ipVersion = FWP_IP_VERSION_NONE;
		dosNone.failureStatus = static_cast<LONG>(0xC0000001L);
		dosNone.direction = FWP_DIRECTION_MAX;
		recNone.details = dosNone;
		records.push_back(std::move(recNone));
	}

	// 7. CLASSIFY_ALLOW (ICMPv4 with unset port flags -> unconfirmedFields populated)
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET;
		rec.header.ipVersion = FWP_IP_VERSION_V4;
		rec.header.ipProtocol = c_protoIcmp;
		rec.header.localPort = 3;
		rec.header.remotePort = 1;

		WfpClassifyAllowDetail allow{};
		allow.filterId = 65432;
		allow.layerId = 48;
		allow.reauthReason = 0;
		allow.originalProfile = 1;
		allow.currentProfile = 2;
		allow.msFwpDirection = 0x00003901U; // FWP_DIRECTION_OUT
		allow.isLoopback = false;
		rec.details = allow;
		records.push_back(std::move(rec));
	}

	// 8. CAPABILITY_DROP
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_CAPABILITY_DROP;
		rec.header.timeStamp = validTs;
		WfpCapabilityDropDetail capDrop{};
		capDrop.networkCapabilityId = FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT;
		capDrop.filterId = 70001;
		capDrop.isLoopback = false;
		rec.details = capDrop;
		records.push_back(std::move(rec));
	}

	// 9. CAPABILITY_ALLOW
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW;
		rec.header.timeStamp = validTs;
		WfpCapabilityAllowDetail capAllow{};
		capAllow.networkCapabilityId = FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT_SERVER;
		capAllow.filterId = 70002;
		capAllow.isLoopback = true;
		rec.details = capAllow;
		records.push_back(std::move(rec));
	}

	// 10. CLASSIFY_DROP_MAC (with FWP_IP_VERSION_NONE + FWP_AF_ETHER addressFamily)
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
		rec.header.ipVersion = FWP_IP_VERSION_NONE;
		rec.header.addressFamily = FWP_AF_ETHER;

		WfpClassifyDropMacDetail mac{};
		mac.localMacAddr = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01};
		mac.remoteMacAddr = {0x11, 0x22, 0x33, 0x44, 0x55, 0x02};
		mac.mediaType = 0;
		mac.ifType = 6;
		mac.etherType = 0x0800;
		mac.ndisPortNumber = 1;
		mac.reserved = 0;
		mac.vlanTag = 100;
		mac.ifLuid = 0x6000001000000ULL;
		mac.filterId = 80001;
		mac.layerId = 60;
		mac.reauthReason = 0;
		mac.originalProfile = 2;
		mac.currentProfile = 2;
		mac.msFwpDirection = 0x00003900U;
		mac.isLoopback = false;
		rec.details = mac;
		records.push_back(std::move(rec));
	}

	// 11. LPM_PACKET_ARRIVAL (with NotLocal interface + userSidConvertFailed)
	{
		WfpEventRecord rec{};
		rec.type = FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL;
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET |
		                   FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | FWPM_NET_EVENT_FLAG_USER_ID_SET;
		rec.header.ipVersion = FWP_IP_VERSION_V4;
		rec.header.ipProtocol = c_protoTcp;
		rec.header.localAddrBytes = {198, 51, 100, 99};
		rec.header.hasUserId = true;
		rec.header.userSidConvertFailed = true;
		rec.header.userSidConvertError = HRESULT_FROM_WIN32(ERROR_INVALID_SID);
		InterfaceAnnotation notLocal{};
		notLocal.kind = InterfaceAnnotation::Kind::NotLocal;
		rec.header.localInterface = notLocal;
		rec.details = WfpLpmPacketArrivalDetail{0xCAFEBABEU};
		records.push_back(std::move(rec));
	}

	// 12. Unknown WFP event type (also exercises ipVersion=unknown and addressFamily=unknown)
	{
		WfpEventRecord rec{};
		rec.type = static_cast<FWPM_NET_EVENT_TYPE>(99);
		rec.header.timeStamp = validTs;
		rec.header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
		rec.header.ipVersion = static_cast<FWP_IP_VERSION>(99);
		rec.header.addressFamily = static_cast<FWP_AF>(99);
		rec.details = WfpUnknownDetail{99, true};
		records.push_back(std::move(rec));
	}

	return records;
}

static void
TestWfpEventJsonAllVariantsAndConformance(const std::filesystem::path& workDir)
{
	using namespace winrt::Windows::Data::Json;
	const std::wstring ctxTime = L"2026-06-15T14:30:00.000Z";
	const auto allVariants = MakeAllWfpEventVariantRecords();

	// 1. Verify Q7 IPSEC_DOSP_DROP IPv4 host-order JSON serialization and classifyDropContext deterministic key order
	{
		const auto dropPretty = SerializeWfpEventJsonString(allVariants[3], 1, ctxTime, /*compact=*/false);
		Check(
		    AppearsInOrder(
		        dropPretty,
		        {L"\"classifyDropContext\": {",
		         L"\"filterId\": \"54321\"",
		         L"\"filterName\": \"Block Test Filter\"",
		         L"\"filterDescription\": \"Blocks test traffic\"",
		         L"\"invokesCallout\": true",
		         L"\"calloutKey\":",
		         L"\"layerName\": \"FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4\"",
		         L"\"sublayerText\": \"Universal Sublayer\"",
		         L"\"contextCollectedAt\": \"2026-06-15T14:30:00.000Z\""}),
		    "WFP classifyDropContext JSON keys are missing or out of deterministic order.");

		// allVariants[7] is IPSEC_DOSP_DROP V4 (0xC0000201U -> 192.0.2.1, 0x0A000005U -> 10.0.0.5)
		const auto dosObj = JsonObject::Parse(SerializeWfpEventJsonString(allVariants[7], 2, ctxTime, true));
		const auto dosDetails = dosObj.GetNamedObject(L"details");
		Check(
		    dosObj.GetNamedString(L"eventType") == L"ipsec_dosp_drop" &&
		        dosDetails.GetNamedString(L"ipVersion") == L"v4" &&
		        dosDetails.GetNamedString(L"publicHostAddress") == L"192.0.2.1" &&
		        dosDetails.GetNamedString(L"internalHostAddress") == L"10.0.0.5",
		    "05-Q7: IPSEC_DOSP_DROP IPv4 JSON must emit host-order addresses 192.0.2.1 and 10.0.0.5.");

		// allVariants[10] is CLASSIFY_ALLOW with unset port flags -> localPort/remotePort stay null (not leaked)
		const auto allowObj = JsonObject::Parse(SerializeWfpEventJsonString(allVariants[10], 3, ctxTime, true));
		const auto allowHeader = allowObj.GetNamedObject(L"header");
		Check(
		    allowHeader.GetNamedString(L"ipProtocol") == L"ICMP" &&
		        allowHeader.GetNamedValue(L"localPort").ValueType() == JsonValueType::Null &&
		        allowHeader.GetNamedValue(L"remotePort").ValueType() == JsonValueType::Null,
		    "Unset port flags must serialize localPort and remotePort as null.");

		// Verify ReauthReasonToName bitmask mapping (including SDK flags 0x1..0x10000 and unknown residual bits)
		// and NL profile ID mapping (1=public, 2=private, 3=domain).
		struct ReauthCase
		{
			UINT32 mask;
			PCWSTR expectedName;
		};
		constexpr std::array<ReauthCase, 10> c_reauthCases = {{
		    {0U, L"none"},
		    {0x1U, L"policy_change"},
		    {0x2U, L"new_arrival_interface"},
		    {0x4U, L"new_nexthop_interface"},
		    {0x8U, L"profile_crossing"},
		    {0x10U, L"classify_completion"},
		    {0x10000U, L"check_offload"},
		    {0x1U | 0x8U, L"policy_change | profile_crossing"},
		    {0x20000U, L"0x00020000"},
		    {0x1U | 0x20000U, L"policy_change | 0x00020000"},
		}};
		for (const auto& rc : c_reauthCases)
		{
			auto rec = MakeSampleWfpClassifyDropRecord(false);
			std::get<WfpClassifyDropDetail>(rec.details).reauthReason = rc.mask;
			const auto obj = JsonObject::Parse(SerializeWfpEventJsonString(rec, 1, ctxTime, true));
			const auto details = obj.GetNamedObject(L"details");
			Check(
			    details.GetNamedNumber(L"reauthReason") == static_cast<double>(rc.mask) &&
			        details.GetNamedString(L"reauthReasonName") == rc.expectedName,
			    "SerializeWfpEventJsonString produced an unexpected reauthReasonName for a WFP reauth bitmask.");
		}
		{
			auto rec = MakeSampleWfpClassifyDropRecord(false);
			auto& dropDetail = std::get<WfpClassifyDropDetail>(rec.details);
			dropDetail.originalProfile = 1;
			dropDetail.currentProfile = 2;
			const auto obj12 = JsonObject::Parse(SerializeWfpEventJsonString(rec, 1, ctxTime, true));
			const auto d12 = obj12.GetNamedObject(L"details");
			Check(
			    d12.GetNamedString(L"originalProfileName") == L"public" &&
			        d12.GetNamedString(L"currentProfileName") == L"private",
			    "NL profile IDs 1 and 2 must serialize as public and private.");

			dropDetail.originalProfile = 2;
			dropDetail.currentProfile = 3;
			const auto obj23 = JsonObject::Parse(SerializeWfpEventJsonString(rec, 2, ctxTime, true));
			const auto d23 = obj23.GetNamedObject(L"details");
			Check(
			    d23.GetNamedString(L"originalProfileName") == L"private" &&
			        d23.GetNamedString(L"currentProfileName") == L"domain",
			    "NL profile IDs 2 and 3 must serialize as private and domain.");
		}
	}

	// 2. Clean completed WFP report conformance capture (single clean event -> status == completed)
	{
		const auto reportPath = workDir / L"wfp-completed.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-wfp"}, ctxTime);
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Writing clean WFP event to spool failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.exitCode = 0;
		summary.eventCount = 1;
		summary.contextCollectedAt = ctxTime;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Assembling clean WFP report failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto run = doc.GetNamedObject(L"run");
		const auto res = doc.GetNamedArray(L"results").GetAt(0).GetObject();
		Check(
		    run.GetNamedString(L"status") == L"completed" && res.GetNamedString(L"command") == L"wfp_events" &&
		        res.GetNamedString(L"status") == L"completed" &&
		        res.GetNamedObject(L"data").GetNamedObject(L"capture").GetNamedNumber(L"eventCount") == 1 &&
		        res.GetNamedObject(L"data").GetNamedArray(L"events").Size() == 1,
		    "Clean WFP report did not assemble as completed.");
		CaptureEventJsonReport(reportPath, L"wfp-events-completed");
	}

	// 3. Partial WFP report conformance capture covering ALL 11+1 detail variants + all WFP diagnostics
	{
		const auto reportPath = workDir / L"wfp-all-variants-partial.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-wfp", L"-verbose"}, ctxTime);
		for (const auto& rec : allVariants)
		{
			Check(SUCCEEDED(session.Writer().WriteWfpEvent(rec, ctxTime)), "Writing WFP variant event failed.");
		}
		EventDiagnostic dropDiag{};
		dropDiag.code = EventDiagnosticCode::EventsDropped;
		dropDiag.count = 3;
		dropDiag.firstDroppedSequenceGap = 15;
		Check(
		    SUCCEEDED(session.Writer().WriteEventDiagnostic(L"wfp_events", dropDiag)),
		    "Writing WFP events_dropped diagnostic failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteEventWriterFailedDiagnostic(
		        HRESULT_FROM_WIN32(ERROR_DISK_FULL),
		        L"write_event_spool",
		        L"Simulated disk full warning")),
		    "Writing capture event_writer_failed diagnostic failed.");

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::CtrlBreak;
		summary.exitCode = 0;
		summary.eventCount = allVariants.size();
		summary.droppedCount = 3;
		summary.diagnosticCount = 2;
		summary.contextCollectedAt = ctxTime;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Assembling all-variants WFP report failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto res = doc.GetNamedArray(L"results").GetAt(0).GetObject();
		Check(
		    doc.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        res.GetNamedString(L"status") == L"partial" &&
		        res.GetNamedObject(L"data").GetNamedArray(L"events").Size() == allVariants.size() &&
		        res.GetNamedArray(L"diagnostics").Size() == 1 && doc.GetNamedArray(L"diagnostics").Size() == 1,
		    "All-variants WFP report did not assemble expected partial status, events, and diagnostics.");
		CaptureEventJsonReport(reportPath, L"wfp-events-all-variants-partial");
	}

	// 4. JSONL stream conformance capture for WFP events (completed)
	{
		const auto jsonlPath = workDir / L"wfp-completed.jsonl";
		EventJsonLinesWriter writer;
		writer.Open(jsonlPath.c_str());
		Check(
		    SUCCEEDED(writer.WriteCaptureStarted(
		        L"{11111111-2222-3333-4444-555555555555}",
		        {JsonCommand::WfpEvents},
		        false,
		        ctxTime)),
		    "WFP JSONL WriteCaptureStarted failed.");
		Check(
		    SUCCEEDED(writer.WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "WFP JSONL WriteWfpEvent failed.");
		Check(!writer.HadStatusLoweringDiagnostic(), "Clean WFP event must not set HadStatusLoweringDiagnostic.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.exitCode = 0;
		summary.eventCount =
		    writer.EventsWritten(JsonCommand::WfpEvents) + writer.EventsWritten(JsonCommand::TcpipEvents);
		summary.diagnosticCount = writer.DiagnosticsWritten();
		Check(SUCCEEDED(writer.WriteCaptureFinished(summary)), "WFP JSONL WriteCaptureFinished failed.");
		writer.Close();
		CaptureEventJsonlStream(jsonlPath, L"wfp-events-completed");
	}
}

static TcpipEventRecord
MakeTcpipTransportDropRecord(bool withOptionalNotSet, bool withFailures)
{
	constexpr GUID c_tcpipProvider = {0x2F07E2EE, 0x15DB, 0x40F1, {0x90, 0xEF, 0x9D, 0x7B, 0xA2, 0x82, 0x18, 0x8A}};
	TcpipEventRecord rec{};
	rec.providerGuid = c_tcpipProvider;
	rec.eventId = 1214;
	rec.eventVersion = 1;
	rec.clockType = c_etwClockTypeQpc;
	rec.utcTimeStamp = MakeEventTestFileTime();
	rec.processId = 1234;
	rec.threadId = 5678;
	rec.kind = TcpipEventRecord::Kind::TransportDrop;

	rec.protocol = {TcpipEventField::State::Present, L"6", S_OK};
	rec.protocolValue = 6;
	rec.addressFamily = {TcpipEventField::State::Present, L"2", S_OK};
	rec.addressFamilyValue = uint16_t{2};
	rec.direction = {TcpipEventField::State::Present, L"Inbound", S_OK};
	rec.localSockAddr = {TcpipEventField::State::Present, L"192.0.2.10:443", S_OK};
	if (withOptionalNotSet)
	{
		rec.remoteSockAddr = {TcpipEventField::State::NotSet, L"", S_OK};
	}
	else
	{
		rec.remoteSockAddr = {TcpipEventField::State::Present, L"198.51.100.20:54321", S_OK};
	}
	rec.reason = {TcpipEventField::State::Present, L"4", S_OK};
	rec.reasonValue = 4;

	if (withFailures)
	{
		rec.protocol = {TcpipEventField::State::ReadFailed, L"", HRESULT_FROM_WIN32(ERROR_NOT_FOUND)};
		rec.protocolValue = std::nullopt;
		rec.localSockAddr = {TcpipEventField::State::ParseFailed, L"not-a-valid-addr", E_INVALIDARG};
		rec.reason = {TcpipEventField::State::ParseFailed, L"bad-int", E_INVALIDARG};
		rec.reasonValue = std::nullopt;
		rec.failedPropertyName = L"LocalSockAddr";
		rec.parseFailedValue = L"not-a-valid-addr";
	}
	return rec;
}

static void
TestTcpipEventJsonAllKindsAndConformance(const std::filesystem::path& workDir)
{
	using namespace winrt::Windows::Data::Json;
	constexpr GUID c_tcpipProvider = {0x2F07E2EE, 0x15DB, 0x40F1, {0x90, 0xEF, 0x9D, 0x7B, 0xA2, 0x82, 0x18, 0x8A}};
	const FILETIME validTs = MakeEventTestFileTime();

	// 1. Verify shared discard-reason parity between EventRecords.h helpers and JSON serialization
	{
		for (const int code : {0, 1, 4, 7, 15})
		{
			auto rec = MakeTcpipTransportDropRecord(false, false);
			rec.reason.rawValue = std::to_wstring(code);
			rec.reasonValue = code;
			const auto obj = JsonObject::Parse(SerializeTcpipEventJsonString(rec, 1, true));
			const PCSTR expected = TcpipTransportDiscardReasonName(code);
			Check(
			    expected != nullptr && obj.GetNamedObject(L"fields").GetNamedObject(L"reason").GetNamedString(
			                               L"name") == winrt::to_hstring(expected),
			    "Transport discard reason JSON name does not match canonical EventRecords.h table.");
		}
		for (const int code : {1, 7, 9, 10, 12, 15, 127, 128, 131, 255, 256, 262, 285, 294})
		{
			TcpipEventRecord rec{};
			rec.providerGuid = c_tcpipProvider;
			rec.eventId = 1215;
			rec.utcTimeStamp = validTs;
			rec.kind = TcpipEventRecord::Kind::NetworkDrop;
			rec.protocol = {TcpipEventField::State::Present, L"1", S_OK};
			rec.protocolValue = 1;
			rec.addressFamily = {TcpipEventField::State::Present, L"2", S_OK};
			rec.addressFamilyValue = uint16_t{2};
			rec.direction = {TcpipEventField::State::Present, L"1", S_OK};
			rec.sourceAddress = {TcpipEventField::State::Present, L"198.51.100.1", S_OK};
			rec.destinationAddress = {TcpipEventField::State::Present, L"192.0.2.10", S_OK};
			rec.ifIndex = {TcpipEventField::State::Present, L"12", S_OK};
			rec.reason = {TcpipEventField::State::Present, std::to_wstring(code), S_OK};
			rec.reasonValue = code;
			const auto obj = JsonObject::Parse(SerializeTcpipEventJsonString(rec, 1, true));
			const PCSTR expected = TcpipNetworkDiscardReasonName(code);
			Check(
			    expected != nullptr && obj.GetNamedObject(L"fields").GetNamedObject(L"reason").GetNamedString(
			                               L"name") == winrt::to_hstring(expected),
			    "Network discard reason JSON name does not match canonical EventRecords.h table.");
		}
		for (const int code : {1, 2, 4, 6, 7, 11, 16, 17})
		{
			TcpipEventRecord rec{};
			rec.providerGuid = c_tcpipProvider;
			rec.eventId = 1478;
			rec.utcTimeStamp = validTs;
			rec.kind = TcpipEventRecord::Kind::FramingDrop;
			rec.addressFamily = {TcpipEventField::State::Present, L"2", S_OK};
			rec.addressFamilyValue = uint16_t{2};
			rec.direction = {TcpipEventField::State::Present, L"1", S_OK};
			rec.interfaceName = {TcpipEventField::State::Present, L"Ethernet0", S_OK};
			rec.reason = {TcpipEventField::State::Present, std::to_wstring(code), S_OK};
			rec.reasonValue = code;
			const auto obj = JsonObject::Parse(SerializeTcpipEventJsonString(rec, 1, true));
			const PCSTR expected = TcpipFramingDiscardReasonName(code);
			Check(
			    expected != nullptr && obj.GetNamedObject(L"fields").GetNamedObject(L"reason").GetNamedString(
			                               L"name") == winrt::to_hstring(expected),
			    "Framing discard reason JSON name does not match canonical EventRecords.h table.");
		}
	}

	// 2. Clean completed TCP/IP report with info-only etw_property_not_set -> must remain completed (not lowered to partial!)
	{
		const auto reportPath = workDir / L"tcpip-completed-info-not-set.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-tcpip"});
		Check(
		    SUCCEEDED(
		        session.Writer().WriteTcpipEvent(MakeTcpipTransportDropRecord(/*withOptionalNotSet=*/true, false))),
		    "Writing clean TCP/IP transport drop with optional NotSet failed.");
		Check(
		    !session.Writer().HadStatusLoweringDiagnostic(),
		    "Info-severity etw_property_not_set must NOT set HadStatusLoweringDiagnostic.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.exitCode = 0;
		summary.eventCount = 1;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Assembling clean TCP/IP report failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto res = doc.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto firstEvent = res.GetNamedObject(L"data").GetNamedArray(L"events").GetAt(0).GetObject();
		Check(
		    doc.GetNamedObject(L"run").GetNamedString(L"status") == L"completed" &&
		        res.GetNamedString(L"status") == L"completed" && firstEvent.GetNamedArray(L"diagnostics").Size() == 1 &&
		        firstEvent.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"code") ==
		            L"etw_property_not_set" &&
		        firstEvent.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"severity") == L"info",
		    "Info-only etw_property_not_set must keep TCP/IP result and run status completed.");
		CaptureEventJsonReport(reportPath, L"tcpip-events-completed-info-not-set");
	}

	// 3. Partial TCP/IP report covering all 4 kinds (TransportDrop, NetworkDrop, FramingDrop, SecurityEvent, Unknown),
	//    ReadFailed/ParseFailed/NotSet, invalid timestamp, all clock types, and etw_events_lost
	{
		const auto reportPath = workDir / L"tcpip-all-kinds-partial.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-tcpip", L"-verbose"});

		// TransportDrop happy + failures
		Check(
		    SUCCEEDED(session.Writer().WriteTcpipEvent(MakeTcpipTransportDropRecord(false, false))),
		    "Writing TCP/IP TransportDrop happy failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteTcpipEvent(MakeTcpipTransportDropRecord(false, true))),
		    "Writing TCP/IP TransportDrop failures failed.");
		Check(
		    session.Writer().HadStatusLoweringDiagnostic(),
		    "ReadFailed/ParseFailed diagnostics must set HadStatusLoweringDiagnostic.");

		// NetworkDrop IPv4 + IPv6 (with NotSet IfIndex) + Non-IP
		{
			TcpipEventRecord net4{};
			net4.providerGuid = c_tcpipProvider;
			net4.eventId = 1215;
			net4.clockType = c_etwClockTypeSystemTime;
			net4.utcTimeStamp = validTs;
			net4.kind = TcpipEventRecord::Kind::NetworkDrop;
			net4.protocol = {TcpipEventField::State::Present, L"1", S_OK};
			net4.protocolValue = 1;
			net4.addressFamily = {TcpipEventField::State::Present, L"2", S_OK};
			net4.addressFamilyValue = uint16_t{2};
			net4.direction = {TcpipEventField::State::Present, L"1", S_OK};
			net4.sourceAddress = {TcpipEventField::State::Present, L"198.51.100.1", S_OK};
			net4.destinationAddress = {TcpipEventField::State::Present, L"192.0.2.10", S_OK};
			net4.reason = {TcpipEventField::State::Present, L"9", S_OK};
			net4.reasonValue = 9;
			net4.ifIndex = {TcpipEventField::State::Present, L"12", S_OK};
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(net4)), "Writing TCP/IP NetworkDrop IPv4 failed.");

			TcpipEventRecord net6 = net4;
			net6.clockType = 3; // cpu_cycle
			net6.protocol = {TcpipEventField::State::Present, L"58", S_OK};
			net6.protocolValue = 58;
			net6.addressFamily = {TcpipEventField::State::Present, L"23", S_OK};
			net6.addressFamilyValue = uint16_t{23};
			net6.direction = {TcpipEventField::State::Present, L"0", S_OK};
			net6.sourceAddress = {TcpipEventField::State::Present, L"2001:db8::10", S_OK};
			net6.destinationAddress = {TcpipEventField::State::Present, L"2001:db8::20", S_OK};
			net6.reason = {TcpipEventField::State::Present, L"7", S_OK};
			net6.reasonValue = 7;
			net6.ifIndex = {TcpipEventField::State::NotSet, L"", S_OK};
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(net6)), "Writing TCP/IP NetworkDrop IPv6 failed.");

			TcpipEventRecord nonIp = net4;
			nonIp.clockType = 99; // unknown
			nonIp.addressFamily = {TcpipEventField::State::Present, L"99", S_OK};
			nonIp.addressFamilyValue = uint16_t{99};
			nonIp.isNonIpPacket = true;
			nonIp.sourceAddress = {TcpipEventField::State::NotSet, L"", S_OK};
			nonIp.destinationAddress = {TcpipEventField::State::NotSet, L"", S_OK};
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(nonIp)), "Writing TCP/IP NetworkDrop non-IP failed.");
		}

		// FramingDrop IPv4 Present + IPv6 NotSet Interface + ReadFailed
		{
			TcpipEventRecord fram{};
			fram.providerGuid = c_tcpipProvider;
			fram.eventId = 1478;
			fram.utcTimeStamp = validTs;
			fram.kind = TcpipEventRecord::Kind::FramingDrop;
			fram.addressFamily = {TcpipEventField::State::Present, L"2", S_OK};
			fram.addressFamilyValue = uint16_t{2};
			fram.direction = {TcpipEventField::State::Present, L"1", S_OK};
			fram.interfaceName = {TcpipEventField::State::Present, L"Ethernet0", S_OK};
			fram.reason = {TcpipEventField::State::Present, L"4", S_OK};
			fram.reasonValue = 4;
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(fram)), "Writing TCP/IP FramingDrop happy failed.");

			TcpipEventRecord framNotSet = fram;
			framNotSet.addressFamily = {TcpipEventField::State::Present, L"23", S_OK};
			framNotSet.addressFamilyValue = uint16_t{23};
			framNotSet.interfaceName = {TcpipEventField::State::NotSet, L"", S_OK};
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(framNotSet)), "Writing TCP/IP FramingDrop NotSet failed.");
		}

		// SecurityEvent with Present + ReadFailed + ParseFailed + NotSet counters
		{
			TcpipEventRecord sec{};
			sec.providerGuid = c_tcpipProvider;
			sec.eventId = 1025;
			sec.utcTimeStamp = validTs;
			sec.kind = TcpipEventRecord::Kind::SecurityEvent;
			sec.synAttacksDetected = {TcpipEventField::State::Present, L"10", S_OK};
			sec.reassemblyLimitViolations = {TcpipEventField::State::Present, L"20", S_OK};
			sec.connectionRateLimitBacklog = {
			    TcpipEventField::State::ReadFailed,
			    L"",
			    HRESULT_FROM_WIN32(ERROR_NOT_FOUND)};
			sec.connectionRateLimitViolations = {TcpipEventField::State::ParseFailed, L"bad", E_INVALIDARG};
			sec.landAttackSegmentsDropped = {TcpipEventField::State::NotSet, L"", S_OK};
			sec.connectionRateLimitDepth = {TcpipEventField::State::Present, L"60", S_OK};
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(sec)), "Writing TCP/IP SecurityEvent failed.");
		}

		// Unknown TCP/IP event kind + invalid timestamp
		{
			TcpipEventRecord unk{};
			unk.providerGuid = c_tcpipProvider;
			unk.eventId = 9999;
			unk.utcTimeStamp = FILETIME{}; // triggers event_timestamp_invalid
			unk.kind = TcpipEventRecord::Kind::Unknown;
			Check(SUCCEEDED(session.Writer().WriteTcpipEvent(unk)), "Writing TCP/IP Unknown event failed.");
		}

		EventDiagnostic lostDiag{};
		lostDiag.code = EventDiagnosticCode::EtwEventsLost;
		lostDiag.count = 17;
		lostDiag.message = L"ETW session 'FwDiagnose-TCPIP' lost 17 event(s)";
		Check(
		    SUCCEEDED(session.Writer().WriteEventDiagnostic(L"tcpip_events", lostDiag)),
		    "Writing etw_events_lost diagnostic failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteCaptureCallbackFailedDiagnostic(
		        L"tcpip_events",
		        E_UNEXPECTED,
		        L"capture_tcpip_event",
		        L"Simulated TCP/IP ETW callback error.")),
		    "Writing capture_tcpip_event diagnostic failed.");

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::None; // maps to api_stop
		summary.exitCode = 0;
		summary.eventCount = session.Writer().EventsWritten(JsonCommand::WfpEvents) +
		                     session.Writer().EventsWritten(JsonCommand::TcpipEvents);
		summary.etwLostCount = 17;
		summary.diagnosticCount = session.Writer().DiagnosticsWritten();
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Assembling all-kinds TCP/IP report failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto res = doc.GetNamedArray(L"results").GetAt(0).GetObject();
		const auto cap = res.GetNamedObject(L"data").GetNamedObject(L"capture");
		Check(
		    doc.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        res.GetNamedString(L"status") == L"partial" && cap.GetNamedString(L"stopReason") == L"api_stop" &&
		        cap.GetNamedNumber(L"eventCount") == 9 && cap.GetNamedNumber(L"etwLostCount") == 17 &&
		        res.GetNamedArray(L"diagnostics").Size() == 2,
		    "All-kinds TCP/IP report did not assemble expected partial status, api_stop, or etwLostCount.");
		CaptureEventJsonReport(reportPath, L"tcpip-events-all-kinds-partial");
	}
}

static void
TestDualSourceEventCaptureReportAndJsonl(const std::filesystem::path& workDir)
{
	using namespace winrt::Windows::Data::Json;
	const std::wstring ctxTime = L"2026-06-15T14:30:00.000Z";

	// 1. Dual-source -json report with repeated CLI flags deduplicated in first-seen order (both completed)
	{
		const auto reportPath = workDir / L"dual-source-completed.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-wfp", L"-tcpip", L"-wfp", L"-verbose"}, ctxTime);
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Dual-source WFP write failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteTcpipEvent(MakeTcpipTransportDropRecord(false, false))),
		    "Dual-source TCP/IP write failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Dual-source 2nd WFP write failed.");

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.exitCode = 0;
		summary.eventCount = 3;
		summary.contextCollectedAt = ctxTime;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Dual-source assembly failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto run = doc.GetNamedObject(L"run");
		const auto req = run.GetNamedArray(L"requestedCommands");
		const auto results = doc.GetNamedArray(L"results");
		Check(
		    run.GetNamedString(L"status") == L"completed" && req.Size() == 2 && req.GetStringAt(0) == L"wfp_events" &&
		        req.GetStringAt(1) == L"tcpip_events" && results.Size() == 2 &&
		        results.GetAt(0).GetObject().GetNamedString(L"command") == L"wfp_events" &&
		        results.GetAt(0)
		                .GetObject()
		                .GetNamedObject(L"data")
		                .GetNamedObject(L"capture")
		                .GetNamedNumber(L"eventCount") == 2 &&
		        results.GetAt(1).GetObject().GetNamedString(L"command") == L"tcpip_events" &&
		        results.GetAt(1)
		                .GetObject()
		                .GetNamedObject(L"data")
		                .GetNamedObject(L"capture")
		                .GetNamedNumber(L"eventCount") == 1,
		    "Dual-source report did not deduplicate requestedCommands or split per-source events accurately.");
		CaptureEventJsonReport(reportPath, L"dual-source-events-completed");
	}

	// 2. Dual-source -json report where WFP fails startup (admin denied) while TCP/IP succeeds -> run.status == partial
	{
		const auto reportPath = workDir / L"dual-source-partial-startup.json";
		EventJsonSpoolSession session;
		session.Open(reportPath.c_str(), {L"-wfp", L"-tcpip"}, ctxTime);
		Check(
		    SUCCEEDED(session.RecordSourceStartupFailure(
		        JsonCommand::WfpEvents,
		        /*isAdminAccessDenied=*/true,
		        E_ACCESSDENIED,
		        c_wfpAdminAccessOperation,
		        L"Administrator privileges are required for WFP event subscription.")),
		    "Dual-source RecordSourceStartupFailure failed.");
		Check(
		    SUCCEEDED(session.Writer().WriteTcpipEvent(MakeTcpipTransportDropRecord(false, false))),
		    "Dual-source partial-startup TCP/IP event failed.");

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::Logoff;
		summary.exitCode = static_cast<int>(E_ACCESSDENIED);
		summary.eventCount = 1;
		summary.etwLostCount = 2;
		summary.diagnosticCount = 1;
		summary.contextCollectedAt = ctxTime;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Dual-source partial-startup assembly failed.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(reportPath)));
		const auto results = doc.GetNamedArray(L"results");
		const auto wfpRes = results.GetAt(0).GetObject();
		const auto tcpRes = results.GetAt(1).GetObject();
		Check(
		    doc.GetNamedObject(L"run").GetNamedString(L"status") == L"partial" &&
		        wfpRes.GetNamedString(L"status") == L"failed" &&
		        wfpRes.GetNamedObject(L"data").GetNamedObject(L"capture").GetNamedNumber(L"etwLostCount") == 0 &&
		        tcpRes.GetNamedString(L"status") == L"partial" &&
		        tcpRes.GetNamedObject(L"data").GetNamedObject(L"capture").GetNamedNumber(L"etwLostCount") == 2 &&
		        tcpRes.GetNamedObject(L"data").GetNamedObject(L"capture").GetNamedString(L"stopReason") == L"logoff",
		    "Dual-source partial-startup statuses or per-command etwLostCount are wrong.");
		CaptureEventJsonReport(reportPath, L"dual-source-events-partial-startup");
	}

	// 3. Dual-source -jsonl stream conformance capture (interleaved WFP + TCP/IP + diagnostics, strictly monotonic seq)
	{
		const auto jsonlPath = workDir / L"dual-source-partial.jsonl";
		EventJsonLinesWriter writer;
		writer.Open(jsonlPath.c_str());
		Check(
		    SUCCEEDED(writer.WriteCaptureStarted(
		        L"{22222222-3333-4444-5555-666666666666}",
		        {JsonCommand::WfpEvents, JsonCommand::TcpipEvents},
		        true,
		        ctxTime)),
		    "Dual JSONL start failed.");
		Check(
		    SUCCEEDED(writer.WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Dual JSONL WFP event failed.");
		Check(
		    SUCCEEDED(writer.WriteTcpipEvent(MakeTcpipTransportDropRecord(true, false))),
		    "Dual JSONL TCP/IP event failed.");
		EventDiagnostic etwLost{};
		etwLost.code = EventDiagnosticCode::EtwEventsLost;
		etwLost.count = 4;
		Check(SUCCEEDED(writer.WriteEventDiagnostic(L"tcpip_events", etwLost)), "Dual JSONL diagnostic failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::Shutdown;
		summary.exitCode = 0;
		summary.eventCount =
		    writer.EventsWritten(JsonCommand::WfpEvents) + writer.EventsWritten(JsonCommand::TcpipEvents);
		summary.etwLostCount = 4;
		summary.diagnosticCount = writer.DiagnosticsWritten();
		Check(SUCCEEDED(writer.WriteCaptureFinished(summary)), "Dual JSONL finish failed.");
		writer.Close();

		const auto lines = ParseJsonlFile(jsonlPath);
		Check(lines.size() == 5, "Dual JSONL line count mismatch.");
		for (size_t i = 0; i < lines.size(); ++i)
		{
			Check(
			    lines[i].GetNamedNumber(L"sequence") == static_cast<double>(i + 1) &&
			        !lines[i].GetNamedString(L"timestamp").empty(),
			    "Dual JSONL sequence or UTC timestamp check failed.");
		}
		CaptureEventJsonlStream(jsonlPath, L"dual-source-events-partial");
	}

	// 4. JSONL failed startup (admin denied) + urgent-close partial (console_close + abandonedOnCloseCount)
	{
		const auto failedPath = workDir / L"wfp-failed-startup.jsonl";
		EventJsonLinesWriter writer;
		writer.Open(failedPath.c_str());
		Check(
		    SUCCEEDED(writer.WriteCaptureStarted(
		        L"{33333333-4444-5555-6666-777777777777}",
		        {JsonCommand::WfpEvents},
		        false,
		        L"")),
		    "Failed JSONL start failed.");
		Check(
		    SUCCEEDED(writer.WriteAdminAccessDeniedDiagnostic(
		        L"wfp_events",
		        E_ACCESSDENIED,
		        c_wfpAdminAccessOperation,
		        L"Administrator privileges are required.")),
		    "Failed JSONL admin-denied diagnostic failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Failed;
		summary.stopReason = EventStopReason::Error;
		summary.exitCode = static_cast<int>(E_ACCESSDENIED);
		summary.eventCount = 0;
		summary.diagnosticCount = writer.DiagnosticsWritten();
		Check(SUCCEEDED(writer.WriteCaptureFinished(summary)), "Failed JSONL finish failed.");
		writer.Close();
		CaptureEventJsonlStream(failedPath, L"wfp-events-failed-startup");
	}
	{
		const auto urgentPath = workDir / L"tcpip-urgent-close.jsonl";
		EventJsonLinesWriter writer;
		writer.Open(urgentPath.c_str());
		Check(
		    SUCCEEDED(writer.WriteCaptureStarted(
		        L"{44444444-5555-6666-7777-888888888888}",
		        {JsonCommand::TcpipEvents},
		        false,
		        L"")),
		    "Urgent-close JSONL start failed.");
		Check(
		    SUCCEEDED(writer.WriteTcpipEvent(MakeTcpipTransportDropRecord(false, false))),
		    "Urgent-close JSONL TCP/IP event failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::CtrlClose;
		summary.exitCode = 0;
		summary.eventCount = 1;
		summary.abandonedOnCloseCount = 5;
		Check(SUCCEEDED(writer.WriteCaptureFinished(summary)), "Urgent-close JSONL finish failed.");
		writer.Close();

		const auto lines = ParseJsonlFile(urgentPath);
		const auto& finish = lines.back();
		Check(
		    finish.GetNamedString(L"status") == L"partial" &&
		        finish.GetNamedString(L"stopReason") == L"console_close" &&
		        finish.GetNamedNumber(L"abandonedOnCloseCount") == 5,
		    "Urgent-close JSONL must emit status=partial, stopReason=console_close, and abandonedOnCloseCount=5.");
		CaptureEventJsonlStream(urgentPath, L"tcpip-events-urgent-close-partial");
	}
}

static void
TestEventJsonSpoolAndAssembleContract(const std::filesystem::path& workDir)
{
	using namespace winrt::Windows::Data::Json;
	const std::wstring ctxTime = L"2026-06-15T14:30:00.000Z";

	// 1. 0-event, 1-event, and 1000-event streaming assembly (verifies clean JSON, spool deleted, zero .tmp files)
	for (const size_t eventCount : {size_t{0}, size_t{1}, size_t{1000}})
	{
		const auto subDir = workDir / std::format(L"stream-{}", eventCount);
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"events.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");

		EventJsonSpoolSession session;
		session.Open(targetPath.c_str(), {L"-wfp"}, ctxTime);
		Check(std::filesystem::exists(spoolPath), "Spool file must exist after Open.");
		Check(!std::filesystem::exists(targetPath), "Target file must not exist until atomic rename.");

		WfpEventRecord lpm{};
		lpm.type = FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL;
		lpm.header.timeStamp = MakeEventTestFileTime();
		for (size_t i = 0; i < eventCount; ++i)
		{
			lpm.details = WfpLpmPacketArrivalDetail{static_cast<UINT32>(i + 1)};
			Check(SUCCEEDED(session.Writer().WriteWfpEvent(lpm, ctxTime)), "Streaming spool event write failed.");
		}

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = eventCount == 0 ? EventStopReason::Shutdown : EventStopReason::CtrlC;
		summary.exitCode = 0;
		summary.eventCount = eventCount;
		summary.contextCollectedAt = ctxTime;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Streaming spool AssembleFinalReport failed.");

		Check(std::filesystem::exists(targetPath), "Assembled target report missing.");
		Check(!std::filesystem::exists(spoolPath), "Spool file must be deleted after successful assembly.");
		size_t entryCount = 0;
		for (const auto& entry : std::filesystem::directory_iterator(subDir))
		{
			++entryCount;
			Check(entry.path() == targetPath, "Unexpected leftover .tmp or spool file after assembly.");
		}
		Check(entryCount == 1, "Expected exactly one file (target) in assembly directory.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(targetPath)));
		const auto events =
		    doc.GetNamedArray(L"results").GetAt(0).GetObject().GetNamedObject(L"data").GetNamedArray(L"events");
		Check(events.Size() == eventCount, "Assembled event array count mismatch.");
		if (eventCount == 0)
		{
			CaptureEventJsonReport(targetPath, L"wfp-events-zero-events-completed");
		}
		else if (eventCount == 1000)
		{
			Check(
			    events.GetAt(0).GetObject().GetNamedObject(L"details").GetNamedNumber(L"spi") == 1 &&
			        events.GetAt(999).GetObject().GetNamedObject(L"details").GetNamedNumber(L"spi") == 1000,
			    "1000-event streaming assembly did not preserve event order or endpoints.");
		}
	}

	// 2. Spool collision refusal: existing <target>.spool.jsonl is never overwritten, target is untouched
	{
		const auto subDir = workDir / L"collision";
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"out.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
		const std::string targetSentinel = "{\"sentinel\":\"target\"}\n";
		const std::string spoolSentinel = "{\"sentinel\":\"spool\"}\n";
		WriteFileBytes(targetPath, targetSentinel);
		WriteFileBytes(spoolPath, spoolSentinel);

		bool collided = false;
		try
		{
			EventJsonSpoolSession session;
			session.Open(targetPath.c_str(), {L"-wfp"});
		}
		catch (const wil::ResultException& ex)
		{
			collided = ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS) ||
			           ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
		}
		Check(
		    collided && ReadFileBytes(targetPath) == targetSentinel && ReadFileBytes(spoolPath) == spoolSentinel,
		    "Spool collision must fail Open and leave both target and existing spool untouched.");
	}

	// 3. Preflight checks: read-only target, directory target, missing parent dir, and relative bare filename
	{
		const auto subDir = workDir / L"preflight";
		std::filesystem::create_directories(subDir);

		// 3a. Read-only target
		const auto roPath = subDir / L"readonly.json";
		const std::string roSentinel = "{\"readonly\":true}\n";
		WriteFileBytes(roPath, roSentinel);
		Check(::SetFileAttributesW(roPath.c_str(), FILE_ATTRIBUTE_READONLY) != FALSE, "SetFileAttributesW RO failed.");
		const auto clearRo = wil::scope_exit(
		    [&]() noexcept
		    {
			    ::SetFileAttributesW(roPath.c_str(), FILE_ATTRIBUTE_NORMAL);
		    });
		bool roFailed = false;
		try
		{
			EventJsonSpoolSession session;
			session.Open(roPath.c_str(), {L"-wfp"});
		}
		catch (const wil::ResultException& ex)
		{
			roFailed = ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		}
		Check(
		    roFailed && !std::filesystem::exists(roPath.wstring() + L".spool.jsonl") &&
		        ReadFileBytes(roPath) == roSentinel,
		    "Read-only target preflight must fail without creating a spool or modifying target.");

		// 3b. Directory target
		const auto dirTarget = subDir / L"a-directory";
		std::filesystem::create_directories(dirTarget);
		bool dirFailed = false;
		try
		{
			EventJsonSpoolSession session;
			session.Open(dirTarget.c_str(), {L"-wfp"});
		}
		catch (const wil::ResultException& ex)
		{
			dirFailed = ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
		}
		Check(
		    dirFailed && !std::filesystem::exists(dirTarget.wstring() + L".spool.jsonl"),
		    "Directory target preflight must fail without creating a spool.");

		// 3c. Missing parent directory
		const auto missingParentTarget = subDir / L"no-such-dir" / L"out.json";
		bool missingFailed = false;
		try
		{
			EventJsonSpoolSession session;
			session.Open(missingParentTarget.c_str(), {L"-wfp"});
		}
		catch (const wil::ResultException&)
		{
			missingFailed = true;
		}
		Check(missingFailed, "Missing parent directory preflight must fail.");

		// 3d. Relative bare filename (e.g. "bare-event-report.json")
		const auto relDir = subDir / L"relative-cwd";
		std::filesystem::create_directories(relDir);
		const auto prevCwd = std::filesystem::current_path();
		Check(::SetCurrentDirectoryW(relDir.c_str()) != FALSE, "SetCurrentDirectoryW failed for bare filename test.");
		const auto restoreCwd = wil::scope_exit(
		    [&]() noexcept
		    {
			    ::SetCurrentDirectoryW(prevCwd.c_str());
		    });
		EventJsonSpoolSession relSession;
		relSession.Open(L"bare-event-report.json", {L"-wfp"});
		EventCaptureFinishedSummary relSummary{};
		relSummary.status = EventCaptureStatus::Completed;
		relSummary.stopReason = EventStopReason::CtrlC;
		Check(SUCCEEDED(relSession.AssembleFinalReport(relSummary, false)), "Bare relative filename assembly failed.");
		Check(
		    std::filesystem::exists(relDir / L"bare-event-report.json") &&
		        !std::filesystem::exists(relDir / L"bare-event-report.json.spool.jsonl"),
		    "Bare relative filename must assemble target and delete spool in CWD.");
	}

	// 4. Startup / admin-denied failure produces valid failed report and deletes spool (zero orphan spool)
	{
		const auto adminDeniedPath = workDir / L"wfp-admin-denied.json";
		const auto adminSpoolPath = std::filesystem::path(adminDeniedPath.wstring() + L".spool.jsonl");
		EventJsonSpoolSession session;
		session.Open(adminDeniedPath.c_str(), {L"-wfp"});
		Check(
		    SUCCEEDED(session.RecordSourceStartupFailure(
		        JsonCommand::WfpEvents,
		        true,
		        E_ACCESSDENIED,
		        c_wfpAdminAccessOperation,
		        L"Administrator privileges are required.")),
		    "RecordSourceStartupFailure(adminDenied) failed.");
		Check(
		    SUCCEEDED(session.RecordSourceStartupFailure(
		        JsonCommand::WfpEvents,
		        false,
		        E_ACCESSDENIED,
		        L"subscribe_wfp_events",
		        L"WFP NetEvent subscription could not be opened.")),
		    "RecordSourceStartupFailure(subscribe_wfp_events) failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Failed;
		summary.stopReason = EventStopReason::Error;
		summary.exitCode = static_cast<int>(E_ACCESSDENIED);
		summary.diagnosticCount = 2;
		Check(SUCCEEDED(session.AssembleFinalReport(summary, false)), "Assembling admin-denied report failed.");
		Check(!std::filesystem::exists(adminSpoolPath), "Spool must be deleted after failed-report assembly.");

		const auto doc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(adminDeniedPath)));
		const auto res = doc.GetNamedArray(L"results").GetAt(0).GetObject();
		Check(
		    doc.GetNamedObject(L"run").GetNamedString(L"status") == L"failed" &&
		        res.GetNamedString(L"status") == L"failed" &&
		        res.GetNamedArray(L"diagnostics").GetAt(0).GetObject().GetNamedString(L"code") ==
		            L"wfp_admin_access_denied",
		    "Admin-denied startup report must have status=failed and wfp_admin_access_denied diagnostic.");
		CaptureEventJsonReport(adminDeniedPath, L"wfp-events-failed-admin-denied");

		// Non-admin generic startup failure
		const auto genericFailPath = workDir / L"tcpip-startup-failed.json";
		const auto genericSpoolPath = std::filesystem::path(genericFailPath.wstring() + L".spool.jsonl");
		EventJsonSpoolSession session2;
		session2.Open(genericFailPath.c_str(), {L"-tcpip"});
		Check(
		    SUCCEEDED(session2.RecordSourceStartupFailure(
		        JsonCommand::TcpipEvents,
		        false,
		        E_FAIL,
		        L"subscribe_tcpip_events",
		        L"ETW session could not be started.")),
		    "RecordSourceStartupFailure(generic) failed.");
		summary.exitCode = static_cast<int>(E_FAIL);
		summary.diagnosticCount = 1;
		Check(SUCCEEDED(session2.AssembleFinalReport(summary, false)), "Assembling generic-failed report failed.");
		Check(!std::filesystem::exists(genericSpoolPath), "Generic failed startup must delete spool.");
		CaptureEventJsonReport(genericFailPath, L"tcpip-events-failed-startup");

		// Dual-source non-admin startup failure parity (both WFP and TCPIP fail startup -> both results failed,
		// run.status == failed, and spool deleted cleanly, mirroring NetDrop.cpp).
		const auto dualFailPath = workDir / L"dual-source-startup-failed.json";
		const auto dualFailSpoolPath = std::filesystem::path(dualFailPath.wstring() + L".spool.jsonl");
		EventJsonSpoolSession dualSession;
		dualSession.Open(dualFailPath.c_str(), {L"-wfp", L"-tcpip"}, ctxTime);
		Check(
		    SUCCEEDED(dualSession.RecordSourceStartupFailure(
		        JsonCommand::WfpEvents,
		        false,
		        E_FAIL,
		        L"subscribe_wfp_events",
		        L"WFP NetEvent subscription could not be opened.")),
		    "Dual-source RecordSourceStartupFailure(WfpEvents) failed.");
		Check(
		    SUCCEEDED(dualSession.RecordSourceStartupFailure(
		        JsonCommand::TcpipEvents,
		        false,
		        E_FAIL,
		        L"subscribe_tcpip_events",
		        L"TCPIP event capture did not start because WFP event capture failed to subscribe.")),
		    "Dual-source RecordSourceStartupFailure(TcpipEvents) failed.");
		summary.status = EventCaptureStatus::Failed;
		summary.stopReason = EventStopReason::Error;
		summary.exitCode = static_cast<int>(E_FAIL);
		summary.diagnosticCount = 2;
		summary.contextCollectedAt = ctxTime;
		Check(
		    SUCCEEDED(dualSession.AssembleFinalReport(summary, false)),
		    "Assembling dual-source non-admin startup failure report failed.");
		Check(!std::filesystem::exists(dualFailSpoolPath), "Dual-source failed startup must delete spool.");

		const auto dualDoc = JsonObject::Parse(winrt::to_hstring(ReadFileBytes(dualFailPath)));
		const auto dualResults = dualDoc.GetNamedArray(L"results");
		Check(
		    dualDoc.GetNamedObject(L"run").GetNamedString(L"status") == L"failed" && dualResults.Size() == 2 &&
		        dualResults.GetAt(0).GetObject().GetNamedString(L"command") == L"wfp_events" &&
		        dualResults.GetAt(0).GetObject().GetNamedString(L"status") == L"failed" &&
		        dualResults.GetAt(0)
		                .GetObject()
		                .GetNamedArray(L"diagnostics")
		                .GetAt(0)
		                .GetObject()
		                .GetNamedString(L"code") == L"event_capture_callback_failed" &&
		        dualResults.GetAt(1).GetObject().GetNamedString(L"command") == L"tcpip_events" &&
		        dualResults.GetAt(1).GetObject().GetNamedString(L"status") == L"failed" &&
		        dualResults.GetAt(1)
		                .GetObject()
		                .GetNamedArray(L"diagnostics")
		                .GetAt(0)
		                .GetObject()
		                .GetNamedString(L"code") == L"event_capture_callback_failed",
		    "Dual-source non-admin startup failure report must mark both results and run status failed.");
		CaptureEventJsonReport(dualFailPath, L"dual-source-events-failed-startup");
	}

	// 5. Urgent close (urgentClose=true): does NOT overwrite existing target, preserves valid JSONL spool
	{
		const auto subDir = workDir / L"urgent-close";
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"existing.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
		const std::string sentinel = "{\"preserved\":\"before-urgent-close\"}\n";
		WriteFileBytes(targetPath, sentinel);

		EventJsonSpoolSession session;
		session.Open(targetPath.c_str(), {L"-wfp"}, ctxTime);
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Urgent-close event write failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::CtrlClose;
		summary.exitCode = 0;
		summary.eventCount = 1;
		summary.abandonedOnCloseCount = 3;
		const HRESULT hr = session.AssembleFinalReport(summary, /*urgentClose=*/true);
		Check(
		    hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) && ReadFileBytes(targetPath) == sentinel &&
		        std::filesystem::exists(spoolPath),
		    "Urgent close must return ERROR_CANCELLED, leave existing target untouched, and preserve spool.");
		const auto spoolLines = ParseJsonlFile(spoolPath);
		Check(
		    spoolLines.size() == 3 && spoolLines.back().GetNamedString(L"recordType") == L"capture_finished" &&
		        spoolLines.back().GetNamedNumber(L"abandonedOnCloseCount") == 3,
		    "Preserved urgent-close spool must be valid JSONL ending with capture_finished.");
	}

	// 6. Deterministic fault injection via EventSpoolFileOps (write start/middle/end, flush, moveFileEx)
	{
		enum class FaultMode : uint8_t
		{
			WriteStart,
			WriteMiddle,
			WriteEnd,
			FlushAssembly,
			MoveFile
		};
		const std::array<std::pair<FaultMode, const wchar_t*>, 5> faultCases{{
		    {FaultMode::WriteStart, L"fault-write-start"},
		    {FaultMode::WriteMiddle, L"fault-write-middle"},
		    {FaultMode::WriteEnd, L"fault-write-end"},
		    {FaultMode::FlushAssembly, L"fault-flush"},
		    {FaultMode::MoveFile, L"fault-move"},
		}};

		for (const auto& [mode, name] : faultCases)
		{
			const auto subDir = workDir / name;
			std::filesystem::create_directories(subDir);
			const auto targetPath = subDir / L"target.json";
			const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
			const std::string sentinel = "{\"existingTarget\":\"must-survive-fault\"}\n";
			WriteFileBytes(targetPath, sentinel);

			struct FaultState
			{
				FaultMode mode;
				bool inAssembly{false};
				int assemblyWriteCall{0};
				bool faultInjected{false};
				HRESULT injectedHr{HRESULT_FROM_WIN32(ERROR_DISK_FULL)};
			};
			auto state = std::make_shared<FaultState>();
			state->mode = mode;

			EventSpoolFileOps ops{};
			ops.writeFile = [state](HANDLE file, const void* buf, DWORD len, DWORD* written) -> HRESULT
			{
				if (state->inAssembly)
				{
					++state->assemblyWriteCall;
					// Assembly writes for 2 events: 1=header, 2=resultPrefix, 3=event1, 4=event2, 5=eventsClose, 6=resultSuffix, 7=footer
					const bool failNow = (state->mode == FaultMode::WriteStart && state->assemblyWriteCall == 1) ||
					                     (state->mode == FaultMode::WriteMiddle && state->assemblyWriteCall == 3) ||
					                     (state->mode == FaultMode::WriteEnd && state->assemblyWriteCall == 7);
					if (failNow)
					{
						state->faultInjected = true;
						return state->injectedHr;
					}
				}
				if (::WriteFile(file, buf, len, written, nullptr) == FALSE)
				{
					return HRESULT_FROM_WIN32(::GetLastError());
				}
				return S_OK;
			};
			ops.flushFile = [state](HANDLE file) -> HRESULT
			{
				// Fault only on the .tmp assembly flush (after assembly writes), not the pre-scan spool flush.
				if (state->inAssembly && state->mode == FaultMode::FlushAssembly && state->assemblyWriteCall > 0)
				{
					state->faultInjected = true;
					return state->injectedHr;
				}
				if (::FlushFileBuffers(file) == FALSE)
				{
					return HRESULT_FROM_WIN32(::GetLastError());
				}
				return S_OK;
			};
			ops.moveFileEx = [state](PCWSTR src, PCWSTR dst, DWORD flags) -> HRESULT
			{
				if (state->inAssembly && state->mode == FaultMode::MoveFile)
				{
					state->faultInjected = true;
					return state->injectedHr;
				}
				if (::MoveFileExW(src, dst, flags) == FALSE)
				{
					return HRESULT_FROM_WIN32(::GetLastError());
				}
				return S_OK;
			};

			EventJsonSpoolSession session;
			session.Open(targetPath.c_str(), {L"-wfp"}, ctxTime, ops);
			Check(
			    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
			    "Fault-injection event 1 write failed.");
			Check(
			    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
			    "Fault-injection event 2 write failed.");
			EventCaptureFinishedSummary summary{};
			summary.status = EventCaptureStatus::Completed;
			summary.stopReason = EventStopReason::CtrlC;
			summary.eventCount = 2;
			summary.contextCollectedAt = ctxTime;
			// Flush spool writer cleanly (leaving single open handle alive) before arming assembly-phase fault injection
			Check(
			    SUCCEEDED(session.Writer().WriteCaptureFinished(summary)),
			    "Fault-injection capture_finished failed.");
			Check(SUCCEEDED(session.Writer().Flush()), "Fault-injection spool flush failed.");

			state->inAssembly = true;
			const HRESULT hr = session.AssembleFinalReport(summary, false);
			Check(state->faultInjected, "Expected fault injection hook did not trigger during assembly.");
			Check(hr == state->injectedHr, "Fault injection did not return expected ERROR_DISK_FULL HRESULT.");
			Check(ReadFileBytes(targetPath) == sentinel, "Fault during assembly corrupted existing target file.");
			Check(std::filesystem::exists(spoolPath), "Fault during assembly deleted spool file.");
			const auto preservedLines = ParseJsonlFile(spoolPath);
			Check(preservedLines.size() == 4, "Preserved spool after assembly fault is missing lines.");

			// Verify zero leftover .tmp files in directory
			for (const auto& entry : std::filesystem::directory_iterator(subDir))
			{
				Check(
				    entry.path() == targetPath || entry.path() == spoolPath,
				    "Leftover .tmp file was not cleaned up after assembly fault.");
			}
		}
	}

	// 7. Truncated / malformed trailing line in open spool before AssembleFinalReport -> fails cleanly,
	//    target untouched, .tmp deleted, spool preserved (injected via EventSpoolFileOps without closing handle).
	{
		const auto subDir = workDir / L"truncated-spool";
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"target.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
		const std::string sentinel = "{\"existingTarget\":\"must-survive-truncated-spool\"}\n";
		WriteFileBytes(targetPath, sentinel);

		auto appendTruncated = std::make_shared<bool>(false);
		EventSpoolFileOps ops{};
		ops.writeFile = [appendTruncated](HANDLE file, const void* buf, DWORD len, DWORD* written) -> HRESULT
		{
			if (::WriteFile(file, buf, len, written, nullptr) == FALSE)
			{
				return HRESULT_FROM_WIN32(::GetLastError());
			}
			if (*appendTruncated)
			{
				*appendTruncated = false;
				constexpr std::string_view c_partial = "{\"schemaVersion\":\"1.0\",\"recordType\":\"ev";
				DWORD extraWritten = 0;
				if (::WriteFile(file, c_partial.data(), static_cast<DWORD>(c_partial.size()), &extraWritten, nullptr) ==
				    FALSE)
				{
					return HRESULT_FROM_WIN32(::GetLastError());
				}
			}
			return S_OK;
		};

		EventJsonSpoolSession session;
		session.Open(targetPath.c_str(), {L"-wfp"}, ctxTime, ops);
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Truncated-spool event write failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.eventCount = 1;
		*appendTruncated = true;
		Check(SUCCEEDED(session.Writer().WriteCaptureFinished(summary)), "Truncated-spool finish failed.");
		Check(!*appendTruncated, "Truncated-spool fault hook did not append partial trailing line.");

		const HRESULT hr = session.AssembleFinalReport(summary, false);
		Check(
		    hr == HRESULT_FROM_WIN32(ERROR_INVALID_DATA) && ReadFileBytes(targetPath) == sentinel &&
		        std::filesystem::exists(spoolPath),
		    "Truncated spool must fail assembly with ERROR_INVALID_DATA, keep target untouched, and preserve spool.");
		for (const auto& entry : std::filesystem::directory_iterator(subDir))
		{
			Check(
			    entry.path() == targetPath || entry.path() == spoolPath,
			    "Leftover .tmp file after truncated spool assembly failure.");
		}
	}

	// 8. Closing spool writer before AssembleFinalReport returns E_HANDLE (confirms single open handle, no reopen TOCTOU)
	{
		const auto subDir = workDir / L"closed-before-assemble";
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"target.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
		const std::string sentinel = "{\"existingTarget\":\"must-survive-early-close\"}\n";
		WriteFileBytes(targetPath, sentinel);

		EventJsonSpoolSession session;
		session.Open(targetPath.c_str(), {L"-wfp"}, ctxTime);
		Check(
		    SUCCEEDED(session.Writer().WriteWfpEvent(MakeSampleWfpClassifyDropRecord(false), ctxTime)),
		    "Early-close event write failed.");
		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Completed;
		summary.stopReason = EventStopReason::CtrlC;
		summary.eventCount = 1;
		Check(SUCCEEDED(session.Writer().WriteCaptureFinished(summary)), "Early-close capture_finished failed.");
		Check(SUCCEEDED(session.Writer().Flush()), "Early-close flush failed.");
		session.Writer().Close();

		const HRESULT hr = session.AssembleFinalReport(summary, false);
		Check(
		    hr == E_HANDLE && ReadFileBytes(targetPath) == sentinel && std::filesystem::exists(spoolPath),
		    "AssembleFinalReport after Writer().Close() must return E_HANDLE without reopening spool by path.");
		for (const auto& entry : std::filesystem::directory_iterator(subDir))
		{
			Check(
			    entry.path() == targetPath || entry.path() == spoolPath,
			    "Leftover .tmp file after E_HANDLE early-close failure.");
		}
	}

	// 9. Production-writer blocked-I/O detach & lock-free abandonment (EventJsonSpoolSession + standalone JSONL writer)
	{
		// 9a. Spool session detached writer blocked in WriteFile while owner abandons and destroys session
		const auto subDir = workDir / L"detached-blocked-io-spool";
		std::filesystem::create_directories(subDir);
		const auto targetPath = subDir / L"target.json";
		const auto spoolPath = std::filesystem::path(targetPath.wstring() + L".spool.jsonl");
		const std::string sentinel = "{\"existingTarget\":\"must-survive-detached-io\"}\n";
		WriteFileBytes(targetPath, sentinel);

		struct BlockedIoState
		{
			wil::unique_event enteredWrite{wil::EventOptions::ManualReset};
			wil::unique_event releaseWrite{wil::EventOptions::ManualReset};
			std::atomic<bool> blockNextWrite{false};
			std::atomic<int> writeCallsAfterRelease{0};
			std::atomic<bool> afterReleasePhase{false};
			std::atomic<HRESULT> workerHr{E_FAIL};
			std::atomic<HRESULT> postAbandonHr{S_OK};
		};
		auto ioState = std::make_shared<BlockedIoState>();

		EventSpoolFileOps ops{};
		ops.writeFile = [ioState](HANDLE file, const void* buf, DWORD len, DWORD* written) -> HRESULT
		{
			if (ioState->afterReleasePhase.load(std::memory_order_acquire))
			{
				ioState->writeCallsAfterRelease.fetch_add(1, std::memory_order_relaxed);
			}
			if (ioState->blockNextWrite.exchange(false, std::memory_order_acq_rel))
			{
				ioState->enteredWrite.SetEvent();
				if (!ioState->releaseWrite.wait(5000))
				{
					return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
				}
			}
			if (::WriteFile(file, buf, len, written, nullptr) == FALSE)
			{
				return HRESULT_FROM_WIN32(::GetLastError());
			}
			return S_OK;
		};
		ops.flushFile = [ioState](HANDLE file) -> HRESULT
		{
			if (ioState->afterReleasePhase.load(std::memory_order_acquire))
			{
				ioState->writeCallsAfterRelease.fetch_add(1, std::memory_order_relaxed);
			}
			if (::FlushFileBuffers(file) == FALSE)
			{
				return HRESULT_FROM_WIN32(::GetLastError());
			}
			return S_OK;
		};

		auto session = std::make_optional<EventJsonSpoolSession>();
		session->Open(targetPath.c_str(), {L"-wfp"}, ctxTime, ops);
		std::shared_ptr<EventJsonLinesWriter> detachedWriter = session->SharedWriter();
		Check(detachedWriter != nullptr && detachedWriter->IsOpen(), "SharedWriter must return open writer.");

		ioState->blockNextWrite.store(true, std::memory_order_release);
		const auto sampleRec = MakeSampleWfpClassifyDropRecord(false);
		std::thread worker(
		    [writer = detachedWriter, rec = sampleRec, ctx = ctxTime, ioState]() noexcept
		    {
			    ioState->workerHr.store(writer->WriteWfpEvent(rec, ctx), std::memory_order_release);
		    });
		const auto joinWorkerOnError = wil::scope_exit(
		    [&]() noexcept
		    {
			    ioState->releaseWrite.SetEvent();
			    if (worker.joinable())
			    {
				    worker.join();
			    }
		    });

		Check(ioState->enteredWrite.wait(5000), "Detached writer thread did not reach blocked writeFile.");

		// Abandon lock-free and completely destroy EventJsonSpoolSession while worker holds m_mutex in writeFile.
		session->AbandonDetachedWriterPreserveSpool();
		Check(
		    session->IsWriterAbandoned() && !session->IsOpen() && detachedWriter->IsAbandoned() &&
		        !detachedWriter->IsOpen(),
		    "AbandonDetachedWriterPreserveSpool must mark session and shared writer abandoned lock-free.");

		EventCaptureFinishedSummary summary{};
		summary.status = EventCaptureStatus::Partial;
		summary.stopReason = EventStopReason::CtrlClose;
		Check(
		    session->AssembleFinalReport(summary, false) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
		    "AssembleFinalReport after abandonment must return ERROR_OPERATION_ABORTED without blocking.");
		Check(
		    session->RecordSourceStartupFailure(JsonCommand::WfpEvents, false, E_FAIL, L"op", L"msg") ==
		        HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
		    "RecordSourceStartupFailure after abandonment must return ERROR_OPERATION_ABORTED without blocking.");

		session.reset();

		// Release the blocked writer AFTER EventJsonSpoolSession destruction; handle must still be valid.
		ioState->releaseWrite.SetEvent();
		worker.join();
		Check(
		    SUCCEEDED(ioState->workerHr.load(std::memory_order_acquire)),
		    "Detached writer's in-flight WriteWfpEvent must succeed cleanly after owner session destruction.");

		// Post-abandonment calls on the shared writer must immediately fail with ERROR_OPERATION_ABORTED without I/O.
		ioState->afterReleasePhase.store(true, std::memory_order_release);
		Check(
		    detachedWriter->WriteWfpEvent(sampleRec, ctxTime) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) &&
		        detachedWriter->WriteTcpipEvent(MakeTcpipTransportDropRecord(false, false)) ==
		            HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) &&
		        detachedWriter->WriteCaptureFinished(summary) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) &&
		        detachedWriter->Flush() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) &&
		        detachedWriter->ForEachLineFromStart(
		            [](const std::string&) noexcept
		            {
			            return S_OK;
		            }) == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) &&
		        ioState->writeCallsAfterRelease.load(std::memory_order_relaxed) == 0,
		    "Post-abandonment writer calls must return ERROR_OPERATION_ABORTED without touching the file handle.");

		// Drop the last shared_ptr ref to close the handle cleanly, then inspect preserved target and spool.
		detachedWriter.reset();
		Check(
		    ReadFileBytes(targetPath) == sentinel && std::filesystem::exists(spoolPath),
		    "Detached-writer abandonment must keep target untouched and preserve spool.");
		const auto preservedLines = ParseJsonlFile(spoolPath);
		Check(
		    preservedLines.size() == 2 && preservedLines[0].GetNamedString(L"recordType") == L"capture_started" &&
		        preservedLines[1].GetNamedString(L"recordType") == L"event",
		    "Preserved spool after detached-writer completion must contain valid JSONL lines.");
		for (const auto& entry : std::filesystem::directory_iterator(subDir))
		{
			Check(
			    entry.path() == targetPath || entry.path() == spoolPath,
			    "Leftover .tmp file after detached-writer abandonment.");
		}

		// 9b. Standalone EventJsonLinesWriter (-jsonl mode) blocked-I/O AbandonNoClose()
		const auto jsonlPath = subDir / L"standalone-detached.jsonl";
		auto jsonlIoState = std::make_shared<BlockedIoState>();
		EventSpoolFileOps jsonlOps{};
		jsonlOps.writeFile = [jsonlIoState](HANDLE file, const void* buf, DWORD len, DWORD* written) -> HRESULT
		{
			if (jsonlIoState->blockNextWrite.exchange(false, std::memory_order_acq_rel))
			{
				jsonlIoState->enteredWrite.SetEvent();
				if (!jsonlIoState->releaseWrite.wait(5000))
				{
					return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
				}
			}
			if (::WriteFile(file, buf, len, written, nullptr) == FALSE)
			{
				return HRESULT_FROM_WIN32(::GetLastError());
			}
			return S_OK;
		};

		auto mainWriter = std::make_shared<EventJsonLinesWriter>();
		mainWriter->Open(jsonlPath.c_str(), jsonlOps);
		Check(
		    SUCCEEDED(mainWriter->WriteCaptureStarted(
		        L"{55555555-6666-7777-8888-999999999999}",
		        {JsonCommand::TcpipEvents},
		        false,
		        L"")),
		    "Standalone detached JSONL capture_started failed.");

		jsonlIoState->blockNextWrite.store(true, std::memory_order_release);
		std::thread jsonlWorker(
		    [writer = mainWriter, rec = MakeTcpipTransportDropRecord(false, false), jsonlIoState]() noexcept
		    {
			    jsonlIoState->workerHr.store(writer->WriteTcpipEvent(rec), std::memory_order_release);
			    jsonlIoState->postAbandonHr.store(writer->WriteTcpipEvent(rec), std::memory_order_release);
		    });
		const auto joinJsonlWorker = wil::scope_exit(
		    [&]() noexcept
		    {
			    jsonlIoState->releaseWrite.SetEvent();
			    if (jsonlWorker.joinable())
			    {
				    jsonlWorker.join();
			    }
		    });

		Check(jsonlIoState->enteredWrite.wait(5000), "Standalone JSONL detached worker did not enter writeFile.");
		mainWriter->AbandonNoClose();
		Check(mainWriter->IsAbandoned() && !mainWriter->IsOpen(), "AbandonNoClose must mark writer abandoned.");
		mainWriter.reset();

		jsonlIoState->releaseWrite.SetEvent();
		jsonlWorker.join();
		Check(
		    SUCCEEDED(jsonlIoState->workerHr.load(std::memory_order_acquire)) &&
		        jsonlIoState->postAbandonHr.load(std::memory_order_acquire) ==
		            HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
		    "Standalone AbandonNoClose must let in-flight write complete and abort subsequent writes.");
	}
}

static void
TestBatch6BEventJson()
{
	const auto workDir = CreateUniqueEventTestDir(L"events");
	const auto cleanupDir = wil::scope_exit(
	    [&]() noexcept
	    {
		    std::error_code ec;
		    std::filesystem::remove_all(workDir, ec);
	    });

	TestEventJsonCommandLineMatrix(workDir);
	TestWfpEventJsonAllVariantsAndConformance(workDir);
	TestTcpipEventJsonAllKindsAndConformance(workDir);
	TestDualSourceEventCaptureReportAndJsonl(workDir);
	TestEventJsonSpoolAndAssembleContract(workDir);
}

int
wmain()
try
{
	const auto init = wil::CoInitializeEx();

	std::vector<std::wstring> keyOrderDrift;
	g_jsonKeyOrderDrift = &keyOrderDrift;
	const auto stopKeyOrderCheck = wil::scope_exit(
	    []() noexcept
	    {
		    g_jsonKeyOrderDrift = nullptr;
	    });

	std::wstring captureFolder(32768, L'\0');
	const auto captureFolderLength = GetEnvironmentVariableW(
	    L"NETDROP_JSON_CAPTURE_DIR",
	    captureFolder.data(),
	    static_cast<DWORD>(captureFolder.size()));
	if (captureFolderLength != 0)
	{
		Check(captureFolderLength < captureFolder.size(), "NETDROP_JSON_CAPTURE_DIR is too long.");
		captureFolder.resize(captureFolderLength);
		g_captureSink.folder = std::filesystem::absolute(captureFolder);
		std::filesystem::create_directories(g_captureSink.folder);
		Check(std::filesystem::is_empty(g_captureSink.folder), "NETDROP_JSON_CAPTURE_DIR is not an empty folder.");
	}

	std::wstring jsonlCaptureFolder(32768, L'\0');
	const auto jsonlCaptureFolderLength = GetEnvironmentVariableW(
	    L"NETDROP_JSONL_CAPTURE_DIR",
	    jsonlCaptureFolder.data(),
	    static_cast<DWORD>(jsonlCaptureFolder.size()));
	if (jsonlCaptureFolderLength != 0)
	{
		Check(jsonlCaptureFolderLength < jsonlCaptureFolder.size(), "NETDROP_JSONL_CAPTURE_DIR is too long.");
		jsonlCaptureFolder.resize(jsonlCaptureFolderLength);
		g_jsonlCaptureSink.folder = std::filesystem::absolute(jsonlCaptureFolder);
		std::filesystem::create_directories(g_jsonlCaptureSink.folder);
		Check(
		    std::filesystem::is_empty(g_jsonlCaptureSink.folder),
		    "NETDROP_JSONL_CAPTURE_DIR is not an empty folder.");
	}

	TestBatch6BEventJson();

	if (!keyOrderDrift.empty())
	{
		for (const auto& message : keyOrderDrift)
		{
			std::fwprintf(stderr, L"key-order drift: %ls\n", message.c_str());
		}
		throw std::runtime_error("JSON key order drift detected.");
	}

	std::printf("NetDropJsonReportTests passed.\n");
	return 0;
}
catch (const std::exception& ex)
{
	std::fprintf(stderr, "NetDropJsonReportTests failed: %s\n", ex.what());
	return 1;
}
