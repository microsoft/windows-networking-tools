// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "EventJsonReportInternal.h"

#include <cwchar>

#include <wil/result.h>

namespace EventJsonReportInternal
{
namespace
{
constexpr auto c_errorOrder = std::to_array<std::wstring_view>({L"domain", L"code", L"hex"});

constexpr auto c_eventCaptureMetadataOrder = std::to_array<std::wstring_view>(
    {L"startedAt",
     L"finishedAt",
     L"stopReason",
     L"eventCount",
     L"droppedCount",
     L"etwLostCount",
     L"diagnosticCount",
     L"abandonedOnCloseCount",
     L"contextCollectedAt"});
constexpr auto c_eventCommandDataOrder = std::to_array<std::wstring_view>({L"capture", L"events"});
constexpr auto c_eventCaptureStartedLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion",
     L"recordType",
     L"sequence",
     L"timestamp",
     L"tool",
     L"runId",
     L"requestedCommands",
     L"verbose",
     L"contextCollectedAt"});
constexpr auto c_eventRecordLineOrder =
    std::to_array<std::wstring_view>({L"schemaVersion", L"recordType", L"sequence", L"timestamp", L"source", L"event"});
constexpr auto c_eventDiagnosticLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion", L"recordType", L"sequence", L"timestamp", L"source", L"diagnostic"});
constexpr auto c_eventCaptureFinishedLineOrder = std::to_array<std::wstring_view>(
    {L"schemaVersion",
     L"recordType",
     L"sequence",
     L"timestamp",
     L"status",
     L"stopReason",
     L"exitCode",
     L"eventCount",
     L"droppedCount",
     L"etwLostCount",
     L"diagnosticCount",
     L"abandonedOnCloseCount"});
constexpr auto c_wfpEventOrder = std::to_array<std::wstring_view>(
    {L"sequence",
     L"eventType",
     L"rawEventType",
     L"timestamp",
     L"header",
     L"details",
     L"classifyDropContext",
     L"diagnostics"});
constexpr auto c_wfpEventHeaderOrder = std::to_array<std::wstring_view>(
    {L"flags",
     L"ipVersion",
     L"addressFamily",
     L"ipProtocol",
     L"ipProtocolNumber",
     L"localAddress",
     L"remoteAddress",
     L"localPort",
     L"remotePort",
     L"scopeId",
     L"appId",
     L"userId",
     L"packageSid",
     L"enterpriseId",
     L"policyFlags",
     L"effectiveName",
     L"localInterface"});
constexpr auto c_wfpUserIdOrder = std::to_array<std::wstring_view>({L"sid", L"accountName", L"domain"});
constexpr auto c_interfaceAnnotationOrder = std::to_array<std::wstring_view>(
    {L"kind",
     L"isIpv6",
     L"luid",
     L"index",
     L"guid",
     L"ifType",
     L"ifTypeName",
     L"tunnelType",
     L"tunnelTypeName",
     L"alias",
     L"description"});
constexpr auto c_wfpClassifyDropContextOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"filterName",
     L"filterDescription",
     L"invokesCallout",
     L"calloutKey",
     L"calloutText",
     L"layerKey",
     L"layerName",
     L"sublayerKey",
     L"sublayerText",
     L"contextCollectedAt"});
constexpr auto c_wfpIkeMmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"flags",
     L"keyingModuleType",
     L"mmState",
     L"saRole",
     L"mmAuthMethod",
     L"endCertHash",
     L"mmId",
     L"mmFilterId",
     L"localPrincipalNameForAuth",
     L"remotePrincipalNameForAuth",
     L"localPrincipalGroupSids",
     L"remotePrincipalGroupSids",
     L"providerContextKey"});
constexpr auto c_wfpIkeQmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"keyingModuleType",
     L"qmState",
     L"saRole",
     L"saTrafficType",
     L"qmFilterId",
     L"mmSaLuid",
     L"mmProviderContextKey"});
constexpr auto c_wfpIkeEmFailureDetailOrder = std::to_array<std::wstring_view>(
    {L"failureErrorCode",
     L"failureErrorHex",
     L"failurePoint",
     L"flags",
     L"emState",
     L"saRole",
     L"emAuthMethod",
     L"endCertHash",
     L"mmId",
     L"qmFilterId",
     L"localPrincipalNameForAuth",
     L"remotePrincipalNameForAuth",
     L"localPrincipalGroupSids",
     L"remotePrincipalGroupSids",
     L"saTrafficType"});
constexpr auto c_wfpClassifyDropMacDetailOrder = std::to_array<std::wstring_view>(
    {L"localMacAddress",
     L"remoteMacAddress",
     L"mediaType",
     L"ifType",
     L"etherType",
     L"ndisPortNumber",
     L"reserved",
     L"vlanTag",
     L"ifLuid",
     L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback",
     L"vSwitchId",
     L"vSwitchSourcePort",
     L"vSwitchDestinationPort"});
constexpr auto c_wfpClassifyDropDetailOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback",
     L"vSwitchId",
     L"vSwitchSourcePort",
     L"vSwitchDestinationPort"});
constexpr auto c_wfpClassifyAllowDetailOrder = std::to_array<std::wstring_view>(
    {L"filterId",
     L"layerId",
     L"reauthReason",
     L"reauthReasonName",
     L"originalProfile",
     L"originalProfileName",
     L"currentProfile",
     L"currentProfileName",
     L"direction",
     L"isLoopback"});
constexpr auto c_wfpIpSecKernelDropDetailOrder = std::to_array<std::wstring_view>(
    {L"failureStatus", L"failureStatusHex", L"direction", L"spi", L"filterId", L"layerId"});
constexpr auto c_wfpIpSecDosDropDetailOrder = std::to_array<std::wstring_view>(
    {L"ipVersion", L"publicHostAddress", L"internalHostAddress", L"failureStatus", L"failureStatusHex", L"direction"});
constexpr auto c_wfpCapabilityDetailOrder =
    std::to_array<std::wstring_view>({L"networkCapabilityId", L"networkCapabilityName", L"filterId", L"isLoopback"});
constexpr auto c_wfpLpmPacketArrivalDetailOrder = std::to_array<std::wstring_view>({L"spi"});
constexpr auto c_wfpUnknownDetailOrder = std::to_array<std::wstring_view>({L"rawType", L"unsupportedPayload"});
constexpr auto c_tcpipEventOrder = std::to_array<std::wstring_view>(
    {L"sequence",
     L"eventKind",
     L"providerGuid",
     L"eventId",
     L"eventVersion",
     L"timestamp",
     L"clockType",
     L"processId",
     L"threadId",
     L"fields",
     L"diagnostics"});
constexpr auto c_tcpipCodedFieldOrder = std::to_array<std::wstring_view>({L"state", L"raw", L"code", L"name"});
constexpr auto c_tcpipValueFieldOrder = std::to_array<std::wstring_view>({L"state", L"raw", L"value"});
constexpr auto c_tcpipTransportDropFieldsOrder = std::to_array<std::wstring_view>(
    {L"protocol", L"addressFamily", L"direction", L"localAddress", L"remoteAddress", L"reason"});
constexpr auto c_tcpipNetworkDropFieldsOrder = std::to_array<std::wstring_view>(
    {L"protocol",
     L"addressFamily",
     L"direction",
     L"sourceAddress",
     L"destinationAddress",
     L"isNonIpPacket",
     L"reason",
     L"ifIndex"});
constexpr auto c_tcpipFramingDropFieldsOrder =
    std::to_array<std::wstring_view>({L"addressFamily", L"direction", L"interfaceName", L"reason"});
constexpr auto c_tcpipSecurityEventFieldsOrder = std::to_array<std::wstring_view>(
    {L"synAttacksDetected",
     L"reassemblyLimitViolations",
     L"connectionRateLimitBacklog",
     L"connectionRateLimitViolations",
     L"landAttackSegmentsDropped",
     L"connectionRateLimitDepth"});

constexpr auto c_reportOrder =
    std::to_array<std::wstring_view>({L"schemaVersion", L"run", L"tool", L"results", L"diagnostics"});
constexpr auto c_runOrder = std::to_array<std::wstring_view>(
    {L"exitCode", L"startedAt", L"finishedAt", L"id", L"requestedCommands", L"status", L"verbose"});
constexpr auto c_resultOrder = std::to_array<std::wstring_view>({L"command", L"status", L"diagnostics", L"data"});
constexpr auto c_diagnosticKeys =
    std::to_array<std::wstring_view>({L"code", L"message", L"severity", L"operation", L"subject", L"error"});
constexpr auto c_propertySubjectKeys = std::to_array<std::wstring_view>(
    {L"property",
     L"droppedCount",
     L"firstDroppedSequenceGap",
     L"sessionName",
     L"lostCount",
     L"source",
     L"sid",
     L"filterId",
     L"sublayerKey",
     L"eventId",
     L"raw"});

enum class KeyLayout : uint8_t
{
	Lines,
	Stored
};

struct JsonObjectKind
{
	std::array<std::wstring_view, 3> keys;
	std::span<const std::wstring_view> order;
	uint32_t size = 0;
	std::wstring_view absentKey{};
	KeyLayout layout = KeyLayout::Lines;
};

constexpr JsonObjectKind c_jsonObjectKinds[]{
    {.keys = {L"filterId", L"filterName", L"invokesCallout"}, .order = c_wfpClassifyDropContextOrder},
    {.keys = {L"recordType", L"runId"}, .order = c_eventCaptureStartedLineOrder},
    {.keys = {L"recordType", L"event"}, .order = c_eventRecordLineOrder},
    {.keys = {L"recordType", L"diagnostic"}, .order = c_eventDiagnosticLineOrder},
    {.keys = {L"recordType", L"stopReason"}, .order = c_eventCaptureFinishedLineOrder},
    {.keys = {L"stopReason", L"eventCount"},
     .order = c_eventCaptureMetadataOrder,
     .size = 0,
     .absentKey = L"recordType"},
    {.keys = {L"capture", L"events"}, .order = c_eventCommandDataOrder, .size = 2},
    {.keys = {L"eventType", L"rawEventType", L"header"}, .order = c_wfpEventOrder},
    {.keys = {L"ipVersion", L"ipProtocolNumber", L"policyFlags"}, .order = c_wfpEventHeaderOrder},
    {.keys = {L"sid", L"accountName", L"domain"}, .order = c_wfpUserIdOrder, .size = 3},
    {.keys = {L"luid", L"ifTypeName", L"tunnelTypeName"}, .order = c_interfaceAnnotationOrder},
    {.keys = {L"mmState", L"mmAuthMethod"}, .order = c_wfpIkeMmFailureDetailOrder},
    {.keys = {L"qmState", L"mmSaLuid"}, .order = c_wfpIkeQmFailureDetailOrder},
    {.keys = {L"emState", L"emAuthMethod"}, .order = c_wfpIkeEmFailureDetailOrder},
    {.keys = {L"localMacAddress", L"etherType"}, .order = c_wfpClassifyDropMacDetailOrder},
    {.keys = {L"filterId", L"reauthReason", L"vSwitchId"}, .order = c_wfpClassifyDropDetailOrder},
    {.keys = {L"filterId", L"reauthReason", L"isLoopback"},
     .order = c_wfpClassifyAllowDetailOrder,
     .size = 0,
     .absentKey = L"vSwitchId"},
    {.keys = {L"failureStatus", L"spi", L"filterId"}, .order = c_wfpIpSecKernelDropDetailOrder},
    {.keys = {L"publicHostAddress", L"internalHostAddress"}, .order = c_wfpIpSecDosDropDetailOrder},
    {.keys = {L"networkCapabilityId", L"filterId"}, .order = c_wfpCapabilityDetailOrder},
    {.keys = {L"spi"}, .order = c_wfpLpmPacketArrivalDetailOrder, .size = 1},
    {.keys = {L"rawType", L"unsupportedPayload"}, .order = c_wfpUnknownDetailOrder, .size = 2},
    {.keys = {L"eventKind", L"providerGuid", L"fields"}, .order = c_tcpipEventOrder},
    {.keys = {L"state", L"raw", L"code"}, .order = c_tcpipCodedFieldOrder, .size = 4},
    {.keys = {L"state", L"raw", L"value"}, .order = c_tcpipValueFieldOrder, .size = 3},
    {.keys = {L"localAddress", L"remoteAddress", L"reason"}, .order = c_tcpipTransportDropFieldsOrder},
    {.keys = {L"sourceAddress", L"destinationAddress", L"isNonIpPacket"}, .order = c_tcpipNetworkDropFieldsOrder},
    {.keys = {L"addressFamily", L"interfaceName", L"reason"}, .order = c_tcpipFramingDropFieldsOrder},
    {.keys = {L"synAttacksDetected", L"landAttackSegmentsDropped"}, .order = c_tcpipSecurityEventFieldsOrder},
    {.keys = {L"domain", L"code", L"hex"}, .order = c_errorOrder},
    {.keys = {L"schemaVersion", L"run"}, .order = c_reportOrder},
    {.keys = {L"requestedCommands"}, .order = c_runOrder},
    {.keys = {L"command", L"status"}, .order = c_resultOrder},
    {.keys = {L"code", L"message"}, .order = c_diagnosticKeys, .size = 0, .absentKey = {}, .layout = KeyLayout::Stored},
    {.keys = {L"property"}, .order = c_propertySubjectKeys, .size = 0, .absentKey = {}, .layout = KeyLayout::Stored}};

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

#if defined(NETDROP_CHECK_JSON_KEY_ORDER)
std::vector<std::wstring>* g_jsonKeyOrderDrift = nullptr;
#endif

void
CheckJsonKeyOrder([[maybe_unused]] const JsonObject& object, [[maybe_unused]] const JsonObjectKind* kind)
{
#if defined(NETDROP_CHECK_JSON_KEY_ORDER)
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
PrettifyJsonImpl(const IJsonValue& value, size_t depth)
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

		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			text += childIndent + std::wstring(String(key).Stringify()) + L": " + PrettifyJsonImpl(member, depth + 1);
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
			text += childIndent + PrettifyJsonImpl(array.GetAt(index), depth + 1);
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

std::wstring
SerializeCompactJsonImpl(const IJsonValue& value)
{
	if (value.ValueType() == JsonValueType::Object)
	{
		const auto object = value.GetObject();
		if (object.Size() == 0)
		{
			return L"{}";
		}

		const auto* kind = FindJsonObjectKind(object);
		CheckJsonKeyOrder(object, kind);

		std::wstring text = L"{";
		uint32_t index = 0;
		const auto append = [&](std::wstring_view key, const IJsonValue& member)
		{
			if (index > 0)
			{
				text += L',';
			}
			++index;
			text += std::wstring(String(key).Stringify()) + L':' + SerializeCompactJsonImpl(member);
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
		text += L'}';
		return text;
	}
	if (value.ValueType() == JsonValueType::Array)
	{
		const auto array = value.GetArray();
		if (array.Size() == 0)
		{
			return L"[]";
		}
		std::wstring text = L"[";
		for (uint32_t index = 0; index < array.Size(); ++index)
		{
			if (index > 0)
			{
				text += L',';
			}
			text += SerializeCompactJsonImpl(array.GetAt(index));
		}
		text += L']';
		return text;
	}
	return std::wstring(value.Stringify());
}
} // namespace

std::wstring
PrettifyJson(const IJsonValue& value, size_t depth)
{
	return PrettifyJsonImpl(value, depth);
}

std::wstring
SerializeCompactJson(const IJsonValue& value)
{
	return SerializeCompactJsonImpl(value);
}

#if defined(NETDROP_CHECK_JSON_KEY_ORDER)
void
SetJsonKeyOrderDriftSink(std::vector<std::wstring>* sink) noexcept
{
	g_jsonKeyOrderDrift = sink;
}
#endif
} // namespace EventJsonReportInternal

void
ValidateEventJsonLinesArguments(const std::vector<PCWSTR>& arguments)
{
	bool hasEventCommand = false;
	for (const auto* arg : arguments)
	{
		if (_wcsicmp(arg, L"-verbose") == 0)
		{
			continue;
		}
		if (_wcsicmp(arg, L"-wfp") == 0 || _wcsicmp(arg, L"-tcpip") == 0)
		{
			hasEventCommand = true;
			continue;
		}
		THROW_HR_MSG(E_INVALIDARG, "Unrecognized argument '%ls'; only -wfp, -tcpip, and -verbose are supported.", arg);
	}
	THROW_HR_IF_MSG(E_INVALIDARG, !hasEventCommand, "Specify at least one event source: -wfp and/or -tcpip.");
}
