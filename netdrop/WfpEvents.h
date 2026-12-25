// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <functional>
#include <string>

#include <winsock2.h>
#include <windows.h>
#include <fwpmtypes.h>

#include "EventRecords.h"

void
ListenForWfpNetEvents();

WfpEventHeaderRecord
CaptureWfpEventHeader(const FWPM_NET_EVENT5& net_event);
WfpIkeMmFailureDetail
CaptureWfpIkeMmFailure(const FWPM_NET_EVENT_IKEEXT_MM_FAILURE2& event);
WfpIkeQmFailureDetail
CaptureWfpIkeQmFailure(const FWPM_NET_EVENT_IKEEXT_QM_FAILURE1& event);
WfpIkeEmFailureDetail
CaptureWfpIkeEmFailure(const FWPM_NET_EVENT_IKEEXT_EM_FAILURE1& event);
WfpClassifyDropDetail
CaptureWfpClassifyDrop(const FWPM_NET_EVENT_CLASSIFY_DROP2& event);
WfpIpSecKernelDropDetail
CaptureWfpIpSecKernelDrop(const FWPM_NET_EVENT_IPSEC_KERNEL_DROP0& event);
WfpIpSecDosDropDetail
CaptureWfpIpSecDosDrop(const FWPM_NET_EVENT_IPSEC_DOSP_DROP0& event);
WfpClassifyAllowDetail
CaptureWfpClassifyAllow(const FWPM_NET_EVENT_CLASSIFY_ALLOW0& event);
WfpCapabilityDropDetail
CaptureWfpCapabilityDrop(const FWPM_NET_EVENT_CAPABILITY_DROP0& event);
WfpCapabilityAllowDetail
CaptureWfpCapabilityAllow(const FWPM_NET_EVENT_CAPABILITY_ALLOW0& event);
WfpClassifyDropMacDetail
CaptureWfpClassifyDropMac(const FWPM_NET_EVENT_CLASSIFY_DROP_MAC0& event);
WfpLpmPacketArrivalDetail
CaptureWfpLpmPacketArrival(const FWPM_NET_EVENT_LPM_PACKET_ARRIVAL0& event);
WfpEventDetails
CaptureWfpEventDetails(const FWPM_NET_EVENT5& net_event);
WfpClassifyDropContext
CaptureWfpClassifyDropContext(UINT64 filterId);
WfpEventRecord
CaptureWfpEvent(const FWPM_NET_EVENT5& net_event);

std::wstring
RenderWfpEventTypeConsole(FWPM_NET_EVENT_TYPE type);
std::wstring
RenderWfpEventHeaderConsole(const WfpEventHeaderRecord& header);
std::wstring
RenderWfpIkeMmFailureConsole(const WfpIkeMmFailureDetail& event);
std::wstring
RenderWfpIkeQmFailureConsole(const WfpIkeQmFailureDetail& event);
std::wstring
RenderWfpIkeEmFailureConsole(const WfpIkeEmFailureDetail& event);
std::wstring
RenderWfpClassifyDropConsole(const WfpClassifyDropDetail& event);
std::wstring
RenderWfpIpSecKernelDropConsole(const WfpIpSecKernelDropDetail& event);
std::wstring
RenderWfpIpSecDosDropConsole(const WfpIpSecDosDropDetail& event);
std::wstring
RenderWfpClassifyAllowConsole(const WfpClassifyAllowDetail& event);
std::wstring
RenderWfpCapabilityDropConsole(const WfpCapabilityDropDetail& event);
std::wstring
RenderWfpCapabilityAllowConsole(const WfpCapabilityAllowDetail& event);
std::wstring
RenderWfpClassifyDropMacConsole(const WfpClassifyDropMacDetail& event);
std::wstring
RenderWfpLpmPacketArrivalConsole(const WfpLpmPacketArrivalDetail& event);
std::wstring
RenderWfpEventDetailsConsole(const WfpEventDetails& details);
std::wstring
RenderWfpClassifyDropContextConsole(const WfpClassifyDropContext& context);
std::wstring
RenderWfpEventConsole(const WfpEventRecord& record);

class WfpEventSubscription
{
  public:
	using Callback = std::function<void(const FWPM_NET_EVENT5&)>;

	WfpEventSubscription() = default;
	~WfpEventSubscription() noexcept;

	WfpEventSubscription(const WfpEventSubscription&) = delete;
	WfpEventSubscription&
	operator=(const WfpEventSubscription&) = delete;
	WfpEventSubscription(WfpEventSubscription&&) = delete;
	WfpEventSubscription&
	operator=(WfpEventSubscription&&) = delete;

	HRESULT
	Start(Callback callback) noexcept;
	void
	Stop() noexcept;

  private:
	static void CALLBACK
	OnNetEvent(void* context, const FWPM_NET_EVENT5* event) noexcept;

	HANDLE m_eventsHandle{nullptr};
	Callback m_callback;
};

std::wstring
PrintNetEventType(const FWPM_NET_EVENT5* net_event);
std::wstring
PrintNetEventHeader(const FWPM_NET_EVENT5* net_event);

std::wstring
PrintNetEventIkeExtMmFailure(const FWPM_NET_EVENT_IKEEXT_MM_FAILURE2*);
std::wstring
PrintNetEventIkeExtQmFailure(const FWPM_NET_EVENT_IKEEXT_QM_FAILURE1*);
std::wstring
PrintNetEventIkeExtEmFailure(const FWPM_NET_EVENT_IKEEXT_EM_FAILURE1*);
std::wstring
PrintNetEventClassifyDrop(const FWPM_NET_EVENT_CLASSIFY_DROP2*);
std::wstring
PrintNetEventIpSecKernelDrop(const FWPM_NET_EVENT_IPSEC_KERNEL_DROP0*);
std::wstring
PrintNetEventIpSecDosDrop(const FWPM_NET_EVENT_IPSEC_DOSP_DROP0*);
std::wstring
PrintNetEventClassifyAllow(const FWPM_NET_EVENT_CLASSIFY_ALLOW0*);
std::wstring
PrintNetEventCapabilityDrop(const FWPM_NET_EVENT_CAPABILITY_DROP0*);
std::wstring
PrintNetEventCapabilityAllow(const FWPM_NET_EVENT_CAPABILITY_ALLOW0*);
std::wstring
PrintNetEventClassifyDropMac(const FWPM_NET_EVENT_CLASSIFY_DROP_MAC0*);
std::wstring
PrintNetEventLpmPacketArrival(const FWPM_NET_EVENT_LPM_PACKET_ARRIVAL0*);

inline std::wstring
PrintNetEventDetailedStruct(const FWPM_NET_EVENT5* net_event)
{
	return RenderWfpEventDetailsConsole(CaptureWfpEventDetails(*net_event));
}
