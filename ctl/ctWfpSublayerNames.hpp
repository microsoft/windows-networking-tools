// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <algorithm>
#include <iterator>
#include <string>

#include <windows.h>
#include <fwpmu.h>
#include <wil/result.h>

namespace ctl::wfp
{
// additional internal sublayers
inline constexpr GUID IPXLAT_WFP_OUTBOUND_IPV4_SUBLAYER = {
    .Data1 = 0xd3e70856, .Data2 = 0xfc90, .Data3 = 0x4c0a, .Data4 = {0xb9, 0xb2, 0xa6, 0xf7, 0x3e, 0x20, 0xb5, 0xcc}};
inline constexpr GUID IPXLAT_WFP_INBOUND_IPV6_SUBLAYER = {
    .Data1 = 0xdfb035ca, .Data2 = 0xc2a7, .Data3 = 0x4684, .Data4 = {0x97, 0xb6, 0x4d, 0xbc, 0x57, 0xc6, 0x35, 0x90}};
inline constexpr GUID IPXLAT_WFP_FORWARD_IPV4_SUBLAYER = {
    .Data1 = 0x4351e497, .Data2 = 0x5d8b, .Data3 = 0x46bc, .Data4 = {0x86, 0xd9, 0xab, 0xcc, 0xdb, 0x86, 0x8d, 0x6d}};
inline constexpr GUID IPXLAT_WFP_OUTBOUND_ETHERNET_SUBLAYER = {
    .Data1 = 0x7ea20fed, .Data2 = 0x30e, .Data3 = 0x4db0, .Data4 = {0x85, 0xf9, 0x23, 0x4f, 0x9a, 0xf5, 0xab, 0x50}};
inline constexpr GUID FWPM_SUBLAYER_EDGE_TRAVERSAL_TEREDO_AUTHORIZATION = {
    .Data1 = 0x7b6b11f6, .Data2 = 0xcbb5, .Data3 = 0x433c, .Data4 = {0xae, 0x06, 0x6a, 0x4f, 0x00, 0x76, 0xe4, 0x9e}};
inline constexpr GUID MPSSVC_IPSEC_MM_RULE_SUBLAYER = // the constant MMRuleSublayerGuid in the firewall codebase
    {.Data1 = 0x9ba30013, .Data2 = 0xc84e, .Data3 = 0x47e5, .Data4 = {0xac, 0x6e, 0x1e, 0x1a, 0xed, 0x72, 0xfa, 0x69}};

inline const GUID BuiltInSublayers[] = {
    FWPM_SUBLAYER_RPC_AUDIT,
    FWPM_SUBLAYER_IPSEC_TUNNEL,
    FWPM_SUBLAYER_UNIVERSAL,
    FWPM_SUBLAYER_LIPS,
    FWPM_SUBLAYER_SECURE_SOCKET,
    FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD,
    FWPM_SUBLAYER_INSPECTION,
    FWPM_SUBLAYER_EDGE_TRAVERSAL, // previously called FWPM_SUBLAYER_TEREDO
    FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL,
    FWPM_SUBLAYER_IPSEC_DOSP,
    FWPM_SUBLAYER_TCP_TEMPLATES,
    FWPM_SUBLAYER_IPSEC_SECURITY_REALM,
    FWPM_SUBLAYER_MPSSVC_WSH,
    FWPM_SUBLAYER_MPSSVC_WF,
    FWPM_SUBLAYER_MPSSVC_QUARANTINE,
    FWPM_SUBLAYER_MPSSVC_EDP,
    FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS,
    FWPM_SUBLAYER_MPSSVC_APP_ISOLATION,
    IPXLAT_WFP_OUTBOUND_IPV4_SUBLAYER,
    IPXLAT_WFP_INBOUND_IPV6_SUBLAYER,
    IPXLAT_WFP_FORWARD_IPV4_SUBLAYER,
    IPXLAT_WFP_OUTBOUND_ETHERNET_SUBLAYER,
    FWPM_SUBLAYER_EDGE_TRAVERSAL_TEREDO_AUTHORIZATION,
    MPSSVC_IPSEC_MM_RULE_SUBLAYER};

inline bool
IsBuiltInSublayerKey(const GUID& subLayerKey) noexcept
{
    return std::ranges::find(BuiltInSublayers, subLayerKey) != std::end(BuiltInSublayers);
}

inline PCWSTR
BuiltInSublayerToString(const GUID& guid) noexcept
{
    if (guid == FWPM_SUBLAYER_RPC_AUDIT)
    {
        return L"FWPM_SUBLAYER_RPC_AUDIT";
    }
    if (guid == FWPM_SUBLAYER_IPSEC_TUNNEL)
    {
        return L"FWPM_SUBLAYER_IPSEC_TUNNEL";
    }
    if (guid == FWPM_SUBLAYER_UNIVERSAL)
    {
        return L"FWPM_SUBLAYER_UNIVERSAL";
    }
    if (guid == FWPM_SUBLAYER_LIPS)
    {
        return L"FWPM_SUBLAYER_LIPS";
    }
    if (guid == FWPM_SUBLAYER_SECURE_SOCKET)
    {
        return L"FWPM_SUBLAYER_SECURE_SOCKET";
    }
    if (guid == FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD)
    {
        return L"FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD";
    }
    if (guid == FWPM_SUBLAYER_INSPECTION)
    {
        return L"FWPM_SUBLAYER_INSPECTION";
    }
    if (guid == FWPM_SUBLAYER_EDGE_TRAVERSAL)
    {
        return L"FWPM_SUBLAYER_EDGE_TRAVERSAL";
    }
    if (guid == FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL)
    {
        return L"FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL";
    }
    if (guid == FWPM_SUBLAYER_IPSEC_DOSP)
    {
        return L"FWPM_SUBLAYER_IPSEC_DOSP";
    }
    if (guid == FWPM_SUBLAYER_TCP_TEMPLATES)
    {
        return L"FWPM_SUBLAYER_TCP_TEMPLATES";
    }
    if (guid == FWPM_SUBLAYER_IPSEC_SECURITY_REALM)
    {
        return L"FWPM_SUBLAYER_IPSEC_SECURITY_REALM";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_WSH)
    {
        return L"FWPM_SUBLAYER_MPSSVC_WSH";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_WF)
    {
        return L"FWPM_SUBLAYER_MPSSVC_WF";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_QUARANTINE)
    {
        return L"FWPM_SUBLAYER_MPSSVC_QUARANTINE";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_EDP)
    {
        return L"FWPM_SUBLAYER_MPSSVC_EDP";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS)
    {
        return L"FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS";
    }
    if (guid == FWPM_SUBLAYER_MPSSVC_APP_ISOLATION)
    {
        return L"FWPM_SUBLAYER_MPSSVC_APP_ISOLATION";
    }
    if (guid == IPXLAT_WFP_OUTBOUND_IPV4_SUBLAYER)
    {
        return L"IPXLAT_WFP_OUTBOUND_IPV4_SUBLAYER";
    }
    if (guid == IPXLAT_WFP_INBOUND_IPV6_SUBLAYER)
    {
        return L"IPXLAT_WFP_INBOUND_IPV6_SUBLAYER";
    }
    if (guid == IPXLAT_WFP_FORWARD_IPV4_SUBLAYER)
    {
        return L"IPXLAT_WFP_FORWARD_IPV4_SUBLAYER";
    }
    if (guid == IPXLAT_WFP_OUTBOUND_ETHERNET_SUBLAYER)
    {
        return L"IPXLAT_WFP_OUTBOUND_ETHERNET_SUBLAYER";
    }
    if (guid == FWPM_SUBLAYER_EDGE_TRAVERSAL_TEREDO_AUTHORIZATION)
    {
        return L"FWPM_SUBLAYER_EDGE_TRAVERSAL_TEREDO_AUTHORIZATION";
    }
    if (guid == MPSSVC_IPSEC_MM_RULE_SUBLAYER)
    {
        return L"MPSSVC_IPSEC_MM_RULE_SUBLAYER";
    }

    FAIL_FAST();
}

inline PCWSTR
TryGetBuiltInSublayerName(const GUID& subLayerKey) noexcept
{
    if (!IsBuiltInSublayerKey(subLayerKey))
    {
        return nullptr;
    }
    return BuiltInSublayerToString(subLayerKey);
}
} // namespace ctl::wfp
