// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <string>

#include <windows.h>
#include <fwpmu.h>

namespace ctl::wfp
{
inline std::string
LayerToString(const GUID& layerGuid)
{
    if (layerGuid == FWPM_LAYER_INBOUND_IPPACKET_V4)
    {
        return "FWPM_LAYER_INBOUND_IPPACKET_V4";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_IPPACKET_V4_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_IPPACKET_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_IPPACKET_V6)
    {
        return "FWPM_LAYER_INBOUND_IPPACKET_V6";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_IPPACKET_V6_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_IPPACKET_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_IPPACKET_V4)
    {
        return "FWPM_LAYER_OUTBOUND_IPPACKET_V4";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_IPPACKET_V4_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_IPPACKET_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_IPPACKET_V6)
    {
        return "FWPM_LAYER_OUTBOUND_IPPACKET_V6";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_IPPACKET_V6_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_IPPACKET_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_IPFORWARD_V4)
    {
        return "FWPM_LAYER_IPFORWARD_V4";
    }
    if (layerGuid == FWPM_LAYER_IPFORWARD_V4_DISCARD)
    {
        return "FWPM_LAYER_IPFORWARD_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_IPFORWARD_V6)
    {
        return "FWPM_LAYER_IPFORWARD_V6";
    }
    if (layerGuid == FWPM_LAYER_IPFORWARD_V6_DISCARD)
    {
        return "FWPM_LAYER_IPFORWARD_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_TRANSPORT_V4)
    {
        return "FWPM_LAYER_INBOUND_TRANSPORT_V4";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_TRANSPORT_V6)
    {
        return "FWPM_LAYER_INBOUND_TRANSPORT_V6";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_TRANSPORT_V4)
    {
        return "FWPM_LAYER_OUTBOUND_TRANSPORT_V4";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_TRANSPORT_V4_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_TRANSPORT_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_TRANSPORT_V6)
    {
        return "FWPM_LAYER_OUTBOUND_TRANSPORT_V6";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_STREAM_V4)
    {
        return "FWPM_LAYER_STREAM_V4";
    }
    if (layerGuid == FWPM_LAYER_STREAM_V4_DISCARD)
    {
        return "FWPM_LAYER_STREAM_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_STREAM_V6)
    {
        return "FWPM_LAYER_STREAM_V6";
    }
    if (layerGuid == FWPM_LAYER_STREAM_V6_DISCARD)
    {
        return "FWPM_LAYER_STREAM_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_DATAGRAM_DATA_V4)
    {
        return "FWPM_LAYER_DATAGRAM_DATA_V4";
    }
    if (layerGuid == FWPM_LAYER_DATAGRAM_DATA_V4_DISCARD)
    {
        return "FWPM_LAYER_DATAGRAM_DATA_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_DATAGRAM_DATA_V6)
    {
        return "FWPM_LAYER_DATAGRAM_DATA_V6";
    }
    if (layerGuid == FWPM_LAYER_DATAGRAM_DATA_V6_DISCARD)
    {
        return "FWPM_LAYER_DATAGRAM_DATA_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_ICMP_ERROR_V4)
    {
        return "FWPM_LAYER_INBOUND_ICMP_ERROR_V4";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_ICMP_ERROR_V4_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_ICMP_ERROR_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_ICMP_ERROR_V6)
    {
        return "FWPM_LAYER_INBOUND_ICMP_ERROR_V6";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_ICMP_ERROR_V6_DISCARD)
    {
        return "FWPM_LAYER_INBOUND_ICMP_ERROR_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4)
    {
        return "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6)
    {
        return "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6_DISCARD)
    {
        return "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4)
    {
        return "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4_DISCARD)
    {
        return "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6)
    {
        return "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6_DISCARD)
    {
        return "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_LISTEN_V4)
    {
        return "FWPM_LAYER_ALE_AUTH_LISTEN_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_LISTEN_V4_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_LISTEN_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_LISTEN_V6)
    {
        return "FWPM_LAYER_ALE_AUTH_LISTEN_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_LISTEN_V6_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_LISTEN_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
    {
        return "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)
    {
        return "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_CONNECT_V4)
    {
        return "FWPM_LAYER_ALE_AUTH_CONNECT_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_CONNECT_V6)
    {
        return "FWPM_LAYER_ALE_AUTH_CONNECT_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_AUTH_CONNECT_V6_DISCARD)
    {
        return "FWPM_LAYER_ALE_AUTH_CONNECT_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4)
    {
        return "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_DISCARD)
    {
        return "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6)
    {
        return "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_DISCARD)
    {
        return "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_DISCARD";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET)
    {
        return "FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET)
    {
        return "FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE)
    {
        return "FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE)
    {
        return "FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE";
    }
    if (layerGuid == FWPM_LAYER_INGRESS_VSWITCH_ETHERNET)
    {
        return "FWPM_LAYER_INGRESS_VSWITCH_ETHERNET";
    }
    if (layerGuid == FWPM_LAYER_EGRESS_VSWITCH_ETHERNET)
    {
        return "FWPM_LAYER_EGRESS_VSWITCH_ETHERNET";
    }
    if (layerGuid == FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V4)
    {
        return "FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V4";
    }
    if (layerGuid == FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V6)
    {
        return "FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V6";
    }
    if (layerGuid == FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V4)
    {
        return "FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V4";
    }
    if (layerGuid == FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V6)
    {
        return "FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V6";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_TRANSPORT_FAST)
    {
        return "FWPM_LAYER_INBOUND_TRANSPORT_FAST";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_TRANSPORT_FAST)
    {
        return "FWPM_LAYER_OUTBOUND_TRANSPORT_FAST";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE_FAST)
    {
        return "FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE_FAST";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE_FAST)
    {
        return "FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE_FAST";
    }
    if (layerGuid == FWPM_LAYER_IPSEC_KM_DEMUX_V4)
    {
        return "FWPM_LAYER_IPSEC_KM_DEMUX_V4";
    }
    if (layerGuid == FWPM_LAYER_IPSEC_KM_DEMUX_V6)
    {
        return "FWPM_LAYER_IPSEC_KM_DEMUX_V6";
    }
    if (layerGuid == FWPM_LAYER_IPSEC_V4)
    {
        return "FWPM_LAYER_IPSEC_V4";
    }
    if (layerGuid == FWPM_LAYER_IPSEC_V6)
    {
        return "FWPM_LAYER_IPSEC_V6";
    }
    if (layerGuid == FWPM_LAYER_IKEEXT_V4)
    {
        return "FWPM_LAYER_IKEEXT_V4";
    }
    if (layerGuid == FWPM_LAYER_IKEEXT_V6)
    {
        return "FWPM_LAYER_IKEEXT_V6";
    }
    if (layerGuid == FWPM_LAYER_RPC_UM)
    {
        return "FWPM_LAYER_RPC_UM";
    }
    if (layerGuid == FWPM_LAYER_RPC_EPMAP)
    {
        return "FWPM_LAYER_RPC_EPMAP";
    }
    if (layerGuid == FWPM_LAYER_RPC_EP_ADD)
    {
        return "FWPM_LAYER_RPC_EP_ADD";
    }
    if (layerGuid == FWPM_LAYER_RPC_PROXY_CONN)
    {
        return "FWPM_LAYER_RPC_PROXY_CONN";
    }
    if (layerGuid == FWPM_LAYER_RPC_PROXY_IF)
    {
        return "FWPM_LAYER_RPC_PROXY_IF";
    }
    if (layerGuid == FWPM_LAYER_KM_AUTHORIZATION)
    {
        return "FWPM_LAYER_KM_AUTHORIZATION";
    }
    if (layerGuid == FWPM_LAYER_NAME_RESOLUTION_CACHE_V4)
    {
        return "FWPM_LAYER_NAME_RESOLUTION_CACHE_V4";
    }
    if (layerGuid == FWPM_LAYER_NAME_RESOLUTION_CACHE_V6)
    {
        return "FWPM_LAYER_NAME_RESOLUTION_CACHE_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_RELEASE_V4)
    {
        return "FWPM_LAYER_ALE_RESOURCE_RELEASE_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_RESOURCE_RELEASE_V6)
    {
        return "FWPM_LAYER_ALE_RESOURCE_RELEASE_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4)
    {
        return "FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6)
    {
        return "FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)
    {
        return "FWPM_LAYER_ALE_CONNECT_REDIRECT_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_CONNECT_REDIRECT_V6)
    {
        return "FWPM_LAYER_ALE_CONNECT_REDIRECT_V6";
    }
    if (layerGuid == FWPM_LAYER_ALE_BIND_REDIRECT_V4)
    {
        return "FWPM_LAYER_ALE_BIND_REDIRECT_V4";
    }
    if (layerGuid == FWPM_LAYER_ALE_BIND_REDIRECT_V6)
    {
        return "FWPM_LAYER_ALE_BIND_REDIRECT_V6";
    }
    if (layerGuid == FWPM_LAYER_STREAM_PACKET_V4)
    {
        return "FWPM_LAYER_STREAM_PACKET_V4";
    }
    if (layerGuid == FWPM_LAYER_STREAM_PACKET_V6)
    {
        return "FWPM_LAYER_STREAM_PACKET_V6";
    }
    if (layerGuid == FWPM_LAYER_INBOUND_RESERVED2)
    {
        return "FWPM_LAYER_INBOUND_RESERVED2";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V4)
    {
        return "FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V4";
    }
    if (layerGuid == FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V6)
    {
        return "FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V6";
    }

    constexpr GUID FWPM_LAYER_ALE_ACCEPT_REDIRECT_V4 = {
        .Data1 = 0x29243AF8,
        .Data2 = 0xECAF,
        .Data3 = 0x4436,
        .Data4 = {0xA4, 0x4E, 0xF9, 0xFB, 0x70, 0x70, 0xAA, 0x04}};
    if (layerGuid == FWPM_LAYER_ALE_ACCEPT_REDIRECT_V4)
    {
        return "FWPM_LAYER_ALE_ACCEPT_REDIRECT_V4";
    }
    constexpr GUID FWPM_LAYER_ALE_ACCEPT_REDIRECT_V6 = {
        .Data1 = 0xC9809347,
        .Data2 = 0x218F,
        .Data3 = 0x4B7F,
        .Data4 = {0xA7, 0x42, 0xB2, 0x81, 0xA3, 0xF6, 0x31, 0xB4}};
    if (layerGuid == FWPM_LAYER_ALE_ACCEPT_REDIRECT_V6)
    {
        return "FWPM_LAYER_ALE_ACCEPT_REDIRECT_V6";
    }
    return "<< UNKNOWN LAYER >>";
}
} // namespace ctl::wfp
