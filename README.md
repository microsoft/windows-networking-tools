# Windows Networking Tools
This includes a variety of tools for managing networks and configurations on Windows devices, as well as tools demonstrating how to use relevant Networking APIs.

Binaries for latest sources are now available: https://github.com/microsoft/windows-networking-tools/tree/master/LatestBuilds


* **FwDiagnose**
  * This tool diagnoses Windows Firewall rules across all 10 policy stores, inspects installed app packages and AppContainers, analyzes Windows Filtering Platform (WFP) filters/callouts/sublayers/providers, and supports structured JSON output and interactive rule cleanup.
  * See [FwDiagnose/README.md](FwDiagnose/README.md) for usage, command-line options, JSON schemas, and architecture.

* **NetDrop**
  * This tool captures live Windows Filtering Platform (WFP) net events (`-wfp`) and TCP/IP ETW drop/security events (`-tcpip`) with structured JSON (`-json`) and JSON Lines (`-jsonl`) output.
  * See [NetDrop/README.md](NetDrop/README.md) for usage, command-line options, and JSON schemas.

* **MigrateIpProperties**
  * This tool migrates IPv4 and IPv6 interface properties, static IP addresses, and routes across `PersistentStore` and `ActiveStore` from one network interface to another using WMI/CIM (`MSFT_NetIP*` classes).

* **SetNetworkCategory**
  * This tool programmatically changes the Network Category (Firewall Profile) of the currently connected networks to either Public or Private.
  * It also demonstrates how to use the INetworkListManager APIs using modern C++, greatly simplifying the COM coding requirements. (https://docs.microsoft.com/en-us/windows/win32/api/netlistmgr/nn-netlistmgr-inetworklistmanager)

* **PrintConnectionProfiles**
  * This tool programmatically enumerates all the profiles on the device and prints all properties of the profile.
  * It also demonstrates how to use the Windows.Networking.NetworkInformation WinRT APIs using modern C++, greatly simplifying WinRT coding requirements. (https://docs.microsoft.com/en-us/uwp/api/Windows.Networking.Connectivity.NetworkInformation)

* **MultipathLatencyAnalyzer**
  * This tool measure Wi-Fi network performances with a focus on WLAN secondary interfaces (DualSTA feature)
  * It also demonstrate how to enable and use a secondary WLAN interface using the Wlan API (https://docs.microsoft.com/en-us/windows/win32/api/wlanapi/) and modern C++.

# Contributing

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit https://cla.opensource.microsoft.com.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.
