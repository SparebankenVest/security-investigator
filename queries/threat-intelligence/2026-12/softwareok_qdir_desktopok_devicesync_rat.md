# SoftwareOK Supply Chain — Trojanized Q-Dir/DesktopOK, DeviceSync Python RAT and Native Backdoors — Threat Hunts

**Created:** 2026-12-07  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceNetworkEvents, DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceRegistryEvents, DeviceEvents  
**Keywords:** SoftwareOK, Q-Dir, DesktopOK, trojanized installer, supply chain, DeviceSync, VmBaseTool, Python RAT, py_client_b2_dll.py, py_client_dsv2.py, DeviceSyncUpdate_b2, MicrosoftEdge_dcntel, KKKD.PluginHost, winhost.exe, backgroundTask.exe, backgroundTaskHost.exe, 7zr.exe, c1a2.top, cloudfronts.top, ports 9876 9092 3660  
**MITRE:** T1195.002, T1059.006, T1059.001, T1059.003, T1547.001, T1053.005, T1518, T1057, T1071.001, T1105, T1559  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor (2026-12-02)](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)

---

## Threat Overview

Trojanized Q-Dir and DesktopOK (SoftwareOK) installers deliver a Python-based RAT (the "DeviceSync" agent, VmBaseTool 5.17.6) plus native backdoors. The installer chain fetches `7zr.exe` and Python agent archives from staging infrastructure, unpacks them under `ProgramData\Microsoft\DeviceSync`, and persists through a Run value (`DeviceSyncUpdate_b2`) and a scheduled task (`MicrosoftEdge_dcntel`). The Python agent (`py_client_b2_dll.py`, `py_client_dsv2.py`) performs AI-assisted reconnaissance through shells, and native backdoors (`KKKD.PluginHost.*`, `winhost.exe`, `backgroundTask.exe`, `backgroundTaskHost.exe`) communicate over ports 9876/9092 with a loopback component on 3660. The article attributes the activity to no named actor.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Trojanized Q-Dir/DesktopOK installers (T1195.002) |
| Execution | Python agent from `\DeviceSync\`; cmd and PowerShell children (T1059.006, T1059.001, T1059.003) |
| Ingress tool transfer | `7zr.exe` and agent archives from staging host (T1105) |
| Persistence | Run value `DeviceSyncUpdate_b2`; scheduled task `MicrosoftEdge_dcntel` (T1547.001, T1053.005) |
| Discovery | Software and process enumeration via shells (T1518, T1057) |
| Command and control | HTTPS to published domains and IPs; ports 9876/9092; loopback 3660 (T1071.001, T1559) |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Q-Dir and DesktopOK are legitimate tools** | Hunt the artifacts (DeviceSync paths, hashes, persistence names, child processes), not the product names. |
| **SHA-256 is usually unpopulated in `DeviceFileEvents`** | Query 2 also matches process and image-load events, where hashes are more reliable. |
| **Ports 9876/9092 have legitimate uses** | Query 8 restricts to public destinations from ProgramData, Public or AppData paths. |
| **Command-line keyword hunts match analyst shells** | Check the initiating process before escalating. |
| **Hash and infrastructure lists rot** | Keep behavioral queries (3 to 8) as the durable layer. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Connections to SoftwareOK Campaign Infrastructure](#query-1-connections-to-softwareok-campaign-infrastructure) | Investigation | `DeviceNetworkEvents` |
| 2 | [Published SHA-256 Sweep](#query-2-published-sha-256-sweep) | Investigation | — |
| 3 | [DeviceSync Python Agent Execution](#query-3-devicesync-python-agent-execution) | Investigation | `DeviceProcessEvents` |
| 4 | [DeviceSync Persistence (Run Key and Scheduled Task)](#query-4-devicesync-persistence-run-key-and-scheduled-task) | Detection | `DeviceEvents` + `DeviceRegistryEvents` |
| 5 | [Shells Spawned by the DeviceSync Python Agent](#query-5-shells-spawned-by-the-devicesync-python-agent) | Investigation | `DeviceProcessEvents` |
| 6 | [Native Backdoor Artifacts (KKKD PluginHost, winhost, backgroundTask)](#query-6-native-backdoor-artifacts-kkkd-pluginhost-winhost-backgroundtask) | Investigation | `DeviceProcessEvents` |
| 7 | [Installer Chain (7zr, DeviceSync Folder, SoftwareOK Child Processes)](#query-7-installer-chain-7zr-devicesync-folder-softwareok-child-processes) | Investigation | `DeviceProcessEvents` |
| 8 | [Agent and Backdoor Network Behavior](#query-8-agent-and-backdoor-network-behavior) | Investigation | `DeviceNetworkEvents` |


## IOC Reference

IOCs are copied from the source article (defanged here). Refresh from current Microsoft TI before relying on sweeps.

| Indicator | Type | Role |
|---|---|---|
| mail[.]c1a2[.]top | Domain | Staging host |
| cloudfronts[.]top | Domain | Campaign infrastructure |
| hxxps://mail[.]c1a2[.]top/dl/7zr.exe | URL | 7zr download |
| hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent.7z | URL | Python agent archive |
| 8[.]210[.]69[.]51 | IPv4 | C2, ports 9876/9092 |
| 47[.]238[.]130[.]37 | IPv4 | C2, port 443 |
| 8[.]210[.]203[.]136 | IPv4 | C2, port 443 |
| 47[.]239[.]64[.]37 | IPv4 | C2, ports 7006/7007 |
| 8[.]210[.]20[.]147 | IPv4 | C2, port 443 |
| 47[.]238[.]75[.]255 | IPv4 | Associated infrastructure |
| 47[.]238[.]204[.]139 | IPv4 | Associated infrastructure |
| 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8 | SHA-256 | Q-Dir |
| 8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48 | SHA-256 | Q-Dir |
| cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a | SHA-256 | Q-Dir |
| d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a | SHA-256 | Q-Dir |
| 7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d | SHA-256 | Q-Dir |
| 1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0 | SHA-256 | Q-Dir |
| c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422 | SHA-256 | Q-Dir |
| 551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d | SHA-256 | Q-Dir |
| 7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48 | SHA-256 | Q-Dir |
| b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84 | SHA-256 | Q-Dir |
| ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3 | SHA-256 | DesktopOK |
| c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90 | SHA-256 | DesktopOK |
| f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec | SHA-256 | DesktopOK |
| 8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04 | SHA-256 | DesktopOK |
| 5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a | SHA-256 | DesktopOK |
| bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99 | SHA-256 | DesktopOK |
| 393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83 | SHA-256 | DesktopOK |
| ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2 | SHA-256 | DesktopOK |
| 1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d | SHA-256 | dsv2 runtime installer |
| b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924 | SHA-256 | dsv2 console installer |
| ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6 | SHA-256 | b2 agent archive |
| 2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55 | SHA-256 | dsv2 agent archive |
| 2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c | SHA-256 | VmBaseTool Python agent |
| 288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c | SHA-256 | winhost.exe |
| be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44 | SHA-256 | backgroundTask.exe |
| 7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c | SHA-256 | backgroundTaskHost.exe |
| efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1 | SHA-256 | KKKD worker (winhost) |
| 4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535 | SHA-256 | KKKD worker (backgroundTask) |

---

## Query 1: Connections to SoftwareOK Campaign Infrastructure

**Purpose:** Direct sweep for the published domains and IPs. A clean result means no endpoint contacted them in the window.  
**Severity:** High  
**MITRE:** T1071.001, T1105  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to SoftwareOK campaign infrastructure on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device contacted infrastructure tied to the trojanized SoftwareOK (Q-Dir/DesktopOK) campaign. Isolate the device, identify the initiating process, check for the DeviceSync folder and persistence, and review recently installed SoftwareOK tools."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Direct IOC match, low noise; the IOC list rots, so refresh periodically."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("c1a2.top", "cloudfronts.top")
    or RemoteIP in ("8.210.69.51", "47.238.130.37", "8.210.203.136", "47.239.64.37",
        "8.210.20.147", "47.238.75.255", "47.238.204.139")
| project Timestamp, DeviceId, DeviceName, RemoteUrl, RemoteIP, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment. Any row warrants triage of the initiating process.

---

## Query 2: Published SHA-256 Sweep

**Purpose:** Matches the published installer, archive and backdoor hashes across file, process and image-load events.  
**Severity:** High  
**MITRE:** T1195.002  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Known SoftwareOK campaign file hash observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file matching a published SoftwareOK campaign hash was observed. Isolate the device, collect the file, and review how the Q-Dir or DesktopOK installer was obtained."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Hash list rots; trojanized installers can be rebuilt."
-->

```kql
let AllHashes = dynamic([
    "434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8",
    "8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48",
    "cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a",
    "d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a",
    "7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d",
    "1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0",
    "c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422",
    "551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d",
    "7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48",
    "b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84",
    "ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3",
    "c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90",
    "f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec",
    "8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04",
    "5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a",
    "bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99",
    "393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83",
    "ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2",
    "1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d",
    "b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924",
    "ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6",
    "2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55",
    "2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c",
    "288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c",
    "be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44",
    "7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c",
    "efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1",
    "4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535"]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 in (AllHashes) or InitiatingProcessSHA256 in (AllHashes)
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessSHA256, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 3: DeviceSync Python Agent Execution

**Purpose:** Python launched from a `\DeviceSync\` folder, or command lines naming the agent scripts.  
**Severity:** High  
**MITRE:** T1059.006  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "DeviceSync Python agent executed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Python ran from a DeviceSync folder or loaded a known agent script. Isolate the device, preserve the folder, and review the installer that dropped it."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Python rows exist in the tenant (telemetry confirmed), none from DeviceSync paths."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where (FileName in~ ("python.exe", "pythonw.exe") and FolderPath contains @"\DeviceSync\")
    or ProcessCommandLine has_any ("py_client_b2_dll.py", "py_client_dsv2.py")
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 4: DeviceSync Persistence (Run Key and Scheduled Task)

**Purpose:** Run value `DeviceSyncUpdate_b2` and scheduled task `MicrosoftEdge_dcntel`.  
**Severity:** High  
**MITRE:** T1547.001, T1053.005  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "SoftwareOK DeviceSync persistence created on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Run value or scheduled task matching the SoftwareOK DeviceSync persistence was created. Isolate the device and inspect the referenced command and files."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Registry and scheduled-task events are present in the tenant."
-->

```kql
union DeviceRegistryEvents, DeviceEvents
| where Timestamp > ago(30d)
| where (ActionType == "RegistryValueSet"
        and RegistryKey endswith @"\Software\Microsoft\Windows\CurrentVersion\Run"
        and RegistryValueName == "DeviceSyncUpdate_b2")
    or (ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated")
        and AdditionalFields has "MicrosoftEdge_dcntel")
| project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName,
    RegistryValueData, AdditionalFields, InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 5: Shells Spawned by the DeviceSync Python Agent

**Purpose:** cmd, PowerShell or pwsh children of Python running from `\DeviceSync\` (AI-assisted reconnaissance).  
**Severity:** High  
**MITRE:** T1059.001, T1059.003, T1518, T1057  
<!-- cd-metadata
cd_ready: false
adaptation_notes: "Validated: 0 rows over 30 days (AH). Overlaps Query 3 (parent path); kept as an investigation query to review the reconnaissance command lines. Fold into Query 3 for CD if needed."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where InitiatingProcessFolderPath contains @"\DeviceSync\"
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine,
    InitiatingProcessCommandLine, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 6: Native Backdoor Artifacts (KKKD PluginHost, winhost, backgroundTask)

**Purpose:** KKKD PluginHost processes and markers, and the backdoor drop paths.  
**Severity:** High  
**MITRE:** T1195.002, T1559  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "SoftwareOK native backdoor artifact on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A process or file matching the SoftwareOK native backdoor was observed. Isolate the device and collect the binary."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Path-based matches on generic names like backgroundTask.exe are restricted to Users\\Public and Temp locations."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName startswith "KKKD.PluginHost."
    or ProcessCommandLine has_any ("master#plugin-1009", "__KKKD_PUBIP__")
    or FolderPath endswith @"\Temp\winhost.exe"
    or FolderPath endswith @"\Users\Public\backgroundTask.exe"
    or FolderPath endswith @"\Users\Public\backgroundTaskHost.exe"
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 7: Installer Chain (7zr, DeviceSync Folder, SoftwareOK Child Processes)

**Purpose:** `7zr.exe` in Public or ProgramData, `ProgramData\Microsoft\DeviceSync` on a command line, or Q-Dir/DesktopOK spawning extraction or script tools.  
**Severity:** Medium  
**MITRE:** T1195.002, T1105  
<!-- cd-metadata
cd_ready: false
adaptation_notes: "Validated: 0 rows over 30 days (AH). Q-Dir and DesktopOK spawning tools can occur legitimately in some environments; triage, do not auto-alert."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where (FileName =~ "7zr.exe" and (FolderPath contains @"\Users\Public\" or FolderPath contains @"\ProgramData\"))
    or ProcessCommandLine contains @"ProgramData\Microsoft\DeviceSync"
    or (InitiatingProcessFileName has_any ("Q-Dir", "DesktopOK")
        and FileName in~ ("7zr.exe", "python.exe", "powershell.exe", "cmd.exe", "curl.exe"))
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 8: Agent and Backdoor Network Behavior

**Purpose:** Python network activity from `\DeviceSync\`, public connections on 9876/9092 from user-writable paths, and loopback port 3660.  
**Severity:** Medium  
**MITRE:** T1071.001, T1559  
<!-- cd-metadata
cd_ready: false
adaptation_notes: "Validated: 0 rows over 30 days (AH). Tenant has 32 events on ports 9876/9092 and 2 on 3660 from other, unrelated processes, so the path restrictions matter. Triage only."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where (InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
        and InitiatingProcessFolderPath contains @"\DeviceSync\")
    or (ActionType == "ConnectionSuccess" and RemotePort in (9876, 9092)
        and RemoteIPType == "Public"
        and (InitiatingProcessFolderPath contains @"\ProgramData\"
            or InitiatingProcessFolderPath contains @"\Users\Public\"
            or InitiatingProcessFolderPath contains @"\AppData\"))
    or (LocalIP in ("127.0.0.1", "::1") and LocalPort == 3660)
| project Timestamp, DeviceId, DeviceName, RemoteIP, RemotePort, LocalPort,
    InitiatingProcessFileName, InitiatingProcessFolderPath, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## General Tuning Notes

1. **IOC refresh.** Domains, IPs and hashes rotate. Keep Queries 3 to 8 as the durable behavioral layer.
2. **Inventory first.** Identify hosts with Q-Dir or DesktopOK installed and prioritize them.
3. **Telemetry gaps.** SHA-256 may be missing on file events; Query 2 also covers process and image-load events.
4. **CD-readiness.** Queries 1, 2, 3, 4 and 6 are `cd_ready: true`; Queries 5, 7 and 8 are `cd_ready: false` with notes. All eight were executed in Advanced Hunting; none returned campaign activity.
5. **Remediation.** Isolate through Defender, remove the DeviceSync folder and persistence after evidence collection, and reinstall SoftwareOK tools from verified sources.

---

## References

- Microsoft Threat Intelligence — [Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
- MITRE ATT&CK — [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
