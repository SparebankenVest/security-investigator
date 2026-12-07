# Neural Override — AI-Orchestrated Telegram RAT (OpenRouter C2, SystemHelper Persistence) — Threat Hunts

**Created:** 2026-12-07  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceNetworkEvents, DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceRegistryEvents, DeviceEvents  
**Keywords:** Neural Override, Telegram bot C2, OpenRouter, LLM autopilot, Python RAT, SystemHelper, SystemHelperPeriodic, scada_commander.py, Set-MpPreference, bypass_av, key.enc, manybot.io, api.telegram.org, openrouter.ai, PyInstaller, NeuralOverride.exe  
**MITRE:** T1102, T1071.001, T1059.006, T1059.001, T1547.001, T1053.005, T1543.003, T1547.009, T1562.001, T1555.003, T1486, T1496, T1091  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Neural Override: AI-Orchestrated RAT With SCADA Tasking (Unit 42)](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)

---

## Threat Overview

Neural Override is a Python RAT family (six builds) controlled through a Telegram bot. Later builds call the OpenRouter LLM API to drive an autopilot loop. No actor is attributed. Capabilities include Defender evasion (`bypass_av()` running `Set-MpPreference`), Chrome credential theft, a ransomware routine (`key.enc`, `.encrypted`), an XMRig miner, SMB scanning, USB spreading (`autorun.inf`) and a SCADA module (`scada_commander.py --command shutdown`). Persistence is named `SystemHelper` across a Run key, scheduled tasks, a Windows service and Startup folder copies.

### TTP Summary

| Capability | TTP |
|---|---|
| C2 | Telegram bot API and manybot webhook; OpenRouter for AI tasking (T1102, T1071.001) |
| Execution | Python scripts and PyInstaller build (T1059.006) |
| Persistence | Run key, scheduled tasks `SystemHelper`/`SystemHelperPeriodic`, service, Startup folder (T1547.001, T1053.005, T1543.003, T1547.009) |
| Defense evasion | `Set-MpPreference` from the implant (T1562.001) |
| Credential access | Chrome Login Data theft (T1555.003) |
| Impact | Ransomware, mining (T1486, T1496) |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Telegram and OpenRouter are legitimate services** | Query 1 requires both from a Python process on one device; review the script path. |
| **`SystemHelper` is a generic name** | Queries 3 and 4 constrain to Python or System32/drivers/Temp locations. |
| **SHA-256 is often unpopulated in file events** | Query 2 also checks process and image-load events. |
| **Hash and handle lists rot** | Keep behavioral queries (1, 3, 4, 6) as the durable layer. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Python Process Contacting Telegram and OpenRouter](#query-1-python-process-contacting-telegram-and-openrouter) | Investigation | `DeviceNetworkEvents` |
| 2 | [Published SHA-256 Sweep](#query-2-published-sha-256-sweep) | Investigation | `DeviceFileEvents` + multi |
| 3 | [SystemHelper Persistence (Run Key and Scheduled Tasks)](#query-3-systemhelper-persistence-run-key-and-scheduled-tasks) | Detection | `DeviceEvents` + `DeviceRegistryEvents` |
| 4 | [SystemHelper Execution and SCADA Module Invocation](#query-4-systemhelper-execution-and-scada-module-invocation) | Investigation | `DeviceProcessEvents` |
| 5 | [Neural Override File Artifacts](#query-5-neural-override-file-artifacts) | Investigation | `DeviceFileEvents` |
| 6 | [Defender Tampering from Implant Processes](#query-6-defender-tampering-from-implant-processes) | Investigation | `DeviceProcessEvents` |
| 7 | [Manybot Webhook Contact](#query-7-manybot-webhook-contact) | Investigation | `DeviceNetworkEvents` |


## IOC Reference

IOCs are copied from the source article (defanged here). Telegram tokens and API keys are redacted in the source and omitted.

| Indicator | Type | Role |
|---|---|---|
| @Skibidi_16_bot (ID 7122631458) | Telegram bot | C2 bot |
| @Xakmee | Telegram account | Operator |
| manybot[.]io | Domain | Webhook |
| openrouter[.]ai/api/v1/chat/completions | URL | LLM endpoint |
| 7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e | SHA-256 | Build 1 |
| e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9 | SHA-256 | Build 2 |
| cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0 | SHA-256 | Build 3 |
| fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1 | SHA-256 | Build 4 |
| bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d | SHA-256 | Build 5 (NeuralOverride.exe) |
| 5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657 | SHA-256 | Build 6 |

---

## Query 1: Python Process Contacting Telegram and OpenRouter

**Purpose:** Finds devices where Python (or the PyInstaller build) talks to both the Telegram bot API and OpenRouter, the signature of the AI-driven C2 loop.  
**Severity:** High  
**MITRE:** T1102, T1071.001  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Python process using Telegram and OpenRouter on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device has a Python process contacting both api.telegram.org and openrouter.ai. Identify the script, isolate the device if unauthorised, and check for SystemHelper persistence."
adaptation_notes: "Row-level, projects DeviceId, DeviceName. Validated: 0 rows over 30 days (AH). Legitimate AI bots could match; review script path."
-->

```kql
let TG = DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "api.telegram.org"
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe", "pyw.exe", "NeuralOverride.exe")
| summarize TgCount = count(), Timestamp = max(Timestamp), ReportId = max(ReportId) by DeviceId, DeviceName;
let OR = DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "openrouter.ai"
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe", "pyw.exe", "NeuralOverride.exe")
| summarize OrCount = count() by DeviceId;
TG
| join kind=inner OR on DeviceId
| project Timestamp, DeviceId, DeviceName, TgCount, OrCount, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 2: Published SHA-256 Sweep

**Purpose:** Matches the six published build hashes across file, process and image-load events.  
**Severity:** High  
**MITRE:** T1059.006  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Known Neural Override hash observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file matching a published Neural Override build hash was observed. Isolate the device and collect the file."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). Hash list rots."
-->

```kql
let H = dynamic([
    "7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e",
    "e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9",
    "cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0",
    "fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1",
    "bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d",
    "5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 in (H) or InitiatingProcessSHA256 in (H)
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, SHA256, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 3: SystemHelper Persistence (Run Key and Scheduled Tasks)

**Purpose:** Detects the `SystemHelper` Run value and the `SystemHelper`/`SystemHelperPeriodic` scheduled tasks.  
**Severity:** High  
**MITRE:** T1547.001, T1053.005  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Neural Override SystemHelper persistence on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "SystemHelper persistence was created. Inspect the target script or binary, isolate the device, and remove persistence via the Defender portal live response."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH)."
-->

```kql
union DeviceRegistryEvents, DeviceEvents
| where Timestamp > ago(30d)
| where (ActionType == "RegistryValueSet"
        and RegistryKey endswith @"\Software\Microsoft\Windows\CurrentVersion\Run"
        and RegistryValueName =~ "SystemHelper"
        and RegistryValueData has_any ("python", "SystemHelper"))
    or (ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated")
        and AdditionalFields has_any ("SystemHelperPeriodic", "SystemHelper"))
| project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName,
    RegistryValueData, AdditionalFields, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 4: SystemHelper Execution and SCADA Module Invocation

**Purpose:** Finds the SCADA module command line, `SystemHelper` binaries, and service or task creation referencing `SystemHelper`.  
**Severity:** High  
**MITRE:** T1059.006, T1543.003  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Neural Override SystemHelper execution on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "SystemHelper or scada_commander activity observed. Review the process tree and isolate the device."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH)."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "scada_commander.py"
    or FileName in~ ("SystemHelper.exe", "SystemHelper.py")
    or (ProcessCommandLine has "SystemHelper" and ProcessCommandLine has_any ("schtasks", "sc create", "sc.exe create"))
    or (FileName =~ "SystemHelper.exe" and FolderPath has_any (@"\System32\drivers\", @"\Windows\Temp\"))
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 5: Neural Override File Artifacts

**Purpose:** Looks for created files named after the builds, persistence copies and the ransomware key file.  
**Severity:** Medium  
**MITRE:** T1486, T1547.009  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Neural Override file artifact created on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Neural Override artifact file was created. Confirm the source and isolate the device."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). key.enc is generic; review initiating process."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName in~ ("SystemHelper.exe", "SystemHelper.py", "SystemHelper_backup.py", "key.enc",
    "neural_override_v3.py", "neural_override_v9.py", "neural_override_v9.2.py",
    "neural_override_v9.3.py", "NeuralOverride.exe")
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 6: Defender Tampering from Implant Processes

**Purpose:** Detects `Set-MpPreference` launched by Python or SystemHelper/NeuralOverride processes (the `bypass_av()` routine).  
**Severity:** High  
**MITRE:** T1562.001  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Defender tampering from Python implant on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Defender preferences were modified by a Python or implant process. Isolate the device and review Defender configuration."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH)."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "Set-MpPreference"
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe", "pyw.exe", "SystemHelper.exe", "NeuralOverride.exe")
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.

---

## Query 7: Manybot Webhook Contact

**Purpose:** Sweeps for contact with the manybot webhook domain used for bot control.  
**Severity:** Medium  
**MITRE:** T1102  
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to manybot.io on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device contacted manybot.io, a bot webhook service used by Neural Override. Identify the initiating process."
adaptation_notes: "Row-level, projects Timestamp, DeviceId, DeviceName, ReportId. Validated: 0 rows over 30 days (AH). manybot.io is a legitimate service; review the process."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "manybot.io"
| project Timestamp, DeviceId, DeviceName, RemoteUrl, InitiatingProcessFileName, ReportId
| take 200
```

**Expected results:** 0 rows in an unaffected environment.
