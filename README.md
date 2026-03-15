# Threat Hunt Report: The Buyer

**Hunt Name:** The Buyer
**Platform:** LOG(N) Pacific Cyber Range
**Hunt Period:** January 27, 2026 (simulated incident); Hunt window March 14–21, 2026
**Analyst:** Rich Vincent
**Verdict:** **CONFIRMED COMPROMISE** — Akira ransomware deployment, dual-host encryption
**ATT&CK Group:** G1024 (Akira)

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Environment Overview](#2-environment-overview)
3. [Attack Timeline](#3-attack-timeline)
4. [Full Attack Narrative (PICERL)](#4-full-attack-narrative-picerl)
5. [MITRE ATT&CK Mapping](#5-mitre-attck-mapping)
6. [Indicators of Compromise](#6-indicators-of-compromise)
7. [KQL Detection Queries](#7-kql-detection-queries-microsoft-sentinel)
8. [Recommendations](#8-recommendations)
9. [References](#9-references)

---

## 1. Executive Summary

On January 27, 2026, the Akira ransomware group executed a targeted intrusion against Ashford Sterling Recruitment (ASR), compromising two internal hosts: **AS-PC2** (an employee workstation) and **AS-SRV** (a domain server). The attack was conducted entirely over a single evening shift, lasting approximately 75 minutes from initial access to full encryption.

The threat actor gained initial access by abusing **AnyDesk** remote desktop software from IP **88.97.164.155**, connecting under the identity of user **David.Mitchell** on AS-PC2. From the Public user directory, the attacker deployed a batch-based kill script (`kill.bat`) to disable security tooling and modified the registry to suppress Windows Defender. Credential access was achieved by identifying the lsass named pipe, enabling credential material extraction without directly invoking Mimikatz.

The actor pivoted laterally to **AS-SRV** using the `as.srv.administrator` account, deploying a C2 beacon (`wsync.exe`) that phoned home to `sync.cloud-endpoint.net` (104.21.30.237 / 172.67.174.46). Internal network reconnaissance was performed using `scan.exe`, which surveyed hosts 10.1.0.154 and 10.1.0.183. Data was staged in `exfil_data.zip` via `st.exe` for exfiltration prior to encryption.

Ransomware payload `updater.exe` was deployed via PowerShell on AS-SRV, initiating file encryption at **22:18:33 UTC**. Encrypted files received the `.akira` extension. Volume Shadow Copies were deleted (`vssadmin delete shadows /all /quiet`) to prevent recovery. The ransom note was dropped by `updater.exe`, then removed by `clean.bat` as part of attacker cleanup. The victim ID assigned was **813R-QM3H-XX13**.

---

## 2. Environment Overview

| Host    | Role                     | OS        | Compromise Status       |
|---------|--------------------------|-----------|-------------------------|
| AS-PC1  | Employee workstation     | Windows   | Not compromised         |
| AS-PC2  | Employee workstation     | Windows   | **Initial access host** |
| AS-SRV  | Domain / file server     | Windows   | **Encrypted**           |

**Victim Organization:** Ashford Sterling Recruitment (fictional)
**Incident Date:** January 27, 2026
**Ransomware Family:** Akira
**Victim TOR Portal:** `http://akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad.onion`
**Victim ID:** `813R-QM3H-XX13`

---

## 3. Attack Timeline

All timestamps are UTC, January 27, 2026.

| UTC Time  | PICERL Phase       | Action                                                      | Host      | Key Evidence                              |
|-----------|--------------------|-------------------------------------------------------------|-----------|-------------------------------------------|
| ~21:00    | Initial Access     | AnyDesk connection established from 88.97.164.155           | AS-PC2    | AnyDesk relay: relay-0b975d23.net.anydesk.com |
| ~21:00    | Initial Access     | Attacker operating as David.Mitchell                        | AS-PC2    | User context in process events             |
| ~21:02    | Execution          | kill.bat executed from C:\Users\Public\                    | AS-PC2    | SHA256: 0e7da57d...                        |
| 21:03:42  | Defense Evasion    | Registry: DisableAntiSpyware set                            | AS-PC2    | HKLM\...Windows Defender key              |
| ~21:05    | Credential Access  | `tasklist \| findstr lsass` — lsass pipe identified         | AS-PC2    | \Device\NamedPipe\lsass                   |
| ~21:10    | Discovery          | scan.exe run — IPs 10.1.0.154, 10.1.0.183 enumerated       | AS-PC2    | SHA256: 26d57488...                        |
| ~21:15    | Lateral Movement   | Pivot to AS-SRV using as.srv.administrator                  | AS-SRV    | Credential from lsass dump                |
| ~21:20    | Command & Control  | wsync.exe deployed to C:\ProgramData\                      | AS-SRV    | Beacon → sync.cloud-endpoint.net          |
| ~21:20    | Command & Control  | wsync.exe SHA256 rotated (66b876c5 → 0072ca0d)             | AS-SRV    | Tamper-evident hash change                |
| ~21:25    | Execution          | bitsadmin + Invoke-WebRequest used to stage tools           | AS-SRV    | LOLBIN abuse                              |
| ~21:30    | Collection         | st.exe creates exfil_data.zip                               | AS-SRV    | SHA256: 512a1f4e...                        |
| ~22:15    | Impact (Pre)       | `vssadmin delete shadows /all /quiet` executed              | AS-SRV    | VSS destruction                           |
| 22:18:33  | Impact             | updater.exe begins file encryption (.akira extension)       | AS-SRV    | SHA256: e609d070...; started via powershell.exe |
| ~22:20    | Impact             | Ransom note dropped by updater.exe                          | AS-SRV    | Note later deleted by clean.bat           |
| ~22:25    | Cleanup            | clean.bat removes ransom note and artifacts                 | AS-SRV    | Attacker anti-forensics                   |

---

## 4. Full Attack Narrative (PICERL)

### P — Preparation (Attacker Pre-Positioning)

Prior to the intrusion, the Akira threat actor staged command-and-control infrastructure using cloud-fronted domains designed to blend with legitimate CDN traffic:

- **Payload domain:** `sync.cloud-endpoint.net`
- **Staging domain:** `cdn.cloud-endpoint.net`
- **C2 IPs:** `104.21.30.237`, `172.67.174.46` (Cloudflare-fronted)

The use of Cloudflare IP space is a deliberate operational security technique — traffic to these IPs appears to originate from a major CDN provider, making network-level blocking risky without domain-level controls. The domain names mimic cloud synchronization services, further evading casual inspection.

---

### I — Initial Access / Identification

**Vector: AnyDesk Remote Desktop Abuse**

The threat actor gained entry through AnyDesk, a legitimate remote desktop application widely used in enterprise environments. AnyDesk operates by routing connections through relay servers, allowing connections that bypass traditional firewall controls.

| Attribute        | Value                                |
|------------------|--------------------------------------|
| Attacker IP      | 88.97.164.155                        |
| AnyDesk Relay    | relay-0b975d23.net.anydesk.com       |
| Compromised User | David.Mitchell                       |
| Access Host      | AS-PC2                               |
| Working Dir      | C:\Users\Public\                     |

It is unclear whether the attacker purchased AnyDesk credentials ("The Buyer" theme suggests initial access brokerage), or whether David.Mitchell was socially engineered into granting access. The Public directory was used as the working directory — a common attacker technique to avoid writing to user-profile directories that may be more closely monitored.

---

### C — Containment/Defense Evasion

**Step 1: Security Tool Termination (kill.bat)**

The first post-access action was execution of `kill.bat` from `C:\Users\Public\`. This batch file is designed to enumerate and terminate endpoint security processes — a characteristic Akira pre-encryption step.

| Attribute | Value                                                              |
|-----------|--------------------------------------------------------------------|
| Filename  | kill.bat                                                           |
| SHA256    | 0e7da57d92eaa6bda9d0bbc24b5f0827250aa42f295fd056ded50c6e3c3fb96c |
| Location  | C:\Users\Public\                                                   |
| Purpose   | Terminate AV/EDR processes                                         |

**Step 2: Registry-Based Defender Suppression**

At **21:03:42 UTC**, the attacker wrote a registry key to disable Windows Defender's anti-spyware engine:

```
HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware = 1
```

This is a policy-level override that survives individual process kills and persists across the session. The exact timestamp (21:03:42) was captured in registry audit events.

**Step 3: LOLBIN Tool Delivery**

Subsequent tool payloads were downloaded using two built-in Windows mechanisms:
- **bitsadmin** (Background Intelligent Transfer Service) — used to download files silently in the background
- **Invoke-WebRequest** (PowerShell cmdlet) — used for additional HTTP-based file retrieval

Using built-in OS tools ("Living Off The Land Binaries") avoids the need to drop additional downloaders that might trigger AV signatures.

---

### E — Exploitation: Credential Access & Lateral Movement

**Credential Access — lsass Named Pipe**

Rather than directly injecting into lsass or using Mimikatz (which carries high AV detection risk), the attacker used a subtler technique: querying the lsass process via its named pipe interface.

```cmd
tasklist | findstr lsass
```

This revealed the named pipe handle `\Device\NamedPipe\lsass`, which was then used to extract credential material — NTLM hashes or Kerberos tickets — without triggering common lsass dump detections. This technique reflects Akira's evolution toward detection-resistant credential harvesting.

**Network Discovery (scan.exe)**

Internal network enumeration was performed using a custom scanner:

| Attribute     | Value            |
|---------------|------------------|
| Filename      | scan.exe         |
| SHA256        | 26d57488...      |
| Hosts Found   | 10.1.0.154, 10.1.0.183 |

**Lateral Movement to AS-SRV**

Using credentials obtained from lsass, the attacker authenticated to **AS-SRV** as `as.srv.administrator` — a domain or local administrator account on the server. This provided the privileged access needed to deploy ransomware.

**C2 Beacon (wsync.exe)**

A beacon was deployed to `C:\ProgramData\` on AS-SRV, connecting outbound to the pre-staged C2 infrastructure.

| Attribute         | Value                          |
|-------------------|--------------------------------|
| Filename          | wsync.exe                      |
| Original SHA256   | 66b876c5...                    |
| Replaced SHA256   | 0072ca0d...                    |
| Beacon target     | sync.cloud-endpoint.net        |
| Deploy location   | C:\ProgramData\                |

The SHA256 hash rotation (from 66b876c5 to 0072ca0d) indicates the attacker replaced the initial beacon with an updated or repacked version — possibly to evade hash-based detection triggered by the first deployment.

---

### R — Recovery Prevention

Before deploying ransomware, the attacker ensured recovery would be impossible by destroying Volume Shadow Copies — Windows' built-in backup mechanism:

```cmd
vssadmin delete shadows /all /quiet
```

This single command removes all VSS snapshots across all drives, silently (`/quiet`), with no possibility of restoration from local backups. Without VSS and without offline backups, organizations face full ransom demands to recover data.

---

### L — Last Stage: Exfiltration & Impact

**Data Staging and Exfiltration**

Prior to encryption (consistent with Akira's double-extortion model), data was collected and archived:

| Attribute    | Value          |
|--------------|----------------|
| Tool         | st.exe         |
| SHA256       | 512a1f4e...    |
| Archive Name | exfil_data.zip |

The archive `exfil_data.zip` was staged for exfiltration to Akira's infrastructure. In double-extortion attacks, this data is threatened for public release on the Akira leak site if the ransom is not paid.

**Ransomware Deployment**

The final payload was deployed via PowerShell on AS-SRV:

| Attribute         | Value                                                    |
|-------------------|----------------------------------------------------------|
| Ransomware binary | updater.exe                                              |
| SHA256            | e609d070...                                              |
| Deployed via      | powershell.exe                                           |
| Encryption start  | **22:18:33 UTC, January 27, 2026**                       |
| Extension added   | `.akira`                                                 |
| Ransom note       | Dropped by updater.exe (later deleted by clean.bat)      |
| Victim ID         | 813R-QM3H-XX13                                           |
| TOR portal        | akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad.onion |

The "updater.exe" filename is a deliberate social engineering / evasion choice — it masquerades as a routine system update process. The use of `powershell.exe` as the parent process is consistent with Akira's documented TTPs.

**Post-Encryption Cleanup**

`clean.bat` was executed after encryption to delete the ransom note and other attacker artifacts, an anti-forensics step to complicate incident response. Despite this, sufficient evidence remained in event logs and EDR telemetry for full reconstruction.

---

## 5. MITRE ATT&CK Mapping

**Threat Group:** [G1024 — Akira](https://attack.mitre.org/groups/G1024/)

| Tactic              | Technique ID  | Technique Name                                      | Evidence                                              |
|---------------------|---------------|-----------------------------------------------------|-------------------------------------------------------|
| Initial Access      | T1133         | External Remote Services                            | AnyDesk connection from 88.97.164.155                |
| Execution           | T1059.001     | PowerShell                                          | powershell.exe used to launch updater.exe            |
| Execution           | T1059.003     | Windows Command Shell                               | kill.bat, clean.bat executed via cmd.exe             |
| Persistence         | T1547         | Boot/Logon Autostart (registry modification)        | DisableAntiSpyware registry write at 21:03:42        |
| Defense Evasion     | T1562.001     | Impair Defenses: Disable or Modify Tools            | kill.bat terminates security processes               |
| Defense Evasion     | T1562.006     | Impair Defenses: Indicator Blocking (registry)      | DisableAntiSpyware disables Defender scanning        |
| Defense Evasion     | T1197          | BITS Jobs                                           | bitsadmin used to download payloads                  |
| Defense Evasion     | T1036.005     | Masquerading: Match Legitimate Name or Location     | wsync.exe, updater.exe — legitimate-looking names    |
| Credential Access   | T1003.001     | OS Credential Dumping: LSASS Memory                 | tasklist + \Device\NamedPipe\lsass                   |
| Discovery           | T1046          | Network Service Discovery                           | scan.exe — 10.1.0.154, 10.1.0.183                    |
| Discovery           | T1057          | Process Discovery                                   | tasklist \| findstr lsass                            |
| Lateral Movement    | T1021.001     | Remote Services: Remote Desktop Protocol            | AnyDesk relay-based lateral movement                 |
| Lateral Movement    | T1078          | Valid Accounts                                      | as.srv.administrator used on AS-SRV                  |
| Collection          | T1560.001     | Archive Collected Data: Archive via Utility         | st.exe creates exfil_data.zip                        |
| Command & Control   | T1102          | Web Service                                         | C2 via Cloudflare-fronted sync.cloud-endpoint.net    |
| Exfiltration        | T1041          | Exfiltration Over C2 Channel                        | exfil_data.zip staged for upload via C2 beacon       |
| Impact              | T1490          | Inhibit System Recovery                             | vssadmin delete shadows /all /quiet                  |
| Impact              | T1486          | Data Encrypted for Impact                           | updater.exe — .akira extension, start 22:18:33 UTC   |
| Impact              | T1070.004     | File Deletion                                       | clean.bat removes ransom note and artifacts          |

---

## 6. Indicators of Compromise

### IP Addresses

| IP Address      | Role                              | Context                          |
|-----------------|-----------------------------------|----------------------------------|
| 88.97.164.155   | Attacker / Initial Access IP      | AnyDesk source IP, AS-PC2        |
| 104.21.30.237   | C2 IP (Cloudflare)                | sync.cloud-endpoint.net resolved |
| 172.67.174.46   | C2 IP (Cloudflare)                | sync.cloud-endpoint.net resolved |
| 10.1.0.154      | Internal target (scanned)         | scan.exe enumeration             |
| 10.1.0.183      | Internal target (scanned)         | scan.exe enumeration             |

### Domains

| Domain                                | Role                  |
|---------------------------------------|-----------------------|
| sync.cloud-endpoint.net               | C2 / payload domain   |
| cdn.cloud-endpoint.net                | Staging domain        |
| relay-0b975d23.net.anydesk.com        | AnyDesk relay node    |

### File Hashes (SHA256)

| Filename      | SHA256 (partial)                                                   | Role                                  |
|---------------|---------------------------------------------------------------------|---------------------------------------|
| kill.bat      | 0e7da57d92eaa6bda9d0bbc24b5f0827250aa42f295fd056ded50c6e3c3fb96c   | Security tool killer                  |
| wsync.exe (v1)| 66b876c5...                                                         | C2 beacon (initial)                   |
| wsync.exe (v2)| 0072ca0d...                                                         | C2 beacon (replaced/repacked)         |
| scan.exe      | 26d57488...                                                         | Internal network scanner              |
| st.exe        | 512a1f4e...                                                         | Data staging / exfil tool             |
| updater.exe   | e609d070...                                                         | Akira ransomware payload              |

### File System Artifacts

| Artifact           | Location            | Notes                              |
|--------------------|---------------------|------------------------------------|
| kill.bat           | C:\Users\Public\    | Executed at ~21:02 UTC             |
| wsync.exe          | C:\ProgramData\     | C2 beacon; hash rotated in place   |
| scan.exe           | C:\Users\Public\ (likely) | Network scanner               |
| st.exe             | C:\ProgramData\ (likely)  | Data staging tool             |
| updater.exe        | C:\ProgramData\ (likely)  | Ransomware; launched via PowerShell|
| exfil_data.zip     | C:\ProgramData\ (likely)  | Staged archive                |
| clean.bat          | C:\Users\Public\ (likely) | Cleanup script                |

### Registry Keys

| Key Path                                                                      | Value Name            | Data | Timestamp  |
|-------------------------------------------------------------------------------|-----------------------|------|------------|
| HKLM\SOFTWARE\Policies\Microsoft\Windows Defender                             | DisableAntiSpyware    | 1    | 21:03:42 UTC |

### Named Pipes

| Pipe Name                    | Context                           |
|------------------------------|-----------------------------------|
| \Device\NamedPipe\lsass      | lsass credential access channel   |

### File Extension

| Extension | Context                         |
|-----------|---------------------------------|
| .akira    | Encrypted file marker; applied starting 22:18:33 UTC |

### Victim Identifiers

| Field       | Value                                                                          |
|-------------|--------------------------------------------------------------------------------|
| Victim ID   | 813R-QM3H-XX13                                                                 |
| TOR Portal  | http://akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad.onion         |

---

## 7. KQL Detection Queries (Microsoft Sentinel)

All queries target Microsoft Sentinel with the Defender for Endpoint Device* tables or Windows Security Events.

### Q1 — AnyDesk Relay Connections

```kql
// Detect connections to AnyDesk relay infrastructure
DeviceNetworkEvents
| where RemoteUrl contains "anydesk.com"
    or RemoteUrl contains "relay-"
| project TimeGenerated, DeviceName, InitiatingProcessFileName,
          RemoteIP, RemoteUrl, RemotePort
| order by TimeGenerated desc
```

### Q2 — LSASS Named Pipe Access

```kql
// Detect process access to lsass named pipe - credential access indicator
DeviceEvents
| where ActionType == "NamedPipeEvent"
    and AdditionalFields contains "lsass"
| project TimeGenerated, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AdditionalFields
| order by TimeGenerated desc
```

```kql
// Detect lsass enumeration via tasklist
DeviceProcessEvents
| where FileName == "tasklist.exe"
    or (FileName == "cmd.exe" and ProcessCommandLine contains "findstr"
        and ProcessCommandLine contains "lsass")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated desc
```

### Q3 — VSS Deletion (Anti-Recovery)

```kql
// Detect Volume Shadow Copy deletion - critical ransomware pre-encryption step
DeviceProcessEvents
| where (FileName == "vssadmin.exe" and ProcessCommandLine contains "delete shadows")
    or (FileName == "wmic.exe" and ProcessCommandLine contains "shadowcopy delete")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated desc
```

### Q4 — Ransomware Payload Execution (wsync.exe / updater.exe)

```kql
// Detect known Akira payload filenames
DeviceProcessEvents
| where FileName in~ ("wsync.exe", "updater.exe", "st.exe", "scan.exe", "kill.bat", "clean.bat")
    or (ProcessCommandLine contains "wsync" or ProcessCommandLine contains "updater.exe")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessAccountName, FolderPath
| order by TimeGenerated desc
```

### Q5 — BITS / Invoke-WebRequest LOLBin Download Activity

```kql
// Detect LOLBIN-based download activity used for payload staging
DeviceProcessEvents
| where (FileName == "bitsadmin.exe" and ProcessCommandLine contains "/transfer")
    or (FileName == "powershell.exe" and ProcessCommandLine has_any ("Invoke-WebRequest", "iwr", "wget", "curl")
        and ProcessCommandLine has_any ("http", "https"))
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated desc
```

### Q6 — .akira Extension File Creation

```kql
// Detect creation of files with .akira ransomware extension
DeviceFileEvents
| where ActionType == "FileCreated"
    and FileName endswith ".akira"
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    FileCount = count(),
    SampleFiles = make_set(FileName, 5)
  by DeviceName, InitiatingProcessFileName
| order by FileCount desc
```

---

## 8. Recommendations

The following controls, mapped to observed attack gaps, are recommended to prevent or detect a similar intrusion:

1. **Restrict Unauthorized Remote Access Tools (AnyDesk/TeamViewer)**
   - Implement application allowlisting to block unauthorized remote desktop tools.
   - If AnyDesk is required, enforce organization-managed accounts with MFA and audit logging.
   - Block AnyDesk relay domains (`*.anydesk.com`) at the perimeter for non-exempt hosts.
   - *Gap addressed: T1133 — AnyDesk was the attacker's entry point.*

2. **Enforce Local Administrator Password Solution (LAPS)**
   - Deploy Microsoft LAPS to randomize local administrator passwords per-host.
   - This prevents the `as.srv.administrator` credential used in lateral movement from being valid across multiple hosts.
   - *Gap addressed: T1078 — shared local admin credential enabled lateral movement.*

3. **Protect Volume Shadow Copies**
   - Enable VSS protection via Windows Server Backup or a dedicated backup agent with immutable snapshots.
   - Consider Azure Backup with soft-delete enabled for cloud-hosted VMs.
   - Alert on `vssadmin delete` or `wmic shadowcopy delete` commands.
   - *Gap addressed: T1490 — VSS deletion eliminated recovery options.*

4. **Harden lsass Against Credential Dumping**
   - Enable **LSA Protection** (`RunAsPPL`) to prevent unauthorized process access to lsass.
   - Enable **Credential Guard** on supported hardware.
   - Create detection rules for named pipe access to `\Device\NamedPipe\lsass`.
   - *Gap addressed: T1003.001 — lsass named pipe enabled credential extraction.*

5. **Block LOLBIN Abuse for Downloads**
   - Use AppLocker or Windows Defender Application Control (WDAC) to restrict `bitsadmin.exe` to SYSTEM/service contexts.
   - Monitor and alert on `Invoke-WebRequest` in PowerShell with external URLs, especially when launched from unusual parent processes.
   - *Gap addressed: T1197 — bitsadmin and Invoke-WebRequest used to stage tools.*

6. **Implement Network-Level C2 Detection**
   - Block or inspect traffic to newly registered domains or domains with low reputation.
   - Enforce DNS filtering (e.g., Cisco Umbrella, Cloudflare Gateway) to block `sync.cloud-endpoint.net` and `cdn.cloud-endpoint.net`.
   - Alert on internal hosts making outbound connections to Cloudflare IPs (104.21.0.0/16, 172.67.0.0/16) on non-standard ports.
   - *Gap addressed: T1102 — Cloudflare-fronted C2 blended with legitimate traffic.*

7. **Enable PowerShell Constrained Language Mode and Logging**
   - Enable Script Block Logging, Module Logging, and Transcription to capture full PowerShell execution.
   - Deploy PowerShell Constrained Language Mode on non-admin hosts.
   - *Gap addressed: T1059.001 — PowerShell used to launch ransomware payload.*

8. **Implement a Formal Incident Response Plan with Offline Backups**
   - Maintain 3-2-1 backup strategy: 3 copies, 2 media types, 1 offsite/offline.
   - Offline or immutable backups are the primary recovery mechanism when VSS is destroyed.
   - Test backup restoration quarterly.

---

## 9. References

- [MITRE ATT&CK — G1024 Akira](https://attack.mitre.org/groups/G1024/)
- [MITRE ATT&CK — T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK — T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- [CISA Advisory AA23-187A — Akira Ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a)
- [LOG(N) Pacific Cyber Range](https://www.skool.com/cyber-range)
- Threat Hunt Platform: LOG(N) Pacific, "The Buyer" — March 2026

---

*Report authored by Rich Vincent | Analyst for "The Buyer" threat hunt, LOG(N) Pacific Cyber Range | March 2026*
