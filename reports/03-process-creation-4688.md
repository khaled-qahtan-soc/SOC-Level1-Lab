# Report 03 — Process Creation (4688) & End-to-End Command-Line Visibility

- Date: 2026-12-26
- Endpoint: Windows 11 Pro 25H2 (<LAB-HOST>, Agent 001)
- Scope: OS Auditing → Agent ossec.conf → Wazuh Findings

## Objective
Enable full command-line logging for Event ID 4688 (A new process has been created) and verify every hop of the telemetry pipeline.

## Step 1 — Local Windows Verification
Enabled Include command line in process creation events via gpedit.msc, refreshed policy, and executed cmd.exe /c "echo SOC_4688_TEST" from an elevated PowerShell session.

Captured locally via Get-WinEvent (Security log):
- TimeCreated: 12/26/2026 8:34:52 PM | RecordId: 1665481
- Creator Subject: <LAB-USER> (<LAB-HOST>), SID: S-1-5-21-<REDACTED>-1001, Logon ID: 0x<REDACTED>
- Parent Process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe (0x46d0)
- New Process: C:\Windows\System32\cmd.exe (0x6528)
- Process Command Line: "C:\WINDOWS\system32\cmd.exe" /c "echo SOC_4688_TEST"
- Token Elevation Type: TokenElevationTypeFull (2) (UAC Elevated token)
- Mandatory Label: S-1-16-12288 (High Mandatory Level)

## Step 2 — Wazuh Findings Search & Agent Config Audit
Searching SOC_4688_TEST inside Threat Hunting → Findings returned No results. To rule out agent-side filtering, inspected C:\Program Files (x86)\ossec-agent\ossec.conf:
- Channel: <location>Security</location>
- Format: <log_format>eventchannel</log_format>
- Excluded Event IDs (13): 5145, 5156, 5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152, 5157
- Result: 4688 is not excluded (distinct from 4690).

## Step 3 — Confirming 4688 Delivery in Wazuh
Confirmed end-to-end delivery by inspecting another 4688 alert inside Wazuh (RecordId: 1665744, event.dataset: security):
- Windows Time (UTC): 2026-12-26T18:22:49.9086052Z
- **Wazuh @timestamp (UTC+3):** 2026-12-26 @ 21:22:53.544513302
- Observed Latency: ~3.6 seconds
- Indices: _index: .ds-wazuh-findings-v5-system-activity-000001 | event.index: .ds-wazuh-events-v5-system-activity-000001
- Context: S-1-5-18 (SYSTEM, 0x3e7), TokenElevationTypeDefault (1), MandatoryLabel=S-1-16-16384 (System Mandatory Level)
- Both **process.command_line and process.args** arrived complete and parsed inside Wazuh.

## Token Elevation Comparison
| RecordId | Context | Token Elevation Type | Mandatory Label |
| :--- | :--- | :--- | :--- |
| 1665481 | <LAB-USER> (Run as administrator) | TokenElevationTypeFull (2) (Elevated) | S-1-16-12288 (High) |
| 1665744 | S-1-5-18 (SYSTEM / 0x3e7) | TokenElevationTypeDefault (1) (Full) | S-1-16-16384 (System) |

## Key Takeaway
The pipeline delivers 4688 events with full command-line context rapidly. Benign echo commands typically do not appear in Findings because default Wazuh rules suppress routine process creation noise — demonstrating why custom detection rules are required to alert on suspicious command lines and parent-child chains (e.g., Office spawning cmd.exe or powershell.exe).
