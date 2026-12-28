# Report 02 — Audit Policy Changes (4719) & Persistence via Local Group Policy

- Date: 2026-12-26
- Endpoint: Windows 11 Pro 25H2 (<LAB-HOST>, Agent 001)
- Event / Alert: 4719 — Audit or logging policy changed - <LAB-HOST>$
- Verdict: Benign True Positive (BTP)

## Issue Discovered
After enabling 5 audit subcategories via auditpol /set (bringing total enabled subcategories to 8), executing gpupdate /force immediately generated **5 simultaneous Audit or logging policy changed - <LAB-HOST>$ alerts** in Wazuh at 20:34:00.8 (local time, UTC+3).

Running auditpol /get /category:* | Select-String "Success|Failure" afterward confirmed that the 5 policies had reverted, leaving only 3 active:
- Retained (3): Logon (Success and Failure), Logoff (Success), Process Creation (Success)
- Reverted (5): Account Lockout, Special Logon, Audit Policy Change, Security Group Management, User Account Management

## Root Cause
auditpol /set modifies the runtime audit state without writing to Local Group Policy (gpedit.msc). Inspecting System Audit Policies - Local Group Policy Object confirmed that Account Management and Policy Change were Not configured, and Audit Account Lockout / Audit Special Logon under Logon/Logoff were Not Configured. When gpupdate /force ran (likely mirroring periodic policy refreshes by the machine account <LAB-HOST>$), Windows re-applied the local policy baseline and wiped the temporary auditpol changes.

## Permanent Fix Applied
Configured the 5 missing subcategories permanently inside gpedit.msc:
Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy Configuration → System Audit Policies - Local Group Policy Object

- Logon/Logoff: Audit Account Lockout (Success), Audit Special Logon (Success)
- Policy Change: Audit Audit Policy Change (Success and Failure)
- Account Management: Audit Security Group Management (Success), Audit User Account Management (Success and Failure)

## Persistence Verification
Ran gpupdate /force followed immediately by auditpol /get /category:* | Select-String "Success|Failure". Both Computer Policy and User Policy updates succeeded, and all 8 subcategories remained active:

| Subcategory | Final Setting |
| :--- | :--- |
| Logon | Success and Failure |
| Logoff | Success |
| Account Lockout | Success |
| Special Logon | Success |
| Process Creation | Success |
| Audit Policy Change | Success and Failure |
| Security Group Management | Success |
| User Account Management | Success and Failure |

## Analyst Takeaway
Enabling Success and Failure on both Audit Policy Change and User Account Management captures both successful and failed tampering or account-management attempts. Persisting rules in Group Policy prevents silent telemetry loss across policy refreshes and explains recurring SYSTEM-initiated 4719 bursts.
