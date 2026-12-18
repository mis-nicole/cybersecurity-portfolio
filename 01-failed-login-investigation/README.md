# Failed Login Investigation

Date: December 17, 2026

## Goal
Generate, detect and investigate repeated failed sign-ins on a Windows laptop using built-in logging, then document the findings like a SOC analyst.

## Tools
- PowerShell (CLI): created the test account, generated failed sign-ins, and queried event logs with `Get-WinEvent`
- Windows Event Viewer (GUI): filtered and reviewed Security log events

## Steps
1. Created a temporary local test account named `labtest` with `net user`.
2. Generated 5 failed interactive sign-ins by running `runas /user:labtest cmd` with an incorrect password (logon type 2).
3. Generated 5 failed network sign-ins with `net use` using an incorrect password (logon type 3).
4. The account locked out automatically. I unlocked it with `net user labtest /active:yes`.
5. Signed in successfully with the correct password.
6. Opened Event Viewer as administrator, went to Windows Logs → Security, and filtered for Event IDs `4625`, `4624` and `4740`.
7. Queried the failed sign-ins in PowerShell to compare time, account, logon type and status:
   `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 15`
8. Deleted the test account after collecting evidence.

## Findings

| Time (PM) | Event ID | Result |
|---|---|---|
| 10:49 – 10:57 | 4625 (x5) | Failed sign-ins for `labtest`, logon type 2 (interactive), wrong password |
| 10:59 – 11:06 | 4625 (x5) | Failed sign-ins for `labtest`, logon type 3 (network), wrong password |
| 11:06:58 | 4740 | `labtest` account locked out after the 10th failure |
| 11:10:51 | 4624 | Successful sign-in after the account was unlocked |

- Total failed attempts: 10, all against the same account
- Status: `0xc000006d` (logon failed)
- Sub status: `0xc000006a` (wrong password) on all 10 events

![Filtered event list](event-list.png)
![Failed sign-ins queried in PowerShell](event-details.png)

## Analysis
The log shows 10 failed sign-ins against a single account in about 18 minutes, using two different logon types, followed by an automatic lockout and then a successful sign-in once the account was unlocked. In a real environment, repeated failures on one account with the same wrong-password status could indicate password guessing, and a success right after a burst of failures could mean the attacker eventually got in. Here it was my own authorized test, so no real threat was present. The lockout on the 10th failure stopped further guessing, which shows why account lockout policies matter.

## Severity
**Low.** This was an authorized test on my own device with a temporary account.

## Recommendations
- Keep account lockout enabled to limit password guessing
- Use multi-factor authentication where available
- Alert on repeated 4625 events for the same account within a short window
- Investigate any 4624 success that follows a burst of failures, especially from an unknown source or after hours

## What I Learned
- A single account can generate failures through different logon types, so analysts should check the logon type to understand how someone tried to sign in.
- Counting events carefully matters: I ran 5 + 5 attempts, and the log showed exactly 10 events.
- Event Viewer is good for browsing and reading details, while PowerShell made it faster to compare all 10 failures in one table.

## Cleanup
Disconnected the network session and deleted the `labtest` account after collecting evidence.
