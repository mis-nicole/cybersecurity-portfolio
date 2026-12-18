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
Between 10:49 PM and 11:06 PM, the Security log recorded 10 failed sign-ins (Event ID 4625) for the account labtest. Five failures used logon type 2 (interactive) and five used logon type 3 (network), and every event had the same sub status, 0xc000006a, which means a wrong password for a valid account. The account was then locked out at 11:06:58 PM (Event ID 4740), on the 10th failure, and a successful sign-in (Event ID 4624) followed at 11:10:51 PM after I unlocked it. In a real environment, this pattern could indicate password guessing, because repeated wrong passwords against one valid account in a short window is how guessing attacks look, and a success right after could mean the attacker got in. In this case I know it was harmless because I ran every attempt myself, on my own device, using a temporary account I created and deleted. If this were a real alert, I would first check where the attempts came from and whether other accounts were targeted, then review what the account did after the 11:10:51 PM sign-in, and reset the password and escalate if the activity wasn't authorized.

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
