# sentinel-identity-detections

Six KQL queries for the identity attacks that actually happen: password spray, spray that worked, MFA fatigue, mailbox rules that forward mail out, new OAuth consent grants, and legacy authentication that skips MFA.

These are starting points for a Sentinel or Defender XDR workspace, written to be read and tuned rather than imported and trusted. Each file starts with the table it uses, what it finds, and what to change before you turn it on.

## The queries

| File | What it finds | Table |
| --- | --- | --- |
| `01-password-spray.kql` | One address failing against many accounts inside 15 minutes | SigninLogs |
| `02-spray-then-success.kql` | The same address succeeding after a run of failures. This is the one worth a ticket | SigninLogs |
| `03-mfa-fatigue.kql` | One account declining MFA push after push (ResultType 500121) | SigninLogs |
| `04-inbox-rule-forwarding.kql` | A mailbox rule that forwards, redirects, hides or deletes mail | OfficeActivity |
| `05-oauth-consent-grant.kql` | A new consent grant, service principal or delegated permission | AuditLogs |
| `06-legacy-auth.kql` | IMAP, POP, SMTP and other clients that ignore MFA | SigninLogs |

## How to use them

1. Open **Logs** in the workspace, paste one query, and run it over a week you already have. Every query has a `TimeGenerated > ago(...)` filter, so it costs one scan of that window, not the whole retention.
2. Look at what comes back before you change any threshold. Most tenants get spray noise from shared egress addresses and helpdesk-driven MFA declines, and the right answer is usually a threshold or an exclusion, not a rule.
3. When a query is quiet for a week and the logic still looks right, save it as a scheduled analytics rule with an entity mapping on the account and the address.
4. Keep the tuning note at the top of each file accurate when you change the query. The next person reads that first.

## What these are not

- **They have never been run against a real tenant.** They were written from the documented table schemas, checked for syntax and cost patterns, and nothing more. Expect to fix a column name in your environment before the first one runs clean.
- **They are not tuned.** Every threshold in the files is a starting point chosen from the shape of the attack, not from your data. A number that works in one tenant will be noisy in another.
- **They do not cover every identity attack.** No token theft, no impossible travel, no device-code phishing, no privileged role changes. Six queries is a start, not a detection library.
- **They are not a replacement for Conditional Access.** A rule that tells you about legacy authentication is worth less than blocking it.
- **They will produce false positives.** Password spray catches shared NATs, MFA fatigue catches people who tap the wrong button, and consent grants catch every legitimate app rollout. That is the work: tune them against your own environment.

## Checking the queries

Every query in this repo passes [kql-lint](https://github.com/cloudshift360-eg/kql-lint) with no findings, which means it has a time filter, no bare `join` without a kind, no `project *`, and no wildcard used with `==`. That is a floor for cost and correctness, not proof the detection is right.

```bash
python3 kqllint.py *.kql
```

## Notes on the fields

The column names come from the documented schemas at the time of writing: `SigninLogs` (`UserPrincipalName`, `IPAddress`, `ResultType`, `ClientAppUsed`, `AppDisplayName`, `Location`), `OfficeActivity` (`Operation`, `UserId`, `ClientIP`, `Parameters`), and `AuditLogs` (`OperationName`, `InitiatedBy`, `TargetResources`, `Result`). Microsoft changes these, and a workspace with a custom connector will have different ones. If a query errors on a column, check the schema before changing the logic.

---

Written while doing security-operations work: https://www.fiverr.com/cloudshift360
