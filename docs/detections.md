# Detection catalog

| Rule | Trigger | Severity | ATT&CK hypothesis | Common false positives / limits |
|---|---|---|---|---|
| AUTH-001 | At least five failed logins for the same host/account/source in the trailing five minutes, with no case in that window | High | T1110 | Expired passwords, broken service credentials. Streaming event-time policy; late events do not trigger retrospective rescans. Not a Windows Security log collector. |
| IAM-001 | Caller supplies a privilege-change event | Medium | T1098 | Approved administration. Review indicator; not proof that permissions actually changed. |
| EXEC-001 | PowerShell/pwsh process with `-enc`, `-EncodedCommand` or `-e` followed by a value | High | T1059.001 | Legitimate administrative automation. Limited argument forms; does not decode payloads, validate Base64 or detect every PowerShell abbreviation. |
| FILE-001 | Normalized file-change event, including Sysmon ID 11 | Low | Unmapped | Installer/user activity. Sysmon 11 is file creation/overwrite evidence, not comprehensive content integrity monitoring. |
| INTEL-001 | Exact IP/domain/SHA256 match against an unexpired local indicator | High | Unmapped | Stale or low-confidence intelligence. Requires human provenance review. No subdomain expansion or historical rescans. |
| WAZUH-001 | Forwarded Wazuh 4.x alert level at least 7 | Medium; High at level 12+ | Forwarded from upstream if available | This forwards an upstream detection; it is not an independently confirmed threat. No Wazuh 5.x finding schema is implemented. |

The engine uses occurred timestamps where supplied, normalized to UTC. Events without timestamps receive ingestion time after database serialization. Received time is separately retained. Future event timestamps beyond five minutes and timezone-free timestamps are rejected. Sysmon seven-digit fractional seconds and Wazuh compact offsets are normalized for Python 3.8 compatibility.

The login window is inclusive. The event currently arriving can see stored events at or before its timestamp; older arrivals do not cause existing later events to be reevaluated. This limitation is explicitly tested. Counts and suppression are scoped to source, preventing simulations from combining with collector telemetry.

A successful login does not reset the failed-login window. Suspicious-script labels alone do not trigger EXEC-001: process image and command evidence must match. No action blocks accounts, kills processes, changes firewall rules or performs containment.
