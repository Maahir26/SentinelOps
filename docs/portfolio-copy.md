# SentinelOps portfolio copy

## Résumé

**SentinelOps | Security Detection and Incident Triage Lab**  
Python, SQLite, JavaScript, PowerShell, Sysmon, Wazuh

- Built a local security operations dashboard and authenticated Python API with six detection rules, evidence-linked incidents, investigation history, and JSON case export.
- Implemented Sysmon XML and Wazuh JSON ingestion with UTC normalization, event deduplication, and checkpointed replay. Verified the backend and HTTP workflows with 37 passing automated tests.
- Validated an isolated Windows-to-Wazuh lab with native Sysmon process and file events. Matched a real Wazuh alert to the originating Sysmon record and replayed the three exported records into SentinelOps to verify three cases.

## LinkedIn project description

I built SentinelOps to practice the engineering behind security monitoring and incident triage. It normalizes Sysmon and Wazuh telemetry, applies six detection rules, and preserves the source evidence, investigation history, and resolution for each case.

In an isolated Windows lab, I generated benign Sysmon process and file events and verified that Wazuh alerted on the same process record. I replayed the exported records into SentinelOps over authenticated localhost HTTP, which produced three cases. All 37 automated tests passed, and I verified the dashboard workflow in Chrome.
