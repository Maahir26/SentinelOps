# SentinelOps

SentinelOps is a local security operations lab for detection and incident triage. It normalizes Sysmon XML and Wazuh 4.x alert JSON, applies six detection rules, and stores source evidence and investigation history in SQLite.

![SentinelOps dashboard populated with synthetic simulation and replay records](evidence/dashboard.png)

## Try the demo on Windows

From the extracted project folder, run:

~~~powershell
.\scripts\start.ps1
~~~

Open [the local dashboard](http://127.0.0.1:8000). Copy the token from `.runtime/api-token.txt` into the connection form, then select **Generate simulation**. Open an incident to review the source evidence, assign an owner, record a resolution, and export the case as JSON. The standard-library server uses the local Python installation and binds to loopback.

The optional FastAPI transport uses the same router and database. Install the listed dependencies with `.\scripts\install-dependencies.ps1`, then run `.\scripts\start.ps1 -Transport fastapi`.

## Verified results

| Check | Result |
| --- | --- |
| Local automated suite | 37 passed, zero failures, zero skips |
| Browser demo | Chrome verified simulation and replay labels, case triage, required resolution, investigation history, and JSON export |
| Isolated Windows-to-Wazuh lab | Native Sysmon events 1 and 11 were captured. Wazuh rule 92057 raised a level-12 alert from the same Sysmon process record. |
| Lab evidence replay | Two exported Sysmon records and one Wazuh alert produced three SentinelOps cases over authenticated localhost HTTP. |

The [sample case](evidence/sample-case.json) is a genuine dashboard export of a **synthetic replay**. The screenshot also uses synthetic data. The [lab summary](evidence/lab-validation.json) documents the separate exercise with actual guest logs. Continuous forwarding from Wazuh into SentinelOps is outside the verified scope.

## How it works

~~~mermaid
flowchart LR
    A["Sysmon XML · Wazuh alert JSON · simulation"] --> B["Authenticated loopback API"]
    B --> C["Normalization · deduplication · detection rules"]
    C --> D["SQLite telemetry and cases"]
    D --> E["Dashboard · audit history · case export"]
~~~

- [Architecture and trust boundaries](docs/architecture.md)
- [Detection rules and false positives](docs/detections.md)
- [Integration runbook](docs/integrations.md)
- [Local test results](evidence/test-results.txt)
