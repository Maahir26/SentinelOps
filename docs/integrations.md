# Integration runbook

## Labels and prerequisites

`simulation` means API-generated normalized events. `replay` means explicitly imported logs or synthetic fixtures. `sysmon` and `wazuh` mean a collector submitted data with replay disabled; the shared bearer token does not attest collector identity. Do not equate these labels with a successfully deployed or isolated lab.

## Sysmon

`config/sysmon-lab.xml` collects process creation, network connections and file creation/overwrite under `A:\SentinelOpsLab\`. It is intended only for the isolated Windows guest and must be checked against the installed Sysmon schema before installation. The isolated Windows guest produced native Sysmon IDs 1 and 11 during the benign check. Collecting every process/network connection can be noisy.

After the approved guest installation and Sysmon channel verification, run the collector from the project copy inside that guest (or through a separately approved loopback tunnel):

```powershell
.\integrations\collect-sysmon.ps1
```

The collector reads the already enabled event channel, sends IDs 1/3/11 in ascending record order and writes an A:-resident bookmark only after API acceptance. This is a bounded batch (default 1,000 records), not an installed background service. It detects a simple record-ID regression and stops; log clearing and reuse of higher record IDs require operator reconciliation. Permission to read the channel is required. It does not change audit policy or install Sysmon.

To replay a single exported event:

```powershell
.\integrations\collect-sysmon.ps1 -Replay -XmlFile tests\fixtures\sysmon-process.xml
```

The fixture is synthetic. Native XML timestamps with seven fractional digits are normalized without altering the retained raw XML. Sysmon ID 11 is not a hash-based file-integrity monitor.

## Wazuh 4.x

Merge `config/wazuh-agent-lab.xml` into the approved Windows guest agent configuration, preserving the existing manager/enrollment settings. Confirm the paths and event-channel query against the installed version, restart the guest agent and verify real receipt in the manager. The isolated lab registered Windows agent 001 and verified its Active status and the corresponding Sysmon alert.

The JSON adapter expects Wazuh 4.x `alerts.json` records containing `timestamp`, `agent`, `rule`, and optionally `data`. It forwards alerts at level 7+ into cases; severity becomes High at 12+. Lower levels are still retained as events. Only supplied upstream ATT&CK IDs are forwarded. This is not a Wazuh API inventory, vulnerability feed or Wazuh 5.x findings integration.

Run the forwarder in the same OS as the local API, or copy the JSONL export onto A: for replay:

```powershell
$env:SENTINEL_API_TOKEN=(Get-Content .runtime\api-token.txt -Raw).Trim()
python integrations\wazuh_forwarder.py A:\SentinelOps\lab\evidence\alerts.json --state data\wazuh-checkpoint.json
```

Replay is the default. `--live` is only appropriate for a file collected directly from the actual deployed manager. The forwarder reads complete JSONL lines, checkpoints after acknowledgement and stops on malformed input or failed delivery. Retrying a delivered event is deduplicated. It detects file identity changes and truncation; copy/truncate races, inode reuse, and long-term daemon scheduling are not solved. Do not overwrite old source logs before reconciling delivery.

## Benign lab verification

Only after isolation has been confirmed inside the Windows guest:

```powershell
.\scripts\validate-lab.ps1 -IsolatedGuestConfirmed
```

This prints a marker using encoded PowerShell and creates a canary text file. It does not simulate a successful credential attack. Preserve actual event record IDs and the corresponding SentinelOps case export. A raw Sysmon record and a matched rule are both required to claim endpoint validation. Wazuh detection is a separate assertion requiring actual manager evidence.

## Manual threat intelligence

Use the dashboard or authenticated `POST /api/intelligence` with `type`, `value`, `provider`, `description` and timezone-qualified `expires`. Supported types are `ip`, `domain` and `sha256`. Matching applies to new events and requires exact normalized values. No external service is contacted. A test IOC must remain marked as a test in its provider/context; do not publish it as a malicious indicator.

## API reference

Every endpoint below requires `Authorization: Bearer <local token>` except the health endpoint and static frontend.

| Method / route | Purpose |
|---|---|
| `GET /api/health` | Public loopback health status |
| `GET /api/overview` | Global counts plus latest 200 cases |
| `GET /api/events?limit=100&source=replay` | Bounded event evidence |
| `POST /api/events` | Normalized simulation/replay input |
| `POST /api/demo` | Nine synthetic events and four cases |
| `GET /api/rules` | Six-rule catalog |
| `GET /api/alerts/{id}` | Case, triggering event and history |
| `PATCH /api/alerts/{id}` | Status, owner, note and resolution |
| `GET /api/alerts/{id}/export` | JSON investigation report |
| `GET /api/intelligence` | Latest 500 stored indicators |
| `POST /api/intelligence` | Validate/import one local indicator |
| `POST /api/integrations/sysmon` | `{xml, replay: true}` |
| `POST /api/integrations/wazuh` | `{alert, replay: true}` |

No interactive OpenAPI documentation is exposed by the current FastAPI adapter; this shared-router reference replaces Phase 1's `/docs` page.
