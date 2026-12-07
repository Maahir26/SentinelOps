# Architecture and trust boundaries

The implemented application runs as a local Python process. Its default transport uses the standard library HTTP server, bound to `127.0.0.1`; the optional FastAPI adapter routes through the same dispatcher. SQLite transactions serialize ingestion, detection and case creation. Event payloads and original adapter inputs are retained as evidence. The application closes each database connection after its transaction.

```mermaid
flowchart TD
    subgraph Implemented["Implemented application on A:"]
        R["Authenticated router"] --> N["Normalized event store"]
        N --> D["Window correlation and IOC rules"]
        D --> C["Cases and audit history"]
        C --> U["Local dashboard / case export"]
    end
    subgraph Pending["Proposed isolated lab; not deployed"]
        W["Windows guest: Sysmon and Wazuh agent"] --> M["Linux guest: Wazuh manager"]
    end
    W -. "Sysmon XML transfer" .-> R
    M -. "alerts.json replay / authenticated tunnel" .-> R
```

The dashed paths are planned deployment paths, not verified connections. A Wazuh forwarder running in a Linux guest must reach a SentinelOps process in the same guest or use a separately approved authenticated tunnel into the loopback service. The current API intentionally does not accept arbitrary network Host headers. Copying exported logs to A: and replaying them preserves the `replay` label.

## Data model

| Table | Role |
|---|---|
| `telemetry` | Occurred/received timestamps, host/account, normalized kind/source, external ID, JSON payload |
| `cases` | Rule, severity, ATT&CK hypothesis, owner, status, resolution, source event reference |
| `history` | Creation and triage entries, prior case state and analyst notes |
| `indicators` | Type/value, provider/context, expiry and import timestamp |

`UNIQUE(source,host,external_id)` makes retries idempotent when external IDs are present. Generic simulations without external IDs are intentionally separate events. Detection and case creation happen in the same transaction. Failed ingestion rolls back its event. WAL mode, migrations, distributed ingestion and load benchmarks are outside the implemented scope.

## Trust boundaries

1. Raw input is untrusted. Payload size, text, kind/source and XML provider checks precede storage. SQL values are parameters. Frontend text uses DOM text nodes rather than HTML interpolation.
2. A shared secret authorizes API requests. Host and origin checks reduce accidental exposure and browser cross-origin access. The secret is not an identity provider, endpoint certificate or role model.
3. Local disk remains trusted: token, logs and databases inherit local filesystem permissions. Another process with the same account can read them. No encryption-at-rest or tamper-evident logging is claimed.
4. SQLite stores sensitive command lines if real events are collected. Keep `data/` and `.runtime/` private. Case exports require review before publication.
5. The stdlib server is a lab transport. Tests of the shared router do not prove the HTTP transport or browser behaves correctly in a deployment.
