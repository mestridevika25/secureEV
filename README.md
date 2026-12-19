# SecureEV

**A connected-EV cybersecurity simulation and research testbed.**

SecureEV combines a CARLA vehicle simulation, a digital twin with virtual ECUs,
an MQTT network, controlled Red Team scenarios, Blue Team detection and
response, a FastAPI service, and a React dashboard. It is intended for
controlled academic demonstrations—not for protecting or controlling a
production vehicle.

## Current status

| Area | Current capability |
| --- | --- |
| Vehicle simulation | CARLA 0.9.15 integration, shared vehicle state, virtual ECUs, and autonomous patrol |
| Network | Local MQTT telemetry and control paths with message validation and a VCU security gateway |
| Red Team | Controlled control-injection, replay, telemetry-spoofing, firmware, charging, and related scenarios |
| Blue Team | Scenario-evidence IDS, ground-truth checks, Monitor/Enforce IPS modes, severity-based responses, and recovery APIs |
| Application | FastAPI, SQLite/SQLAlchemy history, React/Vite dashboard, reports, and optional camera stream |
| Audit trail | Optional local EVM contract for asynchronous anchoring and verification of security-event and response digests |

Core components are implemented and covered by automated tests. The complete
security evaluation is **not** complete: detection accuracy, prevention rate,
false-positive rate, and measured end-to-end response latency have not been
established using a labeled benchmark.

## Security flow

```text
CARLA + digital twin
        ↕
MQTT vehicle network ← controlled Red Team scenarios
        ↓
Security gateway / scenario IDS / ground-truth checks
        ↓
IPS policy → response, isolation, safe state, recovery
        ↓
FastAPI + SQLite → React dashboard and optional blockchain anchors
```

### Detection and prevention scope

- The security gateway validates supported VCU commands, including identity,
  topic, freshness, sequence/replay, authorization, and value constraints.
- Ground-truth checks compare supported telemetry with CARLA or trusted
  digital-twin state.
- The rule-based IDS correlates evidence for the project's controlled
  scenarios. It is not a general-purpose network IDS.
- **Monitor** is the default mode. **Enforce** blocks registered dashboard
  attack scenarios before execution and rejects selected invalid inbound
  commands or telemetry. Some protections—such as the VCU gateway, charging
  identity check, and OTA integrity checks—also apply in Monitor mode.
- Severity-based responses can isolate an ECU, mark data untrusted, or request
  emergency braking when applicable. An alert by itself does not prove that
  an attack's impact was prevented.
- Recovery endpoints restore a simulated safe baseline. Full recovery-loop
  and availability evaluation remains future work.

### Blockchain audit trail

When configured, a durable SQLite outbox asynchronously sends hashes of
persisted security findings and response actions to a local, owner-controlled
EVM contract. Event details remain in SQLite; the chain stores a hashed event
identifier, digest, and transaction timestamp. The dashboard and API expose
anchor status and verification.

This local development chain is not a production or multi-organization trust
network. If the Anvil chain is reset or its local state is lost, records from
the previous chain may no longer verify against the new one.

## Requirements

- Windows development environment
- Python 3.10
- CARLA 0.9.15
- Eclipse Mosquitto, available at `localhost:1883`
- Node.js and npm
- For blockchain demonstrations: the included Anvil tooling

CARLA is installed separately from this repository. Set
`SECUREEV_CARLA_HOME` if it is not installed in one of the locations recognized
by the startup scripts.

## Install and run

From the repository root, create the Python environment and install
dependencies:

```powershell
py -3.10 -m venv venv_carla915
.\venv_carla915\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Install frontend dependencies once:

```powershell
Set-Location frontend
npm install
Set-Location ..
```

Start CARLA if it is not already running, then start SecureEV:

```powershell
.\scripts\start_carla.bat
.\scripts\start_all.bat
```

The application startup checks Mosquitto, CARLA's RPC API, the backend,
runtime, and dashboard. CARLA remains a separate process. If Mosquitto is not
running, start its service or run `mosquitto` in another terminal.

Open:

- Dashboard: <http://127.0.0.1:5173>
- API documentation: <http://127.0.0.1:8000/docs>
- Health check: <http://127.0.0.1:8000/health>

The CARLA RGB camera is disabled by default for stability. Enable it only when
the local CARLA setup can support it.

### Firmware signing key for local tests

Firmware verification fails closed if the backend has no
`SECUREEV_FIRMWARE_SIGNING_KEY`. Generate a private key in the same PowerShell
session before starting the backend when testing firmware updates:

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:SECUREEV_FIRMWARE_SIGNING_KEY = [Convert]::ToBase64String($bytes)
```

Keep the key private. Do not place it in frontend code or commit it.

## Optional: local blockchain

Start Anvil in a terminal:

```powershell
Set-Location blockchain
npm install --ignore-scripts
npm run compile
npm run node
```

In a second terminal at the repository root, deploy the contract **before**
starting the backend:

```powershell
.\venv_carla915\Scripts\python.exe -m blockchain.deploy
.\scripts\start_all.bat
```

If using `.venv` instead, substitute its Python executable. Deployment
configuration and Anvil state are local-only files and should not be committed.
Keep the chain running during the demonstration. The relevant API endpoints
are:

- `GET /blockchain/status`
- `GET /blockchain/anchors`
- `GET /blockchain/anchors/{event_id}/verify`

## Tests and verification

Run the Python tests from the repository root:

```powershell
python -m pytest
```

The Windows verification script also checks Python compilation, a focused API
contract test, and the frontend production build:

```powershell
.\scripts\verify_secureev.ps1
```

**Last recorded results (19 Dec 2026):** 120 tests passed and 1 was skipped;
the opt-in local EVM integration test passed separately. Re-run the tests on
the current checkout before using these results as release evidence.

## Research figures and metrics

The `research_figures/` directory contains architecture, event, response,
blockchain-status, and sequence figures with supporting CSVs. Figures based
on persisted local records are snapshots, not universal benchmark results.

No validated detection-accuracy, prevention-rate, or false-positive-rate
figures are currently available because there is no labeled evaluation set.
The event/response timestamp-gap plot is a persistence-timestamp proxy, not a
measurement of end-to-end response latency.

## Known limitations

- This is a simulation-focused testbed; it is not automotive-grade or
  production-ready security software.
- The IDS covers known controlled scenarios and does not establish protection
  against unknown attacks.
- The local MQTT testbed does not provide cryptographic publisher
  authentication for every message path.
- The OTA and maintenance-log protections have a limited simulated scope and
  do not replace a production cryptographic update or tamper-resistant storage
  design.
- Security metrics require repeatable, labeled trials and should not be
  inferred from scenario counts or dashboard alerts.

## Repository map

```text
backend/          FastAPI application and runtime
blockchain/       Local contract, deployment, worker, and integration test
blue_team/        Detection, prevention, validation, and response
database/         SQLite models and persistence
digital_twin/     Vehicle state and ECU/subsystem models
frontend/         React/Vite dashboard
network/          MQTT and protected control/telemetry paths
red_team/         Controlled attack scenarios
research_figures/ Research diagrams, charts, and supporting CSVs
scripts/          Windows startup and verification scripts
simulation/       CARLA bridge and simulation tools
```
