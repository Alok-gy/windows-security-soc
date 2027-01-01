# Windows-Based Configurable Security Monitoring and AI-Assisted Threat Analysis System

> **3rd-Year College Cybersecurity Demonstration Project**

A lightweight, configurable security monitoring prototype for Windows endpoints. Demonstrates the end-to-end security operations lifecycle: collecting Windows event logs, normalizing data, detecting suspicious patterns via configurable GUI rules, identifying abnormal behavior via baseline engines, correlating multi-event incidents, scoring risk deterministically, enriching indicators with Threat Intelligence (VirusTotal, AbuseIPDB, AlienVault OTX), investigating threats with an LLM, presenting findings on an analyst SOC dashboard with human approval workflows, and extending the core pipeline with ML anomaly detection, MITRE ATT&CK mapping, a zero-driver NIDS, SOAR containment playbooks, a tamper-evident evidence ledger, and a real-time Windows endpoint agent.

---

## 1. System Architecture

```text
   ┌───────────────────┐   ┌───────────────────┐   ┌───────────────────┐
   │  Windows Event    │   │ Endpoint Agent    │   │ Zero-Driver NIDS  │
   │  Logs (pywin32)   │   │ (agent/, file/    │   │ (psutil, PCAP,    │
   │  & Sysmon Reader  │   │  web/quarantine)  │   │  10 signatures)   │
   └─────────┬─────────┘   └─────────┬─────────┘   └─────────┬─────────┘
             │                       │                       │
             │         HMAC/Key API  ▼                       │
             │           ┌────────────────────┐              │
             │           │  backend/agents/   │              │
             │           │  (AI copilot, ML   │              │
             │           │  file/domain, web  │              │
             │           │  filter)           │              │
             │           └─────────┬──────────┘              │
             ▼                     ▼                         ▼
        ┌──────────────────────────────────────────────────────────┐
        │            Event Normalization & SQLite Store            │
        └────────────────────────────┬─────────────────────────────┘
                ┌────────────────────┼────────────────────┐
                ▼                    ▼                    ▼
     ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
     │ Detection Rules  │ │ Baseline Engine  │ │ ML Anomaly       │
     │ (GUI Configured) │ │ (GUI Configured) │ │ (IsolationForest)│
     └────────┬─────────┘ └────────┬─────────┘ └────────┬─────────┘
              └────────────────────┼────────────────────┘
                                   ▼
                 ┌──────────────────────────────────┐
                 │ Event Correlation + Risk Scoring │
                 │       + MITRE ATT&CK Mapper      │
                 └─────────────────┬────────────────┘
                                   ▼
                 ┌──────────────────────────────────┐
                 │ Threat Intelligence APIs         │
                 │ (VirusTotal, AbuseIPDB, OTX)     │
                 └─────────────────┬────────────────┘
                                   ▼
                 ┌──────────────────────────────────┐
                 │ LLM Investigation (or Mock)      │
                 └─────────────────┬────────────────┘
                                   ▼
       ┌────────────────────────────────────────────────────┐
       │        SOC Dashboard (Web UI + Human Approval)     │
       └──────────────┬──────────────────────┬──────────────┘
                      ▼                      ▼
       ┌──────────────────────────┐ ┌────────────────────────────┐
       │ SOAR Playbooks & Opt-In  │ │ SentinelX Evidence         │
       │ Firewall (backend/soar/) │ │ Ledger (backend/evidence/) │
       └──────────────────────────┘ └────────────────────────────┘
```

---

## 2. Project Directory Structure

```text
project/
├── backend/
│   ├── agents/
│   │   ├── api.py                      # /api/agents & /api/web-filter FastAPI routers
│   │   ├── service.py                  # Agent telemetry, hash enrichment, and ingestion
│   │   ├── store.py                    # SQLite persistence for agents, quarantine, blocklist
│   │   ├── ai_copilot.py               # Endpoint posture & quarantine AI analysis
│   │   ├── ml_domain_detector.py       # ML domain risk scoring
│   │   ├── ml_file_detector.py         # ML file risk scoring
│   │   ├── web_filter.py               # Domain validation and blocklist rules
│   │   └── discovery.py                # Local network agent discovery
│   ├── collector/
│   │   ├── windows_event_collector.py  # Rotation-safe pywin32 Windows event log reader
│   │   ├── continuous_collector.py     # Background polling collector
│   │   ├── sysmon_collector.py         # Sysmon channel collector
│   │   ├── ip_pool.py                  # IP pool helpers for simulations
│   │   └── simulator.py                # Safe synthetic event scenario generator
│   ├── normalization/
│   │   └── normalizer.py               # Event normalization logic
│   ├── correlation/
│   │   ├── correlation_engine.py       # Entity-based & event-overlap correlation
│   │   ├── incident_store.py           # SQLite persistence for correlated incidents
│   │   ├── api.py                      # Correlation API helpers
│   │   └── models.py                   # Incident and CorrelationSignal models
│   ├── detection/
│   │   ├── rules.py                    # Configurable detection rules
│   │   └── engine.py                   # Rule evaluation engine
│   ├── baseline/
│   │   └── baseline_engine.py          # Behavioral baseline deviation detection
│   ├── ml/
│   │   ├── anomaly_detector.py         # Isolation Forest rolling-window anomaly detector
│   │   └── ml_store.py                 # SQLite persistence for ML models/results
│   ├── mitre/
│   │   └── attack_mapper.py            # Automated MITRE ATT&CK technique mapping
│   ├── nids/
│   │   ├── api.py                      # /api/nids FastAPI router
│   │   ├── engine.py                   # Flow evaluation & SIEM escalation
│   │   ├── pcap_parser.py              # Pure-Python .pcap packet parser
│   │   ├── sensor.py                   # Live psutil connection monitor & scenarios
│   │   ├── signatures.py               # Suricata-style signature definitions
│   │   └── store.py                    # SQLite persistence for flows, alerts, signatures
│   ├── soar/
│   │   ├── playbook_engine.py          # Audited containment playbooks (blocklist/quarantine)
│   │   └── firewall.py                 # Opt-in Windows Defender Firewall enforcement
│   ├── evidence/
│   │   ├── ledger.py                   # Append-only SHA-256 hash-chained ledger
│   │   ├── server.py                   # Authenticated FastAPI evidence receiver
│   │   └── forwarder.py                # Bounded SQLite retry queue with backoff
│   ├── scoring/
│   │   ├── scoring_engine.py           # Deterministic risk scoring engine
│   │   ├── score_store.py              # SQLite persistence for incident scores
│   │   └── models.py                   # Risk score models
│   ├── storage/
│   │   ├── pipeline.py                 # Pipeline orchestrator
│   │   ├── sqlite_store.py             # Deduplication & archive rotation
│   │   └── demo_rules.py               # Default rule seeding
│   ├── threat_intel/
│   │   ├── __init__.py                 # ThreatIntelDispatcher & available providers
│   │   ├── base.py                     # ThreatIntelProvider interface & ThreatIntelResult
│   │   ├── virustotal.py               # VirusTotal v3 API client
│   │   ├── abuseipdb.py                # AbuseIPDB v2 API client
│   │   ├── otx.py                      # AlienVault OTX v1 API client
│   │   └── mock.py                     # Mock provider for offline demonstrations
│   ├── utils/
│   │   ├── config.py                   # Lightweight .env loader
│   │   └── ioc_extractor.py            # Strict regex & IP validator IOC extractor
│   └── llm/
│       └── investigator.py             # LLM-based threat investigation (mock fallback)
├── agent/
│   ├── __main__.py                     # CLI entrypoint (`python -m agent`)
│   ├── client.py                       # EndpointAgent loop (register, heartbeat, commands)
│   ├── config.py                       # Agent configuration & remediation modes
│   ├── auth.py                         # HMAC-SHA256 / X-Agent-Key request signing & verification
│   ├── scanner.py                      # File scanning & hash extraction
│   ├── watcher.py                      # Real-time directory watcher
│   ├── quarantine.py                   # Local quarantine vault
│   ├── queue.py                        # Offline event delivery queue
│   ├── web_blocker.py                  # Local domain blocking
│   ├── discovery.py                    # SIEM backend discovery
│   ├── install_agent.ps1               # Agent setup script
│   └── requirements-agent.txt          # Minimal agent dependencies
├── agent_service/
│   ├── install_persistent_agent.ps1    # Persistent Windows service installer
│   └── uninstall_persistent_agent.ps1  # Persistent Windows service uninstaller
├── installer/
│   ├── install_service.ps1             # Service install helper
│   └── WindowsSecuritySOC.iss          # Inno Setup installer definition
├── scripts/
│   ├── train_real_data.py              # Isolation Forest training script
│   ├── verify_eicar_agent.py           # Endpoint agent EICAR verification
│   ├── verify_fixes.py                 # Fix verification checks
│   └── verify_web_filter.py            # Web filter verification
├── frontend/
│   └── index.html                      # Single-file SOC dashboard web UI
├── tests/                              # 26 pytest/unittest modules
│   ├── test_windows_event_collector.py
│   ├── test_normalization_and_storage.py
│   ├── test_detection.py
│   ├── test_baseline.py
│   ├── test_correlation.py
│   ├── test_scoring.py
│   ├── test_ml_anomaly.py
│   ├── test_nids.py
│   ├── test_soar.py
│   ├── test_endpoint_agent.py
│   ├── test_agent_ai_ml.py
│   ├── test_web_filter.py
│   ├── test_ioc_extractor.py
│   ├── test_threat_intel.py
│   ├── test_llm.py
│   ├── test_main_api.py
│   ├── test_security_hardening.py
│   ├── test_integration.py
│   ├── test_e2e_scenarios.py
│   └── ...
├── .env                                # Local secrets (not committed to git)
├── .env.example                        # Environment variable template
├── agent_launcher.py                   # Endpoint agent launcher wrapper
├── agent_service_launcher.py           # Persistent agent service launcher
├── demo_live_attack.ps1                # Live attack simulation demo script
├── demo_live_collector.py              # Live Windows collector demo
├── demo_teacher.py                     # Guided demo script for evaluation
├── launch_soc.py                       # Unified SOC launcher
├── main.py                             # Root entrypoint
├── verify_ledger.py                    # Evidence ledger integrity verifier
├── COMPLETE_GUIDE.txt
├── DEPLOYMENT_GUIDE.txt
├── DFD_Project.md
├── README.md
├── requirements.txt
└── events.db                           # Local SQLite database
```

---

## 3. Setup

1. Clone or open this project.
2. Copy `.env.example` to `.env` and fill in your API keys:
   ```powershell
   copy .env.example .env
   ```
   Then edit `.env` to set `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, and `GEMINI_API_KEY`.
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. Verify threat intel credentials:
   ```powershell
   python verify_threat_intel.py
   ```

---

## 4. Running the System

### Start the SOC Dashboard
```powershell
python -m backend.main
```
Then open `http://127.0.0.1:8000` in your browser.

### Run the Full Pipeline Demo
```powershell
python run_full_task.py --scenario malicious_ip
```

### Run Threat Intelligence Analysis
```powershell
python analyze_threat_intel.py --indicator 203.0.113.150 --type ip
```

### Run the Endpoint Agent
```powershell
python -m agent --server http://127.0.0.1:8000 --watch-dir C:\path\to\watch
```

### Run the Test Suite
```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## 5. REST API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Main SOC Dashboard Web Interface |
| `/detection-rules` | `GET` | Detection Rule Builder GUI |
| `/baselines` | `GET` | Behavioral Baseline Manager GUI |
| `/api/overview` | `GET` | Aggregated stats, incident count, and active incidents |
| `/api/events` | `GET` | Paginated normalized event logs |
| `/api/events/collect` | `POST` | Trigger Windows Event Log batch ingestion |
| `/api/pipeline/simulate` | `POST` | Execute synthetic attack scenario through full pipeline |
| `/api/incidents` | `GET` | Return incidents with risk data and the complete persisted investigation report |
| `/api/incidents/{id}/investigation` | `POST` | Re-run the complete five-step AI/evidence investigation using stored incident evidence |
| `/api/incidents/{id}/status` | `POST` | Set alarm status to `open`, `in_review`, or `closed` |
| `/api/incidents/{id}/comment` | `POST` | Save analyst notes/comments on an alarm |
| `/api/incidents/{id}/classification` | `POST` | Save the analyst's editable `pending`, `true_positive`, or `false_positive` label and reason |
| `/api/actions/decide` | `POST` | Record analyst approval/rejection for an AI recommendation |
| `/api/detection-rules` | `GET/POST` | List and create GUI detection rules |
| `/api/detection-rules/{id}` | `PUT/DELETE`| Update and delete detection rules |
| `/api/baselines` | `GET/POST` | List and create behavioral baselines |
| `/api/baselines/{id}` | `PUT/DELETE`| Update and delete behavioral baselines |
| `/api/threat-intel/status`| `GET` | Health and connectivity status of TI feeds |
| `/api/ml/status` | `GET` | ML anomaly detector status and metrics |
| `/api/ml/train` | `POST` | Train Isolation Forest anomaly model |
| `/api/ml/retrain-from-feedback` | `POST` | Retrain ML model using analyst classification feedback |
| `/api/ml/analyze` | `POST` | Score events with the ML anomaly detector |
| `/api/nids/status` | `GET` | NIDS sensor state, analytics, and supported scenarios |
| `/api/nids/sensor/start` | `POST` | Start live `psutil` connection monitoring |
| `/api/nids/sensor/stop` | `POST` | Stop live NIDS monitoring |
| `/api/nids/sensor/scan` | `POST` | Run one-shot live network connection scan |
| `/api/nids/alerts` | `GET` | List NIDS alerts (`status`, `severity` filters) |
| `/api/nids/flows` | `GET` | List captured/simulated network flows |
| `/api/nids/simulate` | `POST` | Execute synthetic network attack scenario |
| `/api/nids/ingest` | `POST` | Ingest a batch of network flows (up to 500) |
| `/api/nids/pcap` | `POST` | Upload and parse a `.pcap` file (up to 10 MB) |
| `/api/nids/signatures` | `GET/POST` | List and create Suricata-style NIDS signatures |
| `/api/nids/signatures/{sid}` | `PUT/DELETE` | Update or delete a NIDS signature |
| `/api/soar/status` | `GET` | SOAR playbook status, blocklist, and enforcement mode |
| `/api/soar/block-ip` | `POST` | Block an IP (audited; live firewall opt-in only) |
| `/api/soar/unblock-ip` | `POST` | Remove an IP from the blocklist |
| `/api/soar/restore-asset` | `POST` | Restore a quarantined asset |
| `/api/evidence/status` | `GET` | Evidence forwarder queue and checkpoint status |
| `/api/evidence/flush` | `POST` | Flush queued events to the SentinelX evidence server |
| `/api/agents/register` | `POST` | Register an endpoint agent (HMAC / `X-Agent-Key`) |
| `/api/agents/heartbeat` | `POST` | Report agent heartbeat and telemetry |
| `/api/agents/enrich-hash` | `POST` | Enrich a file SHA-256 hash against Threat Intel |
| `/api/agents/events` | `POST` | Ingest endpoint agent security events |
| `/api/agents/{agent_id}/commands` | `GET/POST` | Fetch pending agent commands or enqueue one |
| `/api/agents` | `GET` | List registered endpoint agents (dashboard) |
| `/api/agents/quarantine` | `GET` | List quarantined files across agents |
| `/api/agents/blocklist` | `GET/POST` | Manage SHA-256 hash blocklist |
| `/api/agents/ml/status` | `GET` | Agent file/domain ML detector status |
| `/api/agents/ai-posture` | `POST` | Run AI posture analysis for an endpoint |
| `/api/web-filter/rules` | `GET` | List web-filter domain rules |
| `/api/web-filter/block` | `POST` | Block a domain across endpoint agents |
| `/api/web-filter/unblock` | `POST` | Unblock a domain |

---

## 6. Investigation Report Shown to Analysts

Every incident report contains all five investigation steps, both simple and detailed explanations, and the evidence used by the analysis:

1. **Why the alarm was raised** — the matching detection/baseline signal and why it triggered.
2. **IOC discovery** — IP addresses, domains, URLs, and hashes extracted from the stored timeline.
3. **Log and TI analysis** — timeline findings, provider feedback, reasoning, source evidence, and limitations.
4. **Analyst classification** — current true-positive/false-positive/pending label and the analyst's reason. This is always manually editable.
5. **Mitigation recommendations** — evidence-aware actions, approval workflow, and limitations.

The dashboard focuses on the important analyst-facing fields: `objective`, `simple_explanation`, `detailed_explanation`, `findings`, and `source_evidence`. Reasoning and limitations are no longer displayed in each dashboard sector. The API still returns `report.full_analysis` and `report.analysis` for integrations that need the complete normalized record. Threat-intelligence values and reputation are copied from provider responses exactly; missing provider verdicts are not converted into clean or malicious values.

For every attack, all IP addresses present in the evidence are checked against the configured threat-intelligence providers. The dashboard lists only public IP addresses that a real configured provider actually flagged as malicious. Reserved/example addresses, missing verdicts, and unresponsive providers are never presented as malicious.

## 7. Test Suite & Validation

The test suite has grown to **26 test modules** covering both the original three-tier core suite and the extended subsystems:

- **Unit Tests (37 tests)**:
  - Windows Event Collector & simulator integrity (`test_windows_event_collector.py`)
  - Event normalization and schema consistency (`test_normalization_and_storage.py`)
  - Rule conditions (`>`, `<`, `==`, `contains`, `starts_with`, `ends_with`, `exists`, `AND`, `OR`) (`test_detection.py`)
  - Baseline deviations (Failed logins, processes, executables, working hours) (`test_baseline.py`)
  - Correlation evidence overlapping (`test_correlation.py`)
  - Deterministic risk scoring math (`test_scoring.py`)
  - Safe IOC extraction regex & IP validator (`test_ioc_extractor.py`)
  - Threat Intelligence providers & graceful failure handling (`test_threat_intel.py`)
  - LLM prompt building and fallback mock investigator (`test_llm.py`)
- **Integration Tests (6 tests)** (`test_integration.py`):
  - Ingestion -> Normalization -> Storage
  - Detection store -> Rule evaluation
  - Baseline store -> Deviation calculation
  - Correlation -> Incident store -> Scoring store
  - Timeline -> IOC extraction -> TI Dispatcher
  - Human approval lifecycle & database audit
- **End-to-End Scenarios (4 tests)** (`test_e2e_scenarios.py`):
  - Scenario 1: 5 Failed Logins (Brute Force)
  - Scenario 2: Failed Logins + Success (Account Compromise)
  - Scenario 3: Suspicious Process Execution (`powershell.exe`)
  - Scenario 4: Malicious IP Threat Intelligence Enrichment
- **Extended Subsystem Tests**:
  - ML anomaly detection (`test_ml_anomaly.py`)
  - Zero-driver NIDS engine, signatures, and PCAP parsing (`test_nids.py`)
  - SOAR playbooks and safety guardrails (`test_soar.py`)
  - Endpoint agent, quarantine, and HMAC auth (`test_endpoint_agent.py`)
  - Agent AI copilot and ML file/domain detectors (`test_agent_ai_ml.py`)
  - Web filter domain validation and blocklist (`test_web_filter.py`)
  - FastAPI routes, security hardening, analyst signup, and approvals (`test_main_api.py`, `test_security_hardening.py`, `test_analyst_signup.py`, `test_human_approval.py`)
  - Pipeline, real-event normalization, TI analysis, and upgrades (`test_pipeline.py`, `test_real_event_normalization.py`, `test_threat_intel_analysis.py`, `test_step1_step2.py`, `test_upgrades.py`)

---

## Threat Intelligence Analysis (VirusTotal & OTX)

A dedicated section for analyzing threat intelligence data from VirusTotal and AlienVault OTX has been added at `analyze_threat_intel.py`. It queries both providers for a given indicator (IP address, domain, or file hash), analyzes the responses, and prints a reviewable report with malicious, explicitly not-flagged, no-verdict, and unresponsive/not-configured results.

### Example — analyzing IP `203.0.113.150` (from your screenshots)

```powershell
python analyze_threat_intel.py --indicator 203.0.113.150 --type ip
```

Sample output:

```
============================================================
THREAT INTELLIGENCE ANALYSIS REPORT
============================================================
Indicator : 203.0.113.150
Type      : ip
------------------------------------------------------------
Providers queried : OTX, VirusTotal
Total responses   : 2
Malicious hits    : 0
Not flagged hits  : 2
No verdict hits   : 0
Verdict           : NOT_FLAGGED
------------------------------------------------------------
MALICIOUS FINDINGS: none
NOT FLAGGED FINDINGS:
  Provider : VirusTotal
  Indicator: 203.0.113.150 (ip)
  Confidence: None
  Tags     : private

  Provider : OTX
  Indicator: 203.0.113.150 (ip)
  Confidence: None
  Tags     :

============================================================
```

### Usage

```powershell
# Analyze an IP address
python analyze_threat_intel.py --indicator 203.0.113.150 --type ip

# Analyze a domain
python analyze_threat_intel.py --indicator example.com --type domain

# Analyze a file hash
python analyze_threat_intel.py --indicator d41d8cd98f00b204e9800998ecf8427e --type hash
```

### How it works

1. Extracts the indicator and type from CLI arguments.
2. Instantiates the `VirusTotalProvider` and `OTXProvider` (already present in `backend/threat_intel/`).
3. Queries both providers for the indicator.
4. Classifies each response as malicious, explicitly not flagged, or no verdict when the provider did not supply enough data.
5. Prints a consolidated review report showing the overall verdict, per-provider details (confidence, tags, raw data), and any providers that were not configured or failed to respond.
6. Never creates synthetic reputation, confidence, or provider verdict values when API keys are missing or a provider omits a field.

Configure your API keys in `.env` (`VT_API_KEY` and `OTX_API_KEY`) to query the live VirusTotal and OTX APIs. Without keys, providers report as unresponsive/not configured.

---

## 8. Important Project Limitations

- **Academic Prototype**: This project is built as a 3rd-year college cybersecurity demonstration. It is not an enterprise EDR/SIEM replacement.
- **Log Visibility Scope**: The Windows Collector only monitors explicitly configured Windows Event Log channels (`Security`, `System`, `Application`).
- **No Kernel Driver**: It does not intercept kernel syscalls, network packets, or raw disk I/O outside of logged Windows events.
- **Safety**: Threat response actions are intentionally not destructive; approvals are audited in SQLite for analyst review.

---

## 9. Implemented Advanced Capabilities & SentinelX Foundation

The prototype now includes the following implemented modules beyond the initial core pipeline:

- **Rotation-Safe Windows Collector** (`backend/collector/windows_event_collector.py`, `continuous_collector.py`): Catch-up pagination (`max_catchup_records=1000`), explicit `event_gap_detected` and `log_cursor_reset` warning events (never fabricating Windows Event ID `1102`/`104`), and cursor commit only after successful pipeline processing.
- **SQLite Deduplication & Retention** (`backend/storage/sqlite_store.py`): Partial `UNIQUE` index on non-null `event_id` with `INSERT OR IGNORE`, plus `rotate_and_archive()` writing gzipped JSONL archives with `.sha256` sidecar checksums without deleting incident timelines.
- **Deterministic Risk Scoring & Rolling-Window ML** (`backend/scoring/scoring_engine.py`, `backend/ml/anomaly_detector.py`, `backend/ml/ml_store.py`): `run_simulation()` and `run_mixed_simulation()` default to deterministic scoring (`randomize_severity=False`). Isolation Forest aligns `batch_burst_count` with the rolling evaluation window and exposes raw unsupervised `raw_is_anomaly` flags (`use_indicator_gate=False`) for honest benchmarking.
- **Entity-Based Persistent Correlation** (`backend/correlation/correlation_engine.py`): Merges signals within the correlation window on overlapping `matched_event_ids` **or** shared `source_ip`, `username`, or `hostname:process_name` entities, supports merging into open `existing_incidents`, and records auditable `correlation_reasons`.
- **MITRE ATT&CK Mapper & SOAR Playbooks** (`backend/mitre/attack_mapper.py`, `backend/soar/playbook_engine.py`, `backend/soar/firewall.py`): Automated technique mapping and audited simulation-mode containment playbooks (IP blocklist / asset quarantine logged in SQLite). Live Windows Defender Firewall enforcement via `netsh advfirewall` is disabled by default (`SOAR_LIVE_ENFORCE=false`) and strictly gated by allowlists (local interfaces, `SOAR_PROTECTED_IPS`, and `EVIDENCE_SERVER_URL`).
- **Zero-Driver NIDS Subsystem** (`backend/nids/`, `/api/nids`): Live `psutil` TCP/UDP connection monitor, Suricata-style signature engine (10 seeded rules), pure-Python `.pcap` parser, 8 synthetic network attack scenarios, REST router (`backend/nids/api.py`), and SIEM escalation.
- **SentinelX Tamper-Evident Remote Evidence Service** (`backend/evidence/` + `verify_ledger.py`):
  - `backend/evidence/ledger.py`: Append-only segmented SHA-256 hash-chained ledger with per-device monotonic sequence enforcement and signed checkpoints (`HMAC-SHA256` via `EVIDENCE_SIGNING_KEY` or `Ed25519` via `cryptography`).
  - `backend/evidence/server.py`: Authenticated FastAPI receiver (`/v1/events`, `/v1/heartbeat`, `/v1/health/agents`, `/v1/checkpoints`) with constant-time per-agent token checks and honest heartbeat timeout wording.
  - `backend/evidence/forwarder.py`: Bounded SQLite retry queue with monotonic sequence numbers and exponential backoff.
  - Verify integrity any time with:
    ```powershell
    python verify_ledger.py --ledger-dir evidence_ledger --signing-key $env:EVIDENCE_SIGNING_KEY
    ```
- **Real-Time Windows Endpoint Agent & Backend Agent Subsystem** (`agent/`, `agent_service/`, `installer/`, `backend/agents/`):
  - **Endpoint Agent (`agent/`)**: CLI (`python -m agent`) with real-time directory watching (`watcher.py`), file hashing/scanning (`scanner.py`), local quarantine vault (`quarantine.py`), offline delivery queue (`queue.py`), local domain blocking (`web_blocker.py`), SIEM discovery (`discovery.py`), and HMAC-SHA256 / `X-Agent-Key` request authentication (`auth.py`).
  - **Persistent Service & Installer (`agent_service/`, `installer/`)**: PowerShell scripts to install/uninstall the persistent agent service and an Inno Setup script (`WindowsSecuritySOC.iss`).
  - **Backend Agent Services (`backend/agents/`)**: Authenticated `/api/agents` and `/api/web-filter` FastAPI routers (`api.py`), event ingestion and hash enrichment (`service.py`), SQLite persistence (`store.py`), AI posture/quarantine copilot (`ai_copilot.py`), ML file/domain risk detectors (`ml_file_detector.py`, `ml_domain_detector.py`), and domain validation (`web_filter.py`).

## 10. Remaining Limitations & Future Scope

- Academic prototype: not an enterprise EDR/SIEM replacement; no kernel driver or destructive live firewall enforcement.
- Threat-intelligence verdicts are never fabricated; missing keys/responses stay explicitly marked.
- Future directions: Sysmon XML telemetry, local quantized LLM inference via Ollama, and RAG with NIST/CISA advisories.

---

## 11. License

This project is released under the **MIT License**.

