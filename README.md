# Windows-Based Configurable Security Monitoring and AI-Assisted Threat Analysis System

> **3rd-Year College Cybersecurity Demonstration Project**

A lightweight, configurable security monitoring prototype for Windows endpoints. Demonstrates the end-to-end security operations lifecycle: collecting Windows event logs, normalizing data, detecting suspicious patterns via configurable GUI rules, identifying abnormal behavior via baseline engines, correlating multi-event incidents, scoring risk deterministically, enriching indicators with Threat Intelligence (VirusTotal, AbuseIPDB, AlienVault OTX), investigating threats with an LLM, and presenting findings on an analyst SOC dashboard with human approval workflows.

---

## 1. System Architecture

```text
              ┌──────────────────────────┐
              │     Windows Computer     │
              │                          │
              │   Windows Event Logs     │
              └────────────┬─────────────┘
                           │
                           ▼
              ┌──────────────────────────┐
              │   Python Event Collector │
              │                          │
              │ Windows Event Log API    │
              └────────────┬─────────────┘
                           │
                           ▼
              ┌──────────────────────────┐
              │   Event Normalization    │
              └────────────┬─────────────┘
                           │
                           ▼
              ┌──────────────────────────┐
              │     SQLite Database      │
              └────────────┬─────────────┘
                  ┌────────┴─────────┐
                  ▼                  ▼
        ┌──────────────────┐ ┌──────────────────┐
        │ Detection Rules  │ │ Baseline Engine  │
        │                  │ │                  │
        │ GUI Configured   │ │ GUI Configured   │
        └────────┬─────────┘ └────────┬─────────┘
                 └─────────┬──────────┘
                           ▼
                ┌─────────────────────┐
                │ Event Correlation   │
                └──────────┬──────────┘
                           ▼
                ┌─────────────────────┐
                │    Risk Scoring     │
                └──────────┬──────────┘
                           ▼
              ┌──────────────────────────┐
              │ Threat Intelligence APIs │
              │                          │
              │ VirusTotal               │
              │ AbuseIPDB                │
              │ AlienVault OTX           │
              └────────────┬─────────────┘
                           │
                           ▼
              ┌──────────────────────────┐
              │   LLM Investigation      │
              │                          │
              │   OpenAI GPT (or Mock)   │
              └────────────┬─────────────┘
                           │
                           ▼
              ┌──────────────────────────┐
              │       SOC Dashboard      │
              │                          │
              │  Web UI + Human Approval │
              └──────────────────────────┘
```

---

## 2. Project Directory Structure

```text
project/
├── backend/
│   ├── collector/
│   │   ├── windows_event_collector.py  # pywin32 Windows event log reader
│   │   └── simulator.py                # Safe synthetic event scenario generator
│   ├── normalization/
│   │   └── normalizer.py               # Event normalization logic
│   ├── correlation/
│   │   ├── incident_store.py           # SQLite persistence for correlated incidents
│   │   └── models.py                   # Incident and CorrelationSignal models
│   ├── detection/
│   │   ├── rules.py                    # Configurable detection rules
│   │   └── engine.py                   # Rule evaluation engine
│   ├── baseline/
│   │   └── baseline_engine.py          # Behavioral baseline deviation detection
│   ├── scoring/
│   │   └── risk_scoring.py             # Deterministic risk scoring
│   ├── storage/
│   │   ├── pipeline.py                 # Pipeline orchestrator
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
├── frontend/
│   └── (SOC dashboard web UI)
├── tests/
│   ├── test_windows_event_collector.py
│   ├── test_normalization_and_storage.py
│   ├── test_detection.py
│   ├── test_baseline.py
│   ├── test_correlation.py
│   ├── test_scoring.py
│   ├── test_ioc_extractor.py
│   ├── test_threat_intel.py
│   ├── test_llm.py
│   ├── test_integration.py
│   ├── test_e2e_scenarios.py
│   └── ...
├── .env
├── .env.example
├── .gitignore
├── analyze_threat_intel.py             # Threat intel analysis section (VirusTotal + OTX)
├── COMPLETE_GUIDE.txt
├── DEPLOYMENT_GUIDE.txt
├── DFD_Project.md
├── README.md
├── requirements.txt
├── run_collector.py
├── run_full_task.py
├── verify_threat_intel.py
└── events.db
```

---

## 3. Setup

1. Clone or open this project.
2. Copy `.env.example` to `.env` and fill in your API keys:
   ```powershell
   copy .env.example .env
   ```
   Then edit `.env` to set `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, and `DEEPSEEK_API_KEY`.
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

The test suite contains **58 comprehensive automated tests** organized across three tiers:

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
- **Deterministic Risk Scoring & Rolling-Window ML** (`backend/scoring/scoring_engine.py`, `backend/ml/anomaly_detector.py`): `run_simulation()` and `run_mixed_simulation()` default to deterministic scoring (`randomize_severity=False`). Isolation Forest aligns `batch_burst_count` with the rolling evaluation window and exposes raw unsupervised `raw_is_anomaly` flags (`use_indicator_gate=False`) for honest benchmarking.
- **Entity-Based Persistent Correlation** (`backend/correlation/correlation_engine.py`): Merges signals within the correlation window on overlapping `matched_event_ids` **or** shared `source_ip`, `username`, or `hostname:process_name` entities, supports merging into open `existing_incidents`, and records auditable `correlation_reasons`.
- **MITRE ATT&CK Mapper & SOAR Playbooks** (`backend/mitre/attack_mapper.py`, `backend/soar/playbook_engine.py`): Automated technique mapping and audited simulation-mode containment playbooks (IP blocklist / asset quarantine logged in SQLite).
- **Zero-Driver NIDS Subsystem** (`backend/nids/`): Live `psutil` TCP/UDP connection monitor, Suricata-style signature engine (10 seeded rules), pure-Python `.pcap` parser, 8 synthetic network attack scenarios, and SIEM escalation.
- **SentinelX Tamper-Evident Remote Evidence Service** (`backend/evidence/` + `verify_ledger.py`):
  - `backend/evidence/ledger.py`: Append-only segmented SHA-256 hash-chained ledger with per-device monotonic sequence enforcement and signed checkpoints (`HMAC-SHA256` via `EVIDENCE_SIGNING_KEY` or `Ed25519` via `cryptography`).
  - `backend/evidence/server.py`: Authenticated FastAPI receiver (`/v1/events`, `/v1/heartbeat`, `/v1/health/agents`, `/v1/checkpoints`) with constant-time per-agent token checks and honest heartbeat timeout wording.
  - `backend/evidence/forwarder.py`: Bounded SQLite retry queue with monotonic sequence numbers and exponential backoff.
  - Verify integrity any time with:
    ```powershell
    python verify_ledger.py --ledger-dir evidence_ledger --signing-key $env:EVIDENCE_SIGNING_KEY
    ```

## 10. Remaining Limitations & Future Scope

- Academic prototype: not an enterprise EDR/SIEM replacement; no kernel driver or destructive live firewall enforcement.
- Threat-intelligence verdicts are never fabricated; missing keys/responses stay explicitly marked.
- Future directions: Sysmon XML telemetry, local quantized LLM inference via Ollama, and RAG with NIST/CISA advisories.

---

## 10. License

This project is released under the **MIT License**.

