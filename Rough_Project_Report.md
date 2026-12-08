# Windows Security Monitoring & AI Threat Analysis SOC — Rough Project Report

## 1. Project Overview
**Title:** Windows Security Monitoring & AI Threat Analysis SOC  
**Goal:** A lightweight, real-time Security Operations Center (SOC) prototype that collects Windows security/system logs (plus safe simulated attack scenarios), detects threats using rule-based, behavioral, and machine learning engines, enriches indicators with Threat Intelligence, generates AI-assisted investigation reports, and supports analyst-approved SOAR responses.

---

## 2. Problem Statement
Traditional log viewers show raw, noisy Windows Event Logs that are difficult for analysts or students to interpret quickly. Small organizations and learners need a unified dashboard that:
1. Translates raw logs into plain-English security events.
2. Combines **signature rules**, **behavioral baselines**, and **machine learning** to catch both known and unknown threats.
3. Explains *why* an alert happened and *what to do next* using AI.

---

## 3. System Architecture & Pipeline
Events flow through an end-to-end automated pipeline implemented in Python (FastAPI + SQLite):

```mermaid
flowchart LR
    A["Windows Event Log / Simulator"] --> B["Normalization & SQLite Storage"]
    B --> C["Detection Rules (9 Seeded)"]
    B --> D["Behavioral Baselines (5 Seeded)"]
    B --> E["Isolation Forest ML"]
    C & D & E --> F["Correlation Engine -> Incidents"]
    F --> G["Risk Scoring (0-100)"]
    G --> H["Threat Intel (VT / AbuseIPDB / OTX)"]
    H --> I["Gemini AI 5-Step Investigation"]
    I --> J["Analyst Review & SOAR Playbooks"]
```

---

## 4. Key Modules & Features
| Module | Purpose |
| :--- | :--- |
| **Live Windows Event Collector** | Polls real `System`, `Application`, and `Security` (Admin) Windows Event Logs every 10s using saved cursors (`win32evtlog`). |
| **Safe Attack Simulator** | Simulates 9 attack scenarios (e.g., Malicious IP, Ransomware, Data Exfiltration, Brute Force, PowerShell) + Mixed 150-IP batch with randomized severities and matching risk bands. |
| **Detection Rule Engine** | Evaluates customizable `AND`/`OR` rules (thresholds, substrings, IP prefixes) over rolling time windows. |
| **Behavioral Baseline Engine** | Detects deviations from normal event volume, failed login counts, process activity, and login hours. |
| **ML Anomaly Detection** | Uses `scikit-learn` **Isolation Forest** to score events (`0–100`) and explain anomalies in plain English. |
| **Correlation & Risk Scoring** | Groups related signals into Incidents and assigns a `0–100` Risk Score (`Low`, `Medium`, `High`, `Critical`). |
| **Threat Intelligence** | Queries VirusTotal, AbuseIPDB, AlienVault OTX (with local watchlist & mock fallback) to flag malicious IPs. |
| **AI Investigation (Gemini AI)** | Generates a 5-step investigation summary, risk assessment, and recommended actions (with deterministic offline fallback). |
| **SOAR & Blocklist** | Executes analyst-approved playbooks (simulated IP blocklist & host/account quarantine) with an execution log. |
| **Forensic Export & Dashboard UI** | Exports incident reports in HTML/JSON, supports Light/Dark mode, incident pagination, search/filters, and **Reset Demo**. |

---

## 5. Tech Stack
- **Backend:** Python 3.13, FastAPI, Uvicorn, SQLite
- **Machine Learning:** `scikit-learn` (Isolation Forest)
- **Windows Integration:** `pywin32` (`win32evtlog`)
- **AI & Threat Intel:** Gemini AI API, VirusTotal, AbuseIPDB, AlienVault OTX
- **Frontend:** Vanilla HTML5, CSS3, JavaScript (single-page dashboard)
- **Testing:** `pytest` / `unittest` (95 automated unit & integration tests passing)

---

## 6. 5-Minute Mentor Demo Script
1. **Start Clean:** Click **`Reset Demo`** so the dashboard starts from zero.
2. **Show Real Windows Logs:** Click **`Live Collector`**, open **Event Logs**, and show real `System`/`Application` events arriving.
3. **Simulate an Attack:** Pick **PowerShell Execution** or **Ransomware** in the **Quick Simulator** and click **Run Scenario**.
4. **Walk Through the Incident:** Open the **Incidents** tab to show:
   - Severity & Risk Score badge
   - Triggered Detection, Baseline, and ML signals
   - Threat Intel verdict & **5-Step AI Investigation**
   - **Approve & Execute** a SOAR action → verify it appears in **SOAR & Blocklist**.
5. **Show ML & Rules:** Briefly show **AI & ML** (Isolation Forest anomaly scores) and **Rules / Baselines** tabs, then export a **Forensic HTML Report**.

---

## 7. 10-Week Project Progress Timeline
| Week | Milestone / Tasks Completed | Status |
| :--- | :--- | :--- |
| **Week 1** | Topic selection, requirements gathering, and SOC architecture design | Completed |
| **Week 2** | Environment setup (Python, FastAPI, SQLite) and database schema design | Completed |
| **Week 3** | Windows Event Log collector (`win32evtlog`) and event normalization | Completed |
| **Week 4** | Safe attack simulator (9 scenarios + mixed IP pool) | Completed |
| **Week 5** | Detection Rule Engine (`AND`/`OR` rules) and Behavioral Baseline Engine | Completed |
| **Week 6** | Machine Learning module (Isolation Forest anomaly detection & scoring) | Completed |
| **Week 7** | Incident correlation engine and `0–100` Risk Scoring model | Completed |
| **Week 8** | Threat Intelligence integration (VirusTotal, AbuseIPDB, OTX) & Gemini AI 5-step investigation | Completed |
| **Week 9** | SOAR playbooks (IP blocklist, asset quarantine), dashboard UI, and forensic export | Completed |
| **Week 10** | End-to-end testing (`pytest`), UI polish, pagination, demo reset, and final report preparation | Completed |

---

## 8. Future Scope
- Real Windows Firewall (`netsh`) / Active Directory enforcement for SOAR playbooks.
- Multi-host / remote agent log forwarding.
- Full system-wide audit logging for all analyst actions.

---

## 9. References & Research Papers
1. **Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008).** *Isolation Forest.* IEEE International Conference on Data Mining (ICDM), pp. 413–422. (Core algorithm behind the ML anomaly detection engine.) DOI: [https://doi.org/10.1109/ICDM.2008.17](https://doi.org/10.1109/ICDM.2008.17) | IEEE Xplore: [https://ieeexplore.ieee.org/document/4781136](https://ieeexplore.ieee.org/document/4781136)
2. **Bhatt, S. N., Manadhata, P. K., & Zomlot, L. (2014).** *The Operational Role of Security Information and Event Management Systems.* IEEE Security & Privacy, 12(5), 35–41. DOI: [https://doi.org/10.1109/MSP.2014.103](https://doi.org/10.1109/MSP.2014.103)
3. **Du, M., Li, F., Zheng, G., & Srikumar, V. (2017).** *DeepLog: Anomaly Detection and Diagnosis from System Logs through Deep Learning.* Proceedings of the 24th ACM Conference on Computer and Communications Security (CCS '17). DOI: [https://doi.org/10.1145/3133956.3134015](https://doi.org/10.1145/3133956.3134015)
4. **Islam, C., Babar, M. A., & Nepal, S. (2019).** *A Multi-Vocal Review of Security Orchestration.* ACM Computing Surveys, 52(2), Article 37, pp. 1–45. (Foundational survey on SOAR architectures and playbooks.) DOI: [https://doi.org/10.1145/3305268](https://doi.org/10.1145/3305268)
5. **Wagner, T. D., Mahbub, K., Palomar, E., & Abdallah, A. E. (2019).** *Cyber threat intelligence sharing: Survey and research directions.* Computers & Security, Vol. 87, 101589. DOI: [https://doi.org/10.1016/j.cose.2019.101589](https://doi.org/10.1016/j.cose.2019.101589)
6. **Habibzadeh, A., Feyzi, F., & Atani, R. E. (2025).** *Large Language Models for Security Operations Centers: A Comprehensive Survey.* arXiv preprint. [https://arxiv.org/abs/2509.10858](https://arxiv.org/abs/2509.10858)
7. **Singh, R., Tariq, S., Jalalvand, F., Chhetri, M. B., Nepal, S., Paris, C., & Lochner, M. (2025).** *LLMs in the SOC: An Empirical Study of Human-AI Collaboration in Security Operations Centres.* arXiv preprint. [https://arxiv.org/abs/2508.18947](https://arxiv.org/abs/2508.18947)
8. **NIST Special Publication 800-92.** *Guide to Computer Security Log Management.* National Institute of Standards and Technology. [https://csrc.nist.gov/publications/detail/sp/800-92/final](https://csrc.nist.gov/publications/detail/sp/800-92/final)
9. **NIST Special Publication 800-61 Rev. 2.** *Computer Security Incident Handling Guide.* National Institute of Standards and Technology. [https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
10. **Scikit-learn Documentation.** *`sklearn.ensemble.IsolationForest`.* [https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
11. **Microsoft Learn.** *Windows Event Logging & Security Auditing.* [https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging)
12. **FastAPI Documentation.** *FastAPI Framework.* [https://fastapi.tiangolo.com/](https://fastapi.tiangolo.com/)
