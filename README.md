# 🛡️ Agentic AI-Based Explainable Real-Time Network Threat Intelligence System

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/flask-3.0-green.svg)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/sklearn-1.3-orange.svg)](https://scikit-learn.org/)

> Academic prototype structured as enterprise SOC software. Combines ML anomaly detection, Explainable AI (SHAP), agentic architecture, and MITRE ATT&CK framework for real-time network threat intelligence.

---

## 📁 Project Structure

```
network_threat_ai/
├── app.py                    # Main Flask app with all routes + background processing
├── packet_capture.py         # Scapy packet capture + Synthetic Traffic Generator
├── feature_engineering.py    # ML feature extraction (packet_rate, SYN ratio, port entropy...)
├── ml_engine.py              # Isolation Forest + Random Forest anomaly detection
├── xai_engine.py             # SHAP-based Explainable AI engine
├── agent_orchestrator.py     # Coordinates all 4 agents in pipeline
├── agents/
│   ├── summarizer_agent.py   # Agent 1: Traffic Summarizer
│   ├── classifier_agent.py   # Agent 2: Threat Classifier
│   ├── mitre_mapper_agent.py # Agent 3: MITRE ATT&CK Mapper
│   └── report_writer_agent.py# Agent 4: Incident Report Writer
├── risk_engine.py            # Risk scoring: Anomaly(40%) + Traffic(30%) + Attack(30%)
├── llm_engine.py             # OpenAI LLM integration with structured prompt engineering
├── report_generator.py       # ReportLab Platypus PDF incident reports
├── database.py               # SQLite database management
├── templates/
│   ├── dashboard.html        # Dark SOC dashboard with Chart.js + auto-refresh
│   ├── login.html            # Authentication page
│   ├── incidents.html        # Incident history table
│   ├── incident_detail.html  # Detailed incident view with XAI visualization
│   └── error.html            # Error page
├── requirements.txt
└── .env.example
```

---

## ⚡ Quick Setup & Run

### 1. Clone / Navigate to project
```bash
cd network_threat_ai
```

### 2. Create virtual environment
```bash
python3 -m venv venv
source venv/bin/activate        # Linux/Mac
# OR
venv\Scripts\activate           # Windows
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure environment
```bash
cp .env.example .env
# Edit .env with your settings (optional - defaults work out of the box)
nano .env
```

### 5. Run the application
```bash
# Without real packet capture (uses synthetic traffic for demo)
python app.py

# With real packet capture (requires sudo/admin privileges)
sudo python app.py
```

### Real-time Capture Notes
- To enable live packet capture instead of synthetic traffic, set the environment variable `USE_LIVE_CAPTURE=true` and optionally set `CAPTURE_INTERFACE` (default `en0` on macOS).
- Scapy is required for live capture: `pip install scapy` and the process must run with elevated privileges (root/sudo) to open the network interface.
- Alternatively control capture at runtime via the API:
```bash
# Start capture on interface en0
curl -X POST http://localhost:8000/api/system/capture \
        -H "Content-Type: application/json" \
        -H "X-API-Key: your-api-key" \
        -d '{"action":"start_capture","interface":"en0"}'

# Stop capture
curl -X POST http://localhost:8000/api/system/capture \
        -H "Content-Type: application/json" \
        -H "X-API-Key: your-api-key" \
        -d '{"action":"stop_capture"}'
```

### 6. Access the dashboard
```
http://localhost:5000
Username: admin
Password: SOCadmin123!
```

---

## 🔑 Default Credentials

| Setting | Default | Change in .env |
|---------|---------|----------------|
| Username | admin | SOC_USERNAME |
| Password | SOCadmin123! | SOC_PASSWORD |
| API Key | (none) | API_KEY |
| LLM | Template fallback | OPENAI_API_KEY |

---

## 🧠 System Architecture

```
Live Traffic/Synthetic Traffic
        ↓
[Packet Capture Thread] ──→ Thread-Safe Queue
        ↓
[Background Processing Thread]
        ↓
[Feature Engineering]
  • packet_rate    • syn_flood_ratio
  • port_entropy   • failed_handshake_rate
  • bytes/sec      • port_scan_score
        ↓
[ML Engine]
  • Isolation Forest (unsupervised)
  • Random Forest (supervised)
  • Anomaly Score → Normal/Suspicious/Malicious
        ↓ (if Suspicious or Malicious)
[Agent Orchestrator]
  ├── XAI Engine (SHAP)
  ├── Agent 1: Traffic Summarizer
  ├── Agent 2: Threat Classifier
  ├── Agent 3: MITRE ATT&CK Mapper
  ├── Risk Engine (0-100 score)
  ├── LLM Engine (OpenAI/Template)
  └── Agent 4: Incident Report Writer
        ↓
[SQLite Database]
        ↓
[SOC Dashboard] ← AJAX polling every 5s
  • Statistics   • Charts
  • Live packets • Incident table
  • PDF reports  • XAI visualizations
```

---

## 🎯 Feature Details

### ML Features Extracted
| Feature | Description | Attack Signal |
|---------|-------------|---------------|
| `packet_rate` | Packets/second from source IP | DDoS, Flood |
| `syn_flood_ratio` | SYN/(SYN+ACK) ratio | SYN Flood |
| `failed_handshake_rate` | Incomplete TCP connections | SYN Flood |
| `port_entropy` | Shannon entropy of dest ports | Port Scan |
| `port_scan_score` | Unique port ratio score | Port Scan |
| `bytes_per_second` | Data transfer rate | Exfiltration |
| `unique_destination_count` | Unique IPs contacted | Recon |

### Risk Score Formula
```
risk_score = (anomaly_score × 0.40) + (traffic_intensity × 0.30) + (attack_severity × 0.30)
```
- Output: 0-100 scale
- Severity: Critical(≥75) | High(≥50) | Medium(≥25) | Low(<25)

### MITRE ATT&CK Mappings
| Attack | MITRE ID | Technique |
|--------|----------|-----------|
| SYN Flood | T1498 | Network Denial of Service |
| Port Scan | T1046 | Network Service Discovery |
| Data Exfil | T1048 | Exfiltration Over Alternative Protocol |
| Brute Force | T1110 | Brute Force |
| Recon | T1595 | Active Scanning |

---

## 🔌 REST API Reference

All API endpoints require authentication (session or `X-API-Key` header).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/stats` | Dashboard statistics |
| GET | `/api/packets?limit=50` | Recent captured packets |
| GET | `/api/incidents?limit=100` | Incident history |
| GET | `/api/incident/<id>` | Single incident detail |
| POST | `/api/incident/<id>/status` | Update incident status |
| POST | `/api/analyze` | Analyze a packet via REST |
| POST | `/api/risk_breakdown` | Get risk score breakdown |
| POST | `/api/system/control` | Start/stop traffic generator |
| GET | `/report/<id>/pdf` | Download PDF report |

### Example API Usage
```bash
# Analyze a suspicious packet
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key" \
  -d '{
    "source_ip": "45.33.32.156",
    "destination_ip": "192.168.1.10",
    "protocol": "TCP",
    "destination_port": 22,
    "packet_size": 64,
    "flags": "SYN"
  }'
```

---

## 🔬 Research Level Analysis

### 📌 Novelty Angle for Publication
This system introduces a **multi-layer agentic AI pipeline** for network security that combines:
1. **Unsupervised anomaly detection** (Isolation Forest) requiring no labeled data
2. **Post-hoc SHAP explainability** for black-box ML transparency in security contexts
3. **LLM-augmented threat intelligence** generation with structured prompt engineering
4. **Automated MITRE ATT&CK mapping** without manual analyst intervention

The novelty lies in the **seamless integration** of XAI + LLM agents + MITRE mapping in a real-time pipeline, addressing the **explainability gap** in production IDS systems.

### 📄 Suggested Research Paper Titles
1. *"AgentXIDS: An Agentic Explainable AI Framework for Real-Time Network Intrusion Detection"*
2. *"Toward Transparent SOC Automation: Combining SHAP Explanations and LLM Agents for Network Threat Intelligence"*
3. *"MITRE-Aware Anomaly Detection: Integrating SHAP-Based XAI with Automated ATT&CK Technique Mapping"*

### 🎓 Target Journals/Conferences
- **IEEE Transactions on Information Forensics and Security** (Q1)
- **Computers & Security** (Elsevier, Q1)
- **ACM CCS** (Conference on Computer and Communications Security)
- **IEEE S&P** (Symposium on Security and Privacy)
- **USENIX Security Symposium**
- **NDSS** (Network and Distributed System Security)

### 📊 Comparison with Traditional IDS

| Capability | Traditional IDS (Snort/Suricata) | This System |
|------------|----------------------------------|-------------|
| Detection Method | Signature/Rule-based | ML + AI (unsupervised+supervised) |
| Zero-day Detection | Limited | Yes (Isolation Forest) |
| Explainability | None | SHAP feature attribution |
| Report Generation | Basic log entries | Full AI-generated narratives |
| MITRE Mapping | Manual | Automated |
| LLM Integration | None | GPT-based threat intelligence |
| False Positive Rate | High (rule tuning required) | Lower (ML adaptive) |
| Setup Complexity | High (rule writing) | Medium (auto-trains) |

### 🏆 Evaluation Strategy
1. **Dataset**: NSL-KDD, CICIDS2017, CICIDS2018 (publicly available labeled IDS datasets)
2. **Metrics**: Detection Rate, False Positive Rate, F1-Score, AUC-ROC
3. **XAI Evaluation**: SHAP fidelity score, explanation consistency
4. **LLM Quality**: BLEU/ROUGE scores for report quality vs expert-written reports
5. **Performance**: Throughput (packets/second), latency per detection

---

## 🔒 Security Notes
- API keys stored in environment variables only (never hardcoded)
- Input sanitization on all user-facing endpoints
- Session-based authentication with CSRF protection
- Packet logs sanitized before display (XSS prevention)
- Passwords hashed with SHA-256 (production: use bcrypt)

---

## 📝 Module Explanations

| Module | Purpose | Key Algorithm |
|--------|---------|---------------|
| `packet_capture.py` | Live traffic + synthetic generation | Scapy sniff() + threading |
| `feature_engineering.py` | Transform packets → ML features | Shannon entropy, rolling windows |
| `ml_engine.py` | Anomaly detection | Isolation Forest + Random Forest |
| `xai_engine.py` | Explain predictions | SHAP KernelExplainer |
| `agent_orchestrator.py` | Coordinate agent pipeline | Sequential agent calls |
| `risk_engine.py` | Quantify threat risk | Weighted composite scoring |
| `llm_engine.py` | Generate threat narratives | Structured prompt engineering |
| `report_generator.py` | Professional PDF reports | ReportLab Platypus flowables |
| `database.py` | Persist all data | SQLite with context managers |

---

*Built as an academic prototype for demonstration before cybersecurity experts.*
*Focus: modularity, explainability, intelligence, and automation.*
