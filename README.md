# 🛡️ Mailtrace AI

**Intelligent phishing detection, email forensics, and header threat analyzer combining a 5-layer deterministic risk engine, SPF/DKIM/DMARC validation, and NLP threat classification.**

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI_%2B_scikit--learn-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React_19_%2B_Vite_%2B_Tailwind-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL_%2B_SQLAlchemy-4169E1?style=flat-square&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/License-Proprietary-DC2626?style=flat-square)](LICENSE.md)

---

## 🖼️ Visual Preview & System Architecture

> **Architecture Overview:** End-to-end automated mailbox ingestion, 5-layer threat scoring, cryptographic evidence hashing, and real-time SOC dashboard. Detailed specifications are available in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and the [Technical Report](REPORT.pdf).

```mermaid
graph TD
    FE["React 19 + TypeScript + Tailwind + Recharts (frontend/)"] <-->|REST API & WebSockets| API["FastAPI + Uvicorn (backend/)"]
    OAuth["Google Workspace & Microsoft 365 OAuth / .eml Upload"] --> Worker["Background Mailbox Monitor & MIME Parser"]
    Worker --> API
    API --> Engine["5-Layer Risk Engine + scikit-learn TF-IDF/LogReg"]
    API --> DNS["SPF / DKIM / DMARC DNS Validator & GeoIP"]
    API --> Evidence["SHA-256 Evidence Integrity & ReportLab PDF Export"]
    API --> PG[("PostgreSQL / SQLAlchemy")]
```

---

## Existing Solutions & Critical Gaps

- **Opaque Black-Box Scoring**: Many legacy spam gateways and cloud email filters issue binary allow/block verdicts without exposing which header, authentication, or content signals drove the decision.
- **Fragmented Forensics**: Analysts often switch between separate tools for SPF/DKIM/DMARC DNS lookups, GeoIP/ASN attribution, URL inspection, and attachment triage, slowing incident response.
- **Weak Chain-of-Custody**: Standard inbox filters rarely compute canonical cryptographic hashes over captured messages or export structured, audit-ready forensic dossiers.

---

## Proposed Solution

**Mailtrace AI** unifies automated mailbox ingestion, multi-layer threat scoring, cryptographic email authentication, and forensic reporting into a single SOC-ready platform:

- **Explainable 5-Layer Risk Engine**: Combines a `scikit-learn` TF-IDF + Logistic Regression classifier with five weighted deterministic layers (Sender Reputation & Brand Lookalikes, SPF/DKIM/DMARC Auth, Content NLP & Phishing Intent, Deceptive/Raw-IP URLs, and Dangerous Attachments) to produce a transparent `0–100` score (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`).
- **Automated Ingestion & Real-Time Triage**: Polls Google Workspace (`google-auth`) and Microsoft 365 (`msal`) mailboxes in the background, supports direct `.eml` uploads, and streams live alerts over `/api/v1/ws` to the React 19 SOC dashboard.
- **Tamper-Evident Forensics**: Computes canonical SHA-256 evidence digests and exports structured forensic PDF dossiers via `ReportLab`.

---

## Technical Approach & System Architecture

Mailtrace AI separates ingestion, multi-layer analysis, and presentation across a FastAPI backend, PostgreSQL persistence, and a React 19 + TypeScript frontend:

```mermaid
flowchart TD
    Ingest["OAuth Mailboxes (Google / Microsoft 365) & .eml Upload"] --> Parser["Background Mailbox Monitor & MIME Parser"]
    Parser --> API["FastAPI + Uvicorn Backend"]
    API --> Risk["5-Layer Risk Engine & TF-IDF / LogReg Classifier"]
    API --> Auth["SPF / DKIM / DMARC (dnspython) & GeoIP Attribution"]
    API --> Custody["SHA-256 Evidence Hashing & ReportLab PDF Export"]
    API --> DB[("PostgreSQL + SQLAlchemy 2.0")]
    API <-->|"REST API & /api/v1/ws"| UI["React 19 + Tailwind + Recharts SOC Dashboard"]
```

---

## Impact

- **Faster SOC Triage**: Consolidates header authentication, NLP phishing intent, URL/attachment analysis, and GeoIP attribution into one `0–100` explainable verdict.
- **Audit-Ready Evidence**: Canonical SHA-256 hashing and `ReportLab` PDF dossiers preserve chain-of-custody for security reviews and incident documentation.
- **Continuous Protection**: Background OAuth mailbox polling paired with WebSocket alerting surfaces high-risk emails as they arrive without manual `.eml` exports.

---

## ✨ Key Features

- **5-Layer Deterministic Risk Scoring & ML Classifier**: Combines a `scikit-learn` TF-IDF (`ngram_range=(1, 2)`) + Logistic Regression classifier with five weighted scoring layers—Sender Reputation & Brand Lookalikes (20), SPF/DKIM/DMARC Auth (15), Content NLP & Phishing Intent (25), Deceptive/Raw-IP URLs (20), and Dangerous Attachments (20)—to produce an explainable `0–100` risk score (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`).
- **Cryptographic Auth & Infrastructure Attribution**: Validates SPF, DKIM, and DMARC policy alignment via `dnspython` DNS TXT lookups and receiving-MTA `Authentication-Results` parsing, alongside GeoIP/ASN infrastructure attribution via `ipapi.co`.
- **Automated OAuth Mailbox Monitoring & `.eml` Ingestion**: Continuously polls connected Google Workspace (`google-auth`) and Microsoft 365 (`msal`) mailboxes in the background while supporting direct `.eml` file uploads and instant API payload analysis.
- **Real-Time WebSocket Threat Alerting**: Streams instant threat notifications over `/api/v1/ws` to the SOC analyst dashboard with quarantine and mark-safe triage workflows.
- **SHA-256 Chain-of-Custody & Forensic PDF Dossiers**: Computes canonical SHA-256 evidence digests to detect post-capture tampering and generates structured SOC/courtroom-grade forensic PDF reports using `ReportLab`.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS 4, Recharts, Lucide React, Axios |
| **Backend API** | FastAPI, Uvicorn, Pydantic v2, Python-JOSE (JWT), Passlib & Bcrypt |
| **AI & Threat Engine** | `scikit-learn` (TF-IDF + Logistic Regression), `joblib`, Deterministic Regex Heuristics |
| **Email & DNS Forensics** | `dnspython` (SPF/DKIM/DMARC), `google-auth` & `google-api-python-client`, `msal`, GeoIP |
| **Database & Reporting** | PostgreSQL (`schema_postgres.sql`), SQLAlchemy 2.0, ReportLab (PDF), WebSockets |

---

## 👨‍💻 Author & Links

<table border="0" itemscope itemtype="https://schema.org/Person">
  <tr>
    <td width="130" align="center" valign="middle">
      <img src="https://github.com/Tharun4743.png" width="105" style="border-radius: 6px;" alt="Tharunkumar K — Full Stack Developer & AI Systems Engineer at V.S.B. Engineering College" title="Tharunkumar K — V.S.B. Engineering College (VSBEC)" itemprop="image" />
    </td>
    <td>
      <h3 itemprop="name">Tharunkumar K</h3>
      <p>
        <b itemprop="jobTitle">Full-Stack Systems Engineer &amp; AI/ML Developer</b> | <b>V.S.B. Engineering College (VSBEC)</b><br/>
        🎓 <b>B.Tech in Information Technology</b> — <b>V.S.B. Engineering College, Karur</b> (Batch 2024–2028)<br/>
        💼 <b>Full-Stack Engineering Intern</b> — <b>Neura Global</b> (Certificate ID: <code>NG/SIP/2026/015</code>) · <b>Software Intern</b> — <b>Infosys Springboard</b><br/>
        🏆 <b>1st Place Winner</b> — <b>Code Thugs 2K26</b> | 🥉 <b>3rd Prize</b> — <b>Neural Minds AI/ML Hackathon</b><br/>
        🇮🇳 <b>National Finalist</b> — <b>Odoo × NMIT 2026 &amp; India Innovates 2026</b> | 🚀 <b>SIH 2025 &amp; 2026 Top 50 Nominee</b>
      </p>
      <p>
        🚀 <b>Flagship Engineering Systems:</b><br/>
        • ⚡ <b>GOAT Code Editor (GOAT-CE)</b> — Real-Time Collaborative Web IDE, WebRTC Voice Mesh &amp; AI &nbsp;<a href="https://github.com/Tharun4743/GOAT-CE"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://goatcode-editor.onrender.com"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        • 🏛️ <b>VSBEC IT Vault (TaskManager)</b> — Institutional Task Governance, Coding Sandbox &amp; LeetCode/GitHub Sync &nbsp;<a href="https://github.com/Tharun4743/taskmanager"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://taskmanagervsbec.vercel.app/"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        <a href="https://tharunkumark4743.netlify.app/"><img src="https://img.shields.io/badge/Portfolio-0284c7?style=flat-square&logo=googlechrome&logoColor=white" alt="Portfolio" /></a>&nbsp;
        <a href="https://github.com/Tharun4743"><img src="https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white" alt="GitHub" /></a>&nbsp;
        <a href="https://www.linkedin.com/in/tharunkumark4743"><img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white" alt="LinkedIn" /></a>&nbsp;
        <a href="https://leetcode.com/u/Tharunkumar__K/"><img src="https://img.shields.io/badge/LeetCode-FFA116?style=flat-square&logo=leetcode&logoColor=white" alt="LeetCode" /></a>&nbsp;
        <a href="mailto:tharunkumark42007@gmail.com"><img src="https://img.shields.io/badge/Email-EA4335?style=flat-square&logo=gmail&logoColor=white" alt="Email" /></a>
      </p>
    </td>
  </tr>
</table>

---

## 🔒 License

Governed by [LICENSE.md](LICENSE.md). Copyright (c) 2024–2026 Tharunkumar K. All Rights Reserved.

<!--
SEO & Recruiter Metadata:
Project: Mailtrace-ai (Mailtrace AI)
Author: Tharunkumar K (Tharun4743) — B.Tech IT, V.S.B. Engineering College (VSBEC), Karur
Domain: Cybersecurity, Email Forensics, Phishing Detection, Threat Intelligence, SOC Automation
Key Technologies: FastAPI, React 19, TypeScript, Tailwind CSS, PostgreSQL, SQLAlchemy, scikit-learn, TF-IDF, Logistic Regression, dnspython, SPF, DKIM, DMARC, Google OAuth, Microsoft MSAL, ReportLab, WebSockets, SHA-256 Evidence Integrity
-->