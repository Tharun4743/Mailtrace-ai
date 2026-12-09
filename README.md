# Mailtrace-ai — FastAPI + PostgreSQL + React Email Forensics

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI_%2B_scikit--learn-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![React](https://img.shields.io/badge/Frontend-React_19_%2B_Vite_%2B_Tailwind-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev/)

An email forensics and phishing analysis platform combining a **FastAPI + Uvicorn + SQLAlchemy + `scikit-learn`** backend (`backend/`, Gmail & MSAL OAuth via `google-auth` / `msal`), **PostgreSQL** (`schema_postgres.sql`), and a **React 19 + Vite + TypeScript + Tailwind** frontend (`frontend/`).

---

## ⚙️ Technical Approach & System Architecture

```mermaid
graph TD
    FE["React 19 + Vite + Tailwind (frontend/)"] --> API["FastAPI + scikit-learn (backend/)"]
    API --> OAuth["Google Auth + MSAL OAuth"]
    API --> PG[("PostgreSQL (SQLAlchemy)")]
```

---

## 🔒 License

Governed by [LICENSE.md](LICENSE.md). • [Technical Report](REPORT.pdf)
