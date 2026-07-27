# VIGIL — Plateforme CTI

Plateforme Cyber Threat Intelligence : dashboard, CVE, actualités, RAG, experts, OSINT, tickets SLA, War Room Narrative.

---

## Prérequis

- Python 3.10+ (venv du projet : `Projet_SECIA/venv`)
- Node.js 18+
- (Optionnel) Qdrant sur `localhost:6333` pour le RAG vectoriel — un fallback local existe sinon

---

## Lancement (2 terminaux)

### 1. Backend (API FastAPI — port 8000)

```powershell
cd c:\Users\HP\Desktop\Projet_SECIA\security-platform\backend
..\..\venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Vérifier : http://127.0.0.1:8000/health

### 2. Frontend (Vite — port 5173)

```powershell
cd c:\Users\HP\Desktop\Projet_SECIA\security-platform\frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Ouvrir : **http://127.0.0.1:5173/**

### Connexion

| Champ | Valeur |
|--------|--------|
| Email | `admin@vigil.local` |
| Mot de passe | `vigil123` |

(Compte créé automatiquement au démarrage du backend.)

---

## Variables d'environnement

Fichier `security-platform/.env` (ne pas committer les secrets) :

- `GROQ_API_KEY` — chatbot, experts, War Room, rapports
- `TAVILY_API_KEY` — recherche OSINT web
- `VIRUSTOTAL_API_KEY` / `OTX_API_KEY` / `MISP_*` — enrichissement IOC (optionnel ; mode démo sinon)
- `DATABASE_URL` — par défaut `sqlite:///./data/vigil.db`
- `QDRANT_URL` — par défaut `http://localhost:6333`

---

## Sources d'actualité (RSS)

Collectées par `backend/app/services/news_service.py` via **feedparser** :

| Source | URL du flux |
|--------|-------------|
| The Hacker News | https://feeds.feedburner.com/TheHackersNews |
| Krebs on Security | https://krebsonsecurity.com/feed/ |
| CERT-FR | https://www.cert.ssi.gouv.fr/feed/ |
| BleepingComputer | https://www.bleepingcomputer.com/feed/ |
| SecurityWeek | https://www.securityweek.com/feed/ |

Endpoint API : `GET /news?limit=20`  
Affichage : dashboard + page Threat intel.

---

## Autres collectes

| Donnée | Source |
|--------|--------|
| CVE | API NVD (`services.nvd.nist.gov`) — `POST /cti/collect` |
| Enrichissement IOC | VirusTotal / OTX / MISP (si clés) ou score démo |
| OSINT web | Tavily |

---

## Modules UI

Dashboard · War Room · Analyste · Threat intel · Enrichissement · OSINT · Experts · Tickets/SLA · Reverse · Alertes · Chatbot (✦)
