# TRACE — Intelligent Recovery Network

**Lost doesn't have to mean gone.**  
*Find what matters. Verify what belongs to you. Recover with confidence.*

TRACE is an intelligent lost-and-found recovery platform built for **PromptWars × NIAT-Aurora** (**The Lost & Found Detective**). Initially scoped for a university campus and architected for multi-institution expansion, TRACE replaces scattered campus messages and unverified claims with a coordinated multi-agent workflow centered on **Proof before possession**.

---

## Signature Innovation: Proof before possession

Traditional lost-and-found systems either publish sensitive item photos publicly (allowing anyone to impersonate the owner) or rely on manual desk registers.

In TRACE:
- **A similarity score never proves ownership and never authorizes item release.**
- Finders submit **Protected Ownership Evidence** (such as an inside sticker, engraving, Bluetooth pairing name, or scratch) alongside a public description.
- Protected evidence and found-item photos are **isolated from public listings, notifications, match explanations, and agent logs**.
- Claimants answer non-disclosing challenge questions, and **only an authorized human custodian** can approve collection and confirm physical handover using a **single-use, time-limited, HMAC-hashed collection code**.

---

## Coordinated Agentic Architecture

```text
Report Submitted ──▶ Intake Agent (validate, normalize, strip EXIF, isolate private evidence)
       │
       ▼
Candidate Identified ──▶ Matching Agent (pre-filter & rank; top 5 Gemini multimodal or fallback)
       │
       ▼
Claim Initiated ──▶ Verification Agent (non-disclosing questions, prompt-injection guard, 3-attempt limit)
       │
       ▼
Custodian Approval ──▶ Notification Agent (deduplicated persistent in-app alerts)
       │
       ▼
Handover Confirmed ──▶ Recovery Agent (cryptographic single-use hashed code + atomic transaction)
       │
       ▼
   Recovered
```

### Agent Responsibilities
- **Intake Agent** (`app/agents/intake.py`): Normalizes inputs, enforces protected evidence on found reports, computes content hashes, and sets initial workflow stage.
- **Matching Agent** (`app/agents/matching.py`): Pre-filters compatible candidates by category, location, and timestamp; ranks deterministically; caps expensive Gemini multimodal calls to the top 5 candidates; caches by pair content hash; and falls back cleanly to a clearly labelled `deterministic_fallback` when Gemini is unconfigured or unavailable.
- **Verification Agent** (`app/agents/verification.py`): Generates 2–3 non-disclosing ownership questions, checks responses against protected evidence (with deterministic leakage and prompt-injection guards), enforces a 3-attempt lockout, and detects conflicting claims.
- **Notification Agent** (`app/agents/notification.py`): Persists deduplicated in-app notifications with read/unread state.
- **Recovery Agent** (`app/agents/recovery.py`): Enforces custodian-only approval, generates cryptographically random 8-character collection codes stored exclusively as keyed HMAC-SHA256 hashes, and executes atomic handover verification.

---

## Technology Stack & Google Cloud Integrations

- **Backend:** Python 3.13, FastAPI, Pydantic v2
- **Frontend:** Semantic HTML5, Editorial CSS (`#10251F`, `#F5F4EF`, `#16866B`, `#D5AD64`, `#202523`, Manrope & Inter), modular vanilla JavaScript
- **AI Engine:** Google Gemini API via the official `google-genai` SDK (`gemini-2.5-flash` structured JSON + multimodal image support, with bounded timeouts/retries and explicit deterministic fallback)
- **Database:** Google Cloud Firestore (Native mode) via `google-cloud-firestore` with targeted namespace queries and `@firestore.transactional` atomic handover (`MemoryStore` available for local/offline deterministic testing)
- **Deployment Target:** Docker & Google Cloud Run (non-root runtime user, `PORT`-bound Uvicorn, Secret Manager ready)

---

## Project Structure

```text
TRACE/
  app/
    agents/          # Intake, Matching, Verification, Notification, Recovery, Orchestrator
    repositories/    # BaseStore, MemoryStore, FirestoreStore
    routes/          # FastAPI API routes & auth/CSRF guards
    schemas/         # Pydantic domain & AI structured output schemas
    security/        # PBKDF2 passwords, HMAC sessions, CSRF, rate limiter, Pillow image sanitizer
    config.py        # Environment-driven configuration
    main.py          # App factory, security headers middleware, static/template serving
  static/
    css/styles.css   # Accessible editorial design system
    js/app.js        # Frontend state, accessible dialogs, live announcements, API integration
  templates/
    index.html       # Semantic single-entry application UI
  tests/
    test_trace_suite.py
  docs/
    SUBMISSION_PACK.md
  Dockerfile
  requirements.txt
  .env.example
```

---

## Local Setup & Running

```powershell
python -m venv .venv --system-site-packages
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` and click **Explore interactive demo** to run the isolated Jury Demonstration Sandbox (`Claimant`, `Finder`, `Custodian` personas).

---

## Automated Testing

Run the test suite:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Covered scenarios:
- Landing page & health check truthfulness
- Lost/found report validation, missing private evidence rejection, invalid image bytes rejection, >4 MB upload rejection, valid PNG sanitization
- Cross-user authorization isolation, private evidence non-disclosure, protected image access restriction, and custodian-only privilege enforcement
- Full end-to-end recovery workflow (`Lost` → `Found` → `Match` → `Claim` → `Prompt-injection rejection` → `Verified claim` → `Custodian approval` → `Hashed single-use code` → `Wrong code rejection` → `Atomic handover` → `Replay rejection`)
- Verification attempt-limit lockout (`3` attempts) and top-5 candidate matching cap

---

## Security & Privacy Measures

- PBKDF2-HMAC-SHA256 per-user salted password hashing
- Signed `HttpOnly`, `SameSite=Lax` session cookies + `X-CSRF-Token` validation
- Server-enforced roles (`member`, `custodian`); client inputs cannot elevate privileges
- Strict Pillow image decoding/re-encoding (JPEG/PNG/WebP only, max 4 MB, max 4096px, EXIF stripped)
- Prompt-injection separation (`<untrusted_report_data>`) and deterministic guardrails
- Keyed HMAC-SHA256 storage for single-use timed collection codes (never stored or logged in plain text)
- Content Security Policy (`CSP`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and sliding-window rate limiting

---

## Google Cloud Run Deployment

```bash
gcloud run deploy trace-app \
  --source . \
  --region asia-south1 \
  --service-account "trace-runner@${PROJECT_ID}.iam.gserviceaccount.com" \
  --set-env-vars "APP_ENV=production,TRACE_STORAGE_BACKEND=firestore,GCP_PROJECT_ID=${PROJECT_ID},TRACE_ENABLE_DEMO=true" \
  --set-secrets "GEMINI_API_KEY=GEMINI_API_KEY:latest,TRACE_SESSION_SECRET=TRACE_SESSION_SECRET:latest" \
  --allow-unauthenticated
```

---

## Known Limitations & Roadmap

- **Current offline/local environment:** If `GEMINI_API_KEY` or `GCP_PROJECT_ID` are not configured, TRACE transparently reports `deterministic_fallback` and `memory` backend in `/api/health` and the UI status bar rather than claiming cloud execution.
- **Planned next steps:** Multi-campus tenant isolation, Google Cloud Storage signed image buckets for high-volume campuses, and automated Playwright/axe-core CI checks.
