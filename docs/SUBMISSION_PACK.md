# TRACE — Competition Submission Pack

## 1. Concise Jury Demonstration Script (90 seconds)

1. **The Problem:** On campus, lost-and-found relies on scattered group chats and unverified desks—finders hesitate to post photos publicly because anyone can claim an item.
2. **Signature Innovation — Proof before possession:** Open TRACE's **Interactive Demo Sandbox**. Show how Diya (Finder) recorded protected evidence (*gold star sticker inside lid, Bluetooth name `AaravPods`*) that stays hidden from all public listings and match screens.
3. **Coordinated Agents:** Switch to **1. Claimant (Aarav)** to inspect the matched candidate (`Matching Agent`), note the transparent factor breakdown and disclaimer that similarity is not ownership proof, and click **Verify Ownership & Claim** (`Verification Agent`).
4. **Fraud Prevention:** Submit an incorrect or prompt-injection answer first to show deterministic rejection and the 3-attempt lockout protection, then submit the authentic details so the claim routes to **Under Custodian Review**.
5. **Accountable Handover:** Switch to **3. Custodian**, review the protected evidence side-by-side with Aarav's answers, click **Approve & Authorize Collection** (`Recovery Agent`), and confirm physical handover with the single-use hashed collection code (`Recovered`). Inspect the **Agent Timeline** to confirm every action was recorded without exposing secrets.

---

## 2. LinkedIn Post Draft (Requires User Approval Before Publishing)

Built **TRACE — Intelligent Recovery Network** for **PromptWars × NIAT-Aurora** under the *Lost & Found Detective* challenge.

Losing an important belonging on campus is stressful, and traditional lost-and-found channels suffer from scattered messages and fraudulent ownership claims.

Our answer is **Proof before possession**:
- An **Intake Agent** validates reports, strips image EXIF metadata, and isolates private finder evidence.
- A **Matching Agent** pre-filters candidates by category, location, and time before invoking **Google Gemini** multimodal analysis on the top 5 candidates.
- A **Verification Agent** generates non-disclosing ownership questions with server-enforced attempt limits.
- A **Notification Agent** and **Recovery Agent** coordinate authorized custodian review and single-use HMAC-hashed collection codes backed by **Google Cloud Firestore** atomic transactions and **Google Cloud Run**.

Lost doesn't have to mean gone.

GitHub: https://github.com/maradanavamsi2007-cmd/TRACE.git  
Live App: <ADD_VERIFIED_CLOUD_RUN_URL_AFTER_DEPLOY>

#PromptWars #NIATAurora #GoogleCloud #GeminiAPI #CloudRun #Firestore #FastAPI #AI

---

## 3. Cloud Shell Deployment Commands (Run in Google Cloud Shell)

```bash
rm -rf TRACE && git clone https://github.com/maradanavamsi2007-cmd/TRACE.git && cd TRACE
PROJECT_ID="project-8790df0b-a6db-4500-a1a"
gcloud config set project "$PROJECT_ID"

gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com firestore.googleapis.com secretmanager.googleapis.com generativelanguage.googleapis.com
gcloud firestore databases create --location=asia-south1 --type=firestore-native || true

# Store secrets securely (never commit to git)
openssl rand -hex 32 | gcloud secrets create TRACE_SESSION_SECRET --data-file=- --replication-policy="automatic" || true
read -s -p "Gemini API Key: " GKEY && echo && (printf "%s" "$GKEY" | gcloud secrets create GEMINI_API_KEY --data-file=- --replication-policy="automatic" || printf "%s" "$GKEY" | gcloud secrets versions add GEMINI_API_KEY --data-file=-) && unset GKEY

gcloud iam service-accounts create trace-runner --display-name="TRACE Cloud Run Runtime" || true
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:trace-runner@${PROJECT_ID}.iam.gserviceaccount.com" --role="roles/datastore.user"
gcloud secrets add-iam-policy-binding GEMINI_API_KEY --member="serviceAccount:trace-runner@${PROJECT_ID}.iam.gserviceaccount.com" --role="roles/secretmanager.secretAccessor"
gcloud secrets add-iam-policy-binding TRACE_SESSION_SECRET --member="serviceAccount:trace-runner@${PROJECT_ID}.iam.gserviceaccount.com" --role="roles/secretmanager.secretAccessor"

gcloud run deploy trace-app \
  --source . \
  --region asia-south1 \
  --service-account "trace-runner@${PROJECT_ID}.iam.gserviceaccount.com" \
  --set-env-vars "APP_ENV=production,TRACE_STORAGE_BACKEND=firestore,GCP_PROJECT_ID=${PROJECT_ID},TRACE_ENABLE_DEMO=true" \
  --set-secrets "GEMINI_API_KEY=GEMINI_API_KEY:latest,TRACE_SESSION_SECRET=TRACE_SESSION_SECRET:latest" \
  --allow-unauthenticated
```
