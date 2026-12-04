# Sentinel — AI-Assisted Scam Detector

An academic prototype that combines an SMS spam classifier with transparent URL and urgency heuristics. The application uses **Streamlit**, **FastAPI**, **scikit-learn**, and **SQLite**.

> **Safety notice:** This is an educational prototype, not a production anti-phishing service. A low-risk result does not prove that a message or URL is safe. The URL module does not query a live threat-intelligence service.

## Features

- SMS classification using TF-IDF features and Logistic Regression.
- Additional urgency-language indicators with matched phrases shown to the user.
- URL structure checks (scheme, long URLs, IP hosts, punycode, suspicious words and many subdomains).
- User registration and password hashing with PBKDF2-HMAC-SHA256.
- Signed, expiring bearer sessions for user API requests.
- Per-user scan history and summary statistics.
- Feedback queue with administrator approval/rejection.
- Controlled retraining using approved feedback; a candidate model is promoted only when its accuracy on the fixed holdout split is not lower than the existing model.
- CSV export of scan history.

## Architecture

```text
Browser
  └── Streamlit frontend (app.py)
        └── HTTP + bearer session
              └── FastAPI backend (backend.py)
                    ├── SMS model: TF-IDF + Logistic Regression
                    ├── URL and urgency heuristics (utils.py)
                    └── SQLite database (users, scans, feedback)
```

## Project structure

```text
ScamDetector_Dynamic/
├── app.py
├── backend.py
├── train_model.py
├── utils.py
├── requirements.txt
├── render.yaml
├── .env.example
├── data/                 # dataset and local SQLite database (not committed)
├── models/               # trained model artifacts
├── tests/
└── .streamlit/config.toml
```

## Dataset and model setup

The training dataset is not included in this repository. Obtain the [UCI SMS Spam Collection dataset](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) from its official source and place the tab-separated file named `SMSSpamCollection` here:

```text
data/SMSSpamCollection
```

Train locally:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
python train_model.py
```

This creates:

- `models/scam_model.joblib` — model and fitted vectorizer used by the API.
- `models/model_info.json` — test-set metrics and confusion matrix.

**Before deploying**, train the model and include `models/scam_model.joblib` and `models/model_info.json` in the Git repository. Do not upload the raw dataset unless you have checked its redistribution terms. The trained model is a required runtime artifact for SMS detection.

## Run locally (two terminals)

Create local environment values using `.env.example` as a guide. Set `TOKEN_SECRET` and `ADMIN_TOKEN` to different long random values. These are environment variables; do not commit them.

PowerShell example:

```powershell
$env:TOKEN_SECRET = "replace-with-a-long-random-secret"
$env:ADMIN_TOKEN = "replace-with-a-different-long-random-secret"
$env:SQLITE_DB_PATH = "data/scam_detector.db"
uvicorn backend:app --reload
```

Second terminal:

```powershell
$env:API_BASE_URL = "http://127.0.0.1:8000"
streamlit run app.py
```

Open `http://localhost:8501`. API documentation is available at `http://127.0.0.1:8000/docs`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Free deployment guide

### 1. Push the project to GitHub

1. Create a public or private repository named `Scam-Detector`.
2. Make sure `models/scam_model.joblib` and `models/model_info.json` exist after training.
3. Review `.gitignore`; never commit `.env`, SQLite databases, raw user messages, passwords, admin tokens, or `.venv`.
4. Push the project:

```bash
git init
git add .
git commit -m "Prepare Scam Detector for deployment"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/Scam-Detector.git
git push -u origin main
```

### 2. Deploy the FastAPI backend on Render

1. Sign in to Render and create a **New Blueprint** from your GitHub repository, or create a free Web Service manually.
2. Use `render.yaml` for the service configuration.
3. Confirm `TOKEN_SECRET` and `ADMIN_TOKEN` are generated as secret environment variables. If creating the service manually, add both yourself as long random secrets.
4. Deploy and copy the backend URL, for example `https://your-service.onrender.com`.
5. Test `https://your-service.onrender.com/health` and confirm `model_ready` is `true`.

**Free-tier SQLite limitation:** Render's free web-service filesystem is ephemeral. The SQLite database can be reset when the service restarts, redeploys, or sleeps. The free service does not provide a persistent disk. Therefore, this free configuration is suitable for a classroom/demo deployment but is **not suitable for preserving real user accounts or scan history**. For persistent SQLite on Render, a paid persistent disk is needed. Do not store real personal messages in this free demo deployment.

Free backend instances may sleep when idle and take time to wake up.

### 3. Deploy Streamlit frontend on Streamlit Community Cloud

1. Open Streamlit Community Cloud and connect your GitHub account.
2. Choose the `Scam-Detector` repository, branch `main`, and main file `app.py`.
3. In the app settings, add this secret:

```toml
API_BASE_URL = "https://your-service.onrender.com"
```

4. Deploy. The frontend will call the FastAPI service using this URL.

### 4. Admin use

Open the **Admin Console** in the Streamlit app and enter the `ADMIN_TOKEN` configured on Render. Review feedback before retraining. Keep this token private and do not put it in the GitHub repository or Streamlit frontend source.

## Feedback and retraining workflow

1. A signed-in user scans a message.
2. The user suggests `ham` or `spam`.
3. Feedback is stored as pending.
4. The administrator approves or rejects the suggestion.
5. The administrator triggers retraining.
6. The candidate model is evaluated against the same deterministic holdout split from the original dataset.
7. The candidate is promoted only if holdout accuracy is at least as high as the current model.

This is **admin-triggered, feedback-based retraining**, not automatic real-time learning. Accuracy alone is not a complete measure; inspect spam precision, recall and F1 in `model_info.json` as well.

## Security and privacy notes

- User endpoints require a signed, expiring bearer token after login.
- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, not plaintext.
- Admin endpoints require `X-Admin-Token`.
- Use HTTPS in deployment and keep secrets in the hosting provider's secret settings.
- The current app is an academic demonstration. It has not undergone a security audit, rate limiting, account recovery, email verification or production penetration testing.
- The SQLite database is local to the backend process unless a persistent disk is configured.

## Known limitations and future work

- URL scoring is a transparent heuristic, not a trained URL classifier or live reputation lookup.
- SMS model performance depends on its training dataset and may not generalize to every language, region or modern scam pattern.
- Free hosting may sleep and has ephemeral local storage.
- Future improvements: persistent managed database, live URL reputation integration, multilingual SMS dataset, rate limiting, stronger session management and expanded automated tests.

## Technology stack

Python · Streamlit · FastAPI · SQLite · scikit-learn · TF-IDF · Logistic Regression · pandas · joblib
