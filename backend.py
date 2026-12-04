"""FastAPI service for the Scam Detector academic prototype."""
from dotenv import load_dotenv

load_dotenv()
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import pandas as pd
from fastapi import FastAPI, Header, HTTPException, Depends
from pydantic import BaseModel, Field
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

from utils import clean_text, analyze_url, analyze_urgency
from train_model import load_dataset, MODEL_PATH, INFO_PATH

BASE_DIR = Path(__file__).resolve().parent
DB = Path(os.getenv("SQLITE_DB_PATH", str(BASE_DIR / "data" / "scam_detector.db")))
TOKEN_SECRET = os.getenv("TOKEN_SECRET", "")
TOKEN_TTL_HOURS = int(os.getenv("TOKEN_TTL_HOURS", "12"))
app = FastAPI(title="Scam Detector API", version="2.0", description="Academic SMS and URL risk analysis prototype")

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=100)
class SMS(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
class URL(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
class Feedback(BaseModel):
    scan_id: int = Field(gt=0)
    suggested_label: str


@contextmanager
def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=20)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def timestamp():
    return datetime.now(timezone.utc).isoformat()

def pw_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310000).hex()

def make_token(username):
    if not TOKEN_SECRET:
        raise HTTPException(503, "Server authentication is not configured. Set TOKEN_SECRET.")
    payload = {"sub": username, "exp": int((datetime.now(timezone.utc) + timedelta(hours=TOKEN_TTL_HOURS)).timestamp())}
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    signature = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + signature

def current_user(authorization: str = Header(default="")):
    if not TOKEN_SECRET:
        raise HTTPException(503, "Server authentication is not configured.")
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in required")
    try:
        body, signature = authorization[7:].split(".", 1)
        expected = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("signature")
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()))
        if int(payload["exp"]) < int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("expired")
        return payload["sub"]
    except Exception:
        raise HTTPException(401, "Session is invalid or expired. Please sign in again.")

def admin(token):
    expected = os.getenv("ADMIN_TOKEN", "")
    if not expected or not secrets.compare_digest(token or "", expected):
        raise HTTPException(401, "Invalid administrator token")

def bundle():
    path = Path(MODEL_PATH)
    if not path.exists():
        return None
    return joblib.load(path)

@app.on_event("startup")
def startup():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, salt TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, username TEXT NOT NULL, kind TEXT NOT NULL,
          content TEXT NOT NULL, prediction TEXT NOT NULL, risk_score INTEGER NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL,
          username TEXT NOT NULL, suggested_label TEXT NOT NULL, status TEXT DEFAULT 'pending',
          created_at TEXT NOT NULL, UNIQUE(scan_id, username),
          FOREIGN KEY(scan_id) REFERENCES scans(id));
        CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(username, id DESC);
        CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status);
        """)

@app.get("/")
def root():
    return {"message": "Scam Detector API running", "docs": "/docs"}

@app.get("/health")
def health():
    return {"status": "ok", "model_ready": Path(MODEL_PATH).exists(), "database": "sqlite"}

@app.post("/auth/signup")
def signup(x: Credentials):
    salt = secrets.token_hex(16)
    with connect() as c:
        try:
            c.execute("INSERT INTO users VALUES(?,?,?)", (x.username, pw_hash(x.password, salt), salt))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username already exists")
    return {"success": True, "message": "Account created. Please sign in."}

@app.post("/auth/login")
def login(x: Credentials):
    with connect() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (x.username,)).fetchone()
    if not row or not hmac.compare_digest(pw_hash(x.password, row["salt"]), row["password_hash"]):
        raise HTTPException(401, "Invalid username or password")
    return {"success": True, "username": x.username, "access_token": make_token(x.username), "token_type": "bearer"}

@app.post("/analyze")
def analyze(x: SMS, username: str = Depends(current_user)):
    b = bundle()
    if b is None:
        raise HTTPException(503, "SMS model is missing. Add the dataset and run python train_model.py.")
    msg = clean_text(x.text)
    vec = b["vectorizer"].transform([msg])
    pred = str(b["model"].predict(vec)[0])
    probs = b["model"].predict_proba(vec)[0]
    urgency = analyze_urgency(msg)
    result = {"prediction": pred, "confidence": round(float(max(probs)), 4), "urgency": urgency}
    with connect() as c:
        cur = c.execute("INSERT INTO scans(username,kind,content,prediction,risk_score,created_at) VALUES(?,?,?,?,?,?)",
                        (username, "sms", msg, pred, urgency["score"], timestamp()))
        scan_id = cur.lastrowid
    return {"scan_id": scan_id, **result}

@app.post("/analyze-url")
def url_check(x: URL, username: str = Depends(current_user)):
    result = analyze_url(x.url)
    if result.get("error"):
        raise HTTPException(400, result["error"])
    with connect() as c:
        cur = c.execute("INSERT INTO scans(username,kind,content,prediction,risk_score,created_at) VALUES(?,?,?,?,?,?)",
                        (username, "url", x.url, result["level"], result["score"], timestamp()))
        scan_id = cur.lastrowid
    return {"scan_id": scan_id, **result}

@app.post("/feedback")
def feedback(x: Feedback, username: str = Depends(current_user)):
    label = x.suggested_label.lower().strip()
    if label not in ("ham", "spam"):
        raise HTTPException(400, "Label must be ham or spam")
    with connect() as c:
        scan = c.execute("SELECT id FROM scans WHERE id=? AND username=? AND kind='sms'", (x.scan_id, username)).fetchone()
        if not scan:
            raise HTTPException(404, "SMS scan not found")
        try:
            c.execute("INSERT INTO feedback(scan_id,username,suggested_label,created_at) VALUES(?,?,?,?)",
                      (x.scan_id, username, label, timestamp()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Feedback already submitted")
    return {"success": True, "status": "pending_review"}

@app.get("/history")
def history(username: str = Depends(current_user)):
    with connect() as c:
        rows = c.execute("SELECT id,kind,content,prediction,risk_score,created_at FROM scans WHERE username=? ORDER BY id DESC LIMIT 100", (username,)).fetchall()
    return [dict(r) for r in rows]

@app.get("/stats")
def stats(username: str = Depends(current_user)):
    with connect() as c:
        total = c.execute("SELECT COUNT(*) n FROM scans WHERE username=?", (username,)).fetchone()["n"]
        flagged = c.execute("SELECT COUNT(*) n FROM scans WHERE username=? AND ((kind='sms' AND prediction='spam') OR (kind='url' AND risk_score>=40))", (username,)).fetchone()["n"]
    return {"total_scans": total, "suspicious_scans": flagged}

@app.get("/admin/feedback")
def pending(x_admin_token: str = Header(default="")):
    admin(x_admin_token)
    with connect() as c:
        rows = c.execute("""SELECT f.id,f.scan_id,f.username,f.suggested_label,f.status,s.content,s.prediction
        FROM feedback f JOIN scans s ON s.id=f.scan_id ORDER BY f.id DESC""").fetchall()
    return [dict(r) for r in rows]

@app.post("/admin/review/{fid}")
def review(fid: int, decision: str, x_admin_token: str = Header(default="")):
    admin(x_admin_token)
    if decision not in ("approved", "rejected"):
        raise HTTPException(400, "Invalid decision")
    with connect() as c:
        cur = c.execute("UPDATE feedback SET status=? WHERE id=? AND status='pending'", (decision, fid))
        if cur.rowcount == 0:
            raise HTTPException(404, "Pending feedback not found")
    return {"success": True, "status": decision}

@app.post("/admin/retrain")
def retrain(x_admin_token: str = Header(default="")):
    admin(x_admin_token)
    old = bundle()
    if old is None:
        raise HTTPException(503, "Train initial model first")
    base = load_dataset()
    Xtr, Xte, ytr, yte = train_test_split(base.message, base.label, test_size=0.2, random_state=42, stratify=base.label)
    with connect() as c:
        rows = c.execute("SELECT s.content,f.suggested_label FROM feedback f JOIN scans s ON s.id=f.scan_id WHERE f.status='approved'").fetchall()
    extra = pd.DataFrame([dict(r) for r in rows], columns=["content", "suggested_label"])
    training = pd.DataFrame({"message": Xtr, "label": ytr})
    if not extra.empty:
        extra = extra.rename(columns={"content": "message", "suggested_label": "label"})
        extra["message"] = extra.message.map(clean_text)
        extra = extra[extra.message.str.len() > 0]
        training = pd.concat([training, extra], ignore_index=True)
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=10000)
    train_vec = vectorizer.fit_transform(training.message)
    model = LogisticRegression(max_iter=1000, class_weight="balanced").fit(train_vec, training.label)
    test_vec = vectorizer.transform(Xte)
    new_acc = float(accuracy_score(yte, model.predict(test_vec)))
    old_acc = float(accuracy_score(yte, old["model"].predict(old["vectorizer"].transform(Xte))))
    promoted = new_acc >= old_acc
    result = {"promoted": promoted, "new_accuracy": new_acc, "previous_accuracy": old_acc, "approved_feedback_rows": len(extra)}
    if promoted:
        Path(MODEL_PATH).parent.mkdir(parents=True, exist_ok=True)
        tmp = str(MODEL_PATH) + ".tmp"
        joblib.dump({"vectorizer": vectorizer, "model": model}, tmp)
        os.replace(tmp, MODEL_PATH)
        info = {**result, "version": datetime.now().strftime("%Y%m%d-%H%M%S"), "trained_at": timestamp()}
        Path(INFO_PATH).parent.mkdir(parents=True, exist_ok=True)
        Path(INFO_PATH).write_text(json.dumps(info, indent=2), encoding="utf-8")
    else:
        result["message"] = "New model not promoted because holdout accuracy decreased."
    return result

@app.get("/admin/model-info")
def model_info(x_admin_token: str = Header(default="")):
    admin(x_admin_token)
    path = Path(INFO_PATH)
    if not path.exists():
        return {"message": "No model report yet"}
    return json.loads(path.read_text(encoding="utf-8"))
