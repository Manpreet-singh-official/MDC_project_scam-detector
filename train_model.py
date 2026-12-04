"""Train the SMS spam classifier from the UCI SMS Spam Collection file."""
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split
from utils import clean_text

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "SMSSpamCollection"
MODEL_PATH = BASE_DIR / "models" / "scam_model.joblib"
INFO_PATH = BASE_DIR / "models" / "model_info.json"

def load_dataset():
    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_PATH}. Place the UCI SMSSpamCollection file in the data folder.")
    df = pd.read_csv(DATA_PATH, sep="\t", header=None, names=["label", "message"], encoding="utf-8")
    df = df.dropna(subset=["label", "message"])
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    df["message"] = df["message"].map(clean_text)
    df = df[df["label"].isin(["ham", "spam"]) & (df["message"] != "")]
    df = df.drop_duplicates(subset=["label", "message"])
    if df["label"].nunique() != 2:
        raise ValueError("Dataset must contain both ham and spam labels.")
    return df.reset_index(drop=True)

def main():
    df = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(df.message, df.label, test_size=0.2, random_state=42, stratify=df.label)
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=10000)
    xtr = vectorizer.fit_transform(X_train)
    model = LogisticRegression(max_iter=1000, class_weight="balanced")
    model.fit(xtr, y_train)
    pred = model.predict(vectorizer.transform(X_test))
    report = classification_report(y_test, pred, output_dict=True, zero_division=0)
    metrics = {"accuracy": float(accuracy_score(y_test, pred)),
               "spam_precision": float(precision_score(y_test, pred, pos_label="spam", zero_division=0)),
               "spam_recall": float(recall_score(y_test, pred, pos_label="spam", zero_division=0)),
               "spam_f1": float(f1_score(y_test, pred, pos_label="spam", zero_division=0))}
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "model": model}, MODEL_PATH)
    info = {"version": "1.0", "trained_at": pd.Timestamp.utcnow().isoformat(), "rows": int(len(df)),
            "train_rows": int(len(X_train)), "test_rows": int(len(X_test)), "metrics": metrics,
            "classification_report": report,
            "confusion_matrix_labels": ["ham", "spam"],
            "confusion_matrix": confusion_matrix(y_test, pred, labels=["ham", "spam"]).tolist()}
    INFO_PATH.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(f"Training complete. Rows: {len(df)} | Accuracy: {metrics['accuracy']:.4f}")
    print(f"Spam precision: {metrics['spam_precision']:.4f} | Recall: {metrics['spam_recall']:.4f} | F1: {metrics['spam_f1']:.4f}")
    print("Saved model:", MODEL_PATH)

if __name__ == "__main__":
    main()
