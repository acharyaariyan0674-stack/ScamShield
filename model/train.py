"""
train.py — trains and compares three classifiers, saves the best one.

Features : TF-IDF word 1-2 grams + TF-IDF char 3-5 grams (robust to typos like "acc0unt")
Models   : Multinomial Naive Bayes, Logistic Regression, Linear SVM (calibrated)
Outputs  : model/scam_model.joblib, model/metrics.json
"""
import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core.preprocess import normalize  # noqa: E402


def features():
    return FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=normalize, ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("char", TfidfVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                                 sublinear_tf=True, max_features=40000)),
    ])


def evaluate(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p).ravel()
    return {"accuracy": round(accuracy_score(y, p), 4), "precision": round(precision_score(y, p), 4),
            "recall": round(recall_score(y, p), 4), "f1": round(f1_score(y, p), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def main():
    df = pd.read_csv(ROOT / "data" / "combined_dataset.csv")
    X_tr, X_te, y_tr, y_te = train_test_split(df.text, df.label, test_size=0.2, stratify=df.label, random_state=42)

    candidates = {
        "Naive Bayes": MultinomialNB(alpha=0.1),
        "Logistic Regression": LogisticRegression(C=8, max_iter=3000, class_weight="balanced"),
        "Linear SVM": CalibratedClassifierCV(LinearSVC(C=1, class_weight="balanced"), cv=3),
    }

    holdout = pd.read_csv(ROOT / "data" / "realworld_holdout.csv")
    results, best, best_f1 = {}, None, -1
    for name, clf in candidates.items():
        pipe = Pipeline([("features", features()), ("clf", clf)])
        pipe.fit(X_tr, y_tr)
        m = evaluate(y_te, pipe.predict(X_te))
        m["realworld_holdout"] = evaluate(holdout.label, pipe.predict(holdout.text))
        results[name] = m
        print(f"{name:20s} test F1={m['f1']:.4f}  acc={m['accuracy']:.4f} | "
              f"real-world holdout F1={m['realworld_holdout']['f1']:.4f} acc={m['realworld_holdout']['accuracy']:.4f}")
        score = (m["f1"] + m["realworld_holdout"]["f1"]) / 2
        if score > best_f1:
            best, best_f1, best_name = pipe, score, name

    # refit best on all data for deployment
    best.fit(df.text, df.label)
    joblib.dump(best, ROOT / "model" / "scam_model.joblib")
    out = {"selected_model": best_name, "dataset_size": len(df), "scam": int(df.label.sum()),
           "safe": int((df.label == 0).sum()), "test_size": len(X_te), "holdout_size": len(holdout),
           "models": results}
    (ROOT / "model" / "metrics.json").write_text(json.dumps(out, indent=2))
    print("Selected:", best_name)


if __name__ == "__main__":
    main()
