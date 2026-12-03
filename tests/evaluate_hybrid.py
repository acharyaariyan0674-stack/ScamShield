"""Evaluates the full hybrid engine (ML + rules) on the hand-written real-world hold-out set."""
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core.detector import ScamDetector  # noqa: E402
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, confusion_matrix  # noqa: E402

det = ScamDetector()
df = pd.read_csv(ROOT / "data" / "realworld_holdout.csv")
pred = [1 if det.predict(t).level != "low" else 0 for t in df.text]
tn, fp, fn, tp = confusion_matrix(df.label, pred).ravel()
res = {"accuracy": round(accuracy_score(df.label, pred), 4), "precision": round(precision_score(df.label, pred), 4),
       "recall": round(recall_score(df.label, pred), 4), "f1": round(f1_score(df.label, pred), 4),
       "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}
print(json.dumps(res, indent=2))
for t, y, p in zip(df.text, df.label, pred):
    if y != p:
        r = det.predict(t)
        print(f"MISS y={y} score={r.risk_score} ml={r.ml_probability} rule={r.rule_score} :: {t[:90]}")
m = json.loads((ROOT / "model" / "metrics.json").read_text())
m["hybrid_realworld_holdout"] = res
(ROOT / "model" / "metrics.json").write_text(json.dumps(m, indent=2))
