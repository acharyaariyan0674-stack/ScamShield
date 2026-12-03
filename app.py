"""
ScamShield — AI-powered scam message detector for Indian users.
Flask REST API + web frontend.

Run:  python app.py   ->  http://127.0.0.1:5000
"""
import json
import re
from pathlib import Path

from flask import Flask, jsonify, render_template, request

import database as db
from core.detector import ADVICE, ScamDetector, analyze_url
from core.preprocess import PHONE_RE, URL_RE

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024          # 5 MB uploads
ALLOWED_IMG = {"png", "jpg", "jpeg", "webp"}
MAX_TEXT = 2000

detector = ScamDetector()
db.init_db()


def norm_phone(p):
    return re.sub(r"\D", "", p)[-10:]


def run_analysis(text, source):
    """Model + rules + community reports -> saved result."""
    result = detector.predict(text).to_dict()

    # community intelligence: has anyone reported a number / domain in this message?
    hits = []
    for p in PHONE_RE.findall(text):
        n = db.report_count(norm_phone(p))
        if n:
            hits.append(f"{norm_phone(p)} reported {n}x")
    for l in result["links"]:
        n = db.report_count(l["domain"])
        if n:
            hits.append(f"{l['domain']} reported {n}x")
    if hits:
        result["red_flags"].insert(0, {"name": "Reported by the community", "weight": 0.6,
                                       "reason": "Other ScamShield users reported: " + ", ".join(hits)})
        result["risk_score"] = max(result["risk_score"], 75)
        result["level"], result["verdict"] = "high", "Likely SCAM"
        if result["category"] == "Not a scam":
            result["category"] = "Community-reported scam"
        result["advice"] = ADVICE["high"]

    db.save_scan(source, text, result)
    result["analyzed_text"] = text
    return result


# ------------------------------------------------------------------ pages
@app.get("/")
def index():
    return render_template("index.html")


# ------------------------------------------------------------------ API
@app.post("/api/analyze")
def api_analyze():
    text = (request.get_json(silent=True) or {}).get("text", "").strip()
    if len(text) < 3:
        return jsonify(error="Please paste a message to check."), 400
    return jsonify(run_analysis(text[:MAX_TEXT], "text"))


@app.post("/api/analyze-image")
def api_analyze_image():
    f = request.files.get("image")
    if not f or f.filename.rsplit(".", 1)[-1].lower() not in ALLOWED_IMG:
        return jsonify(error="Upload a PNG, JPG or WEBP screenshot."), 400
    from core.ocr import extract_text
    try:
        text = extract_text(f.stream)
    except Exception:
        return jsonify(error="Couldn't read that image. Try a clearer screenshot."), 422
    if len(text) < 5:
        return jsonify(error="No readable text found in the screenshot."), 422
    return jsonify(run_analysis(text[:MAX_TEXT], "image"))


@app.post("/api/check-link")
def api_check_link():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not URL_RE.search(url) and "." not in url:
        return jsonify(error="That doesn't look like a link."), 400
    info = analyze_url(url)
    info["reported"] = db.report_count(info["domain"])
    score = min(100, 20 * len(info["issues"]) + (60 if info["reported"] else 0))
    info["risk_score"] = score
    info["level"] = "high" if score >= 60 else "medium" if score >= 30 else "low"
    db.save_scan("link", url, {"risk_score": score, "level": info["level"],
                               "category": "Suspicious link" if score >= 30 else "Not a scam"})
    return jsonify(info)


@app.post("/api/report")
def api_report():
    data = request.get_json(silent=True) or {}
    value, kind = data.get("value", "").strip(), data.get("kind", "")
    if kind == "phone":
        value = norm_phone(value)
        if len(value) != 10:
            return jsonify(error="Enter a valid 10-digit mobile number."), 400
    elif kind == "domain":
        value = analyze_url(value)["domain"]
        if "." not in value:
            return jsonify(error="Enter a valid website or link."), 400
    else:
        return jsonify(error="Unknown report type."), 400
    db.add_report(kind, value, data.get("note", ""))
    return jsonify(ok=True, value=value, count=db.report_count(value))


@app.get("/api/history")
def api_history():
    return jsonify(db.history(int(request.args.get("limit", 20))))


@app.delete("/api/history")
def api_clear_history():
    db.clear_history()
    return jsonify(ok=True)


@app.get("/api/stats")
def api_stats():
    return jsonify(db.stats())


@app.get("/api/model-info")
def api_model_info():
    return jsonify(json.loads((ROOT / "model" / "metrics.json").read_text()))


@app.errorhandler(413)
def too_big(_):
    return jsonify(error="File too large (max 5 MB)."), 413


if __name__ == "__main__":
    app.run(debug=True)
