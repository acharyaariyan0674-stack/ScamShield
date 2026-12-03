# ◈ ScamShield — AI Scam Message Detector for India

Paste any SMS or WhatsApp message, upload a screenshot, or check a link. ScamShield gives a **0–100 risk score**, names the **scam type**, highlights the **exact red-flag words**, and tells you **what to do next**.

B.Tech CSE (AI) — Minor Project

## Features
| Feature | What it does |
|---|---|
| Message scan | Hybrid AI engine: ML model + India-specific red-flag rules |
| Screenshot scan | Reads text from screenshots with Tesseract OCR, then scans it (dark-mode screenshots supported) |
| Link checker | Flags look-alike domains (e.g. `sbi-kyc-update.in`), link shorteners, risky domain endings, IP addresses, links without https |
| Explainable result | Shows each red flag with a plain-English reason and highlights the suspicious words |
| Community reports | Users report scam numbers and websites; later scans that contain them are flagged automatically |
| Scam library | 8 common Indian scam types with example bait messages |
| Live dashboard | Scan statistics, scam-type chart, history and model metrics |

## Tech stack
- **Backend:** Python 3.10+, Flask (REST API)
- **AI/ML:** scikit-learn, with TF-IDF word (1–2 gram) and character (3–5 gram) features. Naive Bayes, Logistic Regression and Linear SVM were compared, and the best one is selected automatically.
- **OCR:** Tesseract through pytesseract and Pillow
- **Database:** SQLite
- **Frontend:** HTML, CSS and vanilla JavaScript. Fonts are self-hosted, so the site works offline.

## Setup
```bash
# 1. Install Tesseract OCR (only needed for screenshot scanning)
#    Windows: https://github.com/UB-Mannheim/tesseract/wiki  (add it to PATH)
#    Ubuntu : sudo apt install tesseract-ocr
#    macOS  : brew install tesseract

# 2. Install Python packages
pip install -r requirements.txt

# 3. (Optional) rebuild the dataset and retrain. A trained model is already included.
python data/build_dataset.py
python model/train.py
python tests/evaluate_hybrid.py

# 4. Run the app
python app.py          # open http://127.0.0.1:5000

# 5. Run the tests
python -m pytest tests -v
```

## Deploy online (free, on Render)
1. Create a new GitHub repo and upload the contents of this folder (Dockerfile at the repo root).
2. Go to render.com, sign in with GitHub, then New → Web Service → pick the repo.
3. Render detects the `Dockerfile` (runtime: Docker). Choose the **Free** instance and click Deploy.
4. The first build takes about 5–8 minutes (it installs Tesseract and retrains the model). You then get a link like `https://scamshield-xxxx.onrender.com`.

Free-tier notes: the site sleeps after 15 minutes of no visits, so the first visit after that takes about a minute to load. Open it a minute before your demo. Scan history and reports (SQLite) reset whenever the service restarts. That's fine for a demo; the long-term fix is a Postgres database.

## Project structure
```
scamshield/
├── app.py                  Flask app and REST API
├── database.py             SQLite: scan history and community reports
├── core/
│   ├── preprocess.py       text normalisation (URLs, phone numbers and amounts become tokens)
│   ├── detector.py         hybrid engine: ML, rules, link analysis, explanations
│   └── ocr.py              screenshot-to-text
├── model/
│   ├── train.py            trains and compares 3 models
│   ├── scam_model.joblib   trained model
│   └── metrics.json        evaluation results (used in the report)
├── data/
│   ├── build_dataset.py    builds the combined dataset
│   ├── sms_spam_uci.tsv    UCI SMS Spam Collection (5,574 messages)
│   ├── india_scam_corpus.csv   India-specific scam and safe messages (generated)
│   ├── combined_dataset.csv
│   └── realworld_holdout.csv   40 hand-written test messages, never used for training
├── templates/index.html
├── static/ (css, js, fonts)
└── tests/  (test_app.py, evaluate_hybrid.py)
```

## API
| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/analyze` | `{"text": "..."}` |
| POST | `/api/analyze-image` | multipart form, `image` file |
| POST | `/api/check-link` | `{"url": "..."}` |
| POST | `/api/report` | `{"kind": "phone" or "domain", "value": "...", "note": "..."}` |
| GET | `/api/history`, `/api/stats`, `/api/model-info` | — |
| DELETE | `/api/history` | — |

## How the risk score works
```
risk = 0.6 × ML probability + 0.4 × rule score
```
- Rule scores combine as a probabilistic OR: `1 − Π(1 − weightᵢ)`
- If no red-flag rule fires, the ML model alone can't push a message into "scam".
- Strong rule evidence (≥ 0.75) sets a floor of 70.
- Messages that look like genuine bank alerts ("do not share" and no link) get a lower score.
- A number or domain reported by the community raises the score to at least 75.

Levels: **0–34 Safe · 35–59 Suspicious · 60–100 Likely Scam**

## Disclaimer
ScamShield is an awareness tool and can make mistakes. If you have lost money, call the **1930** cyber-fraud helpline or report at **cybercrime.gov.in**.
