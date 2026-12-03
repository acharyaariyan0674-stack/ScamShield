"""Run with:  python -m pytest tests -v"""
import io
import sys
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import database  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test.db")
    import app as app_module
    database.init_db()
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def analyze(client, text):
    return client.post("/api/analyze", json={"text": text}).get_json()


def test_kyc_scam_is_high(client):
    r = analyze(client, "Your SBI account will be blocked today. Update KYC now http://sbi-kyc-update.in/x1")
    assert r["level"] == "high" and r["risk_score"] >= 60
    assert any(f["name"] == "Suspicious link" for f in r["red_flags"])


def test_genuine_otp_is_low(client):
    r = analyze(client, "482913 is your OTP for txn of Rs 1250 at AMAZON. Do NOT share with anyone. -HDFC Bank")
    assert r["level"] == "low"


def test_personal_chat_is_low(client):
    assert analyze(client, "bro are we going for badminton at 7 tonight?")["level"] == "low"


def test_otp_request_flagged(client):
    r = analyze(client, "Hi I sent an OTP to your phone by mistake, please send it to me urgently")
    assert r["level"] != "low"
    assert any("OTP" in f["name"] for f in r["red_flags"])


def test_empty_message_rejected(client):
    assert client.post("/api/analyze", json={"text": ""}).status_code == 400


def test_community_report_raises_risk(client):
    msg = "Hey it's Rahul, save my number 9000011111. See you at the library at 5"
    assert analyze(client, msg)["level"] == "low"
    assert client.post("/api/report", json={"kind": "phone", "value": "+91 90000 11111"}).get_json()["count"] == 1
    r = analyze(client, msg)
    assert r["level"] == "high" and r["red_flags"][0]["name"] == "Reported by the community"


def test_link_checker(client):
    r = client.post("/api/check-link", json={"url": "http://hdfc-verify-login.xyz/pay"}).get_json()
    assert r["level"] == "high"
    ok = client.post("/api/check-link", json={"url": "https://www.amazon.in/orders"}).get_json()
    assert ok["level"] == "low"


def test_history_and_stats(client):
    analyze(client, "You won 25 lakh in KBC lottery, call 9123456789 to claim")
    assert len(client.get("/api/history").get_json()) == 1
    assert client.get("/api/stats").get_json()["total_scans"] == 1
    client.delete("/api/history")
    assert client.get("/api/history").get_json() == []


def test_screenshot_ocr(client):
    img = Image.new("RGB", (900, 200), "white")
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 28)
    except OSError:
        font = ImageFont.load_default()
    d.text((20, 40), "Congratulations! You won Rs 25 lakh lottery.", fill="black", font=font)
    d.text((20, 100), "Pay registration fee to claim prize now", fill="black", font=font)
    buf = io.BytesIO(); img.save(buf, "PNG"); buf.seek(0)
    r = client.post("/api/analyze-image", data={"image": (buf, "s.png")}, content_type="multipart/form-data").get_json()
    assert "lottery" in r["analyzed_text"].lower()
    assert r["level"] == "high"
