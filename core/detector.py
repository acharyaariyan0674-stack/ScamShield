"""
detector.py — ScamShield hybrid detection engine.

Final risk = 0.6 * ML probability  +  0.4 * rule score
  * ML model  : learns general scam language from 7k+ messages
  * Rule layer: India-specific red flags, each with a human-readable reason
                (this is what makes the verdict *explainable*)
"""
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from urllib.parse import urlparse

import joblib

from core.preprocess import URL_RE, PHONE_RE, MONEY_RE

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "scam_model.joblib"

# ------------------------------------------------------------------ red-flag rules
# (name, weight 0-1, regex, explanation shown to the user)
RULES = [
    ("Urgency pressure", 0.35,
     r"\b(urgent(ly)?|immediately|right now|within \d+ ?(hrs?|hours?|mins?)|today itself|tonight|last (chance|warning)|final notice|expires? (soon|today)|turant|abhi)\b",
     "Creates panic so you act before thinking. Real banks and offices don't rush you."),
    ("Threat of block / penalty", 0.45,
     r"\b(block(ed)?|suspend(ed)?|deactivat\w*|disconnect\w*|freez\w*|frozen|blacklist\w*|band ho|cut today|will be (closed|cut))\b",
     "Threatens to block your account, SIM or power — a classic fear tactic."),
    ("Asks for OTP / PIN / code", 0.6,
     r"\b(share|send|tell|forward|enter|batao)\b.{0,40}\b(otp|pin|code|cvv|password)\b|\b(otp|code)\b.{0,30}\b(by mistake|galti se)\b|\benter (your )?upi pin\b",
     "Nobody genuine will ever ask for your OTP, UPI PIN, CVV or password."),
    ("KYC / PAN / Aadhaar update", 0.4,
     r"\b(re-?kyc|kyc|pan (card )?(not )?link\w*|aadhaar)\b",
     "Fake KYC/PAN/Aadhaar updates are the #1 banking scam in India. Banks do KYC in-branch or in the official app."),
    ("Too-good-to-be-true reward", 0.45,
     r"\b(won|winner|lottery|lucky draw|jackpot|prize|congratulations|congrats|badhai|selected for|cashback|reward|scratch card|kbc)\b",
     "Unexpected prizes and rewards you never entered are bait."),
    ("Easy-money job / task", 0.45,
     r"\b(part[- ]?time|work from home|daily (payout|income|earning)|earn (rs|₹|\d)|per (day|review|task)|like (youtube )?videos|rating hotels|prepaid task|registration fee)\b",
     "'Earn daily from home' tasks end with you paying 'deposits' that never come back."),
    ("Guaranteed returns / investment", 0.45,
     r"\b(double your money|guaranteed (returns?|profit)|\d{2,3}% (returns?|profit)|insider tips|vip group|crypto|100% profit)\b",
     "Guaranteed high returns don't exist. SEBI-registered advisers never promise them."),
    ("Instant loan bait", 0.35,
     r"\b(instant loan|pre-?approved (personal )?loan|without cibil|no cibil|no documents)\b",
     "Illegal loan apps steal your contacts and photos, then harass you."),
    ("Authority impersonation", 0.5,
     r"\b(cbi|police|cyber ?crime|customs|trai|income tax|it department|rbi|narcotics|court|fir|digital arrest|arrest(ed)?)\b",
     "Scammers pose as police/CBI/TRAI. No agency arrests anyone over a phone or video call."),
    ("Remote-access app", 0.6,
     r"\b(anydesk|teamviewer|quick ?support|rustdesk|screen ?share|download .{0,15}\.apk|\.apk)\b",
     "Remote-access apps and unknown APKs give the scammer full control of your phone."),
    ("Asks you to pay a fee first", 0.4,
     r"\b(registration fee|processing fee|clearance charges?|redelivery fee|pay .{0,20}(to (claim|release|receive))|deposit first|fee (rs|₹|first))\b",
     "Being asked to pay money to receive money is always a scam."),
    ("Money-request from 'new number'", 0.45,
     r"\b(my new number|new number|phone (broke|lost)|stuck|send .{0,15}(urgently|asap)|sent .{0,20}by mistake)\b",
     "Someone claiming to be family on a new number, or 'money sent by mistake', is a common trick."),
    ("Asks for bank / card details", 0.5,
     r"\b(bank details|card details|account details|card number|debit card number|net ?banking (id|password))\b",
     "Never share card or account details through a link or message."),
]
COMPILED = [(n, w, re.compile(p, re.I), why) for n, w, p, why in RULES]

SHORTENERS = {"bit.ly", "tinyurl.com", "cutt.ly", "t.me", "goo.gl", "is.gd", "rb.gy", "shorturl.at", "tiny.cc"}
RISKY_TLDS = {"xyz", "top", "online", "site", "info", "link", "click", "help", "live", "buzz", "co"}
BRANDS = ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "amazon", "flipkart", "netflix",
          "indiapost", "fastag", "incometax", "dhl", "fedex", "kbc", "yono", "kotak", "pnb", "airtel", "jio"]
OFFICIAL = {"sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com",
            "phonepe.com", "amazon.in", "flipkart.com", "netflix.com", "indiapost.gov.in", "incometax.gov.in",
            "npci.org.in", "airtel.in", "jio.com"}

CATEGORY_HINTS = [
    ("KYC / Bank Account Scam", r"kyc|pan|aadhaar|account.{0,20}(block|suspend)|netbanking|yono"),
    ("Digital Arrest / Impersonation", r"cbi|police|digital arrest|customs|trai|narcotics|fir|cyber ?crime"),
    ("Fake Job / Task Scam", r"job|work from home|part[- ]?time|task|hr\b|salary|youtube|review"),
    ("Investment / Crypto Scam", r"invest|crypto|returns?|profit|trading|stock"),
    ("Loan App Scam", r"loan|cibil"),
    ("Lottery / Reward Scam", r"lottery|won|winner|prize|reward|cashback|scratch|kbc|lucky"),
    ("Utility Bill Scam", r"electricity|power|gas connection|bill"),
    ("Courier / Parcel Scam", r"parcel|package|courier|fedex|dhl|india post|delivery"),
    ("UPI / Refund Scam", r"upi|refund|by mistake|collect request|anydesk"),
    ("OTP / Account Takeover", r"otp|code|whatsapp"),
]

ADVICE = {
    "high": ["Do NOT click any link or call the number in this message.",
             "Never share OTP, UPI PIN, CVV or passwords — with anyone.",
             "Report it at cybercrime.gov.in or call the 1930 helpline (India).",
             "Report the SMS on the Sanchar Saathi 'Chakshu' portal and block the sender."],
    "medium": ["Verify directly using the official app or website — not the link in the message.",
               "Call the organisation on the number printed on your card or their official site.",
               "If unsure, ask a friend or family member before acting."],
    "low": ["This looks safe, but stay alert — never share OTPs or PINs.",
            "Still verify before paying anyone you don't know."],
}


@dataclass
class Result:
    risk_score: int
    verdict: str
    level: str
    category: str
    ml_probability: float
    rule_score: float
    red_flags: list = field(default_factory=list)
    highlights: list = field(default_factory=list)
    links: list = field(default_factory=list)
    advice: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def analyze_url(url: str) -> dict:
    u = url if url.lower().startswith("http") else "http://" + url
    host = (urlparse(u).hostname or "").lower().removeprefix("www.")
    issues = []
    if host in SHORTENERS:
        issues.append("Shortened link hides the real destination")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        issues.append(f"Uncommon domain ending '.{tld}' often used by scammers")
    if host not in OFFICIAL and not any(host.endswith("." + o) for o in OFFICIAL):
        for b in BRANDS:
            if b in host.replace("-", "").replace("1", "l").replace("0", "o"):
                issues.append(f"Pretends to be '{b.upper()}' but is not its official website")
                break
    if re.search(r"\d+\.\d+\.\d+\.\d+", host):
        issues.append("Uses a raw IP address instead of a website name")
    if host.count("-") >= 2:
        issues.append("Too many hyphens — typical of look-alike domains")
    if not u.lower().startswith("https"):
        issues.append("Not a secure (https) link")
    return {"url": url, "domain": host, "issues": issues, "suspicious": len(issues) >= 1 and host not in OFFICIAL}


class ScamDetector:
    def __init__(self, model_path=MODEL_PATH):
        self.model = joblib.load(model_path)

    def predict(self, text: str) -> Result:
        text = (text or "").strip()
        ml_p = float(self.model.predict_proba([text])[0][1])

        flags, highlights, rule_score = [], [], 0.0
        for name, weight, rx, why in COMPILED:
            ms = list(rx.finditer(text))
            if ms:
                flags.append({"name": name, "reason": why, "weight": weight})
                highlights += [m.group(0) for m in ms]
                rule_score = 1 - (1 - rule_score) * (1 - weight)   # probabilistic OR

        links = [analyze_url(u) for u in URL_RE.findall(text)]
        bad_links = [l for l in links if l["suspicious"]]
        if bad_links:
            w = min(0.7, 0.35 + 0.1 * sum(len(l["issues"]) for l in bad_links))
            flags.append({"name": "Suspicious link", "weight": w,
                          "reason": "; ".join(sorted({i for l in bad_links for i in l["issues"]}))})
            rule_score = 1 - (1 - rule_score) * (1 - w)
            highlights += [l["url"] for l in bad_links]

        if PHONE_RE.search(text) and flags:
            flags.append({"name": "Personal mobile number to call", "weight": 0.2,
                          "reason": "Official organisations use toll-free or verified numbers, not personal mobiles."})
            rule_score = 1 - (1 - rule_score) * 0.8
            highlights += PHONE_RE.findall(text)

        # genuine bank-alert pattern lowers risk: "do not share" + no link
        if re.search(r"(do not|never|don't) share", text, re.I) and not links and not re.search(r"(send|share|forward|tell).{0,20}(otp|code)\b(?!.{0,10}with anyone)", text, re.I):
            rule_score *= 0.4
            ml_p *= 0.6

        score = round(100 * (0.6 * ml_p + 0.4 * rule_score))
        if rule_score == 0 and not bad_links:      # no explicit red flag -> ML alone can't push to "scam"
            score = min(score, round(45 * ml_p))
        if rule_score >= 0.75:                     # strong explicit evidence
            score = max(score, 70)
        elif rule_score >= 0.55:
            score = max(score, 50)
        if score >= 60:
            level, verdict = "high", "Likely SCAM"
        elif score >= 35:
            level, verdict = "medium", "Suspicious — verify first"
        else:
            level, verdict = "low", "Looks Safe"

        category = "Not a scam"
        if level != "low":
            category = "General Spam / Phishing"
            for cat, pat in CATEGORY_HINTS:
                if re.search(pat, text, re.I):
                    category = cat
                    break

        flags.sort(key=lambda f: -f["weight"])
        return Result(score, verdict, level, category, round(ml_p, 3), round(rule_score, 3),
                      flags, list(dict.fromkeys(h for h in highlights if h.strip())), links, ADVICE[level])
