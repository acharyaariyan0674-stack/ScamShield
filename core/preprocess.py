"""Text normalisation shared by training and inference."""
import re

URL_RE = re.compile(r"(https?://\S+|www\.\S+|\b[\w-]+\.(?:com|in|co|xyz|top|online|info|site|link|ly|me|net|org)\S*)", re.I)
PHONE_RE = re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b")
MONEY_RE = re.compile(r"(?:rs\.?|inr|₹)\s?[\d,]+(?:\.\d+)?|\b\d+\s?(?:lakh|crore)\b", re.I)
NUM_RE = re.compile(r"\b\d{4,}\b")


def normalize(text: str) -> str:
    """Lower-case and replace volatile tokens with placeholders so the model
    learns the *pattern* (a link, a phone number, an amount) not the exact value."""
    t = str(text).lower()
    t = URL_RE.sub(" urltoken ", t)
    t = PHONE_RE.sub(" phonetoken ", t)
    t = MONEY_RE.sub(" moneytoken ", t)
    t = NUM_RE.sub(" numtoken ", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()
