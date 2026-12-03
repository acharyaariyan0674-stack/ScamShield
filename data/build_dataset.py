"""
build_dataset.py
----------------
Builds the training corpus for ScamShield.

Sources
1. UCI SMS Spam Collection (5,574 English SMS, labelled ham/spam)
   -> data/sms_spam_uci.tsv
2. ScamShield India Scam Corpus (generated here from templates that mirror
   scam patterns reported by CERT-In, RBI, I4C/cybercrime.gov.in advisories)
   -> data/india_scam_corpus.csv

Output: data/combined_dataset.csv   columns: text,label,category
label: 1 = scam / fraud, 0 = safe
"""
import csv
import random
from pathlib import Path

random.seed(42)
DATA = Path(__file__).parent

# ---------------------------------------------------------------- fillers
BANKS = ["SBI", "HDFC", "ICICI", "Axis Bank", "PNB", "Kotak", "Bank of Baroda", "Canara Bank", "Yes Bank"]
APPS = ["Paytm", "PhonePe", "Google Pay", "BHIM", "Amazon Pay"]
NAMES = ["Rahul", "Priya", "Amit", "Sneha", "Rohan", "Anjali", "Vikram", "Pooja", "Arjun", "Neha", "Sourav", "Ipsita"]
CITIES = ["Bhubaneswar", "Mumbai", "Delhi", "Kolkata", "Bengaluru", "Hyderabad", "Pune", "Cuttack", "Chennai"]
COURIERS = ["FedEx", "DHL", "India Post", "BlueDart", "DTDC"]
SHADY_DOMAINS = ["bit.ly/", "tinyurl.com/", "sbi-kyc-update.in/", "hdfc-verify.co/", "rewards-claim.xyz/",
                 "indiapost-redeliver.top/", "kbc-lottery.online/", "pm-yojana-apply.info/", "refund-gov.site/",
                 "elec-bill-pay.in/", "cutt.ly/", "app-download.apk.link/"]
AMOUNTS = ["5,000", "10,000", "25,000", "49,999", "1,00,000", "2,50,000", "25 lakh", "50 lakh", "1 crore"]


def rnd_link():
    return "http://" + random.choice(SHADY_DOMAINS) + "".join(random.choices("abcdefghjkmnpqrstuvwxyz23456789", k=6))


def rnd_phone():
    return random.choice(["9", "8", "7", "6"]) + "".join(random.choices("0123456789", k=9))


def rnd_acc():
    return "XX" + "".join(random.choices("0123456789", k=4))


def fill(t):
    return (t.replace("{bank}", random.choice(BANKS))
             .replace("{app}", random.choice(APPS))
             .replace("{name}", random.choice(NAMES))
             .replace("{city}", random.choice(CITIES))
             .replace("{courier}", random.choice(COURIERS))
             .replace("{link}", rnd_link())
             .replace("{phone}", rnd_phone())
             .replace("{acc}", rnd_acc())
             .replace("{amt}", random.choice(AMOUNTS))
             .replace("{otp}", str(random.randint(100000, 999999)))
             .replace("{hrs}", str(random.choice([2, 6, 12, 24])))
             .replace("{date}", f"{random.randint(1, 28):02d}-{random.randint(1, 12):02d}-2026")
             .replace("{small}", str(random.choice([149, 299, 499, 1250, 2340, 760, 85, 1999]))))


# ---------------------------------------------------------------- scam templates
SCAMS = {
    "KYC / Account Block": [
        "Dear customer your {bank} account will be BLOCKED today. Update your KYC immediately: {link}",
        "{bank} ALERT: Your PAN is not linked. Account suspended within {hrs} hrs. Click {link} to update KYC",
        "Dear user, your {bank} netbanking is deactivated due to pending KYC. Verify now {link} or call {phone}",
        "URGENT: Your {app} wallet KYC expired. Complete re-KYC at {link} else balance will be frozen",
        "Your {bank} debit card has been blocked. To reactivate share the OTP sent to your number with our executive at {phone}",
    ],
    "Electricity Bill": [
        "Dear consumer your electricity power will be disconnected tonight at 9.30pm because your previous month bill was not updated. Please contact electricity officer {phone}",
        "TPCODL: Your power connection will be cut today. Last bill not updated. Call immediately {phone}",
        "Electricity bill pending. Supply will be disconnected in {hrs} hours. Pay now {link} or call {phone}",
    ],
    "Lottery / Prize": [
        "Congratulations! Your number has won Rs {amt} in KBC Lucky Draw. Call {phone} to claim your prize. Pay registration fee first",
        "You have won an iPhone 17 in {app} anniversary contest! Claim within {hrs} hrs at {link}",
        "Dear winner, your mobile number selected for Rs {amt} cash prize by Jio. Send your bank details to claim {link}",
        "Congrats {name}! You are selected for a Rs {amt} scratch card reward. Scan QR and enter UPI PIN to receive {link}",
    ],
    "Job / Task Scam": [
        "Hi I am {name} from Amazon HR. Part time job, earn Rs 3000-8000 daily by liking YouTube videos. WhatsApp {phone}",
        "Work from home opportunity! Earn {amt} per month. No experience needed. Registration fee Rs 499 only. Join {link}",
        "Hello, we got your resume from Naukri. Simple online task, daily payout Rs 5000. Contact on Telegram {link}",
        "Earn money by rating hotels on Google. Rs 150 per review. Prepaid task bonus. Message {phone}",
    ],
    "Courier / Customs": [
        "{courier}: Your parcel is on hold due to incomplete address. Update within {hrs} hrs: {link}",
        "Your {courier} package contains illegal items. Mumbai customs case filed. Press 1 to speak to officer or call {phone}",
        "India Post: Package could not be delivered. Pay Rs 25 redelivery fee at {link}",
    ],
    "Digital Arrest / Impersonation": [
        "This is CBI Mumbai. Your Aadhaar is linked to money laundering case. Do not disconnect. Join video call {phone} else you will be arrested",
        "Cyber Crime Department: A FIR has been registered against your number. Pay settlement amount to avoid digital arrest. Call {phone}",
        "TRAI notice: Your SIM will be blocked in {hrs} hours due to illegal activity. Press 9 or call {phone}",
    ],
    "UPI / Refund Fraud": [
        "Sir I sent Rs {small} to your {app} by mistake. Please return it, I have sent a collect request, just enter your PIN to accept",
        "Your income tax refund of Rs {amt} is approved. Verify your account at {link} to receive it",
        "{app} cashback Rs {small} credited! Enter UPI PIN to receive money in your account {link}",
        "Amazon refund of Rs {small} pending. Download AnyDesk and share code with support {phone} to process",
    ],
    "Loan / Investment": [
        "Instant loan Rs {amt} approved without CIBIL. Only 2 minutes. Download app {link}",
        "Double your money in 30 days! Crypto trading group guaranteed 300% returns. Join {link}",
        "Pre-approved personal loan of Rs {amt} at 0% interest. Pay processing fee Rs 999 to {phone}",
        "Join our stock market VIP group, insider tips, 100% profit daily. WhatsApp {phone}",
    ],
    "Govt Scheme": [
        "PM Kisan Yojana: Rs {amt} credited to eligible farmers. Apply before {date} at {link}",
        "Free laptop scheme 2026 for students. Register now {link}",
        "Govt giving free recharge Rs 239 for 3 months to all Indians. Click {link}",
    ],
    "OTP / Account Takeover": [
        "Hi this is {name} from {bank} customer care, an OTP was sent to you by mistake please forward it to me urgently",
        "Hey it's me, I'm stuck. Sent a code to your phone by mistake, can you send it back? Urgent pls",
        "Hi papa, this is my new number. Old phone is lost. Please send Rs {small} to this UPI urgently, will call later",
        "Hello it's {name}, new number. Need urgent help, transfer Rs {amt} now, I'll return tomorrow",
        "Your WhatsApp will be deactivated. Send the 6 digit code received to {phone} to verify",
    ],
}

# Hinglish / regional-flavour scam lines
SCAMS["Lottery / Prize"] += [
    "Badhai ho! Aapka number KBC lottery me Rs {amt} jeeta hai. Claim karne ke liye call karein {phone}",
]
SCAMS["KYC / Account Block"] += [
    "Aapka {bank} khata aaj band ho jayega. Turant KYC update karein {link}",
]

# ---------------------------------------------------------------- safe templates
SAFE = {
    "Bank Transaction": [
        "Rs.{small} debited from A/c {acc} on {date} to VPA swiggy@icici. Not you? Call 1800-111-109 -{bank}",
        "Your A/c {acc} is credited with Rs.{small} on {date}. Avl Bal Rs.12,450.30 -{bank}",
        "{otp} is your OTP for txn of Rs {small} at AMAZON. Valid 5 mins. Do NOT share with anyone. -{bank}",
        "{otp} is the OTP to login to {app}. Never share your OTP with anyone, {app} never asks for it.",
        "Dear Customer, EMI of Rs {small} for loan a/c {acc} is due on {date}. Please maintain balance. -{bank}",
        "{app}: You paid Rs {small} to {name}. UPI Ref No 3345{otp}",
        "Rs {small} spent on {bank} Credit Card {acc} at {city} RELIANCE SMART on {date}. Not you? Call official customer care",
        "Refund of Rs {small} for your returned order has been processed to your original payment method. It will reflect in 5-7 days.",
        "Received Rs {small} from {name} via {app}. Check balance in the app.",
        "Your {bank} credit card statement is generated. Total due Rs {small}, min due Rs 200. Pay by {date} via netbanking or official app.",
    ],
    "Delivery / Shopping": [
        "Your Swiggy order from Domino's is out for delivery. Track in app.",
        "Amazon: Your package with 2 items will be delivered today by 9 PM.",
        "Zomato: Your order has been delivered. Enjoy your meal! Rate your experience in the app.",
        "Flipkart: Your order for boAt Airdopes has been shipped and will arrive by {date}.",
    ],
    "Personal Chat": [
        "Hey {name}, are we still meeting at the library at 4?",
        "Bro send me the DBMS notes before tomorrow's exam pls",
        "Mom said dinner at 8, don't be late",
        "Happy birthday {name}! Have an amazing year ahead",
        "Can you pick up milk on your way home?",
        "Kal college aa raha hai kya? Lab file submit karni hai",
        "Reached {city} safely, will call you at night",
        "{name}, the project meeting moved to 3pm in room 204",
        "Thanks for the help yesterday, really appreciate it",
        "Are you coming for badminton tonight at 7?",
    ],
    "Official / Service": [
        "Your Jio recharge of Rs 299 is successful. Validity till {date}.",
        "Dear student, mid-semester exams will begin from {date}. Check the portal for timetable.",
        "Your electricity bill of Rs {small} for consumer no. 1102345 is generated. Due date {date}. Pay via official app.",
        "Appointment confirmed with Dr. {name} at Apollo Hospital {city} on {date} at 10:30 AM.",
        "IRCTC: PNR 4521367890 confirmed. Train 12802 dep {date} 06:10. Coach B2 seat 34.",
        "Your Aadhaar update request has been received and is under processing. URN 0012-3456-7890.",
    ],
}


def generate(templates_by_cat, label, per_template):
    rows = []
    for cat, temps in templates_by_cat.items():
        for t in temps:
            seen = set()
            for _ in range(per_template * 3):
                s = fill(t)
                # light noise: random casing / punctuation like real SMS
                if random.random() < 0.15:
                    s = s.upper() if label == 1 else s.lower()
                if s not in seen:
                    seen.add(s)
                    rows.append((s, label, cat))
                if len(seen) >= per_template:
                    break
    return rows


def main():
    india = generate(SCAMS, 1, 30) + generate(SAFE, 0, 30)
    with open(DATA / "india_scam_corpus.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["text", "label", "category"])
        w.writerows(india)

    combined = list(india)
    with open(DATA / "sms_spam_uci.tsv", encoding="utf-8") as f:
        for line in f:
            lab, text = line.rstrip("\n").split("\t", 1)
            combined.append((text, 1 if lab == "spam" else 0, "UCI spam" if lab == "spam" else "UCI ham"))
    random.shuffle(combined)
    with open(DATA / "combined_dataset.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["text", "label", "category"])
        w.writerows(combined)

    scam = sum(r[1] for r in combined)
    print(f"India corpus: {len(india)} rows | Combined: {len(combined)} rows ({scam} scam / {len(combined) - scam} safe)")


if __name__ == "__main__":
    main()
