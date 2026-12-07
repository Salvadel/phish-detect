"""
PhishDetect - main.py
CS 455 - Spring 2026

Entry point for PhishDetect. Prompts the user to paste an email,
extracts features, loads the trained model, and returns a verdict.
"""

import os
import re
import joblib

# Paths to model and dataset
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "models", "phishdetect_calibrated.pkl")

# FEATURE EXTRACTION ------------------------------------------------------------------------
# Single source of truth imported by train.py, calibration.py, evaluate.py, and tests.

URGENCY_KEYWORDS = [
    "urgent", "immediately", "suspended", "verify", "expire",
    "act now", "limited time", "account locked", "unusual activity",
    "confirm your", "click here", "update your", "validate", "asap",
    "last chance", "within 24 hours", "final notice", "required action",
    "attention required",
]

CREDENTIAL_KEYWORDS = [
    "password", "username", "login", "sign in", "credentials",
    "social security", "bank account", "credit card", "ssn", "pin",
    "account number", "security question", "verification code",
    "otp", "one-time password", "2fa", "two-factor authentication",
    "security code", "cvv", "card number", "routing number",
    "account details",
]

THREAT_KEYWORDS = [
    "terminated", "legal action", "lawsuit", "permanently",
    "disabled", "unauthorized", "fraud", "violation", "suspend",
    "restrict", "compromised", "breach", "data leak", "identity theft",
    "account closure", "legal consequences", "report to authorities",
    "blocked", "deactivated", "penalty", "fine", "prosecution",
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".info", ".online", ".site", ".tk", ".ru", ".cn", ".pw", ".gq", ".ml", ".cf"]

_URL_RE = re.compile(r'http[s]?://\S+')
_SENDER_DOMAIN_RE = re.compile(r'[\w\s]+<[^>]+@(?!gmail\.com|yahoo\.com|outlook\.com|hotmail\.com)[^>]+>')
_IP_URL_RE = re.compile(r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}')


def _has_keyword(text_lower: str, keywords: list[str]) -> bool:
    return any(
        re.search(rf'\b{re.escape(kw)}\b' if " " not in kw else re.escape(kw), text_lower)
        for kw in keywords
    )


def _has_suspicious_tld(urls: list[str]) -> bool:
    return any(url.endswith(tld) or f"{tld}/" in url for url in urls for tld in SUSPICIOUS_TLDS)


def extract_features(text):
    """
    Converts raw email text into an 8-feature numeric vector.
    """
    if not isinstance(text, str):
        text = ""

    text_lower = text.lower()
    urls = [url.strip() for url in _URL_RE.findall(text_lower)]

    has_urgency = int(_has_keyword(text_lower, URGENCY_KEYWORDS))
    has_credentials = int(_has_keyword(text_lower, CREDENTIAL_KEYWORDS))
    url_count = len(urls)
    has_suspicious_tld = int(_has_suspicious_tld(urls))
    has_custom_domain_sender = int(bool(_SENDER_DOMAIN_RE.search(text_lower)))
    has_ip_url = int(bool(_IP_URL_RE.search(text_lower)))
    exclamation_count = min(text.count("!"), 3)
    has_threats = int(_has_keyword(text_lower, THREAT_KEYWORDS))

    return [
        has_urgency,
        has_credentials,
        url_count,
        has_suspicious_tld,
        has_custom_domain_sender,
        has_ip_url,
        exclamation_count,
        has_threats,
    ]


def get_signals(text):
    """
    Returns a human-readable list of signals detected in the email.
    Uses the same matching rules as extract_features().
    """
    if not isinstance(text, str):
        text = ""

    text_lower = text.lower()
    urls = [url.strip() for url in _URL_RE.findall(text_lower)]
    signals = []

    if _has_keyword(text_lower, URGENCY_KEYWORDS):
        signals.append("Urgency keywords detected")
    if _has_keyword(text_lower, CREDENTIAL_KEYWORDS):
        signals.append("Credential-related keywords detected")
    if len(urls) > 0:
        signals.append(f"URLs found in body: {len(urls)}")
    if _has_suspicious_tld(urls):
        signals.append("Suspicious top-level domain detected in URL")
    if _SENDER_DOMAIN_RE.search(text_lower):
        signals.append("Sender domain mismatch detected")
    if _IP_URL_RE.search(text_lower):
        signals.append("Raw IP address used in URL")
    if text.count("!") > 1:
        signals.append(f"High exclamation mark count: {text.count('!')}")
    if _has_keyword(text_lower, THREAT_KEYWORDS):
        signals.append("Threat language detected")

    return signals if signals else ["No strong signals detected"]


def get_verdict(confidence):
    """Returns verdict string based on confidence threshold."""
    if confidence >= 0.60:
        return "PHISHING"
    elif confidence <= 0.40:
        return "LEGITIMATE"
    else:
        return "UNCERTAIN"


def print_banner():
    print("\n" + "=" * 50)
    print("  PhishDetect - Phishing Email Classifier")
    print("=" * 50)


def get_email_input():
    """Prompts user to paste email content, reads until END sentinel."""
    print("\nPaste email content below.")
    print("Type END on a new line when finished:\n")
    lines = []
    while True:
        try:
            line = input()
            if line.strip().upper() == "END":
                break
            lines.append(line)
        except EOFError:
            break
    return "\n".join(lines)


def main():
    print_banner()

    if not os.path.exists(MODEL_PATH):
        print("\n[ERROR] Model not found. Run python src/train.py and python src/calibration.py first.")
        return

    model = joblib.load(MODEL_PATH)

    while True:
        email_text = get_email_input()

        if not email_text.strip():
            print("\n[!] No input detected. Please paste an email.")
            continue

        features = extract_features(email_text)
        proba = model.predict_proba([features])[0]
        confidence = proba[1]
        verdict = get_verdict(confidence)
        signals = get_signals(email_text)

        print("\n" + "─" * 50)
        print("  ANALYSIS RESULTS")
        print("─" * 50)

        print("\n  Signals detected:")
        for signal in signals:
            print(f"    · {signal}")

        print(f"\n  Confidence : {confidence * 100:.1f}%")
        print(f"  Verdict    : {verdict}")

        if verdict == "PHISHING":
            print("\n  This email shows signs of phishing.")
            print("     Do not click links or provide credentials.")
        elif verdict == "UNCERTAIN":
            print("\n  ?  This email has some suspicious signals.")
            print("     Proceed with caution.")
        else:
            print("\n  This email does not appear to be phishing.")

        print("\n" + "─" * 50)

        print("\nAnalyze another email? (y/n): ", end="")
        again = input().strip().lower()
        if again != "y":
            print("\nExiting PhishDetect. Stay safe!\n")
            break


if __name__ == "__main__":
    main()
