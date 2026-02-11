# ===================================================
# DETECTOR.PY — Phishing Detector (Python Version)
# A simple command-line phishing detection script.
# Run it with:  python detector.py
# ===================================================

import re  # regular expressions — used for pattern matching

# ---------- Suspicious Keywords ----------

# Words commonly found in phishing URLs
url_keywords = ["login", "verify", "update", "secure", "bank", "account", "signin", "confirm"]

# Urgent phrases commonly found in phishing emails
email_keywords = ["urgent", "immediately", "password", "account suspended",
                  "verify your", "click here", "act now", "limited time"]


def detect_phishing(text):
    """
    Takes a string (URL or email text) and returns:
      - score  : threat score from 0 to 100
      - reasons: list of rules that triggered
    """
    score = 0       # start at 0 (safe)
    reasons = []    # collect triggered rules

    lower_text = text.lower()  # case-insensitive matching

    # ----- Rule 1: Too many digits -----
    # Phishing URLs often replace letters with numbers (e.g. g00gle)
    digit_count = sum(1 for ch in text if ch.isdigit())
    if digit_count > 4:
        points = min(digit_count * 3, 25)  # cap at 25
        score += points
        reasons.append(f"Excessive numbers in text (+{points})")

    # ----- Rule 2: Suspicious URL keywords -----
    for word in url_keywords:
        if word in lower_text:
            score += 15
            reasons.append(f'Contains "{word}" (+15)')

    # ----- Rule 3: Very long text -----
    if len(text) > 100:
        score += 15
        reasons.append(f"Unusually long text ({len(text)} chars) (+15)")

    # ----- Rule 4: Urgent email phrases -----
    for phrase in email_keywords:
        if phrase in lower_text:
            score += 15
            reasons.append(f'Urgent phrase: "{phrase}" (+15)')

    # ----- Rule 5: @ in a URL (redirect trick) -----
    if "@" in lower_text and "http" in lower_text:
        score += 20
        reasons.append("URL contains @ symbol (+20)")

    # ----- Rule 6: IP address instead of domain -----
    if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", text):
        score += 25
        reasons.append("Contains IP address instead of domain (+25)")

    # Cap score at 100
    score = min(score, 100)

    return score, reasons


# ---------- Main Program ----------
if __name__ == "__main__":
    print("=" * 50)
    print("  🛡️  Catch Me If You Can — Phishing Detector")
    print("=" * 50)
    print()

    # Ask the user for input
    user_input = input("Paste a URL or email text:\n> ")

    # Run detection
    score, reasons = detect_phishing(user_input)

    # Display results
    print()
    print("-" * 50)
    print(f"  Threat Score: {score} / 100")
    print("-" * 50)

    if reasons:
        print("  Triggered Rules:")
        for r in reasons:
            print(f"    • {r}")
    else:
        print("  No suspicious patterns found.")

    print()
    if score > 60:
        print("  ⚠️  RESULT: Possible Phishing Detected!")
    else:
        print("  ✅  RESULT: Safe Content")
    print()
