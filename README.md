# 🛡️ Catch Me If You Can — Real-Time Phishing Attack Detection

A simple, beginner-friendly phishing detection demo built for a hackathon.  
Paste a suspicious URL or email text and get an instant threat score.

---

## 📁 File Structure

```
/phishing-detector
    index.html      ← Web page (open this in a browser)
    style.css       ← Styling and animations
    script.js       ← Detection logic for the web page
    detector.py     ← Python version of the detection logic
    README.md       ← You are here
```

---

## 🚀 How to Run

### Web Version
1. Open the `phishing-detector` folder.
2. Double-click **`index.html`** — it opens in your browser.
3. Paste a URL or email text into the box.
4. Click **Scan Now** and see the result.

> No server or installation needed. Just open the HTML file!

### Python Version
1. Make sure Python 3 is installed.
2. Open a terminal and navigate to the project folder.
3. Run:
   ```
   python detector.py
   ```
4. Paste your text when prompted and press Enter.

---

## 🔍 How Detection Works

The scanner uses **simple rule-based checks**:

| Rule | Points |
|------|--------|
| Too many numbers in the text | up to +25 |
| Contains keywords like `login`, `verify`, `bank` | +15 each |
| Text is longer than 100 characters | +15 |
| Urgent phrases like `immediately`, `account suspended` | +15 each |
| URL contains `@` symbol (redirect trick) | +20 |
| Uses an IP address instead of a domain name | +25 |

- **Score > 60** → ⚠️ Possible Phishing Detected (red warning)
- **Score ≤ 60** → ✅ Safe Content (green message)

---

## ✨ Features

- **Clean, modern dark UI** with a centered card layout
- **Smooth animations:**
  - Page load fade-in
  - Button hover scale & glow
  - Input focus glow effect
  - Result box fade-in
  - Animated score counter
  - Pulsing red glow on phishing detection
  - Smooth color transitions between safe/danger states
- **Detailed breakdown** showing which rules triggered

---

## 🛠️ Tech Stack

- **HTML** — Page structure
- **CSS** — Styling & animations (no frameworks)
- **JavaScript** — Detection logic & interactivity
- **Python** — Command-line version of the detector

---

## 📝 Example Test Inputs

**Phishing URL:**
```
http://192.168.1.1/login/verify-account?user=12345&update=secure
```

**Phishing Email:**
```
URGENT: Your account has been suspended. Click here to verify your password immediately.
```

**Safe URL:**
```
https://www.google.com
```

---

## 👥 Team

Built for the **CyberTitans Hackathon** 🏆
