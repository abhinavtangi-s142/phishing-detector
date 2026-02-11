// ===================================================
// SCRIPT.JS — Phishing Detector Logic (JavaScript)
// Handles the button click, runs detection rules,
// calculates a threat score, and shows the result.
// ===================================================

// ---------- Grab HTML Elements ----------
// We get references to the elements we need to interact with
var inputText   = document.getElementById("inputText");
var scanBtn     = document.getElementById("scanBtn");
var resultBox   = document.getElementById("resultBox");
var scoreDisplay = document.getElementById("scoreDisplay");
var statusMessage = document.getElementById("statusMessage");
var breakdown   = document.getElementById("breakdown");

// ---------- Suspicious Keywords ----------
// URLs that contain these words are more likely to be phishing
var urlKeywords = ["login", "verify", "update", "secure", "bank", "account", "signin", "confirm"];

// Emails that contain these urgent words could be phishing
var emailKeywords = ["urgent", "immediately", "password", "account suspended",
                     "verify your", "click here", "act now", "limited time"];

// ---------- Main Detection Function ----------
// This function takes the user's input and returns a threat score + reasons
function detectPhishing(text) {
  // Start with a score of 0 (safe)
  var score = 0;
  // We'll collect reasons for any points added
  var reasons = [];

  // Convert text to lowercase so matching is case-insensitive
  var lowerText = text.toLowerCase();

  // ----- Rule 1: Check for numbers in place of letters -----
  // Phishing URLs often replace letters with numbers, e.g. g00gle.com
  // We count how many digits appear in the text
  var digitCount = 0;
  for (var i = 0; i < text.length; i++) {
    if (text[i] >= "0" && text[i] <= "9") {
      digitCount++;
    }
  }
  // If there are more than 4 digits, it looks suspicious
  if (digitCount > 4) {
    var points = Math.min(digitCount * 3, 25); // cap at 25 points
    score += points;
    reasons.push({ rule: "Excessive numbers in text", points: points });
  }

  // ----- Rule 2: Check for suspicious URL keywords -----
  // Loop through each keyword and see if it appears in the text
  for (var j = 0; j < urlKeywords.length; j++) {
    if (lowerText.indexOf(urlKeywords[j]) !== -1) {
      score += 15;
      reasons.push({ rule: 'Contains "' + urlKeywords[j] + '"', points: 15 });
    }
  }

  // ----- Rule 3: Check if text is very long -----
  // Phishing URLs are often extremely long to hide the real domain
  if (text.length > 100) {
    score += 15;
    reasons.push({ rule: "Unusually long text (" + text.length + " chars)", points: 15 });
  }

  // ----- Rule 4: Check for urgent email keywords -----
  for (var k = 0; k < emailKeywords.length; k++) {
    if (lowerText.indexOf(emailKeywords[k]) !== -1) {
      score += 15;
      reasons.push({ rule: 'Urgent phrase: "' + emailKeywords[k] + '"', points: 15 });
    }
  }

  // ----- Rule 5: Check for @ symbol (common in phishing URLs) -----
  if (lowerText.indexOf("@") !== -1 && lowerText.indexOf("http") !== -1) {
    score += 20;
    reasons.push({ rule: "URL contains @ symbol (redirect trick)", points: 20 });
  }

  // ----- Rule 6: Check for IP address pattern -----
  // Phishing links sometimes use raw IP addresses instead of domain names
  var ipPattern = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
  if (ipPattern.test(text)) {
    score += 25;
    reasons.push({ rule: "Contains IP address instead of domain", points: 25 });
  }

  // Make sure score doesn't go above 100
  if (score > 100) {
    score = 100;
  }

  // Return the results
  return {
    score: score,
    reasons: reasons
  };
}

// ---------- Animate the Score Counter ----------
// Makes the number count up from 0 to the final score
function animateScore(target) {
  var current = 0;
  var step = Math.max(1, Math.floor(target / 30)); // how fast to count

  var timer = setInterval(function () {
    current += step;
    if (current >= target) {
      current = target;
      clearInterval(timer); // stop when we reach the target
    }
    scoreDisplay.textContent = current;
  }, 30); // update every 30 milliseconds
}

// ---------- Show Breakdown List ----------
// Displays which rules triggered and how many points each added
function showBreakdown(reasons) {
  // If no rules triggered, show nothing
  if (reasons.length === 0) {
    breakdown.innerHTML = "";
    return;
  }

  // Build an HTML list of reasons
  var html = "<h3>Why this score?</h3><ul>";
  for (var i = 0; i < reasons.length; i++) {
    html += "<li>" + reasons[i].rule + " <span>+" + reasons[i].points + "</span></li>";
  }
  html += "</ul>";

  breakdown.innerHTML = html;
}

// ---------- Button Click Handler ----------
// When the user clicks "Scan Now", this runs
scanBtn.addEventListener("click", function () {
  // Get the text the user entered
  var text = inputText.value.trim();

  // If the input is empty, do nothing
  if (text === "") {
    return;
  }

  // Run the detection logic
  var result = detectPhishing(text);

  // Remove previous Safe/Danger classes
  resultBox.classList.remove("safe", "danger", "visible");

  // Small delay so the animation replays if user scans again
  setTimeout(function () {
    // Show the result box
    resultBox.classList.add("visible");

    // Decide if it's safe or phishing based on the score
    if (result.score > 60) {
      // PHISHING — show red warning
      resultBox.classList.add("danger");
      statusMessage.textContent = "⚠️ Possible Phishing Detected";
    } else {
      // SAFE — show green message
      resultBox.classList.add("safe");
      statusMessage.textContent = "✅ Safe Content";
    }

    // Animate the score counting up
    animateScore(result.score);

    // Show the breakdown of triggered rules
    showBreakdown(result.reasons);
  }, 50);
});
