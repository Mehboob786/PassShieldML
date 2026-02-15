# PassShieldML

PassShieldML is a cybersecurity mini-project that checks password strength and provides actionable improvement suggestions.

## Stack
- Python
- `scikit-learn` for lightweight ML classification
- `regex` patterns for common weak-password detection
- Streamlit for web UI

## Features
- Hybrid scoring: rule-based + ML probability
- Password score from 0 to 100
- Strength labels: Weak, Moderate, Strong
- Suggestions for improving weak patterns
- Feature breakdown for transparency
- Leak intelligence (local + optional online check)
- Entropy and crack-time estimates
- Strong password generator

## UI flow
- Main password check section:
  - Enter password
  - Toggle online leaked-password check (HIBP k-anonymity)
  - View score, label, leak status, breach count, and security suggestions
- Advanced options section:
  - Personal terms to avoid (name/email/username/birth year)
  - Strong password generator and length slider

## Leak detection details
- Local leak intelligence:
  - Matches known highly leaked passwords to curated breach events (example: `RockYou 2009`, `Collection #1 2019`)
- Online leak intelligence (optional):
  - Uses HIBP Pwned Passwords range API with k-anonymity
  - Sends only first 5 chars of SHA-1 hash prefix, never the raw password
  - Returns observed leak count when matched

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Project structure
- `app.py`: Streamlit UI
- `passshieldml/engine.py`: core strength analysis engine
