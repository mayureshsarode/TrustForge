# TrustForge

An AI-powered assistant that checks suspicious messages, links, QR codes, conversations, and video or audio before a person pays, clicks or shares. Built for TechFiesta problem statement FT-02.

## Run it (Windows with Ubuntu in WSL)

Double-click `start-trustforge.bat`, then open http://localhost:4173. Close the two windows it opens to stop.
The first Hindi or Marathi check takes about 30 seconds while the language model loads.

Optional: put `GROQ_API_KEY=...` in `backend/.env` to add an AI second opinion on wording. It can raise a risk score, never lower it.

## What happens to a submission

1. **Input:** text or link, QR image with its message, pasted conversation, PDF/email, or video/audio.
2. **Language:** Hindi, Marathi and Romanized text is translated to English locally (RLIM). If that fails, direct warning-sign rules are used and the result says the text was not fully read.
3. **Checks:** scam wording and 14 scam types, conversation stages, web-address analysis, QR payment details compared with the message, phone numbers, organisation signatures.
4. **Decision:** a Random Forest combines the available scores. Missing checks are reported, and are never treated as safe.
5. **Output:** risk level, scam type, quoted reasons and next steps in English, Hindi or Marathi.

## Tests

From `backend/`: `python -m pytest layer2/shared layer2/module1 layer2/module3 layer2/rlim layer3`

## Assumptions and limits

- Scam wording is found by rules. A completely new kind of scam can be missed, and "Low risk" is not a guarantee.
- Only small, self-written examples have been tried. No accuracy figure has been measured on real-world data, so none is claimed.
- Links are judged from their address only. TrustForge never opens them.
- A UPI ID's real owner cannot be verified.
- The official phone-number list (`backend/layer2/shared/official_contacts.json`) is empty until numbers are added from official websites, so every number shows "Not verified".
- Video and voice checks have not been tested on this setup and need extra packages. Text inside screenshots is not read unless Tesseract is installed.
- Google sign-in needs a client ID. Without one, history lasts only until the browser tab is closed.
- The Hindi and Marathi advice should be proofread by fluent speakers.
