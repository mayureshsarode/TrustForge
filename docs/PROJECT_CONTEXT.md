# TrustForge: Complete Project Context

**As of:** 23 December 2026. **Event:** TechFiesta'27, PICT Pune. **Problem statement:** FT-02, AI-Powered Financial Scam Prevention Assistant (FinTech). **Team ID:** DMFT568_TrustForge.

This is source material for the team's documents. It records what the project is, how it works, what is finished and what is not. Facts about the software come from the code and from checks we ran. Facts about the outside world have a link.

**Status words used throughout**

| Word | Meaning |
| --- | --- |
| **Working** | Built, and checked in the running app or by automated tests |
| **Built, untested** | The code exists but has not been shown to work on our setup |
| **Planned** | Not built |

## Contents

1. Project in brief
2. Problem statement and our coverage
3. Status: done, partly done, to be done
4. Scams that banks and regulators have warned about
5. Architecture
6. Overall workflow
7. Input-wise analysis and working
8. The checks in detail
9. How the final result is decided
10. What the user sees
11. Datasets
12. Testing and evidence
13. Technology, data storage and API
14. Privacy and safety
15. Assumptions and limits
16. Decisions and reasons
17. Roadmap
18. Running the project
19. Claims to avoid
20. Glossary and sources

---

## 1. Project in brief

**One line:** TrustForge checks a suspicious message, link, QR code or conversation before a person pays, clicks or shares, and explains the danger and the next step in English, Hindi or Marathi.

**The problem.** Financial scams reach people through SMS, WhatsApp, calls, links and QR codes. Many work by persuading the victim to approve the payment or reveal the secret themselves. A person under pressure needs a quick, understandable second opinion at that moment.

**The solution.** The user submits what they received. TrustForge looks for scam wording, examines links, reads QR codes, compares the QR with the message, follows how a conversation develops, and checks whether an organisation signed the content. It returns a risk level, the scam type, the exact words that caused concern, and safe next steps.

**Who it is for**

- People who receive suspicious messages, especially Hindi and Marathi speakers and first-time digital payment users
- Family members helping someone decide
- Organisations that want their genuine notices to be verifiable

**What makes it different**

1. **It compares the QR with the message.** "Scan to receive your refund" with a QR that *sends* ₹5,000 is a contradiction. A link checker alone would miss it.
2. **It follows the conversation**, from gaining trust to asking for money.
3. **It can recognise signed genuine notices**, as well as detect scams.
4. **It reports what it could not check.** A missing check is never treated as safe.
5. **Language processing and detection run on our own computer**, with no paid service required.

**Background.** TrustForge grew from our earlier project, PRISM, which targeted fake media and phishing in the securities market. Some internal names still say PRISM. `ProblemStatement.md`, `Architecture.md`, `CHANGES_SUMMARY.md`, `START_HERE_MODULE3_README.md` and `ppt_content.md` describe the old project. **Do not copy from them.** Use this file, `README.md` and the code.

---

## 2. Problem statement and our coverage

FT-02 asks for an assistant that detects scams across different kinds of input, explains them and guides the user. The rows below summarise its expectations; use the official statement for exact wording.

| FT-02 expectation | What we have | Status |
| --- | --- | --- |
| Scam detection across input types | Text, links, QR images, conversations, PDF, `.eml`, `.txt` | **Working** |
| | Voice and video | **Built, untested** |
| | Text inside screenshots | Code exists; needs Tesseract. **Not working yet** |
| URL and domain analysis | Look-alike names, disguised letters, short links, risky endings, domain age | **Working** |
| Social-engineering detection | 22 warning signs and 4 conversation stages | **Working** in English; Hindi/Marathi conversations need testing |
| QR risk analysis | Payment direction, payee, amount, link, comparison with message | **Working** for tested payment and link QRs |
| Scam-type classification | 14 types | **Working** on our examples |
| Explainable warnings | Quoted words, scam explanation, individual checks | **Working**; detailed reasons are English only |
| Regional languages | Hindi and Marathi, native and Roman script | **Working with limits**, see section 8.6 |
| Safe-action advice | Actions matched to scam type, in three languages | **Working**; Hindi/Marathi need proofreading |
| End-to-end prototype | Website, backend, history and PDF report | **Working** on our laptop |
| Enough test data to demonstrate | Small self-written examples | **Partly done**; a proper test set is needed |
| Assumptions and limits documented | Section 15 | **Done** |

---

## 3. Status: done, partly done, to be done

### Done and working

- Website: Home, Analyse, Result, History, Login, For organisations
- Four input tabs: Message or link, QR code, Conversation, Video or audio (the last tab's checks are untested)
- 14 scam types and 22 warning signs
- Link checks without opening the link
- QR decoding, UPI payment reading and QR-to-message comparison
- Conversation timeline
- Hindi and Marathi translation on our computer, with direct warning-sign rules as backup
- PDF, `.eml` and `.txt` reading
- Risk result, reasons, actions, "could not check" notes, Save as PDF
- Organisation registration and signed **text** notices
- Private GitHub backup

### Partly done

| Item | Present | Missing |
| --- | --- | --- |
| Screenshot text | Code to read text from images | Tesseract installation, Hindi/Marathi data, correction step, testing |
| Hindi/Marathi conversations | Translation and conversation checks separately | Testing and fixes together |
| Voice and video | Models and processing code | Required packages, testing, scam-word checks on the spoken text |
| Official phone numbers | Comparison code | The list is empty; numbers must come from official websites |
| Google sign-in | Login code | Google client ID and testing |
| AI second opinion | Optional Groq code | Key and live testing |
| Email report | Optional Resend code | Key and testing |
| Signing files; replacing keys | Code | Testing through the website |

### To be done

- Labelled test set and measured results
- Fixes for mistakes the test set reveals
- Detailed reasons in Hindi and Marathi
- Proofreading by fluent speakers
- Hosting; the app currently runs only on our laptop
- Demo script and backup video
- Cleaning up old PRISM documents

---

## 4. Scams that banks and regulators have warned about

This section connects our problem statement to published warnings.

### 4.1 Size of the problem

| Fact | Source |
| --- | --- |
| About ₹22,845.73 crore was lost to cyber fraud in 2024, against ₹7,465.18 crore in 2023, a rise of about 206% | [YourStory, reporting a Lok Sabha reply](https://yourstory.com/2025/07/citizens-lost-over-rs-22845-cr-to-cyber-criminals-in-2024) |
| More than 65.89 lakh financial-fraud complaints were reported on the national portal across 2021–2025 | [PIB](https://pib.gov.in/PressReleasePage.aspx?PRID=2287039) |
| Banks reported 13,516 card/internet fraud cases worth ₹520 crore in 2024–25. This covers reported cases of ₹1 lakh and above | [Business Standard, reporting RBI's annual report](https://www.business-standard.com/finance/news/bank-fraud-amount-triples-in-fy25-despite-drop-in-number-of-cases-rbi-125052900696_1.html) |

**Do not add or compare these figures.** They use different definitions and reporting systems. RBI's later report slightly revised the 2024–25 card/internet figures.

### 4.2 Published warnings matched to TrustForge

| Scam | Who warned | What the warning says, in our words | TrustForge check |
| --- | --- | --- | --- |
| **Fake KYC / account block** | [RBI, 28 Jan 2022](https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53185) | Threatening to block an account over KYC and sending an update link is a common fraud method | `fake_kyc`, `phishing_link`, link check |
| **Fake SBI YONO / Aadhaar update** | PIB Fact Check and SBI, [reported by IBTimes](https://www.ibtimes.co.in/pib-flags-fake-sbi-yono-message-urging-aadhaar-update-warns-customers-against-phishing-scam-899756) | Messages threaten to block YONO and push an APK app file; SBI does not ask for updates this way | `fake_kyc`, `remote_access` |
| **OTP, PIN or CVV theft by call** | [RBI](https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53185) | Callers pose as bank, wallet or telecom staff to obtain secret details | `credential_theft`, `impersonation`, conversation stages |
| **"Enter PIN to receive money"** | [RBI](https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53185), [NPCI](https://npci.org.in/what-we-do/upi/upi-safety-shield) | Fraudsters misuse collect requests. A UPI PIN is for sending money, not receiving it | `qr_payment_scam`, `refund_action`, collect-request check |
| **QR to "receive" money** | [ICICI Bank](https://www.icici.bank.in/personal-banking/help/online-safe-banking/mobile-banking) | Fraudsters send a QR over WhatsApp and ask the person to scan it to receive money | QR-to-message comparison |
| **Fake money requests** | [Axis Bank](https://www.axisbank.com/avoid-upi-frauds-do-not-fall-prey) | Fraudsters misuse the UPI "request money" feature | Collect-request check |
| **Fake customer-care number** | [RBI](https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53185) | False bank and wallet numbers appear on web pages, social media and search engines | `fake_customer_care`; official number list still empty |
| **Screen-sharing app** | [IDFC FIRST Bank](https://www.idfcfirst.bank.in/safe-banking/vishing) | Do not install AnyDesk, QuickSupport or TeamViewer because an unknown caller insists | `remote_access` |
| **"Digital arrest"** | [Home Ministry / PIB, 14 May 2024](https://pib.gov.in/PressReleasePage.aspx?PRID=2020570) | Criminals pose as police, CBI, Narcotics, RBI or ED to intimidate and extort | `authority_threat`, conversation stages |
| **Fake trading schemes** | [SEBI, PR 53/2025, 22 Aug 2025](https://files.hdfcfund.com/s3fs-public/inline-files/2025-08-22-SEBI%20Press%20Release%20%281%29.pdf) | WhatsApp, Telegram and apps claiming FPI access, discounted IPOs or guaranteed allotment are fraudulent | `investment_scam`, `group_invite`, `guaranteed_returns` |

**General reference:** RBI released [BE(A)WARE, a booklet on how financial frauds work](https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53372), on 7 March 2022. Link to this press release. The direct PDF address we used earlier now opens RBI's website instead of the booklet.

**Notes for the team**

- These sources show that the *problems* are officially recognised. They do not mean any bank or regulator endorses TrustForge.
- ICICI's page also says scanning a QR shares banking credentials. Our explanation is narrower: the QR opens a payment or link, and the loss follows when the person approves it or enters details.
- We could not open an SBI-hosted warning. The YONO row relies on news coverage.
- The NPCI page needs a normal browser; an automated read returned no content. Check it before quoting.
- Extra advisories worth collecting: HDFC Bank, Bank of Baroda, PNB, TRAI/DoT, and loan, job and electricity-bill scams.

---

## 5. Architecture

```text
        Website (React)
              |
              v
     Layer 3: Central Brain (receives the request)
        |                         |
        v                         v
Layer 1: Sender check      Layer 2: Scam checks
- organisation registry    - Module 1: wording, scam type, conversation
- digital signatures       - Module 2: voice and video (untested)
- fingerprint matching     - Module 3: links, QR, payments
                           - RLIM: Hindi/Marathi to English
        |                         |
        +-----------+-------------+
                    v
   Random Forest + safety rules + "what was not checked"
                    v
   Risk level, scam type, reasons, actions, history
```

| Part | Question it answers | Folder |
| --- | --- | --- |
| Layer 1 | Did a registered organisation sign this? | `backend/layer1` |
| Layer 2 | What looks dangerous here? | `backend/layer2` |
| Layer 3 | What is the overall result, and was enough checked? | `backend/layer3` |
| Website | How does the person submit and understand it? | `frontend` |

Layers 1 and 3 run on port 8000, Layer 2 on port 8001 and the website on port 4173.

---

## 6. Overall workflow

1. **Submit.** The user chooses a tab and adds text or a file.
2. **Sender check.** Layer 1 looks for a matching signed notice.
3. **Read the input.** Documents become text and QR images are decoded. For voice or video, the planned route is transcription and media checks.
4. **Check links and QR.** Module 3 finds links and payment details, including any in the message.
5. **Resolve language.** RLIM translates Hindi or Marathi into English. If it cannot, direct regional rules look for warning signs.
6. **Check wording.** The detector finds signs, scam types and conversation stages.
7. **Combine.** The Central Brain receives seven values and calculates a score.
8. **Check completeness.** Failed or missing checks are recorded. An unsupported "Safe" becomes "Inconclusive".
9. **Guide.** The system selects up to three scam types, up to five actions and the reporting advice.
10. **Show and save.** The result opens. Signed-in history is designed for the server; guest history lasts until the browser tab closes.

---

## 7. Input-wise analysis and working

### 7.1 Message or link: **Working**

**Accepts:** pasted text or link, or a PDF, `.eml` or `.txt` file.

1. Keep the original text for link and sender checks.
2. Extract document text if a file was uploaded.
3. Find links, phone numbers and UPI IDs.
4. Translate if needed.
5. Split into clauses and look for 22 warning signs. Negation matters: "never share your OTP" is advice, not a request.
6. Match signs to scam types.
7. Check each link's address and domain age.
8. Combine and explain.

**Example:** "Your account will be blocked today. Update KYC: *look-alike SBI link*"
**Signs:** KYC, account threat, urgency, suspicious link. **Our run:** 96/100, phishing link and fake KYC.

**Limits:** new wording can be missed; scanned PDFs without selectable text are not read; links are not opened.

### 7.2 QR code: **Working**

**Accepts:** PNG, JPG or WEBP up to 5 MB, plus the message that came with it.

1. Confirm it is a valid image of safe size.
2. Decode using ZXing, with OpenCV as another method. Enhanced versions help with difficult images.
3. Identify the content: link, payment, phone, SMS, Wi-Fi or plain text.
4. For a payment, read payee name, UPI ID, amount, note and action (pay, collect or mandate).
5. Compare those facts with the message.
6. For a link, run link checks and compare it with any organisation named.
7. Explain what approving it would do. **Nothing is opened or paid.**

**Example:** message says "Scan to receive your SEBI refund". QR contains `pay`, `sebi.refunddesk@okaxis`, ₹5,000.
**Finding:** the QR sends money, so the direction contradicts the message. **Our run:** 100/100 in English and Marathi.

**Without a message**, the QR can still be inspected, but there is no claim to compare. An ordinary payment QR may therefore be "Not verified".

**Limits:** the real owner of a UPI ID cannot be verified. Phone, SMS, Wi-Fi and AutoPay QRs need more app-level testing.

### 7.3 Screenshot: **Partly built**

**Now:** a QR inside a screenshot can be decoded. Its written text is not read because Tesseract is not installed.

**Planned:** upload → read English/Hindi/Marathi text → user corrects it → run message or conversation checks → combine with QR and links. If the text cannot be read, the result must not say "Low risk".

### 7.4 Conversation: **Working in English**

**Accepts:** pasted chat or call notes with speaker labels, such as `Caller:` and `Me:`. The timeline needs at least three labelled turns and two speakers.

| Stage | Meaning | Example |
| --- | --- | --- |
| 1. Gains trust | Claims a role or relationship | "I am calling from your bank" |
| 2. Creates a problem or reward | Fear, urgency or gain | "Your account will be blocked" |
| 3. Gets you to do something | Click, install or call | "Install this support app" |
| 4. Takes money or secrets | Payment, OTP or PIN | "Tell me the OTP" |

The conversation is marked as escalating when at least three stages are reached and the last is the furthest. This can raise the social-engineering score to 0.82.

**Our run:** a fake bank call showed all four stages and scored 74/100.

**Limits:** Hindi and Marathi conversations are not tested enough. Chat screenshots depend on section 7.3.

### 7.5 Audio: **Built, untested**

**Intended working:** extract sound → check up to the first 10 seconds for a cloned voice (Wav2Vec2) → transcribe speech (Whisper Tiny) → run wording checks on the transcript.

**Missing:** packages, testing, Hindi/Marathi transcription quality and speaker separation. For our users, *what the caller asks for* is more useful than voice cloning alone, because a real human voice can also run a scam.

### 7.6 Video: **Built, untested**

**Intended working:** separate picture and sound → check the picture for manipulation (MS-EffGCViT) → read on-screen text → process sound as in 7.5 → combine.

**Missing:** packages, model downloads, speed testing on our laptop and accuracy testing. An edited video is not always a scam, and a genuine video can contain one.

### 7.7 Organisation signing: **Working for text**

1. An organisation registers. Its private key stays with it.
2. It signs a notice in the browser.
3. TrustForge stores the public key, fingerprint and signature.
4. When someone submits the notice, TrustForge searches for a match and verifies the signature.
5. For text, only an exact signed copy can be authenticated. An altered copy may be flagged as suspected tampering.

**Our run:** the signed notice was recognised with 0% risk. The same notice with an added OTP request became Malicious at 74.

**Limits:** registration does not prove that a person truly represents the organisation. Real use needs identity checking. File signing through the website is untested.

### 7.8 Summary by input

| Input | Wording | Link | QR/payment | Conversation | Signature | Main dependency |
| --- | --- | --- | --- | --- | --- | --- |
| Text | Yes | Yes | No | If labelled | Yes | RLIM for Hindi/Marathi |
| PDF/email/txt | Yes | Yes | No | If labelled | Code exists | Selectable text |
| QR + message | Yes | Yes | Yes | No | Code exists | Readable QR |
| Screenshot | Not yet | If QR has link | Yes | Not yet | Code exists | Tesseract |
| Audio | Untested | Untested | No | Untested | Code exists | Whisper and packages |
| Video | Untested | Untested | No | Untested | Code exists | Models and packages |

---

## 8. The checks in detail

### 8.1 Fourteen scam types

| Code | Meaning | Main evidence |
| --- | --- | --- |
| `fake_kyc` | Fake KYC update | KYC plus threat, urgency, link or phone |
| `investment_scam` | Fake investment | Guaranteed returns, group invitation |
| `phishing_link` | Deceptive link | Risky address, or threat plus click request |
| `fake_customer_care` | Fake support | Unverified number plus secret or app request |
| `qr_payment_scam` | QR/UPI trick | Scan, approve or enter PIN to "receive" |
| `credential_theft` | Stealing secrets | Asks for OTP, PIN, password or card details |
| `remote_access` | Screen-control app | Asks to install a remote or unknown app |
| `authority_threat` | Fake police/official | Authority, legal threat, secrecy, payment |
| `prize_scam` | Lottery or prize | Reward plus fee |
| `job_scam` | Fake job | Job plus payment |
| `loan_scam` | Fake loan | Loan plus advance fee |
| `impersonation` | Pretending to be family/known person | Relationship claim plus money request |
| `utility_scam` | Fake electricity/service notice | Disconnection threat plus contact |
| `social_engineering` | Pressure and manipulation | Secrecy plus action, or conversation escalation |

### 8.2 Warning signs

The 22 signs cover: requests for secrets, KYC, account threat, urgency, guaranteed returns, investment, group invitation, refund action, prize, remote app, fee, authority, legal threat, secrecy, job, loan, customer care, call request, family claim, payment request, utility and click request.

### 8.3 Wording score

Each type has a starting score that rises with supporting signs. Examples:

| Type | Start | Raised by |
| --- | ---: | --- |
| Credential theft | 0.72 | +0.12 urgency/threat; +0.10 pretend authority, KYC or refund |
| Fake KYC | 0.25 | +0.30 link/phone/app; +0.22 threat; +0.12 urgency; +0.25 secret/app |
| QR payment scam | 0.74 | Already a strong combination |
| Loan scam | 0.25 | +0.45 advance fee |
| Job scam | 0.42 | +0.30 fee/payment request; +0.22 group invitation |

A type is reported from 0.35. The text score is the strongest type plus 0.03 for each additional type, to a maximum of 0.97. With no type, it cannot exceed 0.24. **These weights were set by us, not learned from data.**

### 8.4 Link check

The link is examined without being opened.

| Finding | Minimum or added score |
| --- | --- |
| Foreign look-alike letters copying a known site | 0.95 |
| Look-alike characters, such as a number for a letter | 0.90 |
| Fake sign-in part using `@`, or raw IP address | 0.85 |
| Known brand inside an unrelated domain | 0.85 |
| Close misspelling of a known domain | 0.82 |
| Code-running link such as `javascript:` | 0.70 |
| Unusual international domain | 0.65 |
| Short link or free hosting/form page | 0.45 |
| Risky ending such as `.xyz` or `.top` | At least 0.42 |
| Words such as KYC, OTP or refund in the address | Adds 0.15–0.25 |
| Many subdomains / insecure HTTP with sensitive words | Adds 0.12 / 0.10 |

Reference lists: 68 financial domains, 12 payment/civic domains, 5 extra bank domains, 18 short-link services, 14 free-hosting platforms and 22 risky endings. Domain age is looked up online; unknown age is reported. Up to five links are checked per request.

### 8.5 QR and payment check

**Risk in the QR itself**

| Finding | Score |
| --- | ---: |
| Bait word in payee, such as refund, lottery or helpline | 0.75 |
| Payee claims to be an official body | 0.60 |
| Brand in name but not in UPI ID, with no merchant code | 0.60 |
| Bait word in payment note | 0.55 |
| Conflicting or hidden details | 0.50 |
| AutoPay, collect request, or ₹5,000+ to a non-merchant | 0.30 each |
| One-time mandate | 0.20 |

The strongest finding is used. Scores below 0.35 are cautions.

**Contradiction between message and QR**

| Contradiction | Score |
| --- | ---: |
| Message says receive; QR sends | 0.92 |
| QR amount is much higher than stated | 0.90 |
| Message is about KYC; QR is a payment | 0.82 |
| Different UPI ID | 0.80 |
| Different organisation, wrong website, or unmentioned AutoPay | 0.75 |
| Different amount or payee name | 0.60 |
| Unmentioned one-time mandate | 0.50 |

If there is nothing to compare, the comparison is "not assessed", not zero.

### 8.6 Hindi and Marathi (RLIM)

**Working:** protect links, amounts and phone numbers → identify language → convert Roman-script Hindi/Marathi if needed → translate to English → confirm protected details survived → pass to detector.

**Models:** IndicLID, IndicXlit and IndicTrans2 distilled 200M, all from AI4Bharat's work, running locally.

**Measured on 41 self-written cases**

| Measure | Result |
| --- | ---: |
| Supported messages with usable English | 27/36 (75.0%) |
| Native Hindi / native Marathi usable | 6/6 / 6/6 |
| Romanized Hindi / Romanized Marathi usable | 4/6 / 4/6 |
| Mixed-language usable | 3/6 |
| Returned translations with meaning kept (one reviewer) | 18/23 (78.3%) |
| Entities extracted / preserved in returned output | 24/24 / 20/20 |
| Typical warm translation time | 0.77 seconds |
| Peak memory | About 3.3 GB |

These are **translation results on a small synthetic set, not scam-detection accuracy**.

**Backup:** when translation fails, 16 direct Hindi/Marathi patterns look for danger. If they find none, the result stays unverified. This backup caught our Hindi electricity-scam example.

### 8.7 Optional AI opinion

With a Groq key, a language model can give a second opinion. Personal details are masked, its score is limited to 0.75, and it can only raise risk. It is off without a key and has not been tested live.

---

## 9. How the final result is decided

### 9.1 Inputs to the Random Forest

| Input | Meaning |
| --- | --- |
| `text_threat_score` | Scam wording |
| `video_fake_score` | Possible video manipulation |
| `audio_fake_score` | Possible cloned voice |
| `url_risk_score` | Link danger |
| `qr_mismatch_score` | QR contradiction or strong QR risk |
| `domain_age_days` | Website age |
| `is_authenticated_sender` | Signed by a registered organisation |

The model has 100 trees with a maximum depth of 10.

### 9.2 Steps

1. Obtain the Random Forest score.
2. Apply rules for strong link or QR evidence, so it is not diluted.
3. Use the higher of the two.
4. A valid signature gives 0% unless the link or QR is dangerous. Strong media/text warnings make it "Suspicious" instead.
5. At 50% or above, the classification is Malicious.
6. If the result is Safe but evidence is missing or concerning, change it to Inconclusive.

### 9.3 Levels shown to the user

| Score | Label |
| ---: | --- |
| 80–100 | Critical |
| 55–79 | High |
| 25–54 | Medium |
| 0–24 | Low |
| No supported result | Not verified |

We say **"Low risk"**, never "Safe", on the screen.

### 9.4 Important behaviour

- With only a text score, the model gives 0% at 0.20, 60% at 0.30, 65% at 0.40 and 74% from 0.50 upward. Many clear text scams therefore show exactly 74.
- The score is a **risk score, not a tested probability**. "74" does not mean 74% of such messages are scams.
- The model learned from synthetic data only (section 11).

---

## 10. What the user sees

- Risk level and score
- Scam type with a plain explanation
- Next steps
- Exact words that caused concern
- Conversation timeline, when relevant
- QR details, links and phone numbers
- Individual check results
- What could not be checked
- English / हिन्दी / मराठी switch for main advice
- Save as PDF

Typical actions: do not share the OTP; do not open the link; do not pay; do not enter a PIN to receive money; remove the app; hang up and call the official number; call the person directly; check SEBI registration. Reporting advice gives **1930** and **cybercrime.gov.in**.

---

## 11. Datasets

### 11.1 What exists now

| Dataset | Contents | Used for | Main limit |
| --- | --- | --- | --- |
| `backend/layer3/data/synthetic_rf_data.csv` | 12,500 generated rows: 8,875 malicious, 3,625 safe | Random Forest training | Numbers created by rules, not real scams |
| `backend/layer2/module1/data/eval/real_world_eval.csv` | 58 rows: 30 UCI SMS spam, 28 ordinary financial sentences | Old English evaluation set | Mostly old UK ringtone/prize spam; not suitable for Indian scams |
| `backend/layer2/rlim/evaluation/cases.jsonl` | 41 written cases: 6 in each of 6 language groups, plus 5 unclear/unsupported | Translation testing | Small, synthetic, no scam labels |
| `backend/layer2/shared/tests/test_scam_detector.py` | Self-written scam and genuine messages | Automated tests | Used while building, so not independent |
| `prism_qr_samples/`, `frontend/public/samples/` | Four sample QR images | Demo and tests | Too few to measure performance |
| `backend/layer2/module2/sample_videos/` | Two videos and one audio file | Media samples | Media checks remain untested |

**Random Forest data.** The generator has 10,000 base rows covering safe content, deepfakes, phishing, hacked accounts, partial fakes, public notices and voice scams. It adds 2,500 link/QR rows covering refund tricks, QR phishing, look-alike sites and genuine payments. Seed: 42. Training used the 8,848 unsigned rows (7,078 train, 1,770 test).

> The model scores 99.94% on its held-out synthetic rows. **Do not present this as accuracy.** Training and test rows come from the same generator, so it only shows that the model learned our rules.

**FinBERT.** Preparation and training scripts exist, but we have neither the trained model nor a record of its training. FinBERT is not used for scoring.

### 11.2 What the wording detector was trained on

Nothing. It uses written rules. A dataset is needed to **test and improve** those rules, even without training a new model.

### 11.3 Test set to create

**Stage 1:** 30 messages (15 scam, 15 genuine) to find obvious mistakes.
**Stage 2:** 70 new messages, kept unseen until the final test.

Suggested mix for the 70:

| Group | Scam | Genuine |
| --- | ---: | ---: |
| English | 13 | 13 |
| Hindi, including Roman script | 11 | 11 |
| Marathi, including Roman script | 11 | 11 |
| **Total** | **35** | **35** |

Cover all 14 scam types where possible. Genuine examples should be difficult: real-style OTP alerts, KYC reminders, bank safety advice, bills, merchant QRs, delivery messages and job notices.

**Separate sets needed later**

| Input | Suggested starting set |
| --- | --- |
| QR | 30: refund tricks, wrong amount/payee, bad links, AutoPay, genuine merchant QRs |
| Links | 50: look-alike, short, free-hosted and genuine addresses; **do not open bad links** |
| Conversations | 20: half scam, half genuine support/family/work |
| Screenshots | 30: varied apps, clarity, light/dark, three languages |
| Audio | 20 consented or acted recordings, half scam scripts |
| Video | Small demonstration set only until the module works |

These sizes are our practical suggestions, not FT-02 requirements.

### 11.4 Columns to record

| Column | Example |
| --- | --- |
| `id` | `TF-MSG-001` |
| `input_type` | message, qr, conversation, screenshot, audio |
| `content` or `file_path` | The text or file |
| `companion_message` | Message sent with a QR |
| `language` | en, hi, mr, hi-Latn, mr-Latn, mixed |
| `label` | scam, genuine, unclear |
| `scam_types` | `fake_kyc; phishing_link` |
| `expected_signs` | `kyc; urgency; click_link` |
| `expected_action` | `no_link; official_number` |
| `source_kind` | real_anonymised, advisory_based, self_written, public_dataset |
| `source_link` | Advisory or dataset page |
| `licence` | CC BY 4.0, own work |
| `labelled_by`, `checked_by` | Two different people |
| `split` | development or final_test |
| `notes` | Why it is difficult |

### 11.5 Collection rules

1. Remove names, phone numbers, account numbers, UPI IDs, addresses and OTPs from real messages. Replace them consistently.
2. Get permission before using someone's message, voice or screenshot.
3. Have two people label each item separately, then discuss differences.
4. Keep near-copies in the same split.
5. Freeze the final set before testing. If it is used to fix the detector, it is no longer unseen.
6. Label by what the sender is trying to do, not merely by words such as KYC or OTP.
7. Record self-written examples honestly as self-written.
8. Never visit a live malicious site or scan its QR on a personal phone.

### 11.6 Public datasets to consider

| Dataset | Useful for | Facts and licence |
| --- | --- | --- |
| [SMS Phishing Dataset (Mendeley)](https://data.mendeley.com/datasets/f45bkkt8pr) | English SMS | 5,971 messages, including 638 smishing; CC BY 4.0 |
| [PhiUSIIL Phishing URL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | Link checks | 235,795 URLs: 134,850 genuine, 100,945 phishing; CC BY 4.0. Its label **1 means genuine** |
| [Hinglish and English Scam Text](https://huggingface.co/bolewara/hinglish-scam-text-dataset) | Hinglish ideas | About 3,787 examples, but only 63 Hinglish; CC BY 4.0 on the page. Overlaps with UCI SMS |
| [Indian Cyber Scam Phone Call, Hinglish](https://huggingface.co/datasets/ysangam/Indian_Cyber_Scam_PhoneCall_Hinglish_Dataset) | Conversations | Apache 2.0 on the page; contents not reviewed by us |
| [Spam SMS in Hindi (IEEE DataPort)](https://ieee-dataport.org/documents/spam-sms-hindi-language) | Hindi SMS | 3,894 messages; licence not shown, so confirm before use |
| [Smishtank](https://arxiv.org/abs/2402.18430) | Recent phishing SMS | About 1,090 English messages; confirm access and licence |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | General English spam | CC BY 4.0 according to our script; old and not India-focused |
| [Trad and Chehab QR study](https://arxiv.org/abs/2505.03451) | QR research reference | The authors generated a dataset; public access not confirmed |

**Gap:** we found no ready-made Marathi financial-scam dataset. Our own carefully labelled Marathi examples could be a real contribution. Search further before claiming none exists.

### 11.7 Measures to report

- **Scams caught:** scam messages flagged ÷ all scam messages (recall)
- **False alarms:** genuine messages flagged ÷ all genuine messages
- **Correct warnings:** scams ÷ everything flagged (precision)
- **Scam type correct:** correct main type ÷ scam messages caught
- **Not verified:** count separately; never count it as correct by default
- The same measures for each language and input type

Always show counts with percentages, for example "31 of 35 on our 70-message test set". That example is a format, not a result.

---

## 12. Testing and evidence

### 12.1 Automated tests, 23 December 2026

| Area | Passed | Skipped |
| --- | ---: | ---: |
| Wording and shared checks | 47 | 0 |
| Links, QR and payments | 158 | 11 |
| Language module | 145 | 16 |
| Central Brain | 57 | 0 |
| **Total** | **407** | **27** |

These show that the code behaves as designed. They are not detection accuracy. Skipped tests are not passes. Layer 1's own tests were not included in this run.

### 12.2 Checks in the running app

| Input | Score |
| --- | ---: |
| Fake KYC message | 96 |
| Hindi investment scam | 74 |
| Refund QR with English message | 100 |
| Refund QR with Marathi message | 100 |
| Look-alike link in QR | 85 |
| Fake bank call | 74 |
| Hindi electricity scam | 74 |
| Genuine OTP alert | 0 |
| Genuine Marathi OTP advice | 0 |

All nine gave the expected outcome. A scam PDF scored about 97 and a genuine PDF scored 0. Signed text and altered signed text also behaved correctly. **These are chosen examples, not an accuracy test.**

### 12.3 Not tested

Voice, video, Whisper, screenshot text, Google sign-in, live Groq, email reports, file signing through the website, key replacement and hosting.

Screenshots of real results are in `screenshots/`.

---

## 13. Technology, data storage and API

### 13.1 Technology

| Part | Tools |
| --- | --- |
| Website | React 19, TypeScript, Vite, Tailwind CSS |
| Backend | Python, FastAPI, SQLAlchemy |
| Decision model | scikit-learn Random Forest |
| QR | ZXing-C++, OpenCV |
| Documents | pdfplumber |
| Language | IndicLID, IndicXlit, IndicTrans2 |
| Signing | Ed25519 |
| Matching copies | TLSH and SHA-256 for text; perceptual hash for images/video |
| Domain age | RDAP and WHOIS |
| Media, untested | MS-EffGCViT, Wav2Vec2, Whisper Tiny, FFmpeg |
| Optional | Groq, Resend, Google sign-in |
| Database | SQLite now; PostgreSQL supported by the code |

### 13.2 Stored data

| Table | Main contents |
| --- | --- |
| Entity | Registered organisation and type |
| KeyPair | Public key and revocation date; no private key |
| SignedAsset | Title, fingerprint, signature and date |
| User | Email, name and Google ID |
| ScanHistory | Input text, scores, result, report and time |

### 13.3 Main API

| Address | Purpose |
| --- | --- |
| `POST /layer3/brain/orchestrate` | Full check used by the website |
| `GET /layer3/brain/history` | Signed-in history |
| `GET /layer3/brain/report/{scan_id}` | Saved report |
| `POST /layer3/auth/google` | Sign-in |
| `POST /layer1/entities` | Register organisation |
| `POST /layer1/sign/prepare`, `/sign/submit` | Sign content |
| `POST /layer1/verify` | Verify content |
| `POST /layer1/entities/{id}/keys/rotate` | Replace key |
| `POST /analyze/text`, `/link-qr`, `/qr`, `/url`, `/media` | Individual Layer 2 checks |

---

## 14. Privacy and safety

- Scam and language checks run on our computer. Domain-age lookup sends only the domain name to public lookup services.
- If enabled, Groq receives masked text and Resend sends report emails.
- Links are not opened in normal use. Page fetching is off by default.
- QR content is never executed and payments are never started.
- Private signing keys stay in the organisation's browser.
- Raw payment, Wi-Fi, SMS and phone QR content is not kept in the stored QR evidence.
- **The submitted text is stored in scan history.** Real use needs a privacy notice, deletion option and retention period.
- Keys and passwords are kept out of GitHub.

---

## 15. Assumptions and limits

1. Wording rules can miss a new scam or wrongly flag an unusual genuine message.
2. No real-world accuracy has been measured.
3. Random Forest data is synthetic and its score is not a calibrated probability.
4. A UPI ID's real owner cannot be verified.
5. The official phone list is empty, so every phone number shows "Not verified".
6. A link's actual page is not inspected.
7. Romanized and mixed Hindi/Marathi is less reliable than native script.
8. The first Hindi/Marathi check can take about 30 seconds.
9. Voice, video and screenshot text are not ready.
10. Organisation registration has no real identity check.
11. TrustForge advises; it cannot block a payment or recover money.
12. It currently runs on one laptop.

---

## 16. Decisions and reasons

| Decision | Reason | Cost |
| --- | --- | --- |
| Rules for scam wording | Can quote reasons; no reliable Indian training data | Needs updates for new scams |
| Random Forest for the final score | Small, quick, combines different checks | Depends on synthetic data |
| Safety rules beside the model | Strong QR/link evidence is not diluted | Hand-set limits |
| Compare QR with message | Reveals "receive" versus "send" | Needs the accompanying message |
| Translate locally | Privacy and no usage fee | Uses about 3.3 GB memory |
| Regional backup rules | Translation can fail | Covers only known patterns |
| "Not verified" result | Missing evidence is not safety | Some answers remain incomplete |
| Never open links | Avoids dangerous pages | Cannot see page content |
| Signature must match exact text | A one-character change can alter a link | Edited copies are not authenticated |
| FinBERT not used | It measures financial sentiment; no verified fine-tuned version | Less learned language understanding |

---

## 17. Roadmap

Modules come first; small fixes follow. Each module begins after team approval.

| Order | Work | Finished when |
| ---: | --- | --- |
| 1 | Screenshot reading | English, Hindi and Marathi screenshots work; user can correct text; unreadable images are not low risk |
| 2 | Hindi/Marathi conversations | Text and screenshot chats show correct stages |
| 3 | Audio | Speech is transcribed and checked for scam requests |
| 4 | Video | Spoken and on-screen words are checked |
| 5 | Cloned voice/edited video | Tested and labelled experimental, or kept as future work |
| 6 | More QR types | AutoPay, collect, phone, SMS and Wi-Fi are tested |
| 7 | Official phone numbers | Each number has an official source link and check date |
| 8 | Language quality | Reasons translated; advice proofread |
| 9 | 30-message development test | Mistakes listed and fixed |
| 10 | 70-message final test | Results reported by language and type |
| 11 | Sign-in and optional AI | Keys added and tested |
| 12 | Demo | Script, backup video and hosting decision ready |

**Later ideas, not commitments:** browser extension, WhatsApp bot, mobile share button, organisation identity checks, and cooperation with banks or NPCI.

### Suggested document split

| Document | Use sections |
| --- | --- |
| Problem and official warnings | 1, 2, 4 |
| Workflow and architecture | 5, 6, 8, 9 |
| Input-wise analysis | 7, 8 |
| Dataset document | 11 |
| Testing document | 12, 15 |
| Status and future plan | 3, 17 |

---

## 18. Running the project

1. Double-click `start-trustforge.bat`.
2. Open `http://localhost:4173`.
3. Close the two opened windows to stop it.

It needs the Ubuntu setup and downloaded language models already on our laptop. A fresh copy from GitHub will not run Hindi/Marathi translation without them.

**Laptop:** Windows 11, Intel i5-13420H, 16 GB RAM, RTX 2050 with 4 GB. The app currently uses the CPU.

**Suggested demo order:** refund QR in Marathi → fake KYC link → fake bank call timeline → genuine OTP alert → signed notice and altered copy.

---

## 19. Claims to avoid

| Do not say | Say instead |
| --- | --- |
| "99% accurate" | "Accuracy on real messages has not been measured yet" |
| "Detects every scam" | "Checks for 14 common scam types" |
| "Detects deepfakes" | "Voice and video code exists; testing is pending" |
| "Verifies the UPI owner" | "Compares the QR's details with the message" |
| "This message is safe" | "Low risk in the checks completed" |
| "Works in all Indian languages" | "Supports Hindi and Marathi, with limits" |
| "Approved by RBI/SEBI/NPCI" | "Addresses problems they have warned about" |
| "Trained on real scam data" | "Wording uses rules; the final model uses synthetic data" |

---

## 20. Glossary and sources

| Term | Meaning |
| --- | --- |
| APK | Android app file, often used to install apps outside the Play Store |
| Collect request | UPI request asking you to pay |
| Deepfake | Artificially created or altered voice, image or video |
| Digital arrest | Scam in which fake officials keep a victim on a call and demand money |
| Domain age | How long a website name has been registered |
| KYC | Know Your Customer identity check |
| Mandate / AutoPay | Permission for a future or repeated payment |
| OCR | Reading text from an image |
| Phishing / smishing / vishing | Deception by link or email / SMS / phone call |
| Quishing | Phishing through a QR code |
| Random Forest | Model that combines many small decision trees |
| Social engineering | Manipulating a person into taking an unsafe action |
| Typosquatting | Using a misspelt copy of a website name |

**Research**

- Trad and Chehab, 2025, [Detecting Quishing Attacks with Machine Learning Techniques Through QR Code Analysis](https://arxiv.org/abs/2505.03451)
- Gala et al., 2023, [IndicTrans2](https://arxiv.org/abs/2305.16307)
- Madhani et al., 2023, [Bhasha-Abhijnaanam / IndicLID](https://arxiv.org/abs/2305.15814)

Official warnings and dataset links are in sections 4 and 11. Open every link again before final submission.
