# 🛡️ SafeRIZZ — Digital Payment & UPI Fraud Awareness & Detection System

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
[![Framework-Flask](https://img.shields.io/badge/Backend-Flask%203.1-emerald.svg)](https://flask.palletsprojects.com/)
[![Database-SQLite3](https://img.shields.io/badge/Database-SQLite3-navy.svg)](https://sqlite.org/)
[![UI-Fintech_Dashboard](https://img.shields.io/badge/UI-Modern%20Fintech%20Dark-informational.svg)]()
[![Helpline-1930](https://img.shields.io/badge/Emergency%20Helpline-1930-red.svg)](tel:1930)

**SafeRIZZ** is a comprehensive, full-stack payment defense web application built specifically for Indian digital payment users. It empowers citizens to analyze suspicious transactions in real time, spot social engineering tactics (such as fake electricity bills and QR code "scan to receive" tricks), practice on an interactive fraud simulator, and report fraudulent UPI VPAs to a shared community registry.

---

## 📸 Key Features & Architecture

### 1. 🚨 Emergency Helpline & Golden Hour Protocol
* **National Cyber Crime Helpline (1930):** Persistent, high-contrast emergency banner with direct click-to-call and a link to [cybercrime.gov.in](https://cybercrime.gov.in).
* **The Golden Hour Protocol (120 Minutes):** Clear, 4-step emergency action sequence showing defrauded victims how to freeze beneficiary accounts with law enforcement and bank fraud nodal officers before scammers cash out stolen funds at ATMs.

### 2. ⚡ Hero Quick-Checker & Live Stats Ticker
* Instant search bar on the hero banner for rapid lookup of UPI IDs (e.g. `electricity.bill.desk@okaxis`) or raw `upi://pay?pa=...` links.
* Pre-loaded sample chip buttons to test real-world cases with a single click.
* Live metric counters for **Blacklisted Handles**, **Community Reports Filed**, **Total Flagged Fraud Amount (₹)**, and **Transactions Analyzed**.

### 3. 🔍 Real-Time UPI Fraud Risk Analyzer (Interactive Tool)
* **Rule-Based & Simulated Heuristic Engine:**
  * **Handle Pattern & Typosquatting Analysis:** Catches impersonation keywords (`support`, `refund`, `bill`, `customercare`, `kyc`, `kbc`, `lottery`, `fastag`, `clearance`).
  * **Transaction Mode Vulnerability (NPCI Rules):** Heavy risk penalties on **Collect Requests** (The Golden Rule: *UPI PIN is strictly for DEBITING funds, NEVER for receiving money!*), external unverified refund links, and deceptive QR scans.
  * **Social Engineering NLP Scanning:** Identifies remote-screen apps (`AnyDesk`, `RustDesk`, `TeamViewer`), fake power cuts (*"power will be cut tonight at 9:30 PM"*), and fake lottery claims.
  * **Time-of-Day Risk:** Late-night transactions (11:00 PM – 5:00 AM) that exploit sleep fatigue and bank support unavailability.
  * **Community Watchlist Match:** Real-time cross-referencing with the SQLite database.
* **Rich Output Card:**
  * Animated circular risk gauge (0 to 100).
  * Color-coded Risk Level Badges: **Safe / Low Risk (0–25)**, **Moderate / Caution (26–65)**, **Critical / High Risk (66–100)**.
  * Breakdown of triggered red flags with severity pills and impact scores.
  * Prescriptive, actionable defensive next steps.

### 4. 📚 Scam Awareness & Interactive Simulator Hub
* **Scam Directory:** Illustrated anatomy of top 6 Indian UPI scams:
  1. *QR Code "Scan to Receive" Scams* (OLX / Marketplace buyer trick)
  2. *Fake Customer Care & Screen-Sharing* (AnyDesk/TeamViewer remote harvesting)
  3. *UPI Collect Request Fraud* (Refund/cashback collect trap)
  4. *Electricity & Utility Disconnection Phishing*
  5. *Fake Payment Screenshot / Soundbox Spoofing*
  6. *Part-Time Job / Telegram Task Scams*
* **Interactive "Spot the Scam" Simulator Quiz:**
  * 5 realistic scenarios with mock smartphone screens (WhatsApp chat, SMS header, PhonePe collect card).
  * Instant feedback upon clicking **"Mark as Legitimate (Safe)"** or **"Flag as Fraud (Scam)"**.
  * Detailed explanations of telltale indicators.
  * Score tracker and rank certificate badge (**SafeRIZZ Cyber Guardian**, **Digital Sentinel**, etc.).

### 5. 👥 Community Scam Reporting & Searchable Watchlist
* **Searchable Watchlist Table:** Filter by keyword, category, or risk severity. Pre-populated with 12+ realistic dummy entries and real-time refresh.
* **Scam Reporting Form:** Submit new fraudulent handles, phone numbers, contact channels, and demanded amounts with instant database indexing.
* **"Inspect Handle" Action:** Direct 1-click bridge from any watchlist row into the Risk Analyzer.

### 6. 🔐 Citizen Authentication & Bank Accounts Management Hub
* **User Authentication (`/login`):**
  * Salted SHA-256 password hashing via `werkzeug.security`.
  * 1-Click Instant Demo Evaluation Mode for **Emma Watson** (`emma`, `password123`) with pre-linked verified accounts.
  * Full registration flow supporting custom citizen accounts with automatic wallet provisioning.
* **Linked Bank Accounts (`/accounts`):**
  * Interactive management of linked savings and salary accounts across Indian banks (HDFC, SBI, ICICI, Axis, PNB, etc.).
  * **Emergency Debit Freeze:** 1-click instant freeze toggle to lock all outgoing UPI and debit transactions on any compromised account.
  * **Safety Spending Limits:** Configurable daily UPI transfer limits (e.g. ₹15,000) to protect against drain-out attacks.
  * **Automated IFSC Validation & Blacklist Guard:** Validates 11-digit RBI IFSC formats and screens new UPI handles against the national fraud registry.

---

## 🛠️ Tech Stack

* **Backend:** Python 3.11+, Flask 3.1
* **Database:** SQLite3 (`data/upi_fraud.db`)
* **Frontend:** Responsive HTML5, Modern Fintech Custom CSS (`static/css/style.css`), Vanilla JavaScript (modular architecture across `app.js`, `analyzer.js`, `simulator.js`, `watchlist.js`)
* **Design Aesthetic:** Deep Navy (`#070d1e`, `#0b132b`), Crisp White, Emerald Green (`#10b981`), Crimson Red (`#ef4444`), Amber Warning (`#f59e0b`), Space Grotesk & Plus Jakarta Sans typography.

---

## 🚀 Quickstart Guide

### 1. Prerequisites
- Python 3.11 or newer
- Windows, macOS, or Linux

### 2. Install Dependencies
```bash
python -m pip install flask
```

### 3. Initialize & Seed Database (Automatic on Startup)
```bash
python database.py
```

### 4. Launch the Local Application Server
```bash
python app.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5000/
```

---

## 🧪 Running the Automated Test Suite

A comprehensive test suite is included in `test_app.py`, verifying all endpoints, heuristic calculations, seed records, and reporting flows:

```bash
python test_app.py
```

**Test Coverage:**
- `test_01_home_page`: Verifies 200 OK status, template rendering, helpline 1930 banner, and UI modules.
- `test_02_api_stats`: Validates live statistics metrics from SQLite.
- `test_03_api_scenarios`: Tests the 5 simulator quiz scenarios and format.
- `test_04_api_quick_check`: Tests the hero search bar with blacklisted vs safe VPAs.
- `test_05_api_analyze_critical_threat`: Verifies risk engine correctly flags high-risk collect requests and electricity scam handles.
- `test_06_api_analyze_safe_merchant`: Verifies known corporate merchant whitelist (`swiggy@icici`).
- `test_07_api_watchlist_and_reporting`: Tests reporting a new fraudulent handle, verifies database persistence, and checks immediate blacklist indexing.

---

## 📡 API Reference

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `GET /` | `GET` | Serves the main fintech dashboard. |
| `GET /api/stats` | `GET` | Returns aggregate fraud statistics and report counts. |
| `GET /api/quick-check?vpa=<vpa>` | `GET` | Fast lookup for hero search bar. |
| `POST /api/analyze` | `POST` | Evaluates transaction parameters against heuristic rules & database. |
| `GET /api/watchlist?q=<query>&category=<cat>` | `GET` | Search and filter crowdsourced fraudulent handles. |
| `POST /api/report` | `POST` | Reports a new fraudulent UPI ID and updates watchlist. |
| `GET /api/scenarios` | `GET` | Returns the 5 interactive simulator quiz scenarios. |

---

## 📜 Key Indian UPI Safety Rules (Remember & Share)

1. **UPI PIN is ONLY for Debiting Money:** You NEVER enter your UPI PIN to receive money, cashback, or rewards. Entering your PIN always deducts money from your account.
2. **QR Codes Are Strictly for Sending:** Never scan a QR code sent by a buyer on OLX or WhatsApp to "receive payment".
3. **Never Install Remote Screen Software:** Banks and payment companies will NEVER instruct you to install AnyDesk, TeamViewer, RustDesk, or QuickSupport.
4. **Golden Hour Rule:** If defrauded, call **1930** within 2 hours to freeze the destination account before ATM withdrawals take place.

---

## 🏛️ Acknowledgments & Compliance
Advisories and fraud taxonomies are designed in alignment with guidelines from the **Reserve Bank of India (RBI)**, **National Payments Corporation of India (NPCI)**, and the **Ministry of Home Affairs (MHA) - Indian Cyber Crime Coordination Centre (I4C)**.
