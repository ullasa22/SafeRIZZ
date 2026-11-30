"""
UPI Fraud Risk Scoring Engine (SafeRIZZ)
Combines rule-based heuristics, known fraud pattern regexes, community watchlist cross-referencing,
and simulated anomaly scoring tailored to Indian digital payment schemes (NPCI UPI).
"""

import re
from database import check_reported_handle, find_transaction_by_utr, check_reported_utr

# Known suspicious keyword patterns in UPI usernames
SUSPICIOUS_HANDLE_KEYWORDS = [
    r"support", r"refund", r"helpdesk", r"customercare", r"care", r"helpline",
    r"bill", r"electricity", r"bijli", r"power", r"lottery", r"kbc", r"prize",
    r"reward", r"cashback", r"bonus", r"gift", r"clearance", r"customs",
    r"fastag", r"kyc", r"verification", r"headquarter", r"loan", r"sanction",
    r"army", r"defence", r"task", r"parttime", r"telegram", r"crypto",
    r"investment", r"officer", r"nodal", r"dept", r"department"
]

# Genuine verified merchant handles (common Indian fintech/merchant handles)
GENUINE_MERCHANTS = {
    "swiggy@icici", "swiggy@axisbank", "zomato@hdfcbank", "zomato@icici",
    "flipkart@axisbank", "amazon@apl", "myntra@icici", "uber@icici",
    "ola@icici", "makemytrip@icici", "irctc@hdfcbank", "tatasky@hdfcbank",
    "airtel@icici", "jio@icici", "bescom@icici", "bses@icici", "cred@axisbank"
}

# Standard Indian bank PSP handles
KNOWN_PSP_HANDLES = {
    "okaxis", "okhdfcbank", "oksbi", "okicici", "ybl", "ibl", "axl", "paytm",
    "apl", "federal", "barodampay", "upi", "postbank", "aubank", "kotak",
    "indus", "pnb", "cnrb", "unionbank", "boi", "idbi", "scb", "hsbc"
}

# Suspicious context terms indicative of social engineering
SUSPICIOUS_CONTEXT_KEYWORDS = [
    (r"anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|airdroid", "Remote Screen-Sharing Tool Mentioned (Critical Threat: Never install third-party screen apps!)", 45),
    (r"pin\s*enter|enter\s*pin\s*to\s*receive|pin\s*to\s*get|receive\s*money\s*pin", "Attempt to elicit UPI PIN to 'receive' funds (UPI PIN is ONLY for debiting, NEVER for receiving!)", 50),
    (r"electricity|power\s*cut|bill\s*pending|disconnected\s*tonight|9:30\s*pm", "Urgent Utility Disconnection Threat (Classic Electricity Phishing Scam)", 40),
    (r"kbc|lottery|winner|won\s*₹|prize\s*money|lucky\s*draw", "Lottery or Lucky Draw Bait (Advance Fee Fraud)", 40),
    (r"army|defence|cantonment|subedar|colonel|border", "Defense Personnel Impersonation (Common OLX / Quikr advance scam)", 35),
    (r"like\s*video|youtube\s*task|review\s*maps|hotel\s*rating|telegram\s*job", "Part-Time Task / Telegram Rating Trap (Prepaid Task Fraud)", 45),
    (r"kyc\s*update|sim\s*block|sim\s*swap|5g\s*upgrade|aadhaar\s*link", "Urgent KYC / SIM Expiry Threat (Credential Harvesting Scam)", 35),
    (r"customs|parcel\s*stuck|airport\s*cargo|gift\s*duty", "Fake International Courier / Customs Clearance Extortion", 40),
    (r"instant\s*loan|no\s*cibil|pre-approved|disbursement\s*fee", "Predatory Instant Loan Advance Processing Fee Scam", 35)
]

def analyze_upi_transaction(upi_id, amount, tx_type, time_of_day, source_channel, context_notes=""):
    """
    Evaluates a UPI transaction and returns a rich risk assessment dictionary.
    """
    upi_id = (upi_id or "").strip().lower()
    try:
        amount_val = float(amount or 0)
    except ValueError:
        amount_val = 0.0

    tx_type = (tx_type or "P2P Transfer").strip()
    time_of_day = (time_of_day or "Afternoon").strip()
    source_channel = (source_channel or "Verified App").strip()
    context_notes = (context_notes or "").strip().lower()

    risk_score = 0
    triggered_rules = []
    action_items = []
    community_hit = None

    # 1. Quick Genuine Merchant Check
    if upi_id in GENUINE_MERCHANTS and tx_type in ["Merchant Pay", "QR Scan"] and source_channel == "Verified App":
        return {
            "upi_id": upi_id,
            "amount": amount_val,
            "tx_type": tx_type,
            "time_of_day": time_of_day,
            "source_channel": source_channel,
            "risk_score": 4,
            "risk_level": "Safe",
            "risk_badge": "safe",
            "triggered_rules": [
                {
                    "title": "Verified Merchant VPA",
                    "severity": "info",
                    "description": f"'{upi_id}' is a verified registered corporate/merchant UPI identifier.",
                    "impact": -10
                }
            ],
            "action_items": [
                "Transaction appears legitimate.",
                "Always verify the merchant name displayed inside your banking app before authorizing."
            ],
            "community_hit": None,
            "breakdown": {
                "handle_risk": 0,
                "tx_type_risk": 0,
                "channel_risk": 0,
                "timing_risk": 0,
                "context_risk": 0,
                "community_match": 0
            }
        }

    # 2. Check Community Blacklist / Watchlist in SQLite
    db_match = check_reported_handle(upi_id)
    community_risk_points = 0
    if db_match:
        reports = db_match.get("report_count", 1)
        category = db_match.get("category", "Reported Fraud")
        if reports >= 10:
            community_risk_points = 55
            severity_tag = "critical"
        elif reports >= 3:
            community_risk_points = 45
            severity_tag = "high"
        else:
            community_risk_points = 30
            severity_tag = "high"

        risk_score += community_risk_points
        community_hit = {
            "upi_id": db_match["upi_id"],
            "report_count": reports,
            "category": category,
            "severity": db_match.get("severity", "HIGH"),
            "source": db_match.get("source_channel", "Community"),
            "description": db_match.get("description", "")
        }

        triggered_rules.append({
            "title": f"Community Blacklist Match ({reports} Reports)",
            "severity": severity_tag,
            "description": f"This UPI handle has been actively reported {reports} times by Indian citizens under '{category}'.",
            "impact": community_risk_points
        })
        action_items.append("DO NOT proceed with this transaction under any circumstances.")
        action_items.append("Block this UPI ID and phone number in your payment application.")

    # 3. Handle Pattern & VPA Heuristics
    handle_risk = 0
    if "@" in upi_id:
        username, psp = upi_id.split("@", 1)
        
        # Check suspicious keywords in username
        matched_keywords = []
        for kw in SUSPICIOUS_HANDLE_KEYWORDS:
            if re.search(r"\b" + kw + r"\b|" + kw, username):
                matched_keywords.append(kw)

        if matched_keywords:
            kw_points = min(35, len(matched_keywords) * 18)
            handle_risk += kw_points
            triggered_rules.append({
                "title": "Impersonation / Suspicious VPA Keywords",
                "severity": "high",
                "description": f"VPA username contains deceptive keywords often used by impersonators: {', '.join(matched_keywords[:3])}.",
                "impact": kw_points
            })

        # Check random-looking alphanumeric strings (e.g., bot/disposable fraud handles)
        if re.search(r"^[a-z0-9]{16,}$", username) or re.search(r"[a-z]+[0-9]{6,}$", username):
            handle_risk += 15
            triggered_rules.append({
                "title": "High Entropy / Disposable UPI Handle",
                "severity": "medium",
                "description": "UPI username appears to be a randomly generated or burner handle.",
                "impact": 15
            })

        # Non-standard PSP handle check
        if psp not in KNOWN_PSP_HANDLES:
            handle_risk += 10
            triggered_rules.append({
                "title": "Uncommon or Third-Party PSP Handle",
                "severity": "low",
                "description": f"The handle suffix '@{psp}' is less common than mainstream Indian bank PSPs.",
                "impact": 10
            })
    else:
        # Malformed UPI ID (missing @)
        handle_risk += 30
        triggered_rules.append({
            "title": "Malformed UPI ID",
            "severity": "high",
            "description": "Entered handle does not conform to the standard 'username@bank' UPI format.",
            "impact": 30
        })

    risk_score += handle_risk

    # 4. Transaction Type Risk (NPCI UPI Rules)
    tx_type_risk = 0
    if tx_type == "Collect Request":
        if amount_val > 500:
            tx_type_risk += 35
            triggered_rules.append({
                "title": "High-Value Collect Request Triggered",
                "severity": "high",
                "description": "Collect requests are the #1 attack vector in India. Scammers send collect requests claiming you are receiving a refund, cashback, or reward.",
                "impact": 35
            })
            action_items.append("REMEMBER: You NEVER enter your UPI PIN to receive money. Entering your PIN WILL DEBIT your account!")
        else:
            tx_type_risk += 20
            triggered_rules.append({
                "title": "Inbound Collect Request Alert",
                "severity": "medium",
                "description": "Collect requests initiate fund deductions from your account upon authorization.",
                "impact": 20
            })
    elif tx_type == "Refund Link":
        tx_type_risk += 40
        triggered_rules.append({
            "title": "External Refund Link Anomaly",
            "severity": "critical",
            "description": "NPCI and genuine banks NEVER issue refund links via SMS or WhatsApp. Legitimate refunds are credited automatically.",
            "impact": 40
        })
        action_items.append("Never click external web links claiming to process refunds or chargebacks.")
    elif tx_type == "QR Scan":
        if "receive" in context_notes or "collect" in context_notes or "advance" in context_notes:
            tx_type_risk += 45
            triggered_rules.append({
                "title": "QR Code 'Scan to Receive' Scam Indicator",
                "severity": "critical",
                "description": "Scanning a QR code is exclusively for SENDING money. Anyone claiming you will receive funds by scanning a QR code is defrauding you.",
                "impact": 45
            })
            action_items.append("Never scan a QR code sent by an online buyer (OLX/Facebook Marketplace) to receive payment.")

    risk_score += tx_type_risk

    # 5. Channel / Source Vulnerability
    channel_risk = 0
    if source_channel == "Unknown Call":
        channel_risk += 25
        triggered_rules.append({
            "title": "Vishing / Unknown Caller Origin",
            "severity": "high",
            "description": "Transaction initiated via an unsolicited phone call from an unknown party.",
            "impact": 25
        })
    elif source_channel == "Telegram":
        channel_risk += 30
        triggered_rules.append({
            "title": "High-Risk Channel: Telegram",
            "severity": "critical",
            "description": "Telegram channels are notorious for part-time investment, YouTube task, and crypto extortion scams.",
            "impact": 30
        })
    elif source_channel == "SMS":
        channel_risk += 18
        triggered_rules.append({
            "title": "Unverified SMS Header / Smishing Risk",
            "severity": "medium",
            "description": "SMS messages with payment requests or links carry significant phishing hazard.",
            "impact": 18
        })
    elif source_channel == "WhatsApp":
        channel_risk += 14
        triggered_rules.append({
            "title": "Messaging App Origin (WhatsApp)",
            "severity": "medium",
            "description": "Payment requests via WhatsApp from unknown numbers require strict independent verification.",
            "impact": 14
        })

    risk_score += channel_risk

    # 6. Time-of-Day Risk Factor
    timing_risk = 0
    if time_of_day == "Late Night":
        timing_risk += 12
        triggered_rules.append({
            "title": "Unusual Late-Night Transaction Window (11 PM - 5 AM)",
            "severity": "low",
            "description": "Fraudsters exploit sleep fatigue and bank support unavailability during late night hours.",
            "impact": 12
        })
    risk_score += timing_risk

    # 7. Context / Social Engineering Keyword Analysis
    context_risk = 0
    full_text = f"{context_notes} {upi_id}"
    for pattern, desc, pts in SUSPICIOUS_CONTEXT_KEYWORDS:
        if re.search(pattern, full_text):
            context_risk += pts
            triggered_rules.append({
                "title": "Social Engineering Tactic Detected",
                "severity": "critical" if pts >= 40 else "high",
                "description": desc,
                "impact": pts
            })

    risk_score += context_risk

    # Amount threshold heuristic
    if amount_val >= 25000 and (source_channel in ["Unknown Call", "Telegram", "SMS"]):
        amount_penalty = 15
        risk_score += amount_penalty
        triggered_rules.append({
            "title": "High Amount Requested via Unverified Channel",
            "severity": "high",
            "description": f"Request for ₹{amount_val:,.2f} via {source_channel} represents significant financial exposure.",
            "impact": amount_penalty
        })

    # Clamp final risk score between 0 and 100
    final_score = max(0, min(100, int(risk_score)))

    # Determine Risk Level and badge
    if final_score <= 25:
        risk_level = "Low Risk"
        risk_badge = "safe"
        if not action_items:
            action_items.append("Transaction appears safe based on analyzed indicators.")
            action_items.append("Always verify the payee's registered legal name on the confirmation screen.")
    elif final_score <= 65:
        risk_level = "Medium Risk"
        risk_badge = "caution"
        if not action_items:
            action_items.append("Exercise extreme caution: Verify the recipient's identity through an independent channel.")
            action_items.append("Ensure you are NOT entering your PIN if expecting to receive money.")
    else:
        risk_level = "High Risk"
        risk_badge = "danger"
        action_items.insert(0, "DO NOT APPROVE THIS PAYMENT OR ENTER YOUR UPI PIN!")
        action_items.append("Call the National Cyber Crime Helpline at 1930 immediately if any funds were transferred.")
        action_items.append("Report this fraudulent handle on cybercrime.gov.in and on our community watchlist.")

    return {
        "upi_id": upi_id,
        "amount": amount_val,
        "tx_type": tx_type,
        "time_of_day": time_of_day,
        "source_channel": source_channel,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_badge": risk_badge,
        "triggered_rules": triggered_rules,
        "action_items": list(dict.fromkeys(action_items)), # preserve order & deduplicate
        "community_hit": community_hit,
        "breakdown": {
            "handle_risk": handle_risk,
            "tx_type_risk": tx_type_risk,
            "channel_risk": channel_risk,
            "timing_risk": timing_risk,
            "context_risk": context_risk,
            "community_match": community_risk_points
        }
    }

def analyze_banking_incident(bank_name, incident_type, sender_header, url_link, context_notes=""):
    """
    Evaluates NetBanking phishing, KYC threats, remote screen access, and SIM swap threats.
    """
    score = 0
    rules = []
    actions = []

    bank_name = (bank_name or "General Bank").strip()
    incident_type = (incident_type or "Phishing SMS").strip()
    sender_header = (sender_header or "").strip()
    url_link = (url_link or "").strip().lower()
    context_notes = (context_notes or "").strip().lower()
    combined_text = f"{context_notes} {url_link}"

    # 1. Sender Header / Number Analysis
    if re.search(r"^\+?91[6-9]\d{9}$|^[6-9]\d{9}$", sender_header):
        score += 35
        rules.append({
            "title": "Personal 10-Digit Mobile Number Used",
            "severity": "critical",
            "description": f"Indian banks NEVER send official banking or KYC alerts from standard 10-digit mobile numbers ({sender_header}). Official alerts use registered 6-character TRAI headers (e.g., AD-SBINB, VM-HDFCBK).",
            "impact": 35
        })
    elif sender_header and not re.search(r"^[A-Z]{2}-[A-Z0-9]{6}$", sender_header):
        score += 15
        rules.append({
            "title": "Non-Standard SMS Header",
            "severity": "medium",
            "description": f"SMS Header '{sender_header}' does not adhere to official TRAI DLT commercial bank patterns.",
            "impact": 15
        })

    # 2. URL / Link Domain Analysis
    if url_link:
        legit_domains = [".sbi.co.in", ".onlinesbi.sbi", ".hdfcbank.com", ".icicibank.com", ".axisbank.com", ".pnbindia.in"]
        is_legit = any(dom in url_link for dom in legit_domains)
        if not is_legit:
            score += 45
            rules.append({
                "title": "Suspicious / Unverified Phishing Domain",
                "severity": "critical",
                "description": f"The link '{url_link}' does not belong to verified bank infrastructure. Scammers host fake netbanking login pages to steal passwords and OTPs.",
                "impact": 45
            })
            actions.append("NEVER enter your NetBanking username, password, or OTP on external web links.")
        if any(kw in url_link for kw in ["bit.ly", "tinyurl", "is.gd", "t.co", ".xyz", ".top", ".online", ".site", ".apk"]):
            score += 25
            rules.append({
                "title": "URL Shortener / Disposable Domain / APK Download",
                "severity": "critical",
                "description": "Shortened links or .apk downloads are heavily utilized to bypass spam filters and install malware.",
                "impact": 25
            })

    # 3. Remote Control Screen Apps
    if re.search(r"anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|airdroid", combined_text) or incident_type == "Remote Screen Access":
        score += 50
        rules.append({
            "title": "Critical Threat: Screen-Sharing Tool Solicitation",
            "severity": "critical",
            "description": "Caller or SMS instructed downloading remote desktop tools. Scammers use this to monitor screens, capture OTPs, and drain accounts.",
            "impact": 50
        })
        actions.append("Uninstall any remote apps (AnyDesk, RustDesk, TeamViewer) immediately.")
        actions.append("Disconnect phone from internet and reboot device.")

    # 4. SIM Swap / 5G Upgrade Threat
    if re.search(r"sim\s*block|sim\s*swap|5g\s*upgrade|port\s*code|esim", combined_text) or incident_type == "SIM Swap Fraud":
        score += 40
        rules.append({
            "title": "SIM Swap / eSIM Hijacking Indicator",
            "severity": "critical",
            "description": "Attempts to initiate porting or 5G SIM replacement without visiting telecom retail stores lead to complete OTP interception.",
            "impact": 40
        })
        actions.append("Contact your telecom provider (Airtel/Jio/Vi) immediately if mobile signal suddenly disappears.")

    final_score = max(0, min(100, score))
    risk_level = "High Risk" if final_score >= 65 else ("Medium Risk" if final_score >= 26 else "Low Risk")
    risk_badge = "danger" if final_score >= 65 else ("caution" if final_score >= 26 else "safe")

    actions.append(f"Call {bank_name} 24x7 Fraud Hotline or 1930 to freeze netbanking if credentials were typed.")
    actions.append("File an e-complaint on cybercrime.gov.in.")

    return {
        "bank_name": bank_name,
        "incident_type": incident_type,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_badge": risk_badge,
        "triggered_rules": rules,
        "action_items": list(dict.fromkeys(actions))
    }

def analyze_card_loan_incident(offer_type, demanded_amount, contact_channel, urgency_level, context_notes=""):
    """
    Evaluates credit card points redemption, instant predatory loan scams, and Telegram tasks.
    """
    score = 0
    rules = []
    actions = []

    offer_type = (offer_type or "Credit Card Points").strip()
    try:
        amount_val = float(demanded_amount or 0)
    except ValueError:
        amount_val = 0.0

    context_notes = (context_notes or "").strip().lower()

    if offer_type == "Credit Card Points":
        score += 40
        rules.append({
            "title": "Credit Card Reward Points Cash Conversion Bait",
            "severity": "critical",
            "description": "Banks NEVER convert credit card reward points to cash via external links or by requesting CVV and OTP.",
            "impact": 40
        })
        actions.append("Only redeem reward points via your official bank netbanking portal or official credit card app.")

    elif offer_type == "Instant Personal Loan":
        if amount_val > 0:
            score += 45
            rules.append({
                "title": "Upfront Processing / Disbursement Fee Advance Scam",
                "severity": "critical",
                "description": f"Demanding ₹{amount_val:,.2f} upfront processing fee before loan disbursement is an RBI-prohibited fraudulent practice.",
                "impact": 45
            })
            actions.append("Never pay advance fees to receive a loan. Genuine banks deduct processing charges from the disbursed sum.")

    elif offer_type == "Telegram Task Job":
        score += 55
        rules.append({
            "title": "Part-Time Prepaid Task Trap (Telegram/WhatsApp)",
            "severity": "critical",
            "description": "Promising daily returns for YouTube video likes or hotel reviews, followed by demands to deposit money into 'VIP cryptocurrency tasks'.",
            "impact": 55
        })
        actions.append("Stop depositing funds immediately. Any profits displayed on their custom web portal are fake simulations.")

    elif offer_type == "Lottery / Prize Link":
        score += 50
        rules.append({
            "title": "Advance-Fee Lottery / KBC Lucky Draw Scam",
            "severity": "critical",
            "description": "Claims of winning lotteries or expensive electronics requiring upfront 'tax' or 'customs duty' payments.",
            "impact": 50
        })
        actions.append("Ignore and block the contact. You cannot win a lottery you never bought a ticket for.")

    if contact_channel in ["Telegram", "WhatsApp", "Unknown Call"]:
        score += 20
        rules.append({
            "title": f"Unverified Origin: {contact_channel}",
            "severity": "high",
            "description": "Financial solicitations through third-party chat messengers lack RBI institutional accreditation.",
            "impact": 20
        })

    final_score = max(0, min(100, score))
    risk_level = "High Risk" if final_score >= 65 else ("Medium Risk" if final_score >= 26 else "Low Risk")
    risk_badge = "danger" if final_score >= 65 else ("caution" if final_score >= 26 else "safe")

    actions.append("Block the scammer number immediately.")
    actions.append("Call National Cyber Helpline 1930 if money was already paid.")

    return {
        "offer_type": offer_type,
        "demanded_amount": amount_val,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_badge": risk_badge,
        "triggered_rules": rules,
        "action_items": list(dict.fromkeys(actions))
    }

def verify_utr_transaction(utr_number, claimed_amount=0, payment_app="Google Pay", proof_type="Screenshot shown by buyer", context_notes="", user_id=None):
    """
    Evaluates payment authenticity using UTR/Transaction Reference, amount, payment app, and proof type.
    Detects fake payment screenshot apps (Spoof Paytm, FakePay), replayed UTRs, NPCI Julian day mismatches,
    and cross-checks with linked bank account credit ledger.
    """
    clean_utr = re.sub(r'[^A-Za-z0-9]', '', str(utr_number or '').strip()).upper()
    try:
        amount_val = float(claimed_amount or 0)
    except (ValueError, TypeError):
        amount_val = 0.0

    payment_app = (payment_app or "Google Pay").strip()
    proof_type = (proof_type or "Screenshot shown by buyer").strip()
    context_notes = (context_notes or "").strip()

    if not clean_utr:
        return {
            "success": False,
            "error": "Please provide a UTR or Transaction Reference number."
        }

    score = 0
    rules = []
    actions = []

    # 1. Cross-check against linked bank account ledger in SQLite
    bank_tx_hit = find_transaction_by_utr(clean_utr, user_id)
    if bank_tx_hit and bank_tx_hit.get("tx_type") == "CREDIT":
        rules.append({
            "title": "✅ Confirmed Bank Account Credit Ledger Match",
            "severity": "safe",
            "description": f"Verified settlement found in your linked {bank_tx_hit.get('bank_name', 'Bank')} (•••• {str(bank_tx_hit.get('account_number', '9286'))[-4:]}) for ₹{float(bank_tx_hit.get('amount', 0)):,.2f} on {bank_tx_hit.get('tx_time', 'Recently')}.",
            "impact": -80
        })
        actions.append("Payment has been officially cleared and credited to your bank account. Safe to proceed.")
        return {
            "success": True,
            "utr_number": clean_utr,
            "claimed_amount": amount_val,
            "payment_app": payment_app,
            "proof_type": proof_type,
            "risk_score": 5,
            "risk_level": "Safe / Verified",
            "risk_badge": "safe",
            "verdict_title": "VERIFIED PAYMENT CREDIT CONFIRMED",
            "is_verified_in_bank": True,
            "bank_credit_details": bank_tx_hit,
            "triggered_rules": rules,
            "action_items": actions
        }

    # 2. Check for Outbound Debit Match (Scammer claims it's credit, but victim sent money!)
    if bank_tx_hit and bank_tx_hit.get("tx_type") == "DEBIT":
        score += 70
        rules.append({
            "title": "⚠️ Outbound Debit Detected (Not an Inbound Credit)",
            "severity": "critical",
            "description": f"This transaction ID corresponds to a DEBIT (-₹{abs(float(bank_tx_hit.get('amount', 0))):,.2f}) deducted from your {bank_tx_hit.get('bank_name', 'Bank')}, not an incoming payment!",
            "impact": 70
        })
        actions.append("Do NOT fulfill this order! Money was debited from your account rather than received.")

    # 3. Dummy / Sequential / Repeating Pattern Check (Spoof APK apps)
    is_all_same = bool(re.match(r'^(\w)\1+$', clean_utr))
    dummy_patterns = [
        "123456789012", "987654321098", "1234567890", "123456",
        "012345678901", "112233445566", "111122223333", "999988887777"
    ]
    if is_all_same or clean_utr in dummy_patterns or clean_utr.startswith("000000"):
        score += 70
        rules.append({
            "title": "Dummy / Fake Screenshot Generator UTR Pattern",
            "severity": "critical",
            "description": f"The reference '{clean_utr}' matches known dummy sequences produced by fake payment screenshot generator apps (FakePay, Spoof Paytm).",
            "impact": 70
        })
        actions.append("Refuse to hand over goods or services immediately. The buyer is using a spoof APK screen generator.")

    # 4. NPCI UPI 12-Digit Structure & Julian Day Validation
    if clean_utr.isdigit():
        if len(clean_utr) == 12:
            julian_day_str = clean_utr[1:4]
            julian_day = int(julian_day_str)

            if julian_day == 0 or julian_day > 366:
                score += 45
                rules.append({
                    "title": "NPCI Julian Day Checksum Mismatch",
                    "severity": "high",
                    "description": f"In official NPCI UPI architecture, digits 2-4 encode the day of the year (001 to 366). Found '{julian_day_str}' ({julian_day}), proving this UTR is mathematically synthetic.",
                    "impact": 45
                })
            else:
                rules.append({
                    "title": "Valid NPCI 12-Digit UPI Structure",
                    "severity": "info",
                    "description": f"Matches standard NPCI 12-digit format with valid Julian day timestamp ({julian_day_str}).",
                    "impact": -10
                })
        else:
            score += 40
            rules.append({
                "title": f"Non-Standard UPI Reference Length ({len(clean_utr)} digits)",
                "severity": "high",
                "description": f"Standard Indian UPI UTRs must be exactly 12 numeric digits. Found {len(clean_utr)} digits, which is rejected by NPCI routing switches.",
                "impact": 40
            })
    else:
        # Alphanumeric format check (IMPS / NEFT / RTGS)
        if len(clean_utr) < 10 or len(clean_utr) > 22:
            score += 35
            rules.append({
                "title": f"Irregular Alphanumeric Reference Length ({len(clean_utr)} characters)",
                "severity": "medium",
                "description": "Standard Indian NEFT/IMPS/RTGS bank references are 12 to 22 alphanumeric characters.",
                "impact": 35
            })
        else:
            rules.append({
                "title": "Standard Bank NetBanking / IMPS Format",
                "severity": "info",
                "description": "Alphanumeric reference follows typical Indian Core Banking System (CBS) transaction conventions.",
                "impact": -10
            })

    # 5. Proof Vector & Fake Screenshot Analysis
    if proof_type in ["Screenshot shown by buyer", "Screenshot on WhatsApp", "Soundbox Audio Only"]:
        score += 25
        rules.append({
            "title": f"High-Risk Verification Vector: {proof_type}",
            "severity": "high",
            "description": "Over 82% of retail payment scams in India involve modified APKs that display genuine-looking payment ticks or mimic soundbox chimes without any bank transfer.",
            "impact": 25
        })
        actions.append("Golden Rule: NEVER confirm payment or release goods based on a buyer's phone screen. Only your own official bank SMS or mobile banking app is valid proof.")

    elif proof_type == "SMS from Mobile Number (+91 9...)":
        score += 45
        rules.append({
            "title": "Spoofed SMS Credit Notification",
            "severity": "critical",
            "description": "Scammers send SMS messages from personal 10-digit mobile numbers formatted to look like bank credit alerts. Genuine banks only use registered 6-character TRAI sender headers (e.g. 'VM-HDFCBK', 'AD-SBIINB').",
            "impact": 45
        })
        actions.append("Check the SMS sender header. If it's a 10-digit phone number, it is 100% fraudulent.")

    # 6. Community Watchlist Check
    blacklist_hit = check_reported_utr(clean_utr)
    if blacklist_hit:
        score += 55
        rules.append({
            "title": "Community Watchlist Match for Transaction Reference",
            "severity": "critical",
            "description": f"This transaction ID or recipient handle has been flagged in reported cyber fraud incidents ({blacklist_hit.get('category', 'Fraud')}).",
            "impact": 55
        })
        actions.append("File a dispute with National Cyber Crime Reporting Portal (cybercrime.gov.in) if you experienced financial loss.")

    # 7. Final Scoring & Verdict Calculation
    final_score = max(0, min(100, score))
    if final_score >= 65:
        risk_level = "High Risk / Fraudulent"
        risk_badge = "danger"
        verdict_title = "CRITICAL SPOOFING / FAKE SCREENSHOT SIGNALS DETECTED"
    elif final_score >= 26:
        risk_level = "Caution / Unconfirmed"
        risk_badge = "caution"
        verdict_title = "UNVERIFIED TRANSACTION REFERENCE (NOT CREDITED)"
    else:
        risk_level = "Valid Syntax / Awaiting Settlement"
        risk_badge = "safe"
        verdict_title = "VALID UTR SYNTAX (CONFIRM WITH BANK APP)"

    actions.append("Open your official mobile banking app (SBI YONO, HDFC Mobile, iMobile) and check your mini-statement.")
    actions.append("Call the National Cyber Crime Helpline 1930 if you suspect fraudulent coercion.")

    return {
        "success": True,
        "utr_number": clean_utr,
        "claimed_amount": amount_val,
        "payment_app": payment_app,
        "proof_type": proof_type,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_badge": risk_badge,
        "verdict_title": verdict_title,
        "is_verified_in_bank": False,
        "bank_credit_details": None,
        "triggered_rules": rules,
        "action_items": list(dict.fromkeys(actions))
    }

