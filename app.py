"""
Flask Application for Digital Payment & UPI Fraud Awareness and Detection System (SafeRIZZ)
"""

import json
import re
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from database import (
    init_db, get_watchlist, add_report, log_analysis, get_stats, check_reported_handle,
    clear_all_reports, delete_report, reset_default_reports,
    create_user, verify_user_credentials, get_user_by_id, get_user_by_username,
    get_user_accounts, get_account_by_id, add_bank_account, toggle_freeze_account,
    update_account_limit, set_primary_account, delete_bank_account,
    get_user_transactions, get_user_portfolio_summary
)
from risk_engine import analyze_upi_transaction, analyze_banking_incident, analyze_card_loan_incident, verify_utr_transaction

app = Flask(__name__)
app.secret_key = "saferizz-defense-secret-key-2026-fintech"

# Ensure database is initialized on startup
init_db()

@app.before_request
def ensure_default_session():
    # If no session, automatically log in Emma Watson (default demo user)
    # so users exploring the app immediately see a live, fully populated banking dashboard!
    if "user_id" not in session and not (request.path.startswith("/api/auth/logout") or request.path == "/login"):
        session["user_id"] = 1
        session["username"] = "emma"

@app.context_processor
def inject_user_context():
    user_id = session.get("user_id")
    user = None
    if user_id:
        user = get_user_by_id(user_id)
        if user:
            user["portfolio"] = get_user_portfolio_summary(user_id)
    return {"current_user": user}

# Interactive "Spot the Scam" Scenarios Dataset
QUIZ_SCENARIOS = [
    {
        "id": 1,
        "title": "The OLX 'Army Officer' Sofa Buyer",
        "category": "QR Code 'Scan to Receive' Scam",
        "sender": "Subedar Rajesh Sharma (Indian Army) via WhatsApp",
        "sender_badge": "Unknown WhatsApp Number",
        "avatar_icon": "shield-alert",
        "message_text": "Sir, I have finalized your sofa on OLX. I am currently posted in Pune cantonment so my army truck will pick it up. I am sending an advance token of ₹15,000. Please scan this attached QR code in Google Pay / PhonePe and enter your 6-digit UPI PIN to claim the money into your account.",
        "attachment_mock": {
            "type": "qr_code",
            "label": "PhonePe Merchant Receive ₹15,000",
            "footer": "Scan & enter UPI PIN to receive money"
        },
        "is_scam": True,
        "urgency_level": "High",
        "explanation": "THIS IS A CLASSIC SCAM! The Golden Rule of UPI: You NEVER enter your UPI PIN or scan a QR code to receive money. Entering your PIN will instantly DEBIT (deduct) ₹15,000 from your bank account! Scammers frequently impersonate Indian Army or CISF personnel to build false trust."
    },
    {
        "id": 2,
        "title": "Food Delivery App Order Confirmation",
        "category": "Legitimate In-App Transaction",
        "sender": "Zomato Official Verified App",
        "sender_badge": "Verified Merchant Push Notification",
        "avatar_icon": "check-circle",
        "message_text": "Order #ZM-84912 from 'Biryani Blues' has been confirmed! Total amount of ₹480 paid securely via UPI (Merchant VPA: zomato@hdfcbank). Delivery partner Rohit is picking up your order.",
        "attachment_mock": {
            "type": "order_receipt",
            "label": "Paid ₹480 via UPI",
            "footer": "Authorized via UPI PIN on your banking app"
        },
        "is_scam": False,
        "urgency_level": "None",
        "explanation": "THIS IS SAFE! This is a legitimate in-app order confirmation from a verified merchant. Genuine corporate handles like 'zomato@hdfcbank' are verified corporate VPAs. Notice no third-party links, no remote software requests, and the payment was initiated by you directly."
    },
    {
        "id": 3,
        "title": "Urgent Electricity Disconnection SMS",
        "category": "Electricity Bill Smishing Fraud",
        "sender": "SMS from 'VM-POWERC'",
        "sender_badge": "Random Mobile Header",
        "avatar_icon": "zap-off",
        "message_text": "Dear consumer, your electricity power supply will be DISCONNECTED tonight at 9:30 PM because your previous month bill update is pending. To avoid blackout, contact our State Electricity Nodal Officer at 9832144510 or pay ₹11 update fee to UPI ID: electricity.bill.desk@okaxis immediately.",
        "attachment_mock": {
            "type": "sms_card",
            "label": "POWER DISCONNECTION NOTICE - 9:30 PM",
            "footer": "Pay Rs 11 immediately or face power cut"
        },
        "is_scam": True,
        "urgency_level": "Critical",
        "explanation": "THIS IS A DANGEROUS SCAM! State Electricity Boards (BESCOM, BSES, MSEDCL, UPPCL, etc.) NEVER send disconnection SMS from personal 10-digit mobile numbers or demand UPI transfers to personal '@okaxis' or Gmail IDs. Statutory power disconnections require formal postal notices with 15 days warning."
    },
    {
        "id": 4,
        "title": "Bank Tech Support & Remote Screen App",
        "category": "Customer Care / Remote Screen Sharing",
        "sender": "Incoming Call & WhatsApp from 'SBI Support Team'",
        "sender_badge": "Unverified Business Profile",
        "avatar_icon": "phone-call",
        "message_text": "Sir, your recent failed transaction of ₹4,200 is held on the NPCI clearing server. To release the refund directly into your bank account, please install 'AnyDesk' / 'RustDesk' from Google Play Store and share the 9-digit connection code with our verification officer.",
        "attachment_mock": {
            "type": "app_link",
            "label": "AnyDesk Remote Control - APK Install",
            "footer": "Share 9-digit code for instant UPI refund"
        },
        "is_scam": True,
        "urgency_level": "Critical",
        "explanation": "CRITICAL THREAT! No bank, UPI app, or RBI official will EVER ask you to install AnyDesk, TeamViewer, RustDesk, or QuickSupport. Once installed, scammers view your phone screen in real time, watch you enter your OTP and UPI PIN, and wipe out your entire bank balance!"
    },
    {
        "id": 5,
        "title": "Weekend Dinner Bill Split with Roommate",
        "category": "Standard P2P Transfer",
        "sender": "Priya Sharma (Saved Contact in Phonebook)",
        "sender_badge": "Known Contact via WhatsApp",
        "avatar_icon": "user-check",
        "message_text": "Hey Ullas! Here is my share of yesterday's barbecue dinner (₹650). I've sent it directly to your UPI ID priya.sharma@okhdfcbank. Please check your bank SMS and let me know!",
        "attachment_mock": {
            "type": "p2p_transfer",
            "label": "Transferred ₹650 to your account",
            "footer": "Standard P2P credit into your linked bank"
        },
        "is_scam": False,
        "urgency_level": "None",
        "explanation": "THIS IS SAFE! This is a genuine peer-to-peer (P2P) transaction between friends. The sender uses a standard personal bank VPA (@okhdfcbank), did not send a Collect Request, requested no PIN, and asked for no remote app installations."
    }
]

@app.route("/")
@app.route("/upi")
def index():
    user_id = session.get("user_id", 1)
    accounts = get_user_accounts(user_id)
    transactions = get_user_transactions(user_id, limit=5)
    portfolio = get_user_portfolio_summary(user_id)
    return render_template(
        "index.html",
        active_page="upi",
        accounts=accounts,
        transactions=transactions,
        portfolio=portfolio
    )

@app.route("/favicon.ico")
def favicon():
    return ('', 204)

@app.route("/accounts")
def page_accounts():
    user_id = session.get("user_id", 1)
    user = get_user_by_id(user_id)
    accounts = get_user_accounts(user_id)
    portfolio = get_user_portfolio_summary(user_id)
    transactions = get_user_transactions(user_id, limit=15)
    return render_template(
        "accounts.html",
        active_page="accounts",
        user=user,
        accounts=accounts,
        portfolio=portfolio,
        transactions=transactions
    )

@app.route("/login")
def page_login():
    return render_template("login.html", active_page="login")

@app.route("/banking")
def page_banking():
    return render_template("banking.html", active_page="banking")

@app.route("/cards")
def page_cards():
    return render_template("cards.html", active_page="cards")

@app.route("/simulator")
def page_simulator():
    return render_template("simulator.html", active_page="simulator")

@app.route("/watchlist")
def page_watchlist():
    return render_template("watchlist.html", active_page="watchlist")

# ==============================================================================
# AUTHENTICATION API
# ==============================================================================

@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    """Register a new citizen account."""
    try:
        data = request.get_json() or {}
        username = data.get("username", "").strip()
        email = data.get("email", "").strip()
        full_name = data.get("full_name", "").strip()
        password = data.get("password", "")
        phone_number = data.get("phone_number", "").strip()

        if not username or len(username) < 3:
            return jsonify({"success": False, "error": "Username must be at least 3 characters."}), 400
        if not email or "@" not in email:
            return jsonify({"success": False, "error": "A valid email address is required."}), 400
        if not full_name:
            return jsonify({"success": False, "error": "Full name is required."}), 400
        if not password or len(password) < 6:
            return jsonify({"success": False, "error": "Password must be at least 6 characters."}), 400

        user = create_user(
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            phone_number=phone_number
        )
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify({"success": True, "user": user, "message": f"Welcome to SafeRIZZ, {user['full_name']}!"})
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Registration failed: {str(e)}"}), 500

@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """Authenticate citizen credentials."""
    try:
        data = request.get_json() or {}
        username_or_email = data.get("username", "").strip()
        password = data.get("password", "")

        if not username_or_email or not password:
            return jsonify({"success": False, "error": "Username/Email and password are required."}), 400

        user = verify_user_credentials(username_or_email, password)
        if not user:
            return jsonify({"success": False, "error": "Invalid username or password. Please try again."}), 401

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify({"success": True, "user": user, "message": f"Welcome back, {user['full_name']}!"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/auth/demo-login", methods=["POST"])
def api_auth_demo_login():
    """Instant 1-click login as Emma Watson for testing."""
    try:
        user = get_user_by_username("emma")
        if not user:
            init_db()
            user = get_user_by_username("emma")
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify({"success": True, "user": user, "message": "Logged in as Emma Watson (Verified Citizen)!"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    """Clear session on logout."""
    session.clear()
    return jsonify({"success": True, "message": "Signed out successfully."})

@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    """Get active session profile."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "user": None})
    user = get_user_by_id(user_id)
    if user:
        user["portfolio"] = get_user_portfolio_summary(user_id)
    return jsonify({"success": True, "user": user})

# ==============================================================================
# BANK ACCOUNTS & FINTECH MANAGEMENT API
# ==============================================================================

@app.route("/api/accounts", methods=["GET"])
def api_get_accounts():
    """Fetch user's linked bank accounts."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    accounts = get_user_accounts(user_id)
    portfolio = get_user_portfolio_summary(user_id)
    return jsonify({"success": True, "accounts": accounts, "portfolio": portfolio})

@app.route("/api/accounts", methods=["POST"])
def api_add_account():
    """Link a new bank account with safety & IFSC validation."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401

    try:
        data = request.get_json() or {}
        bank_name = data.get("bank_name", "").strip()
        account_number = data.get("account_number", "").replace(" ", "").replace("-", "")
        confirm_account_number = data.get("confirm_account_number", "").replace(" ", "").replace("-", "")
        ifsc_code = data.get("ifsc_code", "").upper().strip()
        account_type = data.get("account_type", "Savings").strip()
        upi_id = data.get("upi_id", "").strip().lower()
        balance = float(data.get("balance", 50000.0) or 50000.0)
        daily_limit = float(data.get("daily_limit", 25000.0) or 25000.0)
        is_primary = 1 if data.get("is_primary") else 0

        # Validations
        if not bank_name:
            return jsonify({"success": False, "error": "Please select a bank name."}), 400
        if not account_number or len(account_number) < 9 or len(account_number) > 18 or not account_number.isdigit():
            return jsonify({"success": False, "error": "Account number must be between 9 and 18 digits."}), 400
        if account_number != confirm_account_number:
            return jsonify({"success": False, "error": "Account numbers do not match."}), 400
        
        # IFSC Format check: 4 letters + '0' + 6 letters/digits (e.g. SBIN0001234)
        if not re.match(r"^[A-Z]{4}0[A-Z0-9]{6}$", ifsc_code):
            return jsonify({"success": False, "error": "Invalid IFSC code format (e.g. SBIN0001234, HDFC0000240)."}), 400

        # UPI ID format check
        if upi_id and not re.match(r"^[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}$", upi_id):
            return jsonify({"success": False, "error": "Invalid UPI ID format (e.g. yourname@okhdfcbank)."}), 400

        # Check if the UPI handle matches known blacklisted scam handles
        if upi_id:
            blacklist_hit = check_reported_handle(upi_id)
            if blacklist_hit:
                return jsonify({
                    "success": False,
                    "error": f"SECURITY ALERT: The UPI ID '{upi_id}' has been flagged in our national fraud database ({blacklist_hit['report_count']} reports under {blacklist_hit['category']}). Cannot link a compromised handle."
                }), 400

        account = add_bank_account(
            user_id=user_id,
            bank_name=bank_name,
            account_number=account_number,
            ifsc_code=ifsc_code,
            account_type=account_type,
            upi_id=upi_id,
            balance=balance,
            daily_limit=daily_limit,
            is_primary=is_primary
        )

        return jsonify({
            "success": True,
            "account": account,
            "message": f"Successfully linked {bank_name} account ({account['account_number'][-4:]})!"
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/accounts/<int:account_id>/freeze", methods=["POST"])
def api_freeze_account(account_id):
    """Emergency freeze / unfreeze toggle."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    
    new_state = toggle_freeze_account(account_id, user_id)
    if new_state is None:
        return jsonify({"success": False, "error": "Account not found."}), 404

    msg = "Emergency Debit Freeze ACTIVE. All outbound UPI & card debits are locked." if new_state else "Account unlocked. Normal transactions resumed."
    return jsonify({"success": True, "is_frozen": new_state, "message": msg})

@app.route("/api/accounts/<int:account_id>/limit", methods=["POST"])
def api_update_account_limit(account_id):
    """Update daily safety limit."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    
    data = request.get_json() or {}
    new_limit = data.get("limit")
    if new_limit is None or float(new_limit) < 500:
        return jsonify({"success": False, "error": "Minimum safety limit is ₹500."}), 400
    
    updated = update_account_limit(account_id, user_id, new_limit)
    if not updated:
        return jsonify({"success": False, "error": "Account not found."}), 404
    return jsonify({"success": True, "message": f"Daily UPI spending limit updated to ₹{float(new_limit):,.2f}."})

@app.route("/api/accounts/<int:account_id>/primary", methods=["POST"])
def api_set_primary_account(account_id):
    """Set primary settlement account."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    
    updated = set_primary_account(account_id, user_id)
    if not updated:
        return jsonify({"success": False, "error": "Account not found."}), 404
    return jsonify({"success": True, "message": "Primary settlement account updated."})

@app.route("/api/accounts/<int:account_id>", methods=["DELETE"])
def api_delete_account(account_id):
    """Unlink bank account."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    
    deleted = delete_bank_account(account_id, user_id)
    if not deleted:
        return jsonify({"success": False, "error": "Account not found."}), 404
    return jsonify({"success": True, "message": "Bank account unlinked successfully."})

@app.route("/api/accounts/transactions", methods=["GET"])
def api_get_transactions():
    """Fetch user's banking activity."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    
    txs = get_user_transactions(user_id, limit=20)
    return jsonify({"success": True, "transactions": txs})

@app.route("/api/analyze-banking", methods=["POST"])
def api_analyze_banking():
    """Analyzes a suspicious netbanking or account communication."""
    try:
        data = request.get_json() or {}
        bank_name = data.get("bank_name", "General Bank")
        incident_type = data.get("incident_type", "Phishing SMS")
        sender_header = data.get("sender_header", "")
        url_link = data.get("url_link", "")
        context_notes = data.get("context_notes", "")

        result = analyze_banking_incident(
            bank_name=bank_name,
            incident_type=incident_type,
            sender_header=sender_header,
            url_link=url_link,
            context_notes=context_notes
        )
        return jsonify({"success": True, "analysis": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/analyze-cards", methods=["POST"])
def api_analyze_cards():
    """Analyzes credit card points, predatory loans, or task fraud."""
    try:
        data = request.get_json() or {}
        offer_type = data.get("offer_type", "Credit Card Points")
        demanded_amount = data.get("demanded_amount", 0)
        contact_channel = data.get("contact_channel", "SMS")
        urgency_level = data.get("urgency_level", "High")
        context_notes = data.get("context_notes", "")

        result = analyze_card_loan_incident(
            offer_type=offer_type,
            demanded_amount=demanded_amount,
            contact_channel=contact_channel,
            urgency_level=urgency_level,
            context_notes=context_notes
        )
        return jsonify({"success": True, "analysis": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/verify-utr", methods=["POST"])
def api_verify_utr():
    """Verify payment authenticity using UTR or transaction ID."""
    try:
        data = request.get_json() or {}
        utr_number = data.get("utr_number", "").strip()
        claimed_amount = data.get("claimed_amount", 0)
        payment_app = data.get("payment_app", "Google Pay")
        proof_type = data.get("proof_type", "Screenshot shown by buyer")
        context_notes = data.get("context_notes", "")
        user_id = session.get("user_id")

        if not utr_number:
            return jsonify({"success": False, "error": "UTR or Transaction ID is required."}), 400

        result = verify_utr_transaction(
            utr_number=utr_number,
            claimed_amount=claimed_amount,
            payment_app=payment_app,
            proof_type=proof_type,
            context_notes=context_notes,
            user_id=user_id
        )

        return jsonify({"success": True, "verification": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Returns dashboard live statistics."""
    try:
        stats = get_stats()
        return jsonify({"success": True, "stats": stats})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyzes a suspicious transaction and logs the assessment."""
    try:
        data = request.get_json() or {}
        upi_id = data.get("upi_id", "").strip()
        amount = data.get("amount", 0)
        tx_type = data.get("tx_type", "P2P Transfer")
        time_of_day = data.get("time_of_day", "Afternoon")
        source_channel = data.get("source_channel", "Verified App")
        context_notes = data.get("context_notes", "")

        if not upi_id:
            return jsonify({"success": False, "error": "UPI ID is required for risk analysis."}), 400

        result = analyze_upi_transaction(
            upi_id=upi_id,
            amount=amount,
            tx_type=tx_type,
            time_of_day=time_of_day,
            source_channel=source_channel,
            context_notes=context_notes
        )

        # Log analysis to SQLite
        try:
            log_analysis(
                upi_id=result["upi_id"],
                amount=result["amount"],
                tx_type=result["tx_type"],
                source_channel=result["source_channel"],
                time_of_day=result["time_of_day"],
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                triggered_rules_json=json.dumps([r["title"] for r in result["triggered_rules"]])
            )
        except Exception as log_err:
            app.logger.warning(f"Failed to log analysis: {log_err}")

        return jsonify({"success": True, "analysis": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/quick-check", methods=["GET"])
def api_quick_check():
    """Fast lookup for the hero search bar."""
    query = request.args.get("vpa", "").strip()
    if not query:
        return jsonify({"success": False, "error": "Query is required"}), 400

    # Clean query (handles full payment links or raw VPAs)
    vpa = query
    if "pa=" in query:
        # Extract UPI VPA from upi://pay?pa=merchant@okaxis
        import urllib.parse
        parsed = urllib.parse.parse_qs(urllib.parse.urlparse(query).query)
        vpa = parsed.get("pa", [query])[0]

    # Run quick analysis
    result = analyze_upi_transaction(
        upi_id=vpa,
        amount=2000,
        tx_type="P2P Transfer",
        time_of_day="Afternoon",
        source_channel="Verified App"
    )

    return jsonify({
        "success": True,
        "vpa": vpa,
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "risk_badge": result["risk_badge"],
        "is_blacklisted": bool(result.get("community_hit")),
        "community_hit": result.get("community_hit"),
        "top_rule": result["triggered_rules"][0] if result["triggered_rules"] else None
    })

@app.route("/api/watchlist", methods=["GET"])
def api_watchlist():
    """Returns reported fraudulent handles list."""
    try:
        q = request.args.get("q", "")
        category = request.args.get("category", "")
        limit = int(request.args.get("limit", 50))
        records = get_watchlist(query=q, category=category, limit=limit)
        return jsonify({"success": True, "count": len(records), "data": records})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/report", methods=["POST"])
def api_report():
    """Allows users to report a suspicious UPI ID."""
    try:
        data = request.get_json() or {}
        upi_id = data.get("upi_id", "").strip()
        phone_number = data.get("phone_number", "").strip()
        category = data.get("category", "Other")
        source_channel = data.get("source_channel", "Unknown Call")
        amount = data.get("amount", 0)
        description = data.get("description", "").strip()

        if not upi_id:
            return jsonify({"success": False, "error": "UPI ID or VPA handle is required."}), 400

        report_id = add_report(
            upi_id=upi_id,
            phone_number=phone_number,
            category=category,
            source_channel=source_channel,
            amount=amount,
            description=description
        )

        return jsonify({
            "success": True,
            "message": "Report logged successfully. The community watchlist has been updated.",
            "report_id": report_id
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/clear-watchlist", methods=["POST"])
def api_clear_watchlist():
    """Clears all reported handles from the database."""
    try:
        deleted_count = clear_all_reports()
        return jsonify({
            "success": True,
            "message": f"Successfully cleared all {deleted_count} reported fraud handles.",
            "deleted_count": deleted_count
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/reset-watchlist", methods=["POST"])
def api_reset_watchlist():
    """Resets the watchlist back to default seed entries."""
    try:
        reset_default_reports()
        return jsonify({
            "success": True,
            "message": "Watchlist reset to default seed records."
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/report/<int:report_id>", methods=["DELETE"])
def api_delete_report(report_id):
    """Deletes an individual reported handle."""
    try:
        deleted = delete_report(report_id)
        if deleted:
            return jsonify({"success": True, "message": "Report deleted successfully."})
        return jsonify({"success": False, "error": "Report not found."}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/scenarios", methods=["GET"])
def api_scenarios():
    """Returns the interactive spot-the-scam quiz scenarios."""
    return jsonify({"success": True, "scenarios": QUIZ_SCENARIOS})

if __name__ == "__main__":
    print("Starting SafeRIZZ Flask Server on port 5000...")
    app.run(host="127.0.0.1", port=5000, debug=True)
