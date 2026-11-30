"""
Database access and initialization for UPI Fraud Awareness & Detection System.
Uses SQLite for persistent storage of reported handles, analysis logs, and scam statistics.
"""

import sqlite3
import os
import re
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

DB_DIR = os.path.join(os.path.dirname(__file__), "data")
DB_PATH = os.path.join(DB_DIR, "upi_fraud.db")

def get_db_connection():
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(DB_DIR, exist_ok=True)
    conn = get_db_connection()
    cursor = conn.cursor()

    # Reported Handles Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reported_handles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            upi_id TEXT NOT NULL UNIQUE,
            phone_number TEXT,
            category TEXT NOT NULL,
            source_channel TEXT NOT NULL,
            amount_reported REAL DEFAULT 0,
            description TEXT,
            report_count INTEGER DEFAULT 1,
            severity TEXT DEFAULT 'HIGH',
            verified INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_reported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Analysis Audit Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            upi_id TEXT NOT NULL,
            amount REAL,
            tx_type TEXT,
            source_channel TEXT,
            time_of_day TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            triggered_rules TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Users Authentication Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            phone_number TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # User Linked Bank Accounts Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bank_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            bank_name TEXT NOT NULL,
            account_number TEXT NOT NULL,
            ifsc_code TEXT NOT NULL,
            account_type TEXT DEFAULT 'Savings',
            upi_id TEXT NOT NULL,
            balance REAL DEFAULT 50000.00,
            daily_limit REAL DEFAULT 25000.00,
            is_frozen INTEGER DEFAULT 0,
            is_primary INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    # User Transactions Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            account_id INTEGER,
            title TEXT NOT NULL,
            category TEXT DEFAULT 'General',
            amount REAL NOT NULL,
            tx_type TEXT NOT NULL,
            status TEXT DEFAULT 'Completed',
            recipient_vpa TEXT,
            tx_time TEXT,
            utr_number TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    # Ensure utr_number column exists if table was already created
    try:
        cursor.execute("ALTER TABLE user_transactions ADD COLUMN utr_number TEXT")
    except Exception:
        pass

    # Check if users table has data; if not, seed default user Emma Watson
    cursor.execute("SELECT COUNT(*) FROM users")
    user_count = cursor.fetchone()[0]

    if user_count == 0:
        demo_pwd_hash = generate_password_hash("password123")
        cursor.execute("""
            INSERT INTO users (username, email, full_name, password_hash, phone_number)
            VALUES (?, ?, ?, ?, ?)
        """, ("emma", "emma@saferizz.in", "Emma Watson", demo_pwd_hash, "+91 98765 43210"))
        emma_id = cursor.lastrowid

        # Seed Emma's 3 Verified Bank Accounts
        demo_accounts = [
            (emma_id, "HDFC Bank", "4358444509689286", "HDFC0000240", "Savings", "emma@okhdfcbank", 142850.50, 50000.00, 0, 1),
            (emma_id, "State Bank of India", "100482932841", "SBIN0001234", "Salary", "emma@oksbi", 65200.00, 25000.00, 0, 0),
            (emma_id, "ICICI Bank", "629401526318", "ICIC0000002", "Savings", "emma@icici", 18400.00, 20000.00, 0, 0)
        ]
        cursor.executemany("""
            INSERT INTO bank_accounts (
                user_id, bank_name, account_number, ifsc_code, account_type,
                upi_id, balance, daily_limit, is_frozen, is_primary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, demo_accounts)

        # Seed sample banking transactions
        cursor.execute("SELECT id FROM bank_accounts WHERE user_id = ? ORDER BY id ASC", (emma_id,))
        acc_ids = [r[0] for r in cursor.fetchall()]
        hdfc_id = acc_ids[0] if len(acc_ids) > 0 else None
        sbi_id = acc_ids[1] if len(acc_ids) > 1 else hdfc_id
        icici_id = acc_ids[2] if len(acc_ids) > 2 else hdfc_id

        demo_txs = [
            (emma_id, sbi_id, "Adobe Creative Cloud", "Software & Tools", -59.99, "DEBIT", "In progress", "adobe.billing@citibank", "Today, 09:42"),
            (emma_id, hdfc_id, "Stripe Payout", "Salary & Income", 187.50, "CREDIT", "Completed", "stripe.payout@hsbc", "Today, 08:15"),
            (emma_id, icici_id, "Swiggy Orders", "Food & Dining", -420.00, "DEBIT", "Completed", "swiggy@icici", "Yesterday, 20:30"),
            (emma_id, sbi_id, "Monthly Salary Credit", "Salary & Income", 85000.00, "CREDIT", "Completed", "techcorp.payroll@hdfc", "28 Nov 2026, 10:00"),
            (emma_id, hdfc_id, "Electricity BESCOM Bill", "Utilities", -1450.00, "DEBIT", "Completed", "bescom.bills@sbi", "26 Nov 2026, 14:15")
        ]
        cursor.executemany("""
            INSERT INTO user_transactions (
                user_id, account_id, title, category, amount, tx_type, status, recipient_vpa, tx_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, demo_txs)
        conn.commit()

    # Backfill / ensure valid UTR numbers exist on demo transactions for verification
    cursor.execute("UPDATE user_transactions SET utr_number = '432918294812' WHERE title LIKE '%Adobe%' AND (utr_number IS NULL OR utr_number = '')")
    cursor.execute("UPDATE user_transactions SET utr_number = 'HDFC432918294812' WHERE title LIKE '%Stripe%' AND (utr_number IS NULL OR utr_number = '')")
    cursor.execute("UPDATE user_transactions SET utr_number = '432918294819' WHERE title LIKE '%Swiggy%' AND (utr_number IS NULL OR utr_number = '')")
    cursor.execute("UPDATE user_transactions SET utr_number = 'SBIN000293847291' WHERE title LIKE '%Salary%' AND (utr_number IS NULL OR utr_number = '')")
    cursor.execute("UPDATE user_transactions SET utr_number = '432918294899' WHERE title LIKE '%BESCOM%' AND (utr_number IS NULL OR utr_number = '')")
    conn.commit()

    # Check if reported_handles has data; if not, seed realistic Indian UPI fraud data
    cursor.execute("SELECT COUNT(*) FROM reported_handles")
    count = cursor.fetchone()[0]

    if count == 0:
        seed_data = [
            (
                "electricity.bill.desk@okaxis",
                "+91 98321 44510",
                "Electricity Bill Phishing",
                "SMS",
                14999.0,
                "Sent SMS: 'Your power will be disconnected at 9:30 PM due to unpaid bill. Pay immediately using link'. Sent collect request.",
                28,
                "CRITICAL",
                1
            ),
            (
                "refund.paytm.support98@ybl",
                "+91 87654 11209",
                "Fake Customer Care / Screen-Sharing",
                "Unknown Call",
                32500.0,
                "Caller claimed to be Paytm Customer Care agent resolving a pending recharge. Asked victim to install AnyDesk and enter UPI PIN.",
                42,
                "CRITICAL",
                1
            ),
            (
                "olx.army.buyer.advance@okhdfcbank",
                "+91 76543 90812",
                "QR Code 'Scan to Receive' Scam",
                "WhatsApp",
                25000.0,
                "Pretended to be Army Subedar buying sofa on OLX. Sent QR code stating 'Scan to verify and receive Rs 25,000 advance into your bank account'.",
                35,
                "HIGH",
                1
            ),
            (
                "kbc.lottery.headquarters@paytm",
                "+91 91234 56780",
                "Phishing / Lottery Reward Links",
                "WhatsApp",
                49999.0,
                "WhatsApp audio message claiming user won Rs 25 Lakhs KBC lottery. Required Rs 49,999 tax processing fee through UPI.",
                19,
                "HIGH",
                1
            ),
            (
                "telegram.task.rewards@apl",
                "+91 89012 34567",
                "Part-Time Job / Telegram Task Scam",
                "Telegram",
                75000.0,
                "Offered Rs 3000/day for liking Google Maps reviews. Paid Rs 150 first, then trapped victim into depositing Rs 75,000 into crypto-linked UPI.",
                51,
                "CRITICAL",
                1
            ),
            (
                "quicksupport.helpdesk@ibl",
                "+91 78901 23456",
                "Fake Customer Care / Screen-Sharing",
                "SMS",
                18500.0,
                "Posed as Axis Bank KYC team. Sent link to download RustDesk/QuickSupport APK saying KYC renewal is pending.",
                31,
                "CRITICAL",
                1
            ),
            (
                "fastag.kyc.renewal99@axisbank",
                "+91 93456 78120",
                "Phishing / Lottery Reward Links",
                "SMS",
                5000.0,
                "SMS claimed NHAI FASTag is deactivated due to missing Aadhaar KYC. Link led to fake NPCI portal with collect request.",
                22,
                "HIGH",
                1
            ),
            (
                "customs.gift.clearance@icici",
                "+91 81234 98765",
                "Impersonation Scam",
                "Instagram",
                85000.0,
                "Fake foreign friend sent expensive electronics gift package. Demanded customs clearance duty via UPI ID.",
                14,
                "HIGH",
                1
            ),
            (
                "jio5g.upgrade.sim@oksbi",
                "+91 70123 45678",
                "Fake Customer Care / Screen-Sharing",
                "Unknown Call",
                12000.0,
                "Promised free 5G unlimited data upgrade. Asked user to forward an SMS with PORT/SIM details and send test UPI verification of Rs 10.",
                17,
                "MEDIUM",
                1
            ),
            (
                "reward.points.sbi.cashback@ybl",
                "+91 94567 89012",
                "Phishing / Lottery Reward Links",
                "SMS",
                9800.0,
                "Fake SBI credit card points expiry notice. Link took user to fake NetBanking page initiating Rs 9,800 collect request.",
                26,
                "HIGH",
                1
            ),
            (
                "matrimony.relief.aid@okicici",
                "+91 99887 76655",
                "Impersonation Scam",
                "WhatsApp",
                45000.0,
                "Posed as NRI groom stranded at Mumbai International Airport with excess foreign currency, needing urgent clearing fee.",
                9,
                "MEDIUM",
                1
            ),
            (
                "instant.rupee.loan.fee@paytm",
                "+91 88776 65544",
                "Fake Refund Scam",
                "Unknown Call",
                6500.0,
                "Pre-approved instant personal loan of Rs 2,00,000 without CIBIL check. Required Rs 6,500 file charges upfront via UPI.",
                38,
                "CRITICAL",
                1
            )
        ]

        cursor.executemany("""
            INSERT INTO reported_handles (
                upi_id, phone_number, category, source_channel, amount_reported,
                description, report_count, severity, verified
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_data)

        # Seed sample analysis log entries
        sample_logs = [
            ("electricity.bill.desk@okaxis", 14999.0, "Collect Request", "SMS", "Late Night", 96, "High Risk", '["Collect Request for unverified entity", "SMS source with high urgency", "Late Night timing", "Reported 28 times in community watchlist"]'),
            ("swiggy@icici", 450.0, "Merchant Pay", "Verified App", "Evening", 5, "Low Risk", '["Verified Merchant VPA", "Recognized domain", "Standard transaction amount"]'),
            ("refund.paytm.support98@ybl", 32500.0, "Collect Request", "Unknown Call", "Afternoon", 98, "High Risk", '["Spoofed customer care keyword in VPA", "P2P collect request disguised as refund", "Phone call source", "Blacklisted in community watchlist"]'),
            ("rohit.kumar@okaxis", 1200.0, "P2P Transfer", "WhatsApp", "Morning", 15, "Low Risk", '["Standard P2P handle", "Normal amount", "No blacklisted keywords"]')
        ]

        cursor.executemany("""
            INSERT INTO analysis_logs (
                upi_id, amount, tx_type, source_channel, time_of_day,
                risk_score, risk_level, triggered_rules
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, sample_logs)

        conn.commit()

    conn.close()

def get_watchlist(query=None, category=None, limit=50):
    conn = get_db_connection()
    cursor = conn.cursor()

    sql = "SELECT * FROM reported_handles WHERE 1=1"
    params = []

    if query:
        sql += " AND (upi_id LIKE ? OR phone_number LIKE ? OR description LIKE ?)"
        wildcard = f"%{query.strip()}%"
        params.extend([wildcard, wildcard, wildcard])

    if category and category != "All":
        sql += " AND category = ?"
        params.append(category)

    sql += " ORDER BY report_count DESC, last_reported_at DESC LIMIT ?"
    params.append(limit)

    cursor.execute(sql, params)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def check_reported_handle(upi_id):
    """Check if a specific UPI ID exists in the blacklist/watchlist database."""
    if not upi_id:
        return None
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM reported_handles WHERE LOWER(upi_id) = LOWER(?)",
        (upi_id.strip(),)
    )
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def add_report(upi_id, phone_number, category, source_channel, amount, description):
    """Add a new fraudulent UPI ID report or increment count if already exists."""
    conn = get_db_connection()
    cursor = conn.cursor()
    upi_id_clean = upi_id.strip().lower()

    cursor.execute("SELECT id, report_count FROM reported_handles WHERE LOWER(upi_id) = ?", (upi_id_clean,))
    existing = cursor.fetchone()

    if existing:
        new_count = existing["report_count"] + 1
        severity = "CRITICAL" if new_count >= 10 else ("HIGH" if new_count >= 3 else "MEDIUM")
        cursor.execute("""
            UPDATE reported_handles
            SET report_count = ?,
                last_reported_at = CURRENT_TIMESTAMP,
                severity = ?,
                amount_reported = amount_reported + ?
            WHERE id = ?
        """, (new_count, severity, float(amount or 0), existing["id"]))
        report_id = existing["id"]
    else:
        severity = "HIGH" if (float(amount or 0) > 10000 or category in ["Fake Customer Care / Screen-Sharing", "Part-Time Job / Telegram Task Scam"]) else "MEDIUM"
        cursor.execute("""
            INSERT INTO reported_handles (
                upi_id, phone_number, category, source_channel, amount_reported,
                description, report_count, severity, verified
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1)
        """, (
            upi_id_clean,
            phone_number.strip() if phone_number else "",
            category,
            source_channel,
            float(amount or 0),
            description.strip() if description else "",
            severity
        ))
        report_id = cursor.lastrowid

    conn.commit()
    conn.close()
    return report_id

def log_analysis(upi_id, amount, tx_type, source_channel, time_of_day, risk_score, risk_level, triggered_rules_json):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO analysis_logs (
            upi_id, amount, tx_type, source_channel, time_of_day,
            risk_score, risk_level, triggered_rules
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        upi_id,
        float(amount or 0),
        tx_type,
        source_channel,
        time_of_day,
        risk_score,
        risk_level,
        triggered_rules_json
    ))
    conn.commit()
    conn.close()

def delete_report(report_id):
    """Delete a specific reported handle by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM reported_handles WHERE id = ?", (report_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted

def clear_all_reports():
    """Clear all reported handles from the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM reported_handles")
    count = cursor.rowcount
    conn.commit()
    conn.close()
    return count

def reset_default_reports():
    """Reset database to initial seed data."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM reported_handles")
    conn.commit()
    conn.close()
    init_db()

def get_stats():
    """Compute aggregate statistics for the dashboard ticker."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*), SUM(report_count), SUM(amount_reported) FROM reported_handles")
    handles_count, total_reports, total_amount = cursor.fetchone()

    cursor.execute("SELECT COUNT(*) FROM analysis_logs")
    total_scans = cursor.fetchone()[0]

    cursor.execute("SELECT category, COUNT(*) as cat_count FROM reported_handles GROUP BY category ORDER BY cat_count DESC LIMIT 1")
    top_cat = cursor.fetchone()
    top_scam_vector = top_cat["category"] if top_cat else "Collect Request Fraud"

    cursor.execute("SELECT COUNT(*) FROM analysis_logs WHERE risk_score >= 66")
    flagged_high_risk = cursor.fetchone()[0]

    conn.close()
    return {
        "blacklisted_handles": handles_count or 0,
        "community_reports_count": total_reports or 0,
        "total_fraud_amount_flagged": round(total_amount or 0, 2),
        "total_scans_performed": total_scans or 0,
        "high_risk_scans_caught": flagged_high_risk or 0,
        "top_scam_vector": top_scam_vector
    }

# ==============================================================================
# USER AUTHENTICATION & MANAGEMENT
# ==============================================================================

def create_user(username, email, full_name, password, phone_number=None):
    """Register a new user account with secure password hashing."""
    username = username.strip().lower()
    email = email.strip().lower()
    full_name = full_name.strip()
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check uniqueness
    cursor.execute("SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?", (username, email))
    if cursor.fetchone():
        conn.close()
        raise ValueError("A user with this username or email already exists.")
    
    pwd_hash = generate_password_hash(password)
    cursor.execute("""
        INSERT INTO users (username, email, full_name, password_hash, phone_number)
        VALUES (?, ?, ?, ?, ?)
    """, (username, email, full_name, pwd_hash, phone_number))
    user_id = cursor.lastrowid

    # Automatically provision a starter verified primary bank account
    cursor.execute("""
        INSERT INTO bank_accounts (
            user_id, bank_name, account_number, ifsc_code, account_type,
            upi_id, balance, daily_limit, is_frozen, is_primary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1)
    """, (
        user_id,
        "State Bank of India",
        f"420{user_id:04d}981240",
        "SBIN0001234",
        "Savings",
        f"{username}@oksbi",
        25000.00,
        25000.00
    ))
    conn.commit()

    cursor.execute("SELECT id, username, email, full_name, phone_number, created_at FROM users WHERE id = ?", (user_id,))
    user = dict(cursor.fetchone())
    conn.close()
    return user

def verify_user_credentials(username_or_email, password):
    """Authenticate a user via username/email and password."""
    query = username_or_email.strip().lower()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?
    """, (query, query))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    user = dict(row)
    if check_password_hash(user["password_hash"], password):
        user.pop("password_hash", None)
        return user
    return None

def get_user_by_id(user_id):
    """Fetch user profile by user_id."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, full_name, phone_number, created_at FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_user_by_username(username):
    """Fetch user profile by username."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, full_name, phone_number, created_at FROM users WHERE LOWER(username) = ?", (username.strip().lower(),))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


# ==============================================================================
# BANK ACCOUNTS & TRANSACTIONS MANAGEMENT
# ==============================================================================

def get_user_accounts(user_id):
    """Fetch all linked bank accounts for a user."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM bank_accounts WHERE user_id = ? ORDER BY is_primary DESC, id ASC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_account_by_id(account_id, user_id=None):
    """Fetch single bank account by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("SELECT * FROM bank_accounts WHERE id = ? AND user_id = ?", (account_id, user_id))
    else:
        cursor.execute("SELECT * FROM bank_accounts WHERE id = ?", (account_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def add_bank_account(user_id, bank_name, account_number, ifsc_code, account_type="Savings", upi_id=None, balance=50000.0, daily_limit=25000.0, is_primary=0):
    """Link a new bank account for a user."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM bank_accounts WHERE user_id = ?", (user_id,))
    count = cursor.fetchone()[0]

    # If first account or requested primary, reset others
    if count == 0 or is_primary:
        cursor.execute("UPDATE bank_accounts SET is_primary = 0 WHERE user_id = ?", (user_id,))
        is_primary = 1

    clean_acc = account_number.replace(" ", "").replace("-", "")
    clean_ifsc = ifsc_code.upper().strip()
    clean_upi = upi_id.strip() if upi_id else f"user{user_id}@okaxis"

    cursor.execute("""
        INSERT INTO bank_accounts (
            user_id, bank_name, account_number, ifsc_code, account_type,
            upi_id, balance, daily_limit, is_frozen, is_primary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
    """, (
        user_id, bank_name.strip(), clean_acc, clean_ifsc,
        account_type.strip(), clean_upi, float(balance or 0), float(daily_limit or 25000), is_primary
    ))
    new_id = cursor.lastrowid
    conn.commit()

    cursor.execute("SELECT * FROM bank_accounts WHERE id = ?", (new_id,))
    account = dict(cursor.fetchone())
    conn.close()
    return account

def toggle_freeze_account(account_id, user_id):
    """Instant emergency freeze / unfreeze toggle for an account's UPI transactions."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT is_frozen FROM bank_accounts WHERE id = ? AND user_id = ?", (account_id, user_id))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return None
    new_state = 0 if row["is_frozen"] else 1
    cursor.execute("UPDATE bank_accounts SET is_frozen = ? WHERE id = ? AND user_id = ?", (new_state, account_id, user_id))
    conn.commit()
    conn.close()
    return new_state

def update_account_limit(account_id, user_id, new_limit):
    """Adjust daily safety limit on a bank account."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE bank_accounts SET daily_limit = ? WHERE id = ? AND user_id = ?", (float(new_limit), account_id, user_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated

def set_primary_account(account_id, user_id):
    """Designate an account as the primary settlement account."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE bank_accounts SET is_primary = 0 WHERE user_id = ?", (user_id,))
    cursor.execute("UPDATE bank_accounts SET is_primary = 1 WHERE id = ? AND user_id = ?", (account_id, user_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated

def delete_bank_account(account_id, user_id):
    """Unlink a bank account."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM bank_accounts WHERE id = ? AND user_id = ?", (account_id, user_id))
    deleted = cursor.rowcount > 0

    # Ensure at least one account remains primary if any accounts exist
    cursor.execute("SELECT id FROM bank_accounts WHERE user_id = ? AND is_primary = 1", (user_id,))
    if not cursor.fetchone():
        cursor.execute("UPDATE bank_accounts SET is_primary = 1 WHERE id = (SELECT id FROM bank_accounts WHERE user_id = ? LIMIT 1)", (user_id,))

    conn.commit()
    conn.close()
    return deleted

def get_user_transactions(user_id, limit=20):
    """Fetch user banking & UPI transactions."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT t.*, b.bank_name, b.account_number
        FROM user_transactions t
        LEFT JOIN bank_accounts b ON t.account_id = b.id
        WHERE t.user_id = ?
        ORDER BY t.created_at DESC, t.id DESC LIMIT ?
    """, (user_id, limit))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_user_portfolio_summary(user_id):
    """Aggregate portfolio totals for user dashboard."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT 
            COUNT(*) as total_accounts,
            COALESCE(SUM(balance), 0) as total_balance,
            COALESCE(SUM(CASE WHEN is_frozen = 1 THEN 1 ELSE 0 END), 0) as frozen_accounts
        FROM bank_accounts
        WHERE user_id = ?
    """, (user_id,))
    stats = dict(cursor.fetchone())

    cursor.execute("""
        SELECT * FROM bank_accounts WHERE user_id = ? AND is_primary = 1 LIMIT 1
    """, (user_id,))
    primary = cursor.fetchone()
    stats["primary_account"] = dict(primary) if primary else None
    conn.close()
    return stats

def find_transaction_by_utr(utr_number, user_id=None):
    """Search user transactions for a matching UTR or transaction reference."""
    if not utr_number:
        return None
    utr_clean = re.sub(r'[^A-Za-z0-9]', '', str(utr_number).strip()).upper()
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("""
            SELECT t.*, b.bank_name, b.account_number 
            FROM user_transactions t
            LEFT JOIN bank_accounts b ON t.account_id = b.id
            WHERE t.user_id = ? AND (
                UPPER(COALESCE(t.utr_number, '')) = ? OR 
                UPPER(t.title) LIKE ? OR 
                UPPER(COALESCE(t.recipient_vpa, '')) LIKE ?
            ) LIMIT 1
        """, (user_id, utr_clean, f"%{utr_clean}%", f"%{utr_clean}%"))
    else:
        cursor.execute("""
            SELECT t.*, b.bank_name, b.account_number 
            FROM user_transactions t
            LEFT JOIN bank_accounts b ON t.account_id = b.id
            WHERE UPPER(COALESCE(t.utr_number, '')) = ? OR 
                  UPPER(t.title) LIKE ? OR 
                  UPPER(COALESCE(t.recipient_vpa, '')) LIKE ?
            LIMIT 1
        """, (utr_clean, f"%{utr_clean}%", f"%{utr_clean}%"))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def check_reported_utr(utr_number):
    """Check if a UTR number is mentioned in any reported scam reports."""
    if not utr_number:
        return None
    utr_clean = re.sub(r'[^A-Za-z0-9]', '', str(utr_number).strip()).upper()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM reported_handles 
        WHERE UPPER(description) LIKE ? OR UPPER(upi_id) LIKE ?
        LIMIT 1
    """, (f"%{utr_clean}%", f"%{utr_clean}%"))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

if __name__ == "__main__":
    init_db()
    print("Database initialized successfully with realistic Indian UPI fraud data.")
    print("Stats:", get_stats())
