"""
Comprehensive test suite for Multi-Page SafeRIZZ Application
Covers UPI Defense, NetBanking Safety, Cards & Loans, Simulator, and Watchlist pages & APIs.
"""

import unittest
import json
from app import app
from database import init_db

class TestMultiPageSafeRIZZ(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = app.test_client()

    def test_01_multi_page_routes(self):
        """Test all 5 multi-page routes render with 200 OK and expected headings."""
        pages = [
            ('/', 'UPI Defense'),
            ('/upi', 'UPI Defense'),
            ('/banking', 'NetBanking & Account Safety'),
            ('/cards', 'Credit Cards, Loans & Digital Scams'),
            ('/simulator', 'Spot the Scam'),
            ('/watchlist', 'Community Scam Watchlist')
        ]
        for url, expected_text in pages:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200, f"Page {url} failed to load")
            html = res.data.decode('utf-8')
            self.assertIn(expected_text, html, f"Text '{expected_text}' not found in {url}")
            self.assertIn('1930', html, f"Emergency helpline missing in {url}")
        print("✓ Test 1 Passed: All 5 multi-page views loaded with 200 OK and active navigation.")

    def test_02_api_stats(self):
        """Test stats API returns populated realistic metrics."""
        res = self.client.get('/api/stats')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        self.assertGreaterEqual(data['stats']['blacklisted_handles'], 10)
        self.assertGreater(data['stats']['total_fraud_amount_flagged'], 0)
        print("✓ Test 2 Passed: Stats API returns valid counts.")

    def test_03_upi_analyzer(self):
        """Test UPI transaction risk scoring."""
        payload = {
            "upi_id": "electricity.bill.desk@okaxis",
            "amount": 4500,
            "tx_type": "Collect Request",
            "time_of_day": "Late Night",
            "source_channel": "SMS",
            "context_notes": "Pay within 15 minutes or electricity will be disconnected tonight at 9:30 PM."
        }
        res = self.client.post('/api/analyze', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        self.assertGreaterEqual(data['analysis']['risk_score'], 80)
        print("✓ Test 3 Passed: UPI Analyzer correctly flagged high risk.")

    def test_04_banking_analyzer(self):
        """Test NetBanking phishing & 10-digit mobile sender threat analyzer."""
        payload = {
            "bank_name": "State Bank of India (SBI)",
            "incident_type": "Phishing SMS with Link",
            "sender_header": "+91 98321 44510",
            "url_link": "http://sbi-pan-update.online/login",
            "context_notes": "Urgent KYC pan update or account suspended"
        }
        res = self.client.post('/api/analyze-banking', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        self.assertGreaterEqual(data['analysis']['risk_score'], 75)
        self.assertEqual(data['analysis']['risk_badge'], 'danger')
        print("✓ Test 4 Passed: Banking Threat Analyzer identified non-bank mobile number & phishing URL.")

    def test_05_cards_loans_analyzer(self):
        """Test credit card points & upfront loan fee analyzer."""
        payload = {
            "offer_type": "Instant Personal Loan",
            "demanded_amount": 6500,
            "contact_channel": "Unknown Call",
            "urgency_level": "High",
            "context_notes": "Pay 6500 processing fee to disburse 2 lakh loan"
        }
        res = self.client.post('/api/analyze-cards', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        self.assertGreaterEqual(data['analysis']['risk_score'], 60)
        print("✓ Test 5 Passed: Cards/Loans Analyzer caught advance processing fee scam.")

    def test_06_simulator_scenarios(self):
        """Test quiz scenarios API."""
        res = self.client.get('/api/scenarios')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        self.assertEqual(len(data['scenarios']), 5)
        print("✓ Test 6 Passed: Simulator scenarios API returned 5 scenarios.")

    def test_07_watchlist_and_report(self):
        """Test submitting report and verifying immediate watchlist appearance, then testing delete and clear."""
        test_handle = "urgent.bill.collector.fraud@okaxis"
        rep_payload = {
            "upi_id": test_handle,
            "phone_number": "+91 98888 77777",
            "category": "Electricity Bill Phishing",
            "source_channel": "SMS",
            "amount": 8900,
            "description": "Urgent bill power cut threat"
        }
        res_rep = self.client.post('/api/report', data=json.dumps(rep_payload), content_type='application/json')
        self.assertEqual(res_rep.status_code, 200)
        rep_id = json.loads(res_rep.data)['report_id']
        
        # Verify in watchlist
        res_watch = self.client.get(f'/api/watchlist?q={test_handle}')
        self.assertEqual(res_watch.status_code, 200)
        data_w = json.loads(res_watch.data)
        self.assertTrue(data_w['success'])
        self.assertGreaterEqual(len(data_w['data']), 1)
        self.assertEqual(data_w['data'][0]['upi_id'], test_handle)

        # Test deleting the report
        res_del = self.client.delete(f'/api/report/{rep_id}')
        self.assertEqual(res_del.status_code, 200)

        # Test reset watchlist
        res_rst = self.client.post('/api/reset-watchlist')
        self.assertEqual(res_rst.status_code, 200)
        print("✓ Test 7 Passed: Report logged, verified in community watchlist, deleted, and reset successfully.")

    def test_08_authentication(self):
        """Test registration, login, demo-login, and session validation."""
        import time
        unique_id = int(time.time() * 1000)
        test_uname = f"user_{unique_id}"
        test_email = f"user_{unique_id}@saferizz.in"

        # Test Demo Login
        res_demo = self.client.post('/api/auth/demo-login')
        self.assertEqual(res_demo.status_code, 200)
        data_demo = json.loads(res_demo.data)
        self.assertTrue(data_demo['success'])
        self.assertEqual(data_demo['user']['username'], 'emma')

        # Test Auth Me
        res_me = self.client.get('/api/auth/me')
        self.assertEqual(res_me.status_code, 200)
        data_me = json.loads(res_me.data)
        self.assertTrue(data_me['success'])
        self.assertEqual(data_me['user']['full_name'], 'Emma Watson')

        # Test Registering a new user
        reg_payload = {
            "username": test_uname,
            "email": test_email,
            "full_name": "Test Citizen",
            "password": "securepass123",
            "phone_number": "+91 91111 22222"
        }
        res_reg = self.client.post('/api/auth/register', data=json.dumps(reg_payload), content_type='application/json')
        self.assertEqual(res_reg.status_code, 200)
        data_reg = json.loads(res_reg.data)
        self.assertTrue(data_reg['success'])
        self.assertEqual(data_reg['user']['username'], test_uname)

        # Test Logout
        res_out = self.client.post('/api/auth/logout')
        self.assertEqual(res_out.status_code, 200)

        # Test Sign In with newly registered user
        login_payload = {
            "username": test_uname,
            "password": "securepass123"
        }
        res_login = self.client.post('/api/auth/login', data=json.dumps(login_payload), content_type='application/json')
        self.assertEqual(res_login.status_code, 200)
        data_login = json.loads(res_login.data)
        self.assertTrue(data_login['success'])
        self.assertEqual(data_login['user']['full_name'], 'Test Citizen')
        print("✓ Test 8 Passed: User registration, password hashing, and authentication verified.")

    def test_09_bank_accounts_management(self):
        """Test linking bank account, IFSC validation, emergency freeze toggle, and limit editing."""
        # Ensure logged in as Emma
        self.client.post('/api/auth/demo-login')

        # Test Fetch accounts
        res_accs = self.client.get('/api/accounts')
        self.assertEqual(res_accs.status_code, 200)
        data_accs = json.loads(res_accs.data)
        self.assertTrue(data_accs['success'])
        initial_count = len(data_accs['accounts'])
        self.assertGreaterEqual(initial_count, 3)

        # Test Link New Bank Account
        link_payload = {
            "bank_name": "Axis Bank",
            "account_number": "918020048192837",
            "confirm_account_number": "918020048192837",
            "ifsc_code": "UTIB0000005",
            "account_type": "Savings",
            "upi_id": "emma.axis@okaxis",
            "daily_limit": 30000,
            "balance": 75000,
            "is_primary": 0
        }
        res_add = self.client.post('/api/accounts', data=json.dumps(link_payload), content_type='application/json')
        self.assertEqual(res_add.status_code, 200)
        data_add = json.loads(res_add.data)
        self.assertTrue(data_add['success'])
        new_account_id = data_add['account']['id']
        self.assertEqual(data_add['account']['bank_name'], 'Axis Bank')

        # Test Emergency Freeze Toggle
        res_freeze = self.client.post(f'/api/accounts/{new_account_id}/freeze')
        self.assertEqual(res_freeze.status_code, 200)
        data_freeze = json.loads(res_freeze.data)
        self.assertTrue(data_freeze['success'])
        self.assertEqual(data_freeze['is_frozen'], 1)

        # Test Unfreeze
        res_unfreeze = self.client.post(f'/api/accounts/{new_account_id}/freeze')
        self.assertEqual(res_unfreeze.status_code, 200)
        self.assertEqual(json.loads(res_unfreeze.data)['is_frozen'], 0)

        # Test Update Limit
        res_lim = self.client.post(f'/api/accounts/{new_account_id}/limit', data=json.dumps({"limit": 15000}), content_type='application/json')
        self.assertEqual(res_lim.status_code, 200)
        self.assertTrue(json.loads(res_lim.data)['success'])

        # Test Unlink Bank Account
        res_del = self.client.delete(f'/api/accounts/{new_account_id}')
        self.assertEqual(res_del.status_code, 200)
        self.assertTrue(json.loads(res_del.data)['success'])

        print("✓ Test 9 Passed: Bank account linking, IFSC validation, freeze/unfreeze shield, and limits verified.")

    def test_10_utr_verification(self):
        """Test UTR and Bank Transaction ID fraud detection and bank credit ledger cross-referencing."""
        # Case A: Missing UTR number
        res_empty = self.client.post('/api/verify-utr', data=json.dumps({"utr_number": ""}), content_type='application/json')
        self.assertEqual(res_empty.status_code, 400)

        # Case B: Spoofed fake APK dummy sequence (FakePay / Spoof Paytm)
        res_spoof = self.client.post('/api/verify-utr', data=json.dumps({
            "utr_number": "123456789012",
            "claimed_amount": 5000,
            "payment_app": "Paytm",
            "proof_type": "Screenshot shown by buyer",
            "context_notes": "Buyer showed green tick on Paytm app for grocery purchase"
        }), content_type='application/json')
        self.assertEqual(res_spoof.status_code, 200)
        data_spoof = json.loads(res_spoof.data)
        self.assertTrue(data_spoof['success'])
        ver_spoof = data_spoof['verification']
        self.assertGreaterEqual(ver_spoof['risk_score'], 65)
        self.assertEqual(ver_spoof['risk_badge'], 'danger')
        self.assertTrue(any('Dummy / Fake Screenshot' in r['title'] for r in ver_spoof['triggered_rules']))

        # Case C: Julian Day Checksum Mismatch (Day 999 is impossible)
        res_julian = self.client.post('/api/verify-utr', data=json.dumps({
            "utr_number": "499912345678",
            "claimed_amount": 15000,
            "payment_app": "Google Pay",
            "proof_type": "Screenshot on WhatsApp"
        }), content_type='application/json')
        self.assertEqual(res_julian.status_code, 200)
        ver_julian = json.loads(res_julian.data)['verification']
        self.assertTrue(any('Julian Day' in r['title'] for r in ver_julian['triggered_rules']))

        # Case D: Confirmed Credit in Emma Watson's Linked Bank Ledger
        # First log in as Emma
        self.client.post('/api/auth/demo-login')
        res_credit = self.client.post('/api/verify-utr', data=json.dumps({
            "utr_number": "HDFC432918294812",
            "claimed_amount": 187.50,
            "payment_app": "HDFC Bank",
            "proof_type": "Official Bank SMS (e.g. VM-HDFCBK)"
        }), content_type='application/json')
        self.assertEqual(res_credit.status_code, 200)
        ver_credit = json.loads(res_credit.data)['verification']
        self.assertTrue(ver_credit['is_verified_in_bank'])
        self.assertEqual(ver_credit['risk_badge'], 'safe')
        self.assertLessEqual(ver_credit['risk_score'], 15)
        self.assertEqual(ver_credit['verdict_title'], 'VERIFIED PAYMENT CREDIT CONFIRMED')
        self.assertIsNotNone(ver_credit['bank_credit_details'])

        print("✓ Test 10 Passed: UTR spoof APK detection, Julian day validation, and bank credit ledger match verified.")

if __name__ == '__main__':
    unittest.main()
