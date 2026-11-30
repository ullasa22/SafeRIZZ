/**
 * SafeRIZZ - Real-Time UPI & UTR Payment Fraud Risk Analyzer Controller
 * Handles transaction risk evaluation, animated gauge rendering, red-flag triggers,
 * and UTR / Transaction Reference verification against bank ledgers & NPCI heuristics.
 */

document.addEventListener('DOMContentLoaded', () => {
  const vpaForm = document.getElementById('analyzer-form');
  const utrForm = document.getElementById('utr-verifier-form');
  const submitBtn = document.getElementById('analyzer-submit-btn');
  const utrSubmitBtn = document.getElementById('utr-submit-btn');
  const emptyState = document.getElementById('analyzer-empty-state');
  const resultPanel = document.getElementById('analyzer-result-panel');

  const tabVpa = document.getElementById('tab-mode-vpa');
  const tabUtr = document.getElementById('tab-mode-utr');

  if (!vpaForm) return;

  // --------------------------------------------------------------------------
  // Mode Switcher: Recipient VPA vs UTR / Transaction ID
  // --------------------------------------------------------------------------
  function switchMode(mode) {
    if (mode === 'utr') {
      if (tabUtr) tabUtr.classList.add('active-tab-btn');
      if (tabVpa) tabVpa.classList.remove('active-tab-btn');
      vpaForm.classList.add('hidden');
      if (utrForm) utrForm.classList.remove('hidden');
    } else {
      if (tabVpa) tabVpa.classList.add('active-tab-btn');
      if (tabUtr) tabUtr.classList.remove('active-tab-btn');
      vpaForm.classList.remove('hidden');
      if (utrForm) utrForm.classList.add('hidden');
    }
  }

  if (tabVpa) tabVpa.addEventListener('click', () => switchMode('vpa'));
  if (tabUtr) tabUtr.addEventListener('click', () => switchMode('utr'));

  // --------------------------------------------------------------------------
  // FORM 1: Recipient UPI / VPA Analyzer Submit Handler
  // --------------------------------------------------------------------------
  vpaForm.addEventListener('submit', async (e) => {
    e.preventDefault();

    const upi_id = document.getElementById('analyzer-upi').value.trim();
    const amount = parseFloat(document.getElementById('analyzer-amount').value) || 0;
    const tx_type = document.getElementById('analyzer-type').value;
    const time_of_day = document.getElementById('analyzer-time').value;
    const source_channel = document.getElementById('analyzer-channel').value;
    const context_notes = document.getElementById('analyzer-context').value.trim();

    if (!upi_id) {
      showToast('Please enter a recipient UPI ID or VPA handle.', 'error');
      return;
    }

    const originalBtnText = submitBtn.innerHTML;
    submitBtn.disabled = true;
    submitBtn.innerHTML = `
      <div class="spinner" style="width: 18px; height: 18px; border-width: 2px;"></div>
      <span>Evaluating Heuristics & Blacklists...</span>
    `;

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          upi_id,
          amount,
          tx_type,
          time_of_day,
          source_channel,
          context_notes
        })
      });

      const data = await res.json();

      if (data.success && data.analysis) {
        renderAnalysisResult(data.analysis);
        if (typeof loadDashboardStats === 'function') {
          loadDashboardStats();
        }
      } else {
        showToast(data.error || 'Evaluation failed. Please check inputs.', 'error');
      }
    } catch (err) {
      console.error(err);
      showToast('Connection error while contacting risk engine.', 'error');
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalBtnText;
    }
  });

  // --------------------------------------------------------------------------
  // FORM 2: UTR / Bank Transaction ID Verifier Submit Handler
  // --------------------------------------------------------------------------
  if (utrForm) {
    utrForm.addEventListener('submit', async (e) => {
      e.preventDefault();

      const utr_number = document.getElementById('utr-input').value.trim();
      const claimed_amount = parseFloat(document.getElementById('utr-amount').value) || 0;
      const payment_app = document.getElementById('utr-app').value;
      const proof_type = document.getElementById('utr-proof').value;
      const context_notes = document.getElementById('utr-notes').value.trim();

      if (!utr_number) {
        showToast('Please enter a UTR or Bank Transaction ID.', 'error');
        return;
      }

      const originalText = utrSubmitBtn.innerHTML;
      utrSubmitBtn.disabled = true;
      utrSubmitBtn.innerHTML = `
        <div class="spinner" style="width: 18px; height: 18px; border-width: 2px;"></div>
        <span>Verifying Settlement & Bank Ledger...</span>
      `;

      try {
        const res = await fetch('/api/verify-utr', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            utr_number,
            claimed_amount,
            payment_app,
            proof_type,
            context_notes
          })
        });

        const data = await res.json();
        if (data.success && data.verification) {
          renderUtrResult(data.verification);
        } else {
          showToast(data.error || 'Verification failed. Please check inputs.', 'error');
        }
      } catch (err) {
        console.error(err);
        showToast('Connection error while contacting UTR verification engine.', 'error');
      } finally {
        utrSubmitBtn.disabled = false;
        utrSubmitBtn.innerHTML = originalText;
      }
    });
  }

  // --------------------------------------------------------------------------
  // Presets: VPA Analyzer
  // --------------------------------------------------------------------------
  const presetElectricity = document.getElementById('preset-electricity');
  const presetCollect = document.getElementById('preset-collect');
  const presetSafe = document.getElementById('preset-safe');

  if (presetElectricity) {
    presetElectricity.addEventListener('click', () => {
      loadPreset(
        'electricity.bill.desk@okaxis',
        1499,
        'Collect Request',
        'Late Night',
        'SMS',
        'SMS says power will be disconnected at 9:30 PM tonight due to unpaid bill update.'
      );
    });
  }

  if (presetCollect) {
    presetCollect.addEventListener('click', () => {
      loadPreset(
        'refund.paytm.support98@ybl',
        8500,
        'Collect Request',
        'Afternoon',
        'Unknown Call',
        'Caller claiming to be Paytm customer care agent said to accept collect request and enter UPI PIN to receive refund.'
      );
    });
  }

  if (presetSafe) {
    presetSafe.addEventListener('click', () => {
      loadPreset(
        'swiggy@icici',
        420,
        'Merchant Pay',
        'Evening',
        'Verified App',
        'Ordering dinner on Swiggy application.'
      );
    });
  }

  function loadPreset(upi, amt, type, time, channel, context) {
    document.getElementById('analyzer-upi').value = upi;
    document.getElementById('analyzer-amount').value = amt;
    document.getElementById('analyzer-type').value = type;
    document.getElementById('analyzer-time').value = time;
    document.getElementById('analyzer-channel').value = channel;
    document.getElementById('analyzer-context').value = context;

    vpaForm.dispatchEvent(new Event('submit'));
  }

  // --------------------------------------------------------------------------
  // Presets: UTR Verifier
  // --------------------------------------------------------------------------
  const presetUtrSpoof = document.getElementById('preset-utr-spoof');
  const presetUtrJulian = document.getElementById('preset-utr-julian');
  const presetUtrVerified = document.getElementById('preset-utr-verified');

  if (presetUtrSpoof) {
    presetUtrSpoof.addEventListener('click', () => {
      loadUtrPreset(
        '123456789012',
        5000,
        'Paytm',
        'Screenshot shown by buyer',
        'Buyer showed green tick on Paytm app for grocery purchase'
      );
    });
  }

  if (presetUtrJulian) {
    presetUtrJulian.addEventListener('click', () => {
      loadUtrPreset(
        '499912345678',
        15000,
        'Google Pay',
        'Screenshot on WhatsApp',
        'Payment screenshot forwarded on WhatsApp with impossible Julian day 999'
      );
    });
  }

  if (presetUtrVerified) {
    presetUtrVerified.addEventListener('click', () => {
      loadUtrPreset(
        'HDFC432918294812',
        187.50,
        'HDFC Bank',
        'Official Bank SMS (e.g. VM-HDFCBK)',
        'Stripe Payout settlement credit in HDFC account'
      );
    });
  }

  function loadUtrPreset(utr, amt, app, proof, notes) {
    document.getElementById('utr-input').value = utr;
    document.getElementById('utr-amount').value = amt;
    document.getElementById('utr-app').value = app;
    document.getElementById('utr-proof').value = proof;
    document.getElementById('utr-notes').value = notes;

    utrForm.dispatchEvent(new Event('submit'));
  }

  // Check URL query parameters for ?vpa= or ?utr=
  const urlParams = new URLSearchParams(window.location.search);
  const paramVpa = urlParams.get('vpa');
  const paramUtr = urlParams.get('utr');

  if (paramVpa) {
    const upiInput = document.getElementById('analyzer-upi');
    if (upiInput) {
      upiInput.value = paramVpa;
      vpaForm.dispatchEvent(new Event('submit'));
    }
  } else if (paramUtr) {
    switchMode('utr');
    const utrInput = document.getElementById('utr-input');
    if (utrInput) {
      utrInput.value = paramUtr;
      utrForm.dispatchEvent(new Event('submit'));
    }
  }

  // --------------------------------------------------------------------------
  // Output Rendering: VPA Risk Analysis
  // --------------------------------------------------------------------------
  function renderAnalysisResult(analysis) {
    emptyState.classList.add('hidden');
    resultPanel.classList.remove('hidden');

    const targetLabel = document.getElementById('res-target-label');
    if (targetLabel) targetLabel.textContent = 'Target Recipient VPA';
    document.getElementById('res-upi-id').textContent = analysis.upi_id;

    // Hide Bank match callout for standard VPA evaluations
    const bankMatchBox = document.getElementById('res-bank-match-box');
    if (bankMatchBox) bankMatchBox.classList.add('hidden');

    // Badge styling
    const badgeBox = document.getElementById('res-badge');
    const badgeText = document.getElementById('res-badge-text');
    badgeBox.className = 'risk-badge-pill';

    let badgeClass = 'badge-safe';
    let badgeLabel = 'LOW RISK / SAFE';
    let gaugeColor = '#10b981';
    let verdictText = 'Transaction exhibits standard low-risk characteristics.';

    if (analysis.risk_badge === 'danger') {
      badgeClass = 'badge-danger';
      badgeLabel = 'CRITICAL / HIGH RISK';
      gaugeColor = '#ef4444';
      verdictText = 'CRITICAL FRAUD SIGNALS DETECTED. Do NOT authorize or enter your UPI PIN!';
    } else if (analysis.risk_badge === 'caution') {
      badgeClass = 'badge-caution';
      badgeLabel = 'MODERATE RISK';
      gaugeColor = '#f97316';
      verdictText = 'Caution advised. Verify payee identity independently before transferring.';
    }

    badgeBox.classList.add(badgeClass);
    badgeText.textContent = badgeLabel;

    // Verdict summary
    document.getElementById('res-verdict-summary').textContent = verdictText;

    // Animate Risk Score & Gauge
    updateGauge(analysis.risk_score, gaugeColor);

    // Community alert banner
    const commAlert = document.getElementById('res-community-alert');
    const commDesc = document.getElementById('res-community-desc');
    if (analysis.community_hit) {
      commAlert.classList.remove('hidden');
      commDesc.innerHTML = `
        This UPI handle has been actively reported <strong>${analysis.community_hit.report_count} times</strong> 
        by citizens under <strong>"${analysis.community_hit.category}"</strong>. 
        Reported details: <em>${analysis.community_hit.description || 'Known financial fraud vector.'}</em>
      `;
    } else {
      commAlert.classList.add('hidden');
    }

    // Rules & Actions
    renderTriggeredRulesAndActions(analysis.triggered_rules || [], analysis.action_items || []);
  }

  // --------------------------------------------------------------------------
  // Output Rendering: UTR / Payment Verification
  // --------------------------------------------------------------------------
  function renderUtrResult(v) {
    emptyState.classList.add('hidden');
    resultPanel.classList.remove('hidden');

    const targetLabel = document.getElementById('res-target-label');
    if (targetLabel) targetLabel.textContent = 'Transaction Reference / UTR';
    document.getElementById('res-upi-id').textContent = v.utr_number;

    // Badge styling
    const badgeBox = document.getElementById('res-badge');
    const badgeText = document.getElementById('res-badge-text');
    badgeBox.className = 'risk-badge-pill';

    let badgeClass = 'badge-safe';
    let badgeLabel = 'VERIFIED / SAFE';
    let gaugeColor = '#10b981';

    if (v.risk_badge === 'danger') {
      badgeClass = 'badge-danger';
      badgeLabel = 'CRITICAL / SPOOF DETECTED';
      gaugeColor = '#ef4444';
    } else if (v.risk_badge === 'caution') {
      badgeClass = 'badge-caution';
      badgeLabel = 'UNCONFIRMED / CAUTION';
      gaugeColor = '#f97316';
    }

    badgeBox.classList.add(badgeClass);
    badgeText.textContent = badgeLabel;

    // Verdict summary
    document.getElementById('res-verdict-summary').textContent = v.verdict_title || 'Evaluation complete.';

    // Animate Risk Score & Gauge
    updateGauge(v.risk_score, gaugeColor);

    // Bank account ledger callout
    const bankMatchBox = document.getElementById('res-bank-match-box');
    const bankMatchTitle = document.getElementById('res-bank-match-title');
    const bankMatchDesc = document.getElementById('res-bank-match-desc');
    const bankMatchIcon = document.getElementById('res-bank-match-icon');

    if (v.is_verified_in_bank && v.bank_credit_details) {
      const b = v.bank_credit_details;
      bankMatchBox.className = 'bank-match-alert';
      if (bankMatchIcon) bankMatchIcon.textContent = '🏦';
      if (bankMatchTitle) {
        bankMatchTitle.textContent = 'Official Bank Credit Settlement Confirmed';
        bankMatchTitle.style.color = '#15803d';
      }
      if (bankMatchDesc) {
        bankMatchDesc.style.color = '#166534';
        bankMatchDesc.textContent = `₹${parseFloat(b.amount || 0).toFixed(2)} received in ${b.bank_name || 'Bank'} (•••• ${String(b.account_number || '9286').slice(-4)}) on ${b.tx_time || 'Recently'}. Reference: ${v.utr_number}`;
      }
      bankMatchBox.classList.remove('hidden');
    } else if (v.triggered_rules && v.triggered_rules.some(r => r.title && r.title.includes('Outbound Debit'))) {
      bankMatchBox.className = 'bank-debit-alert';
      if (bankMatchIcon) bankMatchIcon.textContent = '⚠️';
      if (bankMatchTitle) {
        bankMatchTitle.textContent = 'Outbound Debit Detected (Not an Inbound Credit)';
        bankMatchTitle.style.color = '#b91c1c';
      }
      if (bankMatchDesc) {
        bankMatchDesc.style.color = '#991b1b';
        bankMatchDesc.textContent = 'This transaction ID matches money debited from your account rather than received. Do NOT release goods!';
      }
      bankMatchBox.classList.remove('hidden');
    } else {
      if (bankMatchBox) bankMatchBox.classList.add('hidden');
    }

    // Community alert banner (hidden for UTRs unless matched)
    const commAlert = document.getElementById('res-community-alert');
    if (commAlert) commAlert.classList.add('hidden');

    // Rules & Actions
    renderTriggeredRulesAndActions(v.triggered_rules || [], v.action_items || []);
  }

  // --------------------------------------------------------------------------
  // Helper: Gauge Animation
  // --------------------------------------------------------------------------
  function updateGauge(targetScore, gaugeColor) {
    const scoreEl = document.getElementById('res-score');
    animateNumber(scoreEl, 0, targetScore, 600);

    const gaugeCircle = document.getElementById('gauge-circle');
    if (gaugeCircle) {
      const circumference = 377; // 2 * PI * 60
      const score = Math.max(0, Math.min(100, targetScore));
      const offset = circumference - (score / 100) * circumference;
      gaugeCircle.style.strokeDasharray = `${circumference}`;
      gaugeCircle.style.strokeDashoffset = `${offset}`;
      gaugeCircle.style.stroke = gaugeColor;
      gaugeCircle.setAttribute('stroke', gaugeColor);
    }
  }

  // --------------------------------------------------------------------------
  // Helper: Triggered Red Flags & Actions
  // --------------------------------------------------------------------------
  function renderTriggeredRulesAndActions(rules, actions) {
    const triggersCountEl = document.getElementById('res-triggers-count');
    const triggersListEl = document.getElementById('res-triggers-list');
    triggersListEl.innerHTML = '';

    triggersCountEl.textContent = rules.length;

    if (rules.length === 0) {
      triggersListEl.innerHTML = `
        <div class="trigger-item">
          <div class="trigger-item-desc" style="color: var(--emerald-500);">
            No red-flag patterns or spoofing anomalies were detected.
          </div>
        </div>
      `;
    } else {
      rules.forEach(rule => {
        let pillClass = 'pill-info';
        if (rule.severity === 'critical') pillClass = 'pill-critical';
        else if (rule.severity === 'high') pillClass = 'pill-high';
        else if (rule.severity === 'medium') pillClass = 'pill-medium';
        else if (rule.severity === 'safe') pillClass = 'badge-safe';

        const item = document.createElement('div');
        item.className = 'trigger-item';
        item.innerHTML = `
          <div class="trigger-item-header">
            <span class="trigger-item-title">
              <svg class="icon-xs ${rule.severity === 'safe' ? 'text-success' : 'text-danger'}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                ${rule.severity === 'safe' ? '<polyline points="20 6 9 17 4 12"></polyline>' : '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>'}
              </svg>
              ${rule.title}
            </span>
            <span class="severity-pill ${pillClass}">${rule.severity}</span>
          </div>
          <p class="trigger-item-desc">${rule.description}</p>
        `;
        triggersListEl.appendChild(item);
      });
    }

    const actionsListEl = document.getElementById('res-actions-list');
    actionsListEl.innerHTML = '';
    actions.forEach(action => {
      const li = document.createElement('li');
      li.textContent = action;
      actionsListEl.appendChild(li);
    });
  }

  // --------------------------------------------------------------------------
  // Helper: Number Counter Animation
  // --------------------------------------------------------------------------
  function animateNumber(element, start, end, duration) {
    if (!element) return;
    const range = end - start;
    if (range === 0) {
      element.textContent = end;
      return;
    }
    const startTime = performance.now();

    function update(currentTime) {
      const elapsed = currentTime - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const current = Math.floor(start + range * progress);
      element.textContent = current;

      if (progress < 1) {
        requestAnimationFrame(update);
      } else {
        element.textContent = end;
      }
    }

    requestAnimationFrame(update);
  }
});
