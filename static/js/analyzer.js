/**
 * SafeRIZZ - Real-Time UPI Fraud Risk Analyzer Controller
 * Handles transaction risk evaluation, animated gauge rendering, red-flag triggers, and presets.
 */

document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('analyzer-form');
  const submitBtn = document.getElementById('analyzer-submit-btn');
  const emptyState = document.getElementById('analyzer-empty-state');
  const resultPanel = document.getElementById('analyzer-result-panel');

  if (!form) return;

  // Form submit handler
  form.addEventListener('submit', async (e) => {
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

    // Set loading state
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
        // Refresh dashboard stats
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

  // Preset button loaders
  const presetElectricity = document.getElementById('preset-electricity');
  const presetCollect = document.getElementById('preset-collect');
  const presetSafe = document.getElementById('preset-safe');

  // Check URL query parameters for ?vpa=
  const urlParams = new URLSearchParams(window.location.search);
  const paramVpa = urlParams.get('vpa');
  if (paramVpa) {
    const upiInput = document.getElementById('analyzer-upi');
    if (upiInput) {
      upiInput.value = paramVpa;
      form.dispatchEvent(new Event('submit'));
    }
  }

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

    // Trigger analysis automatically
    form.dispatchEvent(new Event('submit'));
  }

  // Render analysis result output card
  function renderAnalysisResult(analysis) {
    emptyState.classList.add('hidden');
    resultPanel.classList.remove('hidden');

    // Target VPA
    document.getElementById('res-upi-id').textContent = analysis.upi_id;

    // Badge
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

    badgeBox.className = 'risk-badge-pill';
    badgeBox.classList.add(badgeClass);
    badgeText.textContent = badgeLabel;

    // Verdict summary
    document.getElementById('res-verdict-summary').textContent = verdictText;

    // Animate Risk Score & Gauge
    const scoreEl = document.getElementById('res-score');
    const targetScore = analysis.risk_score;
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

    // Triggered red flags list
    const triggersCountEl = document.getElementById('res-triggers-count');
    const triggersListEl = document.getElementById('res-triggers-list');
    triggersListEl.innerHTML = '';

    const rules = analysis.triggered_rules || [];
    triggersCountEl.textContent = rules.length;

    if (rules.length === 0) {
      triggersListEl.innerHTML = `
        <div class="trigger-item">
          <div class="trigger-item-desc" style="color: var(--emerald-500);">
            No red-flag patterns or blacklist correlations were triggered for this transaction.
          </div>
        </div>
      `;
    } else {
      rules.forEach(rule => {
        let pillClass = 'pill-info';
        if (rule.severity === 'critical') pillClass = 'pill-critical';
        else if (rule.severity === 'high') pillClass = 'pill-high';
        else if (rule.severity === 'medium') pillClass = 'pill-medium';

        const item = document.createElement('div');
        item.className = 'trigger-item';
        item.innerHTML = `
          <div class="trigger-item-header">
            <span class="trigger-item-title">
              <svg class="icon-xs text-danger" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
              ${rule.title}
            </span>
            <span class="severity-pill ${pillClass}">${rule.severity}</span>
          </div>
          <p class="trigger-item-desc">${rule.description}</p>
        `;
        triggersListEl.appendChild(item);
      });
    }

    // Action items
    const actionsListEl = document.getElementById('res-actions-list');
    actionsListEl.innerHTML = '';
    const actions = analysis.action_items || [];
    actions.forEach(action => {
      const li = document.createElement('li');
      li.textContent = action;
      actionsListEl.appendChild(li);
    });
  }

  // Helper number counter animation
  function animateNumber(element, start, end, duration) {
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
