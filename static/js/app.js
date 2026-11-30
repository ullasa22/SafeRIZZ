/**
 * SafeRIZZ - Main Application Controller
 * Handles global toast alerts, stats counters, hero quick-search, and sample chips.
 */

// Toast notification helper
function showToast(message, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  let iconSvg = '';
  if (type === 'success') {
    iconSvg = '<svg class="icon-sm text-emerald" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>';
  } else if (type === 'error') {
    iconSvg = '<svg class="icon-sm text-danger" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>';
  } else {
    iconSvg = '<svg class="icon-sm text-accent" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>';
  }

  toast.innerHTML = `
    ${iconSvg}
    <span>${message}</span>
  `;

  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(50px)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, duration);
}

// Format numbers into Indian currency style (e.g. ₹3,79,298)
function formatINR(number) {
  return new Intl.NumberFormat('en-IN', {
    maximumFractionDigits: 0
  }).format(number);
}

// Fetch and animate dashboard stats
async function loadDashboardStats() {
  try {
    const res = await fetch('/api/stats');
    const data = await res.json();
    if (data.success && data.stats) {
      const stats = data.stats;

      const blacklistedEl = document.getElementById('stat-blacklisted') || document.getElementById('stat-blacklisted-count');
      const reportsEl = document.getElementById('stat-reports');
      const amountEl = document.getElementById('stat-amount');
      const scansEl = document.getElementById('stat-scans');

      if (blacklistedEl) blacklistedEl.textContent = (stats.blacklisted_handles || 12) + '+';
      const heroFlaggedEl = document.getElementById('stat-hero-flagged');
      if (heroFlaggedEl) heroFlaggedEl.textContent = `${stats.blacklisted_handles || 14} Blacklisted`;
      if (reportsEl) reportsEl.textContent = stats.community_reports_count || 0;
      if (amountEl) amountEl.textContent = '₹' + formatINR(stats.total_fraud_amount_flagged || 0);
      if (scansEl) scansEl.textContent = stats.total_scans_performed || 0;
    }
  } catch (err) {
    console.warn('Failed to load dashboard stats:', err);
  }
}

// Initialize Hero Quick Search
function initHeroQuickSearch() {
  const form = document.getElementById('hero-quick-search-form');
  const input = document.getElementById('hero-search-input');
  const resultBox = document.getElementById('hero-quick-result');

  if (!form || !input || !resultBox) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const query = input.value.trim();
    if (!query) return;

    resultBox.classList.remove('hidden');
    resultBox.innerHTML = `
      <div style="display: flex; align-items: center; gap: 0.75rem; color: var(--slate-300);">
        <div class="spinner"></div>
        <span>Verifying handle against national fraud patterns & community watchlist...</span>
      </div>
    `;

    try {
      const res = await fetch(`/api/quick-check?vpa=${encodeURIComponent(query)}`);
      const data = await res.json();

      if (data.success) {
        let badgeClass = 'badge-safe';
        let badgeLabel = 'LOW RISK / SAFE';
        if (data.risk_badge === 'danger') {
          badgeClass = 'badge-danger';
          badgeLabel = 'CRITICAL / HIGH RISK';
        } else if (data.risk_badge === 'caution') {
          badgeClass = 'badge-caution';
          badgeLabel = 'MODERATE RISK';
        }

        let alertHtml = '';
        if (data.is_blacklisted && data.community_hit) {
          alertHtml = `
            <div style="background: rgba(239, 68, 68, 0.15); border: 1px solid var(--crimson-border); border-radius: 6px; padding: 0.6rem 0.85rem; margin-top: 0.75rem; font-size: 0.85rem; color: #fca5a5;">
              <strong>⚠️ BLACKLISTED HANDLE:</strong> Reported <strong>${data.community_hit.report_count} times</strong> by users under category: <em>${data.community_hit.category}</em>.
            </div>
          `;
        }

        resultBox.innerHTML = `
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.65rem;">
            <div style="font-family: monospace; font-size: 1.05rem; font-weight: 700; color: #fff;">${data.vpa}</div>
            <div class="risk-badge-box ${badgeClass}">
              <span class="badge-dot"></span>
              <span>${badgeLabel} (Score: ${data.risk_score}/100)</span>
            </div>
          </div>
          <p style="font-size: 0.88rem; color: var(--slate-300); margin-bottom: 0.75rem;">
            ${data.top_rule ? data.top_rule.description : 'Handle evaluated against NPCI structural norms and community records.'}
          </p>
          ${alertHtml}
          <div style="display: flex; gap: 0.75rem; margin-top: 0.85rem;">
            <button type="button" class="btn-primary-sm" onclick="populateAnalyzer('${data.vpa}')">
              Open Full Analysis in Risk Analyzer →
            </button>
            <button type="button" class="btn-secondary" style="padding: 0.35rem 0.75rem; font-size: 0.8rem;" onclick="document.getElementById('hero-quick-result').classList.add('hidden')">
              Dismiss
            </button>
          </div>
        `;
      } else {
        resultBox.innerHTML = `<p style="color: var(--crimson-500);">${data.error || 'Check failed'}</p>`;
      }
    } catch (err) {
      resultBox.innerHTML = `<p style="color: var(--crimson-500);">Connection error. Please try again.</p>`;
    }
  });

  // Sample quick chips
  document.querySelectorAll('.sample-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const vpa = chip.getAttribute('data-vpa');
      if (vpa) {
        input.value = vpa;
        form.dispatchEvent(new Event('submit'));
      }
    });
  });
}

// Helper to bridge quick search with full analyzer
window.populateAnalyzer = function(vpa, amount = 15000, type = 'Collect Request') {
  const upiInput = document.getElementById('analyzer-upi');
  if (upiInput) {
    upiInput.value = vpa;
    const amountInput = document.getElementById('analyzer-amount');
    if (amountInput) amountInput.value = amount;
    const typeSelect = document.getElementById('analyzer-type');
    if (typeSelect && type) typeSelect.value = type;

    const analyzerSection = document.getElementById('analyzer-section') || document.getElementById('analyzer');
    if (analyzerSection) {
      analyzerSection.scrollIntoView({ behavior: 'smooth' });
    }
    const analyzerForm = document.getElementById('analyzer-form');
    if (analyzerForm) {
      analyzerForm.dispatchEvent(new Event('submit'));
    }
  } else {
    window.location.href = `/upi?vpa=${encodeURIComponent(vpa)}&amount=${encodeURIComponent(amount)}&type=${encodeURIComponent(type)}`;
  }
};

// Document ready
document.addEventListener('DOMContentLoaded', () => {
  loadDashboardStats();
  initHeroQuickSearch();

  // Category pill tab switcher
  const categoryPills = document.querySelectorAll('.category-pill');
  categoryPills.forEach(pill => {
    pill.addEventListener('click', () => {
      categoryPills.forEach(p => p.classList.remove('pill-active'));
      pill.classList.add('pill-active');
      const cat = pill.getAttribute('data-cat');
      const watchlistSelect = document.getElementById('watchlist-category');
      if (watchlistSelect) {
        if (cat === 'All') watchlistSelect.value = 'All';
        else if (cat === 'Collect Request') watchlistSelect.value = 'Collect Request Fraud';
        else if (cat === 'QR Code') watchlistSelect.value = "QR Code 'Scan to Receive' Scam";
        else if (cat === 'Electricity') watchlistSelect.value = 'Electricity Bill Phishing';
        else if (cat === 'Screen-Sharing') watchlistSelect.value = 'Fake Customer Care / Screen-Sharing';
        watchlistSelect.dispatchEvent(new Event('change'));
      }
    });
  });

  // Dock active state handling
  const dockButtons = document.querySelectorAll('.dock-btn:not(.dock-btn-helpline)');
  dockButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      dockButtons.forEach(b => b.classList.remove('dock-btn-active'));
      btn.classList.add('dock-btn-active');
    });
  });

  // Close alerts and user profile popover on outside click
  document.addEventListener('click', (e) => {
    const popover = document.getElementById('header-alerts-dropdown');
    const btn = document.getElementById('alerts-toggle-btn');
    if (popover && !popover.classList.contains('hidden') && btn) {
      if (!popover.contains(e.target) && !btn.contains(e.target)) {
        popover.classList.add('hidden');
      }
    }

    const userPopover = document.getElementById('header-user-dropdown');
    const userBtn = document.getElementById('user-profile-btn');
    if (userPopover && !userPopover.classList.contains('hidden') && userBtn) {
      if (!userPopover.contains(e.target) && !userBtn.contains(e.target)) {
        userPopover.classList.add('hidden');
      }
    }
  });
});

window.triggerHeaderSearch = function() {
  const upiInput = document.getElementById('analyzer-upi');
  if (upiInput) {
    upiInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
    upiInput.focus();
  } else {
    window.location.href = '/upi#analyzer-section';
  }
};

window.toggleHeaderAlerts = function() {
  const popover = document.getElementById('header-alerts-dropdown');
  if (popover) {
    popover.classList.toggle('hidden');
  }
  const userPopover = document.getElementById('header-user-dropdown');
  if (userPopover) {
    userPopover.classList.add('hidden');
  }
};

window.toggleUserProfile = function() {
  const userPopover = document.getElementById('header-user-dropdown');
  if (userPopover) {
    userPopover.classList.toggle('hidden');
  }
  const alertsPopover = document.getElementById('header-alerts-dropdown');
  if (alertsPopover) {
    alertsPopover.classList.add('hidden');
  }
};

window.handleSignOut = async function() {
  try {
    const res = await fetch('/api/auth/logout', { method: 'POST' });
    const data = await res.json();
    if (data.success) {
      showToast('Signed out successfully.', 'info');
      setTimeout(() => { window.location.href = '/login'; }, 500);
    }
  } catch (err) {
    showToast('Error signing out.', 'error');
  }
};
