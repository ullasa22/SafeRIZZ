/**
 * SafeRIZZ - Community Scam Reporting & Watchlist Controller
 * Powers live table filtering, real-time database queries, and fraud reporting submissions.
 */

document.addEventListener('DOMContentLoaded', () => {
  const tableBody = document.getElementById('watchlist-tbody');
  const searchInput = document.getElementById('watchlist-search');
  const categorySelect = document.getElementById('watchlist-category');
  const refreshBtn = document.getElementById('watchlist-refresh-btn');
  const loadingState = document.getElementById('watchlist-loading');
  const emptyState = document.getElementById('watchlist-empty');
  const reportForm = document.getElementById('report-fraud-form');
  const reportBtn = document.getElementById('report-submit-btn');

  let debounceTimer = null;

  // Fetch watchlist data
  async function loadWatchlist(query = '', category = 'All') {
    if (!tableBody) return;

    if (loadingState) loadingState.classList.remove('hidden');
    if (emptyState) emptyState.classList.add('hidden');
    tableBody.innerHTML = '';

    try {
      const url = `/api/watchlist?q=${encodeURIComponent(query)}&category=${encodeURIComponent(category)}`;
      const res = await fetch(url);
      const data = await res.json();

      if (loadingState) loadingState.classList.add('hidden');

      if (data.success && data.data && data.data.length > 0) {
        renderTableRows(data.data);
      } else {
        if (emptyState) emptyState.classList.remove('hidden');
      }
    } catch (err) {
      if (loadingState) loadingState.classList.add('hidden');
      console.error('Failed to load watchlist:', err);
      showToast('Error loading community watchlist.', 'error');
    }
  }

  // Render rows
  function renderTableRows(records) {
    tableBody.innerHTML = '';

    records.forEach(item => {
      const tr = document.createElement('tr');

      // Severity styling
      let sevClass = 'pill-info';
      if (item.severity === 'CRITICAL') sevClass = 'pill-critical';
      else if (item.severity === 'HIGH') sevClass = 'pill-high';
      else if (item.severity === 'MEDIUM') sevClass = 'pill-medium';

      const amountFormatted = item.amount_reported > 0 
        ? '₹' + new Intl.NumberFormat('en-IN').format(item.amount_reported)
        : '₹0';

      tr.innerHTML = `
        <td>
          <div class="vpa-cell">${escapeHtml(item.upi_id)}</div>
          ${item.phone_number ? `<div class="vpa-phone-sub">📞 ${escapeHtml(item.phone_number)}</div>` : ''}
        </td>
        <td>
          <span style="font-size: 0.82rem; font-weight: 600; color: #111827;">${escapeHtml(item.category)}</span>
        </td>
        <td>
          <span style="font-size: 0.78rem; background: #f3f4f6; padding: 0.2rem 0.5rem; border-radius: 4px; color: #374151;">${escapeHtml(item.source_channel)}</span>
        </td>
        <td>
          <span style="font-weight: 700; color: var(--danger-crimson);">${item.report_count} reports</span>
        </td>
        <td>
          <span class="severity-pill ${sevClass}">${item.severity || 'HIGH'}</span>
        </td>
        <td style="font-weight: 700; color: #111827;">
          ${amountFormatted}
        </td>
        <td>
          <div style="display: flex; gap: 0.4rem; align-items: center;">
            <button type="button" class="btn-table-check" onclick="populateAnalyzer('${escapeHtml(item.upi_id)}')">
              Inspect →
            </button>
            <button type="button" class="btn-table-check" style="background:#fee2e2; color:#b91c1c; border-color:#fca5a5;" onclick="deleteReport(${item.id})" title="Dismiss / Clear this report">
              ✕
            </button>
          </div>
        </td>
      `;

      tableBody.appendChild(tr);
    });
  }

  // Delete individual report helper
  window.deleteReport = async function(reportId) {
    if (!confirm('Are you sure you want to dismiss / clear this report?')) return;
    try {
      const res = await fetch(`/api/report/${reportId}`, { method: 'DELETE' });
      const data = await res.json();
      if (data.success) {
        showToast('Report dismissed successfully.', 'success');
        loadWatchlist();
        if (typeof loadDashboardStats === 'function') loadDashboardStats();
      } else {
        showToast(data.error || 'Failed to delete report.', 'error');
      }
    } catch (e) {
      showToast('Error deleting report.', 'error');
    }
  };

  // Clear all reports handler
  const clearAllBtn = document.getElementById('watchlist-clear-all-btn');
  if (clearAllBtn) {
    clearAllBtn.addEventListener('click', async () => {
      if (!confirm('Clear all reported fraud records from the database?')) return;
      try {
        const res = await fetch('/api/clear-watchlist', { method: 'POST' });
        const data = await res.json();
        if (data.success) {
          showToast(data.message || 'All reported records cleared.', 'success');
          loadWatchlist();
          if (typeof loadDashboardStats === 'function') loadDashboardStats();
        } else {
          showToast(data.error || 'Failed to clear records.', 'error');
        }
      } catch (e) {
        showToast('Connection error while clearing reports.', 'error');
      }
    });
  }

  // Reset seed handler
  const resetBtn = document.getElementById('watchlist-reset-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', async () => {
      try {
        const res = await fetch('/api/reset-watchlist', { method: 'POST' });
        const data = await res.json();
        if (data.success) {
          showToast('Watchlist reset to initial verified records.', 'info');
          loadWatchlist();
          if (typeof loadDashboardStats === 'function') loadDashboardStats();
        }
      } catch (e) {
        showToast('Error resetting records.', 'error');
      }
    });
  }

  // Search input debounce
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        loadWatchlist(searchInput.value.trim(), categorySelect ? categorySelect.value : 'All');
      }, 250);
    });
  }

  // Category change
  if (categorySelect) {
    categorySelect.addEventListener('change', () => {
      loadWatchlist(searchInput ? searchInput.value.trim() : '', categorySelect.value);
    });
  }

  // Refresh button
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      if (searchInput) searchInput.value = '';
      if (categorySelect) categorySelect.value = 'All';
      loadWatchlist('', 'All');
      showToast('Watchlist refreshed with latest entries.', 'info');
    });
  }

  // Handle Report Form Submit
  if (reportForm) {
    reportForm.addEventListener('submit', async (e) => {
      e.preventDefault();

      const upi_id = document.getElementById('report-upi').value.trim();
      const phone_number = document.getElementById('report-phone').value.trim();
      const category = document.getElementById('report-category').value;
      const source_channel = document.getElementById('report-channel').value;
      const amount = parseFloat(document.getElementById('report-amount').value) || 0;
      const description = document.getElementById('report-desc').value.trim();

      if (!upi_id) {
        showToast('Please enter the fraudulent UPI ID.', 'error');
        return;
      }

      const originalBtnText = reportBtn.innerHTML;
      reportBtn.disabled = true;
      reportBtn.innerHTML = `
        <div class="spinner" style="width: 16px; height: 16px; border-width: 2px;"></div>
        <span>Logging Report...</span>
      `;

      try {
        const res = await fetch('/api/report', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            upi_id,
            phone_number,
            category,
            source_channel,
            amount,
            description
          })
        });

        const data = await res.json();

        if (data.success) {
          showToast('Scam handle successfully reported to the community registry!', 'success');
          reportForm.reset();

          // Refresh watchlist and dashboard stats
          loadWatchlist();
          if (typeof loadDashboardStats === 'function') {
            loadDashboardStats();
          }

          // Scroll back to watchlist table
          const watchlistSection = document.getElementById('watchlist');
          if (watchlistSection) {
            watchlistSection.scrollIntoView({ behavior: 'smooth' });
          }
        } else {
          showToast(data.error || 'Failed to submit report.', 'error');
        }
      } catch (err) {
        console.error(err);
        showToast('Connection error while logging report.', 'error');
      } finally {
        reportBtn.disabled = false;
        reportBtn.innerHTML = originalBtnText;
      }
    });
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g, 
      tag => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        "'": '&#39;',
        '"': '&quot;'
      }[tag] || tag)
    );
  }

  // Initial load
  loadWatchlist();
});
