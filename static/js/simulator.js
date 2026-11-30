/**
 * SafeRIZZ - "Spot the Scam" Interactive Simulator Hub Controller
 * Delivers realistic Indian cyber fraud simulation scenarios with instant feedback.
 */

document.addEventListener('DOMContentLoaded', () => {
  let scenarios = [];
  let currentIndex = 0;
  let score = 0;

  const cardContainer = document.getElementById('quiz-card-container');
  const completionCard = document.getElementById('quiz-completion-card');
  const stepText = document.getElementById('quiz-step-text');
  const scoreNum = document.getElementById('quiz-score-num');
  const progressFill = document.getElementById('quiz-progress-fill');
  const restartBtn = document.getElementById('quiz-restart-btn');

  if (!cardContainer) return;

  // Fetch scenarios from API
  async function loadScenarios() {
    try {
      const res = await fetch('/api/scenarios');
      const data = await res.json();
      if (data.success && data.scenarios) {
        scenarios = data.scenarios;
        initQuiz();
      }
    } catch (err) {
      console.error('Failed to load quiz scenarios:', err);
    }
  }

  function initQuiz() {
    currentIndex = 0;
    score = 0;
    scoreNum.textContent = '0';
    if (completionCard) completionCard.classList.add('hidden');
    if (cardContainer) cardContainer.classList.remove('hidden');
    renderCurrentScenario();
  }

  function renderCurrentScenario() {
    if (!scenarios || scenarios.length === 0) return;

    if (currentIndex >= scenarios.length) {
      showCompletion();
      return;
    }

    const current = scenarios[currentIndex];

    // Update progress bar
    stepText.textContent = `Scenario ${currentIndex + 1} of ${scenarios.length}`;
    const percent = ((currentIndex + 1) / scenarios.length) * 100;
    progressFill.style.width = `${percent}%`;

    // Urgency badge styling
    let urgencyClass = 'badge-medium';
    if (current.urgency_level === 'Critical') urgencyClass = 'badge-critical';
    else if (current.urgency_level === 'High') urgencyClass = 'badge-high';

    // Mock attachment markup
    let attachmentHtml = '';
    if (current.attachment_mock) {
      const att = current.attachment_mock;
      let attIcon = '📎';
      if (att.type === 'qr_code') attIcon = '📱';
      else if (att.type === 'order_receipt') attIcon = '🧾';
      else if (att.type === 'sms_card') attIcon = '⚡';
      else if (att.type === 'app_link') attIcon = '⬇️';

      attachmentHtml = `
        <div class="chat-attachment-box">
          <div>
            <div class="attachment-label">${attIcon} ${att.label}</div>
            <div class="attachment-sub">${att.footer}</div>
          </div>
          <span style="font-size: 0.75rem; color: var(--blue-400); font-weight: 700;">ATTACHMENT</span>
        </div>
      `;
    }

    cardContainer.innerHTML = `
      <div class="scenario-header">
        <div>
          <div class="scenario-category">${current.category}</div>
          <h3 class="scenario-title">${current.title}</h3>
        </div>
        <span class="scam-card-badge ${urgencyClass}">${current.urgency_level || 'Normal'} Urgency</span>
      </div>

      <!-- Smartphone Mock Preview -->
      <div class="phone-mock-window">
        <div class="phone-mock-sender">
          <div class="sender-avatar">
            <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg>
          </div>
          <div>
            <div class="sender-name">${current.sender}</div>
            <div class="sender-badge-tag">${current.sender_badge}</div>
          </div>
        </div>

        <div class="chat-bubble">
          ${current.message_text}
        </div>

        ${attachmentHtml}
      </div>

      <!-- Decision Buttons -->
      <div class="quiz-actions" id="quiz-decision-buttons">
        <button type="button" class="btn-choice btn-choice-safe" id="btn-choice-safe">
          <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>
          Mark as Legitimate (Safe)
        </button>
        <button type="button" class="btn-choice btn-choice-scam" id="btn-choice-scam">
          <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
          Flag as Fraud (Scam)
        </button>
      </div>

      <!-- Feedback container (hidden until choice) -->
      <div id="quiz-feedback-container" class="hidden"></div>
    `;

    // Attach click listeners
    document.getElementById('btn-choice-safe').addEventListener('click', () => handleChoice(false));
    document.getElementById('btn-choice-scam').addEventListener('click', () => handleChoice(true));
  }

  function handleChoice(userSaidScam) {
    const current = scenarios[currentIndex];
    const isActuallyScam = current.is_scam;
    const isCorrect = (userSaidScam === isActuallyScam);

    if (isCorrect) {
      score++;
      scoreNum.textContent = score;
    }

    // Disable decision buttons
    const btnContainer = document.getElementById('quiz-decision-buttons');
    if (btnContainer) btnContainer.classList.add('hidden');

    const feedbackContainer = document.getElementById('quiz-feedback-container');
    feedbackContainer.classList.remove('hidden');

    const feedbackClass = isCorrect ? 'feedback-correct' : 'feedback-incorrect';
    const textClass = isCorrect ? 'text-correct' : 'text-incorrect';
    const resultTitle = isCorrect ? 'Spot On! Correct Decision' : 'Caution: Incorrect Decision';
    const resultIcon = isCorrect 
      ? '<svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>'
      : '<svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>';

    feedbackContainer.className = `quiz-feedback-box ${feedbackClass}`;
    feedbackContainer.innerHTML = `
      <div class="feedback-title ${textClass}">
        ${resultIcon}
        <span>${resultTitle}</span>
      </div>
      <p class="feedback-explanation">
        ${current.explanation}
      </p>
      <button type="button" class="btn-next-scenario" id="btn-next-scenario">
        <span>${currentIndex + 1 < scenarios.length ? 'Next Scenario' : 'View Final Results'}</span>
        <svg class="icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
      </button>
    `;

    document.getElementById('btn-next-scenario').addEventListener('click', () => {
      currentIndex++;
      renderCurrentScenario();
    });
  }

  function showCompletion() {
    cardContainer.classList.add('hidden');
    completionCard.classList.remove('hidden');

    const finalScoreEl = document.getElementById('quiz-final-score');
    const rankBadgeEl = document.getElementById('quiz-rank-badge');
    const messageEl = document.getElementById('quiz-completion-message');

    finalScoreEl.textContent = `${score} / ${scenarios.length}`;

    if (score === 5) {
      rankBadgeEl.textContent = 'SafeRIZZ Cyber Guardian (100% Scam-Proof Defender)';
      rankBadgeEl.style.color = '#15803d';
      rankBadgeEl.style.backgroundColor = '#dcfce7';
      messageEl.textContent = 'Outstanding! You correctly identified every deceptive pattern, collect request trap, and legitimate communication.';
    } else if (score >= 4) {
      rankBadgeEl.textContent = 'Digital Sentinel (High Awareness)';
      rankBadgeEl.style.color = '#c2410c';
      rankBadgeEl.style.backgroundColor = '#ffedd5';
      messageEl.textContent = 'Great vigilance! You are well-equipped to protect yourself and your family against common Indian UPI fraud techniques.';
    } else if (score === 3) {
      rankBadgeEl.textContent = 'Cautious Citizen (Review Collect Requests)';
      rankBadgeEl.style.color = '#b45309';
      rankBadgeEl.style.backgroundColor = '#fef3c7';
      messageEl.textContent = 'Fair performance. Remember the golden rule: You NEVER enter your UPI PIN or scan a QR code to receive money.';
    } else {
      rankBadgeEl.textContent = 'Vulnerable to Social Engineering';
      rankBadgeEl.style.color = '#b91c1c';
      rankBadgeEl.style.backgroundColor = '#fee2e2';
      messageEl.textContent = 'You were tricked by high-urgency tactics or fake customer care claims. Please review our Scam Directory above!';
    }
  }

  if (restartBtn) {
    restartBtn.addEventListener('click', initQuiz);
  }

  // Start quiz loading
  loadScenarios();
});
