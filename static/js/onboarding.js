/**
 * ThreatForge — First-Run Onboarding Wizard Controller
 * ====================================================
 * Guides new users through authorization scope, default scan intensity,
 * starting target selection, and launching their first audit.
 */
(function () {
    const MODE_LABELS = {
        low: 'Low (Passive — 4 engines)',
        mid: 'Balanced (Standard — 8 engines)',
        high: 'Deep (Full — all 9 engines)'
    };

    function getCsrfToken() {
        if (typeof window.getCookie === 'function') {
            return window.getCookie('csrftoken');
        }
        const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    function initOnboarding() {
        const modal = document.getElementById('tf-onboarding-modal');
        if (!modal) return;

        const panes = Array.from(modal.querySelectorAll('[data-onboard-step]'));
        const dots = Array.from(modal.querySelectorAll('[data-onboard-dot]'));
        const btnBack = modal.querySelector('[data-onboard-back]');
        const btnNext = modal.querySelector('[data-onboard-next]');
        const btnFinish = modal.querySelector('[data-onboard-finish]');
        const btnSkip = modal.querySelector('[data-onboard-skip]');
        const closeButtons = Array.from(modal.querySelectorAll('[data-onboard-close]'));
        const modeCards = Array.from(modal.querySelectorAll('[data-onboard-mode]'));
        const targetButtons = Array.from(modal.querySelectorAll('[data-onboard-target]'));
        const targetInput = document.getElementById('onboard-target-input');
        const summaryMode = document.getElementById('onboard-summary-mode');
        const summaryTarget = document.getElementById('onboard-summary-target');

        const totalSteps = panes.length;
        let currentStep = 1;
        let selectedMode = modal.dataset.defaultMode || 'mid';
        if (!MODE_LABELS[selectedMode]) selectedMode = 'mid';
        let selectedTarget = '';
        let previousFocus = null;

        // Apply saved default scan mode to the underlying scanner on page load
        if (selectedMode !== 'mid' && typeof window.selectScanMode === 'function') {
            window.selectScanMode(selectedMode);
        }

        function syncModeUI() {
            modeCards.forEach((card) => {
                const isSelected = card.dataset.onboardMode === selectedMode;
                card.classList.toggle('is-selected', isSelected);
                card.setAttribute('aria-checked', isSelected ? 'true' : 'false');
            });
        }

        function syncTargetUI() {
            targetButtons.forEach((btn) => {
                const isSelected = btn.dataset.onboardTarget === selectedTarget && selectedTarget !== '';
                btn.classList.toggle('is-selected', isSelected);
                btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
            });
        }

        function updateSummary() {
            if (summaryMode) summaryMode.textContent = MODE_LABELS[selectedMode] || MODE_LABELS.mid;
            if (summaryTarget) {
                summaryTarget.textContent = selectedTarget.trim() || 'Not set yet (enter on scanner page)';
            }
        }

        function renderStep(step) {
            currentStep = Math.max(1, Math.min(totalSteps, step));
            panes.forEach((pane) => {
                const isCurrent = Number(pane.dataset.onboardStep) === currentStep;
                pane.hidden = !isCurrent;
                pane.classList.toggle('is-active', isCurrent);
            });
            dots.forEach((dot) => {
                const idx = Number(dot.dataset.onboardDot);
                dot.classList.toggle('is-active', idx === currentStep);
                dot.classList.toggle('is-done', idx < currentStep);
                if (idx === currentStep) {
                    dot.setAttribute('aria-current', 'step');
                } else {
                    dot.removeAttribute('aria-current');
                }
            });
            if (btnBack) btnBack.hidden = currentStep <= 1;
            if (btnNext) btnNext.hidden = currentStep >= totalSteps;
            if (btnFinish) btnFinish.hidden = currentStep < totalSteps;
            if (currentStep === totalSteps) updateSummary();
        }

        function openWizard() {
            previousFocus = document.activeElement;
            syncModeUI();
            syncTargetUI();
            renderStep(1);
            modal.hidden = false;
            document.body.classList.add('tf-modal-open');
            const firstFocusable = modal.querySelector('button:not([hidden]), input:not([hidden])');
            if (firstFocusable) {
                window.setTimeout(() => firstFocusable.focus(), 20);
            }
        }

        function closeModalOnly() {
            modal.hidden = true;
            document.body.classList.remove('tf-modal-open');
            if (previousFocus && typeof previousFocus.focus === 'function') {
                previousFocus.focus();
            }
        }

        async function persistCompletion(applyChoices) {
            if (typeof window.selectScanMode === 'function') {
                window.selectScanMode(selectedMode);
            }
            if (applyChoices && selectedTarget.trim()) {
                const scannerTarget = document.getElementById('target-url');
                if (scannerTarget) {
                    scannerTarget.value = selectedTarget.trim();
                    scannerTarget.dispatchEvent(new Event('input', { bubbles: true }));
                }
                if (typeof window.toggleScanBtn === 'function') {
                    window.toggleScanBtn();
                }
            }

            closeModalOnly();

            try {
                await fetch('/api/user/onboarding/', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify({
                        completed: true,
                        default_scan_mode: selectedMode
                    })
                });
            } catch (err) {
                /* keep UI responsive even if preference save fails offline */
            }

            if (applyChoices) {
                const authCheck = document.getElementById('auth-check');
                const scannerTarget = document.getElementById('target-url');
                if (selectedTarget.trim() && authCheck) {
                    authCheck.focus();
                } else if (scannerTarget) {
                    scannerTarget.focus();
                }
                if (typeof window.showToast === 'function') {
                    window.showToast('Setup complete! Confirm authorization when ready to scan.', 'success');
                }
            }
        }

        modeCards.forEach((card) => {
            card.addEventListener('click', () => {
                selectedMode = card.dataset.onboardMode || 'mid';
                syncModeUI();
                if (typeof window.selectScanMode === 'function') {
                    window.selectScanMode(selectedMode);
                }
            });
        });

        targetButtons.forEach((btn) => {
            btn.addEventListener('click', () => {
                selectedTarget = btn.dataset.onboardTarget || '';
                if (targetInput) targetInput.value = selectedTarget;
                syncTargetUI();
            });
        });

        targetInput?.addEventListener('input', () => {
            selectedTarget = targetInput.value;
            syncTargetUI();
        });

        btnBack?.addEventListener('click', () => renderStep(currentStep - 1));
        btnNext?.addEventListener('click', () => renderStep(currentStep + 1));
        btnFinish?.addEventListener('click', () => persistCompletion(true));
        btnSkip?.addEventListener('click', () => persistCompletion(false));
        closeButtons.forEach((el) => el.addEventListener('click', () => persistCompletion(false)));

        document.querySelectorAll('[data-open-onboarding]').forEach((trigger) => {
            trigger.addEventListener('click', (e) => {
                e.preventDefault();
                openWizard();
            });
        });

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && !modal.hidden) {
                e.stopPropagation();
                persistCompletion(false);
            }
        });

        window.openOnboardingWizard = openWizard;

        const params = new URLSearchParams(window.location.search);
        if (modal.dataset.autoOpen === 'true' || params.get('onboarding') === '1') {
            openWizard();
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initOnboarding);
    } else {
        initOnboarding();
    }
})();
