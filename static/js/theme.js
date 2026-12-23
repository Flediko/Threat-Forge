/* ThreatForge persistent Light / Dark theme toggle */
(function () {
    const STORAGE_KEY = 'tf-theme';

    function getTheme() {
        return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
    }

    function syncButtons(theme) {
        const isDark = theme === 'dark';
        const label = isDark ? 'Light mode' : 'Dark mode';
        const actionLabel = isDark ? 'Switch to light mode' : 'Switch to dark mode';

        document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
            btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
            btn.setAttribute('aria-label', actionLabel);
            btn.setAttribute('title', actionLabel);
            const textEl = btn.querySelector('[data-theme-label]');
            if (textEl) textEl.textContent = label;
        });
    }

    function applyTheme(theme, persist) {
        const next = theme === 'dark' ? 'dark' : 'light';
        document.documentElement.dataset.theme = next;
        if (persist) {
            try {
                window.localStorage.setItem(STORAGE_KEY, next);
            } catch (e) {
                /* ignore storage restrictions */
            }
        }
        syncButtons(next);
        window.dispatchEvent(new CustomEvent('tf:themechange', { detail: { theme: next } }));
    }

    document.addEventListener('click', function (event) {
        const btn = event.target.closest('[data-theme-toggle]');
        if (!btn) return;
        const next = getTheme() === 'dark' ? 'light' : 'dark';
        applyTheme(next, true);
    });

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            syncButtons(getTheme());
        });
    } else {
        syncButtons(getTheme());
    }

    window.ThreatForgeTheme = {
        get: getTheme,
        set: function (theme) { applyTheme(theme, true); },
        toggle: function () { applyTheme(getTheme() === 'dark' ? 'light' : 'dark', true); }
    };
})();
