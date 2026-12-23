/**
 * ThreatForge — Saved Views Controller (History & Admin)
 * ======================================================
 * Remembers filter, sort, tab, density, and layout preferences server-side
 * via /api/user/saved-views/.
 */
(function () {
    function getCsrfToken() {
        if (typeof window.getCookie === 'function') {
            return window.getCookie('csrftoken');
        }
        const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    function readJson(id, fallback) {
        const el = document.getElementById(id);
        if (!el) return fallback;
        try {
            return JSON.parse(el.textContent || '');
        } catch (err) {
            return fallback;
        }
    }

    function initHistorySavedViews(bar) {
        const openBtn = bar.querySelector('[data-sv-open-form]');
        const form = bar.querySelector('[data-sv-form]');
        const cancelBtn = bar.querySelector('[data-sv-cancel]');
        const nameInput = bar.querySelector('[data-sv-name]');
        const defaultCheck = bar.querySelector('[data-sv-default]');
        const statusEl = bar.querySelector('[data-sv-status]');
        const setDefaultBtn = bar.querySelector('[data-sv-make-default]');
        const deleteBtn = bar.querySelector('[data-sv-delete]');
        const activeId = bar.dataset.activeViewId || '';

        const setStatus = (msg, isError) => {
            if (!statusEl) return;
            statusEl.textContent = msg;
            statusEl.classList.toggle('is-error', Boolean(isError));
            statusEl.hidden = !msg;
        };

        const initialTab = bar.dataset.initialTab || 'list';
        const initialTrendTarget = bar.dataset.initialTrendTarget || '';
        if (initialTrendTarget) {
            const sel = document.getElementById('trend-target-select');
            if (sel && Array.from(sel.options).some((o) => o.value === initialTrendTarget)) {
                sel.value = initialTrendTarget;
            }
        }
        if (initialTab !== 'list' && typeof window.switchHistTab === 'function') {
            window.switchHistTab(initialTab);
        }

        function getActiveTab() {
            if (document.getElementById('hist-tab-trend')?.classList.contains('active')) return 'trend';
            if (document.getElementById('hist-tab-compare')?.classList.contains('active')) return 'compare';
            return 'list';
        }

        function captureHistoryState() {
            const filterForm = document.getElementById('history-filter-form');
            const fd = filterForm ? new FormData(filterForm) : new FormData();
            return {
                q: String(fd.get('q') || '').trim(),
                grade: String(fd.get('grade') || '').trim(),
                min_high: fd.get('min_high') ? 1 : 0,
                sort: String(fd.get('sort') || 'newest'),
                density: String(fd.get('density') || 'comfortable'),
                page_size: Number(fd.get('page_size') || 20),
                tab: getActiveTab(),
                trend_target: String(document.getElementById('trend-target-select')?.value || '')
            };
        }

        openBtn?.addEventListener('click', () => {
            if (!form) return;
            form.hidden = !form.hidden;
            if (!form.hidden && nameInput) nameInput.focus();
        });

        cancelBtn?.addEventListener('click', () => {
            if (form) form.hidden = true;
            setStatus('', false);
        });

        form?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const name = (nameInput?.value || '').trim();
            if (!name) {
                setStatus('Enter a view name.', true);
                return;
            }
            try {
                const res = await fetch('/api/user/saved-views/', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                    body: JSON.stringify({
                        scope: 'history',
                        action: 'save',
                        name,
                        is_default: Boolean(defaultCheck?.checked),
                        state: captureHistoryState()
                    })
                });
                const json = await res.json();
                if (!res.ok || !json.ok) {
                    setStatus(json.error || 'Could not save view.', true);
                    return;
                }
                const id = json.saved_view?.id;
                window.location.href = id ? `/history/?view_id=${encodeURIComponent(id)}` : '/history/';
            } catch (err) {
                setStatus('Network error while saving view.', true);
            }
        });

        setDefaultBtn?.addEventListener('click', async () => {
            if (!activeId) return;
            const isAlready = setDefaultBtn.dataset.isDefault === 'true';
            try {
                const res = await fetch('/api/user/saved-views/', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                    body: JSON.stringify({
                        scope: 'history',
                        action: 'set_default',
                        id: isAlready ? '' : activeId
                    })
                });
                if (res.ok) window.location.reload();
            } catch (err) {
                setStatus('Could not update default view.', true);
            }
        });

        deleteBtn?.addEventListener('click', async () => {
            if (!activeId || !window.confirm('Delete this saved view?')) return;
            try {
                const res = await fetch('/api/user/saved-views/', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                    body: JSON.stringify({ scope: 'history', action: 'delete', id: activeId })
                });
                if (res.ok) window.location.href = '/history/?reset=1';
            } catch (err) {
                setStatus('Could not delete view.', true);
            }
        });
    }

    function initAdminSavedViews(bar) {
        const listEl = bar.querySelector('[data-sv-list]');
        const openBtn = bar.querySelector('[data-sv-open-form]');
        const form = bar.querySelector('[data-sv-form]');
        const cancelBtn = bar.querySelector('[data-sv-cancel]');
        const nameInput = bar.querySelector('[data-sv-name]');
        const defaultCheck = bar.querySelector('[data-sv-default]');
        const statusEl = bar.querySelector('[data-sv-status]');
        const densitySel = bar.querySelector('[data-sv-density]');
        const setDefaultBtn = bar.querySelector('[data-sv-make-default]');
        const deleteBtn = bar.querySelector('[data-sv-delete]');

        let views = readJson('saved-views-data', []);
        let activeId = '';

        const setStatus = (msg, isError) => {
            if (!statusEl) return;
            statusEl.textContent = msg;
            statusEl.classList.toggle('is-error', Boolean(isError));
            statusEl.hidden = !msg;
        };

        function getCurrentAdminView() {
            const activeSection = document.querySelector('.admin-view.active');
            return activeSection ? activeSection.id.replace('admin-view-', '') : 'overview';
        }

        function applyDensity(density) {
            const isCompact = density === 'compact';
            document.querySelectorAll('.admin-table').forEach((tbl) => {
                tbl.classList.toggle('is-compact', isCompact);
            });
            if (densitySel) densitySel.value = isCompact ? 'compact' : 'comfortable';
        }

        function captureAdminState() {
            const view = getCurrentAdminView();
            const searchInput = document.querySelector(`#admin-view-${view} .admin-search`);
            const board = document.getElementById('admin-widget-board');
            const order = board ? Array.from(board.querySelectorAll(':scope > [data-widget-id]')).map((el) => el.dataset.widgetId) : [];
            const hidden = board ? Array.from(board.querySelectorAll(':scope > .tf-widget-user-hidden')).map((el) => el.dataset.widgetId) : [];
            return {
                view,
                search: searchInput ? searchInput.value.trim() : '',
                density: densitySel ? densitySel.value : 'comfortable',
                database_table: document.getElementById('database-table-select')?.value || 'scans',
                dashboard_layout: { order, hidden }
            };
        }

        function applyAdminView(v) {
            if (!v || !v.state) return;
            activeId = v.id;
            const st = v.state;
            if (typeof window.setAdminView === 'function' && st.view) {
                window.setAdminView(st.view);
            }
            applyDensity(st.density || 'comfortable');
            if (st.database_table) {
                const dbSel = document.getElementById('database-table-select');
                if (dbSel && dbSel.value !== st.database_table) {
                    dbSel.value = st.database_table;
                    dbSel.dispatchEvent(new Event('change'));
                }
            }
            if (typeof st.search === 'string') {
                const searchInput = document.querySelector(`#admin-view-${st.view || 'overview'} .admin-search`);
                if (searchInput) {
                    searchInput.value = st.search;
                    searchInput.dispatchEvent(new Event('input'));
                }
            }
            renderChips();
            setStatus(`Applied "${v.name}"`, false);
        }

        function renderChips() {
            if (!listEl) return;
            listEl.innerHTML = '';
            views.forEach((v) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'tf-view-chip' + (v.id === activeId ? ' is-active' : '') + (v.is_default ? ' is-default' : '');
                btn.textContent = (v.is_default ? '★ ' : '') + v.name;
                btn.addEventListener('click', () => applyAdminView(v));
                listEl.appendChild(btn);
            });
            const active = views.find((v) => v.id === activeId);
            if (setDefaultBtn) {
                setDefaultBtn.hidden = !active;
                if (active) {
                    setDefaultBtn.textContent = active.is_default ? 'Unset default' : 'Set default';
                    setDefaultBtn.dataset.isDefault = active.is_default ? 'true' : 'false';
                }
            }
            if (deleteBtn) deleteBtn.hidden = !active;
        }

        densitySel?.addEventListener('change', () => applyDensity(densitySel.value));

        openBtn?.addEventListener('click', () => {
            if (!form) return;
            form.hidden = !form.hidden;
            if (!form.hidden && nameInput) nameInput.focus();
        });

        cancelBtn?.addEventListener('click', () => {
            if (form) form.hidden = true;
            setStatus('', false);
        });

        form?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const name = (nameInput?.value || '').trim();
            if (!name) {
                setStatus('Enter a view name.', true);
                return;
            }
            try {
                const res = await fetch('/api/user/saved-views/', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                    body: JSON.stringify({
                        scope: 'admin',
                        action: 'save',
                        name,
                        is_default: Boolean(defaultCheck?.checked),
                        state: captureAdminState()
                    })
                });
                const json = await res.json();
                if (!res.ok || !json.ok) {
                    setStatus(json.error || 'Could not save view.', true);
                    return;
                }
                views = json.views || [];
                activeId = json.saved_view?.id || '';
                if (nameInput) nameInput.value = '';
                if (defaultCheck) defaultCheck.checked = false;
                form.hidden = true;
                renderChips();
                setStatus(`Saved "${name}"`, false);
            } catch (err) {
                setStatus('Network error while saving view.', true);
            }
        });

        setDefaultBtn?.addEventListener('click', async () => {
            if (!activeId) return;
            const isAlready = setDefaultBtn.dataset.isDefault === 'true';
            const res = await fetch('/api/user/saved-views/', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                body: JSON.stringify({ scope: 'admin', action: 'set_default', id: isAlready ? '' : activeId })
            });
            const json = await res.json();
            if (res.ok && json.ok) {
                views = json.views || [];
                renderChips();
                setStatus(isAlready ? 'Default cleared' : 'Default view updated', false);
            }
        });

        deleteBtn?.addEventListener('click', async () => {
            if (!activeId || !window.confirm('Delete this saved view?')) return;
            const res = await fetch('/api/user/saved-views/', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                body: JSON.stringify({ scope: 'admin', action: 'delete', id: activeId })
            });
            const json = await res.json();
            if (res.ok && json.ok) {
                views = json.views || [];
                activeId = '';
                renderChips();
                setStatus('View deleted', false);
            }
        });

        renderChips();
        const urlView = new URLSearchParams(window.location.search).get('view');
        if (!urlView) {
            const def = views.find((v) => v.is_default);
            if (def) applyAdminView(def);
        }
    }

    function initAll() {
        document.querySelectorAll('[data-saved-views="history"]').forEach(initHistorySavedViews);
        document.querySelectorAll('[data-saved-views="admin"]').forEach(initAdminSavedViews);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initAll);
    } else {
        initAll();
    }
})();
