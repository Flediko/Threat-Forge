/**
 * ThreatForge — Dashboard Widget Customization
 * ==============================================
 * Enables drag-and-drop reordering, accessible Up/Down move buttons,
 * show/hide toggles, and Reset to Default on any [data-widget-board],
 * persisted server-side to /api/user/dashboard-layout/.
 */
(function () {
    const GRIP_SVG = '<svg class="tf-icon tf-icon-sm" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="9" cy="6" r="1.5"></circle><circle cx="15" cy="6" r="1.5"></circle><circle cx="9" cy="12" r="1.5"></circle><circle cx="15" cy="12" r="1.5"></circle><circle cx="9" cy="18" r="1.5"></circle><circle cx="15" cy="18" r="1.5"></circle></svg>';
    const UP_SVG = '<svg class="tf-icon tf-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="18 15 12 9 6 15"></polyline></svg>';
    const DOWN_SVG = '<svg class="tf-icon tf-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>';

    function getCsrfToken() {
        if (typeof window.getCookie === 'function') {
            return window.getCookie('csrftoken');
        }
        const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    function readInitialLayout(board) {
        const scriptId = board.dataset.layoutScript || 'dashboard-layout-data';
        const el = document.getElementById(scriptId);
        if (!el) return { order: [], hidden: [] };
        try {
            const parsed = JSON.parse(el.textContent || '{}');
            return {
                order: Array.isArray(parsed.order) ? parsed.order : [],
                hidden: Array.isArray(parsed.hidden) ? parsed.hidden : []
            };
        } catch (err) {
            return { order: [], hidden: [] };
        }
    }

    function initBoard(board) {
        const dashboard = board.dataset.widgetBoard;
        if (!dashboard) return;

        const bar = document.querySelector(`[data-customize-bar="${dashboard}"]`);
        const triggers = Array.from(document.querySelectorAll(`[data-customize-board="${dashboard}"]`));
        const statusEl = bar ? bar.querySelector('[data-customize-status]') : null;
        const resetBtn = bar ? bar.querySelector('[data-customize-reset]') : null;
        const doneBtn = bar ? bar.querySelector('[data-customize-done]') : null;

        let hiddenSet = new Set();
        let dragEl = null;

        function getWidgets() {
            return Array.from(board.querySelectorAll(':scope > [data-widget-id]'));
        }

        function setStatus(message, isError) {
            if (!statusEl) return;
            statusEl.textContent = message;
            statusEl.classList.toggle('is-error', Boolean(isError));
        }

        function applyLayout(layout) {
            const byId = new Map();
            getWidgets().forEach((el) => byId.set(el.dataset.widgetId, el));

            (layout.order || []).forEach((id) => {
                const el = byId.get(id);
                if (el) board.appendChild(el);
            });

            hiddenSet = new Set(layout.hidden || []);
            getWidgets().forEach((el) => {
                el.classList.toggle('tf-widget-user-hidden', hiddenSet.has(el.dataset.widgetId));
            });
            syncControls();
        }

        function ensureWidgetBars() {
            getWidgets().forEach((widget) => {
                if (widget.querySelector(':scope > .tf-widget-bar')) return;
                const id = widget.dataset.widgetId;
                const title = widget.dataset.widgetTitle || id;

                const handleBar = document.createElement('div');
                handleBar.className = 'tf-widget-bar';
                handleBar.innerHTML = `
                    <span class="tf-widget-handle" aria-hidden="true">${GRIP_SVG}</span>
                    <span class="tf-widget-bar-title"></span>
                    <div class="tf-widget-bar-actions">
                        <button type="button" class="tf-widget-ctrl" data-widget-move="up" aria-label="Move ${title} up" title="Move up">${UP_SVG}</button>
                        <button type="button" class="tf-widget-ctrl" data-widget-move="down" aria-label="Move ${title} down" title="Move down">${DOWN_SVG}</button>
                        <button type="button" class="tf-widget-ctrl tf-widget-vis-btn" data-widget-toggle-vis aria-label="Toggle visibility for ${title}">Hide</button>
                    </div>
                `;
                handleBar.querySelector('.tf-widget-bar-title').textContent = title;
                widget.insertBefore(handleBar, widget.firstChild);

                handleBar.querySelector('[data-widget-move="up"]').addEventListener('click', () => moveWidget(widget, -1));
                handleBar.querySelector('[data-widget-move="down"]').addEventListener('click', () => moveWidget(widget, 1));
                handleBar.querySelector('[data-widget-toggle-vis]').addEventListener('click', () => toggleVisibility(widget));

                widget.addEventListener('dragstart', (e) => {
                    if (!board.classList.contains('is-customizing')) {
                        e.preventDefault();
                        return;
                    }
                    dragEl = widget;
                    widget.classList.add('is-dragging');
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('text/plain', id);
                });

                widget.addEventListener('dragend', () => {
                    if (dragEl) dragEl.classList.remove('is-dragging');
                    dragEl = null;
                    getWidgets().forEach((w) => w.classList.remove('is-drag-over'));
                });

                widget.addEventListener('dragover', (e) => {
                    if (!dragEl || dragEl === widget || !board.classList.contains('is-customizing')) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = 'move';
                    widget.classList.add('is-drag-over');
                });

                widget.addEventListener('dragleave', () => {
                    widget.classList.remove('is-drag-over');
                });

                widget.addEventListener('drop', (e) => {
                    if (!dragEl || dragEl === widget || !board.classList.contains('is-customizing')) return;
                    e.preventDefault();
                    widget.classList.remove('is-drag-over');
                    const widgets = getWidgets();
                    const fromIdx = widgets.indexOf(dragEl);
                    const toIdx = widgets.indexOf(widget);
                    if (fromIdx < toIdx) {
                        board.insertBefore(dragEl, widget.nextSibling);
                    } else {
                        board.insertBefore(dragEl, widget);
                    }
                    syncControls();
                    saveLayout(false);
                });
            });
        }

        function syncControls() {
            const widgets = getWidgets();
            widgets.forEach((widget, idx) => {
                const upBtn = widget.querySelector(':scope > .tf-widget-bar [data-widget-move="up"]');
                const downBtn = widget.querySelector(':scope > .tf-widget-bar [data-widget-move="down"]');
                const visBtn = widget.querySelector(':scope > .tf-widget-bar [data-widget-toggle-vis]');
                if (upBtn) upBtn.disabled = idx === 0;
                if (downBtn) downBtn.disabled = idx === widgets.length - 1;
                if (visBtn) {
                    const isHidden = hiddenSet.has(widget.dataset.widgetId);
                    visBtn.textContent = isHidden ? 'Show' : 'Hide';
                    visBtn.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
                }
            });
        }

        function moveWidget(widget, delta) {
            const widgets = getWidgets();
            const idx = widgets.indexOf(widget);
            const targetIdx = idx + delta;
            if (targetIdx < 0 || targetIdx >= widgets.length) return;
            if (delta < 0) {
                board.insertBefore(widget, widgets[targetIdx]);
            } else {
                board.insertBefore(widget, widgets[targetIdx].nextSibling);
            }
            syncControls();
            saveLayout(false);
        }

        function toggleVisibility(widget) {
            const id = widget.dataset.widgetId;
            if (hiddenSet.has(id)) {
                hiddenSet.delete(id);
                widget.classList.remove('tf-widget-user-hidden');
            } else {
                hiddenSet.add(id);
                widget.classList.add('tf-widget-user-hidden');
            }
            syncControls();
            saveLayout(false);
        }

        async function saveLayout(reset) {
            setStatus(reset ? 'Resetting layout…' : 'Saving layout…', false);
            const order = getWidgets().map((w) => w.dataset.widgetId);
            const hidden = Array.from(hiddenSet);
            try {
                const res = await fetch('/api/user/dashboard-layout/', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify(
                        reset
                            ? { dashboard, reset: true }
                            : { dashboard, order, hidden }
                    )
                });
                const json = await res.json();
                if (!res.ok || !json.ok) {
                    setStatus(json.error || 'Could not save layout', true);
                    return;
                }
                if (reset && json.layout) {
                    applyLayout(json.layout);
                    setStatus('Default layout restored', false);
                } else {
                    setStatus('Layout saved', false);
                }
            } catch (err) {
                setStatus('Network error while saving layout', true);
            }
        }

        function setCustomizing(active) {
            ensureWidgetBars();
            board.classList.toggle('is-customizing', active);
            getWidgets().forEach((widget) => {
                widget.setAttribute('draggable', active ? 'true' : 'false');
            });
            if (bar) bar.hidden = !active;
            triggers.forEach((btn) => btn.setAttribute('aria-pressed', active ? 'true' : 'false'));
            if (active) {
                syncControls();
                setStatus('Drag widgets or use arrows to rearrange', false);
            }
        }

        triggers.forEach((btn) => {
            btn.addEventListener('click', () => {
                setCustomizing(!board.classList.contains('is-customizing'));
            });
        });

        doneBtn?.addEventListener('click', () => setCustomizing(false));
        resetBtn?.addEventListener('click', () => saveLayout(true));

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && board.classList.contains('is-customizing')) {
                setCustomizing(false);
            }
        });

        applyLayout(readInitialLayout(board));
    }

    function initAll() {
        document.querySelectorAll('[data-widget-board]').forEach(initBoard);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initAll);
    } else {
        initAll();
    }
})();
