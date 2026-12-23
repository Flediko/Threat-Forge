/**
 * ThreatForge — Global Search Command Palette (Ctrl+K / '/')
 * ==========================================================
 * Fast, keyboard-navigable search across pages, saved views, scans,
 * users (admins), and activity logs using /api/search/.
 */
(function () {
    function initGlobalSearch() {
        const modal = document.getElementById('tf-global-search-modal');
        if (!modal) return;

        const input = document.getElementById('tf-global-search-input');
        const resultsEl = document.getElementById('tf-global-search-results');
        const closeEls = Array.from(modal.querySelectorAll('[data-close-search]'));
        const triggers = Array.from(document.querySelectorAll('[data-open-search]'));

        let debounceTimer = null;
        let controller = null;
        let activeIdx = -1;
        let previousFocus = null;

        function getItems() {
            return Array.from(resultsEl.querySelectorAll('.tf-search-item'));
        }

        function setActive(index) {
            const items = getItems();
            if (!items.length) {
                activeIdx = -1;
                return;
            }
            activeIdx = (index + items.length) % items.length;
            items.forEach((el, idx) => {
                const isCurr = idx === activeIdx;
                el.classList.toggle('is-active', isCurr);
                if (isCurr) {
                    el.setAttribute('aria-selected', 'true');
                    el.scrollIntoView({ block: 'nearest' });
                } else {
                    el.removeAttribute('aria-selected');
                }
            });
        }

        function appendGroup(title, entries) {
            if (!entries || !entries.length) return 0;
            const heading = document.createElement('div');
            heading.className = 'tf-search-group-title';
            heading.textContent = title;
            resultsEl.appendChild(heading);

            entries.forEach((entry) => {
                const link = document.createElement('a');
                link.className = 'tf-search-item';
                link.href = entry.url;
                link.setAttribute('role', 'option');

                const main = document.createElement('div');
                main.className = 'tf-search-item-main';
                const label = document.createElement('span');
                label.className = 'tf-search-item-title';
                label.textContent = entry.title;
                main.appendChild(label);

                if (entry.subtitle) {
                    const sub = document.createElement('span');
                    sub.className = 'tf-search-item-sub';
                    sub.textContent = entry.subtitle;
                    main.appendChild(sub);
                }

                link.appendChild(main);

                if (entry.badge) {
                    const badge = document.createElement('span');
                    badge.className = entry.badgeClass || 'badge';
                    badge.textContent = entry.badge;
                    link.appendChild(badge);
                }

                link.addEventListener('mouseenter', () => {
                    const items = getItems();
                    setActive(items.indexOf(link));
                });

                resultsEl.appendChild(link);
            });
            return entries.length;
        }

        function renderResults(data) {
            resultsEl.innerHTML = '';
            let total = 0;

            total += appendGroup('Pages', (data.pages || []).map((p) => ({
                title: p.title,
                subtitle: p.subtitle,
                url: p.url,
                badge: 'Page'
            })));

            total += appendGroup('Saved Views', (data.saved_views || []).map((v) => ({
                title: v.name,
                subtitle: `${v.scope === 'admin' ? 'Admin' : 'History'} saved view`,
                url: v.url,
                badge: 'View'
            })));

            total += appendGroup('Scans', (data.scans || []).map((s) => ({
                title: `#${s.id} · ${s.target}`,
                subtitle: `${s.started_at} · Risk ${s.risk_score}/100`,
                url: s.url,
                badge: `Grade ${s.grade}`,
                badgeClass: `grade-pill grade-${String(s.grade || 'a').toLowerCase()}`
            })));

            total += appendGroup('Users', (data.users || []).map((u) => ({
                title: u.username,
                subtitle: `${u.email} · ${u.role}`,
                url: u.url,
                badge: u.is_active ? 'Active' : 'Disabled',
                badgeClass: u.is_active ? 'badge badge-low' : 'badge badge-high'
            })));

            total += appendGroup('Activity', (data.activity || []).map((ev) => ({
                title: ev.action_label,
                subtitle: `${ev.created_at}${ev.detail ? ' · ' + ev.detail : ''}`,
                url: ev.url,
                badge: 'Event'
            })));

            if (total === 0) {
                const empty = document.createElement('div');
                empty.className = 'tf-search-empty';
                empty.textContent = `No results found for "${data.query || ''}".`;
                resultsEl.appendChild(empty);
                activeIdx = -1;
            } else {
                setActive(0);
            }
        }

        async function runSearch(query) {
            if (controller) controller.abort();
            controller = new AbortController();
            try {
                const res = await fetch(`/api/search/?q=${encodeURIComponent(query)}`, {
                    headers: { Accept: 'application/json' },
                    signal: controller.signal
                });
                if (!res.ok) return;
                const data = await res.json();
                if (data.ok) renderResults(data);
            } catch (err) {
                if (err.name !== 'AbortError') {
                    resultsEl.innerHTML = '<div class="tf-search-empty">Search unavailable right now.</div>';
                }
            }
        }

        function openSearch() {
            if (!modal.hidden) return;
            previousFocus = document.activeElement;
            modal.hidden = false;
            document.body.classList.add('tf-modal-open');
            input.value = '';
            input.focus();
            runSearch('');
        }

        function closeSearch() {
            if (modal.hidden) return;
            modal.hidden = true;
            document.body.classList.remove('tf-modal-open');
            if (controller) controller.abort();
            if (previousFocus && typeof previousFocus.focus === 'function') {
                previousFocus.focus();
            }
        }

        triggers.forEach((btn) => btn.addEventListener('click', openSearch));
        closeEls.forEach((el) => el.addEventListener('click', closeSearch));

        input.addEventListener('input', () => {
            window.clearTimeout(debounceTimer);
            const q = input.value.trim();
            debounceTimer = window.setTimeout(() => runSearch(q), 140);
        });

        input.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActive(activeIdx + 1);
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActive(activeIdx - 1);
            } else if (e.key === 'Enter') {
                const items = getItems();
                if (activeIdx >= 0 && items[activeIdx]) {
                    e.preventDefault();
                    window.location.href = items[activeIdx].href;
                }
            }
        });

        document.addEventListener('keydown', (e) => {
            const key = e.key.toLowerCase();
            if ((e.ctrlKey || e.metaKey) && key === 'k') {
                e.preventDefault();
                if (modal.hidden) openSearch();
                else closeSearch();
                return;
            }
            if (e.key === 'Escape' && !modal.hidden) {
                e.preventDefault();
                closeSearch();
                return;
            }
            if (e.key === '/' && modal.hidden && !e.ctrlKey && !e.metaKey && !e.altKey) {
                const tag = (document.activeElement?.tagName || '').toLowerCase();
                if (['input', 'textarea', 'select'].includes(tag) || document.activeElement?.isContentEditable) {
                    return;
                }
                e.preventDefault();
                openSearch();
            }
        });

        window.openGlobalSearch = openSearch;
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initGlobalSearch);
    } else {
        initGlobalSearch();
    }
})();
