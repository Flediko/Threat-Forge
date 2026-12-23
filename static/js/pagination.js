(() => {
    function attach(table) {
        if (table._refreshPagination) return;
        const wrap = table.closest('.admin-table-wrap, .tf-table-wrap');
        if (!wrap) return;

        const defaultSize = Number(table.dataset.pageSize) || 10;
        const sizeChoices = defaultSize < 10 ? [5, 10, 25, 50] : [10, 25, 50];
        if (!sizeChoices.includes(defaultSize)) {
            sizeChoices.push(defaultSize);
            sizeChoices.sort((a, b) => a - b);
        }

        const controls = document.createElement('div');
        controls.className = 'table-pagination';
        controls.setAttribute('aria-label', 'Table pagination');
        const summary = document.createElement('span');
        summary.className = 'table-pagination-summary';
        summary.setAttribute('aria-live', 'polite');
        const sizeLabel = document.createElement('label');
        sizeLabel.append('Rows per page ');
        const size = document.createElement('select');
        size.setAttribute('aria-label', 'Rows per page');
        sizeChoices.forEach(value => {
            const option = document.createElement('option');
            option.value = value;
            option.textContent = value;
            size.append(option);
        });
        size.value = String(defaultSize);
        sizeLabel.append(size);
        const previous = document.createElement('button');
        previous.type = 'button';
        previous.textContent = 'Previous';
        const next = document.createElement('button');
        next.type = 'button';
        next.textContent = 'Next';
        const pageLabel = document.createElement('span');
        pageLabel.className = 'table-pagination-page';
        controls.append(summary, sizeLabel, previous, pageLabel, next);
        wrap.insertAdjacentElement('afterend', controls);

        let page = 1;
        const update = () => {
            const rows = [...table.tBodies].flatMap(body => [...body.rows]);
            const records = rows.filter(row => !row.querySelector('.admin-empty-cell, .tf-empty-cell'));
            const query = (table.dataset.paginationSearch || '').trim().toLowerCase();
            const filtered = records.filter(row => !query || row.textContent.toLowerCase().includes(query));
            const pageSize = Number(size.value) || defaultSize;
            const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
            page = Math.min(page, pages);
            const start = (page - 1) * pageSize;
            const visible = new Set(filtered.slice(start, start + pageSize));
            records.forEach(row => { row.hidden = !visible.has(row); });
            rows.filter(row => !records.includes(row)).forEach(row => { row.hidden = filtered.length > 0; });
            controls.hidden = filtered.length <= pageSize && !query;
            summary.textContent = filtered.length ? `Showing ${start + 1}–${Math.min(start + pageSize, filtered.length)} of ${filtered.length}` : 'No matching records';
            pageLabel.textContent = `Page ${page} of ${pages}`;
            previous.disabled = page <= 1;
            next.disabled = page >= pages;
        };

        size.addEventListener('change', () => { page = 1; update(); });
        previous.addEventListener('click', () => { page = Math.max(1, page - 1); update(); });
        next.addEventListener('click', () => { page += 1; update(); });
        table._refreshPagination = update;
        table._resetPagination = () => { page = 1; update(); };
        update();
    }

    function attachList(list) {
        if (list._refreshPagination) return;
        const pageSize = Math.max(1, Number(list.dataset.pageSize) || 5);

        const controls = document.createElement('div');
        controls.className = 'table-pagination is-list-pagination';
        controls.setAttribute('aria-label', 'List pagination');
        const summary = document.createElement('span');
        summary.className = 'table-pagination-summary';
        summary.setAttribute('aria-live', 'polite');
        const previous = document.createElement('button');
        previous.type = 'button';
        previous.textContent = 'Previous';
        const next = document.createElement('button');
        next.type = 'button';
        next.textContent = 'Next';
        const pageLabel = document.createElement('span');
        pageLabel.className = 'table-pagination-page';
        controls.append(summary, previous, pageLabel, next);
        list.insertAdjacentElement('afterend', controls);

        let page = 1;
        const update = () => {
            const items = [...list.children].filter(el => el.tagName === 'LI' && !el.classList.contains('admin-activity-empty'));
            const pages = Math.max(1, Math.ceil(items.length / pageSize));
            page = Math.min(page, pages);
            const start = (page - 1) * pageSize;
            const visible = new Set(items.slice(start, start + pageSize));
            items.forEach(item => { item.hidden = !visible.has(item); });
            controls.hidden = items.length <= pageSize;
            summary.textContent = items.length ? `Showing ${start + 1}–${Math.min(start + pageSize, items.length)} of ${items.length}` : 'No items';
            pageLabel.textContent = `Page ${page} of ${pages}`;
            previous.disabled = page <= 1;
            next.disabled = page >= pages;
        };

        previous.addEventListener('click', () => { page = Math.max(1, page - 1); update(); });
        next.addEventListener('click', () => { page += 1; update(); });
        list._refreshPagination = update;
        list._resetPagination = () => { page = 1; update(); };
        update();
    }

    window.refreshTablePagination = table => {
        if (!table) return;
        attach(table);
        table._refreshPagination?.();
    };
    window.refreshListPagination = list => {
        if (!list) return;
        attachList(list);
        list._refreshPagination?.();
    };
    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('table[data-paginate]').forEach(window.refreshTablePagination);
        document.querySelectorAll('ol[data-paginate-list], ul[data-paginate-list]').forEach(window.refreshListPagination);
    });
})();
