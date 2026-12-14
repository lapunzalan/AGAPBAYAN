(() => {
    const toggle = document.querySelector('.g-menu-toggle');
    const nav = document.getElementById('guestNav');

    if (toggle && nav) {
        nav.classList.add('menu-ready');

        toggle.addEventListener('click', () => {
            toggle.setAttribute(
                'aria-expanded',
                String(nav.classList.toggle('open'))
            );
        });
    }

    const dialog = document.getElementById('guestResourceDialog');
    const frame = document.getElementById('guestResourceFrame');
    const title = document.getElementById('guestResourceTitle');

    const pages = {
        services: 'Health Services',
        schedule: 'Service Schedules',
        announcements: 'Announcements',
        'health-info': 'Health Information',
        faq: 'FAQs',
        contact: 'Contact',
        support: 'Resident Support',
        report: 'Report a Concern',
        track: 'Report a Concern'
    };

    const search = document.getElementById('faqSearch');

    search?.addEventListener('input', () => {
        const q = search.value.trim().toLowerCase();

        document.querySelectorAll('.v2-faq').forEach(item => {
            item.hidden = !item.textContent
                .toLowerCase()
                .includes(q);
        });
    });

    let trigger;

    if (!dialog || !frame || !dialog.showModal) return;

    document.addEventListener('click', e => {
        const a = e.target.closest('a[href]');

        if (
            !a ||
            e.defaultPrevented ||
            e.button !== 0 ||
            e.ctrlKey ||
            e.metaKey ||
            e.shiftKey ||
            e.altKey
        ) return;

        const url = new URL(a.href, location.href);

        if (
            url.origin !== location.origin ||
            url.pathname !== location.pathname
        ) return;

        const page = url.searchParams.get('page');

        if (document.body.classList.contains('portal-embedded')) {
            if (Object.prototype.hasOwnProperty.call(pages, page)) {
                e.preventDefault();

                url.searchParams.set('embedded', '1');

                location.href = url.href;
            } else {
                e.preventDefault();

                window.top.location.href = url.href;
            }

            return;
        }

        if (!Object.prototype.hasOwnProperty.call(pages, page)) return;

        e.preventDefault();

        trigger = a;

        title.textContent = pages[page];
        frame.title = pages[page];

        url.searchParams.set('embedded', '1');

        frame.src = url.href;

        dialog.showModal();
    });

    document
        .getElementById('guestResourceClose')
        .addEventListener('click', () => {
            dialog.close();
        });

    dialog.addEventListener('close', () => {
        frame.src = 'about:blank';

        trigger?.focus();
    });

    frame.addEventListener('load', () => {
        try {
            const doc = frame.contentDocument;

            const current = new URL(
                frame.contentWindow.location.href
            );

            const page = current.searchParams.get('page');

            if (
                Object.prototype.hasOwnProperty.call(pages, page) &&
                current.searchParams.get('embedded') !== '1'
            ) {
                doc.body.classList.add('portal-embedded');
            }

            if (pages[page]) {
                title.textContent = pages[page];
            }

            doc?.addEventListener('keydown', e => {
                if (e.key === 'Escape') {
                    dialog.close();
                }
            });

        } catch (e) {}
    });

})();