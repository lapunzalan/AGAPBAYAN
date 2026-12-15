window.escapeHtml = function (value) {
    return String(value).replace(/[&<>"']/g, character => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    }[character]));
};

document.addEventListener('DOMContentLoaded', () => {
    const dateEl = document.getElementById('liveDate');
    if (dateEl) {
        const showDate = () => {
            dateEl.textContent = new Intl.DateTimeFormat('en-PH', {
                weekday: 'long',
                month: 'long',
                day: 'numeric',
                year: 'numeric'
            }).format(new Date());
        };
        showDate();
        setInterval(showDate, 60 * 60 * 1000);
    }

    const sidebar = document.getElementById('sidebar');
    const toggle = document.getElementById('menuToggle');

    if (toggle) {
        toggle.addEventListener('click', () => {
            if (sidebar) {
                toggle.setAttribute('aria-expanded', String(sidebar.classList.toggle('open')));
            }
        });
    }

    document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && sidebar && sidebar.classList.contains('open')) {
            sidebar.classList.remove('open');
            if (toggle) {
                toggle.setAttribute('aria-expanded', 'false');
                toggle.focus();
            }
        }
    });

    document.addEventListener('click', event => {
        if (
            window.innerWidth < 900 &&
            sidebar &&
            toggle &&
            sidebar.classList.contains('open') &&
            !sidebar.contains(event.target) &&
            !toggle.contains(event.target)
        ) {
            sidebar.classList.remove('open');
            toggle.setAttribute('aria-expanded', 'false');
        }
    });

    initCharts();
});

function initCharts() {
    if (!window.Chart) return;

    const palette = [
        '#0f766e',
        '#4f8f86',
        '#8ab7aa',
        '#e5a54b',
        '#7b91c7',
        '#9a83b8'
    ];

    const baseOptions = {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
            x: { grid: { display: false }, ticks: { color: '#82918d' } },
            y: {
                beginAtZero: true,
                grid: { color: '#edf1ef' },
                ticks: { precision: 0, color: '#82918d' }
            }
        }
    };

    const trend = document.getElementById('trendChart');
    if (trend) {
        new Chart(trend, {
            type: 'line',
            data: {
                labels: window.trendData?.labels || [],
                datasets: [{
                    label: 'Reports',
                    data: window.trendData?.values || [],
                    borderColor: '#0f766e',
                    backgroundColor: 'rgba(15,118,110,.10)',
                    fill: true,
                    tension: 0.38,
                    pointRadius: 4,
                    pointBackgroundColor: '#0f766e'
                }]
            },
            options: baseOptions
        });
    }

    const category = document.getElementById('categoryChart');
    if (category) {
        const data = window.categoryData || { labels: [], values: [] };
        new Chart(category, {
            type: 'doughnut',
            data: {
                labels: data.labels,
                datasets: [{
                    data: data.values,
                    backgroundColor: palette,
                    borderWidth: 3,
                    borderColor: '#fff',
                    hoverOffset: 5
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: { legend: { display: false } }
            }
        });

        const legend = document.getElementById('categoryLegend');
        if (legend) {
            legend.replaceChildren();
            data.labels.forEach((label, index) => {
                const row = document.createElement('div');
                const swatch = document.createElement('i');
                const name = document.createElement('span');
                const value = document.createElement('b');

                swatch.style.background = palette[index % palette.length];
                name.textContent = label;
                value.textContent = data.values[index];
                row.append(swatch, name, value);
                legend.appendChild(row);
            });
        }
    }
}