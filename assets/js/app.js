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
    const dateEl = document.getElementById('todayDate');
    if (dateEl) {
        dateEl.textContent = new Intl.DateTimeFormat('en-PH', {
            month: 'short',
            day: 'numeric',
            year: 'numeric'
        }).format(new Date());
    }

    const sidebar = document.getElementById('sidebar');
    const toggle = document.getElementById('menuToggle');

    if (toggle) {
        toggle.addEventListener('click', () => {
            if (sidebar) sidebar.classList.toggle('open');
        });
    }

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
        }
    });

    const search = document.getElementById('tableSearch');
    if (search) {
        search.addEventListener('input', () => {
            const query = search.value.toLowerCase();
            document.querySelectorAll('table.searchable tbody tr').forEach(row => {
                row.style.display = row.innerText.toLowerCase().includes(query)
                    ? ''
                    : 'none';
            });
        });
    }
});

document.addEventListener('DOMContentLoaded', () => {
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

    const analytics = window.analyticsData;
    [
        ['analyticsBar', 'bar', analytics?.types, analytics?.typeValues],
        ['areaChart', 'bar', analytics?.areas, analytics?.areaValues],
        ['monthlyChart', 'line', analytics?.months, analytics?.monthValues]
    ].forEach(([id, type, labels, values]) => {
        const element = document.getElementById(id);
        if (!element) return;

        new Chart(element, {
            type,
            data: {
                labels: labels || [],
                datasets: [{
                    label: 'Records',
                    data: values || [],
                    backgroundColor: type === 'line'
                        ? 'rgba(15,118,110,.12)'
                        : palette,
                    borderColor: type === 'line' ? '#0f766e' : 'transparent',
                    borderWidth: type === 'line' ? 2 : 0,
                    borderRadius: 7,
                    fill: type === 'line',
                    tension: 0.35
                }]
            },
            options: { ...baseOptions, maintainAspectRatio: false }
        });
    });
});

const purokBoundaries = {
    'Purok 1': [
        [14.038016, 121.190532], [14.03735, 121.188366],
        [14.034977, 121.188216], [14.032895, 121.189567],
        [14.032062, 121.190876], [14.030251, 121.191476],
        [14.028836, 121.192205], [14.029647, 121.19345],
        [14.029981, 121.194222], [14.02921, 121.19493],
        [14.030438, 121.196066], [14.032, 121.19523],
        [14.034082, 121.194737], [14.035455, 121.194458],
        [14.036205, 121.194329], [14.037162, 121.194543]
    ],
    'Purok 2': [
        [14.043508, 121.18904], [14.042384, 121.185522],
        [14.039469, 121.187045], [14.037835, 121.187914],
        [14.038137, 121.189995], [14.038616, 121.191593],
        [14.038095, 121.192579], [14.037346, 121.193427],
        [14.037783, 121.194639], [14.039573, 121.193952],
        [14.040958, 121.192579], [14.042602, 121.191882],
        [14.043633, 121.191496], [14.04381, 121.190413]
    ],
    'Purok 3': [
        [14.051574, 121.186026], [14.050752, 121.184331],
        [14.049544, 121.184525], [14.048847, 121.183238],
        [14.046099, 121.183645], [14.045194, 121.184814],
        [14.043414, 121.185007], [14.042644, 121.185415],
        [14.043591, 121.189007], [14.044111, 121.19082],
        [14.045048, 121.192043], [14.048087, 121.191506],
        [14.050897, 121.19052], [14.052042, 121.187549],
        [14.051792, 121.186712]
    ]
};

function getRiskStyle(total, maxTotal) {
    const ratio = maxTotal > 0 ? total / maxTotal : 0;
    if (ratio >= 0.67) {
        return { level: 'High Risk', color: '#c0392b', fillOpacity: 0.45 };
    }
    if (ratio >= 0.34) {
        return { level: 'Moderate Risk', color: '#d97706', fillOpacity: 0.35 };
    }
    return { level: 'Low Risk', color: '#0f766e', fillOpacity: 0.25 };
}

function addPurokMap(id) {
    const container = document.getElementById(id);
    if (!container || container._leaflet_id || !window.L) return;

    const map = L.map(id, { zoomControl: true, scrollWheelZoom: false });
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        attribution: '&copy; OpenStreetMap contributors',
        maxZoom: 19
    }).addTo(map);

    const reports = window.purokData || {};
    const allPuroks = Array.from(new Set([
        ...Object.keys(purokBoundaries),
        ...Object.keys(reports)
    ]));
    const maxTotal = Math.max(
        0,
        ...allPuroks.map(purok => Number(reports[purok] || 0))
    );

    const layers = [];

    allPuroks.forEach((purok, idx) => {
        const total = Number(reports[purok] || 0);
        const risk = getRiskStyle(total, maxTotal);
        const points = purokBoundaries[purok];

        if (Array.isArray(points) && points.length >= 3) {
            const polygon = L.polygon(points, {
                color: risk.color,
                fillColor: risk.color,
                fillOpacity: risk.fillOpacity,
                weight: 3
            }).addTo(map);

            polygon.bindPopup(`
                <div style="min-width:165px">
                    <strong style="color:${risk.color};font-size:15px">${window.escapeHtml(purok)}</strong>
                    <br><span>Risk Level: <strong>${window.escapeHtml(risk.level)}</strong></span>
                    <br><span>Community Reports: <strong>${total.toLocaleString()}</strong></span>
                </div>
            `);
            polygon.bindTooltip(purok, {
                permanent: true,
                direction: 'center',
                className: 'purok-label',
                interactive: false
            });
            layers.push(polygon);
        } else {
            const fallbackLatLng = [14.041 + (idx * 0.002), 121.189];
            const marker = L.circleMarker(fallbackLatLng, {
                radius: 10,
                color: risk.color,
                fillColor: risk.color,
                fillOpacity: 0.65,
                weight: 2
            }).addTo(map);

            marker.bindPopup(`
                <div style="min-width:165px">
                    <strong style="color:${risk.color};font-size:15px">${window.escapeHtml(purok)}</strong>
                    <br><span>Risk Level: <strong>${window.escapeHtml(risk.level)}</strong></span>
                    <br><span>Community Reports: <strong>${total.toLocaleString()}</strong></span>
                </div>
            `);
            marker.bindTooltip(purok, { permanent: true, direction: 'top' });
            layers.push(marker);
        }
    });

    const group = L.featureGroup(layers);
    if (group.getBounds().isValid()) {
        map.fitBounds(group.getBounds(), { padding: [25, 25] });
    }
    setTimeout(() => map.invalidateSize(), 200);
}

document.addEventListener('DOMContentLoaded', () => {
    addPurokMap('dashboardMap');
    addPurokMap('fullMap');
});