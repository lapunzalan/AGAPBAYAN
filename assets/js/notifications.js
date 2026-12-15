document.addEventListener('DOMContentLoaded', function () {

    const toggle = document.getElementById('notificationToggle');
    const dropdown = document.getElementById('notificationDropdown');
    const badge = document.getElementById('notificationBadge');
    const list = document.getElementById('notificationList');
    const count = document.getElementById('notificationCount');
    const markAll = document.getElementById('markAllNotificationsRead');

    if (!toggle || !dropdown || !badge || !list) return;

    const base = window.APP_BASE_URL || '';
    const apiUrl = base + '/api.php';

    // Alert type (from api.php) -> icon. Unknown types fall back to a bell.
    const ICONS = {
        reports: 'fa-solid fa-notes-medical',
        expiry: 'fa-solid fa-hourglass-end',
        low_stock: 'fa-solid fa-box-open'
    };
    const POLL_MS = 60000;
    let timer = null;

    function showMessage(text, className) {
        list.replaceChildren();
        const p = document.createElement('p');
        p.className = className || 'notif-empty';
        p.textContent = text;
        list.appendChild(p);
    }

    async function loadNotifications() {
        try {
            const response = await fetch(apiUrl, { cache: 'no-store' });

            if (response.status === 401) {          // session ended: stop polling instead of retrying forever
                stopPolling();
                badge.hidden = true;
                if (count) count.textContent = 'Signed out';
                showMessage('Your session has ended. Please sign in again.');
                return;
            }
            if (!response.ok) throw new Error('Request failed');

            const data = await response.json();

            if (!data.success && !Array.isArray(data.notifications)) {
                throw new Error('Unable to load');
            }

            badge.textContent = data.unread > 99 ? '99+' : data.unread;
            badge.hidden = data.unread <= 0;

            if (count) {
                count.textContent = data.unread > 0
                    ? data.unread + ' unread notifications'
                    : 'You are all caught up';
            }

            list.replaceChildren();

            if (!data.notifications.length) {
                showMessage('No notifications right now. Open reports, low stock and expiring items will show up here.');
                return;
            }

            data.notifications.forEach(notification => {
                const item = document.createElement('a');
                item.className = 'notification-item';

                if (!notification.is_read || Number(notification.is_read) === 0) {
                    item.classList.add('unread');
                }

                const icon = document.createElement('div');
                icon.className = 'notification-icon';

                const iconElement = document.createElement('i');
                iconElement.className = ICONS[notification.type] || 'fa-regular fa-bell';

                icon.appendChild(iconElement);

                const content = document.createElement('div');
                content.className = 'notification-content';

                const title = document.createElement('strong');
                title.textContent = notification.title;

                const message = document.createElement('p');
                message.textContent = notification.message;

                content.append(title, message);
                item.append(icon, content);

                item.href = notification.link || 'health-reports.php';

                item.addEventListener('click', async function (event) {
                    event.preventDefault();

                    try {
                        const body = new URLSearchParams({
                            action: 'mark_read',
                            id: notification.id,
                            csrf_token: window.notificationCsrf
                        });

                        await fetch(apiUrl, {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/x-www-form-urlencoded'
                            },
                            body: body.toString()
                        });
                    } catch (error) {
                        console.error('Unable to mark notification as read:', error);
                    }

                    window.location.href = item.href;
                });

                list.appendChild(item);
            });

        } catch (error) {
            console.error('Notification error:', error);
            showMessage('Could not load notifications. Please check your connection; this will retry automatically.');
        }
    }

    toggle.addEventListener('click', function () {
        const isHidden = dropdown.hidden;
        dropdown.hidden = !isHidden;
        toggle.setAttribute('aria-expanded', String(isHidden));

        if (isHidden) {
            loadNotifications();
        }
    });

    document.addEventListener('click', function (event) {
        if (!event.target.closest('#notificationWrapper')) {
            dropdown.hidden = true;
            toggle.setAttribute('aria-expanded', 'false');
        }
    });

    if (markAll) {
        markAll.addEventListener('click', async function () {
            const body = new URLSearchParams({
                action: 'mark_all_read',
                csrf_token: window.notificationCsrf
            });

            try {
                const response = await fetch(apiUrl, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded'
                    },
                    body: body.toString()
                });

                const data = await response.json();

                if (data.success || data.ok) {
                    loadNotifications();
                }
            } catch (error) {
                console.error('Mark all as read error:', error);
            }
        });
    }

    function startPolling() {
        if (timer === null) timer = setInterval(loadNotifications, POLL_MS);
    }

    function stopPolling() {
        if (timer !== null) {
            clearInterval(timer);
            timer = null;
        }
    }

    // Do not poll while the tab is hidden; refresh as soon as it is shown again.
    document.addEventListener('visibilitychange', function () {
        if (document.hidden) {
            stopPolling();
        } else {
            loadNotifications();
            startPolling();
        }
    });

    loadNotifications();
    startPolling();
});