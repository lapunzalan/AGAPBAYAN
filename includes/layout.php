<?php
declare(strict_types=1);

function render_header(string $pageTitle = 'AGAPBAYAN'): void
{
    $user = current_user() ?? ['name' => 'Staff', 'role' => 'health_worker'];
    $role = $user['role'] ?? 'health_worker';
    $isAdmin = ($role === 'admin');
    $currentScript = basename($_SERVER['PHP_SELF'] ?? '');
    $currentTab = $_GET['tab'] ?? '';

    if (empty($_SESSION['notif_csrf'])) {
        $_SESSION['notif_csrf'] = bin2hex(random_bytes(32));
    }

    $navItems = [
        ['label' => 'Dashboard', 'href' => 'index.php', 'icon' => 'fa-chart-line', 'active' => $currentScript === 'index.php' && ($currentTab === '' || $currentTab === 'overview')],
        ['label' => 'Community Reports', 'href' => 'health-reports.php', 'icon' => 'fa-notes-medical', 'active' => $currentScript === 'health-reports.php'],
       // ['label' => 'Illness Mapping', 'href' => 'index.php?tab=map', 'icon' => 'fa-map-location-dot', 'active' => $currentScript === 'index.php' && $currentTab === 'map'],
        ['label' => 'Inventory', 'href' => 'inventory.php', 'icon' => 'fa-boxes-stacked', 'active' => $currentScript === 'inventory.php'],
        ['label' => 'Health Services', 'href' => 'community.php?tab=services', 'icon' => 'fa-stethoscope', 'active' => $currentScript === 'community.php' && ($currentTab === '' || $currentTab === 'services')],
        ['label' => 'Announcements', 'href' => 'community.php?tab=announcements', 'icon' => 'fa-bullhorn', 'active' => $currentScript === 'community.php' && $currentTab === 'announcements'],
        ['label' => 'Summary Reports', 'href' => 'index.php?tab=summary', 'icon' => 'fa-file-lines', 'active' => $currentScript === 'index.php' && $currentTab === 'summary'],
    ];

    $adminItems = [];
    if ($isAdmin) {
        $adminItems[] = ['label' => 'User Management', 'href' => 'admin.php?tab=users', 'icon' => 'fa-users-gear', 'active' => $currentScript === 'admin.php' && $currentTab === 'users'];
    }
    $adminItems[] = ['label' => 'Settings', 'href' => 'admin.php?tab=profile', 'icon' => 'fa-gear', 'active' => $currentScript === 'admin.php' && ($currentTab === '' || $currentTab === 'profile')];

    $initial = strtoupper(mb_substr((string) ($user['name'] ?? 'U'), 0, 1, 'UTF-8'));
    $picPath = $user['profile_picture'] ?? '';
    $hasPic = $picPath !== '' && strpos($picPath, 'uploads/profile/') === 0 && is_file(dirname(__DIR__) . '/' . $picPath);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= htmlspecialchars($pageTitle) ?> | AGAPBAYAN</title>
    <link rel="icon" type="image/png" href="assets/images/san-francisco-logo.png">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<div class="app-shell">
    <aside class="sidebar" id="sidebar">
        <div class="brand-box">
            <img src="assets/images/san-francisco-logo.png" alt="Barangay San Francisco logo" width="42" height="42" style="border-radius:50%;object-fit:cover;background:#fff;padding:2px;flex-shrink:0;">
            <div>
                <strong>AGAPBAYAN</strong>
                <small>BARANGAY SAN FRANCISCO</small>
            </div>
        </div>

        <nav class="side-nav">
            <span class="nav-label">MAIN MENU</span>
            <?php foreach ($navItems as $item): ?>
                <a class="nav-item <?= $item['active'] ? 'active' : '' ?>" href="<?= htmlspecialchars($item['href']) ?>">
                    <i class="fa-solid <?= htmlspecialchars($item['icon']) ?>"></i>
                    <span><?= htmlspecialchars($item['label']) ?></span>
                </a>
            <?php endforeach; ?>

            <span class="nav-label">ADMINISTRATION</span>
            <?php foreach ($adminItems as $item): ?>
                <a class="nav-item <?= $item['active'] ? 'active' : '' ?>" href="<?= htmlspecialchars($item['href']) ?>">
                    <i class="fa-solid <?= htmlspecialchars($item['icon']) ?>"></i>
                    <span><?= htmlspecialchars($item['label']) ?></span>
                </a>
            <?php endforeach; ?>
        </nav>

        <div class="sidebar-foot">
            <a class="nav-item logout-link" href="login.php?logout=1">
                <i class="fa-solid fa-right-from-bracket"></i>
                <span>Sign out</span>
            </a>
        </div>
    </aside>

    <div class="main-wrap">
        <header class="topbar">
            <button type="button" class="menu-toggle" id="menuToggle" aria-label="Toggle menu">
                <i class="fa-solid fa-bars"></i>
            </button>

            <div class="topbar-date" id="liveDate"></div>

            <div class="topbar-actions">
                <div class="notif-wrap" id="notificationWrapper">
                    <button type="button" class="notif-btn" id="notificationToggle" aria-label="Notifications" aria-expanded="false">
                        <i class="fa-regular fa-bell"></i>
                        <span class="notif-badge" id="notificationBadge" hidden>0</span>
                    </button>
                    <div class="notif-dropdown" id="notificationDropdown" hidden>
                        <div class="notif-head">
                            <div>
                                <strong>Notifications</strong>
                                <small id="notificationCount" style="display:block;font-size:11px;color:#78847e;">Loading...</small>
                            </div>
                            <button type="button" id="markAllNotificationsRead">Mark all read</button>
                        </div>
                        <div class="notif-list" id="notificationList">
                            <p class="notif-empty">Loading notifications...</p>
                        </div>
                    </div>
                </div>

                <a href="admin.php?tab=profile" class="user-chip">
                    <?php if ($hasPic): ?>
                        <img src="<?= htmlspecialchars($picPath) ?>" alt="Avatar" class="user-avatar-img">
                    <?php else: ?>
                        <span class="user-avatar"><?= htmlspecialchars($initial) ?></span>
                    <?php endif; ?>
                    <div>
                        <b><?= htmlspecialchars((string) ($user['name'] ?? 'Staff')) ?></b>
                        <small><?= htmlspecialchars(ucwords(str_replace('_', ' ', $role))) ?></small>
                    </div>
                </a>
            </div>
        </header>

        <main class="content">
<?php
}

function render_footer(): void
{
?>
        </main>
    </div>
</div>

<script>
    window.APP_BASE_URL = <?= json_encode(rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\')) ?>;
    window.notificationCsrf = <?= json_encode($_SESSION['notif_csrf'] ?? '') ?>;
</script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="assets/js/app.js"></script>
<script src="assets/js/notifications.js"></script>
</body>
</html>
<?php
}