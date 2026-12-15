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
        ['label' => 'Dashboard', 'hint' => 'Overview of health activity and the area map', 'href' => 'index.php', 'icon' => 'fa-chart-line', 'active' => $currentScript === 'index.php' && ($currentTab === '' || $currentTab === 'overview')],
        ['label' => 'Health Reports', 'hint' => 'Record and search resident health visits', 'href' => 'health-reports.php', 'icon' => 'fa-notes-medical', 'active' => $currentScript === 'health-reports.php'],
        ['label' => 'Residents', 'hint' => 'Find and register barangay residents', 'href' => 'community.php?tab=residents', 'icon' => 'fa-users', 'active' => $currentScript === 'community.php' && $currentTab === 'residents'],
        ['label' => 'Medicine & Supplies', 'hint' => 'Check stock, expiry dates and record items given out', 'href' => 'inventory.php', 'icon' => 'fa-boxes-stacked', 'active' => $currentScript === 'inventory.php'],
        ['label' => 'Health Services', 'hint' => 'Services the health center offers to residents', 'href' => 'community.php?tab=services', 'icon' => 'fa-stethoscope', 'active' => $currentScript === 'community.php' && ($currentTab === '' || $currentTab === 'services')],
        ['label' => 'Announcements', 'hint' => 'Post updates that residents see on the public page', 'href' => 'community.php?tab=announcements', 'icon' => 'fa-bullhorn', 'active' => $currentScript === 'community.php' && $currentTab === 'announcements'],
    ];

    if (!$isAdmin) {
        $navItems[] = ['label' => 'Summary Reports', 'hint' => 'Totals for reports, services and stock (view only)', 'href' => 'summary.php', 'icon' => 'fa-file-lines', 'active' => $currentScript === 'summary.php'];
    }

    $adminItems = [];
    if ($isAdmin) {
        $adminItems[] = ['label' => 'Admin Console', 'hint' => 'Summary reports, staff accounts and the audit log', 'href' => 'admin.php', 'icon' => 'fa-user-shield', 'active' => $currentScript === 'admin.php'];
    }

    $settingsActive = $currentScript === 'settings.php';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="assets/vendor/bootstrap/bootstrap.min.css">
    <title><?= htmlspecialchars($pageTitle) ?> | AGAPBAYAN</title>
    <link rel="icon" type="image/png" href="assets/images/san-francisco-logo.png">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<a class="skip-link" href="#mainContent">Skip to main content</a>
<div class="app-shell d-flex">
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
                <a class="nav-item <?= $item['active'] ? 'active' : '' ?>" href="<?= htmlspecialchars($item['href']) ?>" title="<?= htmlspecialchars($item['hint'] ?? '') ?>"<?= $item['active'] ? ' aria-current="page"' : '' ?>>
                    <i class="fa-solid <?= htmlspecialchars($item['icon']) ?>"></i>
                    <span><?= htmlspecialchars($item['label']) ?></span>
                </a>
            <?php endforeach; ?>

            <?php if ($adminItems): ?>
                <span class="nav-label">ADMINISTRATION</span>
                <?php foreach ($adminItems as $item): ?>
                    <a class="nav-item <?= $item['active'] ? 'active' : '' ?>" href="<?= htmlspecialchars($item['href']) ?>" title="<?= htmlspecialchars($item['hint'] ?? '') ?>"<?= $item['active'] ? ' aria-current="page"' : '' ?>>
                        <i class="fa-solid <?= htmlspecialchars($item['icon']) ?>"></i>
                        <span><?= htmlspecialchars($item['label']) ?></span>
                    </a>
                <?php endforeach; ?>
            <?php endif; ?>
        </nav>

        <div class="sidebar-foot">
            <a class="nav-item <?= $settingsActive ? 'active' : '' ?>" href="settings.php?tab=details" title="Your name, email and password">
                <i class="fa-solid fa-user"></i>
                <span>My Profile<small style="display:block;font-size:11px;opacity:.75;font-weight:400;"><?= htmlspecialchars((string) ($user['name'] ?? $user['full_name'] ?? 'Staff')) ?> · <?= $isAdmin ? 'Admin' : 'Health Worker' ?></small></span>
            </a>
            <a class="nav-item logout-link" href="login.php?logout=1" title="End your session on this device">
                <i class="fa-solid fa-right-from-bracket"></i>
                <span>Sign out</span>
            </a>
        </div>
    </aside>

    <div class="main-wrap flex-grow-1">
        <header class="topbar">
            <button type="button" class="menu-toggle" id="menuToggle" aria-controls="sidebar" aria-expanded="false" aria-label="Toggle menu">
                <i class="fa-solid fa-bars"></i>
            </button>

            <div class="topbar-title"><strong><?= htmlspecialchars($pageTitle) ?></strong><span class="topbar-date" id="liveDate"></span></div>

            <div class="topbar-actions">
                <div class="notif-wrap" id="notificationWrapper">
                    <button type="button" class="notif-btn" id="notificationToggle" aria-label="Notifications" title="Notifications" aria-expanded="false">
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
            </div>
        </header>

        <main class="content" id="mainContent" tabindex="-1">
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
<script src="assets/js/app.js"></script>
<script src="assets/js/notifications.js"></script>
<script src="assets/vendor/bootstrap/bootstrap.bundle.min.js"></script>
</body>
</html>
<?php
}