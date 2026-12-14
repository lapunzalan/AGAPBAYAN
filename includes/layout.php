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
    <style>
        /* Layout Shell & Sidebar Alignment Fix */
        .app-shell {
            display: flex;
            min-height: 100vh;
            width: 100%;
        }
        .app-shell .sidebar {
            position: fixed;
            top: 0;
            left: 0;
            bottom: 0;
            width: 260px;
            background: #142d23;
            color: #e6efe9;
            display: flex;
            flex-direction: column;
            padding: 20px 14px;
            z-index: 1000;
            overflow-y: auto;
        }
        .brand-box {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 6px 10px 20px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
            margin-bottom: 16px;
        }
        .brand-logo {
            width: 40px;
            height: 40px;
            border-radius: 11px;
            background: rgba(255, 255, 255, 0.12);
            color: #dfba83;
            display: grid;
            place-items: center;
            font-size: 18px;
            flex: none;
        }
        .brand-box strong {
            display: block;
            color: #ffffff;
            font: 800 16px/1.1 "Manrope", sans-serif;
            letter-spacing: 0.4px;
        }
        .brand-box small {
            display: block;
            color: #a9bdb1;
            font-size: 9px;
            font-weight: 700;
            letter-spacing: 1px;
            margin-top: 3px;
        }
        .side-nav {
            display: flex;
            flex-direction: column;
            gap: 4px;
            flex: 1;
        }
        .nav-label {
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 1.2px;
            color: #8fa698;
            padding: 12px 12px 4px;
        }
        .side-nav .nav-item,
        .sidebar-foot .nav-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 14px;
            border-radius: 10px;
            color: #d4e2d9;
            font-size: 13.5px;
            font-weight: 500;
            text-decoration: none;
            transition: background 0.15s, color 0.15s;
        }
        .side-nav .nav-item:hover,
        .sidebar-foot .nav-item:hover {
            background: rgba(255, 255, 255, 0.08);
            color: #ffffff;
        }
        .side-nav .nav-item.active {
            background: rgba(255, 255, 255, 0.14);
            color: #ffffff;
            font-weight: 700;
        }
        .side-nav .nav-item.active i {
            color: #dfba83;
        }
        .sidebar-foot {
            padding-top: 14px;
            margin-top: 14px;
            border-top: 1px solid rgba(255, 255, 255, 0.1);
        }
        .main-wrap {
            flex: 1;
            margin-left: 260px;
            min-width: 0;
            display: flex;
            flex-direction: column;
            min-height: 100vh;
        }
        .topbar {
            height: 68px;
            background: #ffffff;
            border-bottom: 1px solid #e3e8e2;
            padding: 0 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            position: sticky;
            top: 0;
            z-index: 900;
        }
        .menu-toggle {
            display: none;
            background: none;
            border: 1px solid #d8e0d8;
            border-radius: 8px;
            width: 38px;
            height: 38px;
            cursor: pointer;
            color: #26342f;
        }
        .topbar-date {
            font-size: 13px;
            font-weight: 600;
            color: #66756e;
        }
        .topbar-actions {
            display: flex;
            align-items: center;
            gap: 16px;
            margin-left: auto;
        }
        .notif-wrap {
            position: relative;
        }
        .notif-btn {
            width: 40px;
            height: 40px;
            border-radius: 10px;
            border: 1px solid #dfe6df;
            background: #f8faf8;
            color: #26342f;
            display: grid;
            place-items: center;
            cursor: pointer;
            position: relative;
        }
        .notif-badge {
            position: absolute;
            top: -5px;
            right: -5px;
            background: #c0392b;
            color: #fff;
            font-size: 10px;
            font-weight: 700;
            padding: 2px 6px;
            border-radius: 99px;
        }
        .notif-dropdown {
            position: absolute;
            right: 0;
            top: 48px;
            width: 340px;
            max-width: calc(100vw - 32px);
            background: #ffffff;
            border: 1px solid #dce4dc;
            border-radius: 14px;
            box-shadow: 0 18px 45px rgba(20, 45, 35, 0.16);
            z-index: 1100;
            overflow: hidden;
        }
        .notif-dropdown[hidden] {
            display: none !important;
        }
        .notif-head {
            padding: 13px 16px;
            border-bottom: 1px solid #e6ece6;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }
        .notif-head button {
            background: none;
            border: 0;
            color: #245844;
            font-size: 12px;
            font-weight: 700;
            cursor: pointer;
        }
        .notif-list {
            max-height: 340px;
            overflow-y: auto;
        }
        .notification-item {
            display: flex;
            gap: 11px;
            padding: 12px 16px;
            border-bottom: 1px solid #f0f3f0;
            text-decoration: none;
            color: #26342f;
            font-size: 12.5px;
        }
        .notification-item.unread {
            background: #f3f8f4;
        }
        .notification-icon {
            width: 32px;
            height: 32px;
            border-radius: 8px;
            background: #e6efe8;
            color: #245844;
            display: grid;
            place-items: center;
            flex: none;
        }
        .notification-content p {
            margin: 3px 0;
            color: #5b6b63;
        }
        .notification-content small {
            color: #8a9790;
            font-size: 11px;
        }
        .notif-empty, .notification-empty {
            padding: 20px;
            text-align: center;
            color: #78847e;
            font-size: 13px;
        }
        .user-chip {
            display: flex;
            align-items: center;
            gap: 10px;
            text-decoration: none;
            color: #26342f;
            padding: 5px 10px 5px 6px;
            border-radius: 12px;
            border: 1px solid #e4eae4;
            background: #fafcfa;
        }
        .user-avatar, .user-avatar-img {
            width: 34px;
            height: 34px;
            border-radius: 9px;
            object-fit: cover;
            background: #245844;
            color: #fff;
            font-weight: 700;
            font-size: 14px;
            display: grid;
            place-items: center;
        }
        .user-chip b {
            display: block;
            font-size: 13px;
            line-height: 1.2;
        }
        .user-chip small {
            display: block;
            font-size: 11px;
            color: #6d7b74;
        }
        .main-wrap > .content {
            padding: 26px 28px 40px;
            flex: 1;
        }
        @media (max-width: 960px) {
            .app-shell .sidebar {
                transform: translateX(-100%);
                transition: transform 0.2s ease;
            }
            .app-shell .sidebar.open {
                transform: translateX(0);
            }
            .main-wrap {
                margin-left: 0;
            }
            .menu-toggle {
                display: grid;
                place-items: center;
            }
        }
    </style>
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