<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';

$page = $_GET['page'] ?? 'home';
$allowedPages = ['home', 'services', 'announcements', 'report', 'track', 'faq', 'contact', 'support'];
if (!is_string($page) || !in_array($page, $allowedPages, true)) {
    $page = 'home';
}

// Keeps the pop-up (embedded) view after form posts and redirects.
$embedQuery = (($_GET['embedded'] ?? '') === '1') ? '&embedded=1' : '';

function g_escape($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

if (empty($_SESSION['guest_csrf'])) {
    $_SESSION['guest_csrf'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['guest_csrf'];

/* =========================================================
   DATA ACCESS (public portal)
   - Public pages connect as `agap_guest`: EXECUTE on three read
     functions only, no table privileges, no write access   -> Criterion 5
   - The resident identity check is the ONLY use of
     `agap_resident_auth`, and only for that one function   -> Criterion 5
   - Every read goes through an agapbayan.fn_* function     -> Criterion 3
   - Only the data a page needs is fetched; results are
     bounded inside the functions and cached briefly        -> Criterion 2
   - DB/failover errors degrade the page instead of
     breaking it (one reconnect retry in pg_run())          -> Criterion 7
========================================================= */

/** Service category -> Font Awesome icon (fn_list_services has no icon column). */
const G_SERVICE_ICONS = [
    'Consultation'  => 'fa-stethoscope',
    'Immunization'  => 'fa-syringe',
    'Maternal Care' => 'fa-person-pregnant',
    'Child Care'    => 'fa-baby',
    'Dental'        => 'fa-tooth',
    'Nutrition'     => 'fa-apple-whole',
    'Screening'     => 'fa-clipboard-check',
    'Referral'      => 'fa-right-left',
    'Other'         => 'fa-heart-pulse',
];

/** Runs a parameterised query and returns all rows. */
function g_rows(PDO $pdo, string $sql, array $params = []): array
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
    return $rows;
}

/**
 * Short-lived cache for PUBLIC data so anonymous traffic does not hit PostgreSQL on every view.
 * Uses APCu (shared across visitors) when available, otherwise the visitor's session.
 */
function g_cached(string $key, int $ttl, callable $loader): array
{
    if (function_exists('apcu_fetch') && filter_var(ini_get('apc.enabled'), FILTER_VALIDATE_BOOLEAN)) {
        $hit = apcu_fetch('agap_guest:' . $key, $ok);
        if ($ok && is_array($hit)) {
            return $hit;
        }
        $value = $loader();
        apcu_store('agap_guest:' . $key, $value, $ttl);
        return $value;
    }

    $hit = $_SESSION['guest_cache'][$key] ?? null;
    if (is_array($hit) && ($hit['t'] ?? 0) > time() - $ttl) {
        return $hit['v'];
    }
    $value = $loader();
    $_SESSION['guest_cache'][$key] = ['t' => time(), 'v' => $value];
    return $value;
}

/** Strict Y-m-d check (rejects 2026-02-30, future dates and years before 1900). */
function g_valid_birth_date(string $value): ?string
{
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $value);
    $errors = DateTimeImmutable::getLastErrors();
    if (!$d || ($errors && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) || $d->format('Y-m-d') !== $value) {
        return null;
    }
    if ($d > new DateTimeImmutable('today') || $d < new DateTimeImmutable('1900-01-01')) {
        return null;
    }
    return $value;
}

$flashSuccess = $_SESSION['guest_flash_success'] ?? '';
$flashError   = $_SESSION['guest_flash_error'] ?? '';
$flashWarning = $_SESSION['guest_flash_warning'] ?? '';
unset($_SESSION['guest_flash_success'], $_SESSION['guest_flash_error'], $_SESSION['guest_flash_warning']);

$residentAccount = $_SESSION['guest_resident'] ?? null;

/* =========================================================
   HANDLE POST ACTIONS (RESIDENT IDENTITY CHECK / SIGN-OUT)
   This page performs no writes.
========================================================= */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token  = (string) ($_POST['csrf_token'] ?? '');
    $action = (string) ($_POST['action'] ?? '');

    if (!hash_equals($csrf, $token)) {
        $_SESSION['guest_flash_error'] = 'Your session expired. Please refresh and try again.';
        header('Location: guest.php?page=' . urlencode($page) . $embedQuery);
        exit;
    }

    // 1. Resident identity check: fn_resident_login_lookup() via agap_resident_auth
    if ($action === 'resident_lookup') {
        $lastName  = trim((string) ($_POST['last_name'] ?? ''));
        $firstName = trim((string) ($_POST['first_name'] ?? ''));
        $birthDate = g_valid_birth_date(trim((string) ($_POST['birth_date'] ?? '')));

        // Name + birth date is guessable, so throttle failed checks (5 per 15 minutes per session).
        $now   = time();
        $fails = array_values(array_filter(
            $_SESSION['guest_lookup_fails'] ?? [],
            static fn($t): bool => ($now - (int) $t) < 900
        ));
        $_SESSION['guest_lookup_fails'] = $fails;

        if ($lastName === '' || $firstName === '' || mb_strlen($lastName) > 80 || mb_strlen($firstName) > 80 || $birthDate === null) {
            $_SESSION['guest_flash_error'] = 'Enter your last name, first name and a valid date of birth.';
        } elseif (count($fails) >= 5) {
            $_SESSION['guest_flash_error'] = 'Too many attempts. Please wait a few minutes and try again.';
        } else {
            try {
                $matches = pg_run('resident_auth', static fn(PDO $pdo): array => g_rows(
                    $pdo,
                    'SELECT resident_id, full_name, purok_name
                     FROM agapbayan.fn_resident_login_lookup(:last_name, :first_name, :birth_date)',
                    [':last_name' => $lastName, ':first_name' => $firstName, ':birth_date' => $birthDate]
                ));

                // The function returns up to 2 rows so ambiguous matches can be rejected.
                if (count($matches) === 1) {
                    session_regenerate_id(true);
                    $_SESSION['guest_resident'] = [
                        'id'        => (int) $matches[0]['resident_id'],
                        'full_name' => (string) $matches[0]['full_name'],
                        'purok'     => (string) $matches[0]['purok_name'],
                    ];
                    unset($_SESSION['guest_lookup_fails']);
                    $_SESSION['guest_flash_success'] = 'Your resident record was verified.';
                } else {
                    $_SESSION['guest_lookup_fails'][] = $now;
                    $_SESSION['guest_flash_warning'] = 'No resident record was found for the details you entered. Please check your name and date of birth, or visit the health center.';
                }
            } catch (Throwable $e) {
                error_log('AGAPBAYAN Guest identity check error [' . get_class($e) . ' ' . $e->getCode() . ']: ' . $e->getMessage());
                $_SESSION['guest_flash_error'] = 'We cannot verify records right now. Please try again in a moment.';
            }
        }

        header('Location: guest.php?page=track' . $embedQuery);
        exit;
    }

    // 2. Resident sign-out
    if ($action === 'resident_logout') {
        unset($_SESSION['guest_resident']);
        $_SESSION['guest_flash_success'] = 'Signed out.';
        header('Location: guest.php?page=track' . $embedQuery);
        exit;
    }

    $_SESSION['guest_flash_error'] = 'Invalid request. Please try again.';
    header('Location: guest.php?page=' . urlencode($page) . $embedQuery);
    exit;
}

/* =========================================================
   FETCH PUBLIC DATA (only what the requested page uses)
========================================================= */
$services      = [];
$announcements = [];
$dbUnavailable = false;

try {
    if ($page === 'home') {
        // Latest 2 for the bulletin card; LIMIT is enforced inside the function.
        $announcements = g_cached('ann_home', 60, static fn(): array => pg_run('guest', static fn(PDO $pdo): array => g_rows(
            $pdo,
            'SELECT announcement_id, title, publish_at FROM agapbayan.fn_public_announcements(:lim)',
            [':lim' => 2]
        )));
    } elseif ($page === 'services') {
        $services = g_cached('services', 300, static fn(): array => pg_run('guest', static fn(PDO $pdo): array => g_rows(
            $pdo,
            'SELECT service_id, service_name, category, description FROM agapbayan.fn_list_services(true)'
        )));
    } elseif ($page === 'announcements') {
        $announcements = g_cached('ann_all', 60, static fn(): array => pg_run('guest', static fn(PDO $pdo): array => g_rows(
            $pdo,
            'SELECT announcement_id, title, body, category, publish_at FROM agapbayan.fn_public_announcements(:lim)',
            [':lim' => 50]
        )));
    }
} catch (Throwable $e) {
    error_log('AGAPBAYAN Guest data error [' . get_class($e) . ' ' . $e->getCode() . ']: ' . $e->getMessage());
    $dbUnavailable = true;
    http_response_code(503);
    header('Retry-After: 10');
}

$pageTitles = [
    'home'          => 'Home',
    'services'      => 'Health Services',
    'announcements' => 'Announcements',
    'report'        => 'Report a Concern',
    'track'         => 'Track Reports',
    'faq'           => 'FAQs',
    'contact'       => 'Contact & Location',
    'support'       => 'Resident Support',
];
?>
<!doctype html>
<html lang="en">
<head>
<link rel="stylesheet" href="assets/vendor/bootstrap/bootstrap.min.css">
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#1e4736">
    <title><?= g_escape($pageTitles[$page] ?? 'Resident Portal') ?> | AGAPBAYAN</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body class="guest-page <?= $page === 'home' ? 'design-four-home' : '' ?><?= (($_GET['embedded'] ?? '') === '1' && in_array($page, ['services','announcements','faq','contact','support','report','track'], true)) ? ' portal-embedded' : '' ?>">

<div class="g-topbar">
    <div class="g-topbar-inner">
        <span><i class="fa-solid fa-location-dot"></i> Barangay San Francisco, Santo Tomas, Batangas</span>
        <span><i class="fa-solid fa-circle-info"></i> Public information &mdash; no account needed</span>
    </div>
</div>

<header class="g-header">
    <div class="g-nav-wrap">
        <a href="guest.php?page=home" class="g-brand">
            <img class="g-brand-logo" src="assets/images/san-francisco-logo.png" alt="Barangay San Francisco logo" width="58" height="58">
            <span>
                <span class="g-brand-title">AGAP<span>BAYAN</span></span>
                <small>Community Health Information</small>
            </span>
        </a>

        <div class="g-nav-right" id="guestNav">
            <a href="login.php?staff=1" class="g-exit-btn" title="For barangay health staff only">
                <i class="fa-solid fa-arrow-right-from-bracket"></i>
                <span>Staff Login</span>
            </a>
        </div>
    </div>
</header>

<dialog id="guestResourceDialog" class="guest-resource-dialog" aria-labelledby="guestResourceTitle">
    <div class="resource-dialog-head"><div><span>AGAPBAYAN · RESIDENT RESOURCES</span><h2 id="guestResourceTitle">Community resources</h2></div><button type="button" id="guestResourceClose" aria-label="Close pop-up"><i class="fa-solid fa-xmark" aria-hidden="true"></i></button></div>
    <iframe id="guestResourceFrame" title="Community resource" src="about:blank"></iframe>
</dialog>
<main class="g-main">
    <?php if ($flashSuccess !== ''): ?>
        <div class="g-alert g-alert-success" role="status">
            <i class="fa-solid fa-circle-check"></i>
            <span><?= g_escape($flashSuccess) ?></span>
        </div>
    <?php endif; ?>

    <?php if ($flashError !== ''): ?>
        <div class="g-alert g-alert-error" role="alert">
            <i class="fa-solid fa-circle-exclamation"></i>
            <span><?= g_escape($flashError) ?></span>
        </div>
    <?php endif; ?>

    <?php if ($flashWarning !== ''): ?>
        <div class="g-alert g-alert-warning" role="alert">
            <i class="fa-solid fa-triangle-exclamation"></i>
            <span><?= g_escape($flashWarning) ?></span>
        </div>
    <?php endif; ?>

    <?php if ($dbUnavailable): ?>
        <div class="g-alert g-alert-error" role="alert">
            <i class="fa-solid fa-circle-exclamation"></i>
            <span>Some information is temporarily unavailable. Please try again in a moment.</span>
        </div>
    <?php endif; ?>

    <?php
    /* =========================================================
       PAGE 1: HOME (MATCHES IMAGE 1 LAYOUT)
    ========================================================= */
    if ($page === 'home') {
    ?>
        <section class="g-home-top home-feature-grid">
            <div class="g-hero-soft community-welcome">
                <span class="g-eyebrow guest-eyebrow">YOUR BARANGAY · YOUR HEALTH</span>
                <h1>Better health begins with a <span>connected community.</span></h1>
                <p>Access local health services, schedules and community updates in one place.</p>
            </div>

            <aside class="g-bulletin-card home-bulletin">
                <span class="g-eyebrow guest-eyebrow">COMMUNITY BULLETIN</span>
                <h2><i class="fa-solid fa-bullhorn"></i> Latest Announcements</h2>

                <?php if (!empty($announcements)): ?>
                    <?php foreach (array_slice($announcements, 0, 2) as $ann): ?>
                        <div class="g-bulletin-item bulletin-item">
                            <small><?= date('M d, Y', strtotime((string) $ann['publish_at'])) ?></small>
                            <strong><?= g_escape($ann['title']) ?></strong>
                        </div>
                    <?php endforeach; ?>
                <?php else: ?>
                    <div class="g-bulletin-item bulletin-item">
                        <strong><?= $dbUnavailable ? 'Announcements temporarily unavailable' : 'No published announcements yet' ?></strong>
                    </div>
                <?php endif; ?>

                <a href="guest.php?page=announcements<?= $embedQuery ?>" class="g-bulletin-link guest-view-all">
                    View all announcements <i class="fa-solid fa-arrow-right"></i>
                </a>
            </aside>
        </section>

        <div class="g-resources-head">
            <span class="g-eyebrow guest-eyebrow">RESIDENT RESOURCES</span>
            <h2>How can we help you?</h2>
            <p>Choose a resource to get started.</p>
        </div>

        <section class="g-grid-4 home-resource-grid">
            <a href="guest.php?page=services<?= $embedQuery ?>" class="g-resource-card">
                <span class="g-icon-badge tool-icon"><i class="fa-solid fa-stethoscope"></i></span>
                <h3>Health Services</h3>
                <p>Services offered by the health center</p>
                <span class="g-explore-link resource-open">Explore <i class="fa-solid fa-arrow-right"></i></span>
            </a>

            <a href="guest.php?page=announcements<?= $embedQuery ?>" class="g-resource-card">
                <span class="g-icon-badge tool-icon"><i class="fa-solid fa-bullhorn"></i></span>
                <h3>Announcements</h3>
                <p>Community updates and health information</p>
                <span class="g-explore-link resource-open">Explore <i class="fa-solid fa-arrow-right"></i></span>
            </a>

            <a href="guest.php?page=report<?= $embedQuery ?>" class="g-resource-card">
                <span class="g-icon-badge tool-icon"><i class="fa-solid fa-clipboard-list"></i></span>
                <h3>Report a Concern</h3>
                <p>How to reach the health center (online form coming soon)</p>
                <span class="g-explore-link resource-open">Explore <i class="fa-solid fa-arrow-right"></i></span>
            </a>

            <a href="guest.php?page=support<?= $embedQuery ?>" class="g-resource-card">
                <span class="g-icon-badge tool-icon"><i class="fa-solid fa-circle-question"></i></span>
                <h3>Resident Support</h3>
                <p>FAQs, contact and location</p>
                <span class="g-explore-link resource-open">Explore <i class="fa-solid fa-arrow-right"></i></span>
            </a>
        </section>

    <?php
    /* =========================================================
       PAGE 2: HEALTH SERVICES DIRECTORY & SCHEDULE
    ========================================================= */
    } elseif ($page === 'services') {
    ?>
        <div class="g-section-head">
            <div>
                <span class="g-eyebrow guest-eyebrow">PUBLIC DIRECTORY</span>
                <p>Browse primary care, maternal, immunization, and wellness services.</p>
            </div>
            <div style="display:flex;gap:10px;flex-wrap:wrap;">
                
                <input class="form-control" type="search" id="guestSvcSearch" aria-label="Search services" placeholder="Search services, e.g. immunization" style="padding:9px 12px;border:1px solid var(--line);border-radius:9px;background:#fff;">
                <select class="form-select" id="guestSvcStatus" aria-label="Filter by category" style="padding:9px 12px;border:1px solid var(--line);border-radius:9px;background:#fff;">
                    <option value="">All categories</option>
                    <?php foreach (array_unique(array_column($services, 'category')) as $cat): ?>
                        <option value="<?= g_escape($cat) ?>"><?= g_escape($cat) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>

        <div class="g-grid-3" id="guestSvcGrid">
            <?php foreach ($services as $svc): ?>
                <article class="g-card svc-item" data-category="<?= g_escape($svc['category']) ?>">
                    <div style="display:flex;justify-content:space-between;align-items:center;">
                        <span class="g-icon-badge tool-icon"><i class="fa-solid <?= g_escape(G_SERVICE_ICONS[$svc['category']] ?? 'fa-heart-pulse') ?>"></i></span>
                        <span class="g-pill"><?= g_escape($svc['category']) ?></span>
                    </div>
                    <h3><?= g_escape($svc['service_name']) ?></h3>
                    <p><?= g_escape($svc['description']) ?></p>
                    <small style="color:var(--green);font-weight:600;margin-top:auto;"><i class="fa-regular fa-clock"></i> Mon&ndash;Fri, 8:00 AM &ndash; 5:00 PM</small>
                </article>
            <?php endforeach; ?>
            <?php if (empty($services)): ?>
                <div class="g-card g-empty"><p><?= $dbUnavailable ? 'Services could not be loaded.' : 'No health services listed yet.' ?></p></div>
            <?php endif; ?>
        </div>

        <script>
        (() => {
            const search = document.getElementById('guestSvcSearch');
            const filter = document.getElementById('guestSvcStatus');
            const run = () => {
                const q = (search?.value || '').toLowerCase();
                const st = filter?.value || '';
                document.querySelectorAll('#guestSvcGrid .svc-item').forEach(card => {
                    const match = card.textContent.toLowerCase().includes(q) && (!st || card.dataset.category === st);
                    card.style.display = match ? '' : 'none';
                });
            };
            search?.addEventListener('input', run);
            filter?.addEventListener('change', run);
        })();
        </script>

    <?php
    /* =========================================================
       PAGE 4: COMMUNITY ANNOUNCEMENTS & HEALTH INFO
    ========================================================= */
    } elseif ($page === 'announcements') {
    ?>
        <div class="g-section-head">
            <div>
                <span class="g-eyebrow guest-eyebrow">OFFICIAL BULLETINS</span>
                <p>Updates on medical missions, vaccination drives, and health advisories.</p>
            </div>
            
        </div>

        <div class="g-grid-2">
            <?php foreach ($announcements as $ann): ?>
                <article class="g-card">
                    <span class="g-pill"><?= date('F d, Y', strtotime((string) $ann['publish_at'])) ?></span>
                    <h3><?= g_escape($ann['title']) ?></h3>
                    <p><?= nl2br(g_escape($ann['body'])) ?></p>
                </article>
            <?php endforeach; ?>
            <?php if (empty($announcements)): ?>
                <div class="g-card g-empty"><p><?= $dbUnavailable ? 'Announcements could not be loaded.' : 'No published announcements yet.' ?></p></div>
            <?php endif; ?>
        </div>

    <?php
    /* =========================================================
       PAGE 5: SUBMIT A HEALTH / ENVIRONMENTAL CONCERN
    ========================================================= */
    } elseif ($page === 'report') {
    ?>
        <nav class="v2-tabs" aria-label="Resource sections"><a href="guest.php?page=report<?= $embedQuery ?>" class="active" aria-current="page">Report a Concern</a><a href="guest.php?page=track<?= $embedQuery ?>">Track My Reports</a></nav>
        <div class="g-section-head">
            <div>
                <span class="g-eyebrow guest-eyebrow">RESIDENT REPORTING</span>
                <p>Alert barangay health workers about symptoms, sanitation issues, or community health needs.</p>
            </div>
            
        </div>

        <div class="v3-notice" role="status"><strong>Online reporting is not open yet.</strong> To report a concern today, please visit the health center or see <a href="guest.php?page=contact<?= $embedQuery ?>">Contact &amp; Location</a>. The form below is a preview only.</div>
        <section class="g-card v3-report">
          <div class="v3-heading"><i class="fa-solid fa-clipboard-list"></i><div><h3>Community Concern Details</h3><p>Preview of the required information.</p></div></div>
          <fieldset disabled><legend><i class="fa-solid fa-user-shield"></i> Reporter Information</legend>
          <div class="v3-fields"><label>Full Name<input placeholder="Enter your full name"></label><label>Birthday<input class="form-control" type="date"></label></div>
          <label>Contact Number (Optional)<input placeholder="09XXXXXXXXX"></label></fieldset>
          <fieldset disabled><legend><i class="fa-solid fa-notes-medical"></i> Concern Information</legend>
          <div class="v3-fields"><label>Report Category<select class="form-select"><option>Select category</option><option>Fever</option><option>Cough</option><option>Flu-like symptoms</option><option>Diarrhea</option><option>Skin concern</option><option>Environmental concern</option><option>Other</option></select></label><label>Area<select class="form-select"><option>Select Purok</option><option>Purok 1</option><option>Purok 2</option><option>Purok 3</option></select></label></div>
          <label>Description<textarea class="form-control" rows="5" placeholder="Describe the concern without names or exact addresses."></textarea></label><small>0 / 500 characters</small></fieldset>
          <div class="v3-notice"><strong>Privacy Notice</strong><p>When reporting is enabled, authorized staff will review submitted concerns. Do not include other identifying information in the description.</p></div>
          <label class="v3-consent"><input type="checkbox" disabled> I understand and agree to submit this concern for staff review.</label>
          <button type="button" class="g-btn g-btn-primary" disabled>Submit Concern</button>
          <p>For medical emergencies, seek immediate medical care.</p>
        </section>

    <?php
    /* =========================================================
       PAGE 6: TRACK MY REPORTS (RESIDENT IDENTITY CHECK)
    ========================================================= */
    } elseif ($page === 'track') {
    ?>
        <nav class="v2-tabs" aria-label="Resource sections"><a href="guest.php?page=report<?= $embedQuery ?>">Report a Concern</a><a href="guest.php?page=track<?= $embedQuery ?>" class="active" aria-current="page">Track My Reports</a></nav>
        <div class="g-section-head"><div><span class="g-eyebrow guest-eyebrow">REPORT STATUS</span><p>Online report tracking is not available yet.</p></div></div>
        <div class="v3-notice"><i class="fa-solid fa-lock"></i> For your privacy, individual report status should only be disclosed after authorized staff verify your identity. Please visit the health center.</div>
        <?php if (empty($residentAccount)): ?>
        <section class="g-card v3-report">
            <div class="v3-heading"><i class="fa-solid fa-user-lock"></i><div><h3>Resident Verification</h3><p>Enter your details to check your resident record.</p></div></div>
            <form method="POST" action="guest.php?page=track<?= $embedQuery ?>" class="g-form">
                <input type="hidden" name="csrf_token" value="<?= g_escape($csrf) ?>">
                <input type="hidden" name="action" value="resident_lookup">
                <fieldset>
                    <div class="v3-fields">
                        <label for="trkLast">Last Name<input id="trkLast" type="text" name="last_name" maxlength="80" required placeholder="Dela Cruz" autocomplete="family-name"></label>
                        <label for="trkFirst">First Name<input id="trkFirst" type="text" name="first_name" maxlength="80" required placeholder="Juan" autocomplete="given-name"></label>
                    </div>
                    <label for="trkDob">Birthday<input id="trkDob" type="date" name="birth_date" min="1900-01-01" max="<?= date('Y-m-d') ?>" required autocomplete="bday"></label>
                </fieldset>
                <button type="submit" class="g-btn g-btn-primary">Verify Record</button>
            </form>
        </section>
        <?php else: ?>
        <section class="g-card v3-report">
            <div class="v3-heading"><i class="fa-solid fa-circle-check"></i><div><h3><?= g_escape($residentAccount['full_name']) ?></h3><p><?= g_escape($residentAccount['purok']) ?></p></div></div>
            <p><strong>Report tracking is not available online right now.</strong> Please visit or contact the Barangay San Francisco Health Center (Monday &ndash; Friday, 8:00 AM &ndash; 5:00 PM) for an update on any concern you raised.</p>
            <form method="POST" action="guest.php?page=track<?= $embedQuery ?>" style="margin:0;">
                <input type="hidden" name="csrf_token" value="<?= g_escape($csrf) ?>">
                <input type="hidden" name="action" value="resident_logout">
                <button type="submit" class="g-btn g-btn-secondary">Sign Out</button>
            </form>
        </section>
        <?php endif; ?>
    <?php
    /* =========================================================
       PAGE 8 & 9: RESIDENT SUPPORT (COMBINES FAQs, CONTACT & TRACKING)
    ========================================================= */
    } elseif (in_array($page, ['support', 'faq', 'contact'], true)) {
    ?>
        <nav class="v2-tabs" aria-label="Support sections"><a href="guest.php?page=faq<?= $embedQuery ?>" <?= $page !== 'contact' ? 'class="active" aria-current="page"' : '' ?>>FAQs</a><a href="guest.php?page=contact<?= $embedQuery ?>" <?= $page === 'contact' ? 'class="active" aria-current="page"' : '' ?>>Contact &amp; Location</a></nav>
        <div class="g-section-head">
            <div>
                <span class="g-eyebrow guest-eyebrow">RESIDENT SUPPORT</span>
                
                <p><?= $page === 'contact' ? 'Find the Barangay San Francisco Health Center, its office hours, and how to reach us.' : 'Get answers to common questions asked with the Barangay San Francisco Health Center.' ?></p>
            </div>
        </div>

        <?php if ($page === 'contact'): ?>
        <div class="g-grid-2" style="margin-bottom:24px;">
            <article class="g-card">
                <h3>Barangay San Francisco Health Center</h3>
                <p><i class="fa-solid fa-location-dot" style="color:var(--green);"></i> Barangay San Francisco, Santo Tomas, Batangas</p>
                <p><i class="fa-regular fa-clock" style="color:var(--green);"></i> Monday – Friday, 8:00 AM – 5:00 PM</p>
                <p><i class="fa-solid fa-notes-medical" style="color:var(--green);"></i> For non-urgent concerns, please visit the health center during clinic hours.</p>
            </article>
            <article class="g-card" style="background:var(--green-soft);">
                <h3>Emergency Reminders</h3>
                <p>For urgent medical emergencies outside clinic hours, please proceed directly to the nearest hospital emergency department in Santo Tomas, Batangas or contact the City Disaster Risk Reduction and Management Office (CDRRMO).</p>
            </article>
        </div>

        <?php else: ?>
        <input class="v2-faq-search" type="search" id="faqSearch" aria-label="Search FAQs" placeholder="Search frequently asked questions...">
        <div class="v2-faq-list">
            <details class="g-card v2-faq"><summary>Are consultations and medicines free?</summary><p>Primary consultations, maternal check-ups, and routine childhood immunizations are free for Barangay San Francisco residents. Maintenance medicines are dispensed free while stocks last.</p></details>
            <details class="g-card v2-faq"><summary>Do I need an account to browse services or announcements?</summary><p>No. You can view services, schedules, and announcements without an account. Residents may optionally verify their record with their name and date of birth on the Track page.</p></details>
            <details class="g-card v2-faq"><summary>What should I bring on my visit?</summary><p>Please bring a valid ID or proof of residency in Barangay San Francisco, plus your maternal health booklet, child immunization card, or previous prescription if applicable.</p></details>
            <details class="g-card v2-faq"><summary>How do I raise a non-emergency concern?</summary><p>Visit the health center during regular clinic hours (Monday to Friday, 8:00 AM – 5:00 PM) and speak with a barangay health worker.</p></details>
        </div>
        <?php endif; ?>
    <?php } ?>
</main>

<footer class="g-footer community-footer">
    <svg viewBox="0 0 1200 65" preserveAspectRatio="none" aria-hidden="true"><path d="M0 45 Q150 -10 300 42 T600 32 T900 40 T1200 25 V65 H0Z" fill="#71977b"/><path d="M0 53 Q180 20 360 52 T720 45 T1200 48 V65 H0Z" fill="#245844"/></svg>
    <strong>&copy; <?= date('Y') ?> AGAPBAYAN | Barangay San Francisco, Santo Tomas, Batangas</strong>
    <small>Community Health Information and Resource Management System</small>
</footer>

<script>
(function () {
    var embedded = new URLSearchParams(location.search).get('embedded') === '1';

    // Inside the pop-up: keep in-page links (tabs, buttons) inside the pop-up.
    if (embedded) {
        document.querySelectorAll('a[href^="guest.php"]').forEach(function (a) {
            var u = new URL(a.getAttribute('href'), location.href);
            u.searchParams.set('embedded', '1');
            a.setAttribute('href', u.pathname.split('/').pop() + u.search);
        });
        return;
    }

    // Home page: open each resource card in a modal.
    var dialog = document.getElementById('guestResourceDialog');
    var frame = document.getElementById('guestResourceFrame');
    var title = document.getElementById('guestResourceTitle');
    var close = document.getElementById('guestResourceClose');
    if (!dialog || !frame || typeof dialog.showModal !== 'function') return;

    document.querySelectorAll('.home-resource-grid a.g-resource-card').forEach(function (card) {
        card.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopImmediatePropagation();
            var u = new URL(card.getAttribute('href'), location.href);
            u.searchParams.set('embedded', '1');
            var h = card.querySelector('h3');
            title.textContent = h ? h.textContent : 'Community resources';
            frame.src = u.pathname.split('/').pop() + u.search;
            dialog.showModal();
        }, true);
    });

    function reset() { frame.src = 'about:blank'; }
    if (close) close.addEventListener('click', function () { dialog.close(); });
    dialog.addEventListener('click', function (e) { if (e.target === dialog) dialog.close(); });
    dialog.addEventListener('close', reset);
})();
</script>
<script>
(function () {
    var dialog = document.getElementById('guestResourceDialog');
    var frame = document.getElementById('guestResourceFrame');
    var title = document.getElementById('guestResourceTitle');
    var closeBtn = document.getElementById('guestResourceClose');
    if (!dialog || !frame || typeof dialog.showModal !== 'function') return;

    var opener = null;

    // Capture phase so this wins over any other click handler on the cards.
    document.addEventListener('click', function (e) {
        var card = e.target.closest('.home-resource-grid a.g-resource-card');
        if (!card || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        e.stopImmediatePropagation();

        var heading = card.querySelector('h3');
        title.textContent = heading ? heading.textContent.trim() : 'Community resources';
        frame.title = title.textContent;
        frame.src = card.getAttribute('href') + '&embedded=1';
        opener = card;
        dialog.showModal();
    }, true);

    function closeDialog() { if (dialog.open) dialog.close(); }
    closeBtn.addEventListener('click', closeDialog);
    dialog.addEventListener('click', function (e) { if (e.target === dialog) closeDialog(); });
    dialog.addEventListener('close', function () {
        frame.src = 'about:blank';
        if (opener) opener.focus();
    });
})();
</script>
<script src="assets/vendor/bootstrap/bootstrap.bundle.min.js"></script>
</body>
</html>