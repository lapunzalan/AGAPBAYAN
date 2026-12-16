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
   - Public pages connect as `agap_guest`: EXECUTE on a few functions
     only (reads + fn_submit_concern), no table privileges   -> Criterion 5
   - `agap_resident_auth` is used only for the resident identity
     check and for reading that resident's OWN concerns      -> Criterion 5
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
        $ok = false;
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

/** Two different records: a CONCERN (CR-000123, sent by the resident) and a HEALTH REPORT
 *  (REP-123, recorded by health center staff). Shows a stored '#123' as REP-123; CR- numbers stay as they are. */
function g_ref_label($ref): string
{
    $ref = (string) $ref;
    return preg_match('/^#([0-9]+)$/', $ref, $m) ? 'REP-' . $m[1] : $ref;
}

/** Formats a timestamptz for display in the barangay's timezone. */
function g_ts($value, string $fmt = 'M j, Y g:i A'): string
{
    if ($value === null || $value === '') {
        return '—';
    }
    try {
        return (new DateTimeImmutable((string) $value))->setTimezone(new DateTimeZone('Asia/Manila'))->format($fmt);
    } catch (Throwable) {
        return '—';
    }
}

/** Concern categories (must match ck_cr_category in database.sql). */
const G_CONCERN_CATEGORIES = ['Fever', 'Cough', 'Flu-like symptoms', 'Diarrhea', 'Skin concern', 'Environmental concern', 'Other'];

/** Concern status -> CSS modifier of .tracking-status. */
const G_CONCERN_STATUS_CLASS = [
    'Received'     => 'is-pending',
    'Under Review' => 'is-reviewed',
    'Resolved'     => 'is-resolved',
    'Closed'       => 'is-other',
];

/** Concern status -> step (1-3) on the progress tracker, and a plain-language explanation. */
const G_CONCERN_STEP = ['Received' => 1, 'Under Review' => 2, 'Resolved' => 3, 'Closed' => 3];
const G_CONCERN_STATUS_TEXT = [
    'Received'     => 'Pending: your concern was received and is waiting for a health worker to review it.',
    'Under Review' => 'A health worker is reviewing your concern.',
    'Resolved'     => 'Your concern was resolved.',
    'Closed'       => 'Your concern was closed by the health center.',
];

/** Letters (any language), spaces, hyphens, apostrophes and periods only. */
function g_valid_name_part(string $value): bool
{
    return (bool) preg_match('/^[\p{L}\p{M}][\p{L}\p{M} .\'’-]*$/u', $value);
}

$flashSuccess = $_SESSION['guest_flash_success'] ?? '';
$flashError   = $_SESSION['guest_flash_error'] ?? '';
$flashWarning = $_SESSION['guest_flash_warning'] ?? '';
unset($_SESSION['guest_flash_success'], $_SESSION['guest_flash_error'], $_SESSION['guest_flash_warning']);

$residentAccount = $_SESSION['guest_resident'] ?? null;

/* =========================================================
   HANDLE POST ACTIONS (SUBMIT CONCERN / RESIDENT IDENTITY CHECK / SIGN-OUT)
   The only write is fn_submit_concern() (role agap_guest).
========================================================= */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token  = (string) ($_POST['csrf_token'] ?? '');
    $action = (string) ($_POST['action'] ?? '');

    if (!hash_equals($csrf, $token)) {
        $_SESSION['guest_flash_error'] = 'Your session expired. Please refresh and try again.';
        header('Location: guest.php?page=' . urlencode($page) . $embedQuery);
        exit;
    }

    // 0. Submit a concern: fn_submit_concern() via agap_guest (one transaction)
    if ($action === 'submit_concern') {
        $reportUrl = 'Location: guest.php?page=report' . $embedQuery;

        // Honeypot: real people never see or fill this field. Bots get a silent no-op.
        if (trim((string) ($_POST['website'] ?? '')) !== '') {
            header($reportUrl);
            exit;
        }

        $clean = static fn(string $k): string => trim((string) preg_replace('/\s+/u', ' ', (string) ($_POST[$k] ?? '')));
        $lastName  = $clean('last_name');
        $firstName = $clean('first_name');
        $noMiddle  = !empty($_POST['no_middle']);
        $middle    = $noMiddle ? '' : $clean('middle_initial');
        // A typed "N/A" / "none" means no middle name: it is stored blank, never as text.
        if ($middle !== '' && in_array(strtolower(preg_replace('/[\s.\/-]/', '', $middle)), ['na', 'none', 'nomiddlename', 'nomiddle'], true)) {
            $middle = '';
            $noMiddle = true;
        }
        $middle  = $middle === '' ? '' : mb_strtoupper(str_replace(['.', ' '], '', $middle));   // "s." -> "S"
        $birthDate   = g_valid_birth_date(trim((string) ($_POST['birth_date'] ?? '')));
        $contact     = trim((string) ($_POST['contact_no'] ?? ''));
        $category    = (string) ($_POST['category'] ?? '');
        $sex         = (string) ($_POST['sex'] ?? '');
        $purokRaw    = trim((string) ($_POST['purok_id'] ?? ''));
        $address     = $purokRaw === '' ? $clean('address_line') : '';   // only used when the purok is not known
        $description = trim(str_replace(["\r\n", "\r"], "\n", (string) ($_POST['description'] ?? '')));
        $consent     = !empty($_POST['consent']);

        // Keep what was typed so a validation error does not wipe the form.
        $_SESSION['guest_concern_old'] = [
            'last_name' => $lastName, 'first_name' => $firstName, 'middle_initial' => $middle, 'no_middle' => $noMiddle,
            'birth_date' => (string) ($_POST['birth_date'] ?? ''),
            'contact_no' => $contact, 'sex' => $sex, 'category' => $category, 'purok_id' => $purokRaw, 'address_line' => $address, 'description' => $description,
        ];

        // At most 5 submissions per hour per session (the database also limits each reporter per day).
        $now   = time();
        $sent  = array_values(array_filter(
            $_SESSION['guest_concern_times'] ?? [],
            static fn($t): bool => ($now - (int) $t) < 3600
        ));
        $_SESSION['guest_concern_times'] = $sent;

        $error = null;
        if ($lastName === '' || mb_strlen($lastName) > 80 || !g_valid_name_part($lastName)) {
            $error = 'Enter your last name (letters only).';
        } elseif ($firstName === '' || mb_strlen($firstName) > 80 || !g_valid_name_part($firstName)) {
            $error = 'Enter your first name (letters only).';
        } elseif (!$noMiddle && $middle === '') {
            $error = 'Enter your middle initial, or turn on "No middle initial (N/A)".';
        } elseif ($middle !== '' && !preg_match('/^\p{L}$/u', $middle)) {
            $error = 'Your middle initial must be a single letter.';
        } elseif ($birthDate === null) {
            $error = 'Enter a valid birthday.';
        } elseif ($contact === '' || !preg_match('/^[0-9]{11}\z/', $contact)) {
            $error = 'Enter your contact number: exactly 11 digits, numbers only.';
        } elseif (!in_array($sex, ['M', 'F'], true)) {
            $error = 'Choose your sex.';
        } elseif (!in_array($category, G_CONCERN_CATEGORIES, true)) {
            $error = 'Choose a report category.';
        } elseif ($purokRaw !== '' && !ctype_digit($purokRaw)) {
            $error = 'Choose a valid area.';
        } elseif (mb_strlen($address) > 200) {
            $error = 'The address must be 200 characters or fewer.';
        } elseif ($purokRaw === '' && mb_strlen($address) < 5) {
            $error = 'Not sure of your purok? Enter your street, house number or nearest landmark (at least 5 characters) so the health center can place you.';
        } elseif (mb_strlen($description) < 10) {
            $error = 'Please describe the concern in at least 10 characters.';
        } elseif (mb_strlen($description) > 500) {
            $error = 'The description must be 500 characters or fewer.';
        } elseif (!$consent) {
            $error = 'Please tick the box to confirm you agree to submit this concern.';
        } elseif (count($sent) >= 5) {
            $error = 'You have sent several concerns in the last hour. Please wait a while, or visit the health center.';
        }

        if ($error !== null) {
            $_SESSION['guest_flash_error'] = $error;
            header($reportUrl);
            exit;
        }

        $residentId = !empty($residentAccount['id']) ? (int) $residentAccount['id'] : null;

        try {
            $rows = pg_write('guest', static fn(PDO $pdo): array => [
                $pdo->prepare("SELECT set_config('agapbayan.sex', ?, true)")->execute([$sex]),
                g_rows($pdo,
                'SELECT out_reference_no FROM agapbayan.fn_submit_concern(
                     :last, :first, :middle, CAST(:birth AS date), :contact, :category, CAST(:purok AS integer), :address, :descr, CAST(:resident AS bigint))',
                [
                    ':last'     => $lastName,
                    ':first'    => $firstName,
                    ':middle'   => $middle === '' ? null : $middle,   // no middle name -> blank (NULL) in the records
                    ':birth'    => $birthDate,
                    ':contact'  => $contact === '' ? null : $contact,
                    ':category' => $category,
                    ':purok'    => $purokRaw === '' ? null : $purokRaw,
                    ':address'  => $address === '' ? null : $address,
                    ':descr'    => $description,
                    ':resident' => $residentId,
                ]
            )][1]);
            $reference = (string) ($rows[0]['out_reference_no'] ?? '');
            if ($reference === '') {
                throw new RuntimeException('No reference number returned.');
            }
            $sent[] = $now;
            $_SESSION['guest_concern_times'] = $sent;
            unset($_SESSION['guest_concern_old']);
            $_SESSION['guest_flash_success'] = 'Your concern was sent to the barangay health workers. Your reference number is '
                . g_ref_label($reference) . '. Keep it, together with your last and first name, to track this concern under Track My Concerns. A concern is a message for the health workers; it is not a health record.';
        } catch (Throwable $e) {
            $code = $e instanceof PDOException ? (string) $e->getCode() : '';
            if ($code === '54000') {
                $_SESSION['guest_flash_error'] = 'You have already sent several concerns today. Please visit the health center for anything urgent.';
            } elseif ($code === '23503') {
                $_SESSION['guest_flash_error'] = 'Please choose a valid area and try again.';
            } else {
                error_log('AGAPBAYAN Guest concern submit error [' . get_class($e) . ' ' . $code . ']: ' . $e->getMessage());
                $_SESSION['guest_flash_error'] = 'We could not send your concern right now. Please try again in a moment.';
            }
        }

        header($reportUrl);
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

    // 1b. Track one concern by reference number + last and first name (no resident verification needed)
    if ($action === 'track_reference') {
        $ref       = strtoupper(trim((string) ($_POST['reference_no'] ?? '')));
        $lastName  = trim((string) preg_replace('/\s+/u', ' ', (string) ($_POST['last_name'] ?? '')));
        $firstName = trim((string) preg_replace('/\s+/u', ' ', (string) ($_POST['first_name'] ?? '')));

        $now   = time();
        $fails = array_values(array_filter(
            $_SESSION['guest_track_fails'] ?? [],
            static fn($t): bool => ($now - (int) $t) < 900
        ));
        $_SESSION['guest_track_fails'] = $fails;
        unset($_SESSION['guest_track_result']);
        $_SESSION['guest_track_old'] = $ref;

        if (!preg_match('/^(CR-|REP-?|#)?[0-9]{1,12}$/', $ref)
            || $lastName === ''  || mb_strlen($lastName)  > 80 || !g_valid_name_part($lastName)
            || $firstName === '' || mb_strlen($firstName) > 80 || !g_valid_name_part($firstName)) {
            $_SESSION['guest_flash_error'] = 'Enter your reference number (for example REP-1000123) and the last and first name you used in the report.';
        } elseif (count($fails) >= 8) {
            $_SESSION['guest_flash_error'] = 'Too many attempts. Please wait a few minutes and try again.';
        } else {
            try {
                $dbRef = preg_replace('/^REP-?/', '#', $ref);   // REP-123 is stored as report 123
                $found = pg_run('guest', static fn(PDO $pdo): array => g_rows(
                    $pdo,
                    'SELECT reference_no, category, purok_name, status, public_note, created_at, updated_at
                     FROM agapbayan.fn_track_concern(:ref, :last, :first)',
                    [':ref' => $dbRef, ':last' => $lastName, ':first' => $firstName]
                ));
                if (count($found) === 1) {
                    $_SESSION['guest_track_result'] = $found[0];
                    unset($_SESSION['guest_track_fails']);
                } else {
                    $_SESSION['guest_track_fails'][] = $now;
                    $_SESSION['guest_flash_warning'] = 'No report matches that reference number and name. Please check both and try again.';
                }
            } catch (Throwable $e) {
                error_log('AGAPBAYAN Guest track error [' . get_class($e) . ' ' . $e->getCode() . ']: ' . $e->getMessage());
                $_SESSION['guest_flash_error'] = 'We cannot look up reports right now. Please try again in a moment.';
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
$puroks        = [];
$myConcerns    = [];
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
    } elseif ($page === 'report') {
        $puroks = g_cached('puroks', 300, static fn(): array => pg_run('guest', static fn(PDO $pdo): array => g_rows(
            $pdo,
            'SELECT purok_id, purok_name FROM agapbayan.fn_list_puroks()'
        )));
    } elseif ($page === 'track' && !empty($residentAccount['id'])) {
        // Private data: never cached, and only the verified resident's own rows.
        $myConcerns = pg_run('resident_auth', static fn(PDO $pdo): array => g_rows(
            $pdo,
            'SELECT reference_no, category, purok_name, description, status, public_note, created_at, updated_at
             FROM agapbayan.fn_my_concerns(:rid)',
            [':rid' => (int) $residentAccount['id']]
        ));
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
    'track'         => 'Track My Concerns',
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
                <p>Send a health or sanitation concern to the health workers and track it with your CR- number</p>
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
        <nav class="v2-tabs" aria-label="Resource sections"><a href="guest.php?page=report<?= $embedQuery ?>" class="active" aria-current="page">Report a Concern</a><a href="guest.php?page=track<?= $embedQuery ?>">Track My Concerns</a></nav>
        <div class="g-section-head">
            <div>
                <span class="g-eyebrow guest-eyebrow">RESIDENT REPORTING</span>
                <p>Alert barangay health workers about symptoms, sanitation issues, or community health needs.</p>
            </div>
            
        </div>

        <?php
        $old = $_SESSION['guest_concern_old'] ?? [];
        unset($_SESSION['guest_concern_old']);
        $oldLast    = (string) ($old['last_name'] ?? '');
        $oldFirst   = (string) ($old['first_name'] ?? '');
        $oldMiddle  = (string) ($old['middle_initial'] ?? '');
        $oldNoMid   = !empty($old['no_middle']);
        $oldBirth   = (string) ($old['birth_date'] ?? '');
        $oldContact = (string) ($old['contact_no'] ?? '');
        $oldSex     = (string) ($old['sex'] ?? '');
        $oldCat     = (string) ($old['category'] ?? '');
        $oldPurok   = (string) ($old['purok_id'] ?? '');
        $oldDesc    = (string) ($old['description'] ?? '');
        $oldAddress = (string) ($old['address_line'] ?? '');
        ?>
        <div class="v3-notice" role="note"><strong>For emergencies, do not use this form.</strong> Go to the nearest hospital or see <a href="guest.php?page=contact<?= $embedQuery ?>">Contact &amp; Location</a>. Concerns are reviewed by health workers during clinic hours.</div>
        <section class="g-card v3-report">
          <div class="v3-heading"><i class="fa-solid fa-clipboard-list"></i><div><h3>Community Concern Details</h3><p>Tell us what is happening. Fields marked * are required.</p></div></div>
          <form method="POST" action="guest.php?page=report<?= $embedQuery ?>" class="g-form" id="concernForm" novalidate>
            <input type="hidden" name="csrf_token" value="<?= g_escape($csrf) ?>">
            <input type="hidden" name="action" value="submit_concern">
            <div class="v3-hp" aria-hidden="true"><label>Leave this field empty<input type="text" name="website" tabindex="-1" autocomplete="off"></label></div>

            <fieldset><legend><i class="fa-solid fa-user-shield"></i> Reporter Information</legend>
              <div class="v3-fields v3-fields-3">
                <label for="cnLast">Last Name *<input id="cnLast" type="text" name="last_name" maxlength="80" required placeholder="Dela Cruz" autocomplete="family-name" value="<?= g_escape($oldLast) ?>"></label>
                <label for="cnFirst">First Name *<input id="cnFirst" type="text" name="first_name" maxlength="80" required placeholder="Juan" autocomplete="given-name" value="<?= g_escape($oldFirst) ?>"></label>
                <label for="cnMiddle">Middle Initial *<input id="cnMiddle" type="text" name="middle_initial" maxlength="2" placeholder="S" autocomplete="off" value="<?= g_escape($oldMiddle) ?>"<?= $oldNoMid ? ' disabled' : ' required' ?>></label>
              </div>
              <label class="v3-switch" for="cnNoMiddle">
                <input id="cnNoMiddle" type="checkbox" name="no_middle" value="1" role="switch"<?= $oldNoMid ? ' checked' : '' ?>>
                <span class="v3-switch-track" aria-hidden="true"></span>
                <span>No middle initial <b>(N/A)</b></span>
              </label>
              <div class="v3-fields">
                <label for="cnBirth">Birthday *<input id="cnBirth" class="form-control" type="date" name="birth_date" min="1900-01-01" max="<?= date('Y-m-d') ?>" required autocomplete="bday" value="<?= g_escape($oldBirth) ?>"></label>
                <label for="cnContact">Contact Number *<input id="cnContact" type="tel" name="contact_no" inputmode="numeric" pattern="[0-9]{11}" maxlength="11" title="Enter exactly 11 digits" required placeholder="09XXXXXXXXX" autocomplete="tel" value="<?= g_escape($oldContact) ?>"></label>
                <label for="cnSex">Sex *<select id="cnSex" class="form-select" name="sex" required>
                  <option value="">Select sex</option>
                  <option value="F"<?= $oldSex === 'F' ? ' selected' : '' ?>>Female</option>
                  <option value="M"<?= $oldSex === 'M' ? ' selected' : '' ?>>Male</option>
                </select></label>
              </div>
                          </fieldset>

            <fieldset><legend><i class="fa-solid fa-notes-medical"></i> Concern Information</legend>
              <div class="v3-fields">
                <label for="cnCategory">Report Category *<select id="cnCategory" class="form-select" name="category" required>
                  <option value="">Select category</option>
                  <?php foreach (G_CONCERN_CATEGORIES as $cat): ?>
                    <option value="<?= g_escape($cat) ?>"<?= $oldCat === $cat ? ' selected' : '' ?>><?= g_escape($cat) ?></option>
                  <?php endforeach; ?>
                </select></label>
                <label for="cnPurok">Area (Purok)<select id="cnPurok" class="form-select" name="purok_id">
                  <option value="">Select Purok / Not sure</option>
                  <?php foreach ($puroks as $pk): ?>
                    <option value="<?= (int) $pk['purok_id'] ?>"<?= $oldPurok === (string) $pk['purok_id'] ? ' selected' : '' ?>><?= g_escape($pk['purok_name']) ?></option>
                  <?php endforeach; ?>
                </select></label>
              </div>
              <label for="cnAddress"><span>Exact Address / Landmark <span id="cnAddrReq" hidden>*</span></span><input id="cnAddress" type="text" name="address_line" maxlength="200" placeholder="House no., street, nearest landmark" autocomplete="street-address" value="<?= g_escape($oldAddress) ?>"></label>
              <small class="v3-hint">Not sure which purok you live in? Choose "Not sure" above and write your street, house number or nearest landmark here. The health center will place you in the right purok.</small>
              <label for="cnDesc">Description *<textarea id="cnDesc" class="form-control" name="description" rows="5" maxlength="500" minlength="10" required placeholder="Describe the concern. Please do not put your address here."><?= g_escape($oldDesc) ?></textarea></label>
              <small id="cnCount" aria-live="polite"><?= mb_strlen($oldDesc) ?> / 500 characters</small>
            </fieldset>

            <div class="v3-notice"><strong>Privacy Notice</strong><p>Authorized health staff will review submitted concerns. A concern is a message to the health workers, not a health record. Do not include other people's names or your address in the description. You can check its status later under Track My Concerns.</p></div>
            <label class="v3-consent" for="cnConsent"><input id="cnConsent" type="checkbox" name="consent" value="1" required> I understand and agree to submit this concern for staff review.</label>
            <button type="submit" class="g-btn g-btn-primary">Submit Concern</button>
          </form>
          <p>For medical emergencies, seek immediate medical care.</p>
        </section>
        <script>
        (function () {
            // "No middle name (N/A)" switch: disables and clears the field; the record then keeps it blank.
            var sw = document.getElementById('cnNoMiddle'), mid = document.getElementById('cnMiddle');
            if (sw && mid) {
                var sync = function () {
                    if (sw.checked) { mid.value = ''; mid.disabled = true; mid.required = false; mid.placeholder = 'N/A'; }
                    else { mid.disabled = false; mid.required = true; mid.placeholder = 'S'; }
                };
                sw.addEventListener('change', function () { sync(); if (!sw.checked) mid.focus(); });
                sync();
            }
            // Address / landmark becomes required when the resident is not sure of the purok.
            var purok = document.getElementById('cnPurok'), addr = document.getElementById('cnAddress'), addrReq = document.getElementById('cnAddrReq');
            if (purok && addr && addrReq) {
                var box = addr.closest('label'), hint = box.nextElementSibling;
                var syncAddr = function () {
                    var need = !purok.value;
                    addr.required = need; addr.disabled = !need; addrReq.hidden = !need;
                    box.style.display = hint.style.display = need ? '' : 'none';
                };
                purok.addEventListener('change', syncAddr);
                syncAddr();
            }
            // Contact number: digits only, 11 at most (covers typing, pasting and autofill).
            var phone = document.getElementById('cnContact');
            if (phone) {
                phone.removeAttribute('maxlength'); // so pasted spaces or dashes are removed before trimming
                var cleanPhone = function () {
                    phone.value = phone.value.replace(/\D/g, '').replace(/^63(?=9\d{9}$)/, '0').slice(0, 11);
                };
                phone.addEventListener('input', cleanPhone);
                cleanPhone();
            }
            // Submit stays grey until the consent box is ticked.
            var consent = document.getElementById('cnConsent');
            var send = document.querySelector('#concernForm button[type="submit"]');
            if (consent && send) {
                var syncSend = function () { send.disabled = !consent.checked; };
                consent.addEventListener('change', syncSend);
                window.addEventListener('pageshow', syncSend);
                syncSend();
            }
            var area = document.getElementById('cnDesc'), out = document.getElementById('cnCount');
            if (!area || !out) return;
            function update() { out.textContent = area.value.length + ' / 500 characters'; }
            area.addEventListener('input', update);
            update();
        })();
        </script>

    <?php
    /* =========================================================
       PAGE 6: TRACK MY REPORTS (RESIDENT IDENTITY CHECK)
    ========================================================= */
    } elseif ($page === 'track') {
    ?>
        <nav class="v2-tabs" aria-label="Resource sections"><a href="guest.php?page=report<?= $embedQuery ?>">Report a Concern</a><a href="guest.php?page=track<?= $embedQuery ?>" class="active" aria-current="page">Track My Concerns</a></nav>
        <div class="g-section-head"><div><span class="g-eyebrow guest-eyebrow">REPORT STATUS</span><p>Check the status of concerns you sent (CR- numbers). A concern is not a health report: health reports are visits recorded by the health center (REP- numbers).</p></div></div>
        <?php
        $trackResult = $_SESSION['guest_track_result'] ?? null;
        $trackOld    = (string) ($_SESSION['guest_track_old'] ?? '');
        unset($_SESSION['guest_track_result'], $_SESSION['guest_track_old']);
        ?>
        <section class="g-card v3-report" id="trackByReference">
            <div class="v3-heading"><i class="fa-solid fa-magnifying-glass-chart"></i><div><h3>Track a Concern</h3><p>Enter the CR- reference number you received when you sent your concern. If the health center recorded a visit for you, you can also enter its REP- number.</p></div></div>
            <form method="POST" action="guest.php?page=track<?= $embedQuery ?>" class="g-form">
                <input type="hidden" name="csrf_token" value="<?= g_escape($csrf) ?>">
                <input type="hidden" name="action" value="track_reference">
                <fieldset>
                    <div class="v3-fields">
                        <label for="trkRef">Reference Number<input id="trkRef" type="text" name="reference_no" maxlength="20" required placeholder="CR-000123" autocomplete="off" autocapitalize="characters" pattern="([Cc][Rr]-|[Rr][Ee][Pp]-?|#)?[0-9]{1,12}" value="<?= g_escape($trackOld) ?>"></label>
                    </div>
                    <div class="v3-fields">
                        <label for="trkRefLast">Last Name<input id="trkRefLast" type="text" name="last_name" maxlength="80" required placeholder="Dela Cruz" autocomplete="family-name"></label>
                        <label for="trkRefFirst">First Name<input id="trkRefFirst" type="text" name="first_name" maxlength="80" required placeholder="Juan" autocomplete="given-name"></label>
                    </div>
                </fieldset>
                <button type="submit" class="g-btn g-btn-primary">Check Status</button>
            </form>
            <?php if (is_array($trackResult)):
                $tStatus = (string) $trackResult['status'];
                $tStep   = G_CONCERN_STEP[$tStatus] ?? 1;
                $tClass  = G_CONCERN_STATUS_CLASS[$tStatus] ?? 'is-other';
                $steps   = [1 => 'Received', 2 => 'Under Review', 3 => ($tStatus === 'Closed' ? 'Closed' : 'Resolved')];
            ?>
            <div class="trk-result" role="status" aria-live="polite">
                <div class="trk-result-head">
                    <div><small>Reference number</small><strong><?= g_escape(g_ref_label($trackResult['reference_no'])) ?></strong></div>
                    <span class="tracking-status <?= g_escape($tClass) ?>"><?= g_escape($tStatus) ?></span>
                </div>
                <ol class="trk-steps" aria-label="Report progress">
                    <?php foreach ($steps as $n => $label): ?>
                        <li class="<?= $n < $tStep ? 'is-done' : ($n === $tStep ? 'is-current' : '') ?>"><span><?= $n < $tStep ? '<i class="fa-solid fa-check"></i>' : $n ?></span><?= g_escape($label) ?></li>
                    <?php endforeach; ?>
                </ol>
                <p class="trk-explain"><?= g_escape(G_CONCERN_STATUS_TEXT[$tStatus] ?? '') ?></p>
                <dl class="trk-meta">
                    <div><dt>Category</dt><dd><?= g_escape($trackResult['category']) ?></dd></div>
                    <div><dt>Area</dt><dd><?= ($trackResult['purok_name'] ?? '') !== '' ? g_escape($trackResult['purok_name']) : 'Not specified' ?></dd></div>
                    <div><dt>Submitted</dt><dd><?= g_escape(g_ts($trackResult['created_at'])) ?></dd></div>
                    <div><dt>Last updated</dt><dd><?= g_escape(g_ts($trackResult['updated_at'])) ?></dd></div>
                </dl>
                <?php if (($trackResult['public_note'] ?? '') !== ''): ?>
                    <div class="trk-note"><small>Note from the health center</small><p><?= nl2br(g_escape($trackResult['public_note'])) ?></p></div>
                <?php endif; ?>
            </div>
            <?php endif; ?>
        </section>

        <div class="v3-notice"><i class="fa-solid fa-lock"></i> To see <strong>all</strong> concerns linked to you, verify your resident record below with your name and birthday.</div>
        <?php if (empty($residentAccount)): ?>
        <section class="g-card v3-report">
            <div class="v3-heading"><i class="fa-solid fa-user-lock"></i><div><h3>Resident Verification</h3><p>Enter your details to see all the concerns linked to your record.</p></div></div>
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
            <?php if (!$myConcerns): ?>
                <p><?= $dbUnavailable ? 'Your concerns could not be loaded right now. Please try again in a moment.' : 'No concerns are linked to your record yet. After you submit one it will appear here with its status.' ?></p>
                <p><a href="guest.php?page=report<?= $embedQuery ?>">Report a concern</a></p>
            <?php else: ?>
                <div class="g-table-wrap">
                    <table class="g-table">
                        <thead><tr><th>Reference</th><th>Submitted</th><th>Category</th><th>Status</th><th>Health center note</th></tr></thead>
                        <tbody>
                        <?php foreach ($myConcerns as $c): ?>
                            <?php $stClass = G_CONCERN_STATUS_CLASS[$c['status']] ?? 'is-other'; ?>
                            <tr>
                                <td><strong><?= g_escape(g_ref_label($c['reference_no'])) ?></strong></td>
                                <td><?= g_escape(g_ts($c['created_at'])) ?></td>
                                <td><?= g_escape($c['category']) ?><?= $c['purok_name'] ? '<span class="g-cell-sub">' . g_escape($c['purok_name']) . '</span>' : '' ?></td>
                                <td><span class="tracking-status <?= g_escape($stClass) ?>"><?= g_escape($c['status']) ?></span><span class="g-cell-sub">Updated <?= g_escape(g_ts($c['updated_at'], 'M j, Y')) ?></span></td>
                                <td><?= ($c['public_note'] ?? '') !== '' ? g_escape($c['public_note']) : '—' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <p>Status updates are made by health workers during clinic hours (Monday &ndash; Friday, 8:00 AM &ndash; 5:00 PM).</p>
            <?php endif; ?>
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
            <details class="g-card v2-faq"><summary>How do I raise a non-emergency concern?</summary><p>Use Report a Concern on the home page to send it to the barangay health workers online, then check its status under Track My Concerns using your CR- number. A concern is only a message to the health workers; it does not create a health record. You can also visit the health center during regular clinic hours (Monday to Friday, 8:00 AM – 5:00 PM) and speak with a barangay health worker.</p></details>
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