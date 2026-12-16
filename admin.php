<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';
require_once __DIR__ . '/includes/reports_summary.php';   // shared tables + summary blocks (also used by summary.php)

/* admin.php runs EXCLUSIVELY on the agap_admin PostgreSQL role (pg_db('admin')).
   It holds only what has no other home: the admin overview, staff account
   management and the audit log. Residents, health reports, inventory, services and
   announcements are managed in community.php, health-reports.php and inventory.php. */
require_admin();

/* Audit Log filters (values match fn_audit_category() / audit_log.action in audit_upgrade.sql). */
const ADM_AUDIT_CATEGORIES = ['Health Reports', 'Residents', 'Medicine & Supplies', 'Health Services', 'Announcements', 'Concerns', 'Staff Accounts', 'Puroks', 'Sign-ins'];
const ADM_AUDIT_ACTIONS    = ['INSERT' => 'Added', 'UPDATE' => 'Changed', 'DELETE' => 'Deleted', 'LOGIN' => 'Signed in', 'LOGOUT' => 'Signed out', 'FAILED' => 'Failed sign-in'];
const ADM_AUDIT_PAGE_SIZES = [25, 50, 100, 200];   // fn_audit_log() caps a page at 200
/* Who did it. Staff come from users.role; the rest have no users row and are recognised by the database. */
const ADM_AUDIT_ROLES = ['admin' => 'Admin', 'health_worker' => 'Health Worker', 'resident' => 'Resident (signed in to the portal)',
                         'public' => 'Public visitor (no account)', 'system' => 'System (automatic)'];
const ADM_AUDIT_ICONS = ['INSERT' => 'fa-plus', 'UPDATE' => 'fa-pen', 'DELETE' => 'fa-trash', 'LOGIN' => 'fa-right-to-bracket', 'LOGOUT' => 'fa-right-from-bracket', 'FAILED' => 'fa-triangle-exclamation'];
const ADM_TABS = [
    'overview' => ['Overview', 'fa-gauge'],
    'staff'    => ['User Management', 'fa-users-gear'],
    'audit'    => ['Audit Log', 'fa-clipboard-list'],
];

$tab = (string) ($_GET['tab'] ?? 'overview');
if (!isset(ADM_TABS[$tab])) {
    $tab = 'overview';
}
$csrf = $_SESSION['admin_csrf'] ??= bin2hex(random_bytes(32));

/* =========================================================
   HELPERS
========================================================= */
function adm_bool($v): bool
{
    return $v === true || $v === 1 || $v === '1' || $v === 't' || $v === 'true';
}

/** The acting admin's user_id, passed as p_actor to every procedure. */
function adm_actor(): int
{
    $id = filter_var($_SESSION['user_id'] ?? ($_SESSION['user']['user_id'] ?? null), FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) {
        header('Location: login.php?logout=1');
        exit;
    }
    return $id;
}

/* ---------- Errors ---------- */
function adm_state(PDOException $e): string
{
    return (string) ($e->errorInfo[0] ?? $e->getCode());
}

function adm_server_message(PDOException $e): string
{
    $m = (string) ($e->errorInfo[2] ?? $e->getMessage());
    return preg_match('/ERROR:\s+(.+?)(?:\R(?:DETAIL|CONTEXT|HINT|LINE)\b|$)/s', $m, $mm) ? trim($mm[1]) : trim($m);
}

function adm_write_error(PDOException $e, string $what): string
{
    $state = adm_state($e);
    error_log("admin.php [$what] SQLSTATE $state: " . $e->getMessage());
    if ($state === '28000') {
        header('Location: login.php?logout=1');
        exit;
    }
    if (pg_is_transient($e)) {
        return 'The database is temporarily unavailable (it may be failing over to the standby). '
             . 'Your change could not be confirmed. Check the current state before repeating it.';
    }
    return match ($state) {
        '42501' => str_contains(adm_server_message($e), 'deactivate') ? adm_server_message($e) : 'The database refused this action for your account.',
        '23505' => 'That value already exists.',
        '23514' => 'The database rejected this change because it breaks a rule (for example it would make stock negative, or the data is invalid).',
        '23503', 'P0001', 'P0002' => adm_server_message($e),
        '57014' => 'The request took too long and was cancelled. Please try again.',
        default => "Unable to $what. Please try again or check the error log.",
    };
}

/* ---------- Database access (all through agap_admin) ---------- */
function adm_exec(PDO $pdo, string $sql, array $params = []): PDOStatement
{
    $st = $pdo->prepare($sql);
    foreach (array_values($params) as $i => $v) {
        $st->bindValue($i + 1, $v, $v === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
    }
    $st->execute();
    return $st;
}

/** Read with one automatic reconnect on failover (pg_run). */
function adm_fetch(string $sql, array $params = []): array
{
    return rs_fetch('admin', $sql, $params);
}

/**
 * One transaction per operation. Retried once only when the error proves nothing
 * was committed (cannot connect / standby still read-only / server not ready).
 */
function adm_write(callable $fn): mixed
{
    for ($attempt = 0; ; $attempt++) {
        $pdo = null;
        try {
            $pdo = pg_db('admin', $attempt > 0);
            $pdo->beginTransaction();
            $result = $fn($pdo);
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                try { $pdo->rollBack(); } catch (Throwable) { /* link already gone */ }
            }
            $retry = $e instanceof PDOException && (
                in_array(adm_state($e), ['25006', '57P03', '08001'], true) || ($pdo === null && pg_is_transient($e)));
            if ($attempt === 0 && $retry) {
                usleep(750000);
                continue;
            }
            throw $e;
        }
    }
}

/** Runs a read block; classifies the failure as "database down" or a plain error. */
function adm_load(callable $fn, bool &$dbDown, string &$error): bool
{
    try {
        $fn();
        return true;
    } catch (InvalidArgumentException $e) {
        $error = $e->getMessage();
    } catch (PDOException $e) {
        error_log('admin.php read failed [' . adm_state($e) . ']: ' . $e->getMessage());
        if (pg_is_transient($e)) { $dbDown = true; } else { $error = 'Unable to load this view. Please try again.'; }
    } catch (Throwable $e) {
        error_log('admin.php read failed: ' . $e->getMessage());
        $dbDown = true;
    }
    return false;
}

/**
 * Audit entries through fn_audit_log() (admin only).
 * Filters: category, action, actor, role, from, to (Y-m-d), search, record, table, limit, offset.
 * Every row carries total_count (all matches, ignoring paging).
 */
function adm_audit_query(array $f = []): array
{
    $g = static fn (string $k): ?string => isset($f[$k]) && $f[$k] !== '' ? (string) $f[$k] : null;
    $args = [$g('category'), $g('action'), $g('actor'), $g('from'), $g('to'), $g('search'), $g('record'), $g('table'),
             (string) ($f['limit'] ?? 50), (string) ($f['offset'] ?? 0)];
    try {
        return adm_fetch(
            'SELECT * FROM fn_audit_log(?::text, ?::text, ?::integer, ?::date, ?::date, ?::text, ?::text, ?::text, ?::integer, ?::integer, ?::text)',
            [...$args, $g('role')]);
    } catch (PDOException $e) {
        // audit_roles_upgrade.sql not applied yet: fall back to the previous signature (no Role filter).
        if (adm_state($e) === '42883' && $g('role') === null) {
            return adm_fetch(
                'SELECT * FROM fn_audit_log(?::text, ?::text, ?::integer, ?::date, ?::date, ?::text, ?::text, ?::text, ?::integer, ?::integer)',
                $args);
        }
        throw $e;
    }
}

/** The latest entries for one table/record (used by the "audit entries written for this change" box). */
function adm_audit(?string $table, ?string $record = null, int $limit = 10): array
{
    return adm_audit_query(['table' => $table, 'record' => $record, 'limit' => $limit]);
}

/** A validated Y-m-d date from the query string, or ''. */
function adm_date_param(string $key): string
{
    $v = (string) ($_GET[$key] ?? '');
    return (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $v, $m) && checkdate((int) $m[2], (int) $m[3], (int) $m[1])) ? $v : '';
}

function adm_tz(): DateTimeZone
{
    static $z = null;
    return $z ??= new DateTimeZone('Asia/Manila');
}

/** A database timestamp as a Manila-time DateTimeImmutable (null if it cannot be parsed). */
function adm_audit_dt($v): ?DateTimeImmutable
{
    try {
        return (new DateTimeImmutable((string) $v))->setTimezone(adm_tz());
    } catch (Throwable) {
        return null;
    }
}

/** "Today · Dec 16, 2026", "Yesterday · Dec 15, 2026", "Sunday · Dec 13, 2026". */
function adm_audit_day_label(DateTimeImmutable $d): string
{
    $today = new DateTimeImmutable('today', adm_tz());
    $diff  = (int) $today->diff($d->setTime(0, 0))->format('%r%a');
    $name  = $diff === 0 ? 'Today' : ($diff === -1 ? 'Yesterday' : $d->format('l'));
    return $name . ' · ' . $d->format('M j, Y');
}

function adm_audit_badge(string $action): string
{
    return '<span class="adm-badge adm-badge-' . e(strtolower($action)) . '">' . e(ADM_AUDIT_ACTIONS[$action] ?? $action) . '</span>';
}

/** Expandable field-by-field detail: label, old value struck through, new value highlighted. */
function adm_audit_details(array $a): string
{
    $changes = json_decode((string) ($a['changes'] ?? '[]'), true);
    if (!is_array($changes) || !$changes) {
        return '';
    }
    $html = '';
    foreach ($changes as $c) {
        $hasOld = is_array($c) && array_key_exists('old', $c);
        $hasNew = is_array($c) && array_key_exists('new', $c);
        if ($hasOld && $hasNew) {
            $val = '<span class="aud-old">' . e((string) $c['old']) . '</span><span class="aud-arrow">&rarr;</span><span class="aud-new">' . e((string) $c['new']) . '</span>';
        } else {
            $val = '<span class="aud-val">' . e((string) ($hasNew ? $c['new'] : ($hasOld ? $c['old'] : ''))) . '</span>';
        }
        $html .= '<div><dt>' . e((string) ($c['label'] ?? $c['field'] ?? '')) . '</dt><dd>' . $val . '</dd></div>';
    }
    $word = ($a['action'] ?? '') === 'UPDATE' ? 'See what changed' : 'See details';
    return '<details class="aud-more"><summary>' . $word . ' (' . count($changes) . ')</summary><dl class="aud-dl">' . $html . '</dl></details>';
}

function adm_audit_role_label(?string $role): string
{
    // 'public' and 'system' rows already say so in the name ("Resident (public portal)", "System").
    return match ($role) { 'admin' => 'Admin', 'health_worker' => 'Health Worker', 'resident' => 'Resident', default => '' };
}

/** The entries as a timeline, grouped by day (Manila time). */
function adm_audit_list(array $rows): void
{
    if (!$rows) {
        echo '<div class="aud-empty"><i class="fa-regular fa-folder-open"></i><p>No audit entries.</p></div>';
        return;
    }
    echo '<ul class="aud-list">';
    $day = null;
    foreach ($rows as $a) {
        $dt     = adm_audit_dt($a['changed_at'] ?? '');
        $label  = $dt ? adm_audit_day_label($dt) : 'Unknown date';
        if ($label !== $day) {
            $day = $label;
            echo '<li class="aud-day">' . e($label) . '</li>';
        }
        $time   = $dt ? $dt->format('g:i A') : e(ui_ts($a['changed_at'] ?? ''));
        $action = (string) $a['action'];
        $role   = adm_audit_role_label($a['actor_role'] ?? null);
        $meta   = [e((string) ($a['actor_name'] ?? 'System'))];
        if ($role !== '') $meta[] = e($role);
        if (!empty($a['category'])) $meta[] = '<span class="aud-area">' . e((string) $a['category']) . '</span>';

        echo '<li class="aud-row aud-' . e(strtolower($action)) . '">'
           . '<div class="aud-time">' . $time . '</div>'
           . '<div class="aud-ico"><i class="fa-solid ' . e(ADM_AUDIT_ICONS[$action] ?? 'fa-circle') . '"></i></div>'
           . '<div class="aud-main"><div class="aud-sum">' . e((string) ($a['summary'] ?? '')) . '</div>'
           . '<div class="aud-meta"><span class="aud-time-m">' . $time . ' &middot;</span> ' . implode(' &middot; ', $meta) . '</div>'
           . adm_audit_details($a) . '</div>'
           . '<div class="aud-tag">' . adm_audit_badge($action) . '</div>'
           . '</li>';
    }
    echo '</ul>';
}

function adm_render_audit(array $rows, string $title, string $note = ''): void
{
    echo '<section class="panel adm-audit aud"><h3><i class="fa-solid fa-clipboard-list"></i> ' . e($title) . '</h3>';
    if ($note !== '') echo '<p class="adm-muted">' . e($note) . '</p>';
    adm_audit_list($rows);
    echo '</section>';
}

/** Audit tab URL that keeps the current filters; $over changes/removes some (null removes). */
function adm_audit_link(array $f, array $over = []): string
{
    return adm_url(array_merge([
        'tab' => 'audit', 'category' => $f['category'], 'action' => $f['action'], 'actor' => $f['actor'], 'role' => $f['role'],
        'from' => $f['from'], 'to' => $f['to'], 'q' => $f['search'],
        'limit' => $f['limit'] === 50 ? null : $f['limit'],
    ], $over));
}

function adm_audit_pager(array $f, int $page, int $pages, int $total): void
{
    $first = ($page - 1) * $f['limit'] + 1;
    $last  = min($total, $page * $f['limit']);
    echo '<div class="aud-pager"><span class="aud-count">Showing <b>' . number_format($first) . '&ndash;' . number_format($last)
       . '</b> of <b>' . number_format($total) . '</b> entries</span><span class="aud-pages">';
    if ($page > 1) echo '<a class="adm-btn" href="' . e(adm_audit_link($f, ['page' => $page - 1])) . '"><i class="fa-solid fa-chevron-left"></i> Newer</a>';
    echo '<span class="adm-muted">Page ' . number_format($page) . ' of ' . number_format($pages) . '</span>';
    if ($page < $pages) echo '<a class="adm-btn" href="' . e(adm_audit_link($f, ['page' => $page + 1])) . '">Older <i class="fa-solid fa-chevron-right"></i></a>';
    echo '</span></div>';
}

function adm_url(array $p): string
{
    return 'admin.php?' . http_build_query(array_filter($p, static fn ($v) => $v !== null && $v !== ''));
}

/* =========================================================
   WRITE OPERATIONS (each returns a flash array)
========================================================= */
/** Builds a login username from the e-mail (or full name) when the admin leaves it blank. */
function adm_make_username(string $fullName, string $email): string
{
    $base = str_contains($email, '@') ? strstr($email, '@', true) : $fullName;
    $clean = strtolower((string) preg_replace('/[^A-Za-z0-9._-]/', '', str_replace(' ', '.', (string) $base)));
    $clean = trim($clean, '._-');
    if (strlen($clean) < 3) {
        $clean = 'staff_' . substr(bin2hex(random_bytes(3)), 0, 6);
    }
    return substr($clean, 0, 50);
}

/** Deactivate / reactivate a staff account (sp_set_user_active: admin only, no self-lockout, keeps one active admin). */
function adm_set_user_active(): array
{
    $actor  = adm_actor();
    $userId = filter_var($_POST['user_id'] ?? '', FILTER_VALIDATE_INT);
    $active = (string) ($_POST['active'] ?? '');
    if ($userId === false || $userId < 1 || !in_array($active, ['0', '1'], true)) {
        throw new InvalidArgumentException('Invalid request.');
    }
    if ($active === '0' && $userId === $actor) {
        throw new InvalidArgumentException('You cannot deactivate your own account.');
    }

    adm_write(fn (PDO $pdo) => adm_exec($pdo,
        'CALL sp_set_user_active(?::integer, ?::integer, ?::boolean)',
        [(string) $actor, (string) $userId, $active === '1' ? 'true' : 'false']));

    return $active === '1'
        ? ['msg' => "User #$userId reactivated.", 'effect' => 'They can sign in again. Failed-attempt counters and any lockout were cleared.', 'audit' => ['users', (string) $userId]]
        : ['msg' => "User #$userId deactivated.", 'effect' => 'They can no longer sign in, and any changes they try to make are refused. The account is kept and can be reactivated.', 'audit' => ['users', (string) $userId]];
}

function adm_post(string $action): array
{
    if ($action === 'set_user_active') {
        return adm_set_user_active();
    }
    if ($action !== 'create_user') {
        throw new InvalidArgumentException('Invalid action.');
    }

    $actor = (string) adm_actor();
    $S = static fn (string $k): string => trim((string) ($_POST[$k] ?? ''));

    $full = $S('full_name'); $email = $S('email'); $username = $S('username');
    $role = $S('role'); $password = (string) ($_POST['password'] ?? '');

    if ($full === '' || mb_strlen($full) > 120) throw new InvalidArgumentException('Enter the full name (up to 120 characters).');
    // Staff sign in with their e-mail address, so it is required.
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 120) throw new InvalidArgumentException('Enter a valid email address. Staff use it to sign in.');
    if (!in_array($role, ['admin', 'health_worker'], true)) throw new InvalidArgumentException('Select a valid role.');
    if (strlen($password) < 8 || strlen($password) > 72) throw new InvalidArgumentException('Password must be 8–72 characters.');
    if ($username === '') $username = adm_make_username($full, $email);
    if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username)) throw new InvalidArgumentException('Username must be 3–50 characters: letters, numbers, . _ -');

    $hash = password_hash($password, PASSWORD_BCRYPT);     // procedure only accepts $2y$ bcrypt hashes
    $id = (int) adm_write(fn (PDO $pdo) => adm_exec($pdo,
        'CALL sp_create_user(?::integer, ?::text, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
        [$actor, $username, $hash, $full, $email, $role])->fetchColumn());
    if ($id < 1) throw new RuntimeException('User id was not returned.');

    return ['msg' => "Staff account created for $full (user #$id).",
            'effect' => 'They can sign in with their email address and the temporary password. The password is never written to the audit log.',
            'audit' => ['users', (string) $id]];
}

/* =========================================================
   POST DISPATCH (Post/Redirect/Get)
========================================================= */
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($csrf, $token)) {
        $error = 'Invalid security token. Please refresh the page and try again.';
    } else {
        try {
            $_SESSION['admin_flash'] = adm_post((string) ($_POST['action'] ?? ''));
            header('Location: ' . adm_url(['tab' => $tab]));
            exit;
        } catch (InvalidArgumentException $e) {
            $error = $e->getMessage();
        } catch (PDOException $e) {
            $error = adm_write_error($e, 'complete this operation');
        } catch (Throwable $e) {
            error_log('admin.php write failure: ' . $e->getMessage());
            $error = 'The database is unreachable. Nothing was saved. Please try again shortly.';
        }
    }
}
$flash = $_SESSION['admin_flash'] ?? null;
unset($_SESSION['admin_flash']);
$posted = ($_SERVER['REQUEST_METHOD'] === 'POST' && $error !== '') ? $_POST : [];

/* =========================================================
   DATA LOADING PER TAB (reads: fn_* over indexed tables)
========================================================= */
$dbDown = false;
$d = [];   // view data
$flashAudit = [];

$loaded = adm_load(function () use ($tab, &$d, $flash, &$flashAudit): void {
    if ($flash && !empty($flash['audit'])) {
        try { $flashAudit = adm_audit($flash['audit'][0], $flash['audit'][1], 3); } catch (Throwable) { /* decorative */ }
    }

    switch ($tab) {
        case 'overview':
            $d += rs_load('admin');   // totals, monthly table, service usage, inventory (shared with summary.php)
            try {
                $d['conn'] = pg_run('admin', fn (PDO $pdo) => $pdo->query(
                    "SELECT current_user::text AS db_user, current_database()::text AS db_name,
                            COALESCE(inet_server_addr()::text, 'local socket') AS host, COALESCE(inet_server_port(), 0) AS port,
                            pg_is_in_recovery() AS standby, current_setting('transaction_read_only') AS read_only"
                )->fetch(PDO::FETCH_ASSOC));
            } catch (Throwable $e) { $d['conn'] = null; }
            break;

        case 'staff':
            $d['audit'] = adm_audit('users', null, 25);   // account activity comes from the audit log
            try {
                $d['users'] = adm_fetch('SELECT * FROM fn_list_users()');
            } catch (Throwable $e) {                       // function missing until the latest database.sql is applied
                error_log('admin.php fn_list_users failed: ' . $e->getMessage());
                $d['users'] = null;
            }
            break;

        case 'audit':
            $cat = (string) ($_GET['category'] ?? '');
            $act = (string) ($_GET['action'] ?? '');
            $who = filter_var($_GET['actor'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            $rol = (string) ($_GET['role'] ?? '');
            $from = adm_date_param('from');
            $to   = adm_date_param('to');
            if ($from !== '' && $to !== '' && $from > $to) { [$from, $to] = [$to, $from]; }
            $limReq = (int) ($_GET['limit'] ?? 50);
            $lim = in_array($limReq, ADM_AUDIT_PAGE_SIZES, true) ? $limReq : 50;   // never 0 (an unset ?limit used to become 0)
            $f = [
                'category' => in_array($cat, ADM_AUDIT_CATEGORIES, true) ? $cat : '',
                'action'   => isset(ADM_AUDIT_ACTIONS[$act]) ? $act : '',
                'actor'    => $who === false ? '' : (string) $who,
                'role'     => isset(ADM_AUDIT_ROLES[$rol]) ? $rol : '',
                'from'     => $from,
                'to'       => $to,
                'search'   => mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 60),
                'limit'    => $lim,
            ];
            $page = max(1, min(100000, (int) ($_GET['page'] ?? 1)));
            $d['f'] = $f;
            $d['page'] = $page;
            $d['audit'] = adm_audit_query($f + ['offset' => ($page - 1) * $lim]);
            $d['total'] = $d['audit'] ? (int) $d['audit'][0]['total_count'] : 0;
            try { $d['stats'] = adm_fetch('SELECT * FROM fn_audit_stats()')[0] ?? null; }
            catch (Throwable $e) { error_log('admin.php fn_audit_stats failed: ' . $e->getMessage()); $d['stats'] = null; }
            try { $d['people'] = adm_fetch('SELECT user_id, full_name FROM fn_list_users()'); }
            catch (Throwable $e) { $d['people'] = []; }
            break;
    }
}, $dbDown, $error);

/* =========================================================
   PAGE
========================================================= */
render_header('Admin Console');
?>
<style>
    .adm-badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap;background:#e8eeea;color:#33433b}
    .adm-badge-insert{background:#dff3e5;color:#1b6b3a}
    .adm-badge-update{background:#e0ecfb;color:#1e4f8f}
    .adm-badge-delete{background:#fde3e0;color:#9b2c1f}
    .adm-badge-login{background:#d9f0ee;color:#126a62}
    .adm-badge-logout{background:#ececec;color:#555}
    .adm-badge-failed{background:#fdeccb;color:#8a5a00}

    /* summary cards */
    .aud-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px}
    .aud-stat{display:flex;align-items:center;gap:14px;background:#fff;border:1px solid #e3e8e5;border-radius:14px;padding:14px 16px;text-decoration:none;color:inherit;transition:border-color .15s,box-shadow .15s}
    a.aud-stat:hover{border-color:#286548;box-shadow:0 2px 10px rgba(24,60,48,.08)}
    .aud-stat .ico{flex:none;width:42px;height:42px;border-radius:12px;display:grid;place-items:center;font-size:17px;background:#e8f1ec;color:#286548}
    .aud-stat.warn .ico{background:#fdeccb;color:#8a5a00}
    .aud-stat b{display:block;font-size:24px;line-height:1.1;color:#183c30}
    .aud-stat span{font-size:13px;color:#66756e}

    /* filters */
    .aud-filter{display:grid;gap:12px;margin-bottom:10px}
    .aud-search{display:flex;gap:8px;align-items:center;position:relative}
    .aud-search i{position:absolute;left:14px;color:#8a978f;pointer-events:none}
    .aud-search input{flex:1;padding-left:38px;min-width:0}
    .aud-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
    .aud-grid label{display:grid;gap:4px;font-size:12px;font-weight:600;color:#66756e;text-transform:uppercase;letter-spacing:.03em}
    .aud-grid select,.aud-grid input{width:100%;font-weight:400;text-transform:none;letter-spacing:0}
    .aud-quick{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;font-size:13px;color:#66756e}
    .aud-pill{padding:5px 12px;border-radius:999px;border:1px solid #d5ddd8;background:#fff;color:#33433b;text-decoration:none;font-size:13px}
    .aud-pill:hover{border-color:#286548}
    .aud-pill.on{background:#183c30;border-color:#183c30;color:#fff}
    .aud-chips{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px}
    .aud-chip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:#e8f1ec;color:#183c30;font-size:13px;text-decoration:none}
    .aud-chip:hover{background:#d6e8dd}
    .aud-chip i{font-size:11px;opacity:.7}
    .aud-clear{font-size:13px;color:#9b2c1f}

    /* timeline */
    .aud-list{list-style:none;margin:0;padding:0}
    .aud-day{position:sticky;top:0;z-index:1;margin:18px 0 4px;padding:6px 2px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:#66756e;background:#fffffc;border-bottom:1px solid #e3e8e5}
    .aud-day:first-child{margin-top:4px}
    .aud-row{display:grid;grid-template-columns:76px 36px 1fr auto;gap:12px;align-items:start;padding:12px 4px;border-bottom:1px solid #eef1ef}
    .aud-row:last-child{border-bottom:0}
    .aud-time{font-size:13px;color:#66756e;padding-top:7px;white-space:nowrap}
    .aud-time-m{display:none}
    .aud-ico{width:36px;height:36px;border-radius:50%;display:grid;place-items:center;font-size:14px;background:#e8eeea;color:#33433b}
    .aud-insert .aud-ico{background:#dff3e5;color:#1b6b3a}
    .aud-update .aud-ico{background:#e0ecfb;color:#1e4f8f}
    .aud-delete .aud-ico{background:#fde3e0;color:#9b2c1f}
    .aud-login .aud-ico{background:#d9f0ee;color:#126a62}
    .aud-logout .aud-ico{background:#ececec;color:#555}
    .aud-failed .aud-ico{background:#fdeccb;color:#8a5a00}
    .aud-failed{background:#fffaf0}
    .aud-sum{font-size:15px;color:#1c2b25;line-height:1.4;word-break:break-word}
    .aud-meta{margin-top:2px;font-size:13px;color:#66756e}
    .aud-area{padding:1px 8px;border-radius:6px;background:#f0f3f1;color:#4a5a52;font-size:12px}
    .aud-tag{padding-top:6px}
    .aud-more{margin-top:6px;font-size:13px}
    .aud-more summary{cursor:pointer;color:#286548;font-weight:600}
    .aud-dl{margin:8px 0 2px;padding:10px 12px;border-radius:10px;background:#f6f8f6;display:grid;gap:6px}
    .aud-dl>div{display:grid;grid-template-columns:minmax(110px,170px) 1fr;gap:10px}
    .aud-dl dt{font-weight:600;color:#66756e;margin:0}
    .aud-dl dd{margin:0;word-break:break-word}
    .aud-old{color:#9b2c1f;text-decoration:line-through;opacity:.85}
    .aud-arrow{margin:0 8px;color:#8a978f}
    .aud-new{color:#1b6b3a;font-weight:600}
    .aud-empty{text-align:center;padding:36px 12px;color:#66756e}
    .aud-empty i{font-size:34px;opacity:.5}
    .aud-pager{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin:6px 0 4px;font-size:14px}
    .aud-pages{display:flex;align-items:center;gap:10px}
    @media (max-width:700px){
        .aud-row{grid-template-columns:36px 1fr;gap:10px}
        .aud-time{display:none}
        .aud-time-m{display:inline}
        .aud-tag{grid-column:2;padding-top:0}
        .aud-dl>div{grid-template-columns:1fr;gap:0}
    }
</style>
<div class="page-head" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:12px;">
    <div>
        <h1 style="margin:0;font-size:24px;">Admin Console</h1>
        <p style="margin:4px 0 0;color:#66756e;font-size:14px;">Summary reports, staff accounts and the audit log.</p>
    </div>
    <?php if ($tab === 'overview'): ?>
        <button type="button" class="adm-btn primary no-print" onclick="window.print()"><i class="fa-solid fa-print"></i> Print / Save as PDF</button>
    <?php endif; ?>
</div>

<nav class="adm-nav" aria-label="Administration sections">
    <?php foreach (ADM_TABS as $key => [$label, $icon]): ?>
        <a href="admin.php?tab=<?= e($key) ?>" class="<?= $key === $tab ? 'active' : '' ?>"><i class="fa-solid <?= e($icon) ?>"></i> <?= e($label) ?></a>
    <?php endforeach; ?>
</nav>

<?php if ($flash): ?>
    <div class="adm-flash" role="status"><?= e($flash['msg']) ?>
        <?php if (!empty($flash['effect'])): ?><small><i class="fa-solid fa-bolt"></i> <?= e($flash['effect']) ?></small><?php endif; ?>
    </div>
    <?php if ($flashAudit) adm_render_audit($flashAudit, 'Audit entries written by the database for this change'); ?>
<?php endif; ?>
<?php if ($error): ?><div class="adm-alert" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($dbDown): ?>
    <div class="adm-alert" role="alert"><strong>The database is temporarily unavailable.</strong>
        It may be failing over to the standby server. No changes were made. <a href="<?= e(adm_url(['tab' => $tab])) ?>">Try again</a> in a few seconds.</div>
<?php elseif (!$loaded && $tab !== 'staff'): /* the error banner above explains why */ ?>
<?php elseif ($tab === 'overview'): ?>

    <?php if (!empty($d['conn'])): $c = $d['conn']; ?>
        <p class="adm-conn"><i class="fa-solid fa-database"></i>
            Connected as <strong><?= e($c['db_user']) ?></strong> to <?= e($c['db_name']) ?> at <?= e($c['host']) ?>:<?= (int) $c['port'] ?>
            (<?= adm_bool($c['standby']) ? 'STANDBY' : 'primary' ?>).</p>
        <?php if (adm_bool($c['standby']) || $c['read_only'] === 'on'): ?>
            <div class="adm-alert warn">This connection is read-only (standby). Changes will fail until a primary is promoted. Writes retry automatically once.</div>
        <?php endif; ?>
    <?php endif; ?>

    <?php rs_render($d, 'admin.php', ['tab' => 'overview'], true); ?>

<?php elseif ($tab === 'staff'): ?>
    <div class="adm-grid">
        <section class="panel card">
            <h3>Add a staff account</h3>
            <p class="adm-muted">Create a login for a new health worker or administrator.</p>
            <form method="post" action="admin.php?tab=staff" class="adm-form" autocomplete="off">
                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="create_user">
                <label>Full name *<input name="full_name" required maxlength="120" placeholder="e.g. Maria Dela Cruz" value="<?= e($posted['full_name'] ?? '') ?>"></label>
                <label>Email address * <small class="adm-muted" style="font-weight:400;">(used to sign in)</small><input type="email" name="email" required maxlength="120" placeholder="name@example.com" value="<?= e($posted['email'] ?? '') ?>"></label>
                <label>Role *<select class="form-select" name="role" required>
                    <option value="health_worker" <?= ($posted['role'] ?? '') === 'health_worker' ? 'selected' : '' ?>>Health Worker &mdash; records visits, stock and announcements</option>
                    <option value="admin" <?= ($posted['role'] ?? '') === 'admin' ? 'selected' : '' ?>>Admin &mdash; everything, including user accounts</option></select></label>
                <label>Temporary password * <small class="adm-muted" style="font-weight:400;">(8&ndash;72 characters)</small><input class="form-control" type="password" name="password" required minlength="8" maxlength="72" autocomplete="new-password"></label>
                <label>Username <small class="adm-muted" style="font-weight:400;">(optional &mdash; created from the email if left blank)</small><input name="username" maxlength="50" pattern="[A-Za-z0-9._\-]{3,50}" value="<?= e($posted['username'] ?? '') ?>"></label>
                <button class="adm-btn primary" type="submit">Create account</button>
            </form>
        </section>
        <?php if (isset($d['audit'])) adm_render_audit($d['audit'], 'Recent account activity', 'Staff changes recorded by the audit trigger (password hashes are never logged). Accounts cannot be deleted from here: the database exposes no procedure for it.'); ?>
    </div>

    <section class="panel card" style="margin-top:18px;">
        <h3>Staff accounts</h3>
        <p class="adm-muted">Deactivated staff cannot sign in. Nothing is deleted and the account can be reactivated at any time. You cannot deactivate your own account or the last active admin.</p>
        <?php if (($d['users'] ?? null) === null): ?>
            <div class="adm-alert warn">The staff list is not available yet. Run the latest <code>database.sql</code> (it adds <code>fn_list_users</code>) and reload this page.</div>
        <?php else: $meId = (int) ($_SESSION['user_id'] ?? ($_SESSION['user']['user_id'] ?? 0)); ?>
        <div class="adm-scroll"><table class="adm-table">
            <thead><tr><th>Name</th><th>Email / username</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Action</th></tr></thead>
            <tbody>
            <?php foreach ($d['users'] as $u):
                $uid = (int) $u['user_id'];
                $on = adm_bool($u['is_active']);
                $locked = !empty($u['locked_until']) && strtotime((string) $u['locked_until']) > time();
            ?>
                <tr>
                    <td><?= e($u['full_name']) ?><?= $uid === $meId ? ' <small class="adm-muted">(you)</small>' : '' ?></td>
                    <td><?= e($u['email'] ?: '—') ?><br><small class="adm-muted"><?= e($u['username']) ?></small></td>
                    <td><?= $u['role'] === 'admin' ? 'Admin' : 'Health Worker' ?></td>
                    <td><?php if (!$on): ?><strong style="color:#9a3412;">Inactive</strong><?php elseif ($locked): ?><strong style="color:#8a5a00;">Locked</strong><?php else: ?><span style="color:#1b6b3a;">Active</span><?php endif; ?></td>
                    <td><?= e(ui_ts($u['last_login_at'])) ?></td>
                    <td>
                        <?php if ($uid === $meId): ?>
                            <span class="adm-muted">—</span>
                        <?php else: ?>
                            <form method="post" action="admin.php?tab=staff" style="display:inline;"<?= $on ? ' onsubmit="return confirm(\'Deactivate ' . e(addslashes((string) $u['full_name'])) . '? They will no longer be able to sign in.\');"' : '' ?>>
                                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="set_user_active">
                                <input type="hidden" name="user_id" value="<?= $uid ?>">
                                <input type="hidden" name="active" value="<?= $on ? '0' : '1' ?>">
                                <button class="adm-btn<?= $on ? '' : ' primary' ?>" type="submit"><?= $on ? 'Deactivate' : 'Reactivate' ?></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$d['users']): ?><tr><td colspan="6">No staff accounts.</td></tr><?php endif; ?>
            </tbody>
        </table></div>
        <?php endif; ?>
    </section>

<?php elseif ($tab === 'audit'): ?>
    <?php
    $f = $d['f']; $total = $d['total']; $page = $d['page'];
    $pages = max(1, (int) ceil($total / max(1, (int) $f['limit'])));
    $today = new DateTimeImmutable('today', adm_tz());
    $tStr  = $today->format('Y-m-d');
    $d7    = $today->modify('-6 days')->format('Y-m-d');
    $d30   = $today->modify('-29 days')->format('Y-m-d');
    $names = [];
    foreach ($d['people'] as $p) { $names[(string) $p['user_id']] = (string) $p['full_name']; }
    $dateLabel = static fn (string $v): string => (new DateTimeImmutable($v))->format('M j, Y');

    $chips = [];
    if ($f['category'] !== '') $chips[] = ['Area: ' . $f['category'], ['category' => null]];
    if ($f['action'] !== '')   $chips[] = ['Action: ' . (ADM_AUDIT_ACTIONS[$f['action']] ?? $f['action']), ['action' => null]];
    if ($f['role'] !== '')     $chips[] = ['Role: ' . (ADM_AUDIT_ROLES[$f['role']] ?? $f['role']), ['role' => null]];
    if ($f['actor'] !== '')    $chips[] = ['Person: ' . ($names[$f['actor']] ?? ('User #' . $f['actor'])), ['actor' => null]];
    if ($f['from'] !== '')     $chips[] = ['From ' . $dateLabel($f['from']), ['from' => null]];
    if ($f['to'] !== '')       $chips[] = ['To ' . $dateLabel($f['to']), ['to' => null]];
    if ($f['search'] !== '')   $chips[] = ['Search: “' . $f['search'] . '”', ['q' => null]];

    $range = ($f['from'] === $tStr && $f['to'] === $tStr) ? 'today'
           : ($f['from'] === $d7 && $f['to'] === '' ? '7d'
           : ($f['from'] === $d30 && $f['to'] === '' ? '30d'
           : ($f['from'] === '' && $f['to'] === '' ? 'all' : '')));
    ?>

    <?php if (!empty($d['stats'])): $st = $d['stats']; ?>
        <div class="aud-stats">
            <a class="aud-stat" href="<?= e(adm_audit_link($f, ['from' => $tStr, 'to' => $tStr, 'page' => null])) ?>">
                <span class="ico"><i class="fa-solid fa-bolt"></i></span><div><b><?= number_format((int) $st['events_today']) ?></b><span>Events today</span></div></a>
            <a class="aud-stat" href="<?= e(adm_audit_link($f, ['from' => $d7, 'to' => null, 'page' => null])) ?>">
                <span class="ico"><i class="fa-solid fa-pen-to-square"></i></span><div><b><?= number_format((int) $st['changes_7d']) ?></b><span>Changes in the last 7 days</span></div></a>
            <div class="aud-stat">
                <span class="ico"><i class="fa-solid fa-user-check"></i></span><div><b><?= number_format((int) $st['active_staff_7d']) ?></b><span>Active staff (7 days)</span></div></div>
            <a class="aud-stat<?= (int) $st['failed_signins_7d'] > 0 ? ' warn' : '' ?>" href="<?= e(adm_audit_link($f, ['action' => 'FAILED', 'from' => $d7, 'to' => null, 'page' => null])) ?>">
                <span class="ico"><i class="fa-solid fa-triangle-exclamation"></i></span><div><b><?= number_format((int) $st['failed_signins_7d']) ?></b><span>Failed sign-ins (7 days)</span></div></a>
        </div>
    <?php endif; ?>

    <section class="panel card aud">
        <form method="get" class="aud-filter" id="audFilter"><input type="hidden" name="tab" value="audit">
            <div class="aud-search">
                <i class="fa-solid fa-magnifying-glass"></i>
                <input type="search" name="q" value="<?= e($f['search']) ?>" placeholder="Search by name, keyword or record ID" maxlength="60" aria-label="Search the audit log">
                <button class="adm-btn primary" type="submit">Search</button>
            </div>
            <div class="aud-grid">
                <label>Area
                    <select class="form-select" name="category"><option value="">All areas</option>
                        <?php foreach (ADM_AUDIT_CATEGORIES as $c): ?><option <?= $f['category'] === $c ? 'selected' : '' ?>><?= e($c) ?></option><?php endforeach; ?></select></label>
                <label>Action
                    <select class="form-select" name="action"><option value="">All actions</option>
                        <?php foreach (ADM_AUDIT_ACTIONS as $k => $label): ?><option value="<?= e($k) ?>" <?= $f['action'] === $k ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></label>
                <label>Person
                    <select class="form-select" name="actor"><option value="">Everyone</option>
                        <?php foreach ($names as $id => $nm): ?><option value="<?= e((string) $id) ?>" <?= $f['actor'] === (string) $id ? 'selected' : '' ?>><?= e($nm) ?></option><?php endforeach; ?></select></label>
                <label>Role
                    <select class="form-select" name="role"><option value="">All roles</option>
                        <?php foreach (ADM_AUDIT_ROLES as $k => $label): ?><option value="<?= e($k) ?>" <?= $f['role'] === $k ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></label>
                <label>From <input type="date" name="from" value="<?= e($f['from']) ?>"></label>
                <label>To <input type="date" name="to" value="<?= e($f['to']) ?>"></label>
                <label>Rows per page
                    <select class="form-select" name="limit">
                        <?php foreach (ADM_AUDIT_PAGE_SIZES as $n): ?><option value="<?= $n ?>" <?= $f['limit'] === $n ? 'selected' : '' ?>><?= $n ?></option><?php endforeach; ?></select></label>
            </div>
        </form>

        <div class="aud-quick">Quick range:
            <a class="aud-pill<?= $range === 'today' ? ' on' : '' ?>" href="<?= e(adm_audit_link($f, ['from' => $tStr, 'to' => $tStr, 'page' => null])) ?>">Today</a>
            <a class="aud-pill<?= $range === '7d' ? ' on' : '' ?>" href="<?= e(adm_audit_link($f, ['from' => $d7, 'to' => null, 'page' => null])) ?>">Last 7 days</a>
            <a class="aud-pill<?= $range === '30d' ? ' on' : '' ?>" href="<?= e(adm_audit_link($f, ['from' => $d30, 'to' => null, 'page' => null])) ?>">Last 30 days</a>
            <a class="aud-pill<?= $range === 'all' ? ' on' : '' ?>" href="<?= e(adm_audit_link($f, ['from' => null, 'to' => null, 'page' => null])) ?>">All time</a>
        </div>

        <?php if ($chips): ?>
            <div class="aud-chips">
                <?php foreach ($chips as [$text, $over]): ?>
                    <a class="aud-chip" href="<?= e(adm_audit_link($f, $over + ['page' => null])) ?>" title="Remove this filter"><?= e($text) ?> <i class="fa-solid fa-xmark"></i></a>
                <?php endforeach; ?>
                <a class="aud-clear" href="admin.php?tab=audit">Clear all</a>
            </div>
        <?php endif; ?>

        <?php if ($total > 0) adm_audit_pager($f, $page, $pages, $total); ?>

        <?php if (!$d['audit'] && $total === 0 && $page > 1): ?>
            <div class="aud-empty"><i class="fa-regular fa-folder-open"></i><p>There are no entries on this page. <a href="<?= e(adm_audit_link($f, ['page' => null])) ?>">Back to page 1</a></p></div>
        <?php elseif (!$d['audit']): ?>
            <div class="aud-empty"><i class="fa-regular fa-folder-open"></i>
                <p>No entries match<?= $chips ? ' these filters' : '' ?>.<?= $chips ? ' <a href="admin.php?tab=audit">Clear all filters</a>' : '' ?></p></div>
        <?php else: adm_audit_list($d['audit']); endif; ?>

        <?php if ($total > 0 && $pages > 1) adm_audit_pager($f, $page, $pages, $total); ?>

        <p class="adm-muted" style="margin:14px 0 0;font-size:13px;"><i class="fa-solid fa-lock"></i> Append-only: the database blocks any UPDATE or DELETE on the audit log, and this page offers no way to change it. Password hashes are never recorded. Times are Philippine time.</p>
    </section>
    <script>
        // Apply a dropdown or date choice straight away (the Search button still works without JavaScript).
        document.querySelectorAll('#audFilter select, #audFilter input[type=date]').forEach(function (el) {
            el.addEventListener('change', function () { el.form.submit(); });
        });
    </script>
<?php endif; ?>

<?php render_footer(); ?>