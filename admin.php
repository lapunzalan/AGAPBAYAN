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

const ADM_AUDIT_TABLES = ['users', 'residents', 'puroks', 'health_services', 'health_reports', 'inventory_items', 'inventory_transactions', 'announcements'];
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
        '42501' => 'The database refused this action for your account.',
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

function adm_audit(?string $table, ?string $record = null, int $limit = 10): array
{
    return adm_fetch('SELECT * FROM fn_audit_trail(?::text, ?::text, ?::integer)', [$table, $record, (string) $limit]);
}

function adm_audit_summary(array $a): string
{
    $old = json_decode((string) ($a['old_data'] ?? ''), true) ?: [];
    $new = json_decode((string) ($a['new_data'] ?? ''), true) ?: [];
    $fmt = static function (string $k, $v): string {
        if ($v === null) return '—';
        if (is_bool($v)) return $v ? 'yes' : 'no';
        return str_ends_with($k, '_at') ? ui_ts($v) : mb_strimwidth((string) $v, 0, 40, '…');
    };
    if ($a['action'] === 'DELETE') return 'Record deleted (old values preserved in the log)';
    if ($a['action'] === 'INSERT') return 'Created';
    $parts = [];
    foreach ($new as $k => $v) {
        if ($k === 'updated_at' || ($old[$k] ?? null) === $v) continue;
        if ($k === 'password_changed') { $parts[] = 'password changed'; continue; }
        if (in_array($k, ['body', 'description', 'remarks', 'address_line', 'contact_no', 'birth_date'], true)) { $parts[] = "$k changed"; continue; }
        $parts[] = "$k: " . $fmt($k, $old[$k] ?? null) . ' → ' . $fmt($k, $v);
    }
    return $parts ? implode('; ', array_slice($parts, 0, 5)) : 'No visible change';
}

function adm_render_audit(array $rows, string $title, string $note = ''): void
{
    echo '<section class="panel adm-audit"><h3><i class="fa-solid fa-clipboard-list"></i> ' . e($title) . '</h3>';
    if ($note !== '') echo '<p class="adm-muted">' . e($note) . '</p>';
    ui_table(
        ['changed_at' => 'When', 'table_name' => 'Table', 'record_id' => 'Record', 'action' => 'Action', 'by' => 'By', 'detail' => 'Details'],
        array_map(static fn (array $a) => $a + [
            'by' => $a['changed_by'] !== null ? 'User #' . (int) $a['changed_by'] : 'System',
            'detail' => adm_audit_summary($a),
        ], $rows),
        'No audit entries.');
    echo '</section>';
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

function adm_post(string $action): array
{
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
            $d['audit'] = adm_audit('users', null, 25);   // there is no list-users function; account activity comes from the audit log
            break;

        case 'audit':
            $t = (string) ($_GET['table'] ?? '');
            $t = in_array($t, ADM_AUDIT_TABLES, true) ? $t : '';
            $rec = mb_substr(trim((string) ($_GET['record'] ?? '')), 0, 30);
            $lim = in_array((int) ($_GET['limit'] ?? 50), [25, 50, 100, 250], true) ? (int) $_GET['limit'] : 50;
            $d += ['table' => $t, 'record' => $rec, 'limit' => $lim];
            $d['audit'] = adm_audit($t === '' ? null : $t, $rec === '' ? null : $rec, $lim);
            break;
    }
}, $dbDown, $error);

/* =========================================================
   PAGE
========================================================= */
render_header('Admin Console');
?>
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

<?php elseif ($tab === 'audit'): ?>
    <section class="panel card">
        <form method="get" class="adm-filter"><input type="hidden" name="tab" value="audit">
            <select class="form-select" name="table"><option value="">All tables</option><?php foreach (ADM_AUDIT_TABLES as $t): ?><option <?= $d['table'] === $t ? 'selected' : '' ?>><?= e($t) ?></option><?php endforeach; ?></select>
            <input name="record" value="<?= e($d['record']) ?>" placeholder="Record ID" maxlength="30" style="width:130px">
            <select class="form-select" name="limit"><?php foreach ([25, 50, 100, 250] as $n): ?><option <?= $d['limit'] === $n ? 'selected' : '' ?>><?= $n ?></option><?php endforeach; ?></select>
            <button class="adm-btn" type="submit">Filter</button></form>
        <?php adm_render_audit($d['audit'] ?? [], 'Audit trail', 'Append-only: the database blocks any UPDATE or DELETE on the audit log, and this page offers no way to change it. Password hashes are never recorded.'); ?>
    </section>
<?php endif; ?>

<?php render_footer(); ?>