<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

/* admin.php runs EXCLUSIVELY on the agap_admin PostgreSQL role (pg_db('admin')).
   Health workers have no access here: their routine work lives in community.php,
   health-reports.php and inventory.php on agap_health_worker. */
require_admin();

const ADM_TZ        = 'Asia/Manila';
const ADM_PAGE_SIZE = 25;
const ADM_SVC_CATS  = ['Consultation', 'Immunization', 'Maternal Care', 'Child Care', 'Dental', 'Nutrition', 'Screening', 'Referral', 'Other'];
const ADM_STATUSES  = ['Pending', 'In Progress', 'Completed', 'Referred', 'Cancelled'];
const ADM_AUDIT_TABLES = ['users', 'residents', 'puroks', 'health_services', 'health_reports', 'inventory_items', 'inventory_transactions', 'announcements'];
const ADM_TABS = [
    'overview'      => ['Overview', 'fa-gauge'],
    'staff'         => ['Staff', 'fa-user-shield'],
    'residents'     => ['Residents', 'fa-users'],
    'reports'       => ['Health Reports', 'fa-file-medical'],
    'inventory'     => ['Inventory', 'fa-boxes-stacked'],
    'services'      => ['Services', 'fa-heart-pulse'],
    'announcements' => ['Announcements', 'fa-bullhorn'],
    'audit'         => ['Audit Log', 'fa-clipboard-list'],
];

$tab = (string) ($_GET['tab'] ?? 'overview');
if (!isset(ADM_TABS[$tab])) {
    $tab = 'overview';
}
$csrf = $_SESSION['admin_csrf'] ??= bin2hex(random_bytes(32));

/* =========================================================
   HELPERS
========================================================= */
if (!function_exists('e')) {
    function e($v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
    }
}

function adm_bool($v): bool
{
    return $v === true || $v === 1 || $v === '1' || $v === 't' || $v === 'true';
}

function adm_ts($v, string $fmt = 'M j, Y g:i A'): string
{
    if ($v === null || $v === '') return '—';
    try {
        return (new DateTimeImmutable((string) $v))->setTimezone(new DateTimeZone(ADM_TZ))->format($fmt);
    } catch (Throwable) {
        return '—';
    }
}

function adm_date(string $label, $raw): ?string
{
    $raw = trim((string) $raw);
    if ($raw === '') return null;
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $raw);
    if ($d === false || $d->format('Y-m-d') !== $raw) {
        throw new InvalidArgumentException("$label is not a valid date.");
    }
    return $raw;
}

function adm_int($raw, string $msg = 'Invalid record id.'): int
{
    $v = filter_var($raw, FILTER_VALIDATE_INT);
    if ($v === false || $v < 1) throw new InvalidArgumentException($msg);
    return $v;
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

function adm_csrf(): string
{
    return (string) $_SESSION['admin_csrf'];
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
    return pg_run('admin', fn (PDO $pdo) => adm_exec($pdo, $sql, $params)->fetchAll(PDO::FETCH_ASSOC));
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

/* ---------- Rendering helpers ---------- */
function adm_cell(string $key, $v): string
{
    if ($key === 'bar') return (string) $v;                 // trusted markup built in this file
    if ($v === null || $v === '') return '—';
    if (is_bool($v)) return $v ? 'Yes' : 'No';
    if (str_ends_with($key, '_at') || $key === 'txn_date') return e(adm_ts($v));
    if ($key === 'visit_date' || $key === 'birth_date' || $key === 'expiry_date') return e(adm_ts($v . ' 00:00:00+08', 'M j, Y'));
    return e($v);
}

function adm_table(array $cols, array $rows, ?callable $actions = null, string $empty = 'Nothing to show.'): void
{
    echo '<div class="adm-scroll"><table class="adm-table"><thead><tr>';
    foreach ($cols as $label) echo '<th>' . e($label) . '</th>';
    if ($actions) echo '<th>Actions</th>';
    echo '</tr></thead><tbody>';
    foreach ($rows as $r) {
        echo '<tr>';
        foreach (array_keys($cols) as $k) echo '<td>' . adm_cell($k, $r[$k] ?? null) . '</td>';
        if ($actions) echo '<td>' . $actions($r) . '</td>';
        echo '</tr>';
    }
    if (!$rows) echo '<tr><td colspan="' . (count($cols) + ($actions ? 1 : 0)) . '">' . e($empty) . '</td></tr>';
    echo '</tbody></table></div>';
}

/** Small POST form (CSRF included) used for row actions. */
function adm_btn_form(string $tab, string $action, array $hidden, string $label, string $confirm = '', string $cls = 'danger'): string
{
    $h = '<form method="post" action="admin.php?tab=' . e($tab) . '" class="adm-inline"'
       . ($confirm !== '' ? ' onsubmit="return confirm(' . e(json_encode($confirm)) . ');"' : '') . '>'
       . '<input type="hidden" name="csrf_token" value="' . e(adm_csrf()) . '">'
       . '<input type="hidden" name="action" value="' . e($action) . '">';
    foreach ($hidden as $k => $v) $h .= '<input type="hidden" name="' . e($k) . '" value="' . e($v) . '">';
    return $h . '<button type="submit" class="adm-btn ' . e($cls) . '">' . e($label) . '</button></form>';
}

function adm_audit_summary(array $a): string
{
    $old = json_decode((string) ($a['old_data'] ?? ''), true) ?: [];
    $new = json_decode((string) ($a['new_data'] ?? ''), true) ?: [];
    $fmt = static function (string $k, $v): string {
        if ($v === null) return '—';
        if (is_bool($v)) return $v ? 'yes' : 'no';
        return str_ends_with($k, '_at') ? adm_ts($v) : mb_strimwidth((string) $v, 0, 40, '…');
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
    adm_table(
        ['changed_at' => 'When', 'table_name' => 'Table', 'record_id' => 'Record', 'action' => 'Action', 'by' => 'By', 'detail' => 'Details'],
        array_map(static fn (array $a) => $a + [
            'by' => $a['changed_by'] !== null ? 'User #' . (int) $a['changed_by'] : 'System',
            'detail' => adm_audit_summary($a),
        ], $rows),
        null, 'No audit entries.');
    echo '</section>';
}

function adm_url(array $p): string
{
    return 'admin.php?' . http_build_query(array_filter($p, static fn ($v) => $v !== null && $v !== ''));
}

/* =========================================================
   WRITE OPERATIONS (each returns a flash array)
========================================================= */
function adm_post(string $action): array
{
    $actor = (string) adm_actor();
    $S = static fn (string $k): string => trim((string) ($_POST[$k] ?? ''));

    switch ($action) {
        case 'create_user': {
            $username = $S('username'); $full = $S('full_name'); $email = $S('email');
            $role = $S('role'); $password = (string) ($_POST['password'] ?? '');
            if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username)) throw new InvalidArgumentException('Username must be 3–50 characters: letters, numbers, . _ -');
            if ($full === '' || mb_strlen($full) > 120) throw new InvalidArgumentException('Enter the full name (up to 120 characters).');
            if ($email !== '' && (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 120)) throw new InvalidArgumentException('Enter a valid email address.');
            if (!in_array($role, ['admin', 'health_worker'], true)) throw new InvalidArgumentException('Select a valid role.');
            if (strlen($password) < 8 || strlen($password) > 72) throw new InvalidArgumentException('Password must be 8–72 characters.');

            $hash = password_hash($password, PASSWORD_BCRYPT);     // procedure only accepts $2y$ bcrypt hashes
            $id = (int) adm_write(fn (PDO $pdo) => adm_exec($pdo,
                'CALL sp_create_user(?::integer, ?::text, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
                [$actor, $username, $hash, $full, $email === '' ? null : $email, $role])->fetchColumn());
            if ($id < 1) throw new RuntimeException('User id was not returned.');
            return ['msg' => "Staff account created (user #$id).", 'effect' => 'The password hash is never written to the audit log.', 'audit' => ['users', (string) $id]];
        }

        case 'deactivate_resident': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_deactivate_resident(?::integer, ?::bigint)', [$actor, (string) $id]));
            return ['msg' => "Resident #$id deactivated.", 'effect' => 'Residents are soft-deactivated, never hard-deleted, so their health-report history stays intact.', 'audit' => ['residents', (string) $id]];
        }

        case 'create_service': case 'update_service': {
            $name = $S('service_name'); $cat = $S('category'); $desc = $S('description');
            if ($name === '' || mb_strlen($name) > 120) throw new InvalidArgumentException('Enter a service name (up to 120 characters).');
            if (!in_array($cat, ADM_SVC_CATS, true)) throw new InvalidArgumentException('Select a valid category.');
            if ($desc === '') throw new InvalidArgumentException('Enter a description.');
            if ($action === 'create_service') {
                $code = strtoupper($S('service_code'));
                if (!preg_match('/^[A-Z0-9_-]{2,20}$/', $code)) throw new InvalidArgumentException('Service code must be 2–20 characters: letters, numbers, - or _.');
                $id = (int) adm_write(fn (PDO $pdo) => adm_exec($pdo,
                    'CALL sp_create_service(?::integer, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
                    [$actor, $code, $name, $cat, $desc])->fetchColumn());
                return ['msg' => "Service added (#$id).", 'audit' => ['health_services', (string) $id]];
            }
            $id = adm_int($_POST['id'] ?? '');
            $active = !empty($_POST['is_active']) ? 'true' : 'false';
            adm_write(fn (PDO $pdo) => adm_exec($pdo,
                'CALL sp_update_service(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::boolean)',
                [$actor, (string) $id, $name, $cat, $desc, $active]));
            return ['msg' => "Service #$id updated.", 'audit' => ['health_services', (string) $id]];
        }

        case 'delete_service': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_delete_service(?::integer, ?::integer)', [$actor, (string) $id]));
            $how = adm_outcome('health_services', $id);
            return ['msg' => $how === 'DELETE' ? "Service #$id deleted (it had no health reports)." : "Service #$id was deactivated instead of deleted because health reports reference it.",
                    'audit' => ['health_services', (string) $id]];
        }

        case 'delete_announcement': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_delete_announcement(?::integer, ?::integer)', [$actor, (string) $id]));
            return ['msg' => "Announcement #$id deleted.", 'audit' => ['announcements', (string) $id]];
        }

        case 'delete_report': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_delete_health_report(?::integer, ?::bigint)', [$actor, (string) $id]));
            return ['msg' => "Health report #$id deleted.",
                    'effect' => 'Linked inventory ledger rows were kept (their report reference was cleared). The deleted values remain in the audit log.',
                    'audit' => ['health_reports', (string) $id]];
        }

        case 'delete_item': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_delete_inventory_item(?::integer, ?::integer)', [$actor, (string) $id]));
            $how = adm_outcome('inventory_items', $id);
            return ['msg' => $how === 'DELETE' ? "Inventory item #$id deleted (no ledger history)." : "Item #$id has transaction history, so it was deactivated instead of deleted.",
                    'audit' => ['inventory_items', (string) $id]];
        }

        case 'update_txn': {
            $id = adm_int($_POST['id'] ?? '');
            $qtyRaw = $S('quantity'); $remarks = $S('remarks');
            $qty = null;
            if ($qtyRaw !== '') {
                $qty = filter_var($qtyRaw, FILTER_VALIDATE_INT);
                if ($qty === false || $qty < 1 || $qty > 1000000) throw new InvalidArgumentException('Quantity must be a positive whole number.');
            }
            if ($qty === null && $remarks === '') throw new InvalidArgumentException('Change the quantity or the remarks.');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_update_inventory_txn(?::integer, ?::bigint, ?::integer, ?::text)',
                [$actor, (string) $id, $qty === null ? null : (string) $qty, $remarks === '' ? null : $remarks]));
            return ['msg' => "Inventory transaction #$id updated.", 'effect' => 'Item stock was re-balanced automatically by the stock trigger. Stock can never go below zero.',
                    'audit' => ['inventory_transactions', (string) $id]];
        }

        case 'delete_txn': {
            $id = adm_int($_POST['id'] ?? '');
            adm_write(fn (PDO $pdo) => adm_exec($pdo, 'CALL sp_delete_inventory_txn(?::integer, ?::bigint)', [$actor, (string) $id]));
            return ['msg' => "Inventory transaction #$id deleted.", 'effect' => 'Its effect on stock was reversed automatically by the stock trigger.',
                    'audit' => ['inventory_transactions', (string) $id]];
        }
    }
    throw new InvalidArgumentException('Invalid action.');
}

/** What really happened to a row ('DELETE' vs 'UPDATE'), read back from the trigger-written audit log. */
function adm_outcome(string $table, int $id): string
{
    try {
        $rows = adm_audit($table, (string) $id, 1);
        return (string) ($rows[0]['action'] ?? 'UPDATE');
    } catch (Throwable) {
        return 'UPDATE';
    }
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
            $item = filter_var($_POST['item'] ?? '', FILTER_VALIDATE_INT);
            header('Location: ' . adm_url(['tab' => $tab, 'item' => ($tab === 'inventory' && $item) ? $item : null]));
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
    $q = mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 100);
    $page = min(2000, max(1, (int) ($_GET['page'] ?? 1)));
    $off = ($page - 1) * ADM_PAGE_SIZE;
    $d['q'] = $q; $d['page'] = $page;

    if ($flash && !empty($flash['audit'])) {
        try { $flashAudit = adm_audit($flash['audit'][0], $flash['audit'][1], 3); } catch (Throwable) { /* decorative */ }
    }

    switch ($tab) {
        case 'overview':
            $d['summary'] = adm_fetch('SELECT * FROM fn_dashboard_summary()')[0] ?? [];
            $year = (int) ($_GET['year'] ?? (int) (new DateTimeImmutable('now', new DateTimeZone(ADM_TZ)))->format('Y'));
            $year = min(2100, max(2000, $year));
            $d['year'] = $year;
            $d['monthly'] = adm_fetch('SELECT * FROM fn_monthly_report_stats(?::integer)', [(string) $year]);
            $today = new DateTimeImmutable('today', new DateTimeZone(ADM_TZ));
            $from = adm_date('From date', $_GET['from'] ?? '') ?? $today->modify('-30 days')->format('Y-m-d');
            $to = adm_date('To date', $_GET['to'] ?? '') ?? $today->format('Y-m-d');
            if ($from > $to) { [$from, $to] = [$to, $from]; }
            $d['from'] = $from; $d['to'] = $to;
            $d['util'] = adm_fetch('SELECT * FROM fn_service_utilization(?::date, ?::date)', [$from, $to]);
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

        case 'residents':
            $purok = filter_var($_GET['purok'] ?? '', FILTER_VALIDATE_INT);
            $purok = ($purok !== false && $purok > 0) ? $purok : null;
            $d['purok'] = $purok;
            $d['puroks'] = adm_fetch('SELECT * FROM fn_purok_summary()');
            $rows = adm_fetch('SELECT * FROM fn_search_residents(?::text, ?::integer, ?::integer, ?::integer)',
                [$q === '' ? null : $q, $purok === null ? null : (string) $purok, (string) (ADM_PAGE_SIZE + 1), (string) $off]);
            $d['next'] = count($rows) > ADM_PAGE_SIZE;
            $d['rows'] = array_slice($rows, 0, ADM_PAGE_SIZE);
            break;

        case 'reports':
            $status = (string) ($_GET['status'] ?? '');
            if (!in_array($status, ADM_STATUSES, true)) $status = '';
            $purok = filter_var($_GET['purok'] ?? '', FILTER_VALIDATE_INT);
            $purok = ($purok !== false && $purok > 0) ? $purok : null;
            $svc = filter_var($_GET['service'] ?? '', FILTER_VALIDATE_INT);
            $svc = ($svc !== false && $svc > 0) ? $svc : null;
            $res = filter_var($_GET['resident'] ?? '', FILTER_VALIDATE_INT);
            $res = ($res !== false && $res > 0) ? $res : null;
            $from = adm_date('From date', $_GET['from'] ?? ''); $to = adm_date('To date', $_GET['to'] ?? '');
            if ($from !== null && $to !== null && $from > $to) { [$from, $to] = [$to, $from]; }
            $d += ['status' => $status, 'purok' => $purok, 'service' => $svc, 'resident' => $res, 'from' => $from, 'to' => $to];
            $d['puroks'] = adm_fetch('SELECT * FROM fn_purok_summary()');
            $d['services'] = adm_fetch('SELECT * FROM fn_list_services(false)');
            $f = [$res === null ? null : (string) $res, $purok === null ? null : (string) $purok, $svc === null ? null : (string) $svc,
                  $status === '' ? null : $status, $from, $to, $q === '' ? null : $q];
            $rows = adm_fetch('SELECT * FROM fn_search_health_reports(?::bigint, ?::integer, ?::integer, ?::text, ?::date, ?::date, ?::text, ?::integer, ?::integer)',
                array_merge($f, [(string) (ADM_PAGE_SIZE + 1), (string) $off]));
            $d['next'] = count($rows) > ADM_PAGE_SIZE;
            $d['rows'] = array_slice($rows, 0, ADM_PAGE_SIZE);
            // Unfiltered total comes from the dashboard summary; a COUNT(*) is only run when filters narrow it.
            if (array_filter($f, static fn ($v) => $v !== null)) {
                $d['total'] = (int) adm_fetch('SELECT fn_count_health_reports(?::bigint, ?::integer, ?::integer, ?::text, ?::date, ?::date, ?::text) AS n', $f)[0]['n'];
            } else {
                $d['total'] = (int) (adm_fetch('SELECT * FROM fn_dashboard_summary()')[0]['total_reports'] ?? 0);
            }
            break;

        case 'inventory':
            $d['items'] = adm_fetch('SELECT * FROM fn_inventory_stock_check(false, NULL::text)');
            $item = filter_var($_GET['item'] ?? '', FILTER_VALIDATE_INT);
            $d['item'] = ($item !== false && $item > 0) ? $item : null;
            $d['history'] = $d['item'] ? adm_fetch('SELECT * FROM fn_inventory_item_history(?::integer, ?::integer, ?::integer)', [(string) $d['item'], '50', '0']) : [];
            break;

        case 'services':
            $d['rows'] = adm_fetch('SELECT * FROM fn_list_services(false)');
            break;

        case 'announcements':
            $d['rows'] = adm_fetch('SELECT * FROM fn_list_announcements_admin(?::integer, ?::integer)', ['50', '0']);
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
render_header('Administration');
?>
<style>
.adm-nav { display:flex; gap:8px; flex-wrap:wrap; margin:0 0 20px; }
.adm-nav a { display:inline-flex; align-items:center; gap:8px; padding:9px 16px; border:1px solid #d5e1d8; border-radius:30px; color:#245844; font-weight:700; font-size:13px; text-decoration:none; background:#fff; }
.adm-nav a.active { background:#183c30; color:#fff; border-color:#183c30; }
.adm-scroll { overflow-x:auto; }
.adm-table { width:100%; border-collapse:collapse; font-size:13px; }
.adm-table th,.adm-table td { padding:9px 11px; text-align:left; border-bottom:1px solid #e3e7e2; vertical-align:top; }
.adm-table th { color:#586b60; font-size:11px; text-transform:uppercase; letter-spacing:.04em; white-space:nowrap; }
.adm-muted { color:#586b60; font-size:12px; margin:4px 0 12px; }
.adm-cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:18px; }
.adm-card { background:#fff; border:1px solid #dfe6df; border-radius:12px; padding:14px 16px; }
.adm-card b { display:block; font-size:24px; color:#183c30; }
.adm-card span { font-size:12px; color:#586b60; }
.adm-card.warn b { color:#a64e43; }
.adm-grid { display:grid; grid-template-columns:1fr 1.6fr; gap:20px; align-items:start; }
.adm-form { display:grid; gap:12px; }
.adm-form label { display:grid; gap:5px; font-size:13px; font-weight:700; }
.adm-form input,.adm-form select,.adm-form textarea,.adm-filter input,.adm-filter select { padding:9px 11px; border:1px solid #cfd9d1; border-radius:8px; font:inherit; min-width:0; }
.adm-filter { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:14px; align-items:center; }
.adm-inline { display:inline-block; margin:0; }
.adm-btn { padding:6px 11px; border-radius:7px; font-weight:700; cursor:pointer; border:1px solid #d5e1d8; background:#fff; color:#245844; font-size:12px; }
.adm-btn.danger { background:#fdecea; color:#9c2b23; border-color:#f5c2be; }
.adm-btn.primary { background:#245844; color:#fff; border-color:#245844; padding:10px 16px; font-size:13px; }
.adm-pager { display:flex; gap:12px; align-items:center; justify-content:flex-end; margin-top:12px; }
.adm-bar { display:block; height:8px; border-radius:6px; background:#8db8a0; min-width:2px; }
.adm-flash { padding:12px 16px; border-radius:10px; background:#e6f4ea; color:#1e6638; border:1px solid #b7dfc3; margin-bottom:16px; font-weight:600; }
.adm-flash small { display:block; font-weight:400; margin-top:4px; }
.adm-alert { padding:12px 16px; border-radius:10px; background:#fdecea; color:#9c2b23; border:1px solid #f5c2be; margin-bottom:16px; font-weight:600; }
.adm-alert.warn { background:#fff6e5; color:#76551f; border-color:#f0d9a8; }
.adm-conn { font-size:12px; color:#586b60; }
.adm-audit { margin-top:20px; }
details.adm-edit summary { cursor:pointer; color:#245844; font-weight:700; font-size:12px; }
details.adm-edit .adm-form { min-width:260px; margin-top:8px; }
@media(max-width:820px){ .adm-grid { grid-template-columns:1fr; } }
</style>

<div class="page-head" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:12px;">
    <div>
        <h1 style="margin:0;font-size:24px;">Administration</h1>
        <p style="margin:4px 0 0;color:#66756e;font-size:14px;">Oversight, maintenance and audit for the health center database.</p>
    </div>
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
<?php elseif ($tab === 'overview'): $s = $d['summary']; ?>

    <?php if (!empty($d['conn'])): $c = $d['conn']; ?>
        <p class="adm-conn"><i class="fa-solid fa-database"></i>
            Connected as <strong><?= e($c['db_user']) ?></strong> to <?= e($c['db_name']) ?> at <?= e($c['host']) ?>:<?= (int) $c['port'] ?>
            (<?= adm_bool($c['standby']) ? 'STANDBY' : 'primary' ?>).</p>
        <?php if (adm_bool($c['standby']) || $c['read_only'] === 'on'): ?>
            <div class="adm-alert warn">This connection is read-only (standby). Changes will fail until a primary is promoted. Writes retry automatically once.</div>
        <?php endif; ?>
    <?php endif; ?>

    <div class="adm-cards">
        <?php foreach ([
            'total_residents' => 'Active residents', 'total_reports' => 'Health reports', 'reports_this_month' => 'Reports this month',
            'open_reports' => 'Open reports', 'low_stock_items' => 'Low-stock items', 'expired_items_in_stock' => 'Expired items in stock',
            'live_announcements' => 'Live announcements', 'active_staff' => 'Active staff'] as $k => $label):
            $warn = in_array($k, ['low_stock_items', 'expired_items_in_stock'], true) && (int) ($s[$k] ?? 0) > 0; ?>
            <div class="adm-card <?= $warn ? 'warn' : '' ?>"><b><?= number_format((int) ($s[$k] ?? 0)) ?></b><span><?= e($label) ?></span></div>
        <?php endforeach; ?>
    </div>

    <section class="panel card">
        <h3>Monthly reports — <?= (int) $d['year'] ?></h3>
        <form method="get" class="adm-filter"><input type="hidden" name="tab" value="overview">
            <input type="hidden" name="from" value="<?= e($d['from']) ?>"><input type="hidden" name="to" value="<?= e($d['to']) ?>">
            <input type="number" name="year" value="<?= (int) $d['year'] ?>" min="2000" max="2100" aria-label="Year">
            <button class="adm-btn" type="submit">Show year</button></form>
        <?php $max = max(1, ...array_map(static fn ($m) => (int) $m['total'], $d['monthly'] ?: [['total' => 1]])); ?>
        <?php adm_table(['month_name' => 'Month', 'total' => 'Total', 'completed' => 'Completed', 'open_reports' => 'Open', 'referred' => 'Referred', 'cancelled' => 'Cancelled', 'bar' => 'Volume'],
            array_map(static fn ($m) => $m + ['bar' => '<span class="adm-bar" style="width:' . round(100 * (int) $m['total'] / $max) . '%"></span>'], $d['monthly'])); ?>
    </section>

    <section class="panel card" style="margin-top:18px;">
        <h3>Service utilization</h3>
        <form method="get" class="adm-filter"><input type="hidden" name="tab" value="overview"><input type="hidden" name="year" value="<?= (int) $d['year'] ?>">
            <input type="date" name="from" value="<?= e($d['from']) ?>" aria-label="From"> <input type="date" name="to" value="<?= e($d['to']) ?>" aria-label="To">
            <button class="adm-btn" type="submit">Apply</button></form>
        <?php adm_table(['service_name' => 'Service', 'category' => 'Category', 'visits' => 'Visits', 'completed' => 'Completed'], $d['util']); ?>
    </section>

<?php elseif ($tab === 'staff'): ?>
    <div class="adm-grid">
        <section class="panel card">
            <h3>Add staff account</h3>
            <form method="post" action="admin.php?tab=staff" class="adm-form" autocomplete="off">
                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="create_user">
                <label>Username *<input name="username" required minlength="3" maxlength="50" pattern="[A-Za-z0-9._\-]{3,50}" value="<?= e($posted['username'] ?? '') ?>"></label>
                <label>Full name *<input name="full_name" required maxlength="120" value="<?= e($posted['full_name'] ?? '') ?>"></label>
                <label>Email<input type="email" name="email" maxlength="120" value="<?= e($posted['email'] ?? '') ?>"></label>
                <label>Role *<select class="form-select" name="role">
                    <option value="health_worker" <?= ($posted['role'] ?? '') === 'health_worker' ? 'selected' : '' ?>>Health Worker</option>
                    <option value="admin" <?= ($posted['role'] ?? '') === 'admin' ? 'selected' : '' ?>>Admin</option></select></label>
                <label>Temporary password * (8–72 characters)<input class="form-control" type="password" name="password" required minlength="8" maxlength="72" autocomplete="new-password"></label>
                <button class="adm-btn primary" type="submit">Create account</button>
            </form>
        </section>
        <?php if (isset($d['audit'])) adm_render_audit($d['audit'], 'Recent account activity', 'Staff changes recorded by the audit trigger (password hashes are never logged). Accounts cannot be deleted from here: the database exposes no procedure for it.'); ?>
    </div>

<?php elseif ($tab === 'residents'): ?>
    <section class="panel card">
        <form method="get" class="adm-filter"><input type="hidden" name="tab" value="residents">
            <input type="search" name="q" value="<?= e($d['q']) ?>" placeholder="Search name" maxlength="100">
            <select class="form-select" name="purok"><option value="">All puroks</option>
                <?php foreach ($d['puroks'] as $p): ?><option value="<?= (int) $p['purok_id'] ?>" <?= $d['purok'] === (int) $p['purok_id'] ? 'selected' : '' ?>><?= e($p['purok_name']) ?></option><?php endforeach; ?></select>
            <button class="adm-btn" type="submit">Search</button></form>
        <p class="adm-muted">Deactivating hides a resident from the registry but keeps all health-report history (soft delete).</p>
        <?php adm_table(['resident_id' => 'ID', 'full_name' => 'Name', 'sex' => 'Sex', 'age' => 'Age', 'purok_name' => 'Purok', 'contact_no' => 'Contact'], $d['rows'],
            fn (array $r) => adm_btn_form('residents', 'deactivate_resident', ['id' => $r['resident_id']], 'Deactivate', 'Deactivate this resident? Their report history is kept.'),
            'No residents match.'); ?>
        <div class="adm-pager">
            <?php if ($d['page'] > 1): ?><a class="adm-btn" href="<?= e(adm_url(['tab' => 'residents', 'q' => $d['q'], 'purok' => $d['purok'], 'page' => $d['page'] - 1])) ?>">← Previous</a><?php endif; ?>
            <span class="adm-muted">Page <?= (int) $d['page'] ?></span>
            <?php if (!empty($d['next'])): ?><a class="adm-btn" href="<?= e(adm_url(['tab' => 'residents', 'q' => $d['q'], 'purok' => $d['purok'], 'page' => $d['page'] + 1])) ?>">Next →</a><?php endif; ?>
        </div>
    </section>

<?php elseif ($tab === 'reports'): $qs = ['tab' => 'reports', 'q' => $d['q'], 'status' => $d['status'], 'purok' => $d['purok'], 'service' => $d['service'], 'resident' => $d['resident'], 'from' => $d['from'], 'to' => $d['to']]; ?>
    <section class="panel card">
        <form method="get" class="adm-filter"><input type="hidden" name="tab" value="reports">
            <input type="search" name="q" value="<?= e($d['q']) ?>" placeholder="Complaint / diagnosis" maxlength="100">
            <select class="form-select" name="status"><option value="">Any status</option><?php foreach (ADM_STATUSES as $st): ?><option <?= $d['status'] === $st ? 'selected' : '' ?>><?= e($st) ?></option><?php endforeach; ?></select>
            <select class="form-select" name="purok"><option value="">All puroks</option><?php foreach ($d['puroks'] as $p): ?><option value="<?= (int) $p['purok_id'] ?>" <?= $d['purok'] === (int) $p['purok_id'] ? 'selected' : '' ?>><?= e($p['purok_name']) ?></option><?php endforeach; ?></select>
            <select class="form-select" name="service"><option value="">All services</option><?php foreach ($d['services'] as $sv): ?><option value="<?= (int) $sv['service_id'] ?>" <?= $d['service'] === (int) $sv['service_id'] ? 'selected' : '' ?>><?= e($sv['service_name']) ?></option><?php endforeach; ?></select>
            <input type="number" name="resident" value="<?= e($d['resident'] ?? '') ?>" placeholder="Resident ID" min="1" style="width:120px">
            <input type="date" name="from" value="<?= e($d['from'] ?? '') ?>" aria-label="From"> <input type="date" name="to" value="<?= e($d['to'] ?? '') ?>" aria-label="To">
            <button class="adm-btn" type="submit">Filter</button></form>
        <p class="adm-muted"><?= number_format($d['total']) ?> matching report<?= $d['total'] === 1 ? '' : 's' ?> · showing <?= ADM_PAGE_SIZE ?> per page, newest first. Deleting is permanent (the old values stay in the audit log).</p>
        <?php adm_table(['report_id' => 'ID', 'visit_date' => 'Visit', 'resident_name' => 'Resident', 'purok_name' => 'Purok', 'service_name' => 'Service', 'status' => 'Status', 'chief_complaint' => 'Complaint', 'recorded_by_name' => 'Recorded by'], $d['rows'],
            fn (array $r) => adm_btn_form('reports', 'delete_report', ['id' => $r['report_id']], 'Delete', 'Permanently delete report #' . $r['report_id'] . '?'), 'No reports match.'); ?>
        <div class="adm-pager">
            <?php if ($d['page'] > 1): ?><a class="adm-btn" href="<?= e(adm_url($qs + ['page' => $d['page'] - 1])) ?>">← Previous</a><?php endif; ?>
            <span class="adm-muted">Page <?= (int) $d['page'] ?></span>
            <?php if (!empty($d['next'])): ?><a class="adm-btn" href="<?= e(adm_url($qs + ['page' => $d['page'] + 1])) ?>">Next →</a><?php endif; ?>
        </div>
    </section>

<?php elseif ($tab === 'inventory'): ?>
    <section class="panel card">
        <h3>Inventory items</h3>
        <p class="adm-muted">Stock changes only through transactions. An item with ledger history is deactivated instead of deleted.</p>
        <?php adm_table(['sku' => 'SKU', 'item_name' => 'Item', 'category' => 'Category', 'current_stock' => 'Stock', 'reorder_level' => 'Reorder', 'stock_status' => 'Stock status', 'expiry_date' => 'Expiry', 'expiry_status' => 'Expiry status'], $d['items'],
            fn (array $r) => '<a class="adm-btn" href="' . e(adm_url(['tab' => 'inventory', 'item' => $r['item_id']])) . '">Ledger</a> '
                . adm_btn_form('inventory', 'delete_item', ['id' => $r['item_id']], 'Delete', 'Delete or deactivate this item?'), 'No active items.'); ?>
    </section>
    <?php if ($d['item']): ?>
    <section class="panel card" style="margin-top:18px;">
        <h3>Ledger for item #<?= (int) $d['item'] ?></h3>
        <?php adm_table(['txn_id' => 'Txn', 'txn_date' => 'Date', 'txn_type' => 'Type', 'quantity' => 'Qty', 'stock_effect' => 'Stock effect', 'performed_by_name' => 'By', 'remarks' => 'Remarks'], $d['history'],
            fn (array $r) => '<details class="adm-edit"><summary>Edit</summary><form method="post" action="admin.php?tab=inventory" class="adm-form">'
                . '<input type="hidden" name="csrf_token" value="' . e($csrf) . '"><input type="hidden" name="action" value="update_txn">'
                . '<input type="hidden" name="id" value="' . (int) $r['txn_id'] . '"><input type="hidden" name="item" value="' . (int) $d['item'] . '">'
                . '<label>Quantity<input type="number" name="quantity" min="1" value="' . (int) $r['quantity'] . '"></label>'
                . '<label>Remarks<input name="remarks" placeholder="Leave blank to keep"></label>'
                . '<button class="adm-btn primary" type="submit">Save</button></form></details> '
                . adm_btn_form('inventory', 'delete_txn', ['id' => $r['txn_id'], 'item' => $d['item']], 'Delete', 'Delete this transaction? Stock will be reversed.'),
            'No transactions for this item.'); ?>
    </section>
    <?php endif; ?>

<?php elseif ($tab === 'services'): ?>
    <div class="adm-grid">
        <section class="panel card">
            <h3>Add service</h3>
            <form method="post" action="admin.php?tab=services" class="adm-form">
                <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="create_service">
                <label>Code *<input name="service_code" required maxlength="20" pattern="[A-Za-z0-9_\-]{2,20}" value="<?= e($posted['service_code'] ?? '') ?>"></label>
                <label>Name *<input name="service_name" required maxlength="120" value="<?= e($posted['service_name'] ?? '') ?>"></label>
                <label>Category *<select class="form-select" name="category"><?php foreach (ADM_SVC_CATS as $c): ?><option <?= ($posted['category'] ?? '') === $c ? 'selected' : '' ?>><?= e($c) ?></option><?php endforeach; ?></select></label>
                <label>Description *<textarea class="form-control" name="description" rows="3" required><?= e($posted['description'] ?? '') ?></textarea></label>
                <button class="adm-btn primary" type="submit">Add service</button>
            </form>
        </section>
        <section class="panel card">
            <h3>All services (including inactive)</h3>
            <?php adm_table(['service_code' => 'Code', 'service_name' => 'Name', 'category' => 'Category', 'is_active' => 'Active'], $d['rows'] ?? [],
                function (array $r): string {
                    $opts = '';
                    foreach (ADM_SVC_CATS as $c) $opts .= '<option' . ($c === $r['category'] ? ' selected' : '') . '>' . e($c) . '</option>';
                    return '<details class="adm-edit"><summary>Edit</summary><form method="post" action="admin.php?tab=services" class="adm-form">'
                        . '<input type="hidden" name="csrf_token" value="' . e(adm_csrf()) . '"><input type="hidden" name="action" value="update_service"><input type="hidden" name="id" value="' . (int) $r['service_id'] . '">'
                        . '<label>Name<input name="service_name" required maxlength="120" value="' . e($r['service_name']) . '"></label>'
                        . '<label>Category<select name="category">' . $opts . '</select></label>'
                        . '<label>Description<textarea name="description" rows="3" required>' . e($r['description']) . '</textarea></label>'
                        . '<label style="display:flex;gap:8px;align-items:center"><input type="checkbox" name="is_active" value="1"' . (adm_bool($r['is_active']) ? ' checked' : '') . '> Active</label>'
                        . '<button class="adm-btn primary" type="submit">Save</button></form></details> '
                        . adm_btn_form('services', 'delete_service', ['id' => $r['service_id']], 'Delete', 'Delete this service? If health reports use it, it is deactivated instead.');
                }, 'No services.'); ?>
        </section>
    </div>

<?php elseif ($tab === 'announcements'): ?>
    <section class="panel card">
        <h3>All announcements</h3>
        <p class="adm-muted">Create and edit announcements in <a href="community.php?tab=announcements">Community → Announcements</a>. Admins can delete them here.</p>
        <?php adm_table(['announcement_id' => 'ID', 'title' => 'Title', 'category' => 'Category', 'is_published' => 'Published', 'publish_at' => 'Publish at', 'expires_at' => 'Expires', 'created_by_name' => 'Author'], $d['rows'] ?? [],
            fn (array $r) => adm_btn_form('announcements', 'delete_announcement', ['id' => $r['announcement_id']], 'Delete', 'Delete this announcement?'), 'No announcements.'); ?>
    </section>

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