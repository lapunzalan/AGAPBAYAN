<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';

/* =====================================================================
   AGAPBAYAN JSON API
   ---------------------------------------------------------------------
   One front controller. Call it as:
     GET  api.php?op=residents.search&q=cruz&limit=25
     POST api.php            {"op":"residents.create", ...}   (JSON body)
     Header X-CSRF-Token: <token from GET api.php?op=session>
   Legacy notification bell: GET api.php (no op) and POST {action: mark_read|mark_all_read|delete, id}.

   Every operation declares WHICH principals may call it and WHICH PostgreSQL role it
   runs as:   anonymous -> agap_guest / agap_auth / agap_resident_auth
              guest     -> agap_guest         resident -> agap_resident_auth (+ guest for public data)
              staff     -> agap_health_worker | agap_admin   (from the session role)
   Reads call fn_* functions, writes call sp_* procedures with p_actor = the session user id.
   Errors are translated to JSON + HTTP status; raw SQL / driver text is never returned.
===================================================================== */

const API_ROLES_STAFF = ['health_worker', 'admin'];
const API_ROLES_ALL   = ['anon', 'guest', 'resident', 'health_worker', 'admin'];
const API_TZ          = 'Asia/Manila';

const API_STATUSES   = ['Pending', 'In Progress', 'Completed', 'Referred', 'Cancelled'];
const API_VISIT_TYPES = ['Walk-in', 'Scheduled', 'Home Visit', 'Outreach'];
const API_CIVIL      = ['Single', 'Married', 'Widowed', 'Separated'];
const API_ANN_CATS   = ['General', 'Health Alert', 'Event', 'Schedule', 'Emergency'];
const API_SVC_CATS   = ['Consultation', 'Immunization', 'Maternal Care', 'Child Care', 'Dental', 'Nutrition', 'Screening', 'Referral', 'Other'];
const API_ITEM_CATS  = ['Medicine', 'Vaccine', 'Medical Supply', 'Equipment', 'Hygiene', 'Other'];
const API_TXN_TYPES  = ['IN', 'OUT', 'RETURN', 'DISPOSE'];
const API_AUDIT_TABLES = ['users', 'residents', 'puroks', 'health_services', 'health_reports', 'inventory_items', 'inventory_transactions', 'announcements'];

/** Friendly text for database constraints (the raw constraint message is never shown). */
const API_CONSTRAINT_MESSAGES = [
    'ck_res_first' => 'First name is required.', 'ck_res_last' => 'Last name is required.',
    'ck_res_sex' => 'Sex must be M or F.', 'ck_res_birth' => 'Birth date must be between 1900-01-01 and today.',
    'ck_res_civil' => 'Civil status is not valid.', 'ck_res_contact' => 'Contact number format is invalid.',
    'ck_hr_visit_date' => 'Visit date cannot be in the future.', 'ck_hr_visit_type' => 'Visit type is not valid.',
    'ck_hr_complaint' => 'Chief complaint is required.', 'ck_hr_temp' => 'Temperature must be between 30 and 45 °C.',
    'ck_hr_bp_pair' => 'Provide both blood-pressure values, or neither.',
    'ck_hr_bp_range' => 'Blood pressure is outside the plausible range, or systolic is not greater than diastolic.',
    'ck_hr_status' => 'Status is not valid.', 'ck_hr_diag_needed' => 'A diagnosis is required for Completed or Referred reports.',
    'ck_hr_completed' => 'A completed report needs a completion time.',
    'ck_items_stock' => 'Stock cannot go below zero.', 'ck_items_name' => 'Item name is required.',
    'ck_items_category' => 'Item category is not valid.', 'ck_items_reorder' => 'Reorder level cannot be negative.',
    'ck_txn_type' => 'Transaction type is not valid.', 'ck_txn_qty' => 'Quantity must be greater than zero.',
    'ck_txn_report' => 'Only OUT transactions can reference a health report.',
    'ck_ann_title' => 'Title is required.', 'ck_ann_body' => 'Body is required.', 'ck_ann_category' => 'Category is not valid.',
    'ck_ann_window' => 'The expiry time must be after the publish time.',
    'ck_services_cat' => 'Service category is not valid.', 'ck_services_code' => 'Service code format is invalid.',
    'ck_users_username' => 'Username format is invalid.', 'ck_users_role' => 'Role is not valid.', 'ck_users_email' => 'Email address is invalid.',
    'uq_services_code' => 'A service with that code already exists.', 'uq_services_name' => 'A service with that name already exists.',
    'uq_items_sku' => 'An inventory item with that SKU already exists.', 'uq_users_username_ci' => 'That username is already taken.', 'uq_users_email_ci' => 'That email address is already used by another account.',
    'uq_puroks_name' => 'A purok with that name already exists.',
];

/* =========================================================
   ERRORS & RESPONSES
========================================================= */
final class ApiError extends RuntimeException
{
    public function __construct(
        public int $status,
        public string $errCode,
        string $message,
        public array $details = [],
        public bool $retryable = false,
        public ?int $retryAfter = null
    ) {
        parent::__construct($message);
    }
}

function api_fail(int $status, string $code, string $message, array $details = []): void
{
    throw new ApiError($status, $code, $message, $details);
}

function api_request_id(): string
{
    static $id = null;
    return $id ??= bin2hex(random_bytes(6));
}

function api_respond(int $status, array $body, array $headers = []): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('X-Request-Id: ' . api_request_id());
    foreach ($headers as $k => $v) {
        header("$k: $v");
    }
    $body['request_id'] = api_request_id();
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
    exit;
}

function api_error_response(ApiError $e): void
{
    $headers = [];
    if ($e->retryAfter !== null) {
        $headers['Retry-After'] = (string) $e->retryAfter;
    }
    api_respond($e->status, array_filter([
        'success' => false, 'ok' => false,
        'error' => $e->getMessage(),                 // legacy clients read `error` as a string
        'code' => $e->errCode,
        'retryable' => $e->retryable,
        'details' => $e->details ?: null,
    ], static fn ($v) => $v !== null), $headers);
}

/* ---------- PostgreSQL error translation ---------- */
function api_pg_state(PDOException $e): string
{
    return (string) ($e->errorInfo[0] ?? $e->getCode());
}

function api_pg_message(PDOException $e): string
{
    $m = (string) ($e->errorInfo[2] ?? $e->getMessage());
    return preg_match('/ERROR:\s+(.+?)(?:\R(?:DETAIL|CONTEXT|HINT|LINE)\b|$)/s', $m, $mm) ? trim($mm[1]) : trim($m);
}

/** Message written by our own RAISE EXCEPTION, or $fallback when it carries driver/constraint text. */
function api_authored(string $msg, string $fallback): string
{
    foreach (['relation "', 'violates', 'SQLSTATE', 'CONTEXT', 'PL/pgSQL', 'DETAIL', 'constraint'] as $bad) {
        if (stripos($msg, $bad) !== false) {
            if (preg_match('/constraint "([^"]+)"/', $msg, $c) && isset(API_CONSTRAINT_MESSAGES[$c[1]])) {
                return API_CONSTRAINT_MESSAGES[$c[1]];
            }
            return $fallback;
        }
    }
    return $msg !== '' ? mb_strimwidth($msg, 0, 300, '…') : $fallback;
}

function api_map_pdo(PDOException $e, array $details = []): ApiError
{
    $state = api_pg_state($e);
    $raw = api_pg_message($e);
    error_log(sprintf('api.php [%s] SQLSTATE %s: %s', api_request_id(), $state, $e->getMessage()));

    if (pg_is_transient($e)) {
        return new ApiError(503, 'db_unavailable',
            'The database is temporarily unavailable (it may be failing over). Please retry in a few seconds. If you were saving something, check whether it was applied before repeating it.',
            $details, true, 3);
    }
    return match (true) {
        $state === '28000' => new ApiError(401, 'session_invalid', 'Your account is no longer active. Please sign in again.', $details),
        $state === '42501' => new ApiError(403, 'forbidden', 'Your role is not permitted to perform this action.', $details),
        $state === 'P0002' => new ApiError(404, 'not_found', api_authored($raw, 'The requested record was not found.'), $details),
        $state === '23505' => new ApiError(409, 'conflict', api_authored($raw, 'That value already exists.'), $details),
        $state === '23503' => new ApiError(422, 'invalid_reference', api_authored($raw, 'A referenced record does not exist or is inactive.'), $details),
        $state === '23514' => new ApiError(422, 'rule_violation', api_authored($raw, 'The change was rejected by a database rule.'), $details),
        $state === '23502' => new ApiError(422, 'missing_value', 'A required value is missing.', $details),
        $state === 'P0001' => new ApiError(422, 'validation_failed', api_authored($raw, 'The request was rejected by validation.'), $details),
        $state === '22023' => new ApiError(422, 'invalid_parameter', api_authored($raw, 'A parameter value is not valid.'), $details),
        str_starts_with($state, '22') => new ApiError(400, 'bad_value', 'A value has the wrong format or is out of range.', $details),
        in_array($state, ['40001', '40P01'], true) => new ApiError(409, 'serialization_conflict', 'The change conflicted with another update. Please retry.', $details, true, 1),
        $state === '57014' => new ApiError(504, 'query_timeout', 'The request took too long and was cancelled. Try narrowing the filters.', $details, true),
        default => new ApiError(500, 'internal_error', 'Unexpected server error.', $details),
    };
}

/* =========================================================
   INPUT VALIDATION
========================================================= */
function api_bad(string $field, string $msg): void
{
    throw new ApiError(422, 'validation_failed', 'Validation failed: ' . $msg, ['fields' => [$field => $msg]]);
}

function in_str(array $in, string $k, int $max = 255, bool $req = false): ?string
{
    $v = $in[$k] ?? null;
    if ($v === null || (is_string($v) && trim($v) === '')) {
        if ($req) api_bad($k, "$k is required.");
        return null;
    }
    if (!is_scalar($v) || is_bool($v)) api_bad($k, "$k must be text.");
    $v = trim((string) $v);
    if (mb_strlen($v) > $max) api_bad($k, "$k must be at most $max characters.");
    return $v;
}

function in_int(array $in, string $k, int $min = 1, int $max = PHP_INT_MAX, bool $req = false): ?int
{
    $v = $in[$k] ?? null;
    if ($v === null || $v === '') {
        if ($req) api_bad($k, "$k is required.");
        return null;
    }
    $i = filter_var($v, FILTER_VALIDATE_INT);
    if ($i === false || $i < $min || $i > $max) api_bad($k, "$k must be a whole number between $min and $max.");
    return $i;
}

function in_num(array $in, string $k, float $min, float $max): ?string
{
    $v = $in[$k] ?? null;
    if ($v === null || $v === '') return null;
    if (!is_numeric($v) || (float) $v < $min || (float) $v > $max) api_bad($k, "$k must be a number between $min and $max.");
    return (string) $v;
}

function in_bool(array $in, string $k): ?string
{
    if (!array_key_exists($k, $in) || $in[$k] === null || $in[$k] === '') return null;
    $b = filter_var($in[$k], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    if ($b === null) api_bad($k, "$k must be true or false.");
    return $b ? 'true' : 'false';
}

function in_enum(array $in, string $k, array $allowed, bool $req = false, ?string $default = null): ?string
{
    $v = in_str($in, $k, 40, $req);
    if ($v === null) return $default;
    if (!in_array($v, $allowed, true)) api_bad($k, "$k must be one of: " . implode(', ', $allowed) . '.');
    return $v;
}

function in_date(array $in, string $k, bool $req = false): ?string
{
    $v = in_str($in, $k, 10, $req);
    if ($v === null) return null;
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $v);
    if ($d === false || $d->format('Y-m-d') !== $v) api_bad($k, "$k must be a date (YYYY-MM-DD).");
    return $v;
}

/** ISO-8601 timestamp; a value without a timezone is read as Asia/Manila. */
function in_ts(array $in, string $k): ?string
{
    $v = in_str($in, $k, 40);
    if ($v === null) return null;
    try {
        return (new DateTimeImmutable($v, new DateTimeZone(API_TZ)))->format('c');
    } catch (Throwable) {
        api_bad($k, "$k must be an ISO-8601 date-time.");
    }
    return null;
}

function api_page(array $in, int $def = 25, int $max = 100): array
{
    return [in_int($in, 'limit', 1, $max) ?? $def, in_int($in, 'offset', 0, 100000) ?? 0];
}

function api_trim_more(array &$rows, int $limit): bool
{
    $more = count($rows) > $limit;
    $rows = array_slice($rows, 0, $limit);
    return $more;
}

/* =========================================================
   SESSION / PRINCIPAL
========================================================= */
function api_destroy_session(string $reason = 'manual'): void
{
    agap_record_logout($reason);   // staff only, audit entry "signed out" / "signed out after being inactive"; never throws
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_regenerate_id(true);
    }
}

function api_csrf_token(): string
{
    return $_SESSION['notif_csrf'] ??= bin2hex(random_bytes(32));   // same key the notification bell already uses
}

/** Who is calling: ['kind' => anon|guest|resident|staff, 'key' => role key used for routing, ...]. */
function api_principal(): array
{
    static $p = null;
    if ($p !== null) return $p;

    $u = current_user();
    if ($u && ($u['auth_backend'] ?? '') === 'postgresql' && in_array($u['role'] ?? '', API_ROLES_STAFF, true)) {
        $now = time();
        if ($now - (int) ($_SESSION['last_activity'] ?? $now) > AGAP_SESSION_IDLE_TIMEOUT) {
            api_destroy_session('idle');
            return $p = ['kind' => 'anon', 'key' => 'anon', 'expired' => true];
        }
        $_SESSION['last_activity'] = $now;
        $id = filter_var($_SESSION['user_id'] ?? ($u['user_id'] ?? ($u['id'] ?? null)), FILTER_VALIDATE_INT);
        return $p = ['kind' => 'staff', 'key' => (string) $u['role'], 'role' => (string) $u['role'],
                     'user_id' => $id === false ? 0 : $id, 'name' => (string) ($u['name'] ?? '')];
    }
    if (!empty($_SESSION['resident']['resident_id'])) {
        return $p = ['kind' => 'resident', 'key' => 'resident', 'resident_id' => (int) $_SESSION['resident']['resident_id'],
                     'name' => (string) ($_SESSION['resident']['full_name'] ?? '')];
    }
    if (is_guest()) {
        return $p = ['kind' => 'guest', 'key' => 'guest'];
    }
    return $p = ['kind' => 'anon', 'key' => 'anon'];
}

/** p_actor for every procedure call. */
function api_actor(array $p): int
{
    if (($p['user_id'] ?? 0) < 1) {
        api_fail(401, 'session_invalid', 'Your session has no user id. Please sign in again.');
    }
    return (int) $p['user_id'];
}

function api_db_role(array $route, array $p): string
{
    return match ($route['db']) {
        'staff' => $p['role'],
        'auth' => 'auth',
        'resident_auth' => 'resident_auth',
        'guest' => 'guest',
        'public' => match ($p['kind']) {
            'staff' => $p['role'],
            'resident' => !empty($route['resident_db']) ? 'resident_auth' : 'guest',
            default => 'guest',
        },
    };
}

/* Session-based throttle for the credential endpoints (an IP-level limiter at the web server is still advised). */
function api_throttle_check(string $bucket, int $max, int $window): void
{
    $now = time();
    $hits = array_values(array_filter($_SESSION['api_throttle'][$bucket] ?? [], static fn ($t) => $now - $t < $window));
    $_SESSION['api_throttle'][$bucket] = $hits;
    if (count($hits) >= $max) {
        throw new ApiError(429, 'too_many_attempts', 'Too many failed attempts. Please wait before trying again.', [], true, $window - ($now - min($hits)));
    }
}

function api_throttle_hit(string $bucket): void
{
    $_SESSION['api_throttle'][$bucket][] = time();
}

/* =========================================================
   DATABASE ACCESS
========================================================= */
function api_exec(PDO $pdo, string $sql, array $params = []): PDOStatement
{
    $st = $pdo->prepare($sql);
    foreach (array_values($params) as $i => $v) {
        $st->bindValue($i + 1, $v, $v === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
    }
    $st->execute();
    return $st;
}

/** Read as a specific PostgreSQL role; pg_run() reconnects once on failover. */
function api_rows(string $dbRole, string $sql, array $params = []): array
{
    return pg_run($dbRole, fn (PDO $pdo) => api_exec($pdo, $sql, $params)->fetchAll(PDO::FETCH_ASSOC));
}

/**
 * All steps of $fn(PDO) run in ONE transaction (all-or-nothing). Retried once only when
 * the error proves nothing was committed (cannot connect / standby read-only / not ready).
 */
function api_write(string $dbRole, callable $fn): mixed
{
    for ($attempt = 0; ; $attempt++) {
        $pdo = null;
        try {
            $pdo = pg_db($dbRole, $attempt > 0);
            $pdo->beginTransaction();
            $result = $fn($pdo);
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                try { $pdo->rollBack(); } catch (Throwable) { /* connection already gone */ }
            }
            $retry = $e instanceof PDOException && (
                in_array(api_pg_state($e), ['25006', '57P03', '08001'], true) || ($pdo === null && pg_is_transient($e)));
            if ($attempt === 0 && $retry) {
                usleep(750000);
                continue;
            }
            throw $e;
        }
    }
}

/** CALL helper that returns the INOUT row (or []). */
function api_call(PDO $pdo, string $sql, array $params): array
{
    return api_exec($pdo, $sql, $params)->fetch(PDO::FETCH_ASSOC) ?: [];
}

function api_last_audit_action(string $table, int $id): ?string
{
    try {
        return api_rows('admin', 'SELECT * FROM fn_audit_trail(?::text, ?::text, ?::integer)', [$table, (string) $id, '1'])[0]['action'] ?? null;
    } catch (Throwable) {
        return null;
    }
}

/* =========================================================
   NOTIFICATIONS (bell): derived from fn_* data, read-state kept in the session
========================================================= */
function api_notifications(array $p, string $db): array
{
    // The bell polls every minute per open tab: reuse the computed alert list for 30 s
    // instead of hitting the 1M-row dashboard summary and the stock check each time.
    $cache = $_SESSION['notif_cache'] ?? null;
    if (is_array($cache) && ($cache['role'] ?? '') === $db && (int) ($cache['t'] ?? 0) > time() - 30) {
        $alerts = $cache['alerts'];
        return api_notifications_present($alerts);
    }

    $alerts = [];
    $sum = api_rows($db, 'SELECT * FROM fn_dashboard_summary()')[0] ?? [];
    $items = api_rows($db, 'SELECT * FROM fn_inventory_stock_check(false, NULL::text)');

    if ((int) ($sum['open_reports'] ?? 0) > 0) {
        $n = (int) $sum['open_reports'];
        $alerts[] = ['key' => "reports:open:$n", 'type' => 'reports', 'title' => 'Open health reports',
                     'message' => number_format($n) . ' report' . ($n === 1 ? ' is' : 's are') . ' Pending or In Progress.', 'link' => 'health-reports.php'];
    }
    foreach ($items as $i) {
        if (in_array($i['expiry_status'], ['Expired', 'Expiring Soon'], true)) {
            $alerts[] = ['key' => "expiry:{$i['item_id']}:{$i['expiry_status']}", 'type' => 'expiry', 'title' => $i['expiry_status'] . ': ' . $i['item_name'],
                         'message' => $i['expiry_status'] === 'Expired' ? 'Expired on ' . $i['expiry_date'] . '. Dispose of remaining stock.' : 'Expires in ' . (int) $i['days_to_expiry'] . ' days.',
                         'link' => 'inventory.php'];
        }
    }
    foreach ($items as $i) {
        if ($i['stock_status'] !== 'OK') {
            $alerts[] = ['key' => "stock:{$i['item_id']}:{$i['stock_status']}", 'type' => 'low_stock', 'title' => $i['stock_status'] . ': ' . $i['item_name'],
                         'message' => (int) $i['current_stock'] . ' ' . $i['unit'] . ' left (reorder at ' . (int) $i['reorder_level'] . ').', 'link' => 'inventory.php'];
        }
    }
    $alerts = array_slice($alerts, 0, 30);
    $_SESSION['notif_cache'] = ['t' => time(), 'role' => $db, 'alerts' => $alerts];
    return api_notifications_present($alerts);
}

/** Applies the per-session read/dismissed state to a fresh or cached alert list. */
function api_notifications_present(array $alerts): array
{
    $state = &$_SESSION['notif_state'];
    $state ??= ['read' => [], 'dismissed' => []];
    $_SESSION['notif_map'] = [];
    $out = []; $unread = 0;
    foreach ($alerts as $a) {
        if (isset($state['dismissed'][$a['key']])) continue;
        $id = (int) sprintf('%u', crc32($a['key']));
        $_SESSION['notif_map'][$id] = $a['key'];
        $isRead = isset($state['read'][$a['key']]);
        $unread += $isRead ? 0 : 1;
        $out[] = ['id' => $id, 'type' => $a['type'], 'title' => $a['title'], 'message' => $a['message'], 'link' => $a['link'], 'is_read' => $isRead];
    }
    // keep session state small
    $state['read'] = array_slice($state['read'], -200, null, true);
    $state['dismissed'] = array_slice($state['dismissed'], -200, null, true);
    return ['unread' => $unread, 'notifications' => $out];
}

function api_notification_action(string $action, array $in): void
{
    $state = &$_SESSION['notif_state'];
    $state ??= ['read' => [], 'dismissed' => []];
    $map = $_SESSION['notif_map'] ?? [];
    $id = in_int($in, 'id', 1, 4294967295);
    switch ($action) {
        case 'mark_read':  if ($id !== null && isset($map[$id])) $state['read'][$map[$id]] = true; break;
        case 'delete':     if ($id !== null && isset($map[$id])) $state['dismissed'][$map[$id]] = true; break;
        case 'mark_all_read': foreach ($map as $key) $state['read'][$key] = true; break;
        default: api_fail(400, 'invalid_action', 'Invalid notification action.');
    }
}

/* =========================================================
   ROUTES
========================================================= */
function api_route(string $method, array $roles, string $db, callable $h, array $opt = []): array
{
    return ['method' => $method, 'roles' => $roles, 'db' => $db, 'handler' => $h] + $opt;
}

function api_routes(): array
{
    $S = API_ROLES_STAFF;

    return [
        /* ---------- session & health ---------- */
        'session' => api_route('GET', API_ROLES_ALL, 'guest', function (array $in, array $p): array {
            return ['data' => ['authenticated' => in_array($p['kind'], ['staff', 'resident'], true), 'kind' => $p['kind'],
                               'role' => $p['role'] ?? $p['kind'], 'name' => $p['name'] ?? null, 'csrf_token' => api_csrf_token()]];
        }),
        'health' => api_route('GET', API_ROLES_ALL, 'public', function (array $in, array $p, string $db): array {
            $r = pg_run($db, fn (PDO $pdo) => $pdo->query("SELECT current_user::text AS db_user, pg_is_in_recovery() AS standby")->fetch(PDO::FETCH_ASSOC));
            $data = ['status' => 'ok'];
            if (($p['role'] ?? '') === 'admin') {
                $data += ['db_role' => $r['db_user'], 'standby' => (bool) $r['standby']];
            }
            return ['data' => $data];
        }),

        /* ---------- authentication (agap_auth / agap_resident_auth) ---------- */
        'guest.start' => api_route('POST', ['anon', 'guest'], 'guest', function (): array {
            start_guest_session();
            return ['data' => ['kind' => 'guest', 'csrf_token' => api_csrf_token()]];
        }),
        'auth.login' => api_route('POST', ['anon'], 'auth', function (array $in): array {
            api_throttle_check('login', 5, 900);
            $login = in_str($in, 'username', 120, true);
            $password = (string) ($in['password'] ?? '');
            if ($password === '' || strlen($password) > 1024) api_bad('password', 'password is required.');

            $u = api_rows('auth', 'SELECT * FROM fn_auth_get_user(?::text)', [$login])[0] ?? null;
            static $dummy = null;
            $dummy ??= password_hash('not-a-real-password', PASSWORD_BCRYPT);
            $ok = password_verify($password, $u['password_hash'] ?? $dummy);   // constant work even for unknown users
            $active = $u && api_b($u['is_active']);

            if ($u && $active && api_b($u['is_locked'])) {
                throw new ApiError(423, 'account_locked', 'This account is temporarily locked. Please try again in about 15 minutes.', [], true, 900);
            }
            $ip = filter_var($_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP) ?: null;
            if (!$u || !$active || !$ok) {
                if ($u && $active) {
                    api_write('auth', fn (PDO $pdo) => api_exec($pdo, 'CALL sp_record_login(?::integer, false, ?::inet)', [(string) $u['user_id'], $ip]));
                }
                api_throttle_hit('login');
                api_fail(401, 'invalid_credentials', 'Invalid username or password.');
            }
            api_write('auth', fn (PDO $pdo) => api_exec($pdo, 'CALL sp_record_login(?::integer, true, ?::inet)', [(string) $u['user_id'], $ip]));

            session_regenerate_id(true);
            unset($_SESSION['guest'], $_SESSION['resident']);
            $_SESSION['user'] = ['id' => (int) $u['user_id'], 'user_id' => (int) $u['user_id'], 'username' => $u['username'], 'name' => $u['full_name'],
                                 'email' => null, 'role' => $u['role'], 'auth_backend' => 'postgresql'];
            $_SESSION['user_id'] = (int) $u['user_id'];
            $_SESSION['last_activity'] = time();
            unset($_SESSION['notif_csrf']);
            return ['data' => ['role' => $u['role'], 'name' => $u['full_name'], 'csrf_token' => api_csrf_token()]];
        }),
        'resident.login' => api_route('POST', ['anon', 'guest'], 'resident_auth', function (array $in): array {
            api_throttle_check('resident_login', 5, 900);
            $rows = api_rows('resident_auth', 'SELECT * FROM fn_resident_login_lookup(?::text, ?::text, ?::date)',
                [in_str($in, 'last_name', 80, true), in_str($in, 'first_name', 80, true), in_date($in, 'birth_date', true)]);
            if (count($rows) !== 1) {
                api_throttle_hit('resident_login');
                if (count($rows) > 1) api_fail(409, 'ambiguous_identity', 'We could not uniquely identify you. Please visit the health center.');
                api_fail(401, 'resident_not_found', 'No matching resident record was found.');
            }
            // Audit the resident sign-in (residents have no users row). Never blocks the portal.
            try {
                $rip = filter_var($_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP) ?: null;
                api_write('resident_auth', fn (PDO $pdo) => api_exec($pdo, 'CALL sp_record_resident_login(?::bigint, ?::inet)', [(string) $rows[0]['resident_id'], $rip]));
            } catch (Throwable $e) {
                error_log('AGAPBAYAN sp_record_resident_login error: ' . $e->getMessage());
            }
            session_regenerate_id(true);
            unset($_SESSION['guest'], $_SESSION['user']);
            $_SESSION['resident'] = ['resident_id' => (int) $rows[0]['resident_id'], 'full_name' => $rows[0]['full_name'], 'purok_name' => $rows[0]['purok_name'], 'started_at' => time()];
            unset($_SESSION['notif_csrf']);
            return ['data' => ['name' => $rows[0]['full_name'], 'purok_name' => $rows[0]['purok_name'], 'csrf_token' => api_csrf_token()]];
        }),
        'auth.logout' => api_route('POST', ['guest', 'resident', 'health_worker', 'admin'], 'guest', function (): array {
            api_destroy_session();
            return ['data' => ['logged_out' => true]];
        }),

        /* ---------- public reads (agap_guest / agap_resident_auth / staff role) ---------- */
        'public.announcements' => api_route('GET', API_ROLES_ALL, 'public', function (array $in, array $p, string $db): array {
            return ['data' => api_rows($db, 'SELECT * FROM fn_public_announcements(?::integer)', [(string) (in_int($in, 'limit', 1, 100) ?? 20)])];
        }, ['resident_db' => true]),
        'public.services' => api_route('GET', API_ROLES_ALL, 'public', fn (array $in, array $p, string $db): array =>
            ['data' => api_rows($db, 'SELECT * FROM fn_list_services(true)')]),
        'public.purok_summary' => api_route('GET', API_ROLES_ALL, 'public', function (array $in, array $p, string $db): array {
            [$from, $to] = api_range($in);
            return ['data' => api_rows($db, 'SELECT * FROM fn_purok_summary(COALESCE(?::date, current_date - 30), COALESCE(?::date, current_date))', [$from, $to])];
        }),

        /* ---------- staff reads ---------- */
        'notifications.list' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            $n = api_notifications($p, $db);
            return ['data' => $n['notifications'], 'extra' => ['unread' => $n['unread'], 'notifications' => $n['notifications']]];
        }),
        'dashboard.summary' => api_route('GET', $S, 'staff', fn (array $in, array $p, string $db): array =>
            ['data' => api_rows($db, 'SELECT * FROM fn_dashboard_summary()')[0] ?? []]),
        'stats.monthly' => api_route('GET', $S, 'staff', fn (array $in, array $p, string $db): array =>
            ['data' => api_rows($db, 'SELECT * FROM fn_monthly_report_stats(?::integer)', [in_int($in, 'year', 2000, 2100) === null ? null : (string) in_int($in, 'year', 2000, 2100)])]),
        'stats.services' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$from, $to] = api_range($in);
            return ['data' => api_rows($db, 'SELECT * FROM fn_service_utilization(COALESCE(?::date, current_date - 30), COALESCE(?::date, current_date))', [$from, $to])];
        }),
        'puroks.summary' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$from, $to] = api_range($in);
            return ['data' => api_rows($db, 'SELECT * FROM fn_purok_summary(COALESCE(?::date, current_date - 30), COALESCE(?::date, current_date))', [$from, $to])];
        }),
        'residents.search' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$limit, $offset] = api_page($in);
            $rows = api_rows($db, 'SELECT * FROM fn_search_residents(?::text, ?::integer, ?::integer, ?::integer)',
                [in_str($in, 'q', 100), ($v = in_int($in, 'purok_id')) === null ? null : (string) $v, (string) ($limit + 1), (string) $offset]);
            $more = api_trim_more($rows, $limit);
            return ['data' => $rows, 'meta' => ['limit' => $limit, 'offset' => $offset, 'has_more' => $more]];
        }),
        'reports.search' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$limit, $offset] = api_page($in);
            $f = api_report_filters($in);
            $rows = api_rows($db, 'SELECT * FROM fn_search_health_reports(?::bigint, ?::integer, ?::integer, ?::text, ?::date, ?::date, ?::text, ?::integer, ?::integer)',
                array_merge($f, [(string) ($limit + 1), (string) $offset]));
            $meta = ['limit' => $limit, 'offset' => $offset, 'has_more' => api_trim_more($rows, $limit)];
            if (in_bool($in, 'with_total') === 'true') {     // COUNT(*) over 1M+ rows only on request
                $meta['total'] = (int) api_rows($db, 'SELECT fn_count_health_reports(?::bigint, ?::integer, ?::integer, ?::text, ?::date, ?::date, ?::text) AS n', $f)[0]['n'];
            }
            return ['data' => $rows, 'meta' => $meta];
        }),
        'reports.get' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            $row = api_rows($db, 'SELECT * FROM fn_get_health_report(?::bigint)', [(string) in_int($in, 'id', 1, PHP_INT_MAX, true)])[0] ?? null;
            if (!$row) api_fail(404, 'not_found', 'Health report not found.');
            return ['data' => $row];
        }),
        'inventory.stock' => api_route('GET', $S, 'staff', fn (array $in, array $p, string $db): array =>
            ['data' => api_rows($db, 'SELECT * FROM fn_inventory_stock_check(?::boolean, ?::text)',
                [in_bool($in, 'only_low') ?? 'false', in_enum($in, 'category', API_ITEM_CATS)])]),
        'inventory.history' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$limit, $offset] = api_page($in, 50, 200);
            $rows = api_rows($db, 'SELECT * FROM fn_inventory_item_history(?::integer, ?::integer, ?::integer)',
                [(string) in_int($in, 'item_id', 1, PHP_INT_MAX, true), (string) ($limit + 1), (string) $offset]);
            return ['data' => array_slice($rows, 0, $limit), 'meta' => ['limit' => $limit, 'offset' => $offset, 'has_more' => count($rows) > $limit]];
        }),
        'inventory.check' => api_route('GET', $S, 'staff', fn (array $in, array $p, string $db): array =>
            ['data' => ['sufficient' => api_b(api_rows($db, 'SELECT fn_is_stock_sufficient(?::integer, ?::integer) AS ok',
                [(string) in_int($in, 'item_id', 1, PHP_INT_MAX, true), (string) in_int($in, 'quantity', 1, 1000000, true)])[0]['ok'] ?? false)]]),
        'services.list' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            // only administrators may see inactive services
            $onlyActive = ($p['role'] === 'admin' && in_bool($in, 'include_inactive') === 'true') ? 'false' : 'true';
            return ['data' => api_rows($db, 'SELECT * FROM fn_list_services(?::boolean)', [$onlyActive])];
        }),
        'announcements.list' => api_route('GET', $S, 'staff', function (array $in, array $p, string $db): array {
            [$limit, $offset] = api_page($in, 50, 200);
            if ($p['role'] === 'admin') {
                $rows = api_rows($db, 'SELECT * FROM fn_list_announcements_admin(?::integer, ?::integer)', [(string) ($limit + 1), (string) $offset]);
                return ['data' => array_slice($rows, 0, $limit), 'meta' => ['limit' => $limit, 'offset' => $offset, 'has_more' => count($rows) > $limit, 'scope' => 'all']];
            }
            // health workers are not granted the admin list: they see live posts only
            return ['data' => api_rows($db, 'SELECT * FROM fn_public_announcements(?::integer)', [(string) $limit]), 'meta' => ['scope' => 'live']];
        }),
        'audit.trail' => api_route('GET', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $rows = api_rows($db, 'SELECT * FROM fn_audit_trail(?::text, ?::text, ?::integer)',
                [in_enum($in, 'table', API_AUDIT_TABLES), in_str($in, 'record_id', 30), (string) (in_int($in, 'limit', 1, 1000) ?? 100)]);
            foreach ($rows as &$r) {
                $r['old_data'] = isset($r['old_data']) ? json_decode((string) $r['old_data'], true) : null;
                $r['new_data'] = isset($r['new_data']) ? json_decode((string) $r['new_data'], true) : null;
            }
            return ['data' => $rows, 'meta' => ['append_only' => true]];
        }),

        /* ---------- staff writes: residents & health reports ---------- */
        'residents.create' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $a = (string) api_actor($p);
            $args = [$a, (string) in_int($in, 'purok_id', 1, PHP_INT_MAX, true), in_str($in, 'first_name', 80, true), in_str($in, 'middle_name', 80),
                     in_str($in, 'last_name', 80, true), strtoupper((string) in_enum($in, 'sex', ['M', 'F', 'm', 'f'], true)), in_date($in, 'birth_date', true),
                     in_enum($in, 'civil_status', API_CIVIL, false, 'Single'), api_contact($in), in_str($in, 'address_line', 200), in_bool($in, 'is_pwd') ?? 'false'];
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo,
                'CALL sp_create_resident(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::text, ?::date, ?::text, ?::text, ?::text, ?::boolean, NULL::bigint)', $args))['p_resident_id'] ?? 0);
            return ['status' => 201, 'data' => ['resident_id' => $id], 'effects' => api_effects('residents', $id)];
        }),
        'residents.deactivate' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_deactivate_resident(?::integer, ?::bigint)', [(string) api_actor($p), (string) $id]));
            return ['data' => ['resident_id' => $id, 'is_active' => false], 'effects' => api_effects('residents', $id, 'Soft-deactivated: the resident and their health-report history are kept.')];
        }),
        'reports.create' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $args = api_report_args($in);
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo, api_sql_create_report(), array_merge([(string) api_actor($p)], $args)))['p_report_id'] ?? 0);
            return ['status' => 201, 'data' => ['report_id' => $id], 'effects' => api_effects('health_reports', $id, 'purok_id and completed_at are set by triggers.')];
        }),
        /* Multi-step: the visit AND the medicines dispensed for it are saved atomically. */
        'reports.create_with_dispense' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $args = api_report_args($in);
            $lines = $in['dispense'] ?? [];
            if (!is_array($lines) || !$lines || count($lines) > 20) api_bad('dispense', 'dispense must be a list of 1–20 items.');
            $clean = [];
            foreach (array_values($lines) as $i => $l) {
                if (!is_array($l)) api_bad("dispense.$i", 'Each dispense entry must be an object.');
                $clean[] = [in_int($l, 'item_id', 1, PHP_INT_MAX, true), in_int($l, 'quantity', 1, 1000000, true), in_str($l, 'remarks', 200)];
            }
            $actor = (string) api_actor($p);
            $out = api_write($db, function (PDO $pdo) use ($args, $clean, $actor): array {
                $reportId = (string) (api_call($pdo, api_sql_create_report(), array_merge([$actor], $args))['p_report_id'] ?? '');
                $done = [];
                foreach ($clean as [$item, $qty, $remarks]) {
                    try {
                        $r = api_call($pdo, 'CALL sp_create_inventory_txn(?::integer, ?::integer, ?::text, ?::integer, ?::bigint, ?::integer, ?::text, NULL::bigint, NULL::integer)',
                            [$actor, (string) $item, 'OUT', (string) $qty, $reportId, null, $remarks]);
                    } catch (PDOException $e) {
                        throw api_map_pdo($e, ['failed_step' => 'dispense', 'item_id' => $item, 'rolled_back' => true]);
                    }
                    $done[] = ['item_id' => $item, 'quantity' => $qty, 'txn_id' => (int) $r['p_txn_id'], 'new_stock' => (int) $r['p_new_stock']];
                }
                return ['report_id' => (int) $reportId, 'dispensed' => $done];
            });
            return ['status' => 201, 'data' => $out, 'effects' => api_effects('health_reports', $out['report_id'], 'Report and stock movements were saved in one transaction; stock was updated by trigger.')];
        }),
        'reports.update' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            $args = [(string) api_actor($p), (string) $id, ($v = in_int($in, 'service_id')) === null ? null : (string) $v, in_date($in, 'visit_date'),
                     in_enum($in, 'visit_type', API_VISIT_TYPES), in_str($in, 'chief_complaint', 200), in_str($in, 'diagnosis', 200), in_num($in, 'temperature_c', 30, 45),
                     ($v = in_int($in, 'bp_systolic', 50, 260)) === null ? null : (string) $v, ($v = in_int($in, 'bp_diastolic', 30, 160)) === null ? null : (string) $v,
                     in_enum($in, 'status', API_STATUSES), in_str($in, 'remarks', 2000)];
            if (count(array_filter(array_slice($args, 2), static fn ($x) => $x !== null)) === 0) api_bad('fields', 'Provide at least one field to change.');
            api_write($db, fn (PDO $pdo) => api_exec($pdo,
                'CALL sp_update_health_report(?::integer, ?::bigint, ?::integer, ?::date, ?::text, ?::text, ?::text, ?::numeric, ?::integer, ?::integer, ?::text, ?::text)', $args));
            return ['data' => ['report_id' => $id], 'effects' => api_effects('health_reports', $id, 'Status rules and completed_at are enforced by trigger.')];
        }),
        'reports.delete' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_delete_health_report(?::integer, ?::bigint)', [(string) api_actor($p), (string) $id]));
            return ['data' => ['report_id' => $id, 'deleted' => true], 'effects' => api_effects('health_reports', $id, 'Linked inventory ledger rows are kept; old values stay in the audit log.')];
        }),

        /* ---------- staff writes: services (admin) ---------- */
        'services.create' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $code = strtoupper((string) in_str($in, 'service_code', 20, true));
            if (!preg_match('/^[A-Z0-9_-]{2,20}$/', $code)) api_bad('service_code', 'service_code must be 2–20 letters, numbers, - or _.');
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo, 'CALL sp_create_service(?::integer, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
                [(string) api_actor($p), $code, in_str($in, 'service_name', 120, true), in_enum($in, 'category', API_SVC_CATS, false, 'Other'), in_str($in, 'description', 2000)]))['p_service_id'] ?? 0);
            return ['status' => 201, 'data' => ['service_id' => $id], 'effects' => api_effects('health_services', $id)];
        }),
        'services.update' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_update_service(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::boolean)',
                [(string) api_actor($p), (string) $id, in_str($in, 'service_name', 120), in_enum($in, 'category', API_SVC_CATS), in_str($in, 'description', 2000), in_bool($in, 'is_active')]));
            return ['data' => ['service_id' => $id], 'effects' => api_effects('health_services', $id)];
        }),
        'services.delete' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_delete_service(?::integer, ?::integer)', [(string) api_actor($p), (string) $id]));
            $deleted = api_last_audit_action('health_services', $id) === 'DELETE';
            return ['data' => ['service_id' => $id, 'outcome' => $deleted ? 'deleted' : 'deactivated'],
                    'effects' => api_effects('health_services', $id, $deleted ? 'No health reports used it, so it was deleted.' : 'Health reports reference it, so it was deactivated instead of deleted.')];
        }),

        /* ---------- staff writes: announcements ---------- */
        'announcements.create' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $pub = in_bool($in, 'is_published') ?? 'false';
            [$at, $exp] = api_window($in);
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo,
                'CALL sp_create_announcement(?::integer, ?::text, ?::text, ?::text, ?::boolean, ?::timestamptz, ?::timestamptz, NULL::integer)',
                [(string) api_actor($p), in_str($in, 'title', 200, true), in_str($in, 'body', 10000, true), in_enum($in, 'category', API_ANN_CATS, false, 'General'), $pub, $at, $exp]))['p_announcement_id'] ?? 0);
            return ['status' => 201, 'data' => ['announcement_id' => $id],
                    'effects' => api_effects('announcements', $id, ($pub === 'true' && $at === null) ? 'publish_at was set to the current time by trigger.' : null)];
        }),
        'announcements.update' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            [$at, $exp] = api_window($in);
            api_write($db, fn (PDO $pdo) => api_exec($pdo,
                'CALL sp_update_announcement(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::boolean, ?::timestamptz, ?::timestamptz)',
                [(string) api_actor($p), (string) $id, in_str($in, 'title', 200), in_str($in, 'body', 10000), in_enum($in, 'category', API_ANN_CATS), in_bool($in, 'is_published'), $at, $exp]));
            return ['data' => ['announcement_id' => $id], 'effects' => api_effects('announcements', $id, 'Omitted fields keep their value; times cannot be cleared by an update.')];
        }),
        'announcements.delete' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_delete_announcement(?::integer, ?::integer)', [(string) api_actor($p), (string) $id]));
            return ['data' => ['announcement_id' => $id, 'deleted' => true], 'effects' => api_effects('announcements', $id)];
        }),

        /* ---------- staff writes: inventory ---------- */
        'inventory.item.create' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo,
                'CALL sp_create_inventory_item(?::integer, ?::text, ?::text, ?::text, ?::text, ?::integer, ?::date, NULL::integer)',
                [(string) api_actor($p), in_str($in, 'sku', 30, true), in_str($in, 'item_name', 150, true), in_enum($in, 'category', API_ITEM_CATS, false, 'Other'),
                 in_str($in, 'unit', 20, true), (string) (in_int($in, 'reorder_level', 0, 1000000) ?? 10), in_date($in, 'expiry_date')]))['p_item_id'] ?? 0);
            return ['status' => 201, 'data' => ['item_id' => $id], 'effects' => api_effects('inventory_items', $id, 'Stock starts at 0 and changes only through transactions.')];
        }),
        'inventory.item.update' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_update_inventory_item(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::integer, ?::date, ?::boolean)',
                [(string) api_actor($p), (string) $id, in_str($in, 'item_name', 150), in_enum($in, 'category', API_ITEM_CATS), in_str($in, 'unit', 20),
                 ($v = in_int($in, 'reorder_level', 0, 1000000)) === null ? null : (string) $v, in_date($in, 'expiry_date'), in_bool($in, 'is_active')]));
            return ['data' => ['item_id' => $id], 'effects' => api_effects('inventory_items', $id)];
        }),
        'inventory.item.delete' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_delete_inventory_item(?::integer, ?::integer)', [(string) api_actor($p), (string) $id]));
            $deleted = api_last_audit_action('inventory_items', $id) === 'DELETE';
            return ['data' => ['item_id' => $id, 'outcome' => $deleted ? 'deleted' : 'deactivated'],
                    'effects' => api_effects('inventory_items', $id, $deleted ? 'No ledger history, so it was deleted.' : 'It has transaction history, so it was deactivated instead of deleted.')];
        }),
        'inventory.txn.create' => api_route('POST', $S, 'staff', function (array $in, array $p, string $db): array {
            $r = api_write($db, fn (PDO $pdo) => api_call($pdo,
                'CALL sp_create_inventory_txn(?::integer, ?::integer, ?::text, ?::integer, ?::bigint, ?::integer, ?::text, NULL::bigint, NULL::integer)',
                [(string) api_actor($p), (string) in_int($in, 'item_id', 1, PHP_INT_MAX, true), in_enum($in, 'txn_type', API_TXN_TYPES, true),
                 (string) in_int($in, 'quantity', 1, 1000000, true), ($v = in_int($in, 'report_id')) === null ? null : (string) $v,
                 ($v = in_int($in, 'purok_id')) === null ? null : (string) $v, in_str($in, 'remarks', 200)]));
            $id = (int) ($r['p_txn_id'] ?? 0);
            return ['status' => 201, 'data' => ['txn_id' => $id, 'new_stock' => (int) ($r['p_new_stock'] ?? 0)], 'effects' => api_effects('inventory_transactions', $id, 'Stock was adjusted by trigger.')];
        }),
        'inventory.txn.update' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            $qty = in_int($in, 'quantity', 1, 1000000); $rem = in_str($in, 'remarks', 200);
            if ($qty === null && $rem === null) api_bad('fields', 'Provide quantity and/or remarks.');
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_update_inventory_txn(?::integer, ?::bigint, ?::integer, ?::text)',
                [(string) api_actor($p), (string) $id, $qty === null ? null : (string) $qty, $rem]));
            return ['data' => ['txn_id' => $id], 'effects' => api_effects('inventory_transactions', $id, 'Stock was re-balanced by trigger; it can never go below zero.')];
        }),
        'inventory.txn.delete' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $id = in_int($in, 'id', 1, PHP_INT_MAX, true);
            api_write($db, fn (PDO $pdo) => api_exec($pdo, 'CALL sp_delete_inventory_txn(?::integer, ?::bigint)', [(string) api_actor($p), (string) $id]));
            return ['data' => ['txn_id' => $id, 'deleted' => true], 'effects' => api_effects('inventory_transactions', $id, 'Its effect on stock was reversed by trigger.')];
        }),

        /* ---------- staff accounts (admin) ---------- */
        'users.create' => api_route('POST', ['admin'], 'staff', function (array $in, array $p, string $db): array {
            $username = (string) in_str($in, 'username', 50, true);
            if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username)) api_bad('username', 'username must be 3–50 letters, numbers, . _ -');
            $email = in_str($in, 'email', 120);
            if ($email !== null && !filter_var($email, FILTER_VALIDATE_EMAIL)) api_bad('email', 'email is not valid.');
            $password = (string) ($in['password'] ?? '');
            if (strlen($password) < 8 || strlen($password) > 72) api_bad('password', 'password must be 8–72 characters.');
            $hash = password_hash($password, PASSWORD_BCRYPT);     // the procedure only accepts bcrypt hashes
            $id = (int) (api_write($db, fn (PDO $pdo) => api_call($pdo, 'CALL sp_create_user(?::integer, ?::text, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
                [(string) api_actor($p), $username, $hash, in_str($in, 'full_name', 120, true), $email, in_enum($in, 'role', API_ROLES_STAFF, true)]))['p_user_id'] ?? 0);
            return ['status' => 201, 'data' => ['user_id' => $id], 'effects' => api_effects('users', $id, 'The password hash is never written to the audit log.')];
        }),
    ];
}

/* ---------- small shared builders ---------- */
function api_b($v): bool
{
    return $v === true || $v === 1 || $v === '1' || $v === 't' || $v === 'true';
}

/** What the database did automatically for this change (audit trigger + any note). Admins can read it via audit.trail. */
function api_effects(string $table, int $id, ?string $note = null): array
{
    return array_filter(['audit_logged' => true, 'audit' => ['table' => $table, 'record_id' => (string) $id], 'note' => $note], static fn ($v) => $v !== null);
}

function api_range(array $in): array
{
    $from = in_date($in, 'date_from'); $to = in_date($in, 'date_to');
    if ($from !== null && $to !== null && $from > $to) api_bad('date_from', 'date_from must not be after date_to.');
    return [$from, $to];
}

function api_window(array $in): array
{
    $at = in_ts($in, 'publish_at'); $exp = in_ts($in, 'expires_at');
    if ($exp !== null && new DateTimeImmutable($exp) <= ($at !== null ? new DateTimeImmutable($at) : new DateTimeImmutable('now'))) {
        api_bad('expires_at', 'expires_at must be after the publish time.');
    }
    return [$at, $exp];
}

function api_contact(array $in): ?string
{
    $c = in_str($in, 'contact_no', 20);
    if ($c !== null && !preg_match('/^[0-9+() -]{7,20}$/', $c)) api_bad('contact_no', 'contact_no must be 7–20 characters: digits, +, (, ), - or spaces.');
    return $c;
}

function api_report_filters(array $in): array
{
    [$from, $to] = api_range($in);
    $s = static fn (?int $v): ?string => $v === null ? null : (string) $v;
    return [$s(in_int($in, 'resident_id')), $s(in_int($in, 'purok_id')), $s(in_int($in, 'service_id')),
            in_enum($in, 'status', API_STATUSES), $from, $to, in_str($in, 'q', 100)];
}

function api_sql_create_report(): string
{
    return 'CALL sp_create_health_report(?::integer, ?::bigint, ?::integer, ?::date, ?::text, ?::text, ?::text, ?::numeric, ?::integer, ?::integer, ?::text, ?::text, NULL::bigint)';
}

/** Validated args (after p_actor) for sp_create_health_report. */
function api_report_args(array $in): array
{
    $sys = in_int($in, 'bp_systolic', 50, 260); $dia = in_int($in, 'bp_diastolic', 30, 160);
    if (($sys === null) !== ($dia === null)) api_bad('bp_systolic', 'Provide both bp_systolic and bp_diastolic, or neither.');
    if ($sys !== null && $sys <= $dia) api_bad('bp_systolic', 'bp_systolic must be greater than bp_diastolic.');
    $visit = in_date($in, 'visit_date', true);
    if ($visit > (new DateTimeImmutable('today', new DateTimeZone(API_TZ)))->format('Y-m-d')) api_bad('visit_date', 'visit_date cannot be in the future.');
    $status = in_enum($in, 'status', API_STATUSES, false, 'Pending');
    $diag = in_str($in, 'diagnosis', 200);
    if (in_array($status, ['Completed', 'Referred'], true) && $diag === null) api_bad('diagnosis', 'diagnosis is required for Completed or Referred reports.');
    return [(string) in_int($in, 'resident_id', 1, PHP_INT_MAX, true), (string) in_int($in, 'service_id', 1, PHP_INT_MAX, true), $visit,
            in_enum($in, 'visit_type', API_VISIT_TYPES, false, 'Walk-in'), in_str($in, 'chief_complaint', 200, true), $diag,
            in_num($in, 'temperature_c', 30, 45), $sys === null ? null : (string) $sys, $dia === null ? null : (string) $dia, $status, in_str($in, 'remarks', 2000)];
}

/* =========================================================
   FRONT CONTROLLER
========================================================= */
try {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if (!in_array($method, ['GET', 'POST'], true)) {
        api_fail(405, 'method_not_allowed', 'Only GET and POST are supported.');
    }

    // Input: query string for GET; JSON (or form) body for POST.
    $in = $_GET;
    if ($method === 'POST') {
        $raw = (string) file_get_contents('php://input', false, null, 0, 1048577);
        if (strlen($raw) > 1048576) api_fail(413, 'payload_too_large', 'Request body is too large.');

        $contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
        $isJson = str_contains($contentType, 'application/json') || str_contains($contentType, '+json');

        if ($raw === '') {
            $body = $_POST;
        } elseif ($isJson) {
            $body = json_decode($raw, true);
            if (!is_array($body)) {
                api_fail(400, 'invalid_json', 'The request body is not valid JSON.');
            }
        } else {
            parse_str($raw, $parsed);
            $body = !empty($_POST) ? $_POST : (is_array($parsed) ? $parsed : []);
        }

        $in = $body + $_GET;
    }           

    // Operation (with legacy notification-bell compatibility).
    $op = isset($in['op']) && is_string($in['op']) ? $in['op'] : '';
    if ($op === '') {
        if ($method === 'GET') {
            $op = 'notifications.list';
        } elseif (in_array($in['action'] ?? '', ['mark_read', 'mark_all_read', 'delete'], true)) {
            $op = 'notifications.' . $in['action'];
        }
    }

    $routes = api_routes();
    $legacyAction = str_starts_with($op, 'notifications.') && $op !== 'notifications.list' ? substr($op, 14) : null;
    if ($legacyAction !== null) {
        $routes[$op] = api_route('POST', API_ROLES_STAFF, 'staff', function (array $in) use ($legacyAction): array {
            api_notification_action($legacyAction, $in);
            return ['data' => ['updated' => true]];
        });
    }
    if (!isset($routes[$op])) {
        api_fail(404, 'unknown_operation', 'Unknown operation.');
    }
    $route = $routes[$op];
    if ($route['method'] !== $method) {
        api_respond(405, ['success' => false, 'ok' => false, 'error' => "This operation requires {$route['method']}.", 'code' => 'method_not_allowed'], ['Allow' => $route['method']]);
    }

    // Session / role routing.
    $p = api_principal();
    if (!in_array($p['key'], $route['roles'], true)) {
        if ($p['kind'] === 'anon') {
            api_fail(401, !empty($p['expired']) ? 'session_expired' : 'unauthenticated', !empty($p['expired']) ? 'Your session expired. Please sign in again.' : 'Authentication is required.');
        }
        api_fail(403, 'forbidden', 'Your role is not permitted to use this operation.');
    }

    // CSRF for every POST.
    if ($method === 'POST') {
        $token = (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($in['csrf_token'] ?? ''));
        $sessionToken = (string) ($_SESSION['notif_csrf'] ?? '');
        if ($sessionToken === '' || !hash_equals($sessionToken, $token)) {
            api_fail(403, 'invalid_csrf', 'Invalid CSRF token. Fetch a new one with GET api.php?op=session.');
        }
    }

    // Idempotency-Key: a retried POST (e.g. after a failover) replays the first result instead of writing twice.
    $idem = null;
    if ($method === 'POST' && !empty($_SERVER['HTTP_IDEMPOTENCY_KEY'])) {
        $key = (string) $_SERVER['HTTP_IDEMPOTENCY_KEY'];
        if (!preg_match('/^[A-Za-z0-9_-]{8,64}$/', $key)) api_fail(400, 'invalid_idempotency_key', 'Idempotency-Key must be 8–64 letters, numbers, - or _.');
        $fp = hash('sha256', $op . json_encode($in));
        $store = &$_SESSION['api_idem'];
        $store = array_filter($store ?? [], static fn ($e) => time() - $e['t'] < 600);
        if (isset($store[$key])) {
            if ($store[$key]['fp'] !== $fp) api_fail(422, 'idempotency_key_reused', 'This Idempotency-Key was already used for a different request.');
            api_respond($store[$key]['status'], $store[$key]['body'], ['Idempotent-Replayed' => 'true']);
        }
        $idem = [$key, $fp];
    }

    // Run the operation as its PostgreSQL role.
    $dbRole = api_db_role($route, $p);
    $result = ($route['handler'])($in, $p, $dbRole);

    $status = $result['status'] ?? 200;
    $body = ['success' => true, 'ok' => true, 'data' => $result['data'] ?? null];
    if (isset($result['meta'])) $body['meta'] = $result['meta'];
    if (isset($result['effects'])) $body['effects'] = $result['effects'];
    if (isset($result['extra'])) $body = $result['extra'] + $body;   // legacy keys (unread, notifications)

    if ($idem !== null) {
        $_SESSION['api_idem'][$idem[0]] = ['fp' => $idem[1], 'status' => $status, 'body' => $body + ['request_id' => api_request_id()], 't' => time()];
        $_SESSION['api_idem'] = array_slice($_SESSION['api_idem'], -50, null, true);
    }
    api_respond($status, $body);
} catch (ApiError $e) {
    api_error_response($e);
} catch (PDOException $e) {
    api_error_response(api_map_pdo($e));
} catch (Throwable $e) {
    error_log(sprintf('api.php [%s] %s: %s', api_request_id(), get_class($e), $e->getMessage()));
    if ($e instanceof RuntimeException && str_starts_with($e->getMessage(), 'Database')) {
        api_error_response(new ApiError(503, 'db_unavailable', 'The database is not reachable right now. Please retry shortly.', [], true, 5));
    }
    api_error_response(new ApiError(500, 'internal_error', 'Unexpected server error.'));
}