<?php
declare(strict_types=1);

/**
 * health-reports.php  |  AGAPBAYAN health reports (1,000,000-row dataset)
 *
 * - Connects ONLY as agap_admin (admin) or agap_health_worker (health_worker) via includes/db.php pg_db().
 * - ALL reads go through the fn_* functions (index-backed, paginated, LIMIT/OFFSET inside the DB):
 *       fn_search_health_reports / fn_count_health_reports / fn_get_health_report /
 *       fn_search_residents / fn_list_services
 * - ALL writes go through CALL sp_create/update/delete_health_report with $_SESSION['user_id']
 *   as p_actor, each inside an explicit transaction.
 * - Trigger rules (purok snapshot, status workflow, completed_at, audit_log) surface as clean
 *   messages from PDOException.
 * - Failover/promotion: multi-host DSN (target_session_attrs=read-write), connect timeout,
 *   keepalives, bounded retry with backoff, reconnect on read-only / connection errors,
 *   and "outcome unknown" protection so a create is never silently duplicated.
 */

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

require_login();

// =====================================================================
// CONFIGURATION  (the only place that encodes assumptions about the DB API)
// =====================================================================

/*
 * ASSUMPTION A - filter signature shared by fn_search_health_reports(<filters>, limit, offset)
 * and fn_count_health_reports(<filters>). Order and SQL types must match the function
 * definitions in the database. The original page called both with 7 filters, so 7 are kept.
 * If your functions use another order, edit ONLY this list.
 */
const REPORT_FILTERS = [
    'resident_id' => 'BIGINT',    // 1  p_resident_id
    'purok_id'    => 'INTEGER',   // 2  p_purok_id
    'service_id'  => 'INTEGER',   // 3  p_service_id
    'status'      => 'TEXT',      // 4  p_status
    'date_from'   => 'DATE',      // 5  p_date_from
    'date_to'     => 'DATE',      // 6  p_date_to
    'q'           => 'TEXT',      // 7  p_search
];

const REPORT_PER_PAGE   = 15;   // max 15 reports per page
const RESIDENT_PICK_MAX = 10;

const REPORT_STATUSES    = ['Pending', 'In Progress', 'Completed', 'Referred', 'Cancelled'];
const CREATE_STATUSES    = ['Pending', 'In Progress', 'Completed'];
/* ASSUMPTION B - only 'Walk-in' is confirmed by 06_procedures.sql; adjust to your CHECK constraint. */
const REPORT_VISIT_TYPES = ['Walk-in', 'Home Visit', 'Follow-up', 'Outreach'];

/* UI hint only. trg_health_reports_biu is the real authority (see 07_triggers.sql). */
const STATUS_TRANSITIONS = [
    'Pending'     => ['In Progress', 'Completed', 'Referred', 'Cancelled'],
    'In Progress' => ['Pending', 'Completed', 'Referred', 'Cancelled'],
    'Completed'   => ['Referred'],
    'Referred'    => ['In Progress', 'Completed'],
    'Cancelled'   => [],
];

// Failover / resilience tuning
const DB_OP_ATTEMPTS        = 3;
const DB_BACKOFF_MS         = 400;     // 400, 800, 1600 ... (+ jitter, capped at 3 s)
const STATUS_CACHE_SECONDS  = 60;

/** Thrown when a connection dropped DURING COMMIT: the write may or may not have been applied. */
final class OutcomeUnknownException extends RuntimeException {}

// =====================================================================
// SESSION / ROLE
// =====================================================================

$user    = current_user();
$userId  = (int) ($_SESSION['user_id'] ?? ($user['id'] ?? 0));
$appRole = (string) ($user['role'] ?? ($_SESSION['role'] ?? ''));

$dbRoleMap = ['admin' => 'agap_admin', 'health_worker' => 'agap_health_worker'];

if ($userId <= 0 || !isset($dbRoleMap[$appRole])) {
    http_response_code(403);
    render_header('Health Reports');
    echo '<div class="alert alert-danger">You do not have permission to view health reports.</div>';
    render_footer();
    exit;
}

$isAdmin   = $appRole === 'admin';
$canUpdate = true; // admin and health_worker may create/update
ReportsDb::configure($appRole);

// =====================================================================
// DATABASE LAYER (agap_admin / agap_health_worker only, failover aware)
// =====================================================================

final class ReportsDb
{
    private static string $appRole = '';
    private static bool $fresh = false;
    private static bool $verified = false;

    /** $appRole is the application role ('admin' | 'health_worker'); db.php maps it to agap_admin / agap_health_worker. */
    public static function configure(string $appRole): void
    {
        if (!in_array($appRole, ['admin', 'health_worker'], true)) {
            throw new LogicException('This page may only connect as agap_admin or agap_health_worker.');
        }
        self::$appRole = $appRole;
    }

    /** Discard the cached handle: the next get() reconnects (multi-host DSN lands on the new primary). */
    public static function reset(): void
    {
        self::$fresh = true;
        self::$verified = false;
    }

    public static function get(): PDO
    {
        // pg_db() (includes/db.php) builds the primary,standby DSN with timeouts and connect retries.
        $pdo = pg_db(self::$appRole, self::$fresh);
        self::$fresh = false;

        if (!self::$verified) {
            $expected = AGAP_PG_ROLE_MAP[self::$appRole];
            $who = (string) $pdo->query('SELECT current_user')->fetchColumn();
            if ($who !== $expected) {
                throw new LogicException("Connected as unexpected role '{$who}'");
            }
            self::$verified = true;
        }
        return $pdo;
    }
}

function db_backoff(int $attempt): void
{
    $ms = min(3000, (int) (DB_BACKOFF_MS * (2 ** ($attempt - 1)))) + random_int(0, 150);
    usleep($ms * 1000);
}

/** @return 'connection'|'readonly'|'retry'|'business'|'auth'|'format'|'other' */
function db_error_kind(Throwable $e): string
{
    $state = $e instanceof PDOException ? (string) ($e->errorInfo[0] ?? $e->getCode()) : '';
    $msg   = $e->getMessage();

    if ($state === '25006') {
        return 'readonly';                                   // old primary demoted / standby
    }
    if ($e instanceof PDOException && function_exists('pg_is_transient') && pg_is_transient($e)) {
        return 'connection';
    }
    if (in_array($state, ['40001', '40P01'], true)) {
        return 'retry';                                      // serialization failure / deadlock
    }
    if (str_starts_with($state, '08')
        || in_array($state, ['57P01', '57P02', '57P03', '53300', '58000', '58030'], true)
        || preg_match('/server closed the connection|no connection to the server|terminating connection|'
            . 'could not (connect|receive|send|translate)|connection (refused|reset|timed out|to server)|'
            . 'database system is (starting up|shutting down|in recovery mode)|read-only transaction|'
            . 'SSL SYSCALL|server has gone away|Is the server running|failed to connect/i', $msg)) {
        return 'connection';
    }
    if ($state === '28000' || $state === '42501') {
        return 'auth';
    }
    if (str_starts_with($state, '22')) {
        return 'format';
    }
    if (in_array($state, ['P0001', 'P0002', '23502', '23503', '23505', '23514'], true)) {
        return 'business';
    }
    return 'other';
}

function db_safe_rollback(PDO $pdo): void
{
    try {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
    } catch (Throwable $ignored) {
        ReportsDb::reset(); // the connection is unusable; the next call opens a fresh one
    }
}

/** Run read-only work, reconnecting and retrying if the server fails over mid-request. */
function db_read(callable $work)
{
    for ($attempt = 1; ; $attempt++) {
        try {
            return $work(ReportsDb::get());
        } catch (PDOException $e) {
            $kind = db_error_kind($e);
            if ($attempt < DB_OP_ATTEMPTS && in_array($kind, ['connection', 'readonly', 'retry'], true)) {
                if ($kind !== 'retry') {
                    ReportsDb::reset();
                }
                db_backoff($attempt);
                continue;
            }
            throw $e;
        }
    }
}

/**
 * Run write work in ONE transaction: commit on success, roll back on any error.
 * Retries the whole transaction on deadlock or failover errors raised BEFORE commit.
 * If the link dies during COMMIT the outcome is unknown, so it is NOT retried.
 */
function db_write(callable $work)
{
    for ($attempt = 1; ; $attempt++) {
        $pdo = ReportsDb::get();
        $commitSent = false;
        try {
            $pdo->beginTransaction();
            $result = $work($pdo);
            $commitSent = true;
            $pdo->commit();
            return $result;
        } catch (PDOException $e) {
            db_safe_rollback($pdo);
            $kind = db_error_kind($e);

            if ($commitSent && in_array($kind, ['connection', 'readonly'], true)) {
                ReportsDb::reset();
                throw new OutcomeUnknownException('Connection lost during commit', 0, $e);
            }
            if (!$commitSent && $attempt < DB_OP_ATTEMPTS && in_array($kind, ['connection', 'readonly', 'retry'], true)) {
                if ($kind !== 'retry') {
                    ReportsDb::reset();
                }
                db_backoff($attempt);
                continue;
            }
            throw $e;
        } catch (Throwable $e) {
            error_log($e->getMessage());
            db_safe_rollback($pdo);
            throw $e;
        }
    }
}

// ---------------------------------------------------------------------
// Trigger / procedure messages -> clean user text (Criterion 6)
// ---------------------------------------------------------------------

function pg_message(Throwable $e): string
{
    // PDO text: "SQLSTATE[23514]: Check violation: 7 ERROR:  <message>\nCONTEXT: ..."
    if (preg_match('/ERROR:\s+([^\n\r]+)/', $e->getMessage(), $m)) {
        return trim($m[1]);
    }
    return '';
}

function friendly_db_error(Throwable $e): string
{
    if ($e instanceof OutcomeUnknownException) {
        return 'The connection was interrupted while saving, so we cannot confirm the result. '
             . 'Please check the reports list before trying again to avoid a duplicate.';
    }
    $kind = db_error_kind($e);
    $text = pg_message($e);
    // Remove the procedures' wrapper prefix so the trigger's own sentence is shown
    $text = preg_replace('/^(Health report( update)? rejected by validation|Invalid reference in health report):\s*/i', '', $text) ?? $text;

    switch ($kind) {
        case 'connection':
        case 'readonly':
            return 'The database is temporarily unavailable (it may be switching servers). Please wait a few seconds and try again.';
        case 'retry':
            return 'The system was busy handling another change. Please try again.';
        case 'auth':
            return str_contains($text, 'inactive') || str_contains($text, 'does not exist')
                ? 'Your account is inactive or could not be verified. Please sign in again.'
                : 'You are not permitted to perform this action.';
        case 'format':
            return 'One of the values has an invalid format. Please check dates and numbers.';
        case 'business':
            if ($text === '' || stripos($text, 'violates foreign key') !== false || stripos($text, 'constraint') !== false) {
                return 'The selected resident or service is no longer valid. Please re-select and try again.';
            }
            return $text; // e.g. "Completed report 12 cannot move back to Pending"
        default:
            return 'Unable to process the request. Please try again, or contact an administrator if it continues.';
    }
}

// =====================================================================
// SMALL HELPERS
// =====================================================================

function hr_h($v): string
{
    return htmlspecialchars((string) ($v ?? ''), ENT_QUOTES, 'UTF-8');
}

/** First non-empty value among candidate column names (the read functions' exact column names are not fixed here). */
function hr_col(array $row, array $keys, $default = null)
{
    foreach ($keys as $k) {
        if (array_key_exists($k, $row) && $row[$k] !== null && $row[$k] !== '') {
            return $row[$k];
        }
    }
    return $default;
}

function fmt_date($v, string $fmt = 'M d, Y'): string
{
    if ($v === null || $v === '') {
        return '';
    }
    $ts = strtotime((string) $v);
    return $ts === false ? '' : date($fmt, $ts);
}

function status_slug(string $s): string
{
    return strtolower(trim((string) preg_replace('/[^a-z0-9]+/i', '-', $s), '-'));
}

function valid_date(?string $s): ?string
{
    if ($s === null || $s === '') {
        return null;
    }
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $s);
    $e = DateTimeImmutable::getLastErrors();
    if (!$d || ($e && ($e['warning_count'] > 0 || $e['error_count'] > 0)) || $d->format('Y-m-d') !== $s) {
        throw new InvalidArgumentException('Please enter dates as YYYY-MM-DD.');
    }
    return $s;
}

/** Whitelisted, validated filters from a GET/POST-like array. */
function read_filters(array $src): array
{
    $f = array_fill_keys(array_keys(REPORT_FILTERS), null);

    $q = isset($src['q']) && is_string($src['q']) ? trim($src['q']) : '';
    $f['q'] = $q !== '' ? mb_substr($q, 0, 100) : null;

    $st = isset($src['status']) && is_string($src['status']) ? $src['status'] : '';
    $f['status'] = in_array($st, REPORT_STATUSES, true) ? $st : null;

    $sv = isset($src['service_id']) ? (int) $src['service_id'] : 0;
    $f['service_id'] = $sv > 0 ? $sv : null;

    foreach (['date_from', 'date_to'] as $k) {
        $v = isset($src[$k]) && is_string($src[$k]) ? trim($src[$k]) : '';
        try {
            $f[$k] = valid_date($v !== '' ? $v : null);
        } catch (InvalidArgumentException $e) {
            $f[$k] = null; // ignore malformed filter dates instead of failing the page
        }
    }
    return $f;
}

function report_url(array $filters, int $page = 1): string
{
    $qs = array_filter([
        'q' => $filters['q'] ?? null, 'status' => $filters['status'] ?? null,
        'service_id' => $filters['service_id'] ?? null,
        'date_from' => $filters['date_from'] ?? null, 'date_to' => $filters['date_to'] ?? null,
        'page' => $page > 1 ? $page : null,
    ], static fn($v) => $v !== null && $v !== '');
    return 'health-reports.php' . ($qs ? '?' . http_build_query($qs) : '');
}

/** @return array{0:string,1:array} SQL placeholder list + ordered values for the shared filter signature */
function filter_args(array $f): array
{
    $ph = [];
    $vals = [];
    foreach (REPORT_FILTERS as $name => $type) {
        $ph[]   = "CAST(? AS {$type})";
        $vals[] = $f[$name] ?? null;
    }
    return [implode(', ', $ph), $vals];
}

// ---------------------------------------------------------------------
// Reads (all via fn_*)
// ---------------------------------------------------------------------

/** "REP-1000003", "#1000003" or "1000003" in the search box means a report number. */
function searched_report_id(array $f): int
{
    return preg_match('/^(?:#|REP-?)?([0-9]{1,12})$/i', trim((string) ($f['q'] ?? '')), $m) ? (int) $m[1] : 0;
}

function fetch_report_count(array $f): int
{
    if ($id = searched_report_id($f)) {
        return fetch_report($id) ? 1 : 0;
    }
    [$ph, $vals] = filter_args($f);
    return (int) db_read(static function (PDO $pdo) use ($ph, $vals) {
        $st = $pdo->prepare("SELECT agapbayan.fn_count_health_reports({$ph})");
        $st->execute($vals);
        return $st->fetchColumn();
    });
}

function fetch_report_page(array $f, int $limit, int $offset): array
{
    if ($id = searched_report_id($f)) {
        $row = fetch_report($id);
        return $row ? [$row] : [];
    }
    [$ph, $vals] = filter_args($f);
    return db_read(static function (PDO $pdo) use ($ph, $vals, $limit, $offset) {
        $st = $pdo->prepare(
            "SELECT * FROM agapbayan.fn_search_health_reports({$ph}, CAST(? AS INTEGER), CAST(? AS INTEGER))"
        );
        $st->execute([...$vals, $limit, $offset]);
        return $st->fetchAll();
    });
}

function fetch_recent_submissions(int $limit = 5): array
{
    $blank = read_filters([]);
    return fetch_report_page($blank, max(1, $limit), 0);
}

function fetch_report(int $id): ?array
{
    return db_read(static function (PDO $pdo) use ($id) {
        $st = $pdo->prepare('SELECT * FROM agapbayan.fn_get_health_report(CAST(? AS BIGINT))');
        $st->execute([$id]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    });
}

/** ASSUMPTION C - fn_search_residents(query text, limit integer). */
function fetch_residents(string $q, int $limit): array
{
    return db_read(static function (PDO $pdo) use ($q, $limit) {
        $st = $pdo->prepare('SELECT * FROM agapbayan.fn_search_residents(CAST(? AS TEXT), CAST(? AS INTEGER))');
        $st->execute([$q, $limit]);
        return $st->fetchAll();
    });
}

/** ASSUMPTION D - fn_list_services() takes no required arguments. */
function fetch_services(): array
{
    return db_read(static function (PDO $pdo) {
        return $pdo->query('SELECT * FROM agapbayan.fn_list_services()')->fetchAll();
    });
}

/** Per-status totals use fn_count_health_reports; cached briefly so 1M-row counts are not repeated on every view. */
function fetch_status_totals(bool $force = false): array
{
    $c = $_SESSION['reports_totals'] ?? null;
    if (!$force && is_array($c) && (time() - (int) ($c['at'] ?? 0)) < STATUS_CACHE_SECONDS) {
        return $c['data'];
    }
    $blank = read_filters([]);
    $data  = ['Total' => fetch_report_count($blank)];
    foreach (REPORT_STATUSES as $s) {
        $data[$s] = fetch_report_count(array_merge($blank, ['status' => $s]));
    }
    $_SESSION['reports_totals'] = ['at' => time(), 'data' => $data];
    return $data;
}

function describe_service(array $row): array
{
    return [
        'id'    => (int) hr_col($row, ['service_id', 'id'], 0),
        'name'  => (string) hr_col($row, ['service_name', 'name'], ''),
        'active' => hr_col($row, ['is_active'], true),
    ];
}

function describe_report(array $r): array
{
    $resident = hr_col($r, ['resident_name', 'resident_full_name', 'full_name']);
    if ($resident === null) {
        $resident = trim((string) hr_col($r, ['first_name'], '') . ' ' . (string) hr_col($r, ['last_name'], ''));
    }
    $status = (string) hr_col($r, ['status'], 'Pending');
    return [
        'id'          => (int) hr_col($r, ['report_id', 'id'], 0),
        'resident'    => (string) $resident,
        'resident_id' => hr_col($r, ['resident_id']),
        'purok'       => (string) hr_col($r, ['purok_name', 'purok'], ''),
        'service_id'  => hr_col($r, ['service_id']),
        'service'     => (string) hr_col($r, ['service_name'], ''),
        'visit_date'  => hr_col($r, ['visit_date']) !== null ? fmt_date(hr_col($r, ['visit_date']), 'Y-m-d') : '',
        'visit_type'  => (string) hr_col($r, ['visit_type'], ''),
        'complaint'   => (string) hr_col($r, ['chief_complaint'], ''),
        'diagnosis'   => (string) hr_col($r, ['diagnosis'], ''),
        'temperature' => hr_col($r, ['temperature_c', 'temperature']),
        'bp_systolic' => hr_col($r, ['bp_systolic']),
        'bp_diastolic' => hr_col($r, ['bp_diastolic']),
        'status'      => $status,
        'remarks'     => (string) hr_col($r, ['remarks'], ''),
        'recorded_by' => (string) hr_col($r, ['recorded_by_name', 'recorded_by'], ''),
        'created_at'  => fmt_date(hr_col($r, ['created_at']), 'M d, Y h:i A'),
        'completed_at' => fmt_date(hr_col($r, ['completed_at']), 'M d, Y h:i A'),
        'allowed_statuses' => array_merge([$status], STATUS_TRANSITIONS[$status] ?? []),
    ];
}

// ---------------------------------------------------------------------
// Writes (all via CALL sp_*, p_actor = $_SESSION['user_id'])
// ---------------------------------------------------------------------

/** Parse + validate the create/update form. Procedures re-validate; this just gives fast, friendly feedback. */
function read_report_form(bool $creating): array
{
    $s = static function (string $k, int $max = 2000): ?string {
        $v = $_POST[$k] ?? null;
        if (!is_string($v)) {
            return null;
        }
        $v = trim($v);
        return $v === '' ? null : mb_substr($v, 0, $max);
    };
    $i = static function (string $k, string $label, int $min, int $max) use ($s): ?int {
        $v = $s($k, 12);
        if ($v === null) {
            return null;
        }
        if (!preg_match('/^-?\d+$/', $v) || (int) $v < $min || (int) $v > $max) {
            throw new InvalidArgumentException("{$label} must be a whole number between {$min} and {$max}.");
        }
        return (int) $v;
    };

    $d = [
        'resident_id' => $i('resident_id', 'Resident', 1, PHP_INT_MAX),
        'service_id'  => $i('service_id', 'Service', 1, 2147483647),
        'visit_date'  => valid_date($s('visit_date', 10)),
        'visit_type'  => $s('visit_type', 30),
        'complaint'   => $s('chief_complaint'),
        'diagnosis'   => $s('diagnosis'),
        'bp_systolic' => $i('bp_systolic', 'Systolic BP', 30, 300),
        'bp_diastolic' => $i('bp_diastolic', 'Diastolic BP', 20, 200),
        'status'      => $s('status', 20),
        'remarks'     => $s('remarks'),
        'temperature' => null,
    ];

    $t = $s('temperature_c', 6);
    if ($t !== null) {
        if (!is_numeric($t) || (float) $t < 30 || (float) $t > 45) {
            throw new InvalidArgumentException("Temperature must be between 30 and 45 °C.");
        }
        $d['temperature'] = number_format((float) $t, 1, '.', '');
    }
    if ($d['visit_type'] !== null && !in_array($d['visit_type'], REPORT_VISIT_TYPES, true)) {
        throw new InvalidArgumentException('Please choose a valid visit type.');
    }
    if ($d['status'] !== null && !in_array($d['status'], REPORT_STATUSES, true)) {
        throw new InvalidArgumentException('Please choose a valid status.');
    }
    if (($d['bp_systolic'] === null) !== ($d['bp_diastolic'] === null)) {
        throw new InvalidArgumentException('Provide both systolic and diastolic blood pressure, or neither.');
    }
    if ($d['bp_systolic'] !== null && $d['bp_systolic'] <= $d['bp_diastolic']) {
        throw new InvalidArgumentException('Systolic pressure must be greater than diastolic pressure.');
    }
    if ($d['visit_date'] !== null && $d['visit_date'] > date('Y-m-d')) {
        throw new InvalidArgumentException('Visit date cannot be in the future.');
    }
    if ($creating) {
        foreach (['resident_id' => 'a resident', 'service_id' => 'a service', 'visit_date' => 'the visit date', 'complaint' => 'the chief complaint'] as $k => $label) {
            if ($d[$k] === null) {
                throw new InvalidArgumentException("Please provide {$label}.");
            }
        }
    }
    return $d;
}

function create_report(int $actor, array $d): int
{
    return (int) db_write(static function (PDO $pdo) use ($actor, $d) {
        $st = $pdo->prepare(
            'CALL agapbayan.sp_create_health_report(
                CAST(? AS INTEGER), CAST(? AS BIGINT), CAST(? AS INTEGER), CAST(? AS DATE),
                CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT),
                CAST(? AS NUMERIC), CAST(? AS INTEGER), CAST(? AS INTEGER),
                CAST(? AS TEXT), CAST(? AS TEXT),
                NULL::bigint)'
        );
        $st->execute([
            $actor, $d['resident_id'], $d['service_id'], $d['visit_date'],
            $d['visit_type'] ?? 'Walk-in', $d['complaint'], $d['diagnosis'],
            $d['temperature'], $d['bp_systolic'], $d['bp_diastolic'],
            $d['status'] ?? 'Pending', $d['remarks'],
        ]);
        $id = $st->fetchColumn();           // INOUT p_report_id
        $st->closeCursor();
        if ($id === false || $id === null) {
            throw new RuntimeException('The report was not created.');
        }
        return $id;
    });
}

function update_report(int $actor, int $reportId, array $d): void
{
    db_write(static function (PDO $pdo) use ($actor, $reportId, $d) {
        // NULL means "keep the existing value" (procedure uses COALESCE)
        $st = $pdo->prepare(
            'CALL agapbayan.sp_update_health_report(
                CAST(? AS INTEGER), CAST(? AS BIGINT),
                CAST(? AS INTEGER), CAST(? AS DATE), CAST(? AS TEXT),
                CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS NUMERIC),
                CAST(? AS INTEGER), CAST(? AS INTEGER),
                CAST(? AS TEXT), CAST(? AS TEXT))'
        );
        $st->execute([
            $actor, $reportId,
            $d['service_id'], $d['visit_date'], $d['visit_type'],
            $d['complaint'], $d['diagnosis'], $d['temperature'],
            $d['bp_systolic'], $d['bp_diastolic'],
            $d['status'], $d['remarks'],
        ]);
        $st->closeCursor();
        return true;
    });
}

function delete_report(int $actor, int $reportId): void
{
    db_write(static function (PDO $pdo) use ($actor, $reportId) {
        $st = $pdo->prepare('CALL agapbayan.sp_delete_health_report(CAST(? AS INTEGER), CAST(? AS BIGINT))');
        $st->execute([$actor, $reportId]);
        $st->closeCursor();
        return true;
    });
}

// =====================================================================
// CSRF
// =====================================================================

if (empty($_SESSION['reports_csrf'])) {
    $_SESSION['reports_csrf'] = bin2hex(random_bytes(32));
}

// =====================================================================
// JSON ENDPOINTS (resident picker + report detail modal)
// =====================================================================

if (isset($_GET['ajax']) && is_string($_GET['ajax'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    try {
        if ($_GET['ajax'] === 'residents') {
            $q = trim((string) ($_GET['q'] ?? ''));
            if (mb_strlen($q) < 2) {
                echo json_encode(['items' => []]);
                exit;
            }
            $items = [];
            foreach (fetch_residents(mb_substr($q, 0, 60), RESIDENT_PICK_MAX) as $r) {
                $name = hr_col($r, ['full_name', 'resident_name']);
                if ($name === null) {
                    $name = trim((string) hr_col($r, ['last_name'], '') . ', ' . (string) hr_col($r, ['first_name'], '')
                        . ' ' . (string) hr_col($r, ['middle_name'], ''));
                }
                $items[] = [
                    'id'    => (string) hr_col($r, ['resident_id', 'id'], ''),
                    'label' => trim((string) $name) . (hr_col($r, ['purok_name']) ? ' — ' . hr_col($r, ['purok_name']) : ''),
                ];
            }
            echo json_encode(['items' => $items], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if ($_GET['ajax'] === 'report') {
            $id = (int) ($_GET['id'] ?? 0);
            $row = $id > 0 ? fetch_report($id) : null;
            if ($row === null) {
                http_response_code(404);
                echo json_encode(['error' => 'Report not found.']);
                exit;
            }
            echo json_encode(describe_report($row), JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
            exit;
        }

        http_response_code(400);
        echo json_encode(['error' => 'Unknown request.']);
    } catch (Throwable $e) {
        error_log('health-reports ajax [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . pg_message($e));
        http_response_code(db_error_kind($e) === 'connection' || db_error_kind($e) === 'readonly' ? 503 : 500);
        echo json_encode(['error' => friendly_db_error($e)]);
    }
    exit;
}

// =====================================================================
// FORM SUBMISSIONS (PRG pattern)
// =====================================================================

$error   = '';
$success = (string) ($_SESSION['reports_flash'] ?? '');
unset($_SESSION['reports_flash']);
$openForm = false;
$old      = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token  = $_POST['csrf_token'] ?? '';
    $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';

    // where to return after update/delete (filters + page preserved)
    $rq = [];
    if (isset($_POST['rq']) && is_string($_POST['rq'])) {
        parse_str($_POST['rq'], $rq);
    }
    $returnFilters = read_filters($rq);
    $returnPage    = max(1, (int) ($rq['page'] ?? 1));

    if (!is_string($token) || !hash_equals($_SESSION['reports_csrf'], $token)) {
        $error = 'Invalid request. Please refresh the page.';
    } else {
        try {
            if ($action === 'create_report') {
                $openForm = true;
                $old = $_POST;
                $nonce = $_POST['form_nonce'] ?? '';
                if (!is_string($nonce) || empty($_SESSION['reports_nonce']) || !hash_equals($_SESSION['reports_nonce'], $nonce)) {
                    throw new InvalidArgumentException('This form was already submitted or has expired. Check the list, then try again.');
                }
                unset($_SESSION['reports_nonce']); // single use: blocks double-submit and post-failover retry duplicates

                $newId = create_report($userId, read_report_form(true));
                unset($_SESSION['reports_totals']);
                $_SESSION['reports_flash'] = "Health report REP-{$newId} created.";
                header('Location: health-reports.php');
                exit;

            } elseif ($action === 'update_report') {
                $reportId = (int) ($_POST['report_id'] ?? 0);
                if ($reportId <= 0) {
                    throw new InvalidArgumentException('Invalid report.');
                }
                update_report($userId, $reportId, read_report_form(false));
                unset($_SESSION['reports_totals']);
                $_SESSION['reports_flash'] = "Health report REP-{$reportId} updated.";
                header('Location: ' . report_url($returnFilters, $returnPage));
                exit;

            } elseif ($action === 'delete_report') {
                if (!$isAdmin) {
                    throw new InvalidArgumentException('Only administrators can delete reports.');
                }
                $reportId = (int) ($_POST['report_id'] ?? 0);
                if ($reportId <= 0) {
                    throw new InvalidArgumentException('Invalid report.');
                }
                delete_report($userId, $reportId);
                unset($_SESSION['reports_totals']);
                $_SESSION['reports_flash'] = "Health report REP-{$reportId} deleted.";
                header('Location: ' . report_url($returnFilters, $returnPage));
                exit;

            } else {
                $error = 'Invalid action.';
            }
        } catch (InvalidArgumentException $e) {
            $error = $e->getMessage();
        } catch (Throwable $e) {
            // never log form values (patient data); SQLSTATE + server message only
            error_log('health-reports write [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . pg_message($e));
            $error = friendly_db_error($e);
            if ($e instanceof OutcomeUnknownException) {
                unset($_SESSION['reports_totals']);
            }
        }
    }
}

if (empty($_SESSION['reports_nonce'])) {
    $_SESSION['reports_nonce'] = bin2hex(random_bytes(16));
}

// =====================================================================
// LIST VIEW (search + pagination through the fn_* functions)
// =====================================================================

$filters = read_filters($_GET);
$page    = max(1, (int) ($_GET['page'] ?? 1));

$rows = [];
$recentSubmissions = [];
$services = [];
$totals = array_fill_keys(array_merge(['Total'], REPORT_STATUSES), 0);
$filteredTotal = 0;
$loadError = '';

try {
    $services          = array_map('describe_service', fetch_services());
    $filteredTotal     = fetch_report_count($filters);
    $totalPages        = max(1, (int) ceil($filteredTotal / REPORT_PER_PAGE));
    $page              = min($page, $totalPages);
    $offset            = ($page - 1) * REPORT_PER_PAGE;
    $rows              = $filteredTotal > 0 ? fetch_report_page($filters, REPORT_PER_PAGE, $offset) : [];
    $recentSubmissions = fetch_recent_submissions(5);
    $totals            = fetch_status_totals();
} catch (Throwable $e) {
    error_log('health-reports load [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . pg_message($e));
    $loadError  = friendly_db_error($e);
    $totalPages = 1;
    $offset     = 0;
}

$showingFrom = $filteredTotal > 0 ? $offset + 1 : 0;
$showingTo   = min($offset + REPORT_PER_PAGE, $filteredTotal);
$hasFilters  = array_filter($filters, static fn($v) => $v !== null) !== [];
$rqValue     = http_build_query(array_filter(array_merge($filters, ['page' => $page]), static fn($v) => $v !== null && $v !== ''));
$activeServices = array_values(array_filter($services, static fn($s) => $s['active'] === true || $s['active'] === 't' || $s['active'] === 1 || $s['active'] === '1'));
$today = date('Y-m-d');

render_header('Health Reports');
?>

<style>
    .resident-picker { position: relative; }
    .resident-picker .picker-results { position: absolute; left: 0; right: 0; z-index: 20; background: #fff; border: 1px solid #d0d7de; border-radius: 8px; max-height: 220px; overflow-y: auto; box-shadow: 0 8px 24px rgba(0,0,0,.12); }
    .resident-picker .picker-results button { display: block; width: 100%; text-align: left; padding: 8px 12px; background: none; border: 0; cursor: pointer; }
    .resident-picker .picker-results button:hover { background: #f3f6f9; }
    .recent-reports-panel { margin-bottom: 18px; }
    .recent-reports-panel .panel-heading {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        flex-wrap: wrap;
        margin-bottom: 12px;
    }
    .recent-reports-panel .recent-see-all {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 12px;
        border-radius: 8px;
        background: #eef4f0;
        color: #1d4d3b;
        font-size: 12px;
        font-weight: 600;
        text-decoration: none;
        white-space: nowrap;
    }
    .recent-reports-panel .recent-see-all:hover {
        background: #dfeae3;
        color: #153b2d;
    }
    .report-filters {
        display: grid;
        grid-template-columns: minmax(180px, 1.5fr) repeat(4, minmax(130px, 1fr)) auto;
        gap: 12px 14px;
        align-items: end;
        margin-bottom: 14px;
    }
    .report-filters .filter-field { display: grid; gap: 5px; min-width: 0; }
    .report-filters label { display: block; font-size: 12px; font-weight: 600; color: #34443c; margin: 0; }
    .report-filters input[type="search"],
    .report-filters input[type="date"],
    .report-filters select {
        width: 100%;
        min-height: 38px;
        padding: 7px 10px;
        border: 1px solid #d5dfd8;
        border-radius: 8px;
        font-size: 13px;
        background: #fff;
    }
    .report-filters .filter-actions {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        white-space: nowrap;
    }
    .reports-summary {
        margin-bottom: 12px;
        padding: 8px 12px;
        border-radius: 8px;
        background: #f4f7f5;
        color: #4b5d54;
        font-size: 12px;
        font-weight: 500;
    }
    .data-table th, .data-table td {
        padding: 11px 12px;
        vertical-align: middle;
    }
    .reports-pagination {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-top: 16px;
        padding-top: 14px;
        border-top: 1px solid #e7ece8;
    }
    .reports-pagination .page-nav {
        display: inline-flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
    }
    .reports-pagination .page-jump {
        display: inline-flex;
        align-items: center;
        gap: 8px;
    }
    .reports-pagination .page-jump input {
        width: 105px;
        min-height: 36px;
        padding: 6px 10px;
        border: 1px solid #d5dfd8;
        border-radius: 8px;
        font-size: 13px;
    }
    .report-modal-error { color: #b42318; margin: 8px 0; }
    .hidden { display: none; }
    /* Add-report modal (same look as the Add resident modal) */
    .svc-modal { position:fixed; inset:0; margin:auto; width:min(680px,calc(100% - 28px)); max-height:calc(100dvh - 32px); padding:0; overflow:auto; border:1px solid #dce5dd; border-radius:18px; background:#fffefb; color:#26342f; box-shadow:0 24px 80px #142d2250; }
    .svc-modal::backdrop { background:rgba(16,35,27,.58); backdrop-filter:blur(4px); }
    .svc-modal-head { display:flex; align-items:center; gap:14px; padding:24px; background:#183c30; color:#fff; border-bottom:3px solid #dfba83; }
    .svc-modal-head h2 { margin:0; font:800 21px/1.3 Manrope,sans-serif; }
    .svc-modal-head p { margin:5px 0 0; color:#d1ded4; font-size:12px; }
    .svc-modal-head .svc-close { margin-left:auto; flex:none; width:36px; height:36px; border:1px solid #ffffff55; border-radius:9px; color:#fff; background:#ffffff12; cursor:pointer; }
    .svc-modal-body { padding:24px; }
    .svc-modal .svc-fields { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; margin:0; }
    .svc-modal .svc-fields label, .svc-modal .resident-picker { display:grid; gap:7px; min-width:0; font-weight:700; font-size:13px; align-content:start; }
    .svc-modal .svc-fields label small, .svc-modal .resident-picker label small { font-weight:500; color:#66756e; }
    .svc-modal .svc-fields input,.svc-modal .svc-fields select,.svc-modal .svc-fields textarea { width:100%; min-width:0; min-height:44px; padding:11px; border:1px solid #d5dfd6; border-radius:8px; background:#fff; color:#26342f; font:inherit; }
    .svc-modal .svc-fields input[type="hidden"] { display:none; }
    .svc-modal textarea { resize:vertical; }
    .svc-modal .svc-wide { grid-column:1/-1; }
    .svc-modal .resident-picker .picker-results { top:100%; margin-top:4px; }
    .svc-modal-footer { display:flex; justify-content:flex-end; gap:10px; padding:16px 24px; border-top:1px solid #e3e7e2; background:#f7f8f4; }
    .svc-modal-footer .btn { min-height:42px; padding:10px 18px; }
    @media(max-width:540px) { .svc-modal .svc-fields { grid-template-columns:1fr; } .svc-modal-body,.svc-modal-head { padding:18px; } }
    @media (max-width: 1024px) {
        .report-filters { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        .report-filters .filter-actions { grid-column: 1 / -1; justify-content: flex-start; }
    }
    @media (max-width: 640px) {
        .report-filters { grid-template-columns: 1fr; }
    }
</style>

<section class="welcome-row">
    <div>
        <div class="eyebrow">HEALTH MONITORING</div>
        <h1>Health reports</h1>
        <p>Search, record, and update resident health reports. These are visits and cases recorded by staff. Concerns sent by residents from the public page are not listed here; review them on the <a href="concerns.php">Concerns</a> page.</p>
    </div>
    <?php if ($canUpdate): ?>
        <button class="btn btn-primary" type="button" id="reportAdd">
            <i class="fa-solid fa-plus"></i> New report
        </button>
    <?php endif; ?>
</section>

<?php if ($success): ?><div class="alert alert-success"><?= hr_h($success) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger"><?= hr_h($error) ?></div><?php endif; ?>
<?php if ($loadError): ?><div class="alert alert-danger"><?= hr_h($loadError) ?></div><?php endif; ?>

<div class="report-status-summary">
    <div class="panel card"><span>Total reports</span><strong><?= number_format((int) $totals['Total']) ?></strong></div>
    <?php foreach (REPORT_STATUSES as $s): ?>
        <div class="panel card"><span><?= hr_h($s) ?></span><strong><?= number_format((int) $totals[$s]) ?></strong></div>
    <?php endforeach; ?>
</div>

<?php if ($canUpdate): ?>
<dialog id="reportCreateModal" class="svc-modal" aria-labelledby="reportCreateTitle">
    <div class="svc-modal-head">
        <div><h2 id="reportCreateTitle">Record a health report</h2><p>Saved through the report procedure and audited automatically.</p></div>
        <button type="button" class="svc-close" aria-label="Close" data-rpt-close><i class="fa-solid fa-xmark"></i></button>
    </div>
    <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= hr_h($_SESSION['reports_csrf']) ?>">
        <input type="hidden" name="form_nonce" value="<?= hr_h($_SESSION['reports_nonce']) ?>">
        <input type="hidden" name="action" value="create_report">
        <div class="svc-modal-body"><div class="svc-fields">

            <div class="svc-wide resident-picker">
                <label for="residentSearch">Resident <small>(type at least 2 letters)</small></label>
                <input class="form-control" type="text" id="residentSearch" placeholder="Search resident name..." value="">
                <input type="hidden" name="resident_id" id="residentId" value="<?= hr_h($old['resident_id'] ?? '') ?>">
                <div class="picker-results hidden" id="residentResults"></div>
                <small id="residentChosen"></small>
            </div>

            <label for="newService">Service
                <select class="form-select" name="service_id" id="newService" required>
                    <option value="">Select service</option>
                    <?php foreach ($activeServices as $sv): ?>
                        <option value="<?= (int) $sv['id'] ?>" <?= (string) ($old['service_id'] ?? '') === (string) $sv['id'] ? 'selected' : '' ?>><?= hr_h($sv['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>

            <label for="newVisitDate">Visit date
                <input type="date" name="visit_date" id="newVisitDate" max="<?= hr_h($today) ?>" value="<?= hr_h($old['visit_date'] ?? $today) ?>" required>
            </label>

            <label for="newVisitType">Visit type
                <select class="form-select" name="visit_type" id="newVisitType">
                    <?php foreach (REPORT_VISIT_TYPES as $vt): ?>
                        <option <?= ($old['visit_type'] ?? 'Walk-in') === $vt ? 'selected' : '' ?>><?= hr_h($vt) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>

            <label for="newStatus">Initial status
                <select class="form-select" name="status" id="newStatus">
                    <?php foreach (CREATE_STATUSES as $st): ?>
                        <option <?= ($old['status'] ?? 'Pending') === $st ? 'selected' : '' ?>><?= hr_h($st) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>

            <label class="svc-wide" for="newComplaint">Chief complaint
                <textarea class="form-control" name="chief_complaint" id="newComplaint" rows="2" maxlength="2000" required><?= hr_h($old['chief_complaint'] ?? '') ?></textarea>
            </label>

            <label class="svc-wide" for="newDiagnosis">Diagnosis <small>(optional)</small>
                <textarea class="form-control" name="diagnosis" id="newDiagnosis" rows="2" maxlength="2000"><?= hr_h($old['diagnosis'] ?? '') ?></textarea>
            </label>

            <label for="newTemp">Temperature (&deg;C)
                <input type="number" name="temperature_c" id="newTemp" step="0.1" min="30" max="45" value="<?= hr_h($old['temperature_c'] ?? '') ?>">
            </label>
            <label for="newSys">BP systolic
                <input type="number" name="bp_systolic" id="newSys" min="30" max="300" value="<?= hr_h($old['bp_systolic'] ?? '') ?>">
            </label>
            <label for="newDia">BP diastolic
                <input type="number" name="bp_diastolic" id="newDia" min="20" max="200" value="<?= hr_h($old['bp_diastolic'] ?? '') ?>">
            </label>

            <label class="svc-wide" for="newRemarks">Remarks <small>(optional)</small>
                <textarea class="form-control" name="remarks" id="newRemarks" rows="2" maxlength="2000"><?= hr_h($old['remarks'] ?? '') ?></textarea>
            </label>

        </div></div>
        <div class="svc-modal-footer">
            <button type="button" class="btn btn-secondary" data-rpt-close>Cancel</button>
            <button type="submit" class="btn btn-primary" id="createSubmit">Save report</button>
        </div>
    </form>
</dialog>
<script>
(() => {
    const modal = document.getElementById('reportCreateModal');
    if (!modal) return;
    document.getElementById('reportAdd')?.addEventListener('click', () => modal.showModal());
    modal.querySelectorAll('[data-rpt-close]').forEach(b => b.addEventListener('click', () => modal.close()));
    <?php if ($openForm): ?>modal.showModal();<?php endif; ?>
})();
</script>
<?php endif; ?>

<section class="panel card recent-reports-panel" id="recentSubmissions">
    <div class="panel-heading">
        <div>
            <h3>Recently recorded reports</h3>
            <p>Latest health reports recorded by staff</p>
        </div>
        <a class="recent-see-all" href="#recordedReports">See all <i class="fa-solid fa-arrow-down"></i></a>
    </div>

    <div class="table-responsive">
        <table class="data-table table">
            <thead>
                <tr>
                    <th>Report</th>
                    <th>Area</th>
                    <th>Date</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($recentSubmissions)): ?>
                <tr><td colspan="4" style="text-align:center;">No reports recorded yet.</td></tr>
            <?php else: foreach ($recentSubmissions as $rawRecent): $rec = describe_report($rawRecent); ?>
                <tr>
                    <td><b><?= hr_h($rec['service'] !== '' ? $rec['service'] : 'Health Report') ?></b></td>
                    <td><?= hr_h($rec['purok'] !== '' ? $rec['purok'] : 'Not specified') ?></td>
                    <td><?= hr_h($rec['visit_date'] !== '' ? fmt_date($rec['visit_date']) : $rec['created_at']) ?></td>
                    <td><span class="status <?= hr_h(status_slug($rec['status'])) ?>"><?= hr_h($rec['status']) ?></span></td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
    </div>
</section>

<div class="panel card" id="recordedReports">
    <div class="panel-heading">
        <div>
            <h3>Recorded reports</h3>
            <p><?= $hasFilters ? 'Matching reports' : 'Total reports' ?>: <strong><?= number_format($filteredTotal) ?></strong></p>
        </div>
    </div>

    <form method="GET" class="report-filters">
        <div class="filter-field">
            <label for="fq">Search</label>
            <input class="table-search" type="search" name="q" id="fq" maxlength="100" placeholder="Report ID, complaint, diagnosis..." value="<?= hr_h($filters['q'] ?? '') ?>">
        </div>
        <div class="filter-field">
            <label for="fstatus">Status</label>
            <select class="form-select" name="status" id="fstatus">
                <option value="">All</option>
                <?php foreach (REPORT_STATUSES as $s): ?>
                    <option <?= ($filters['status'] ?? '') === $s ? 'selected' : '' ?>><?= hr_h($s) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="filter-field">
            <label for="fservice">Service</label>
            <select class="form-select" name="service_id" id="fservice">
                <option value="">All</option>
                <?php foreach ($services as $sv): ?>
                    <option value="<?= (int) $sv['id'] ?>" <?= (int) ($filters['service_id'] ?? 0) === $sv['id'] ? 'selected' : '' ?>><?= hr_h($sv['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="filter-field">
            <label for="ffrom">From</label>
            <input type="date" name="date_from" id="ffrom" value="<?= hr_h($filters['date_from'] ?? '') ?>">
        </div>
        <div class="filter-field">
            <label for="fto">To</label>
            <input type="date" name="date_to" id="fto" value="<?= hr_h($filters['date_to'] ?? '') ?>">
        </div>
        <div class="filter-actions">
            <button type="submit" class="btn btn-primary">Search</button>
            <?php if ($hasFilters): ?><a class="btn btn-secondary" href="health-reports.php">Clear</a><?php endif; ?>
        </div>
    </form>

    <div class="reports-summary">
        Showing <?= number_format($showingFrom) ?> to <?= number_format($showingTo) ?> of <?= number_format($filteredTotal) ?> reports (up to <?= REPORT_PER_PAGE ?> per page)
    </div>

    <div class="table-responsive">
        <table class="data-table table">
            <thead>
                <tr>
                    <th>Report ID</th>
                    <th>Resident</th>
                    <th>Service</th>
                    <th>Purok</th>
                    <th>Visit date</th>
                    <th>Chief complaint</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
            <?php if (empty($rows)): ?>
                <tr><td colspan="8" style="text-align:center;"><?= $hasFilters ? 'No reports match your search.' : 'No health reports recorded yet.' ?></td></tr>
            <?php else: foreach ($rows as $raw): $r = describe_report($raw); ?>
                <tr>
                    <td>REP-<?= (int) $r['id'] ?></td>
                    <td><b><?= hr_h($r['resident']) ?></b></td>
                    <td><?= hr_h($r['service']) ?></td>
                    <td><?= hr_h($r['purok']) ?></td>
                    <td><?= hr_h($r['visit_date'] !== '' ? fmt_date($r['visit_date']) : '') ?></td>
                    <td><?= hr_h(mb_strimwidth($r['complaint'], 0, 90, '...')) ?></td>
                    <td><span class="status <?= hr_h(status_slug($r['status'])) ?>"><?= hr_h($r['status']) ?></span></td>
                    <td>
                        <button type="button" class="btn btn-primary report-view-btn" data-report-id="<?= (int) $r['id'] ?>">
                            <?= $canUpdate ? 'View / Update' : 'View' ?>
                        </button>
                    </td>
                </tr>
            <?php endforeach; endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($totalPages > 1): ?>
        <div class="reports-pagination">
            <div class="page-nav">
                <?php if ($page > 1): ?>
                    <a href="<?= hr_h(report_url($filters, 1)) ?>" class="btn btn-secondary">First</a>
                    <a href="<?= hr_h(report_url($filters, $page - 1)) ?>" class="btn btn-secondary"><i class="fa-solid fa-chevron-left"></i> Previous</a>
                <?php endif; ?>
                <span>Page <b><?= number_format($page) ?></b> of <b><?= number_format($totalPages) ?></b></span>
                <?php if ($page < $totalPages): ?>
                    <a href="<?= hr_h(report_url($filters, $page + 1)) ?>" class="btn btn-primary">Next <i class="fa-solid fa-chevron-right"></i></a>
                    <a href="<?= hr_h(report_url($filters, $totalPages)) ?>" class="btn btn-secondary">Last</a>
                <?php endif; ?>
            </div>
            <form method="GET" class="page-jump">
                <?php foreach (['q', 'status', 'service_id', 'date_from', 'date_to'] as $k): if (($filters[$k] ?? null) !== null): ?>
                    <input type="hidden" name="<?= hr_h($k) ?>" value="<?= hr_h($filters[$k]) ?>">
                <?php endif; endforeach; ?>
                <input type="number" name="page" min="1" max="<?= (int) $totalPages ?>" placeholder="Go to page">
                <button type="submit" class="btn btn-secondary">Go</button>
            </form>
        </div>
    <?php endif; ?>
</div>

<div class="report-modal" id="reportModal" aria-hidden="true">
    <div class="report-modal-backdrop" data-close-modal></div>
    <div class="report-modal-card" role="dialog" aria-modal="true" aria-labelledby="modalReportTitle">
        <div class="report-modal-header">
            <div>
                <span class="eyebrow">HEALTH REPORT</span>
                <h2 id="modalReportTitle">Report Details</h2>
            </div>
            <button type="button" class="report-modal-close" data-close-modal aria-label="Close">&times;</button>
        </div>
        <div class="report-modal-body">
            <p class="report-modal-error hidden" id="modalError"></p>

            <div class="report-detail-grid">
                <div><small>Resident</small><strong id="modalResident"></strong></div>
                <div><small>Purok (at time of report)</small><strong id="modalPurok"></strong></div>
                <div><small>Recorded by</small><strong id="modalRecordedBy"></strong></div>
                <div><small>Date recorded</small><strong id="modalCreated"></strong></div>
                <div><small>Current status</small><strong id="modalCurrentStatus"></strong></div>
                <div><small>Completed at</small><strong id="modalCompleted"></strong></div>
            </div>

            <?php if ($canUpdate): ?>
            <form method="POST" class="report-update-form form-grid" id="updateForm">
                <input type="hidden" name="csrf_token" value="<?= hr_h($_SESSION['reports_csrf']) ?>">
                <input type="hidden" name="action" value="update_report">
                <input type="hidden" name="rq" value="<?= hr_h($rqValue) ?>">
                <input type="hidden" name="report_id" id="modalReportId">

                <div>
                    <label for="editService">Service</label>
                    <select class="form-select" name="service_id" id="editService">
                        <?php foreach ($services as $sv): ?>
                            <option value="<?= (int) $sv['id'] ?>"><?= hr_h($sv['name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label for="editVisitDate">Visit date</label>
                    <input type="date" name="visit_date" id="editVisitDate" max="<?= hr_h($today) ?>">
                </div>
                <div>
                    <label for="editVisitType">Visit type</label>
                    <select class="form-select" name="visit_type" id="editVisitType">
                        <?php foreach (REPORT_VISIT_TYPES as $vt): ?><option><?= hr_h($vt) ?></option><?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label for="modalStatus">Status</label>
                    <select class="form-select" name="status" id="modalStatus"></select>
                </div>
                <div class="full-field">
                    <label for="editComplaint">Chief complaint</label>
                    <textarea class="form-control" name="chief_complaint" id="editComplaint" rows="2" maxlength="2000"></textarea>
                </div>
                <div class="full-field">
                    <label for="editDiagnosis">Diagnosis</label>
                    <textarea class="form-control" name="diagnosis" id="editDiagnosis" rows="2" maxlength="2000"></textarea>
                </div>
                <div>
                    <label for="editTemp">Temperature (&deg;C)</label>
                    <input class="form-control" type="number" name="temperature_c" id="editTemp" step="0.1" min="30" max="45">
                </div>
                <div>
                    <label for="editSys">BP systolic</label>
                    <input class="form-control" type="number" name="bp_systolic" id="editSys" min="30" max="300">
                </div>
                <div>
                    <label for="editDia">BP diastolic</label>
                    <input class="form-control" type="number" name="bp_diastolic" id="editDia" min="20" max="200">
                </div>
                <div class="full-field">
                    <label for="editRemarks">Remarks</label>
                    <textarea class="form-control" name="remarks" id="editRemarks" rows="2" maxlength="2000"></textarea>
                    <p class="report-modal-hint">Blank text fields keep their current value. Status changes follow the workflow: a Completed report can only move to Referred, and a Cancelled report cannot change.</p>
                </div>

                <div class="full-field report-modal-actions">
                    <button type="button" class="btn btn-secondary" data-close-modal>Cancel</button>
                    <button type="submit" class="btn btn-primary">Save changes</button>
                </div>
            </form>
            <?php else: ?>
                <div class="report-detail-description"><small>Chief complaint</small><p id="viewComplaint"></p></div>
            <?php endif; ?>

            <?php if ($isAdmin): ?>
            <form method="POST" class="report-delete-form" id="deleteForm"
                  onsubmit="return confirm('Permanently delete this report? A copy is kept in the audit log.');">
                <input type="hidden" name="csrf_token" value="<?= hr_h($_SESSION['reports_csrf']) ?>">
                <input type="hidden" name="action" value="delete_report">
                <input type="hidden" name="rq" value="<?= hr_h($rqValue) ?>">
                <input type="hidden" name="report_id" id="deleteReportId">
                <button type="submit" class="btn btn-secondary">Delete report (admin)</button>
            </form>
            <?php endif; ?>
        </div>
    </div>
</div>

<script>
(function () {
    const endpoint = window.location.pathname;
    const canUpdate = <?= $canUpdate ? 'true' : 'false' ?>;
    const isAdmin = <?= $isAdmin ? 'true' : 'false' ?>;
    const $ = id => document.getElementById(id);
    const setText = (id, v) => { const el = $(id); if (el) el.textContent = (v === null || v === undefined || v === '') ? 'Not provided' : v; };
    const setVal = (id, v) => { const el = $(id); if (el) el.value = (v === null || v === undefined) ? '' : v; };

    async function getJson(url) {
        let res;
        try {
            res = await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        } catch (e) {
            throw new Error('Network problem. Please check your connection and try again.');
        }
        let data = {};
        try { data = await res.json(); } catch (e) { /* non-JSON */ }
        if (!res.ok) throw new Error(data.error || 'Request failed (' + res.status + ').');
        return data;
    }

    // ---------------- resident picker ----------------
    const search = $('residentSearch');
    if (search) {
        const results = $('residentResults');
        const hidden = $('residentId');
        let timer = null, seq = 0;

        const closeList = () => { results.classList.add('hidden'); results.replaceChildren(); };

        search.addEventListener('input', () => {
            hidden.value = '';
            $('residentChosen').textContent = '';
            clearTimeout(timer);
            const q = search.value.trim();
            if (q.length < 2) { closeList(); return; }
            timer = setTimeout(async () => {
                const mine = ++seq;
                try {
                    const data = await getJson(endpoint + '?ajax=residents&q=' + encodeURIComponent(q));
                    if (mine !== seq) return;
                    results.replaceChildren();
                    if (!data.items.length) {
                        const none = document.createElement('div');
                        none.style.padding = '8px 12px';
                        none.textContent = 'No matching residents.';
                        results.appendChild(none);
                    }
                    data.items.forEach(item => {
                        const b = document.createElement('button');
                        b.type = 'button';
                        b.textContent = item.label;
                        b.addEventListener('click', () => {
                            hidden.value = item.id;
                            search.value = item.label;
                            $('residentChosen').textContent = 'Selected resident RES-' + item.id;
                            closeList();
                        });
                        results.appendChild(b);
                    });
                    results.classList.remove('hidden');
                } catch (e) {
                    results.replaceChildren();
                    const msg = document.createElement('div');
                    msg.style.padding = '8px 12px';
                    msg.textContent = e.message;
                    results.appendChild(msg);
                    results.classList.remove('hidden');
                }
            }, 250);
        });
        document.addEventListener('click', e => { if (!e.target.closest('.resident-picker')) closeList(); });

        const form = search.closest('form');
        form.addEventListener('submit', e => {
            if (!hidden.value) { e.preventDefault(); alert('Please pick a resident from the list.'); return; }
            const btn = $('createSubmit');
            if (btn) { btn.disabled = true; }   // avoid double-submit
        });
    }

    // ---------------- report modal ----------------
    const modal = $('reportModal');
    const showError = msg => { const el = $('modalError'); el.textContent = msg || ''; el.classList.toggle('hidden', !msg); };

    function closeModal() {
        modal.classList.remove('active');
        modal.setAttribute('aria-hidden', 'true');
        document.body.classList.remove('report-modal-open');
    }

    function fillModal(r) {
        showError('');
        setText('modalReportTitle', 'Report REP-' + r.id);
        setText('modalResident', r.resident);
        setText('modalPurok', r.purok);
        setText('modalRecordedBy', r.recorded_by);
        setText('modalCreated', r.created_at);
        setText('modalCurrentStatus', r.status);
        setText('modalCompleted', r.completed_at);
        setText('viewComplaint', r.complaint);

        if (canUpdate) {
            setVal('modalReportId', r.id);
            setVal('editService', r.service_id);
            setVal('editVisitDate', r.visit_date);
            setVal('editVisitType', r.visit_type);
            setVal('editComplaint', r.complaint);
            setVal('editDiagnosis', r.diagnosis);
            setVal('editTemp', r.temperature);
            setVal('editSys', r.bp_systolic);
            setVal('editDia', r.bp_diastolic);
            setVal('editRemarks', r.remarks);

            const sel = $('modalStatus');
            sel.replaceChildren();
            (r.allowed_statuses || [r.status]).forEach(s => {
                const o = document.createElement('option');
                o.value = s; o.textContent = s;
                if (s === r.status) o.selected = true;
                sel.appendChild(o);
            });
        }
        if (isAdmin) setVal('deleteReportId', r.id);
    }

    async function openReport(id) {
        modal.classList.add('active');
        modal.setAttribute('aria-hidden', 'false');
        document.body.classList.add('report-modal-open');
        setText('modalReportTitle', 'Loading report REP-' + id + '...');
        try {
            fillModal(await getJson(endpoint + '?ajax=report&id=' + encodeURIComponent(id)));
        } catch (e) {
            setText('modalReportTitle', 'Report REP-' + id);
            showError(e.message);
        }
    }

    document.querySelectorAll('.report-view-btn').forEach(btn =>
        btn.addEventListener('click', () => openReport(btn.dataset.reportId)));

    // Notification deep link: ?report_id=123 opens the report directly (no 1M-row ranking query)
    const linkedId = new URLSearchParams(window.location.search).get('report_id');
    if (linkedId && /^\d+$/.test(linkedId)) openReport(linkedId);

    modal.querySelectorAll('[data-close-modal]').forEach(b => b.addEventListener('click', closeModal));
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && modal.classList.contains('active')) closeModal(); });
})();
</script>

<?php render_footer(); ?>