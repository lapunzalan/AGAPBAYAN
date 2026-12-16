<?php
declare(strict_types=1);

/** Idle time (seconds) after which a staff session is ended. */
const AGAP_SESSION_IDLE_TIMEOUT = 1800;

if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Lax');
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        ini_set('session.cookie_secure', '1');
    }
    session_start();
}

/* ==========================================
   1. POSTGRESQL ROLE-BASED CONNECTION
   (least privilege + HA primary/standby; see database_credentials.php)
========================================== */

/** App role name -> PostgreSQL login role defined in 01_roles.sql. */
const AGAP_PG_ROLE_MAP = [
    'guest'         => 'agap_guest',
    'auth'          => 'agap_auth',
    'resident_auth' => 'agap_resident_auth',
    'health_worker' => 'agap_health_worker',
    'admin'         => 'agap_admin',
];

/**
 * Loads the config OUTSIDE the web root (override with the AGAP_DB_CONFIG environment variable).
 * Default: <xampp>/agapbayan-private/ , i.e. three levels above includes/
 * (C:\xampp\htdocs\AGAPBAYAN-PostgreSQL-test\includes -> C:\xampp).
 */
function pg_config(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }

    $credPath = getenv('AGAP_DB_CONFIG') ?: '';
    if ($credPath === '') {
        foreach ([4, 3] as $levels) {      // 4 = C:\xampp (nested project folder), 3 = flat layout
            $candidate = dirname(__DIR__, $levels) . '/agapbayan-private/database_credentials.php';
            if (is_file($candidate)) {
                $credPath = $candidate;
                break;
            }
        }
    }

    $loaded = require $credPath;

    if (!is_array($loaded) || !is_callable($loaded['connect'] ?? null)) {
        throw new RuntimeException('Invalid database configuration file.');
    }

    return $config = $loaded;
}

/**
 * Returns a PDO connection for one application role.
 * $fresh = true discards a cached handle (use after a dropped connection / failover).
 */
function pg_db(string $role = 'guest', bool $fresh = false): PDO
{
    static $connections = [];

    if (!isset(AGAP_PG_ROLE_MAP[$role])) {
        throw new InvalidArgumentException('Invalid database role.');
    }
    if ($fresh) {
        unset($connections[$role]);
    }
    if (isset($connections[$role])) {
        return $connections[$role];
    }

    // 'connect' builds the multi-host DSN (primary,standby), enforces timeouts and retries.
    return $connections[$role] = pg_config()['connect'](AGAP_PG_ROLE_MAP[$role]);
}

/** True for errors worth one reconnect: failover in progress, dropped link, standby, saturation. */
function pg_is_transient(PDOException $e): bool
{
    $state = (string) $e->getCode();
    if (str_starts_with($state, '08') || in_array($state, ['57P01', '57P02', '57P03', '25006', '53300'], true)) {
        return true;
    }
    $msg = strtolower($e->getMessage());
    foreach (['server closed the connection', 'no connection to the server', 'terminating connection',
              'could not connect', 'read-only transaction'] as $needle) {
        if (str_contains($msg, $needle)) {
            return true;
        }
    }
    return false;
}

/** Validates the staff session and returns its PostgreSQL role ('admin' or 'health_worker'). */
function staff_role(): string
{
    $user = current_user();
    if (!$user || ($user['auth_backend'] ?? '') !== 'postgresql') {
        header('Location: login.php?logout=1');
        exit;
    }

    $role = $user['role'] ?? '';
    if (!in_array($role, ['admin', 'health_worker'], true)) {
        http_response_code(403);
        exit('Access denied.');
    }

    return $role;
}

/** Returns the PDO connection matching the logged-in staff role. */
function staff_db(): PDO
{
    return pg_db(staff_role());
}

/**
 * Runs $fn(PDO) as an application role. On a transient failure (failover, dropped
 * connection) it reconnects once and retries. Intended for read-only/idempotent work.
 */
function pg_run(string $role, callable $fn): mixed
{
    $attempt = 0;

    while (true) {
        try {
            return $fn(pg_db($role, $attempt > 0));
        } catch (PDOException $e) {
            if ($attempt === 0 && pg_is_transient($e)) {
                $attempt++;
                usleep(750000);   // let a promotion settle, then reconnect to the new primary
                continue;
            }
            throw $e;
        }
    }
}

/**
 * Runs $fn(PDO) as an application role inside ONE transaction (all-or-nothing).
 * Retried once on a fresh connection ONLY when the error proves nothing was committed
 * (cannot connect / standby is read-only / server not ready), so a failover never
 * causes a double write. Use for stored-procedure calls (CALL sp_*).
 */
function pg_write(string $role, callable $fn): mixed
{
    for ($attempt = 0; ; $attempt++) {
        $pdo = null;
        try {
            $pdo = pg_db($role, $attempt > 0);
            $pdo->beginTransaction();
            $result = $fn($pdo);
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                try { $pdo->rollBack(); } catch (Throwable) { /* connection already gone */ }
            }
            $retry = $e instanceof PDOException && (
                in_array((string) $e->getCode(), ['25006', '57P03', '08001'], true)
                || ($pdo === null && pg_is_transient($e)));
            if ($attempt === 0 && $retry) {
                usleep(750000);   // let the standby finish promotion, then reconnect to the new primary
                continue;
            }
            throw $e;
        }
    }
}

/** pg_run() as the logged-in staff role ('admin' or 'health_worker'). */
function staff_run(callable $fn): mixed
{
    return pg_run(staff_role(), $fn);
}

/* ==========================================
   2. SESSION & AUTHENTICATION GUARDS
========================================== */

function current_user(): ?array
{
    return $_SESSION['user'] ?? null;
}

function is_guest(): bool
{
    return !empty($_SESSION['guest']) && empty($_SESSION['user']);
}

function start_guest_session(): void
{
    session_regenerate_id(true);
    unset($_SESSION['user']);
    $_SESSION['guest'] = [
        'role' => 'guest',
        'started_at' => time(),
    ];
}

/**
 * Writes a sign-out entry to the audit log for whoever is signed in:
 *   - staff (admin / health worker): CALL sp_record_logout        (agap_auth connection)
 *   - a resident in the portal:      CALL sp_record_resident_logout (agap_resident_auth connection)
 * Call it BEFORE the session is cleared. It is a no-op for guests and it never throws:
 * signing out must always work, even if the database is unreachable.
 * $reason: 'manual' (clicked Log out) or 'idle' (inactivity timeout, staff only).
 */
function agap_record_logout(string $reason = 'manual'): void
{
    $user  = $_SESSION['user'] ?? null;
    $staff = is_array($user)
        && ($user['auth_backend'] ?? '') === 'postgresql'
        && in_array($user['role'] ?? '', ['admin', 'health_worker'], true);

    try {
        if (!$staff) {
            // Residents have no users row; they sign in with name + birth date.
            $rid = filter_var($_SESSION['resident']['resident_id'] ?? null, FILTER_VALIDATE_INT);
            if ($rid === false || $rid < 1) {
                return;
            }
            $st = pg_db('resident_auth')->prepare('CALL sp_record_resident_logout(:id::bigint)');
            $st->bindValue(':id', $rid, PDO::PARAM_INT);
            $st->execute();
            $st->closeCursor();
            return;
        }

        $id = filter_var($_SESSION['user_id'] ?? ($user['user_id'] ?? ($user['id'] ?? null)), FILTER_VALIDATE_INT);
        if ($id === false || $id < 1) {
            return;
        }
        $st = pg_db('auth')->prepare('CALL sp_record_logout(:id::integer, :reason::text)');
        $st->bindValue(':id', $id, PDO::PARAM_INT);
        $st->bindValue(':reason', $reason === 'idle' ? 'idle' : 'manual', PDO::PARAM_STR);
        $st->execute();
        $st->closeCursor();
    } catch (Throwable $e) {
        error_log('AGAPBAYAN sign-out audit error: ' . $e->getMessage());
    }
}

function require_login(): void
{
    $user = current_user();
    if (
        empty($user) ||
        ($user['auth_backend'] ?? '') !== 'postgresql' ||
        !in_array($user['role'] ?? '', ['admin', 'health_worker'], true)
    ) {
        header('Location: login.php');
        exit;
    }

    // Idle timeout: end stale staff sessions cleanly (login.php?logout=1 clears the cookie).
    $now  = time();
    $last = (int) ($_SESSION['last_activity'] ?? $now);
    if ($now - $last > AGAP_SESSION_IDLE_TIMEOUT) {
        header('Location: login.php?logout=1&reason=idle');   // login.php records the "signed out after inactivity" audit entry
        exit;
    }
    $_SESSION['last_activity'] = $now;
}

function require_admin(): void
{
    require_login();
    if ((current_user()['role'] ?? '') !== 'admin') {
        http_response_code(403);
        exit('Access denied. Admin only.');
    }
}