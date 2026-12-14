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

/** Loads the config OUTSIDE the web root (override with the AGAP_DB_CONFIG environment variable). */
function pg_config(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }

    $credPath = getenv('AGAP_DB_CONFIG') ?: dirname(__DIR__, 4) . '/agapbayan-private/database_credentials.php';
    
    error_log('AGAP looking for: ' . $credPath);
    
    if (!is_file($credPath) || !is_readable($credPath)) {
        throw new RuntimeException('Database configuration file is not available.');
    }

    $loaded = require $credPath;
    error_log('AGAP_DEBUG credPath=' . $credPath . ' is_array=' . (is_array($loaded) ? '1' : '0') . ' has_connect=' . (isset($loaded['connect']) ? '1' : '0') . ' is_callable=' . (is_callable($loaded['connect'] ?? null) ? '1' : '0'));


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
        header('Location: login.php?logout=1');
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

/* ==========================================
   3. LEGACY: INVENTORY EXPIRY ALERT CHECKER
   The old version queried tables that no longer exist (inventory_batches,
   notifications ...). Expiry status now comes from
   agapbayan.fn_inventory_stock_check(); kept as a no-op so existing
   callers do not fatally error.
========================================== */

function check_inventory_expiry_alerts(PDO $pdo): void
{
    // Intentionally empty. See fn_inventory_stock_check() (expiry_status / days_to_expiry).
}