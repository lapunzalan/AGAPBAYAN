<?php
declare(strict_types=1);

/**
 * inventory.php  |  AGAPBAYAN medicine / vaccine / supply inventory
 *
 * - Connects ONLY as agap_admin / agap_health_worker through includes/db.php (pg_db / staff_role).
 * - Reads:  fn_inventory_stock_check (stock, low-stock, expiry), fn_is_stock_sufficient, fn_inventory_item_history.
 * - Writes: CALL sp_create_inventory_item / sp_update_inventory_item / sp_create_inventory_txn
 *           (+ admin: sp_update_inventory_txn, sp_delete_inventory_txn, sp_delete_inventory_item),
 *           p_actor = the logged-in user id, each in one transaction.
 * - current_stock is NEVER written by PHP. Triggers in 07_triggers.sql apply the stock delta atomically,
 *   block negative stock and expired OUT movements, and write audit_log.
 * - Failover safe: reconnect + bounded retry before COMMIT; "outcome unknown" if the link dies during COMMIT.
 */

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

require_login();
$appRole = staff_role();                       // 'admin' | 'health_worker' (-> agap_admin / agap_health_worker)
$isAdmin = $appRole === 'admin';

$user    = current_user();
$actorId = (int) ($_SESSION['user_id'] ?? ($user['id'] ?? 0));
if ($actorId <= 0) {
    http_response_code(403);
    exit('Access denied.');
}

// =====================================================================
// CONFIGURATION (assumptions about the DB API live here)
// =====================================================================

/* ASSUMPTION A - valid item categories; match the CHECK constraint on inventory_items.category.
   'Other' is the procedure default; the other three come from the previous page. */
const INV_CATEGORIES = ['Medicine', 'Vaccine', 'Medical supply', 'Other'];

/* Movement types accepted by sp_create_inventory_txn (see 06_procedures.sql). */
const INV_TXN_TYPES = [
    'IN'      => 'Restock (IN)',
    'OUT'     => 'Stock out / issue (OUT)',
    'RETURN'  => 'Return to stock (RETURN)',
    'DISPOSE' => 'Dispose / write-off (DISPOSE)',
];

const INV_EXPIRY_SOON_DAYS = 60;
const INV_HISTORY_LIMIT    = 50;
const INV_OP_ATTEMPTS      = 3;
const INV_BACKOFF_MS       = 400;

final class InventoryOutcomeUnknown extends RuntimeException {}

// =====================================================================
// DATABASE LAYER (db.php connections + failover-safe wrappers)
// =====================================================================

function inv_conn(bool $fresh = false): PDO
{
    return pg_db(staff_role(), $fresh);   // multi-host primary,standby DSN, timeouts, connect retries
}

function inv_backoff(int $attempt): void
{
    usleep((min(3000, (int) (INV_BACKOFF_MS * (2 ** ($attempt - 1)))) + random_int(0, 150)) * 1000);
}

/** @return 'connection'|'retry'|'auth'|'format'|'business'|'other' */
function inv_error_kind(Throwable $e): string
{
    if (!$e instanceof PDOException) {
        return 'other';
    }
    $state = (string) ($e->errorInfo[0] ?? $e->getCode());
    if (pg_is_transient($e) || in_array($state, ['25006', '57P01', '57P02', '57P03', '53300'], true)
        || str_starts_with($state, '08')) {
        return 'connection';                         // failover / dropped link / read-only standby
    }
    if (in_array($state, ['40001', '40P01'], true)) {
        return 'retry';                              // serialization failure / deadlock
    }
    if (in_array($state, ['28000', '42501'], true)) {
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

function inv_safe_rollback(PDO $pdo): void
{
    try {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
    } catch (Throwable $ignored) {
        // connection is gone; the next attempt opens a fresh one
    }
}

function inv_read(callable $work)
{
    $fresh = false;
    for ($attempt = 1; ; $attempt++) {
        try {
            return $work(inv_conn($fresh));
        } catch (PDOException $e) {
            $kind = inv_error_kind($e);
            if ($attempt < INV_OP_ATTEMPTS && in_array($kind, ['connection', 'retry'], true)) {
                $fresh = $kind === 'connection';
                inv_backoff($attempt);
                continue;
            }
            throw $e;
        }
    }
}

/**
 * One transaction per call: COMMIT on success, ROLLBACK on any error. Retries (whole transaction) on
 * failover/deadlock errors raised BEFORE commit. A connection lost DURING commit is never retried
 * (the stock movement may already be applied) -> InventoryOutcomeUnknown.
 */
function inv_write(callable $work)
{
    $fresh = false;
    for ($attempt = 1; ; $attempt++) {
        $pdo = null;
        $commitSent = false;
        try {
            $pdo = inv_conn($fresh);
            $pdo->beginTransaction();
            $result = $work($pdo);
            $commitSent = true;
            $pdo->commit();
            return $result;
        } catch (PDOException $e) {
            if ($pdo) {
                inv_safe_rollback($pdo);
            }
            $kind = inv_error_kind($e);
            if ($commitSent && $kind === 'connection') {
                throw new InventoryOutcomeUnknown('Connection lost during commit', 0, $e);
            }
            if (!$commitSent && $attempt < INV_OP_ATTEMPTS && in_array($kind, ['connection', 'retry'], true)) {
                $fresh = $kind === 'connection';
                inv_backoff($attempt);
                continue;
            }
            throw $e;
        } catch (Throwable $e) {
            if ($pdo) {
                inv_safe_rollback($pdo);
            }
            throw $e;
        }
    }
}

// ---------------------------------------------------------------------
// Trigger / procedure messages -> clear user text (Criterion 6)
// ---------------------------------------------------------------------

function inv_pg_message(Throwable $e): string
{
    // "SQLSTATE[23514]: Check violation: 7 ERROR:  <message>\nCONTEXT: ..."
    return preg_match('/ERROR:\s+([^\n\r]+)/', $e->getMessage(), $m) ? trim($m[1]) : '';
}

function inv_friendly_error(Throwable $e): string
{
    if ($e instanceof InventoryOutcomeUnknown) {
        return 'The connection was interrupted while saving, so the result could not be confirmed. '
             . 'Check the item\'s history before repeating the action, to avoid recording it twice.';
    }
    $kind = inv_error_kind($e);
    $msg  = inv_pg_message($e);

    // strip the procedures' wrapper prefixes so the trigger's own sentence is what the user reads
    $msg = preg_replace('/^(Inventory transaction( update)? rejected|Invalid inventory item|Invalid item, report or purok reference|Missing required inventory field):\s*/i', '', $msg) ?? $msg;

    switch ($kind) {
        case 'connection':
            return 'The database is temporarily unavailable (it may be switching servers). Wait a few seconds and try again.';
        case 'retry':
            return 'Another change was being applied to this item. Please try again.';
        case 'auth':
            return stripos($msg, 'inactive') !== false || stripos($msg, 'does not exist') !== false
                ? 'Your account is inactive or could not be verified. Please sign in again.'
                : 'Your role is not permitted to perform this action.';
        case 'format':
            return 'One of the values has an invalid format. Please check dates and numbers.';
        case 'business':
            if (preg_match('/Insufficient stock for item \d+ \(change of (-?\d+)/i', $msg, $m)) {
                return 'Not enough stock: this change (' . abs((int) $m[1]) . ' units) would make the stock negative.';
            }
            if (preg_match('/Item \d+ expired on ([0-9-]+)/i', $msg, $m)) {
                return 'This item expired on ' . $m[1] . ' and cannot be issued. Record it as "Dispose" instead.';
            }
            if (preg_match('/Inventory item \d+ is inactive/i', $msg)) {
                return 'This item is inactive. Re-activate it before recording movements.';
            }
            if (preg_match('/Cannot delete: reversing/i', $msg)) {
                return 'Cannot delete: reversing this movement would make the current stock negative.';
            }
            if (preg_match('/Inventory item \d+ not found/i', $msg)) {
                return 'That inventory item no longer exists. Refresh the page.';
            }
            if ($msg === '' || stripos($msg, 'foreign key') !== false) {
                return 'The item, health report or purok reference is not valid.';
            }
            if (stripos($msg, 'null value') !== false) {
                return 'A required field is missing.';
            }
            return $msg;                      // e.g. 'SKU "MED-001" already exists'
        default:
            return 'Unable to complete the request. Please try again, or contact an administrator if it continues.';
    }
}

// =====================================================================
// HELPERS
// =====================================================================

function inv_h($v): string
{
    return htmlspecialchars((string) ($v ?? ''), ENT_QUOTES, 'UTF-8');
}

function inv_col(array $row, array $keys, $default = null)
{
    foreach ($keys as $k) {
        if (array_key_exists($k, $row) && $row[$k] !== null && $row[$k] !== '') {
            return $row[$k];
        }
    }
    return $default;
}

function inv_bool($v): bool
{
    return in_array($v, [true, 1, '1', 't', 'true', 'TRUE', 'T', 'on'], true);
}

function inv_date(?string $s): ?string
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

function inv_fmt_date($v, string $fmt = 'M d, Y'): string
{
    $ts = ($v === null || $v === '') ? false : strtotime((string) $v);
    return $ts === false ? '' : date($fmt, $ts);
}

function inv_csv_cell($v)
{
    // neutralise spreadsheet formula injection
    return is_string($v) && $v !== '' && strpos("=+-@\t\r", $v[0]) !== false ? "'" . $v : $v;
}

// ---------------------------------------------------------------------
// Reads (fn_*)
// ---------------------------------------------------------------------

/** ASSUMPTION B - fn_inventory_stock_check() needs no arguments and returns one row per item. */
function inv_fetch_stock(): array
{
    return inv_read(static fn(PDO $pdo) => $pdo->query('SELECT * FROM agapbayan.fn_inventory_stock_check()')->fetchAll());
}

/** ASSUMPTION C - fn_is_stock_sufficient(item_id integer, quantity integer) RETURNS boolean. */
function inv_fetch_sufficient(int $itemId, int $qty): bool
{
    return inv_bool(inv_read(static function (PDO $pdo) use ($itemId, $qty) {
        $st = $pdo->prepare('SELECT agapbayan.fn_is_stock_sufficient(CAST(? AS INTEGER), CAST(? AS INTEGER))');
        $st->execute([$itemId, $qty]);
        return $st->fetchColumn();
    }));
}

/** ASSUMPTION D - fn_inventory_item_history(item_id integer, limit integer), newest first. */
function inv_fetch_history(int $itemId, int $limit): array
{
    return inv_read(static function (PDO $pdo) use ($itemId, $limit) {
        $st = $pdo->prepare('SELECT * FROM agapbayan.fn_inventory_item_history(CAST(? AS INTEGER), CAST(? AS INTEGER))');
        $st->execute([$itemId, $limit]);
        return $st->fetchAll();
    });
}

function inv_item(array $r): array
{
    $stock   = (int) inv_col($r, ['current_stock', 'stock', 'quantity'], 0);
    $reorder = (int) inv_col($r, ['reorder_level'], 0);
    $expiry  = inv_col($r, ['expiry_date']);

    $days = inv_col($r, ['days_to_expiry']);
    if ($days !== null && is_numeric($days)) {
        $days = (int) $days;
    } elseif ($expiry !== null && strtotime((string) $expiry) !== false) {
        $days = (int) floor((strtotime((string) $expiry) - strtotime(date('Y-m-d'))) / 86400);
    } else {
        $days = null;
    }

    $raw = strtolower((string) inv_col($r, ['stock_status'], ''));
    if ($raw !== '') {
        $stockStatus = str_contains($raw, 'out') ? 'Out of Stock'
            : (str_contains($raw, 'low') || str_contains($raw, 'reorder') ? 'Low Stock' : 'In Stock');
    } else {
        $stockStatus = $stock <= 0 ? 'Out of Stock' : ($stock <= $reorder ? 'Low Stock' : 'In Stock');
    }

    $expiryStatus = $days === null ? '' : ($days < 0 ? 'Expired' : ($days <= INV_EXPIRY_SOON_DAYS ? 'Expiring Soon' : ''));

    return [
        'id'           => (int) inv_col($r, ['item_id', 'id'], 0),
        'sku'          => (string) inv_col($r, ['sku'], ''),
        'name'         => (string) inv_col($r, ['item_name', 'name'], ''),
        'category'     => (string) inv_col($r, ['category'], ''),
        'unit'         => (string) inv_col($r, ['unit'], ''),
        'stock'        => $stock,
        'reorder'      => $reorder,
        'expiry'       => $expiry !== null ? inv_fmt_date($expiry, 'Y-m-d') : '',
        'days'         => $days,
        'active'       => array_key_exists('is_active', $r) ? inv_bool($r['is_active']) : true,
        'stock_status' => $stockStatus,
        'expiry_status' => $expiryStatus,
        'display'      => $expiryStatus !== '' ? $expiryStatus : $stockStatus,
    ];
}

function inv_txn(array $r): array
{
    return [
        'id'      => (int) inv_col($r, ['txn_id', 'id'], 0),
        'type'    => (string) inv_col($r, ['txn_type', 'type'], ''),
        'qty'     => (int) inv_col($r, ['quantity', 'qty'], 0),
        'balance' => inv_col($r, ['stock_after', 'balance', 'running_stock']),
        'by'      => (string) inv_col($r, ['performed_by_name', 'performer', 'performed_by'], ''),
        'at'      => inv_fmt_date(inv_col($r, ['created_at', 'txn_date', 'txn_at', 'performed_at']), 'M d, Y h:i A'),
        'remarks' => (string) inv_col($r, ['remarks', 'notes'], ''),
        'report'  => inv_col($r, ['report_id']),
        'purok'   => (string) inv_col($r, ['purok_name'], ''),
    ];
}

// ---------------------------------------------------------------------
// Writes (CALL sp_*; p_actor = logged-in user; stock itself is changed only by triggers)
// ---------------------------------------------------------------------

function inv_call_txn(PDO $pdo, int $actor, int $itemId, string $type, int $qty, ?int $reportId, ?string $remarks): array
{
    $st = $pdo->prepare(
        'CALL agapbayan.sp_create_inventory_txn(
            CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS TEXT), CAST(? AS INTEGER),
            CAST(? AS BIGINT), CAST(? AS INTEGER), CAST(? AS TEXT),
            NULL::bigint, NULL::integer)'
    );
    $st->execute([$actor, $itemId, $type, $qty, $reportId, null, $remarks]);
    $row = $st->fetch(PDO::FETCH_NUM);          // INOUT p_txn_id, p_new_stock
    $st->closeCursor();
    if (!$row) {
        throw new RuntimeException('The movement was not recorded.');
    }
    return ['txn_id' => (int) $row[0], 'new_stock' => $row[1] !== null ? (int) $row[1] : null];
}

// =====================================================================
// CSRF / CSV / AJAX
// =====================================================================

$csrf = $_SESSION['inventory_csrf'] ??= bin2hex(random_bytes(32));

if (isset($_GET['ajax']) && is_string($_GET['ajax'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    try {
        $id = (int) ($_GET['id'] ?? 0);
        if ($id <= 0) {
            http_response_code(400);
            echo json_encode(['error' => 'Invalid item.']);
            exit;
        }
        if ($_GET['ajax'] === 'history') {
            $rows = array_map('inv_txn', inv_fetch_history($id, INV_HISTORY_LIMIT));
            echo json_encode(['items' => $rows, 'limit' => INV_HISTORY_LIMIT], JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        } elseif ($_GET['ajax'] === 'sufficient') {
            $qty = (int) ($_GET['qty'] ?? 0);
            if ($qty <= 0) {
                echo json_encode(['sufficient' => null]);
            } else {
                echo json_encode(['sufficient' => inv_fetch_sufficient($id, $qty)]);
            }
        } else {
            http_response_code(400);
            echo json_encode(['error' => 'Unknown request.']);
        }
    } catch (Throwable $e) {
        error_log('inventory ajax [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . inv_pg_message($e));
        http_response_code(inv_error_kind($e) === 'connection' ? 503 : 500);
        echo json_encode(['error' => inv_friendly_error($e)]);
    }
    exit;
}

if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    try {
        $items = array_map('inv_item', inv_fetch_stock());
    } catch (Throwable $e) {
        http_response_code(503);
        exit(inv_friendly_error($e));
    }
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename=agapbayan-inventory-' . date('Y-m-d') . '.csv');
    $out = fopen('php://output', 'w');
    fputcsv($out, ['ID', 'SKU', 'Item', 'Category', 'Unit', 'Current stock', 'Reorder level', 'Expiry', 'Days to expiry', 'Status']);
    foreach ($items as $i) {
        fputcsv($out, array_map('inv_csv_cell', [
            $i['id'], $i['sku'], $i['name'], $i['category'], $i['unit'], $i['stock'], $i['reorder'],
            $i['expiry'], $i['days'] ?? '', $i['display'],
        ]));
    }
    fclose($out);
    exit;
}

// =====================================================================
// FORM ACTIONS (PRG)
// =====================================================================

$error   = '';
$success = (string) ($_SESSION['inventory_flash'] ?? '');
unset($_SESSION['inventory_flash']);

function inv_post_str(string $k, int $max = 200): ?string
{
    $v = $_POST[$k] ?? null;
    if (!is_string($v)) {
        return null;
    }
    $v = trim($v);
    return $v === '' ? null : mb_substr($v, 0, $max);
}

function inv_post_int(string $k, string $label, int $min, int $max = 2147483647): ?int
{
    $v = inv_post_str($k, 12);
    if ($v === null) {
        return null;
    }
    if (!preg_match('/^-?\d+$/', $v) || (int) $v < $min || (int) $v > $max) {
        throw new InvalidArgumentException("{$label} must be a whole number between {$min} and {$max}.");
    }
    return (int) $v;
}

function inv_flash(string $msg): void
{
    $_SESSION['inventory_flash'] = $msg;
    header('Location: inventory.php');
    exit;
}

/** Single-use token: blocks double-submits and post-failover re-submits of stock movements. */
function inv_consume_nonce(): void
{
    $n = $_POST['form_nonce'] ?? '';
    if (!is_string($n) || empty($_SESSION['inventory_nonce']) || !hash_equals($_SESSION['inventory_nonce'], $n)) {
        throw new InvalidArgumentException('This form was already submitted or has expired. Check the item history, then try again.');
    }
    unset($_SESSION['inventory_nonce']);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        if (!hash_equals($csrf, (string) ($_POST['csrf_token'] ?? ''))) {
            throw new InvalidArgumentException('Invalid request. Please refresh the page.');
        }
        $action = (string) ($_POST['action'] ?? '');

        // ---------- create item (+ optional opening stock in the SAME transaction) ----------
        if ($action === 'add_item') {
            inv_consume_nonce();
            $sku      = inv_post_str('sku', 40);
            $name     = inv_post_str('item_name');
            $category = inv_post_str('category', 40);
            $unit     = inv_post_str('unit', 30);
            $reorder  = inv_post_int('reorder_level', 'Reorder level', 0) ?? 0;
            $expiry   = inv_date(inv_post_str('expiry_date', 10));
            $initial  = inv_post_int('initial_quantity', 'Initial quantity', 0) ?? 0;

            if ($sku === null || !preg_match('/^[A-Za-z0-9._-]{2,40}$/', $sku)) {
                throw new InvalidArgumentException('SKU is required (letters, digits, dot, dash or underscore).');
            }
            if ($name === null || $unit === null) {
                throw new InvalidArgumentException('Item name and unit are required.');
            }
            if (!in_array($category, INV_CATEGORIES, true)) {
                throw new InvalidArgumentException('Please choose a valid category.');
            }

            [$itemId] = inv_write(static function (PDO $pdo) use ($actorId, $sku, $name, $category, $unit, $reorder, $expiry, $initial) {
                $st = $pdo->prepare(
                    'CALL agapbayan.sp_create_inventory_item(
                        CAST(? AS INTEGER), CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT),
                        CAST(? AS INTEGER), CAST(? AS DATE), NULL::integer)'
                );
                $st->execute([$actorId, $sku, $name, $category, $unit, $reorder, $expiry]);
                $id = $st->fetchColumn();                   // INOUT p_item_id
                $st->closeCursor();
                if ($id === false || $id === null) {
                    throw new RuntimeException('The item was not created.');
                }
                $id = (int) $id;
                if ($initial > 0) {                         // atomic with the item: all-or-nothing
                    inv_call_txn($pdo, $actorId, $id, 'IN', $initial, null, inv_post_str('remarks', 500) ?? 'Opening stock');
                }
                return [$id];
            });
            inv_flash("Item #{$itemId} created" . ($initial > 0 ? " with {$initial} units of opening stock." : '.'));
        }

        // ---------- update item details (never touches stock) ----------
        elseif ($action === 'edit_item') {
            $id       = inv_post_int('item_id', 'Item', 1);
            $name     = inv_post_str('item_name');
            $category = inv_post_str('category', 40);
            $unit     = inv_post_str('unit', 30);
            $reorder  = inv_post_int('reorder_level', 'Reorder level', 0);
            $expiry   = inv_date(inv_post_str('expiry_date', 10));
            $active   = ($_POST['is_active'] ?? '1') === '1' ? 'true' : 'false';

            if ($id === null || $name === null || $unit === null) {
                throw new InvalidArgumentException('Item name and unit are required.');
            }
            if (!in_array($category, INV_CATEGORIES, true)) {
                throw new InvalidArgumentException('Please choose a valid category.');
            }
            inv_write(static function (PDO $pdo) use ($actorId, $id, $name, $category, $unit, $reorder, $expiry, $active) {
                $st = $pdo->prepare(
                    'CALL agapbayan.sp_update_inventory_item(
                        CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT),
                        CAST(? AS INTEGER), CAST(? AS DATE), CAST(? AS BOOLEAN))'
                );
                $st->execute([$actorId, $id, $name, $category, $unit, $reorder, $expiry, $active]);
                $st->closeCursor();
                return true;
            });
            inv_flash("Item #{$id} updated.");
        }

        // ---------- admin: delete (or deactivate, if it has history) ----------
        elseif ($action === 'delete_item') {
            if (!$isAdmin) {
                throw new InvalidArgumentException('Only administrators can delete items.');
            }
            $id = inv_post_int('item_id', 'Item', 1);
            if ($id === null) {
                throw new InvalidArgumentException('Invalid item.');
            }
            inv_write(static function (PDO $pdo) use ($actorId, $id) {
                $st = $pdo->prepare('CALL agapbayan.sp_delete_inventory_item(CAST(? AS INTEGER), CAST(? AS INTEGER))');
                $st->execute([$actorId, $id]);
                $st->closeCursor();
                return true;
            });
            inv_flash("Item #{$id} removed. Items that already have movement history are deactivated instead of deleted.");
        }

        // ---------- stock movement: IN / OUT / RETURN / DISPOSE ----------
        elseif ($action === 'movement') {
            inv_consume_nonce();
            $id      = inv_post_int('item_id', 'Item', 1);
            $type    = inv_post_str('txn_type', 10);
            $qty     = inv_post_int('quantity', 'Quantity', 1);
            $reportId = inv_post_int('report_id', 'Health report', 1, PHP_INT_MAX);
            $ref     = inv_post_str('reference_no', 80);
            $notes   = inv_post_str('remarks', 500);

            if ($id === null || $qty === null) {
                throw new InvalidArgumentException('Choose an item and enter a quantity of at least 1.');
            }
            if (!isset(INV_TXN_TYPES[$type ?? ''])) {
                throw new InvalidArgumentException('Please choose a valid movement type.');
            }
            if (in_array($type, ['OUT', 'DISPOSE'], true) && $notes === null) {
                throw new InvalidArgumentException('A reason is required for stock out and disposal.');
            }
            if ($reportId !== null && $type !== 'OUT') {
                throw new InvalidArgumentException('Only stock-out movements can be linked to a health report.');
            }
            $remarks = trim(($ref !== null ? "Ref: {$ref}" : '') . ($ref !== null && $notes !== null ? ' - ' : '') . ($notes ?? '')) ?: null;

            // Advisory pre-check for a friendlier message. The trigger remains the real, race-safe guard,
            // so if this read fails for any reason we still let the CALL decide.
            if ($type === 'OUT') {
                try {
                    if (!inv_fetch_sufficient($id, $qty)) {
                        throw new InvalidArgumentException('Insufficient stock: the requested quantity is more than the stock that can be issued.');
                    }
                } catch (InvalidArgumentException $e) {
                    throw $e;
                } catch (Throwable $e) {
                    error_log('inventory sufficiency pre-check skipped: ' . get_class($e));
                }
            }

            $res = inv_write(static fn(PDO $pdo) => inv_call_txn($pdo, $actorId, $id, $type, $qty, $reportId, $remarks));
            inv_flash(sprintf('%s recorded (movement #%d). New stock: %s.',
                INV_TXN_TYPES[$type], $res['txn_id'], $res['new_stock'] === null ? 'updated' : number_format($res['new_stock'])));
        }

        // ---------- admin: correct a movement ----------
        elseif ($action === 'edit_txn') {
            if (!$isAdmin) {
                throw new InvalidArgumentException('Only administrators can correct movements.');
            }
            $txnId = inv_post_int('txn_id', 'Movement', 1, PHP_INT_MAX);
            $qty   = inv_post_int('quantity', 'Quantity', 1);
            $notes = inv_post_str('remarks', 500);
            if ($txnId === null || ($qty === null && $notes === null)) {
                throw new InvalidArgumentException('Enter a new quantity and/or remark.');
            }
            inv_write(static function (PDO $pdo) use ($actorId, $txnId, $qty, $notes) {
                $st = $pdo->prepare(
                    'CALL agapbayan.sp_update_inventory_txn(CAST(? AS INTEGER), CAST(? AS BIGINT), CAST(? AS INTEGER), CAST(? AS TEXT))'
                );
                $st->execute([$actorId, $txnId, $qty, $notes]);
                $st->closeCursor();
                return true;
            });
            inv_flash("Movement #{$txnId} corrected; stock was re-balanced automatically.");
        }

        // ---------- admin: delete a movement (trigger reverses its stock effect) ----------
        elseif ($action === 'delete_txn') {
            if (!$isAdmin) {
                throw new InvalidArgumentException('Only administrators can delete movements.');
            }
            $txnId = inv_post_int('txn_id', 'Movement', 1, PHP_INT_MAX);
            if ($txnId === null) {
                throw new InvalidArgumentException('Invalid movement.');
            }
            inv_write(static function (PDO $pdo) use ($actorId, $txnId) {
                $st = $pdo->prepare('CALL agapbayan.sp_delete_inventory_txn(CAST(? AS INTEGER), CAST(? AS BIGINT))');
                $st->execute([$actorId, $txnId]);
                $st->closeCursor();
                return true;
            });
            inv_flash("Movement #{$txnId} deleted; its effect on stock was reversed (a copy stays in the audit log).");
        } else {
            throw new InvalidArgumentException('Unknown inventory action.');
        }
    } catch (InvalidArgumentException $e) {
        $error = $e->getMessage();
    } catch (Throwable $e) {
        // log SQLSTATE + server message only (no form values)
        error_log('inventory write [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . inv_pg_message($e));
        $error = inv_friendly_error($e);
    }
}

if (empty($_SESSION['inventory_nonce'])) {
    $_SESSION['inventory_nonce'] = bin2hex(random_bytes(16));
}
$nonce = $_SESSION['inventory_nonce'];

// =====================================================================
// DATA FOR THE PAGE (fn_inventory_stock_check)
// =====================================================================

$items = [];
$loadError = '';
try {
    $items = array_map('inv_item', inv_fetch_stock());
    usort($items, static fn($a, $b) => strcasecmp($a['name'], $b['name']));
} catch (Throwable $e) {
    error_log('inventory load [' . ($e instanceof PDOException ? (string) ($e->errorInfo[0] ?? '') : get_class($e)) . ']: ' . inv_pg_message($e));
    $loadError = inv_friendly_error($e);
}

$totalItems = count($items);
$totalUnits = $lowStock = $outOfStock = $expiringSoon = $expiredItems = 0;
foreach ($items as $i) {
    $totalUnits += max(0, $i['stock']);
    $lowStock     += $i['stock_status'] === 'Low Stock' ? 1 : 0;
    $outOfStock   += $i['stock_status'] === 'Out of Stock' ? 1 : 0;
    $expiringSoon += $i['expiry_status'] === 'Expiring Soon' ? 1 : 0;
    $expiredItems += $i['expiry_status'] === 'Expired' ? 1 : 0;
}

render_header('Inventory');
?>

<section class="welcome-row">
    <div>
        <div class="eyebrow">RESOURCE MANAGEMENT</div>
        <h1>Medicine &amp; vaccine inventory</h1>
        <p>Manage supplies, monitor stock levels, and track expiration dates.</p>
    </div>
    <div class="inventory-top-actions">
        <button class="btn btn-primary" type="button" onclick="openModal('addItemModal')">
            <i class="fa-solid fa-plus"></i> Add item
        </button>
    </div>
</section>

<?php if ($success !== ''): ?><div class="alert alert-success"><?= inv_h($success) ?></div><?php endif; ?>
<?php if ($error !== ''): ?><div class="alert alert-danger"><?= inv_h($error) ?></div><?php endif; ?>
<?php if ($loadError !== ''): ?><div class="alert alert-danger"><?= inv_h($loadError) ?></div><?php endif; ?>

<div class="inventory-summary">
    <div class="panel card"><span>Total Items</span><strong><?= number_format($totalItems) ?></strong><small>Registered products</small></div>
    <div class="panel card"><span>Total Units</span><strong><?= number_format($totalUnits) ?></strong><small>Current stock</small></div>
    <div class="panel card"><span>Low Stock</span><strong class="warning-text"><?= number_format($lowStock) ?></strong><small>At or below reorder level</small></div>
    <div class="panel card"><span>Expiring Soon</span><strong class="warning-text"><?= number_format($expiringSoon) ?></strong><small>Within <?= INV_EXPIRY_SOON_DAYS ?> days</small></div>
    <div class="panel card"><span>Out of Stock</span><strong class="danger-text"><?= number_format($outOfStock) ?></strong><small>No stock on hand</small></div>
    <div class="panel card"><span>Expired Items</span><strong class="danger-text"><?= number_format($expiredItems) ?></strong><small>Expiry date passed</small></div>
</div>

<div class="panel card">
    <div class="panel-heading inventory-heading">
        <div>
            <h3>Inventory records</h3>
            <p><?= number_format($totalItems) ?> items listed</p>
        </div>
        <div class="inventory-filters">
            <input type="search" id="inventorySearch" class="table-search" placeholder="Search inventory...">
            <select class="form-select" id="categoryFilter">
                <option value="">All categories</option>
                <?php foreach (INV_CATEGORIES as $c): ?><option><?= inv_h($c) ?></option><?php endforeach; ?>
            </select>
            <select class="form-select" id="statusFilter">
                <option value="">All statuses</option>
                <option>Low Stock</option><option>Out of Stock</option><option>Expiring Soon</option><option>Expired</option><option>In Stock</option>
            </select>
            <a class="btn btn-secondary" href="inventory.php?export=csv"><i class="fa-solid fa-file-csv"></i> Export CSV</a>
        </div>
    </div>

    <div class="table-responsive">
        <table class="data-table table" id="inventoryTable">
            <thead>
                <tr>
                    <th>Item</th><th>Category</th><th>Stock</th><th>Reorder level</th><th>Expiry</th><th>Status</th><th>Actions</th>
                </tr>
            </thead>
            <tbody>
            <?php if (!$items): ?>
                <tr><td colspan="7" style="text-align:center;">No inventory items found.</td></tr>
            <?php endif; ?>
            <?php foreach ($items as $i): ?>
                <tr data-category="<?= inv_h($i['category']) ?>" data-status="<?= inv_h($i['display']) ?>">
                    <td>
                        <b><?= inv_h($i['name']) ?></b>
                        <?php if ($i['sku'] !== ''): ?><small class="inventory-subtext"><?= inv_h($i['sku']) ?></small><?php endif; ?>
                    </td>
                    <td><?= inv_h($i['category']) ?></td>
                    <td><?= number_format($i['stock']) ?> <?= inv_h($i['unit']) ?></td>
                    <td><?= number_format($i['reorder']) ?></td>
                    <td><?= $i['expiry'] !== '' ? inv_h(inv_fmt_date($i['expiry'])) : '—' ?></td>
                    <td>
                        <span class="status <?= $i['display'] === 'In Stock' ? 'approved' : (in_array($i['display'], ['Expired', 'Out of Stock'], true) ? 'rejected' : 'pending') ?>"><?= inv_h($i['display']) ?></span>
                        <?php if ($i['stock_status'] !== 'In Stock' && $i['expiry_status'] !== ''): ?>
                            <small class="inventory-subtext"><?= inv_h($i['stock_status']) ?></small>
                        <?php endif; ?>
                        <?php if (!$i['active']): ?><small class="inventory-subtext">Inactive</small><?php endif; ?>
                    </td>
                    <td>
                        <?php $json = inv_h(json_encode($i, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)); ?>
                        <div class="inventory-row-actions">
                            <button type="button" class="btn btn-secondary btn-small" data-act="view" data-item="<?= $json ?>">View</button>
                            <button type="button" class="btn btn-primary btn-small" data-act="restock" data-item="<?= $json ?>">Restock</button>
                            <button type="button" class="btn btn-secondary btn-small" data-act="out" data-item="<?= $json ?>">Stock Out</button>
                            <button type="button" class="btn btn-secondary btn-small" data-act="edit" data-item="<?= $json ?>">Edit</button>
                        </div>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <p id="noInventoryResults" class="inventory-empty hidden">No matching inventory items.</p>
    </div>
</div>

<!-- ADD ITEM -->
<div class="inventory-modal" id="addItemModal">
    <div class="inventory-modal-backdrop" onclick="closeModals()"></div>
    <div class="inventory-modal-card">
        <div class="inventory-modal-header"><h2>Add inventory item</h2><button type="button" class="modal-x" onclick="closeModals()">&times;</button></div>
        <form method="POST" id="addItemForm" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
            <input type="hidden" name="form_nonce" value="<?= inv_h($nonce) ?>">
            <input type="hidden" name="action" value="add_item">
            <div class="inventory-form-grid">
                <div><label>SKU *</label><input name="sku" required maxlength="40" placeholder="e.g. MED-021"></div>
                <div><label>Item name *</label><input name="item_name" required maxlength="200"></div>
                <div>
                    <label>Category *</label>
                    <select class="form-select" name="category" required><?php foreach (INV_CATEGORIES as $c): ?><option><?= inv_h($c) ?></option><?php endforeach; ?></select>
                </div>
                <div><label>Unit *</label><input name="unit" value="Piece" required maxlength="30" placeholder="Tablet, vial, box..."></div>
                <div><label>Reorder level *</label><input class="form-control" type="number" name="reorder_level" min="0" value="10" required></div>
                <div><label>Expiry date</label><input class="form-control" type="date" name="expiry_date"></div>
                <div><label>Opening stock</label><input class="form-control" type="number" name="initial_quantity" min="0" value="0"></div>
                <div><label>Note for opening stock</label><input name="remarks" maxlength="500" placeholder="Optional"></div>
            </div>
            <p class="inventory-note">Opening stock is recorded as a RESTOCK movement together with the item, so both succeed or neither does.</p>
            <div class="inventory-modal-actions">
                <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
                <button type="submit" class="btn btn-primary">Save item</button>
            </div>
        </form>
    </div>
</div>

<!-- EDIT ITEM -->
<div class="inventory-modal" id="editItemModal">
    <div class="inventory-modal-backdrop" onclick="closeModals()"></div>
    <div class="inventory-modal-card">
        <div class="inventory-modal-header"><h2>Edit inventory item</h2><button type="button" class="modal-x" onclick="closeModals()">&times;</button></div>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
            <input type="hidden" name="action" value="edit_item">
            <input type="hidden" name="item_id" id="editItemId">
            <div class="inventory-form-grid">
                <div><label>SKU</label><input id="editSku" readonly></div>
                <div><label>Item name *</label><input name="item_name" id="editName" required maxlength="200"></div>
                <div>
                    <label>Category *</label>
                    <select class="form-select" name="category" id="editCategory"><?php foreach (INV_CATEGORIES as $c): ?><option><?= inv_h($c) ?></option><?php endforeach; ?></select>
                </div>
                <div><label>Unit *</label><input name="unit" id="editUnit" required maxlength="30"></div>
                <div><label>Reorder level</label><input class="form-control" type="number" min="0" name="reorder_level" id="editReorder"></div>
                <div><label>Expiry date</label><input class="form-control" type="date" name="expiry_date" id="editExpiry"></div>
                <div>
                    <label>Status</label>
                    <select class="form-select" name="is_active" id="editActive"><option value="1">Active</option><option value="0">Inactive</option></select>
                </div>
            </div>
            <p class="inventory-note">Stock quantity cannot be edited here. Use Restock, Stock Out, Return or Dispose; the database updates stock automatically. A blank expiry date keeps the current one.</p>
            <div class="inventory-modal-actions">
                <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
                <button type="submit" class="btn btn-primary">Save changes</button>
            </div>
        </form>
        <?php if ($isAdmin): ?>
        <form method="POST" onsubmit="return confirm('Delete this item? Items with movement history are deactivated instead.');" style="margin-top:12px;">
            <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
            <input type="hidden" name="action" value="delete_item">
            <input type="hidden" name="item_id" id="deleteItemId">
            <button type="submit" class="btn btn-secondary">Delete item (admin)</button>
        </form>
        <?php endif; ?>
    </div>
</div>

<!-- STOCK MOVEMENT -->
<div class="inventory-modal" id="movementModal">
    <div class="inventory-modal-backdrop" onclick="closeModals()"></div>
    <div class="inventory-modal-card">
        <div class="inventory-modal-header"><h2 id="movementTitle">Record stock movement</h2><button type="button" class="modal-x" onclick="closeModals()">&times;</button></div>
        <form method="POST" id="movementForm" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
            <input type="hidden" name="form_nonce" value="<?= inv_h($nonce) ?>">
            <input type="hidden" name="action" value="movement">
            <input type="hidden" name="item_id" id="movementItemId">
            <h3 id="movementItemName" class="inventory-selected-item"></h3>
            <div class="inventory-form-grid">
                <div><label>Current stock</label><input class="form-control" type="text" id="movementCurrent" readonly></div>
                <div>
                    <label>Movement type *</label>
                    <select class="form-select" name="txn_type" id="movementType" required>
                        <?php foreach (INV_TXN_TYPES as $k => $label): ?><option value="<?= inv_h($k) ?>"><?= inv_h($label) ?></option><?php endforeach; ?>
                    </select>
                </div>
                <div><label>Quantity *</label><input class="form-control" type="number" name="quantity" id="movementQty" min="1" required></div>
                <div><label>Reference no.</label><input name="reference_no" maxlength="80"></div>
                <div class="full-field"><label id="movementReasonLabel">Notes</label><textarea class="form-control" name="remarks" id="movementRemarks" rows="2" maxlength="500"></textarea></div>
                <div id="movementReportWrap" class="hidden"><label>Health report # (optional)</label><input class="form-control" type="number" name="report_id" min="1"></div>
            </div>
            <p class="inventory-note" id="movementHint"></p>
            <div class="inventory-modal-actions">
                <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
                <button type="submit" class="btn btn-primary" id="movementSubmit">Confirm</button>
            </div>
        </form>
    </div>
</div>

<!-- DETAILS + HISTORY -->
<div class="inventory-modal" id="detailsModal">
    <div class="inventory-modal-backdrop" onclick="closeModals()"></div>
    <div class="inventory-modal-card">
        <div class="inventory-modal-header"><h2 id="detailsTitle">Inventory details</h2><button type="button" class="modal-x" onclick="closeModals()">&times;</button></div>
        <div class="inventory-details-body">
            <div class="inventory-detail-grid" id="detailsFields"></div>
            <h3>Movement history</h3>
            <p class="inventory-note" id="historyNote"></p>
            <div class="table-responsive">
                <table class="data-table table">
                    <thead><tr><th>Date</th><th>Type</th><th>Qty</th><th>By</th><th>Remarks</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
                    <tbody id="detailsHistory"></tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php if ($isAdmin): ?>
<!-- ADMIN: CORRECT MOVEMENT -->
<div class="inventory-modal" id="txnEditModal">
    <div class="inventory-modal-backdrop" onclick="closeModals()"></div>
    <div class="inventory-modal-card">
        <div class="inventory-modal-header"><h2 id="txnEditTitle">Correct movement</h2><button type="button" class="modal-x" onclick="closeModals()">&times;</button></div>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
            <input type="hidden" name="action" value="edit_txn">
            <input type="hidden" name="txn_id" id="txnEditId">
            <div class="inventory-form-grid">
                <div><label>Quantity</label><input class="form-control" type="number" name="quantity" id="txnEditQty" min="1"></div>
                <div><label>Remarks</label><input name="remarks" id="txnEditRemarks" maxlength="500"></div>
            </div>
            <p class="inventory-note">Stock is re-balanced automatically. The change is refused if it would make stock negative.</p>
            <div class="inventory-modal-actions">
                <button type="button" class="btn btn-secondary" onclick="closeModals()">Cancel</button>
                <button type="submit" class="btn btn-primary">Save correction</button>
            </div>
        </form>
    </div>
</div>
<form method="POST" id="txnDeleteForm" class="hidden">
    <input type="hidden" name="csrf_token" value="<?= inv_h($csrf) ?>">
    <input type="hidden" name="action" value="delete_txn">
    <input type="hidden" name="txn_id" id="txnDeleteId">
</form>
<?php endif; ?>

<script>
const IS_ADMIN = <?= $isAdmin ? 'true' : 'false' ?>;
const ENDPOINT = window.location.pathname;
const $ = id => document.getElementById(id);

function openModal(id) {
    closeModals();
    const m = $(id);
    if (m) { m.classList.add('active'); document.body.classList.add('inventory-modal-open'); }
}
function closeModals() {
    document.querySelectorAll('.inventory-modal').forEach(m => m.classList.remove('active'));
    document.body.classList.remove('inventory-modal-open');
}
async function getJson(url) {
    let res;
    try { res = await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' }); }
    catch (e) { throw new Error('Network problem. Please try again.'); }
    let data = {};
    try { data = await res.json(); } catch (e) {}
    if (!res.ok) throw new Error(data.error || 'Request failed (' + res.status + ').');
    return data;
}

/* ---------- movement modal ---------- */
let movementItem = null, sufficiencyTimer = null, sufficiencySeq = 0;
const HINTS = {
    IN: 'Adds units to stock.',
    OUT: 'Issues units. The database refuses it if stock is insufficient or the item has expired.',
    RETURN: 'Returns previously issued units to stock.',
    DISPOSE: 'Writes units off (use this for expired or damaged items).'
};
function updateMovementUi() {
    const type = $('movementType').value;
    $('movementHint').textContent = HINTS[type] || '';
    $('movementReportWrap').classList.toggle('hidden', type !== 'OUT');
    const needReason = type === 'OUT' || type === 'DISPOSE';
    $('movementRemarks').required = needReason;
    $('movementReasonLabel').textContent = needReason ? 'Purpose / reason *' : 'Notes';
    checkSufficiency();
}
function checkSufficiency() {
    clearTimeout(sufficiencyTimer);
    if (!movementItem || $('movementType').value !== 'OUT') return;
    const qty = parseInt($('movementQty').value, 10);
    if (!(qty > 0)) { $('movementHint').textContent = HINTS.OUT; return; }
    sufficiencyTimer = setTimeout(async () => {
        const mine = ++sufficiencySeq;
        try {
            const d = await getJson(ENDPOINT + '?ajax=sufficient&id=' + movementItem.id + '&qty=' + qty);
            if (mine !== sufficiencySeq || $('movementType').value !== 'OUT') return;
            $('movementHint').textContent = d.sufficient === false
                ? 'Not enough stock available to issue ' + qty + ' ' + movementItem.unit + '.'
                : (d.sufficient === true ? 'Stock is sufficient for this quantity.' : HINTS.OUT);
        } catch (e) { $('movementHint').textContent = HINTS.OUT; }
    }, 300);
}
function openMovement(item, type) {
    movementItem = item;
    $('movementItemId').value = item.id;
    $('movementItemName').textContent = item.name + (item.sku ? ' (' + item.sku + ')' : '');
    $('movementCurrent').value = item.stock + ' ' + item.unit;
    $('movementType').value = type;
    $('movementQty').value = '';
    $('movementRemarks').value = '';
    $('movementTitle').textContent = type === 'IN' ? 'Restock item' : (type === 'OUT' ? 'Stock out / issue supplies' : 'Record stock movement');
    $('movementSubmit').disabled = false;
    updateMovementUi();
    openModal('movementModal');
}
$('movementType').addEventListener('change', updateMovementUi);
$('movementQty').addEventListener('input', checkSufficiency);
['movementForm', 'addItemForm'].forEach(id => $(id).addEventListener('submit', e => {
    const btn = e.target.querySelector('button[type=submit]');
    if (btn) setTimeout(() => { btn.disabled = true; }, 0);   // block double-submit
}));

/* ---------- edit modal ---------- */
function openEdit(item) {
    $('editItemId').value = item.id;
    $('editSku').value = item.sku || '';
    $('editName').value = item.name || '';
    $('editCategory').value = item.category || 'Other';
    $('editUnit').value = item.unit || '';
    $('editReorder').value = item.reorder;
    $('editExpiry').value = item.expiry || '';
    $('editActive').value = item.active ? '1' : '0';
    if (IS_ADMIN) $('deleteItemId').value = item.id;
    openModal('editItemModal');
}

/* ---------- details + history ---------- */
function cell(text) { const td = document.createElement('td'); td.textContent = text; return td; }
async function showDetails(item) {
    $('detailsTitle').textContent = item.name;
    const fields = [
        ['SKU', item.sku], ['Category', item.category],
        ['Current stock', item.stock + ' ' + item.unit], ['Reorder level', item.reorder],
        ['Expiry date', item.expiry], ['Status', item.display + (item.active ? '' : ' (inactive)')]
    ];
    const box = $('detailsFields'); box.replaceChildren();
    fields.forEach(([l, v]) => {
        const d = document.createElement('div'), s = document.createElement('small'), b = document.createElement('strong');
        s.textContent = l; b.textContent = (v === '' || v === null || v === undefined) ? 'Not specified' : v;
        d.append(s, b); box.appendChild(d);
    });
    const body = $('detailsHistory'); body.replaceChildren();
    $('historyNote').textContent = 'Loading history...';
    openModal('detailsModal');
    try {
        const data = await getJson(ENDPOINT + '?ajax=history&id=' + item.id);
        $('historyNote').textContent = data.items.length ? 'Latest ' + data.limit + ' movements, newest first.' : '';
        if (!data.items.length) {
            const tr = document.createElement('tr'), td = cell('No movements recorded yet.');
            td.colSpan = IS_ADMIN ? 6 : 5; tr.appendChild(td); body.appendChild(tr);
        }
        data.items.forEach(t => {
            const tr = document.createElement('tr');
            const remarks = t.remarks + (t.report ? ' [Report #' + t.report + ']' : '');
            tr.append(cell(t.at), cell(t.type), cell(t.qty), cell(t.by || '—'), cell(remarks || '—'));
            if (IS_ADMIN) {
                const td = document.createElement('td');
                const edit = document.createElement('button'); edit.type = 'button'; edit.className = 'btn btn-secondary btn-small'; edit.textContent = 'Correct';
                edit.addEventListener('click', () => {
                    $('txnEditId').value = t.id; $('txnEditQty').value = t.qty; $('txnEditRemarks').value = t.remarks || '';
                    $('txnEditTitle').textContent = 'Correct movement #' + t.id;
                    openModal('txnEditModal');
                });
                const del = document.createElement('button'); del.type = 'button'; del.className = 'btn btn-secondary btn-small'; del.textContent = 'Delete';
                del.addEventListener('click', () => {
                    if (confirm('Delete movement #' + t.id + '? Its effect on stock will be reversed.')) {
                        $('txnDeleteId').value = t.id; $('txnDeleteForm').submit();
                    }
                });
                td.append(edit, ' ', del); tr.appendChild(td);
            }
            body.appendChild(tr);
        });
    } catch (e) {
        $('historyNote').textContent = e.message;
    }
}

/* ---------- row buttons ---------- */
document.querySelectorAll('#inventoryTable button[data-act]').forEach(btn => btn.addEventListener('click', () => {
    let item; try { item = JSON.parse(btn.dataset.item); } catch (e) { alert('Unable to load item.'); return; }
    if (btn.dataset.act === 'view') showDetails(item);
    else if (btn.dataset.act === 'restock') openMovement(item, 'IN');
    else if (btn.dataset.act === 'out') openMovement(item, item.expiry_status === 'Expired' ? 'DISPOSE' : 'OUT');
    else if (btn.dataset.act === 'edit') openEdit(item);
}));

/* ---------- filters ---------- */
function filterInventory() {
    const search = $('inventorySearch').value.toLowerCase(), category = $('categoryFilter').value, status = $('statusFilter').value;
    let visible = 0;
    document.querySelectorAll('#inventoryTable tbody tr[data-category]').forEach(row => {
        const show = row.textContent.toLowerCase().includes(search) && (!category || row.dataset.category === category) && (!status || row.dataset.status === status);
        row.style.display = show ? '' : 'none';
        if (show) visible++;
    });
    $('noInventoryResults').classList.toggle('hidden', visible !== 0);
}
['inventorySearch'].forEach(id => $(id).addEventListener('input', filterInventory));
['categoryFilter', 'statusFilter'].forEach(id => $(id).addEventListener('change', filterInventory));
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModals(); });
</script>

<?php render_footer(); ?>