<?php
declare(strict_types=1);

/* =====================================================================
   Shared summary-report building blocks
   Used by admin.php (Overview tab) and summary.php (read-only page for
   health workers) so the totals, tables and filters exist only once.
   All reads go through fn_* functions as the caller's own PostgreSQL role.
===================================================================== */

const RS_TZ = 'Asia/Manila';

if (!function_exists('e')) {
    function e($v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
    }
}

/** Runs one parameterised read as $role (pg_run reconnects once on failover). */
function rs_fetch(string $role, string $sql, array $params = []): array
{
    return pg_run($role, static function (PDO $pdo) use ($sql, $params): array {
        $st = $pdo->prepare($sql);
        foreach (array_values($params) as $i => $v) {
            $st->bindValue($i + 1, $v, $v === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        }
        $st->execute();
        return $st->fetchAll(PDO::FETCH_ASSOC);
    });
}

function ui_ts($v, string $fmt = 'M j, Y g:i A'): string
{
    if ($v === null || $v === '') return '—';
    try {
        return (new DateTimeImmutable((string) $v))->setTimezone(new DateTimeZone(RS_TZ))->format($fmt);
    } catch (Throwable) {
        return '—';
    }
}

function ui_cell(string $key, $v): string
{
    if ($key === 'bar') return (string) $v;                 // trusted markup built in this file
    if ($v === null || $v === '') return '—';
    if (is_bool($v)) return $v ? 'Yes' : 'No';
    if (str_ends_with($key, '_at')) return e(ui_ts($v));
    return e($v);
}

/** Read-only table: $cols is [row key => column heading]. */
function ui_table(array $cols, array $rows, string $empty = 'Nothing to show.'): void
{
    echo '<div class="adm-scroll"><table class="adm-table"><thead><tr>';
    foreach ($cols as $label) echo '<th>' . e($label) . '</th>';
    echo '</tr></thead><tbody>';
    foreach ($rows as $r) {
        echo '<tr>';
        foreach (array_keys($cols) as $k) echo '<td>' . ui_cell($k, $r[$k] ?? null) . '</td>';
        echo '</tr>';
    }
    if (!$rows) echo '<tr><td colspan="' . count($cols) . '">' . e($empty) . '</td></tr>';
    echo '</tbody></table></div>';
}

function rs_date(string $label, $raw): ?string
{
    $raw = trim((string) $raw);
    if ($raw === '') return null;
    $d = DateTimeImmutable::createFromFormat('!Y-m-d', $raw);
    if ($d === false || $d->format('Y-m-d') !== $raw) {
        throw new InvalidArgumentException("$label is not a valid date.");
    }
    return $raw;
}

/**
 * Loads everything the summary needs. Reads ?year=, ?from= and ?to= itself.
 * Throws InvalidArgumentException for a bad date, PDOException for DB failures.
 */
function rs_load(string $role): array
{
    $tz    = new DateTimeZone(RS_TZ);
    $today = new DateTimeImmutable('today', $tz);

    $year = (int) ($_GET['year'] ?? (int) (new DateTimeImmutable('now', $tz))->format('Y'));
    $year = min(2100, max(2000, $year));

    $from = rs_date('From date', $_GET['from'] ?? '') ?? $today->modify('-30 days')->format('Y-m-d');
    $to   = rs_date('To date', $_GET['to'] ?? '') ?? $today->format('Y-m-d');
    if ($from > $to) { [$from, $to] = [$to, $from]; }

    $byCat = [];
    foreach (rs_fetch($role, 'SELECT category, current_stock FROM fn_inventory_stock_check(false, NULL::text)') as $it) {
        $cat = (string) $it['category'];
        $byCat[$cat] ??= ['category' => $cat, 'items' => 0, 'units' => 0];
        $byCat[$cat]['items']++;
        $byCat[$cat]['units'] += (int) $it['current_stock'];
    }
    ksort($byCat);

    return [
        'summary'   => rs_fetch($role, 'SELECT * FROM fn_dashboard_summary()')[0] ?? [],
        'year'      => $year,
        'monthly'   => rs_fetch($role, 'SELECT * FROM fn_monthly_report_stats(?::integer)', [(string) $year]),
        'from'      => $from,
        'to'        => $to,
        'util'      => rs_fetch($role, 'SELECT * FROM fn_service_utilization(?::date, ?::date)', [$from, $to]),
        'inventory' => array_values($byCat),
    ];
}

/**
 * Renders the totals, monthly table, service usage and inventory summary.
 * $action = page the filter forms submit to; $hidden = extra GET fields (e.g. tab=overview).
 * $showStaff adds the "Active staff" card (admins only).
 */
function rs_render(array $d, string $action, array $hidden = [], bool $showStaff = false): void
{
    $s = $d['summary'];
    $labels = [
        'total_residents' => 'Active residents', 'total_reports' => 'Health reports', 'reports_this_month' => 'Reports this month',
        'open_reports' => 'Open reports', 'low_stock_items' => 'Low-stock items', 'expired_items_in_stock' => 'Expired items in stock',
        'live_announcements' => 'Live announcements',
    ];
    if ($showStaff) $labels['active_staff'] = 'Active staff';

    $hid = static function (array $extra) use ($hidden): string {
        $h = '';
        foreach ($hidden + $extra as $k => $v) {
            $h .= '<input type="hidden" name="' . e($k) . '" value="' . e($v) . '">';
        }
        return $h;
    };

    echo '<div class="adm-cards">';
    foreach ($labels as $k => $label) {
        $warn = in_array($k, ['low_stock_items', 'expired_items_in_stock'], true) && (int) ($s[$k] ?? 0) > 0;
        echo '<div class="adm-card' . ($warn ? ' warn' : '') . '"><b>' . number_format((int) ($s[$k] ?? 0)) . '</b><span>' . e($label) . '</span></div>';
    }
    echo '</div>';

    $max = max(1, ...array_map(static fn ($m) => (int) $m['total'], $d['monthly'] ?: [['total' => 1]]));
    ?>
    <section class="panel card">
        <h3>Monthly reports — <?= (int) $d['year'] ?></h3>
        <form method="get" action="<?= e($action) ?>" class="adm-filter">
            <?= $hid(['from' => $d['from'], 'to' => $d['to']]) ?>
            <input type="number" name="year" value="<?= (int) $d['year'] ?>" min="2000" max="2100" aria-label="Year">
            <button class="adm-btn" type="submit">Show year</button>
        </form>
        <?php ui_table(
            ['month_name' => 'Month', 'total' => 'Total', 'completed' => 'Completed', 'open_reports' => 'Open', 'referred' => 'Referred', 'cancelled' => 'Cancelled', 'bar' => 'Volume'],
            array_map(static fn ($m) => $m + ['bar' => '<span class="adm-bar" style="width:' . round(100 * (int) $m['total'] / $max) . '%"></span>'], $d['monthly'])
        ); ?>
    </section>

    <section class="panel card" style="margin-top:18px;">
        <h3>Service utilization</h3>
        <p class="adm-muted">Visits per service from <?= e(ui_ts($d['from'] . ' 00:00:00', 'M j, Y')) ?> to <?= e(ui_ts($d['to'] . ' 00:00:00', 'M j, Y')) ?>. Change the dates to look at a longer or shorter period.</p>
        <form method="get" action="<?= e($action) ?>" class="adm-filter">
            <?= $hid(['year' => $d['year']]) ?>
            <input type="date" name="from" value="<?= e($d['from']) ?>" aria-label="From">
            <input type="date" name="to" value="<?= e($d['to']) ?>" aria-label="To">
            <button class="adm-btn" type="submit">Apply</button>
        </form>
        <?php ui_table(['service_name' => 'Service', 'category' => 'Category', 'visits' => 'Visits', 'completed' => 'Completed'], $d['util']); ?>
    </section>

    <section class="panel card" style="margin-top:18px;">
        <h3>Inventory summary</h3>
        <p class="adm-muted">Current stock by category. See Medicine &amp; Supplies for item-level detail.</p>
        <?php ui_table(['category' => 'Category', 'items' => 'Items', 'units' => 'Units in stock'], $d['inventory'], 'No inventory records yet.'); ?>
    </section>
    <?php
}
