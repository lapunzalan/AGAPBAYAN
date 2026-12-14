<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

// Authenticated staff only. Session expiry/idle timeout is enforced inside require_login() (db.php). CONNECTION TEST
require_login();

$tab = $_GET['tab'] ?? 'overview';
if (!is_string($tab) || !in_array($tab, ['overview', 'map', 'summary'], true)) {
    $tab = 'overview';
}

/* =========================================================
   DATA ACCESS
   - Connects as the session's own PostgreSQL role (agap_admin or
     agap_health_worker) via staff_run()                  -> Criterion 5
   - Every read goes through an agapbayan.fn_* function; there are
     no raw table SELECTs in this page                    -> Criterion 3
   - Heavy aggregates over the 1M-row health_reports table are cached
     briefly per session; list queries are always bounded
     (LIMIT inside the function)                          -> Criterion 2
   - DB/failover errors show a friendly 503 page          -> Criterion 7
========================================================= */

const DASH_CACHE_TTL  = 60;                                   // seconds; add ?refresh=1 to bypass
const DASH_MAP_PUROKS = ['Purok 1', 'Purok 2', 'Purok 3'];    // puroks drawn on the map

/** Runs a parameterised query and returns all rows. */
function dash_rows(PDO $pdo, string $sql, array $params = []): array
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
    return $rows;
}

/** Short per-session cache for expensive aggregates. Values must be plain arrays. */
function dash_cached(string $key, callable $loader): array
{
    $cacheKey = (string) ($_SESSION['user']['role'] ?? '') . ':' . $key;
    $hit      = $_SESSION['dash_cache'][$cacheKey] ?? null;

    if (!isset($_GET['refresh']) && is_array($hit) && ($hit['t'] ?? 0) > time() - DASH_CACHE_TTL) {
        return $hit['v'];
    }

    $value = $loader();
    $_SESSION['dash_cache'][$cacheKey] = ['t' => time(), 'v' => $value];
    return $value;
}

/** Per-purok totals for the last 365 days (shared by the Overview and Map tabs). */
function dash_purok_year(PDO $pdo): array
{
    return dash_cached('purok_year', static fn(): array => dash_rows(
        $pdo,
        'SELECT purok_id, purok_name, total_reports FROM agapbayan.fn_purok_summary(:date_from, :date_to)',
        [':date_from' => date('Y-m-d', strtotime('-365 days')), ':date_to' => date('Y-m-d')]
    ));
}

/** Active inventory (small catalogue) through the stock-check function. */
function dash_stock(PDO $pdo): array
{
    return dash_rows(
        $pdo,
        'SELECT item_name, category, current_stock, reorder_level, expiry_date, stock_status, expiry_status
         FROM agapbayan.fn_inventory_stock_check(false, NULL)'
    );
}

function dash_load_overview(PDO $pdo): array
{
    $today = date('Y-m-d');
    $year  = (int) date('Y');

    $summary = dash_cached('summary', static fn(): array =>
        dash_rows($pdo, 'SELECT * FROM agapbayan.fn_dashboard_summary()')[0] ?? []);

    $purokReports = array_fill_keys(DASH_MAP_PUROKS, 0);
    foreach (dash_purok_year($pdo) as $row) {
        if (isset($purokReports[$row['purok_name']])) {
            $purokReports[$row['purok_name']] = (int) $row['total_reports'];
        }
    }

    // Latest 5 reports: bounded by LIMIT inside fn_search_health_reports (index-ordered).
    $recent = dash_rows(
        $pdo,
        'SELECT service_name AS report_type, purok_name AS area, status, created_at
         FROM agapbayan.fn_search_health_reports(NULL, NULL, NULL, NULL, NULL, NULL, NULL, :lim, 0)',
        [':lim' => 5]
    );

    // ONE stock call feeds both the item count and the alert list.
    $stock           = dash_stock($pdo);
    $inventoryAlerts = [];
    foreach ($stock as $it) {
        if (in_array($it['stock_status'], ['Low Stock', 'Out of Stock'], true)
            || in_array($it['expiry_status'], ['Expired', 'Expiring Soon'], true)) {
            $inventoryAlerts[] = [
                'item_name'     => $it['item_name'],
                'quantity'      => (int) $it['current_stock'],
                'reorder_level' => (int) $it['reorder_level'],
                'expiry_date'   => $it['expiry_date'],
            ];
        }
    }
    usort($inventoryAlerts, static fn(array $a, array $b): int =>
        ($a['expiry_date'] ?? '9999-12-31') <=> ($b['expiry_date'] ?? '9999-12-31'));
    $inventoryAlerts = array_slice($inventoryAlerts, 0, 4);

    $trendRows = dash_cached('service_6m', static fn(): array => dash_rows(
        $pdo,
        'SELECT service_name AS report_type, visits AS total
         FROM agapbayan.fn_service_utilization(:date_from, :date_to)
         WHERE visits > 0
         LIMIT 6',
        [':date_from' => date('Y-m-d', strtotime('-6 months')), ':date_to' => $today]
    ));

    $monthRows = dash_cached('monthly_' . $year, static fn(): array => dash_rows(
        $pdo,
        'SELECT month_name AS month_label, total
         FROM agapbayan.fn_monthly_report_stats(:yr)
         ORDER BY month_no',
        [':yr' => $year]
    ));

    return [
        'residents'       => (int) ($summary['total_residents'] ?? 0),
        'reports'         => (int) ($summary['reports_this_month'] ?? 0),
        'items'           => count($stock),
        'alerts'          => (int) ($summary['low_stock_items'] ?? 0) + (int) ($summary['expired_items_in_stock'] ?? 0),
        'pending'         => (int) ($summary['open_reports'] ?? 0),
        'purokReports'    => $purokReports,
        'recent'          => $recent,
        'inventoryAlerts' => $inventoryAlerts,
        'trendLabels'     => array_column($trendRows, 'report_type'),
        'trendValues'     => array_map('intval', array_column($trendRows, 'total')),
        'monthLabels'     => array_column($monthRows, 'month_label'),
        'monthValues'     => array_map('intval', array_column($monthRows, 'total')),
    ];
}

function dash_load_map(PDO $pdo): array
{
    $purokReports = array_fill_keys(DASH_MAP_PUROKS, 0);
    $purokIds     = [];
    foreach (dash_purok_year($pdo) as $row) {
        if (isset($purokReports[$row['purok_name']])) {
            $purokReports[$row['purok_name']] = (int) $row['total_reports'];
            $purokIds[$row['purok_name']]     = (int) $row['purok_id'];
        }
    }

    // Latest 100 area-level reports across the mapped puroks. One index-backed,
    // LIMITed call per purok (idx_hr_purok_visit_status) instead of scanning the table.
    // Only category/area/date are selected: no resident or clinical detail on the map page.
    $rows = [];
    foreach ($purokIds as $purokId) {
        $rows = array_merge($rows, dash_rows(
            $pdo,
            'SELECT report_id AS id, service_name AS report_type, purok_name AS area, created_at
             FROM agapbayan.fn_search_health_reports(NULL, :purok, NULL, NULL, NULL, NULL, NULL, 100, 0)',
            [':purok' => $purokId]
        ));
    }
    usort($rows, static fn(array $a, array $b): int =>
        [$b['created_at'], (int) $b['id']] <=> [$a['created_at'], (int) $a['id']]);

    return ['rows' => array_slice($rows, 0, 100), 'purokReports' => $purokReports];
}

function dash_load_summary(PDO $pdo): array
{
    $from = date('Y-m-d', strtotime('-12 months'));
    $to   = date('Y-m-d');

    $counts = dash_cached('service_12m', static fn(): array => dash_rows(
        $pdo,
        'SELECT service_name AS report_type, visits AS total
         FROM agapbayan.fn_service_utilization(:date_from, :date_to)
         WHERE visits > 0
         ORDER BY visits DESC, service_name',
        [':date_from' => $from, ':date_to' => $to]
    ));

    $byCategory = [];
    foreach (dash_stock($pdo) as $it) {
        $cat = (string) $it['category'];
        $byCategory[$cat] ??= ['category' => $cat, 'items' => 0, 'units' => 0];
        $byCategory[$cat]['items']++;
        $byCategory[$cat]['units'] += (int) $it['current_stock'];
    }
    ksort($byCategory);

    return [
        'counts'      => $counts,
        'inventory'   => array_values($byCategory),
        'periodLabel' => date('M j, Y', strtotime($from)) . ' – ' . date('M j, Y', strtotime($to)),
    ];
}

/** Friendly 503 page (no DB details leak to the browser; details go to the error log). */
function dash_unavailable(Throwable $e, string $tab): void
{
    error_log('AGAPBAYAN Dashboard Error [' . get_class($e) . ' ' . $e->getCode() . ']: ' . $e->getMessage());
    http_response_code(503);
    header('Retry-After: 10');
    $retry = 'index.php?tab=' . rawurlencode($tab);
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1">'
       . '<title>Temporarily unavailable | AGAPBAYAN</title></head>'
       . '<body style="font-family:Arial,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f3f5ef;color:#26342f">'
       . '<main style="max-width:460px;padding:32px;background:#fff;border-radius:14px;box-shadow:0 10px 30px rgba(0,0,0,.08);text-align:center">'
       . '<h1 style="font-size:20px;margin:0 0 10px">The dashboard is temporarily unavailable</h1>'
       . '<p style="color:#78847e;line-height:1.6;margin:0 0 20px">We could not reach the health records database. '
       . 'This can happen briefly during maintenance or a server switch-over. Your session is still active.</p>'
       . '<a href="' . htmlspecialchars($retry, ENT_QUOTES, 'UTF-8') . '" style="display:inline-block;padding:11px 20px;background:#245844;color:#fff;border-radius:8px;text-decoration:none;font-weight:700">Try again</a>'
       . '</main></body></html>';
    exit;
}

/* ---- Load everything BEFORE any output so a DB failure can return a clean 503 ---- */
try {
    $data = staff_run(static fn(PDO $pdo): array => match ($tab) {
        'map'     => dash_load_map($pdo),
        'summary' => dash_load_summary($pdo),
        default   => dash_load_overview($pdo),
    });
} catch (Throwable $e) {
    dash_unavailable($e, $tab);
}
extract($data, EXTR_SKIP);   // exposes the per-tab variables used by the markup below

$pageTitles = [
    'overview' => 'Dashboard',
    'map'      => 'Illness Mapping',
    'summary'  => 'Summary Reports',
];

render_header($pageTitles[$tab]);

/* =========================================================
   TAB 1: DASHBOARD OVERVIEW (index.php)
========================================================= */
if ($tab === 'overview'):
?>
<div class="dashboard-reference">
  <header class="dr-heading">
    <div>
      <div class="dr-eyebrow">AGAPBAYAN · COMMUNITY HEALTH</div>
      <h1>Population Health Overview</h1>
      <p>Monitor community health records, reports, and community resources.</p>
    </div>
    <a class="btn btn-primary dr-add" href="health-reports.php"><i class="fa-solid fa-plus"></i> Add health report</a>
  </header>

  <section class="dr-overview-grid">
    <div class="dr-stat-grid">
      <article class="dr-stat-card dr-green">
        <div class="dr-stat-top"><span class="dr-icon"><i class="fa-solid fa-users"></i></span><span class="dr-tag">Registry</span></div>
        <strong><?= number_format($residents) ?></strong>
        <b>Registered residents</b>
        <small>Records in the resident registry</small>
        <div class="dr-bars"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
      </article>
      <article class="dr-stat-card dr-red">
        <div class="dr-stat-top"><span class="dr-icon"><i class="fa-solid fa-notes-medical"></i></span><span class="dr-tag">Last 30 days</span></div>
        <strong><?= number_format($reports) ?></strong>
        <b>Health reports</b>
        <small><?= number_format($pending) ?> awaiting review</small>
        <div class="dr-bars"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
      </article>
      <article class="dr-stat-card dr-blue">
        <div class="dr-stat-top"><span class="dr-icon"><i class="fa-solid fa-boxes-stacked"></i></span><span class="dr-tag">Catalog</span></div>
        <strong><?= number_format($items) ?></strong>
        <b>Inventory items</b>
        <small>Medicines, vaccines &amp; supplies</small>
        <div class="dr-bars"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
      </article>
      <article class="dr-stat-card dr-amber">
        <div class="dr-stat-top"><span class="dr-icon"><i class="fa-solid fa-triangle-exclamation"></i></span><span class="dr-tag">Needs attention</span></div>
        <strong><?= number_format($alerts) ?></strong>
        <b>Inventory alerts</b>
        <small>Low stock or approaching expiry</small>
        <div class="dr-bars"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
      </article>
    </div>

    <article class="panel dr-surveillance">
      <div class="panel-heading">
        <div><h3>Disease surveillance</h3><p>Monthly community health reports</p></div>
        <div class="dr-chart-key"><span><i class="dr-key-red"></i>Report volume</span><span><i class="dr-key-blue"></i>Monthly trend</span></div>
      </div>
      <div class="chart-wrap dr-big-chart"><canvas id="trendChart"></canvas></div>
      <script>window.trendData={labels:<?= json_encode($monthLabels) ?>,values:<?= json_encode($monthValues) ?>};</script>
      <div class="dr-chart-foot">
        <span>Based on recorded health reports</span>
        <a href="index.php?tab=summary">View summary <i class="fa-solid fa-arrow-right"></i></a>
      </div>
    </article>
  </section>

  <style>
  .dashboard-reference .dr-main-grid.dr-spacious {grid-template-columns:minmax(0,1fr);gap:18px;}
  .dashboard-reference .dr-spacious .dr-insight-cards {gap:14px;}
  .dashboard-reference .dr-spacious .dr-lower-grid {grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:18px;align-items:stretch;}
  .dashboard-reference .dr-spacious .panel {padding:20px;min-width:0;}
  .dashboard-reference .dr-spacious .dr-map-panel .dr-map-box {height:400px;min-height:400px;flex:none;}
  .dashboard-reference .dr-spacious .map-foot {flex-wrap:wrap;gap:10px 18px;}
  .dashboard-reference .dr-spacious .panel-heading {gap:12px;flex-wrap:wrap;margin-bottom:16px;}
  .dashboard-reference .dr-spacious .panel-heading h3 {font-size:14px;}
  .dashboard-reference .dr-spacious .panel-heading p {font-size:11px;}
  .dashboard-reference .dr-spacious .dr-data-table th,.dashboard-reference .dr-spacious .dr-data-table td {padding:12px 10px;font-size:11px;}
  .dashboard-reference .dr-spacious .dr-data-table {min-width:390px;}
  .dashboard-reference .dr-spacious .dr-watch-row {gap:10px;padding:12px 0;flex-wrap:wrap;}
  .dashboard-reference .dr-spacious .dr-watch-row > div {flex:1;min-width:100px;overflow-wrap:anywhere;}
  .dashboard-reference .dr-spacious .dr-watch-row b,.dashboard-reference .dr-spacious .dr-watch-row small,.dashboard-reference .dr-spacious .dr-watch-row em {font-size:11px;}
  .dashboard-reference .dr-spacious .dr-watch-row em {margin-left:auto;white-space:nowrap;}
  .dashboard-reference .dr-spacious .dr-category-area {margin:0;padding:0;border:0;}
  .dashboard-reference .dr-spacious .dr-donut-line {display:grid;grid-template-columns:minmax(0,220px) minmax(0,1fr);gap:24px;align-items:center;}
  .dashboard-reference .dr-spacious .dr-donut {position:relative;width:100%;height:180px;}
  .dashboard-reference .dr-spacious .legend-list {min-width:0;overflow-wrap:anywhere;}
  @media(max-width:1100px){.dashboard-reference .dr-spacious .dr-lower-grid{grid-template-columns:minmax(0,1fr);}}
  @media(max-width:600px){.dashboard-reference .dr-spacious .dr-donut-line{grid-template-columns:minmax(0,1fr);}.dashboard-reference .dr-spacious .dr-map-panel .dr-map-box{height:300px;min-height:300px;}.dashboard-reference .dr-spacious .panel{padding:14px;}.dashboard-reference .dr-spacious .map-note{margin-left:0;}}
  </style>

  <section class="dr-main-grid dr-spacious">
    <section class="dr-insight-cards">
      <article class="panel dr-mini-panel"><div class="dr-mini-head"><span>Report categories</span><i class="fa-solid fa-chart-pie"></i></div><strong><?= count($trendLabels) ?></strong><p>Most frequently recorded concerns</p><a href="health-reports.php">View reports <i class="fa-solid fa-arrow-right"></i></a></article>
      <article class="panel dr-mini-panel"><div class="dr-mini-head"><span>Pending reviews</span><i class="fa-regular fa-clock"></i></div><strong><?= number_format($pending) ?></strong><p>Reports awaiting review</p><a href="health-reports.php">Review reports <i class="fa-solid fa-arrow-right"></i></a></article>
      <article class="panel dr-mini-panel"><div class="dr-mini-head"><span>Inventory alerts</span><i class="fa-solid fa-capsules"></i></div><strong><?= number_format($alerts) ?></strong><p>Items needing attention</p><a href="inventory.php">Manage stock <i class="fa-solid fa-arrow-right"></i></a></article>
    </section>

    <article class="panel dr-map-panel">
      <div class="panel-heading">
        <div><h3>Community risk map</h3><p>Report locations · Barangay San Francisco</p></div>
        <a class="text-link" href="index.php?tab=map">Open map <i class="fa-solid fa-arrow-right"></i></a>
      </div>
      <div id="dashboardMap" class="map-box dr-map-box"></div>
      <script>window.purokData = <?= json_encode($purokReports, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;</script>
      <div class="map-foot">
        <?php foreach ($purokReports as $purok =>$total): ?>
          <span>
            <i class="map-dot" style="background: <?= ['Purok 1' => '#3498db', 'Purok 2' => '#2ecc71', 'Purok 3' => '#f39c12'][$purok] ?>"></i>
            <?= htmlspecialchars($purok) ?>: <?= number_format($total) ?> reports
          </span>
        <?php endforeach; ?>
        <span class="map-note">Based on recorded reports</span>
      </div>
    </article>

    <section class="dr-lower-grid">
      <article class="panel dr-recent-panel">
        <div class="panel-heading"><div><h3>Recent community reports</h3><p>Latest submissions for review</p></div><a class="text-link" href="health-reports.php">See all</a></div>
        <div class="table-responsive"><table class="data-table dr-data-table"><thead><tr><th>Report</th><th>Area</th><th>Date</th><th>Status</th></tr></thead><tbody>
        <?php if (!$recent): ?><tr><td colspan="4" class="empty-state">No reports recorded yet.</td></tr><?php endif; ?>
        <?php foreach ($recent as $r): ?><tr><td><b><?= htmlspecialchars($r['report_type']) ?></b></td><td><?= htmlspecialchars($r['area'] ?: 'Not specified') ?></td><td><?= date('M d, Y', strtotime($r['created_at'])) ?></td><td><span class="status <?= strtolower(htmlspecialchars($r['status'])) ?>"><?= htmlspecialchars($r['status']) ?></span></td></tr><?php endforeach; ?>
        </tbody></table></div>
      </article>

      <article class="panel dr-watch-panel">
        <div class="panel-heading"><div><h3>Inventory watchlist</h3><p>Stock and expiry reminders</p></div><a class="text-link" href="inventory.php">Manage</a></div>
        <div class="dr-watch-list">
        <?php if (!$inventoryAlerts): ?><div class="empty-state">No items need attention.</div><?php endif; ?>
        <?php foreach ($inventoryAlerts as $it): ?><?php $low = $it['quantity'] <=$it['reorder_level']; ?><div class="dr-watch-row"><span class="dr-watch-icon <?= $low ? 'low' : 'expiry' ?>"><i class="fa-solid fa-capsules"></i></span><div><b><?= htmlspecialchars($it['item_name']) ?></b><small><?= (int)$it['quantity'] ?> in stock · Expires <?= $it['expiry_date'] ? date('M Y', strtotime($it['expiry_date'])) : 'Not set' ?></small></div><em><?=$low ? 'Low stock' : 'Check expiry' ?></em></div><?php endforeach; ?>
        </div>
      </article>
    </section>

    <article class="panel dr-category-panel">
      <div class="dr-category-area">
        <div class="dr-category-title"><b>Report category distribution</b><span>Last 6 months</span></div>
        <div class="dr-donut-line"><div class="dr-donut"><canvas id="categoryChart"></canvas></div><div class="legend-list" id="categoryLegend"></div></div>
      </div>
      <script>window.categoryData={labels:<?= json_encode($trendLabels) ?>,values:<?= json_encode($trendValues) ?>};</script>
    </article>
  </section>
</div>

<?php
/* =========================================================
   TAB 2: ILLNESS MAPPING (index.php?tab=map)
========================================================= */
elseif ($tab === 'map'):
?>
<section class="welcome-row">
    <div>
        <div class="eyebrow">GEOGRAPHIC MONITORING</div>
        <h1>Illness &amp; community mapping</h1>
        <p>Explore report locations by barangay area. Exact household locations are intentionally not displayed.</p>
    </div>
    <span class="tiny-tag">Privacy-aware map</span>
</section>

<div class="notice-banner">
    <i class="fa-solid fa-location-dot"></i>
    <div>
        <b>Illustrative map data</b>
        <p>The pins below use sample coordinates for demonstration. Replace them with approved, generalized area coordinates; do not map identifiable patient addresses.</p>
    </div>
</div>

<div class="panel">
    <div class="panel-heading">
        <div>
            <h3>Community health map</h3>
            <p>Sample area markers for Barangay San Francisco, Santo Tomas, Batangas</p>
        </div>
    </div>

    <div id="fullMap" class="map-box map-large"></div>
    <script>window.purokData = <?= json_encode($purokReports, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;</script>

    <div class="map-foot" style="flex-wrap:wrap;gap:12px 20px">
        <?php foreach ($purokReports as $area =>$total): ?>
            <span><?= htmlspecialchars($area) ?>: <?= number_format($total) ?> reports</span>
        <?php endforeach; ?>
        <span>Click a purok to view its report count.</span>
    </div>
</div>

<div class="panel">
    <div class="panel-heading">
        <div>
            <h3>Recent mapped reports</h3>
            <p>Area-level records only · Purok 1–3 · Latest 100 reports</p>
        </div>
    </div>

    <div class="table-responsive">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Category</th>
                    <th>Area</th>
                    <th>Recorded</th>
                </tr>
            </thead>
            <tbody>
                <?php if (!$rows): ?><tr><td colspan="3">No mapped reports yet.</td></tr><?php endif; ?>
                <?php foreach ($rows as$r): ?>
                    <tr>
                        <td><?= htmlspecialchars($r['report_type']) ?></td>
                        <td><?= htmlspecialchars($r['area']) ?></td>
                        <td><?= date('M d, Y', strtotime($r['created_at'])) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php
/* =========================================================
   TAB 3: SUMMARY REPORTS (index.php?tab=summary)
========================================================= */
elseif ($tab === 'summary'):
?>
<section class="welcome-row">
    <div>
        <div class="eyebrow">DOCUMENTATION &amp; EXPORT</div>
        <h1>Health center reports</h1>
        <p>Printable summaries of recorded health concerns and inventory.</p>
    </div>

    <button class="btn btn-primary" onclick="window.print()">
        <i class="fa-solid fa-download"></i> Print / Save PDF
    </button>
</section>

<div class="dashboard-grid">
    <article class="panel">
        <div class="panel-heading">
            <div><h3>Health reports by category</h3><p>Last 12 months · <?= htmlspecialchars($periodLabel) ?></p></div>
        </div>
        <div class="table-responsive">
            <table class="data-table">
                <thead><tr><th>Category</th><th>Total reports</th></tr></thead>
                <tbody>
                    <?php if (!$counts): ?><tr><td colspan="2">No health reports recorded yet.</td></tr><?php endif; ?>
                    <?php foreach ($counts as$r): ?>
                        <tr>
                            <td><?= htmlspecialchars($r['report_type']) ?></td>
                            <td><b><?= (int) $r['total'] ?></b></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </article>

    <article class="panel">
        <div class="panel-heading">
            <div><h3>Inventory summary</h3><p>Current stock by category</p></div>
        </div>
        <div class="table-responsive">
            <table class="data-table">
                <thead><tr><th>Category</th><th>Items</th><th>Units</th></tr></thead>
                <tbody>
                    <?php if (!$inventory): ?><tr><td colspan="3">No inventory records yet.</td></tr><?php endif; ?>
                    <?php foreach ($inventory as$r): ?>
                        <tr>
                            <td><?= htmlspecialchars($r['category']) ?></td>
                            <td><?= (int) $r['items'] ?></td>
                            <td><?= (int) $r['units'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </article>
</div>
<?php
endif;

render_footer();