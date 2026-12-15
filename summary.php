<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';
require_once __DIR__ . '/includes/reports_summary.php';

/* summary.php: read-only totals for health workers (no forms that change data).
   Runs as the logged-in staff role (agap_health_worker). Admins see the same
   figures on the Admin Console Overview, so they are sent there. */
require_login();
$role = staff_role();
if ($role === 'admin') {
    header('Location: admin.php?tab=overview');
    exit;
}

$d = [];
$error = '';
$dbDown = false;
try {
    $d = rs_load($role);
} catch (InvalidArgumentException $e) {
    $error = $e->getMessage();
} catch (Throwable $e) {
    error_log('summary.php read failed: ' . $e->getMessage());
    $dbDown = true;
}

render_header('Summary Reports');
?>
<div class="page-head" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:12px;">
    <div>
        <h1 style="margin:0;font-size:24px;">Summary Reports</h1>
        <p style="margin:4px 0 0;color:#66756e;font-size:14px;">Totals for health reports, services and medicine stock. View only &mdash; nothing here can be changed.</p>
    </div>
    <?php if ($d): ?>
        <button type="button" class="adm-btn primary no-print" onclick="window.print()"><i class="fa-solid fa-print"></i> Print / Save as PDF</button>
    <?php endif; ?>
</div>

<?php if ($error): ?>
    <div class="adm-alert" role="alert"><?= e($error) ?> <a href="summary.php">Reset the dates</a></div>
<?php elseif ($dbDown): ?>
    <div class="adm-alert" role="alert"><strong>The summary is temporarily unavailable.</strong>
        The health records database could not be reached. Your session is still active. <a href="summary.php">Try again</a> in a few seconds.</div>
<?php else: ?>
    <?php rs_render($d, 'summary.php'); ?>
<?php endif; ?>

<?php render_footer(); ?>
