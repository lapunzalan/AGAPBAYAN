<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

/* concerns.php: staff review of the concerns residents send from guest.php ("Report a Concern").
   A concern is NOT a health report. It lives only in concern_reports (CR- numbers) and never appears
   in health-reports.php; staff record an actual visit/case there separately (REP- numbers).
   Runs as the logged-in staff role (agap_health_worker or agap_admin).
   Reads : fn_list_concerns(), fn_list_puroks()
   Writes: CALL sp_update_concern_status(), CALL sp_assign_concern_purok()  (p_actor = session user id) */
require_login();
$role = staff_role();

const CN_TZ        = 'Asia/Manila';
const CN_PAGE_SIZE = 20;
const CN_STATUSES  = ['Received', 'Under Review', 'Resolved', 'Closed'];

$csrf = $_SESSION['concerns_csrf'] ??= bin2hex(random_bytes(32));

/* =========================================================
   HELPERS
========================================================= */
function cn_h($v): string
{
    return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
}

function cn_ts($v, string $fmt = 'M j, Y g:i A'): string
{
    if ($v === null || $v === '') return '—';
    try {
        return (new DateTimeImmutable((string) $v))->setTimezone(new DateTimeZone(CN_TZ))->format($fmt);
    } catch (Throwable) {
        return '—';
    }
}

/** The acting staff member's user_id, passed to every procedure as p_actor. */
function cn_actor(): int
{
    $id = filter_var($_SESSION['user_id'] ?? ($_SESSION['user']['user_id'] ?? null), FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) {
        header('Location: login.php?logout=1');
        exit;
    }
    return $id;
}

function cn_state(PDOException $e): string
{
    return (string) ($e->errorInfo[0] ?? $e->getCode());
}

function cn_server_message(PDOException $e): string
{
    $m = (string) ($e->errorInfo[2] ?? $e->getMessage());
    return preg_match('/ERROR:\s+(.+?)(?:\R(?:DETAIL|CONTEXT|HINT|LINE)\b|$)/s', $m, $mm) ? trim($mm[1]) : trim($m);
}

function cn_write_error(PDOException $e): string
{
    $state = cn_state($e);
    error_log("concerns.php SQLSTATE $state: " . $e->getMessage());
    if ($state === '28000') {
        header('Location: login.php?logout=1');
        exit;
    }
    if (pg_is_transient($e)) {
        return 'The database is temporarily unavailable (it may be switching servers). '
             . 'Your change could not be confirmed, so please check the list below before trying again.';
    }
    return match ($state) {
        '42501'          => 'Your account is not allowed to do this.',
        '23514'          => 'The database rejected that value. Check the status and the note.',
        '23503', 'P0002' => cn_server_message($e),
        '57014'          => 'The request took too long and was cancelled. Please try again.',
        default          => 'Unable to save your changes. Please try again or contact an administrator.',
    };
}

function cn_exec(PDO $pdo, string $sql, array $params = []): PDOStatement
{
    $st = $pdo->prepare($sql);
    foreach (array_values($params) as $i => $v) {
        $st->bindValue($i + 1, $v, $v === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
    }
    $st->execute();
    return $st;
}

/** Read as the logged-in role; staff_run() reconnects once on failover. */
function cn_fetch(string $sql, array $params = []): array
{
    return staff_run(fn (PDO $pdo) => cn_exec($pdo, $sql, $params)->fetchAll(PDO::FETCH_ASSOC));
}

/** One transaction per write; retried once only when nothing can have been committed. */
function cn_write(callable $fn): mixed
{
    $role = staff_role();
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
            $safeToRetry = $e instanceof PDOException && (
                in_array(cn_state($e), ['25006', '57P03', '08001'], true)
                || ($pdo === null && pg_is_transient($e))
            );
            if ($attempt === 0 && $safeToRetry) {
                usleep(750000);
                continue;
            }
            throw $e;
        }
    }
}

function cn_ref(int $id): string
{
    return 'CR-' . str_pad((string) $id, 6, '0', STR_PAD_LEFT);
}

function cn_url(array $p): string
{
    $q = http_build_query(array_filter($p, static fn ($v) => $v !== null && $v !== '' && $v !== 1));
    return 'concerns.php' . ($q !== '' ? '?' . $q : '');
}

/* =========================================================
   WRITE OPERATIONS (each returns a flash array)
========================================================= */
function cn_post(): array
{
    $actor = cn_actor();
    $id = filter_var($_POST['concern_id'] ?? '', FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) {
        throw new InvalidArgumentException('Concern not found.');
    }
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'update_status') {
        $status = (string) ($_POST['new_status'] ?? '');
        if (!in_array($status, CN_STATUSES, true)) {
            throw new InvalidArgumentException('Select a valid status.');
        }
        $note = trim((string) ($_POST['public_note'] ?? ''));
        if (mb_strlen($note) > 300) {
            throw new InvalidArgumentException('The note for the resident must be 300 characters or fewer.');
        }
        cn_write(fn (PDO $pdo) => cn_exec($pdo, 'CALL sp_update_concern_status(?::integer, ?::bigint, ?::text, ?::text)',
            [(string) $actor, (string) $id, $status, $note === '' ? null : $note]));
        return ['msg' => cn_ref($id) . " marked “{$status}”." . ($note !== '' ? ' The note is now visible to the resident.' : '')];
    }

    if ($action === 'assign_purok') {
        $purok = filter_var($_POST['purok_id'] ?? '', FILTER_VALIDATE_INT);
        if ($purok === false || $purok < 1) {
            throw new InvalidArgumentException('Select a purok.');
        }
        cn_write(fn (PDO $pdo) => cn_exec($pdo, 'CALL sp_assign_concern_purok(?::integer, ?::bigint, ?::integer)',
            [(string) $actor, (string) $id, (string) $purok]));
        return ['msg' => cn_ref($id) . ' was placed in the selected purok.'];
    }

    throw new InvalidArgumentException('Invalid action.');
}

/* =========================================================
   POST DISPATCH (Post/Redirect/Get)
========================================================= */
$filter = (string) ($_GET['status'] ?? $_POST['return_status'] ?? '');
$filter = in_array($filter, CN_STATUSES, true) ? $filter : '';
$page   = min(500, max(1, (int) ($_GET['page'] ?? $_POST['return_page'] ?? 1)));

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($csrf, $token)) {
        $error = 'Invalid request. Please refresh the page and try again.';
    } else {
        try {
            $_SESSION['concerns_flash'] = cn_post();
            header('Location: ' . cn_url(['status' => $filter, 'page' => $page]));
            exit;
        } catch (InvalidArgumentException $e) {
            $error = $e->getMessage();
        } catch (PDOException $e) {
            $error = cn_write_error($e);
        } catch (Throwable $e) {
            error_log('concerns.php write failure: ' . $e->getMessage());
            $error = 'The database is unreachable. Nothing was saved. Please try again shortly.';
        }
    }
}
$flash = $_SESSION['concerns_flash'] ?? null;
unset($_SESSION['concerns_flash']);

/* =========================================================
   READ
========================================================= */
$rows = $puroks = [];
$hasNext = $dbDown = $needsUpdate = false;
try {
    $rows = cn_fetch('SELECT * FROM fn_list_concerns(?::text, ?::integer, ?::integer)', [
        $filter === '' ? null : $filter,
        (string) (CN_PAGE_SIZE + 1),
        (string) (($page - 1) * CN_PAGE_SIZE),
    ]);
    $hasNext = count($rows) > CN_PAGE_SIZE;
    $rows = array_slice($rows, 0, CN_PAGE_SIZE);
    $puroks = cn_fetch('SELECT purok_id, purok_name FROM fn_list_puroks()');
} catch (Throwable $e) {
    error_log('concerns.php read failed: ' . $e->getMessage());
    if ($e instanceof PDOException && in_array(cn_state($e), ['42501', '42883'], true)) {
        $needsUpdate = true;      // the database has not been updated with the latest database.sql
    } else {
        $dbDown = true;
    }
}

render_header('Concerns');
?>
<style>
.cn-badge { display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; background:#e8efe9; color:#245844; white-space:nowrap; }
.cn-badge.Received { background:#fdf0d5; color:#8a5a00; }
.cn-badge.Under-Review { background:#e3ecfa; color:#26478c; }
.cn-badge.Resolved { background:#dff3e6; color:#1b6b3a; }
.cn-badge.Closed { background:#eceeed; color:#55615b; }
.cn-desc { max-width:340px; white-space:pre-wrap; word-break:break-word; }
.cn-sub { display:block; color:#66756e; font-size:12px; }
.cn-actions details { margin:0; }
.cn-actions summary { cursor:pointer; display:inline-block; list-style:none; }
.cn-actions summary::-webkit-details-marker { display:none; }
.cn-panel { margin-top:10px; min-width:260px; display:grid; gap:10px; }
.cn-panel form { display:grid; gap:6px; padding:10px; border:1px solid #e3e7e2; border-radius:8px; background:#fafbfa; }
.cn-panel label { font-size:12px; font-weight:600; color:#3f5148; display:grid; gap:4px; }
.cn-panel select, .cn-panel textarea { width:100%; font-size:13px; }
</style>

<div class="page-head" style="margin-bottom:16px;">
    <h1 style="margin:0;font-size:24px;">Concerns</h1>
    <p style="margin:4px 0 0;color:#66756e;font-size:14px;">Health and sanitation concerns sent by residents from the public “Report a Concern” page. Review them, place them in a purok and leave a note for the resident.</p>
</div>

<nav class="adm-nav" aria-label="Filter concerns by status">
    <a href="concerns.php" class="<?= $filter === '' ? 'active' : '' ?>">All</a>
    <?php foreach (CN_STATUSES as $s): ?>
        <a href="<?= cn_h(cn_url(['status' => $s])) ?>" class="<?= $filter === $s ? 'active' : '' ?>"><?= cn_h($s) ?></a>
    <?php endforeach; ?>
</nav>

<?php if ($flash): ?><div class="adm-flash" role="status"><?= cn_h($flash['msg']) ?></div><?php endif; ?>
<?php if ($error): ?><div class="adm-alert" role="alert"><?= cn_h($error) ?></div><?php endif; ?>

<?php if ($needsUpdate): ?>
    <div class="adm-alert" role="alert"><strong>The database needs the latest <code>database.sql</code>.</strong>
        This page uses functions added in the newest version. Re-run <code>psql -U postgres -f database.sql</code>, then <a href="concerns.php">reload</a>.</div>
<?php elseif ($dbDown): ?>
    <div class="adm-alert" role="alert"><strong>Concerns are temporarily unavailable.</strong>
        The database could not be reached. Your session is still active. <a href="<?= cn_h(cn_url(['status' => $filter, 'page' => $page])) ?>">Try again</a> in a few seconds.</div>
<?php else: ?>
<section class="panel card">
    <div class="adm-scroll"><table class="adm-table">
        <thead><tr><th>Reference</th><th>Received</th><th>Reporter</th><th>Category</th><th>Purok</th><th>Concern</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>
        <?php foreach ($rows as $c):
            $cid     = (int) $c['concern_id'];
            $status  = (string) $c['status'];
            $curPurok = (int) ($c['purok_id'] ?? 0);
        ?>
            <tr>
                <td><strong><?= cn_h($c['reference_no']) ?></strong></td>
                <td><?= cn_h(cn_ts($c['created_at'])) ?></td>
                <td><?= cn_h($c['reporter_name']) ?>
                    <span class="cn-sub">Born <?= cn_h(cn_ts($c['reporter_birth_date'] . ' 00:00:00+08', 'M j, Y')) ?></span>
                    <span class="cn-sub"><?= cn_h($c['contact_no'] ?: '—') ?></span></td>
                <td><?= cn_h($c['category']) ?></td>
                <td><?php if ($c['purok_name']): ?><?= cn_h($c['purok_name']) ?>
                    <?php else: ?><em>Not set</em><?php endif; ?>
                    <?php if (!empty($c['reporter_address'])): ?><span class="cn-sub"><?= cn_h($c['reporter_address']) ?></span><?php endif; ?></td>
                <td class="cn-desc"><?= cn_h($c['description']) ?>
                    <?php if (!empty($c['public_note'])): ?><span class="cn-sub"><strong>Note to resident:</strong> <?= cn_h($c['public_note']) ?></span><?php endif; ?></td>
                <td><span class="cn-badge <?= cn_h(str_replace(' ', '-', $status)) ?>"><?= cn_h($status) ?></span></td>
                <td class="cn-actions">
                    <details>
                        <summary class="adm-btn primary">Review</summary>
                        <div class="cn-panel">
                            <form method="post" action="<?= cn_h(cn_url(['status' => $filter, 'page' => $page])) ?>">
                                <input type="hidden" name="csrf_token" value="<?= cn_h($csrf) ?>">
                                <input type="hidden" name="action" value="update_status">
                                <input type="hidden" name="concern_id" value="<?= $cid ?>">
                                <input type="hidden" name="return_status" value="<?= cn_h($filter) ?>">
                                <input type="hidden" name="return_page" value="<?= $page ?>">
                                <label>Status
                                    <select class="form-select" name="new_status">
                                        <?php foreach (CN_STATUSES as $s): ?><option <?= $s === $status ? 'selected' : '' ?>><?= cn_h($s) ?></option><?php endforeach; ?>
                                    </select></label>
                                <label>Note for the resident (optional, max 300)
                                    <textarea name="public_note" rows="3" maxlength="300" placeholder="e.g. A health worker will visit on Friday."></textarea></label>
                                <button class="adm-btn primary" type="submit">Save status</button>
                            </form>
                            <form method="post" action="<?= cn_h(cn_url(['status' => $filter, 'page' => $page])) ?>">
                                <input type="hidden" name="csrf_token" value="<?= cn_h($csrf) ?>">
                                <input type="hidden" name="action" value="assign_purok">
                                <input type="hidden" name="concern_id" value="<?= $cid ?>">
                                <input type="hidden" name="return_status" value="<?= cn_h($filter) ?>">
                                <input type="hidden" name="return_page" value="<?= $page ?>">
                                <label>Place in purok
                                    <select class="form-select" name="purok_id" required>
                                        <option value="">Select purok</option>
                                        <?php foreach ($puroks as $p): ?><option value="<?= (int) $p['purok_id'] ?>" <?= $curPurok === (int) $p['purok_id'] ? 'selected' : '' ?>><?= cn_h($p['purok_name']) ?></option><?php endforeach; ?>
                                    </select></label>
                                <button class="adm-btn" type="submit">Save purok</button>
                            </form>
                        </div>
                    </details>
                </td>
            </tr>
        <?php endforeach; ?>
        <?php if (!$rows): ?><tr><td colspan="8">No concerns<?= $filter !== '' ? ' with the status “' . cn_h($filter) . '”' : ' yet' ?>.</td></tr><?php endif; ?>
        </tbody>
    </table></div>

    <div style="display:flex;gap:12px;align-items:center;margin-top:12px;">
        <?php if ($page > 1): ?><a class="adm-btn" href="<?= cn_h(cn_url(['status' => $filter, 'page' => $page - 1])) ?>">← Previous</a><?php endif; ?>
        <span class="adm-muted">Page <?= $page ?></span>
        <?php if ($hasNext): ?><a class="adm-btn" href="<?= cn_h(cn_url(['status' => $filter, 'page' => $page + 1])) ?>">Next →</a><?php endif; ?>
    </div>
</section>
<?php endif; ?>

<?php render_footer(); ?>