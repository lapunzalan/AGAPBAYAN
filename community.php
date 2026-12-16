<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

require_login();
$role    = staff_role();            // 'admin' | 'health_worker'  -> agap_admin | agap_health_worker
$isAdmin = $role === 'admin';

$tab = $_GET['tab'] ?? 'services';
if (!in_array($tab, ['residents', 'services', 'announcements'], true)) {
    $tab = 'services';
}

const COMM_TZ        = 'Asia/Manila';
const COMM_PAGE_SIZE = 25;
const COMM_CIVIL     = ['Single', 'Married', 'Widowed', 'Separated'];
const COMM_ANN_CATS  = ['General', 'Health Alert', 'Event', 'Schedule', 'Emergency'];
const COMM_SVC_ICONS = [
    'Consultation' => 'fa-stethoscope', 'Immunization' => 'fa-syringe', 'Maternal Care' => 'fa-person-pregnant',
    'Child Care' => 'fa-baby', 'Dental' => 'fa-tooth', 'Nutrition' => 'fa-apple-whole',
    'Screening' => 'fa-kit-medical', 'Referral' => 'fa-file-medical', 'Other' => 'fa-heart-pulse',
];

$csrf = $_SESSION['community_csrf'] ??= bin2hex(random_bytes(32));
$error = '';
$dbDown = false;

/* =========================================================
   HELPERS
========================================================= */
function commEscape($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function comm_bool($v): bool
{
    return $v === true || $v === 1 || $v === '1' || $v === 't' || $v === 'true';
}

/** Formats a PostgreSQL timestamptz in the barangay's timezone. */
function comm_fmt_ts($v, string $fmt = 'M j, Y g:i A'): string
{
    if ($v === null || $v === '') {
        return '—';
    }
    try {
        return (new DateTimeImmutable((string) $v))->setTimezone(new DateTimeZone(COMM_TZ))->format($fmt);
    } catch (Throwable) {
        return '—';
    }
}

/** Value for <input type="datetime-local"> in Manila time. */
function comm_local_input($v): string
{
    return $v ? comm_fmt_ts($v, 'Y-m-d\TH:i') : '';
}

/** Parses a datetime-local value (Manila time) into an ISO-8601 string with offset, or null when blank. */
function comm_parse_local_dt(string $label, $raw): ?string
{
    $raw = trim((string) $raw);
    if ($raw === '') {
        return null;
    }
    $dt = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $raw, new DateTimeZone(COMM_TZ));
    $err = DateTimeImmutable::getLastErrors();
    if ($dt === false || ($err && ($err['warning_count'] || $err['error_count']))) {
        throw new InvalidArgumentException("$label is not a valid date and time.");
    }
    return $dt->format('c');
}

/** The acting staff member's user_id, passed to every stored procedure as p_actor. */
function comm_actor_id(): int
{
    $id = filter_var($_SESSION['user_id'] ?? ($_SESSION['user']['user_id'] ?? null), FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) {
        header('Location: login.php?logout=1');
        exit;
    }
    return $id;
}

/* ---------- PostgreSQL error handling ---------- */
function comm_pg_state(PDOException $e): string
{
    $s = $e->errorInfo[0] ?? $e->getCode();
    return (string) $s;
}

/** The message authored by RAISE EXCEPTION, without CONTEXT/DETAIL noise. */
function comm_pg_server_message(PDOException $e): string
{
    $m = (string) ($e->errorInfo[2] ?? $e->getMessage());
    if (preg_match('/ERROR:\s+(.+?)(?:\R(?:DETAIL|CONTEXT|HINT|LINE)\b|$)/s', $m, $mm)) {
        return trim($mm[1]);
    }
    return trim($m);
}

/** Turns a database failure into a safe, human message (details go to the error log). */
function comm_write_error(PDOException $e, string $what): string
{
    $state = comm_pg_state($e);
    error_log("community.php [$what] SQLSTATE $state: " . $e->getMessage());

    if ($state === '28000') {                       // actor missing/inactive (fn_require_role)
        header('Location: login.php?logout=1');
        exit;
    }
    if (pg_is_transient($e)) {
        return 'The database is temporarily unavailable (it may be switching servers). '
             . 'Your change could not be confirmed, so please check the list below before submitting again.';
    }
    return match ($state) {
        '42501'                  => 'Your account is not allowed to perform this action.',
        '23505'                  => 'That record already exists (duplicate code or name).',
        '23514'                  => 'The data failed database validation. Check dates, the contact number format and required fields.',
        '23503', 'P0001', 'P0002' => comm_pg_server_message($e),
        '57014'                  => 'The request took too long and was cancelled. Please try again.',
        default                  => "Unable to $what. Please try again or contact an administrator.",
    };
}

function comm_exec(PDO $pdo, string $sql, array $params = []): PDOStatement
{
    $st = $pdo->prepare($sql);
    foreach (array_values($params) as $i => $v) {
        $st->bindValue($i + 1, $v, $v === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
    }
    $st->execute();
    return $st;
}

/** Read through the logged-in role's connection; staff_run() reconnects once on failover. */
function comm_fetch(string $sql, array $params = []): array
{
    return staff_run(fn (PDO $pdo) => comm_exec($pdo, $sql, $params)->fetchAll(PDO::FETCH_ASSOC));
}

/**
 * Runs $fn(PDO) inside ONE transaction on the role's connection (all-or-nothing).
 * A write is retried once only for errors that guarantee nothing was committed
 * (cannot connect, standby still read-only, server not ready).
 */
function comm_write(callable $fn): mixed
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
                in_array(comm_pg_state($e), ['25006', '57P03', '08001'], true)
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

/* ---------- Audit trail (trigger-written; readable by admins only) ---------- */
function comm_audit(string $table, ?string $recordId = null, int $limit = 10): array
{
    return comm_fetch('SELECT * FROM fn_audit_trail(?::text, ?::text, ?::integer)', [$table, $recordId, (string) $limit]);
}

function comm_audit_summary(array $a): string
{
    $old = json_decode((string) ($a['old_data'] ?? ''), true) ?: [];
    $new = json_decode((string) ($a['new_data'] ?? ''), true) ?: [];
    $show = ['is_published', 'publish_at', 'expires_at', 'category', 'is_active'];
    $fmt = static function (string $k, $v): string {
        if ($v === null) return '—';
        if (is_bool($v)) return $v ? 'yes' : 'no';
        return str_ends_with($k, '_at') ? comm_fmt_ts($v) : (string) $v;
    };

    if ($a['action'] === 'DELETE') {
        return 'Record removed';
    }
    $parts = [];
    if ($a['action'] === 'INSERT') {
        foreach (['is_published', 'publish_at'] as $k) {
            if (array_key_exists($k, $new) && $new[$k] !== null && $new[$k] !== false) {
                $parts[] = $k . ': ' . $fmt($k, $new[$k]);
            }
        }
        return 'Created' . ($parts ? ' (' . implode(', ', $parts) . ')' : '');
    }
    foreach ($new as $k => $v) {
        if ($k === 'updated_at' || ($old[$k] ?? null) === $v) continue;
        $parts[] = in_array($k, $show, true) ? "$k: " . $fmt($k, $old[$k] ?? null) . ' → ' . $fmt($k, $v) : "$k changed";
    }
    return $parts ? implode('; ', array_slice($parts, 0, 5)) : 'No visible change';
}

function comm_render_audit(array $rows, string $title): void
{
    if (!$rows) return;
    ?>
    <section class="panel cm-audit card">
        <h3><i class="fa-solid fa-clipboard-list"></i> <?= commEscape($title) ?></h3>
        <p class="cm-muted">Recorded automatically by database triggers. Entries cannot be edited or deleted.</p>
        <div class="cm-scroll"><table class="cm-table table">
            <thead><tr><th>When</th><th>Action</th><th>ID</th><th>By</th><th>Details</th></tr></thead>
            <tbody>
            <?php foreach ($rows as $a): ?>
                <tr>
                    <td><?= commEscape(comm_fmt_ts($a['changed_at'])) ?></td>
                    <td><?= commEscape($a['action']) ?></td>
                    <td>#<?= commEscape($a['record_id']) ?></td>
                    <td><?= $a['changed_by'] !== null ? 'User #' . (int) $a['changed_by'] : 'System' ?></td>
                    <td><?= commEscape(comm_audit_summary($a)) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
    </section>
    <?php
}

function comm_tabs(string $current): void
{
    $tabs = ['residents' => ['Residents', 'fa-users'], 'services' => ['Health Services', 'fa-heart-pulse'], 'announcements' => ['Announcements', 'fa-bullhorn']];
    echo '<nav class="cm-tabs" aria-label="Community sections">';
    foreach ($tabs as $key => [$label, $icon]) {
        printf('<a href="community.php?tab=%s" class="%s"><i class="fa-solid %s"></i> %s</a>',
            $key, $key === $current ? 'active' : '', $icon, commEscape($label));
    }
    echo '</nav>';
}

function comm_down_notice(string $tab): void
{
    ?>
    <div class="alert alert-danger" role="alert">
        <strong>The database is temporarily unavailable.</strong>
        It may be switching to a standby server. No changes were made.
        <a href="community.php?tab=<?= commEscape($tab) ?>">Try again</a> in a few seconds.
    </div>
    <?php
}

/* ---------- Validation ---------- */
function comm_validate_resident(array $in): array
{
    $s = static fn (string $k): string => trim((string) ($in[$k] ?? ''));

    $purok = filter_var($in['purok_id'] ?? '', FILTER_VALIDATE_INT);
    if ($purok === false || $purok < 1) {
        throw new InvalidArgumentException('Select a purok.');
    }
    $first = $s('first_name'); $middle = $s('middle_name'); $last = $s('last_name');
    if ($first === '' || $last === '') {
        throw new InvalidArgumentException('First name and last name are required.');
    }
    if (mb_strlen($first) > 80 || mb_strlen($middle) > 80 || mb_strlen($last) > 80) {
        throw new InvalidArgumentException('Names must be 80 characters or fewer.');
    }
    $sex = strtoupper($s('sex'));
    if (!in_array($sex, ['M', 'F'], true)) {
        throw new InvalidArgumentException('Select a valid sex.');
    }
    $civil = $s('civil_status') ?: 'Single';
    if (!in_array($civil, COMM_CIVIL, true)) {
        throw new InvalidArgumentException('Select a valid civil status.');
    }
    $birthRaw = $s('birth_date');
    $birth = DateTimeImmutable::createFromFormat('!Y-m-d', $birthRaw, new DateTimeZone(COMM_TZ));
    if ($birth === false || $birth->format('Y-m-d') !== $birthRaw) {
        throw new InvalidArgumentException('Enter a valid birth date.');
    }
    $today = new DateTimeImmutable('today', new DateTimeZone(COMM_TZ));
    if ($birth < new DateTimeImmutable('1900-01-01') || $birth > $today) {
        throw new InvalidArgumentException('Birth date must be between 1900-01-01 and today.');
    }
    $contact = $s('contact_no');
    if ($contact !== '' && !preg_match('/^[0-9+() -]{7,20}$/', $contact)) {
        throw new InvalidArgumentException('Contact number must be 7–20 characters: digits, +, (, ), - or spaces.');
    }
    $address = $s('address_line');
    if (mb_strlen($address) > 200) {
        throw new InvalidArgumentException('Address must be 200 characters or fewer.');
    }

    return [
        'purok' => (string) $purok, 'first' => $first, 'middle' => $middle === '' ? null : $middle, 'last' => $last,
        'sex' => $sex, 'birth' => $birthRaw, 'civil' => $civil, 'contact' => $contact === '' ? null : $contact,
        'address' => $address === '' ? null : $address, 'pwd' => !empty($in['is_pwd']) ? 'true' : 'false',
    ];
}

function comm_validate_announcement(array $in): array
{
    $title = trim((string) ($in['title'] ?? ''));
    $body  = trim((string) ($in['body'] ?? ''));
    if ($title === '' || $body === '') {
        throw new InvalidArgumentException('Please enter both a title and the announcement details.');
    }
    if (mb_strlen($title) > 200) {
        throw new InvalidArgumentException('Title must be 200 characters or fewer.');
    }
    if (mb_strlen($body) > 10000) {
        throw new InvalidArgumentException('Details must be 10,000 characters or fewer.');
    }
    $category = (string) ($in['category'] ?? 'General');
    if (!in_array($category, COMM_ANN_CATS, true)) {
        throw new InvalidArgumentException('Select a valid category.');
    }
    $publishAt = comm_parse_local_dt('Publish time', $in['publish_at'] ?? '');
    $expiresAt = comm_parse_local_dt('Expiry time', $in['expires_at'] ?? '');
    if ($expiresAt !== null) {
        $floor = $publishAt !== null ? new DateTimeImmutable($publishAt) : new DateTimeImmutable('now');
        if (new DateTimeImmutable($expiresAt) <= $floor) {
            throw new InvalidArgumentException('Expiry time must be after the publish time.');
        }
    }
    return [
        'title' => $title, 'body' => $body, 'category' => $category,
        'published' => (($in['is_published'] ?? '0') === '1') ? 'true' : 'false',
        'publish_at' => $publishAt, 'expires_at' => $expiresAt,
    ];
}

/* ---------- POST handlers (each returns a flash message array) ---------- */
function comm_post_residents(bool $isAdmin): array
{
    $action = (string) ($_POST['action'] ?? '');
    if (!in_array($action, ['create', 'update', 'deactivate'], true)) {
        throw new InvalidArgumentException('Invalid action.');
    }
    $actor = comm_actor_id();
    $rid = (int) ($_POST['resident_id'] ?? 0);
    if ($action !== 'create' && $rid < 1) {
        throw new InvalidArgumentException('Resident not found.');
    }

    if ($action === 'deactivate') {
        if (!$isAdmin) {
            throw new InvalidArgumentException('Only administrators can deactivate residents.');
        }
        comm_write(function (PDO $pdo) use ($actor, $rid): void {
            comm_exec($pdo, 'CALL sp_deactivate_resident(?::integer, ?::bigint)', [(string) $actor, (string) $rid]);
        });
        return ['msg' => "Resident RES-$rid deactivated. They no longer appear in the registry; their health reports are kept.", 'table' => 'residents', 'ref' => $rid];
    }

    $in = comm_validate_resident($_POST);
    if ($action === 'update') {
        comm_write(function (PDO $pdo) use ($in, $actor, $rid): void {
            comm_exec($pdo,
                'CALL sp_update_resident(?::integer, ?::bigint, ?::integer, ?::text, ?::text, ?::text, ?::text, ?::date, ?::text, ?::text, ?::text, ?::boolean)',
                [(string) $actor, (string) $rid, $in['purok'], $in['first'], $in['middle'], $in['last'], $in['sex'], $in['birth'],
                 $in['civil'], $in['contact'], $in['address'], $in['pwd']]);
        });
        return ['msg' => "Resident #$rid updated.", 'table' => 'residents', 'ref' => $rid];
    }

    $id = comm_write(function (PDO $pdo) use ($in, $actor): int {
        $st = comm_exec($pdo,
            'CALL sp_create_resident(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::text, ?::date, ?::text, ?::text, ?::text, ?::boolean, NULL::bigint)',
            [(string) $actor, $in['purok'], $in['first'], $in['middle'], $in['last'], $in['sex'], $in['birth'],
             $in['civil'], $in['contact'], $in['address'], $in['pwd']]);
        return (int) $st->fetchColumn();
    });
    if ($id < 1) {
        throw new RuntimeException('Resident id was not returned.');
    }
    return ['msg' => "Resident registered (ID #$id).", 'table' => 'residents', 'ref' => $id];
}

function comm_post_services(): array
{
    $action = (string) ($_POST['action'] ?? '');
    $actor  = comm_actor_id();
    $id     = filter_var($_POST['id'] ?? '', FILTER_VALIDATE_INT);

    if ($action === 'delete') {
        if ($id === false || $id < 1) throw new InvalidArgumentException('Invalid service.');
        comm_write(fn (PDO $pdo) => comm_exec($pdo, 'CALL sp_delete_service(?::integer, ?::integer)', [(string) $actor, (string) $id]));
        return ['msg' => 'Service removed. (Services that already have health reports are deactivated instead of deleted.)'];
    }

    if (!in_array($action, ['add', 'edit'], true)) {
        throw new InvalidArgumentException('Invalid action.');
    }
    $name = trim((string) ($_POST['service_name'] ?? ''));
    $category = (string) ($_POST['category'] ?? '');
    $desc = trim((string) ($_POST['description'] ?? ''));
    if ($name === '' || mb_strlen($name) > 120) {
        throw new InvalidArgumentException('Enter a service name (up to 120 characters).');
    }
    if (!isset(COMM_SVC_ICONS[$category])) {
        throw new InvalidArgumentException('Select a valid category.');
    }
    if ($desc === '') {
        throw new InvalidArgumentException('Enter a description.');
    }

    if ($action === 'add') {
        $code = strtoupper(trim((string) ($_POST['service_code'] ?? '')));
        if (!preg_match('/^[A-Z0-9_-]{2,20}$/', $code)) {
            throw new InvalidArgumentException('Service code must be 2–20 characters: letters, numbers, - or _.');
        }
        comm_write(fn (PDO $pdo) => comm_exec($pdo,
            'CALL sp_create_service(?::integer, ?::text, ?::text, ?::text, ?::text, NULL::integer)',
            [(string) $actor, $code, $name, $category, $desc]));
        return ['msg' => 'Health service added.'];
    }

    if ($id === false || $id < 1) throw new InvalidArgumentException('Invalid service.');
    $active = !empty($_POST['is_active']) ? 'true' : 'false';
    comm_write(fn (PDO $pdo) => comm_exec($pdo,
        'CALL sp_update_service(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::boolean)',
        [(string) $actor, (string) $id, $name, $category, $desc, $active]));
    return ['msg' => 'Health service updated.'];
}

function comm_post_announcements(bool $isAdmin): array
{
    $action = (string) ($_POST['action'] ?? 'create');
    $actor  = comm_actor_id();
    $id     = filter_var($_POST['id'] ?? '', FILTER_VALIDATE_INT);

    if ($action === 'delete') {
        if (!$isAdmin) { http_response_code(403); exit('Access denied.'); }
        if ($id === false || $id < 1) throw new InvalidArgumentException('Invalid announcement.');
        comm_write(fn (PDO $pdo) => comm_exec($pdo, 'CALL sp_delete_announcement(?::integer, ?::integer)', [(string) $actor, (string) $id]));
        return ['msg' => 'Announcement removed.', 'table' => 'announcements', 'ref' => $id];
    }

    $in = comm_validate_announcement($_POST);
    // Publishing without a publish time lets trg_announcements_biu stamp publish_at = now().
    $auto = $in['published'] === 'true' && $in['publish_at'] === null;

    if ($action === 'create') {
        $newId = comm_write(function (PDO $pdo) use ($in, $actor): int {
            $st = comm_exec($pdo,
                'CALL sp_create_announcement(?::integer, ?::text, ?::text, ?::text, ?::boolean, ?::timestamptz, ?::timestamptz, NULL::integer)',
                [(string) $actor, $in['title'], $in['body'], $in['category'], $in['published'], $in['publish_at'], $in['expires_at']]);
            return (int) $st->fetchColumn();
        });
        $msg = $in['published'] === 'true'
            ? ($in['publish_at'] !== null && new DateTimeImmutable($in['publish_at']) > new DateTimeImmutable('now') ? 'Announcement scheduled.' : 'Announcement published.')
            : 'Announcement saved as a draft. It is not visible to the public.';
        return ['msg' => $msg, 'table' => 'announcements', 'ref' => $newId, 'auto' => $auto];
    }

    if ($action === 'edit') {
        if ($id === false || $id < 1) throw new InvalidArgumentException('Invalid announcement.');
        comm_write(fn (PDO $pdo) => comm_exec($pdo,
            'CALL sp_update_announcement(?::integer, ?::integer, ?::text, ?::text, ?::text, ?::boolean, ?::timestamptz, ?::timestamptz)',
            [(string) $actor, (string) $id, $in['title'], $in['body'], $in['category'], $in['published'], $in['publish_at'], $in['expires_at']]));
        return ['msg' => 'Announcement updated.', 'table' => 'announcements', 'ref' => $id, 'auto' => $auto];
    }

    throw new InvalidArgumentException('Invalid action.');
}

/* =========================================================
   POST DISPATCH (Post/Redirect/Get)
========================================================= */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($tab === 'services' && !$isAdmin) {
        http_response_code(403);
        exit('Access denied. Only administrators can manage health services.');
    }
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($csrf, $token)) {
        $error = 'Invalid request. Please refresh the page.';
    } else {
        try {
            $_SESSION['community_flash'] = match ($tab) {
                'residents'     => comm_post_residents($isAdmin),
                'services'      => comm_post_services(),
                'announcements' => comm_post_announcements($isAdmin),
            };
            header('Location: community.php?tab=' . $tab);
            exit;
        } catch (InvalidArgumentException $e) {
            $error = $e->getMessage();
        } catch (PDOException $e) {
            $error = comm_write_error($e, 'save your changes');
        } catch (Throwable $e) {
            error_log('community.php write failure: ' . $e->getMessage());
            $error = 'The database is currently unreachable. Your change was not saved. Please try again shortly.';
        }
    }
}

$flash = $_SESSION['community_flash'] ?? null;
unset($_SESSION['community_flash']);
$posted = ($_SERVER['REQUEST_METHOD'] === 'POST' && $error !== '') ? $_POST : [];   // repopulate forms after a validation error

/** Flash banner, plus the trigger/audit effect of the change. */
function comm_render_flash(?array $flash, bool $isAdmin, ?array $effectRow = null): void
{
    if (!$flash) return;
    echo '<div class="notice-banner" role="status">' . commEscape($flash['msg']);
    if (!empty($flash['auto']) && $effectRow && !empty($effectRow['publish_at'])) {
        echo '<br><i class="fa-solid fa-bolt"></i> Publish time was set automatically by the database: '
           . commEscape(comm_fmt_ts($effectRow['publish_at']));
    }
    if (!empty($flash['table'])) {
        echo '<br><i class="fa-solid fa-clipboard-check"></i> '
           . ($isAdmin ? 'This change was recorded in the audit log (see below).' : 'This change was recorded in the audit log.');
    }
    echo '</div>';
}

/* =========================================================
   TAB: RESIDENTS
========================================================= */
if ($tab === 'residents') {
    $q = mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 100);
    $purokFilter = filter_var($_GET['purok'] ?? '', FILTER_VALIDATE_INT);
    $purokFilter = ($purokFilter !== false && $purokFilter > 0) ? $purokFilter : null;
    $page = min(1000, max(1, (int) ($_GET['page'] ?? 1)));

    $puroks = $residents = $audit = [];
    $hasNext = false;
    try {
        $puroks = comm_fetch('SELECT * FROM fn_purok_summary()');   // default window: last 30 days
        $residents = comm_fetch('SELECT * FROM fn_search_residents(?::text, ?::integer, ?::integer, ?::integer)', [
            $q === '' ? null : $q,
            $purokFilter === null ? null : (string) $purokFilter,
            (string) (COMM_PAGE_SIZE + 1),
            (string) (($page - 1) * COMM_PAGE_SIZE),
        ]);
        $hasNext = count($residents) > COMM_PAGE_SIZE;
        $residents = array_slice($residents, 0, COMM_PAGE_SIZE);
    } catch (Throwable $e) {
        error_log('community.php residents read failed: ' . $e->getMessage());
        $dbDown = true;
    }
    if ($isAdmin && !$dbDown) {
        try { $audit = comm_audit('residents', null, 10); } catch (Throwable $e) { error_log('audit read failed: ' . $e->getMessage()); }
    }

    // Edit mode: ?edit=ID fills the form with the saved record (or keeps what was typed after an error).
    $editId = ($posted['action'] ?? '') === 'update' ? (int) ($posted['resident_id'] ?? 0) : (int) ($_GET['edit'] ?? 0);
    if ($editId > 0 && !$posted && !$dbDown) {
        try {
            $posted = comm_fetch('SELECT * FROM fn_get_resident(?::bigint)', [(string) $editId])[0] ?? [];
            if (!$posted) { $editId = 0; $error = 'That resident was not found.'; }
        } catch (Throwable $e) {
            error_log('resident load failed: ' . $e->getMessage());
            $editId = 0;
            $error = 'The resident could not be opened for editing.';
        }
    }
    if (($posted['action'] ?? '') === 'deactivate') $posted = [];

    $pageUrl = static fn (int $p): string => 'community.php?' . http_build_query(array_filter(
        ['tab' => 'residents', 'q' => $q, 'purok' => $purokFilter, 'page' => $p > 1 ? $p : null], static fn ($v) => $v !== null && $v !== ''));

    render_header('Residents');
    comm_css();
    ?>
<div class="svc-page">
    <section class="welcome-row svc-heading">
        <div>
            <div class="eyebrow">COMMUNITY RECORDS</div>
            <h1>Residents</h1>
            <p>Search the resident registry and review purok activity.</p>
        </div>
        <?php if (!$dbDown): ?><button type="button" class="btn btn-primary" id="resAdd"><i class="fa-solid fa-plus"></i> Add resident</button><?php endif; ?>
    </section>
    <?php comm_tabs('residents'); ?>

    <?php comm_render_flash($flash, $isAdmin); ?>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= commEscape($error) ?></div><?php endif; ?>
    <?php if ($dbDown): comm_down_notice('residents'); else: ?>

    <section class="panel card">
        <h3>Purok summary <span class="cm-muted">(last 30 days)</span></h3>
        <div class="cm-scroll"><table class="cm-table table">
            <thead><tr><th>Purok</th><th>Residents</th><th>Reports</th><th>Completed</th><th>Open</th><th>Referred</th><th>Cancelled</th></tr></thead>
            <tbody>
            <?php foreach ($puroks as $p): ?>
                <tr>
                    <td><a href="<?= commEscape('community.php?tab=residents&purok=' . (int) $p['purok_id']) ?>"><?= commEscape($p['purok_name']) ?></a></td>
                    <td><?= number_format((int) $p['residents']) ?></td><td><?= number_format((int) $p['total_reports']) ?></td>
                    <td><?= number_format((int) $p['completed']) ?></td><td><?= number_format((int) $p['open_reports']) ?></td>
                    <td><?= number_format((int) $p['referred']) ?></td><td><?= number_format((int) $p['cancelled']) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$puroks): ?><tr><td colspan="7">No active puroks.</td></tr><?php endif; ?>
            </tbody>
        </table></div>
    </section>

    <section class="panel card">
        <form method="get" action="community.php" class="cm-filter">
            <input type="hidden" name="tab" value="residents">
            <input type="search" name="q" value="<?= commEscape($q) ?>" placeholder="Search by first or last name" maxlength="100" aria-label="Search residents">
            <select class="form-select" name="purok" aria-label="Filter by purok">
                <option value="">All puroks</option>
                <?php foreach ($puroks as $p): ?>
                    <option value="<?= (int) $p['purok_id'] ?>" <?= $purokFilter === (int) $p['purok_id'] ? 'selected' : '' ?>><?= commEscape($p['purok_name']) ?></option>
                <?php endforeach; ?>
            </select>
            <button class="btn btn-secondary" type="submit"><i class="fa-solid fa-magnifying-glass"></i> Search</button>
        </form>

        <div class="cm-scroll"><table class="cm-table table">
            <thead><tr><th>ID</th><th>Name</th><th>Sex</th><th>Age</th><th>Birth date</th><th>Civil status</th><th>Contact</th><th>Purok</th><th>Priority Group</th><th>Actions</th></tr></thead>
            <tbody>
            <?php foreach ($residents as $r): ?>
                <tr>
                    <td>RES-<?= (int) $r['resident_id'] ?></td>
                    <td><?= commEscape($r['full_name']) ?></td><td><?= commEscape($r['sex']) ?></td><td><?= (int) $r['age'] ?></td>
                    <td><?= commEscape(comm_fmt_ts($r['birth_date'] . ' 00:00:00+08', 'M j, Y')) ?></td>
                    <td><?= commEscape($r['civil_status']) ?></td><td><?= commEscape($r['contact_no'] ?: '—') ?></td>
                    <td><?= commEscape($r['purok_name']) ?></td>
                    <td>
                        <?php if (comm_bool($r['is_pwd'])): ?><span class="cm-badge scheduled">PWD</span><?php endif; ?>
                        <?php if (comm_bool($r['is_senior'])): ?><span class="cm-badge draft">Senior</span><?php endif; ?>
                        <?php if (!comm_bool($r['is_pwd']) && !comm_bool($r['is_senior'])): ?>–<?php endif; ?>
                    </td>
                    <td style="white-space:nowrap;">
                        <a class="btn btn-primary btn-small" href="<?= commEscape($pageUrl($page) . '&edit=' . (int) $r['resident_id']) ?>">Edit</a>
                        <?php if ($isAdmin): ?>
                            <form method="post" action="community.php?tab=residents" style="display:inline;" onsubmit="return confirm('Deactivate resident RES-<?= (int) $r['resident_id'] ?>? They will no longer appear in the registry, but their health reports are kept.');">
                                <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
                                <input type="hidden" name="action" value="deactivate">
                                <input type="hidden" name="resident_id" value="<?= (int) $r['resident_id'] ?>">
                                <button type="submit" class="btn btn-danger btn-small" title="Hide this resident from the registry (admin only)">Deactivate</button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$residents): ?><tr><td colspan="10">No residents match your search.</td></tr><?php endif; ?>
            </tbody>
        </table></div>
        <div class="cm-pager">
            <?php if ($page > 1): ?><a class="btn btn-secondary btn-small" href="<?= commEscape($pageUrl($page - 1)) ?>">← Previous</a><?php endif; ?>
            <span class="cm-muted">Page <?= $page ?></span>
            <?php if ($hasNext): ?><a class="btn btn-secondary btn-small" href="<?= commEscape($pageUrl($page + 1)) ?>">Next →</a><?php endif; ?>
        </div>
    </section>

    <?php if ($isAdmin) comm_render_audit($audit, 'Recent resident changes'); ?>

    <dialog id="resModal" class="svc-modal" aria-labelledby="resModalTitle">
        <div class="svc-modal-head">
            <div><h2 id="resModalTitle"><?= $editId ? 'Edit resident RES-' . $editId : 'Add resident' ?></h2><p>Saved through the registry procedure and audited automatically.</p></div>
            <button type="button" class="svc-close" aria-label="Close" data-res-close><i class="fa-solid fa-xmark"></i></button>
        </div>
        <form method="post" action="community.php?tab=residents" id="resForm">
            <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
            <input type="hidden" name="action" value="<?= $editId ? 'update' : 'create' ?>">
            <input type="hidden" name="resident_id" value="<?= $editId ?>">
            <div class="svc-modal-body"><div class="svc-fields">
                <label>First name<input name="first_name" required maxlength="80" value="<?= commEscape($posted['first_name'] ?? '') ?>"></label>
                <label>Middle name<input name="middle_name" maxlength="80" value="<?= commEscape($posted['middle_name'] ?? '') ?>"></label>
                <label>Last name<input name="last_name" required maxlength="80" value="<?= commEscape($posted['last_name'] ?? '') ?>"></label>
                <label>Sex<select class="form-select" name="sex" required>
                    <option value="">Select sex</option>
                    <?php foreach (['M' => 'Male', 'F' => 'Female'] as $k => $v): ?><option value="<?= $k ?>" <?= ($posted['sex'] ?? '') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?>
                </select></label>
                <label>Birth date<input type="date" name="birth_date" required min="1900-01-01" max="<?= date('Y-m-d') ?>" value="<?= commEscape($posted['birth_date'] ?? '') ?>"></label>
                <label>Civil status<select class="form-select" name="civil_status">
                    <?php foreach (COMM_CIVIL as $c): ?><option <?= ($posted['civil_status'] ?? 'Single') === $c ? 'selected' : '' ?>><?= $c ?></option><?php endforeach; ?>
                </select></label>
                <label>Purok<select class="form-select" name="purok_id" required>
                    <option value="">Select purok</option>
                    <?php foreach ($puroks as $p): ?><option value="<?= (int) $p['purok_id'] ?>" <?= (string) ($posted['purok_id'] ?? '') === (string) $p['purok_id'] ? 'selected' : '' ?>><?= commEscape($p['purok_name']) ?></option><?php endforeach; ?>
                </select></label>
                <label>Contact number<input name="contact_no" maxlength="20" inputmode="tel" value="<?= commEscape($posted['contact_no'] ?? '') ?>"></label>
                <label class="svc-wide">Address<input name="address_line" maxlength="200" value="<?= commEscape($posted['address_line'] ?? '') ?>"></label>
                <label class="svc-wide cm-check"><input type="checkbox" name="is_pwd" value="1" <?= !empty($posted['is_pwd']) ? 'checked' : '' ?>> Person with disability (PWD)</label>
            </div></div>
            <div class="svc-modal-footer">
                <button type="button" class="btn btn-secondary" data-res-close>Cancel</button>
                <button type="submit" class="btn btn-primary"><?= $editId ? 'Save changes' : 'Register resident' ?></button>
            </div>
        </form>
    </dialog>
    <script>
    (() => {
        const modal = document.getElementById('resModal');
        document.getElementById('resAdd')?.addEventListener('click', () => modal.showModal());
        modal.querySelectorAll('[data-res-close]').forEach(b => b.addEventListener('click', () => modal.close()));
        <?php if ($editId || ($error && $posted)): ?>modal.showModal();<?php endif; ?>
        <?php if ($editId): ?>modal.addEventListener('close', () => { location.href = <?= json_encode($pageUrl($page)) ?>; });<?php endif; ?>
    })();
    </script>
    <?php endif; ?>
</div>
<?php

/* =========================================================
   TAB: HEALTH SERVICES
========================================================= */
} elseif ($tab === 'services') {
    $rows = [];
    try {
        // Admins also see inactive services (agap_admin); health workers see active ones only.
        $rows = comm_fetch('SELECT * FROM fn_list_services(?::boolean)', [$isAdmin ? 'false' : 'true']);
    } catch (Throwable $e) {
        error_log('community.php services read failed: ' . $e->getMessage());
        $dbDown = true;
    }

    render_header('Health Services');
    comm_css();
    ?>
<div class="svc-page">
    <section class="welcome-row svc-heading">
        <div>
            <div class="eyebrow">PUBLIC HEALTH PROGRAMS</div>
            <h1>Health Services</h1>
            <p><?= $isAdmin ? 'Manage the public health service directory.' : 'Services offered by the barangay health station.' ?></p>
        </div>
        <?php if ($isAdmin && !$dbDown): ?><button type="button" class="btn btn-primary" id="svcAdd"><i class="fa-solid fa-plus"></i> Add Service</button><?php endif; ?>
    </section>
    <?php comm_tabs('services'); ?>

    <?php comm_render_flash($flash, $isAdmin); ?>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= commEscape($error) ?></div><?php endif; ?>
    <?php if ($dbDown): comm_down_notice('services'); else: ?>

    <div class="svc-grid">
        <?php foreach ($rows as $r): $active = comm_bool($r['is_active']); ?>
            <article class="panel svc-card card">
                <div class="svc-top">
                    <span class="svc-icon"><i class="fa-solid <?= commEscape(COMM_SVC_ICONS[$r['category']] ?? 'fa-heart-pulse') ?>"></i></span>
                    <span class="svc-pill <?= $active ? '' : 'scheduled' ?>"><?= $active ? commEscape($r['category']) : 'Inactive' ?></span>
                </div>
                <h3><?= commEscape($r['service_name']) ?></h3>
                <p class="svc-description"><?= commEscape($r['description']) ?></p>
                <p class="svc-schedule"><i class="fa-solid fa-hashtag"></i> <?= commEscape($r['service_code']) ?><?= $active ? '' : ' · ' . commEscape($r['category']) ?></p>

                <?php if ($isAdmin): ?>
                    <div class="svc-actions">
                        <button type="button" class="svc-edit" data-service="<?= commEscape(json_encode(array_intersect_key($r, array_flip(['service_id', 'service_code', 'service_name', 'category', 'description', 'is_active'])), JSON_INVALID_UTF8_SUBSTITUTE)) ?>">
                            <i class="fa-solid fa-pen"></i> Edit
                        </button>
                        <form method="post" action="community.php?tab=services" onsubmit="return confirm('Delete this service? Services with health reports are deactivated instead.');">
                            <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= (int) $r['service_id'] ?>">
                            <button type="submit" class="svc-delete"><i class="fa-solid fa-trash"></i> Delete</button>
                        </form>
                    </div>
                <?php endif; ?>
            </article>
        <?php endforeach; ?>
        <?php if (!$rows): ?><div class="panel svc-card card">No health services yet.</div><?php endif; ?>
    </div>

    <?php if ($isAdmin): ?>
        <dialog id="svcModal" class="svc-modal" aria-labelledby="svcModalTitle">
            <div class="svc-modal-head">
                <div><h2 id="svcModalTitle">Add Health Service</h2><p>Manage information displayed on the guest portal.</p></div>
                <button type="button" class="svc-close" aria-label="Close" data-svc-close><i class="fa-solid fa-xmark"></i></button>
            </div>
            <form method="post" action="community.php?tab=services" id="svcModalForm">
                <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
                <input type="hidden" name="action" value="add">
                <input type="hidden" name="id" value="">
                <div class="svc-modal-body"><div class="svc-fields">
                    <label>Service code<input name="service_code" required maxlength="20" pattern="[A-Za-z0-9_\-]{2,20}" placeholder="e.g. DENTAL-01"></label>
                    <label>Category<select class="form-select" name="category"><?php foreach (array_keys(COMM_SVC_ICONS) as $c): ?><option><?= commEscape($c) ?></option><?php endforeach; ?></select></label>
                    <label class="svc-wide">Service name<input name="service_name" required maxlength="120" placeholder="e.g. Dental Consultation"></label>
                    <label class="svc-wide">Description<textarea class="form-control" name="description" rows="4" required placeholder="Describe the health service"></textarea></label>
                    <label class="svc-wide cm-check" id="svcActiveWrap"><input type="checkbox" name="is_active" value="1" checked> Active (shown on the guest portal)</label>
                </div></div>
                <div class="svc-modal-footer">
                    <button type="button" class="btn btn-secondary" data-svc-close>Cancel</button>
                    <button type="submit" class="btn btn-primary" id="svcSave">Add Service</button>
                </div>
            </form>
        </dialog>
        <script>
        (() => {
            const modal = document.getElementById('svcModal');
            const form = document.getElementById('svcModalForm');
            const f = form.elements;
            function openService(rec = null) {
                form.reset();
                f.namedItem('action').value = rec ? 'edit' : 'add';
                f.namedItem('id').value = rec?.service_id ?? '';
                f.namedItem('service_code').readOnly = !!rec;
                document.getElementById('svcActiveWrap').style.display = rec ? '' : 'none';
                if (rec) {
                    for (const k of ['service_code', 'service_name', 'category', 'description']) f.namedItem(k).value = rec[k] ?? '';
                    f.namedItem('is_active').checked = rec.is_active === true || rec.is_active === 't';
                }
                document.getElementById('svcModalTitle').textContent = rec ? 'Edit Health Service' : 'Add Health Service';
                document.getElementById('svcSave').textContent = rec ? 'Save Changes' : 'Add Service';
                modal.showModal();
            }
            document.getElementById('svcAdd')?.addEventListener('click', () => openService());
            document.querySelectorAll('.svc-edit').forEach(b => b.addEventListener('click', () => openService(JSON.parse(b.dataset.service))));
            modal.querySelectorAll('[data-svc-close]').forEach(b => b.addEventListener('click', () => modal.close()));
        })();
        </script>
    <?php endif; ?>
    <?php endif; ?>
</div>
<?php

/* =========================================================
   TAB: ANNOUNCEMENTS
========================================================= */
} else {
    $rows = $audit = $guestLive = [];
    $guestOk = false;
    try {
        $rows = $isAdmin
            ? comm_fetch('SELECT * FROM fn_list_announcements_admin(?::integer, ?::integer)', ['50', '0'])   // everything, incl. drafts
            : comm_fetch('SELECT * FROM fn_public_announcements(?::integer)', ['50']);                        // health workers: live posts
    } catch (Throwable $e) {
        error_log('community.php announcements read failed: ' . $e->getMessage());
        $dbDown = true;
    }
    if (!$dbDown) {
        // What the public actually sees right now, read through the least-privileged agap_guest role.
        try {
            $guestLive = pg_run('guest', fn (PDO $pdo) => comm_exec($pdo, 'SELECT * FROM fn_public_announcements(?::integer)', ['100'])->fetchAll(PDO::FETCH_ASSOC));
            $guestOk = true;
        } catch (Throwable $e) {
            error_log('community.php guest preview failed: ' . $e->getMessage());
        }
        if ($isAdmin) {
            try { $audit = comm_audit('announcements', null, 10); } catch (Throwable $e) { error_log('audit read failed: ' . $e->getMessage()); }
        }
    }

    $effectRow = null;
    if ($flash && !empty($flash['ref']) && ($flash['table'] ?? '') === 'announcements') {
        foreach ($rows as $r) {
            if ((int) $r['announcement_id'] === (int) $flash['ref']) { $effectRow = $r; break; }
        }
    }

    $annState = static function (array $r): array {
        $now = new DateTimeImmutable('now');
        if (isset($r['is_published']) && !comm_bool($r['is_published'])) return ['Draft', 'draft'];
        if (!empty($r['expires_at']) && new DateTimeImmutable((string) $r['expires_at']) <= $now) return ['Expired', 'expired'];
        if (!empty($r['publish_at']) && new DateTimeImmutable((string) $r['publish_at']) > $now) return ['Scheduled', 'scheduled'];
        return ['Live', 'live'];
    };

    render_header('Announcements');
    comm_css();
    ?>
<section class="welcome-row">
    <div>
        <div class="eyebrow">COMMUNITY COMMUNICATION</div>
        <h1>Announcements</h1>
        <p>Publish verified health center schedules, programs, and advisories.</p>
    </div>
    <?php if (!$dbDown): ?>
        <button class="btn btn-primary" type="button" id="annNew"><i class="fa-solid fa-plus"></i> New announcement</button>
    <?php endif; ?>
</section>
<?php comm_tabs('announcements'); ?>

<?php comm_render_flash($flash, $isAdmin, $effectRow); ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= commEscape($error) ?></div><?php endif; ?>
<?php if ($dbDown): comm_down_notice('announcements'); else: ?>

<?php if (!$isAdmin): ?>
    <p class="cm-muted"><i class="fa-solid fa-circle-info"></i> You see live announcements. Drafts and scheduled posts are visible to administrators only.</p>
<?php endif; ?>

<dialog id="annModal" class="svc-modal" aria-labelledby="annFormTitle">
    <div class="svc-modal-head">
        <div><h2 id="annFormTitle">Create announcement</h2><p>Posts appear on the guest portal once published.</p></div>
        <button type="button" class="svc-close" aria-label="Close" data-ann-close><i class="fa-solid fa-xmark"></i></button>
    </div>
    <form method="post" action="community.php?tab=announcements" id="annForm">
        <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
        <input type="hidden" name="action" value="<?= commEscape($posted['action'] ?? 'create') ?>">
        <input type="hidden" name="id" value="<?= commEscape($posted['id'] ?? '') ?>">
        <div class="svc-modal-body"><div class="svc-fields">
            <label class="svc-wide">Title<input type="text" name="title" required maxlength="200" value="<?= commEscape($posted['title'] ?? '') ?>"></label>
            <label>Category
                <select class="form-select" name="category"><?php foreach (COMM_ANN_CATS as $c): ?><option <?= ($posted['category'] ?? 'General') === $c ? 'selected' : '' ?>><?= $c ?></option><?php endforeach; ?></select>
            </label>
            <label>Status
                <select class="form-select" name="is_published">
                    <option value="1" <?= ($posted['is_published'] ?? '1') === '1' ? 'selected' : '' ?>>Published</option>
                    <option value="0" <?= ($posted['is_published'] ?? '1') === '0' ? 'selected' : '' ?>>Draft (not public)</option>
                </select>
            </label>
            <label>Publish at <span class="cm-muted">(optional)</span>
                <input type="datetime-local" name="publish_at" value="<?= commEscape($posted['publish_at'] ?? '') ?>">
            </label>
            <label>Expires at <span class="cm-muted">(optional)</span>
                <input type="datetime-local" name="expires_at" value="<?= commEscape($posted['expires_at'] ?? '') ?>">
            </label>
            <div class="cm-hint svc-wide" id="annHint">Leave “Publish at” blank to publish now: the database stamps the time automatically. Set a future time to schedule.</div>
            <label class="svc-wide">Announcement details
                <textarea class="form-control" name="body" rows="5" required maxlength="10000"><?= commEscape($posted['body'] ?? '') ?></textarea>
            </label>
        </div></div>
        <div class="svc-modal-footer">
            <button type="button" class="btn btn-secondary" data-ann-close>Cancel</button>
            <button type="submit" class="btn btn-primary" id="annSave">Save announcement</button>
        </div>
    </form>
</dialog>

<section class="panel cm-live card">
    <strong><i class="fa-solid fa-globe"></i> Guest portal:</strong>
    <?php if ($guestOk): ?>
        <?= count($guestLive) ?> announcement<?= count($guestLive) === 1 ? '' : 's' ?> visible to the public right now.
        <?php if ($guestLive): ?>
            <details><summary>Show</summary><ul>
                <?php foreach ($guestLive as $g): ?><li><?= commEscape($g['title']) ?> <span class="cm-muted">· <?= commEscape($g['category']) ?></span></li><?php endforeach; ?>
            </ul></details>
        <?php endif; ?>
    <?php else: ?>
        <span class="cm-muted">Preview unavailable right now.</span>
    <?php endif; ?>
</section>

<div class="announcement-grid">
    <?php foreach ($rows as $r): [$label, $cls] = $annState($r); ?>
        <article class="panel announcement-card card">
            <span class="announcement-icon"><i class="fa-solid fa-bullhorn"></i></span>
            <small><?= commEscape($r['category']) ?> · <?= commEscape(comm_fmt_ts($r['publish_at'])) ?><?= !empty($r['expires_at']) ? ' → ' . commEscape(comm_fmt_ts($r['expires_at'])) : '' ?></small>
            <h3><?= commEscape($r['title']) ?></h3>
            <p><?= nl2br(commEscape($r['body'])) ?></p>
            <?php if ($isAdmin && !empty($r['created_by_name'])): ?>
                <small class="cm-muted">By <?= commEscape($r['created_by_name']) ?> · updated <?= commEscape(comm_fmt_ts($r['updated_at'])) ?></small>
            <?php endif; ?>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:12px;">
                <span class="cm-badge <?= $cls ?>"><?= commEscape($label) ?></span>
                <span style="display:flex;gap:8px;">
                    <button type="button" class="btn btn-secondary btn-small ann-edit" data-ann="<?= commEscape(json_encode([
                        'id' => (int) $r['announcement_id'], 'title' => $r['title'], 'body' => $r['body'], 'category' => $r['category'],
                        'is_published' => isset($r['is_published']) ? comm_bool($r['is_published']) : true,
                        'publish_at' => comm_local_input($r['publish_at'] ?? null), 'expires_at' => comm_local_input($r['expires_at'] ?? null),
                    ], JSON_INVALID_UTF8_SUBSTITUTE)) ?>">Edit</button>
                    <?php if ($isAdmin): ?>
                        <form method="post" action="community.php?tab=announcements" onsubmit="return confirm('Delete this announcement?');">
                            <input type="hidden" name="csrf_token" value="<?= commEscape($csrf) ?>">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= (int) $r['announcement_id'] ?>">
                            <button type="submit" class="btn btn-secondary btn-small">Delete</button>
                        </form>
                    <?php endif; ?>
                </span>
            </div>
        </article>
    <?php endforeach; ?>
    <?php if (!$rows): ?><div class="panel empty-state card">No announcements yet.</div><?php endif; ?>
</div>

<?php if ($isAdmin) comm_render_audit($audit, 'Recent announcement changes'); ?>

<script>
(() => {
    const modal = document.getElementById('annModal');
    const form = document.getElementById('annForm');
    const f = form.elements;
    const hint = document.getElementById('annHint');
    const defaultHint = hint.textContent;
    function open(rec = null) {
        form.reset();
        f.namedItem('action').value = rec ? 'edit' : 'create';
        f.namedItem('id').value = rec ? rec.id : '';
        if (rec) {
            for (const k of ['title', 'body', 'category', 'publish_at', 'expires_at']) f.namedItem(k).value = rec[k] ?? '';
            f.namedItem('is_published').value = rec.is_published ? '1' : '0';
        }
        hint.textContent = rec ? 'Blank times keep their current value. If you publish without a publish time, the database sets it automatically.' : defaultHint;
        document.getElementById('annFormTitle').textContent = rec ? 'Edit announcement' : 'Create announcement';
        modal.showModal();
    }
    document.getElementById('annNew')?.addEventListener('click', () => open());
    modal.querySelectorAll('[data-ann-close]').forEach(b => b.addEventListener('click', () => modal.close()));
    document.querySelectorAll('.ann-edit').forEach(b => b.addEventListener('click', () => open(JSON.parse(b.dataset.ann))));
    <?php if ($error && $posted): ?>
    document.getElementById('annFormTitle').textContent = <?= json_encode(($posted['action'] ?? 'create') === 'edit' ? 'Edit announcement' : 'Create announcement') ?>;
    modal.showModal();
    <?php endif; ?>
})();
</script>
<?php endif; ?>
<?php
}

render_footer();

/* =========================================================
   SHARED STYLES (emitted inside each tab's page)
========================================================= */
function comm_css(): void
{
    static $done = false;
    if ($done) return;
    $done = true;
    ?>
<style>
.svc-page { container-type:inline-size; }
.svc-page .svc-heading { display:flex; align-items:center; justify-content:space-between; gap:18px; flex-wrap:wrap; }
.svc-page .svc-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:18px; align-items:stretch; }
.svc-page .svc-grid .svc-card { display:flex; flex-direction:column; gap:14px; padding:24px; margin:0; border-radius:14px; min-width:0; }
.svc-page .svc-top { display:flex; justify-content:space-between; align-items:center; gap:10px; }
.svc-page .svc-icon { display:grid; place-items:center; width:50px; height:50px; padding:0; border-radius:13px; background:#e8efe9; color:#245844; font-size:21px; }
.svc-page .svc-card h3 { font-size:17px; margin:0; }
.svc-page .svc-card p { margin:0; overflow-wrap:anywhere; line-height:1.65; }
.svc-page .svc-description { flex:1; }
.svc-page .svc-card .svc-schedule { margin-top:auto; padding-top:12px; border-top:1px solid #e3e7e2; color:#586b60; font-size:12px; }
.svc-page .svc-card .svc-actions { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; margin:0; padding-top:12px; border-top:1px solid #e3e7e2; }
.svc-page .svc-actions form { margin:0; width:100%; }
.svc-page .svc-actions button { display:flex; align-items:center; justify-content:center; gap:8px; width:100%; min-height:42px; border:1px solid #d5e1d8; border-radius:8px; background:#fff; color:#245844; font-weight:700; cursor:pointer; }
.svc-page .svc-actions .svc-delete { color:#a64e43; border-color:#e5c9c4; }
.svc-page .svc-actions button:hover { background:#edf3ed; }
.svc-page .svc-actions .svc-delete:hover { background:#fff2ef; }
.svc-page .svc-pill { border-radius:30px; padding:6px 11px; background:#e8efe9; color:#245844; font-size:11px; font-weight:700; }
.svc-page .svc-pill.scheduled { background:#f5ead7; color:#76551f; }
.svc-modal { position:fixed; inset:0; margin:auto; width:min(600px,calc(100% - 28px)); max-height:calc(100dvh - 32px); padding:0; overflow:auto; border:1px solid #dce5dd; border-radius:18px; background:#fffefb; color:#26342f; box-shadow:0 24px 80px #142d2250; }
.svc-modal::backdrop { background:rgba(16,35,27,.58); backdrop-filter:blur(4px); }
.svc-modal-head { display:flex; align-items:center; gap:14px; padding:24px; background:#183c30; color:#fff; border-bottom:3px solid #dfba83; }
.svc-modal-head h2 { margin:0; font:800 21px/1.3 Manrope,sans-serif; }
.svc-modal-head p { margin:5px 0 0; color:#d1ded4; font-size:12px; }
.svc-modal-head .svc-close { margin-left:auto; flex:none; width:36px; height:36px; border:1px solid #ffffff55; border-radius:9px; color:#fff; background:#ffffff12; cursor:pointer; }
.svc-modal-body { padding:24px; }
.svc-modal .svc-fields { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; margin:0; }
.svc-modal .svc-fields label { display:grid; gap:7px; min-width:0; font-weight:700; font-size:13px; }
.svc-modal .svc-fields input,.svc-modal .svc-fields select,.svc-modal .svc-fields textarea { width:100%; min-width:0; min-height:44px; padding:11px; border:1px solid #d5dfd6; border-radius:8px; background:#fff; color:#26342f; font:inherit; }
.svc-modal .svc-fields label.cm-check { display:flex; align-items:center; gap:10px; }
.svc-modal .svc-fields label.cm-check input { width:auto; min-height:0; }
.svc-modal textarea { resize:vertical; }
.svc-modal .svc-wide { grid-column:1/-1; }
.svc-modal-footer { display:flex; justify-content:flex-end; gap:10px; padding:16px 24px; border-top:1px solid #e3e7e2; background:#f7f8f4; }
.svc-modal-footer .btn { min-height:42px; padding:10px 18px; }
.cm-tabs { display:flex; gap:8px; flex-wrap:wrap; margin:0 0 20px; }
.cm-tabs a { display:inline-flex; align-items:center; gap:8px; padding:9px 16px; border:1px solid #d5e1d8; border-radius:30px; color:#245844; font-weight:700; font-size:13px; text-decoration:none; background:#fff; }
.cm-tabs a.active { background:#183c30; color:#fff; border-color:#183c30; }
.cm-scroll { overflow-x:auto; }
.cm-table { width:100%; border-collapse:collapse; font-size:13px; }
.cm-table th,.cm-table td { padding:10px 12px; text-align:left; border-bottom:1px solid #e3e7e2; vertical-align:top; }
.cm-table th { color:#586b60; font-size:11px; text-transform:uppercase; letter-spacing:.04em; }
.cm-muted { color:#586b60; font-size:12px; font-weight:400; }
.cm-filter { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }
.cm-filter input[type=search] { flex:1 1 220px; min-height:42px; padding:10px; border:1px solid #d5dfd6; border-radius:8px; font:inherit; }
.cm-filter select { min-height:42px; padding:10px; border:1px solid #d5dfd6; border-radius:8px; font:inherit; }
.cm-pager { display:flex; gap:12px; align-items:center; justify-content:flex-end; margin-top:14px; }
.cm-badge { display:inline-block; border-radius:30px; padding:4px 10px; font-size:11px; font-weight:700; background:#e8efe9; color:#245844; }
.cm-badge.draft { background:#e9ecef; color:#495057; }
.cm-badge.scheduled { background:#f5ead7; color:#76551f; }
.cm-badge.expired { background:#f4dfdb; color:#8a3b30; }
.cm-hint { grid-column:1/-1; font-size:12px; color:#586b60; }
.cm-live { margin:0 0 18px; }
.cm-live ul { margin:8px 0 0; padding-left:18px; }
.cm-audit { margin-top:24px; }
@container (min-width:1000px) { .svc-page .svc-grid { grid-template-columns:repeat(3,minmax(0,1fr)); } }
@container (max-width:570px) { .svc-page .svc-grid { grid-template-columns:1fr; } }
@media(max-width:540px) { .svc-modal .svc-fields { grid-template-columns:1fr; } .svc-modal-body,.svc-modal-head { padding:18px; } }
</style>
    <?php
}