<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/layout.php';

require_login();

$sessionUser = current_user() ?? [];
$userId = filter_var(
    $sessionUser['user_id'] ?? ($sessionUser['id'] ?? ($_SESSION['user_id'] ?? null)),
    FILTER_VALIDATE_INT
);

if ($userId === false || $userId < 1) {
    header('Location: login.php?logout=1');
    exit;
}
$userId = (int) $userId;
$isAdmin = (($sessionUser['role'] ?? '') === 'admin');

$pdo = pg_db('auth');

$success = '';
$error = '';

// User management now lives in the Admin Console.
if (($_GET['tab'] ?? '') === 'users') {
    header('Location: ' . ($isAdmin ? 'admin.php?tab=staff' : 'settings.php?tab=details'));
    exit;
}
$activeTab = (($_GET['tab'] ?? '') === 'security') ? 'security' : 'details';

/* ==========================================
   HELPER FUNCTIONS
========================================== */

function agap_settings_escape($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function agap_settings_load_user(int $userId, array $sessionUser): array
{
    return [
        'id'    => $userId,
        'name'  => (string) ($sessionUser['name'] ?? 'Staff'),
        'email' => (string) ($sessionUser['email'] ?? ''),
        'role'  => (string) ($sessionUser['role'] ?? 'health_worker'),
    ];
}

/* ==========================================
   CSRF TOKEN
========================================== */

if (empty($_SESSION['settings_csrf'])) {
    $_SESSION['settings_csrf'] = bin2hex(random_bytes(32));
}

/* ==========================================
   FETCH USER DATA
========================================== */

$user = agap_settings_load_user($userId, $sessionUser);

/* ==========================================
   HANDLE FORM SUBMISSIONS
========================================== */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($token) ||
        !hash_equals($_SESSION['settings_csrf'], $token)
    ) {
        $error = 'Your session request has expired. Please refresh the page.';
    } else {
        $action = $_POST['action'] ?? '';

        /* ======================================
           1. UPDATE PROFILE (SETTINGS > DETAILS)
        ====================================== */
        if ($action === 'update_profile') {
            $activeTab = 'details';

            $name = trim((string) ($_POST['name'] ?? ''));
            $email = trim((string) ($_POST['email'] ?? ''));

            if ($name === '' || $email === '') {
                $error = 'Please complete all required fields.';
            } elseif (
                mb_strlen($name, 'UTF-8') > 120 ||
                strlen($email) > 160
            ) {
                $error = 'Name or email exceeds the allowed length.';
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $error = 'Please enter a valid email address.';
            } else {
                try {
                    // Runs as the staff member's own DB role; the procedure edits only p_actor's row.
                    pg_write((string) $sessionUser['role'], static function (PDO $db) use ($userId, $name, $email): void {
                        $st = $db->prepare('CALL sp_update_staff_profile(?::integer, ?::text, ?::text)');
                        $st->execute([(string) $userId, $name, $email]);
                        $st->closeCursor();
                    });

                    $_SESSION['user']['name']      = $name;
                    $_SESSION['user']['full_name'] = $name;
                    $_SESSION['user']['email']     = $email;
                    $success = 'Your profile was updated.';
                } catch (Throwable $e) {
                    error_log('settings.php profile update failed: ' . $e->getMessage());
                    $error = ($e instanceof PDOException && $e->getCode() === '23505')
                        ? 'That email address is already used by another account.'
                        : 'Unable to update your profile right now. Please try again.';
                }
            }
        }

        /* ======================================
           2. CHANGE PASSWORD (SETTINGS > SECURITY)
        ====================================== */
        elseif ($action === 'change_password') {
            $activeTab = 'security';

            $currentPassword = $_POST['current_password'] ?? '';
            $newPassword = $_POST['new_password'] ?? '';
            $confirmPassword = $_POST['confirm_password'] ?? '';

            if (
                !is_string($currentPassword) ||
                !is_string($newPassword) ||
                !is_string($confirmPassword)
            ) {
                $error = 'Invalid password input.';
            } elseif (
                $currentPassword === '' ||
                $newPassword === '' ||
                $confirmPassword === ''
            ) {
                $error = 'Please complete all password fields.';
            } elseif (strlen($newPassword) < 8 || strlen($newPassword) > 72 || strpos($newPassword, chr(0)) !== false) {
                $error = 'Your new password must be at least 8 characters.';
            } elseif ($newPassword !== $confirmPassword) {
                $error = 'The new password confirmation does not match.';
            } else {
                try {
                    $verified = false;

                    $loginKey = (string) ($sessionUser['username'] ?? $user['email'] ?? '');
                    $hash     = '';

                    if ($loginKey !== '') {
                        $checkStmt = $pdo->prepare(
                            'SELECT user_id, password_hash, is_active FROM agapbayan.fn_auth_get_user(CAST(? AS TEXT))'
                        );
                        $checkStmt->execute([$loginKey]);
                        $passwordData = $checkStmt->fetch(PDO::FETCH_ASSOC);

                        $accountId = (int) ($passwordData['user_id'] ?? 0);

                        if ($passwordData && $accountId === $userId && !empty($passwordData['is_active']) && !empty($passwordData['password_hash'])) {
                            if (!password_verify($currentPassword, $passwordData['password_hash'])) {
                                $error = 'Your current password is incorrect.';
                            } elseif (password_verify($newPassword, $passwordData['password_hash'])) {
                                $error = 'Your new password must be different from your current password.';
                            } else {
                                $verified = true;
                                $hash     = (string) $passwordData['password_hash'];
                            }
                        }
                    }

                    if (!$error && $verified) {
                        $newHash = password_hash($newPassword, PASSWORD_DEFAULT);
                        pg_write((string) $sessionUser['role'], static function (PDO $db) use ($userId, $hash, $newHash): void {
                            $st = $db->prepare('CALL sp_change_staff_password(?::integer, ?::text, ?::text)');
                            $st->execute([(string) $userId, $hash, $newHash]);
                            $st->closeCursor();
                        });
                        session_regenerate_id(true);
                        $success = 'Your password was changed.';
                    } elseif (!$error) {
                        $error = 'Unable to verify your current password.';
                    }
                } catch (Throwable $e) {
                    error_log($e->getMessage());
                    $error = 'Unable to verify your password right now. Please try again.';
                }
            }
        } else {
            $error = 'Invalid settings action.';
        }
    }

    $_SESSION['settings_csrf'] = bin2hex(random_bytes(32));
}

/* ==========================================
   REFRESH USER DATA
========================================== */

$sessionUser = current_user() ?? [];
$user = agap_settings_load_user($userId, $sessionUser);

$roleName = ucwords(str_replace('_', ' ', (string) ($user['role'] ?? 'staff')));

/* ==========================================
   HEADER
========================================== */

render_header('My Profile');
?>

<div class="settings-page">

    <!-- STATUS MESSAGES -->
    <?php if ($success): ?>
        <div class="settings-alert settings-alert-success">
            <i class="fa-solid fa-circle-check"></i>
            <span><?= agap_settings_escape($success) ?></span>
        </div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="settings-alert settings-alert-error">
            <i class="fa-solid fa-circle-exclamation"></i>
            <span><?= agap_settings_escape($error) ?></span>
        </div>
    <?php endif; ?>


        <!-- ==========================================
             VIEW 2: SETTINGS (settings.php?tab=details)
        ========================================== -->
        <nav class="settings-tabs" aria-label="Settings sections">
            <a href="settings.php?tab=details" class="settings-tab <?= $activeTab === 'details' ? 'active' : '' ?>" id="detailsTab"<?= $activeTab === 'details' ? ' aria-current="page"' : '' ?>>
                <i class="fa-regular fa-id-card"></i>
                <span>Details</span>
            </a>

            <a href="settings.php?tab=security" class="settings-tab <?= $activeTab === 'security' ? 'active' : '' ?>" id="securityTab"<?= $activeTab === 'security' ? ' aria-current="page"' : '' ?>>
                <i class="fa-solid fa-shield-halved"></i>
                <span>Security</span>
            </a>
        </nav>

        <?php if ($activeTab === 'details'): ?>
        <section class="settings-panel" id="details">
            <div class="settings-panel-heading">
                <div>
                    <h2>Profile Details</h2>
                    <p>You can change your profile details here seamlessly.</p>
                </div>
            </div>

            <form
                method="POST"
                action="settings.php?tab=details"
                id="profileForm"
                class="settings-main-form"
            >
                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= agap_settings_escape($_SESSION['settings_csrf']) ?>"
                >
                <input type="hidden" name="action" value="update_profile">

                <div class="settings-field-row" id="personal">
                    <div class="settings-field-description">
                        <label for="settingsName">Full Name</label>
                        <p>This is the name displayed on your AGAPBAYAN account.</p>
                    </div>

                    <div class="settings-field-control">
                        <input
                            type="text"
                            class="settings-input"
                            id="settingsName"
                            name="name"
                            value="<?= agap_settings_escape($user['name'] ?? '') ?>"
                            maxlength="120"
                            autocomplete="name"
                            required
                        >
                    </div>
                </div>

                <div class="settings-field-row">
                    <div class="settings-field-description">
                        <label for="settingsEmail">Email Address</label>
                        <p>Your registered email address for your account.</p>
                    </div>

                    <div class="settings-field-control">
                        <input
                            type="email"
                            class="settings-input"
                            id="settingsEmail"
                            name="email"
                            value="<?= agap_settings_escape($user['email'] ?? '') ?>"
                            maxlength="160"
                            autocomplete="email"
                            required
                        >
                    </div>
                </div>

                <div class="settings-field-row">
                    <div class="settings-field-description">
                        <label>Account Role</label>
                        <p>Your assigned role in the AGAPBAYAN system.</p>
                    </div>

                    <div class="settings-field-control">
                        <div class="settings-readonly-field">
                            <i class="fa-solid fa-user-shield"></i>
                            <?= agap_settings_escape($roleName) ?>
                            <span class="settings-role-tag">Assigned role</span>
                        </div>
                    </div>
                </div>

                <div class="settings-form-footer">
                    <span class="settings-save-note">
                        <i class="fa-solid fa-lock"></i>
                        Your account information is kept private.
                    </span>

                    <button type="submit" class="settings-save-button">
                        <i class="fa-solid fa-floppy-disk"></i>
                        Save Changes
                    </button>
                </div>
            </form>
        </section>
        <?php else: ?>
        <!-- SECURITY PANEL -->
        <section class="settings-panel" id="security">
            <div class="settings-panel-heading">
                <div>
                    <h2>Password &amp; Security</h2>
                    <p>Update your account password securely.</p>
                </div>
            </div>

            <form method="POST" action="settings.php?tab=security" id="passwordForm" class="settings-main-form">
                <input type="hidden" name="csrf_token" value="<?= agap_settings_escape($_SESSION['settings_csrf']) ?>">
                <input type="hidden" name="action" value="change_password">

                <div class="settings-field-row">
                    <div class="settings-field-description">
                        <label for="currentPassword">Current Password</label>
                        <p>Enter the password you use to sign in now.</p>
                    </div>
                    <div class="settings-field-control">
                        <input type="password" class="settings-input" id="currentPassword" name="current_password" autocomplete="current-password" required>
                    </div>
                </div>

                <div class="settings-field-row">
                    <div class="settings-field-description">
                        <label for="newPassword">New Password</label>
                        <p>Use at least 8 characters.</p>
                    </div>
                    <div class="settings-field-control">
                        <input type="password" class="settings-input" id="newPassword" name="new_password" minlength="8" maxlength="72" autocomplete="new-password" required>
                    </div>
                </div>

                <div class="settings-field-row">
                    <div class="settings-field-description">
                        <label for="confirmPassword">Confirm New Password</label>
                        <p>Type the new password again to confirm.</p>
                    </div>
                    <div class="settings-field-control">
                        <input type="password" class="settings-input" id="confirmPassword" name="confirm_password" minlength="8" maxlength="72" autocomplete="new-password" required>
                    </div>
                </div>

                <div class="settings-form-footer">
                    <span class="settings-save-note">
                        <i class="fa-solid fa-lock"></i>
                        Your password is stored securely and never shown.
                    </span>

                    <button type="submit" class="settings-save-button">
                        <i class="fa-solid fa-lock"></i>
                        Update Password
                    </button>
                </div>
            </form>
        </section>
        <?php endif; ?>

</div>

<script>
document.addEventListener('DOMContentLoaded', function () {
    const pw = document.getElementById('passwordForm');
    if (!pw) return;
    const next = document.getElementById('newPassword');
    const confirm = document.getElementById('confirmPassword');
    pw.addEventListener('submit', function (event) {
        confirm.setCustomValidity('');
        if (next.value !== confirm.value) {
            confirm.setCustomValidity('The new password confirmation does not match.');
            confirm.reportValidity();
            event.preventDefault();
        }
    });
    confirm.addEventListener('input', function () { confirm.setCustomValidity(''); });
});
</script>

<?php render_footer(); ?>