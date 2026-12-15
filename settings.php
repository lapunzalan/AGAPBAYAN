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
$postedStaff = [];

$activeTab = (string) ($_GET['tab'] ?? 'details');
if (!in_array($activeTab, ['details', 'users'], true) || ($activeTab === 'users' && !$isAdmin)) {
    $activeTab = 'details';
}

/* ==========================================
   HELPER FUNCTIONS
========================================== */

function agap_settings_escape($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function agap_settings_delete_photo(?string $path): void
{
    if (
        !$path ||
        strpos($path, 'uploads/profile/') !== 0 ||
        strpos($path, '..') !== false
    ) {
        return;
    }

    $file = __DIR__ . DIRECTORY_SEPARATOR .
        str_replace('/', DIRECTORY_SEPARATOR, $path);

    if (is_file($file)) {
        @unlink($file);
    }
}

function agap_settings_load_user(int $userId, array $sessionUser): array
{
    return [
        'id'              => $userId,
        'name'            => (string) ($sessionUser['name'] ?? 'Staff'),
        'email'           => (string) ($sessionUser['email'] ?? ''),
        'role'            => (string) ($sessionUser['role'] ?? 'health_worker'),
        'profile_picture' => $sessionUser['profile_picture'] ?? null,
    ];
}

function agap_settings_make_username(string $fullName, string $email): string
{
    $base = $email !== '' && str_contains($email, '@')
        ? strstr($email, '@', true)
        : $fullName;
    $clean = strtolower((string) preg_replace('/[^A-Za-z0-9._-]/', '', str_replace(' ', '.', (string) $base)));
    $clean = trim($clean, '._-');
    if (strlen($clean) < 3) {
        $clean = 'staff_' . substr(bin2hex(random_bytes(3)), 0, 6);
    }
    return substr($clean, 0, 50);
}

/* ==========================================
   INITIALIZE SYSTEM ACCOUNTS LIST (SESSION CACHE)
========================================== */

if (!isset($_SESSION['managed_users']) || !is_array($_SESSION['managed_users'])) {
    $_SESSION['managed_users'] = [
        [
            'name'    => (string) ($sessionUser['name'] ?? 'Barangay Administrator'),
            'email'   => (string) ($sessionUser['email'] ?? 'admin@agapbayan.local'),
            'role'    => (string) ($sessionUser['role'] ?? 'admin'),
            'created' => 'Dec 09, 2026',
        ],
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
           1. CREATE USER (USER MANAGEMENT)
        ====================================== */
        if ($action === 'create_user') {
            $activeTab = 'users';

            if (!$isAdmin) {
                $error = 'Access denied. Admin only.';
            } else {
                $fullName = trim((string) ($_POST['full_name'] ?? ''));
                $email    = trim((string) ($_POST['email'] ?? ''));
                $password = (string) ($_POST['password'] ?? '');
                $role     = trim((string) ($_POST['role'] ?? ''));

                $postedStaff = [
                    'full_name' => $fullName,
                    'email'     => $email,
                    'role'      => $role,
                ];

                if ($fullName === '' || mb_strlen($fullName, 'UTF-8') > 120) {
                    $error = 'Please enter a valid full name (up to 120 characters).';
                } elseif ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 120) {
                    $error = 'Please enter a valid email address.';
                } elseif (strlen($password) < 8 || strlen($password) > 72) {
                    $error = 'Password must be at least 8 characters.';
                } elseif (!in_array($role, ['admin', 'health_worker'], true)) {
                    $error = 'Please select a valid user role.';
                } else {
                    try {
                        $username = agap_settings_make_username($fullName, $email);
                        $hash = password_hash($password, PASSWORD_BCRYPT);

                        $newId = pg_run('admin', static function (PDO $adminPdo) use ($userId, $username, $hash, $fullName, $email, $role): int {
                            $adminPdo->beginTransaction();
                            try {
                                $st = $adminPdo->prepare(
                                    'CALL agapbayan.sp_create_user(?::integer, ?::text, ?::text, ?::text, ?::text, ?::text, NULL::integer)'
                                );
                                $st->execute([$userId, $username, $hash, $fullName, $email, $role]);
                                $id = (int) $st->fetchColumn();
                                $adminPdo->commit();
                                return $id;
                            } catch (Throwable $e) {
                                if ($adminPdo->inTransaction()) {
                                    $adminPdo->rollBack();
                                }
                                throw $e;
                            }
                        });

                        $_SESSION['managed_users'][] = [
                            'name'    => $fullName,
                            'email'   => $email,
                            'role'    => $role,
                            'created' => date('M d, Y'),
                        ];
                        $postedStaff = [];
                        $success = 'User account created successfully' . ($newId > 0 ? " (User #$newId)." : '.');
                    } catch (PDOException $e) {
                        $state = (string) ($e->errorInfo[0] ?? $e->getCode());
                        error_log("settings.php create_user SQLSTATE $state: " . $e->getMessage());
                        $error = match ($state) {
                            '23505' => 'An account with that username or email already exists.',
                            '42501' => 'The database refused this action for your account.',
                            default => 'Unable to create user account. Please try again.',
                        };
                    } catch (Throwable $e) {
                        error_log('settings.php create_user error: ' . $e->getMessage());
                        $error = 'Unable to create user account right now.';
                    }
                }
            }
        }

        /* ======================================
           2. UPDATE PROFILE (SETTINGS > DETAILS)
        ====================================== */
        elseif ($action === 'update_profile') {
            $activeTab = 'details';

            $name = trim((string) ($_POST['name'] ?? ''));
            $email = trim((string) ($_POST['email'] ?? ''));

            $newPhotoPath = null;

            if ($name === '' || $email === '') {
                $error = 'Please complete all required fields.';
            } elseif (
                mb_strlen($name, 'UTF-8') > 120 ||
                strlen($email) > 160
            ) {
                $error = 'Name or email exceeds the allowed length.';
            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $error = 'Please enter a valid email address.';
            }

            if (
                !$error &&
                isset($_FILES['profile_picture']) &&
                $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE
            ) {
                $file = $_FILES['profile_picture'];

                if ($file['error'] !== UPLOAD_ERR_OK) {
                    $error = 'Image upload failed. Please try again.';
                } elseif ($file['size'] > 2 * 1024 * 1024) {
                    $error = 'Profile picture must not exceed 2 MB.';
                } elseif (!is_uploaded_file($file['tmp_name'])) {
                    $error = 'Invalid uploaded file.';
                } else {
                    $allowedTypes = [
                        'image/jpeg' => 'jpg',
                        'image/png'  => 'png',
                        'image/webp' => 'webp',
                    ];

                    $finfo = new finfo(FILEINFO_MIME_TYPE);
                    $mimeType = $finfo->file($file['tmp_name']);
                    $imageInfo = @getimagesize($file['tmp_name']);

                    if (
                        !isset($allowedTypes[$mimeType]) ||
                        !$imageInfo ||
                        ($imageInfo['mime'] ?? '') !== $mimeType
                    ) {
                        $error = 'Only JPG, PNG, and WEBP images are allowed.';
                    } else {
                        $uploadDir = __DIR__
                            . DIRECTORY_SEPARATOR . 'uploads'
                            . DIRECTORY_SEPARATOR . 'profile';

                        if (!is_dir($uploadDir)) {
                            if (
                                !mkdir($uploadDir, 0755, true) &&
                                !is_dir($uploadDir)
                            ) {
                                $error = 'Unable to create the profile folder.';
                            }
                        }

                        if (!$error && !is_writable($uploadDir)) {
                            $error = 'The profile folder is not writable. Check folder permissions.';
                        }

                        if (!$error) {
                            $extension = $allowedTypes[$mimeType];
                            $fileName = bin2hex(random_bytes(16)) . '.' . $extension;
                            $destination = $uploadDir . DIRECTORY_SEPARATOR . $fileName;

                            if (move_uploaded_file($file['tmp_name'], $destination)) {
                                $newPhotoPath = 'uploads/profile/' . $fileName;
                            } else {
                                $error = 'Unable to save the profile picture.';
                            }
                        }
                    }
                }
            }

            if (!$error) {
                if ($newPhotoPath) {
                    agap_settings_delete_photo($newPhotoPath);
                }
                $error = 'Profile updates are not yet enabled in the current database schema (missing sp_update_staff_profile).';
            }
        }

        /* ======================================
           3. CHANGE PASSWORD (SETTINGS > SECURITY)
        ====================================== */
        elseif ($action === 'change_password') {
            $activeTab = 'details';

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

                    if (!empty($user['email'])) {
                        $checkStmt = $pdo->prepare("
                            SELECT id, password_hash FROM public.get_login_account(CAST(? AS VARCHAR))
                        ");
                        $checkStmt->execute([$user['email']]);
                        $passwordData = $checkStmt->fetch(PDO::FETCH_ASSOC);

                        $accountId = (int) ($passwordData['id'] ?? ($passwordData['user_id'] ?? 0));

                        if ($passwordData && $accountId === $userId && !empty($passwordData['password_hash'])) {
                            if (!password_verify($currentPassword, $passwordData['password_hash'])) {
                                $error = 'Your current password is incorrect.';
                            } elseif (password_verify($newPassword, $passwordData['password_hash'])) {
                                $error = 'Your new password must be different from your current password.';
                            } else {
                                $verified = true;
                            }
                        }
                    }

                    if (!$error && $verified) {
                        $error = 'Password updates are not yet enabled in the current database schema (missing sp_change_staff_password).';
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
$initial = strtoupper(mb_substr((string) ($user['name'] ?? 'U'), 0, 1, 'UTF-8'));
$systemUsers = $_SESSION['managed_users'] ?? [];

/* ==========================================
   PROFILE IMAGE
========================================== */

$profileImageExists = false;
$profileImageUrl = '';

$rawPic = (string) ($user['profile_picture'] ?? '');
if (
    $rawPic !== '' &&
    strpos($rawPic, 'uploads/profile/') === 0 &&
    strpos($rawPic, '..') === false
) {
    $imageFile = __DIR__ . DIRECTORY_SEPARATOR .
        str_replace('/', DIRECTORY_SEPARATOR, $rawPic);

    if (is_file($imageFile)) {
        $profileImageExists = true;
        $profileImageUrl = $rawPic . '?v=' . filemtime($imageFile);
    }
}

/* ==========================================
   HEADER
========================================== */

render_header($activeTab === 'users' ? 'User Management' : 'Settings');
?>

<style>
.um-wrap { display: grid; gap: 18px; }
.um-banner {
    background: linear-gradient(90deg, #ffffff 0%, #eef5ef 100%);
    border: 1px solid #dfe7e1;
    border-radius: 14px;
    padding: 24px 28px;
}
.um-eyebrow {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .08em;
    color: #5b6d63;
    text-transform: uppercase;
    margin-bottom: 6px;
}
.um-banner h1 {
    margin: 0 0 6px;
    font-size: 28px;
    color: #16231d;
}
.um-banner p {
    margin: 0;
    color: #63736a;
    font-size: 14px;
}
.um-card {
    background: #fff;
    border: 1px solid #e1e8e3;
    border-radius: 14px;
    padding: 24px 28px;
}
.um-card h2 {
    margin: 0 0 4px;
    font-size: 18px;
    color: #182620;
}
.um-sub {
    margin: 0 0 20px;
    color: #6c7c73;
    font-size: 13px;
}
.um-form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px 24px;
}
.um-field {
    display: grid;
    gap: 7px;
}
.um-field label {
    font-size: 13px;
    font-weight: 700;
    color: #213029;
}
.um-field input,
.um-field select {
    height: 42px;
    padding: 0 12px;
    border: 1px solid #d5dfd8;
    border-radius: 8px;
    font: inherit;
    font-size: 13px;
    color: #1e2c25;
    background: #fff;
}
.um-submit {
    margin-top: 20px;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    height: 38px;
    padding: 0 16px;
    border: none;
    border-radius: 8px;
    background: #1d4d3b;
    color: #fff;
    font-weight: 600;
    font-size: 13px;
    cursor: pointer;
}
.um-submit:hover { background: #163b2d; }
.um-table-wrap { overflow-x: auto; }
.um-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
.um-table th {
    text-align: left;
    font-size: 11px;
    letter-spacing: .06em;
    text-transform: uppercase;
    color: #6c7c73;
    padding: 12px 14px;
    border-bottom: 1px solid #e7ece8;
}
.um-table td {
    padding: 15px 14px;
    border-bottom: 1px solid #eef2ef;
    color: #24332c;
}
.um-role-badge {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    background: #eff3f0;
    color: #36473e;
    font-size: 12px;
    font-weight: 600;
}
@media (max-width: 760px) {
    .um-form-grid { grid-template-columns: 1fr; }
}
</style>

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

    <?php if ($activeTab === 'users' && $isAdmin): ?>

        <!-- ==========================================
             VIEW 1: USER MANAGEMENT (settings.php?tab=users)
        ========================================== -->
        <div class="um-wrap">
            <section class="um-banner">
                <div class="um-eyebrow">ACCESS CONTROL</div>
                <h1>User management</h1>
                <p>Manage accounts authorized to access the administrative system.</p>
            </section>

            <section class="um-card">
                <h2>Add new user</h2>
                <p class="um-sub">Create an account with system access.</p>

                <form method="POST" action="settings.php?tab=users" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="<?= agap_settings_escape($_SESSION['settings_csrf']) ?>">
                    <input type="hidden" name="action" value="create_user">

                    <div class="um-form-grid">
                        <div class="um-field">
                            <label for="umFullName">Full Name</label>
                            <input
                                type="text"
                                id="umFullName"
                                name="full_name"
                                placeholder="Enter full name"
                                value="<?= agap_settings_escape($postedStaff['full_name'] ?? '') ?>"
                                required
                            >
                        </div>

                        <div class="um-field">
                            <label for="umEmail">Email Address</label>
                            <input
                                type="email"
                                id="umEmail"
                                name="email"
                                placeholder="Enter email address"
                                value="<?= agap_settings_escape($postedStaff['email'] ?? '') ?>"
                                required
                            >
                        </div>

                        <div class="um-field">
                            <label for="umPassword">Password</label>
                            <input
                                type="password"
                                id="umPassword"
                                name="password"
                                placeholder="At least 8 characters"
                                minlength="8"
                                maxlength="72"
                                autocomplete="new-password"
                                required
                            >
                        </div>

                        <div class="um-field">
                            <label for="umRole">User Role</label>
                            <select id="umRole" name="role" required>
                                <option value="" disabled <?= empty($postedStaff['role']) ? 'selected' : '' ?>>Select role</option>
                                <option value="health_worker" <?= ($postedStaff['role'] ?? '') === 'health_worker' ? 'selected' : '' ?>>Health Worker</option>
                                <option value="admin" <?= ($postedStaff['role'] ?? '') === 'admin' ? 'selected' : '' ?>>Admin</option>
                            </select>
                        </div>
                    </div>

                    <button type="submit" class="um-submit">
                        <i class="fa-solid fa-user-plus"></i>
                        <span>Create User</span>
                    </button>
                </form>
            </section>

            <section class="um-card">
                <h2>System accounts</h2>
                <p class="um-sub">Authorized users</p>

                <div class="um-table-wrap">
                    <table class="um-table">
                        <thead>
                            <tr>
                                <th>NAME</th>
                                <th>EMAIL</th>
                                <th>ROLE</th>
                                <th>CREATED</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (!$systemUsers): ?>
                                <tr><td colspan="4">No system accounts found.</td></tr>
                            <?php else: ?>
                                <?php foreach ($systemUsers as $u): ?>
                                    <tr>
                                        <td><strong><?= agap_settings_escape($u['name'] ?? '') ?></strong></td>
                                        <td><?= agap_settings_escape($u['email'] ?? '') ?></td>
                                        <td><span class="um-role-badge"><?= agap_settings_escape($u['role'] ?? '') ?></span></td>
                                        <td><?= agap_settings_escape($u['created'] ?? '') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </section>
        </div>

    <?php else: ?>

        <!-- ==========================================
             VIEW 2: SETTINGS (settings.php?tab=details)
        ========================================== -->
        <nav class="settings-tabs" aria-label="Settings sections">
            <a href="settings.php?tab=details" class="settings-tab active" id="detailsTab">
                <i class="fa-regular fa-id-card"></i>
                <span>Details</span>
            </a>

            <button
                type="button"
                class="settings-tab"
                id="openSecurityModal"
            >
                <i class="fa-solid fa-shield-halved"></i>
                <span>Security</span>
            </button>
        </nav>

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
                enctype="multipart/form-data"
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

                <div class="settings-field-row" id="profile">
                    <div class="settings-field-description">
                        <label>Profile Picture</label>
                        <p>This is where people will see your actual face in the system.</p>
                        <span class="settings-field-hint">JPG, PNG or WEBP · Maximum 2 MB</span>
                    </div>

                    <div class="settings-field-control">
                        <div class="settings-photo-upload-layout">
                            <div class="settings-photo-current">
                                <?php if ($profileImageExists): ?>
                                    <img
                                        src="<?= agap_settings_escape($profileImageUrl) ?>"
                                        alt="Current profile picture"
                                        id="settingsPhotoPreview"
                                    >
                                <?php else: ?>
                                    <div
                                        class="settings-photo-initial"
                                        id="settingsPhotoInitial"
                                    >
                                        <?= agap_settings_escape($initial) ?>
                                    </div>
                                    <img
                                        src=""
                                        alt="Profile picture preview"
                                        id="settingsPhotoPreview"
                                        class="settings-photo-preview-hidden"
                                    >
                                <?php endif; ?>
                            </div>

                            <label
                                for="profilePicture"
                                class="settings-upload-dropzone"
                                id="settingsDropzone"
                            >
                                <span class="settings-upload-icon">
                                    <i class="fa-solid fa-cloud-arrow-up"></i>
                                </span>
                                <strong>Click here to upload your file or drag and drop</strong>
                                <span>Supported formats: JPG, PNG, WEBP (2 MB max)</span>
                                <span
                                    class="settings-upload-selected"
                                    id="selectedFileName"
                                >
                                    No file selected
                                </span>
                            </label>

                            <input
                                type="file"
                                name="profile_picture"
                                id="profilePicture"
                                accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
                                hidden
                            >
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

        <!-- SECURITY MODAL -->
        <div
            class="settings-modal-overlay"
            id="securityModal"
            aria-hidden="true"
        >
            <div
                class="settings-modal"
                role="dialog"
                aria-modal="true"
                aria-labelledby="securityModalTitle"
            >
                <div class="settings-modal-header">
                    <div>
                        <h2 id="securityModalTitle">Password &amp; Security</h2>
                        <p>Update your account password securely.</p>
                    </div>

                    <button
                        type="button"
                        class="settings-modal-close"
                        id="closeSecurityModal"
                        aria-label="Close"
                    >
                        <i class="fa-solid fa-xmark"></i>
                    </button>
                </div>

                <form method="POST" action="settings.php?tab=details" class="settings-main-form">
                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?= agap_settings_escape($_SESSION['settings_csrf']) ?>"
                    >
                    <input type="hidden" name="action" value="change_password">

                    <div class="settings-modal-body">
                        <div class="settings-password-field">
                            <label for="currentPassword">Current Password</label>
                            <input
                                type="password"
                                class="settings-input"
                                id="currentPassword"
                                name="current_password"
                                autocomplete="current-password"
                                required
                            >
                        </div>

                        <div class="settings-password-field">
                            <label for="newPassword">New Password</label>
                            <input
                                type="password"
                                class="settings-input"
                                id="newPassword"
                                name="new_password"
                                minlength="8"
                                autocomplete="new-password"
                                required
                            >
                            <small>Use at least 8 characters.</small>
                        </div>

                        <div class="settings-password-field">
                            <label for="confirmPassword">Confirm New Password</label>
                            <input
                                type="password"
                                class="settings-input"
                                id="confirmPassword"
                                name="confirm_password"
                                minlength="8"
                                autocomplete="new-password"
                                required
                            >
                        </div>
                    </div>

                    <div class="settings-modal-footer">
                        <button
                            type="button"
                            class="settings-cancel-button"
                            id="cancelSecurityModal"
                        >
                            Cancel
                        </button>

                        <button type="submit" class="settings-save-button">
                            <i class="fa-solid fa-lock"></i>
                            Update Password
                        </button>
                    </div>
                </form>
            </div>
        </div>

    <?php endif; ?>
</div>

<script>
document.addEventListener('DOMContentLoaded', function () {
    const input = document.getElementById('profilePicture');
    const preview = document.getElementById('settingsPhotoPreview');
    const initial = document.getElementById('settingsPhotoInitial');
    const dropzone = document.getElementById('settingsDropzone');
    const fileName = document.getElementById('selectedFileName');

    const allowedTypes = [
        'image/jpeg',
        'image/png',
        'image/webp'
    ];

    function previewFile(file) {
        if (!file || !input || !preview || !fileName) {
            return;
        }

        if (!allowedTypes.includes(file.type)) {
            alert('Please select a JPG, PNG, or WEBP image.');
            input.value = '';
            fileName.textContent = 'No file selected';
            return;
        }

        if (file.size > 2 * 1024 * 1024) {
            alert('Profile picture must not exceed 2 MB.');
            input.value = '';
            fileName.textContent = 'No file selected';
            return;
        }

        const reader = new FileReader();

        reader.onload = function (event) {
            preview.src = event.target.result;
            preview.classList.remove('settings-photo-preview-hidden');

            if (initial) {
                initial.style.display = 'none';
            }
        };

        reader.readAsDataURL(file);
        fileName.textContent = file.name;
    }

    if (input && preview) {
        input.addEventListener('change', function () {
            previewFile(this.files[0]);
        });
    }

    if (dropzone && input) {
        ['dragenter', 'dragover'].forEach(function (eventName) {
            dropzone.addEventListener(eventName, function (event) {
                event.preventDefault();
                dropzone.classList.add('settings-dropzone-active');
            });
        });

        ['dragleave', 'drop'].forEach(function (eventName) {
            dropzone.addEventListener(eventName, function (event) {
                event.preventDefault();
                dropzone.classList.remove('settings-dropzone-active');
            });
        });

        dropzone.addEventListener('drop', function (event) {
            const files = event.dataTransfer.files;
            if (files.length > 0) {
                input.files = files;
                previewFile(files[0]);
            }
        });
    }

    const tabs = document.querySelectorAll('.settings-tabs .settings-tab');
    tabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
            tabs.forEach(function (item) {
                item.classList.remove('active');
            });
            this.classList.add('active');
        });
    });

    const securityModal = document.getElementById('securityModal');
    const openSecurity = document.getElementById('openSecurityModal');
    const closeSecurity = document.getElementById('closeSecurityModal');
    const cancelSecurity = document.getElementById('cancelSecurityModal');

    function openSecurityPopup() {
        if (!securityModal) {
            return;
        }
        securityModal.classList.add('show');
        securityModal.setAttribute('aria-hidden', 'false');
        document.body.style.overflow = 'hidden';
    }

    function closeSecurityPopup() {
        if (!securityModal) {
            return;
        }
        securityModal.classList.remove('show');
        securityModal.setAttribute('aria-hidden', 'true');
        document.body.style.overflow = '';
    }

    if (openSecurity) {
        openSecurity.addEventListener('click', openSecurityPopup);
    }
    if (closeSecurity) {
        closeSecurity.addEventListener('click', closeSecurityPopup);
    }
    if (cancelSecurity) {
        cancelSecurity.addEventListener('click', closeSecurityPopup);
    }
    if (securityModal) {
        securityModal.addEventListener('click', function (event) {
            if (event.target === securityModal) {
                closeSecurityPopup();
            }
        });
    }
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') {
            closeSecurityPopup();
        }
    });
});
</script>

<?php render_footer(); ?>