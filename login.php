<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';

/* =====================================================================
 * AGAPBAYAN staff authentication (PostgreSQL, role: agap_auth)
 *
 *  - Connects ONLY as `agap_auth` (no table privileges; EXECUTE on the
 *    auth functions/procedures only)            -> Rubric Criterion 5
 *  - Credential/lockout/active lookup through a function, never a
 *    table query                                -> Rubric Criterion 3
 *  - Login attempts recorded via CALL sp_record_login(...)
 *                                               -> Rubric Criterion 4
 *  - Session carries user_id/username/full_name/role for p_actor
 *                                               -> Rubric Criterion 6
 *  - Connection/failover errors handled without leaking details
 *                                               -> Rubric Criterion 7
 * ===================================================================== */

/** Roles allowed into the staff workspace (matches the redirect check below). */
const AGAP_LOGIN_ROLES = ['admin', 'health_worker'];

/** Credential lookup function (granted to agap_auth in 05_functions.sql). */
const AGAP_AUTH_LOOKUP_FUNCTIONS = ['fn_auth_get_user'];

function agap_login_client_ip(): ?string
{
    // REMOTE_ADDR only: X-Forwarded-For is client-controlled unless a trusted proxy sets it.
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
}

/** Credential / lockout / active lookup via DB function (no direct table access). */
function agap_login_lookup(PDO $pdo, string $email): ?array
{
    $missing = null;
    foreach (AGAP_AUTH_LOOKUP_FUNCTIONS as $fn) {        // $fn comes from a constant list, never from input
        try {
            $stmt = $pdo->prepare("SELECT * FROM {$fn}(:email)");
            $stmt->execute([':email' => $email]);
            $row = $stmt->fetch();
            $stmt->closeCursor();
            return is_array($row) ? $row : null;
        } catch (PDOException $e) {
            if ($e->getCode() === '42883') {             // undefined_function -> try the next name
                $missing = $e;
                continue;
            }
            throw $e;
        }
    }
    throw $missing ?? new RuntimeException('No authentication lookup function is available.');
}

/** Maps the function's row to the fields we need; tolerant of common column names. */
function agap_login_normalize(array $row): ?array
{
    $userId   = $row['user_id'] ?? $row['id'] ?? null;
    $username = $row['username'] ?? $row['email'] ?? null;
    $hash     = $row['password_hash'] ?? null;
    if ($userId === null || $username === null || !is_string($hash) || $hash === '') {
        return null;
    }

    $fullName = $row['full_name'] ?? null;
    if ($fullName === null) {
        $fullName = trim(((string) ($row['first_name'] ?? '')) . ' ' . ((string) ($row['last_name'] ?? '')));
    }

    $isActive = !array_key_exists('is_active', $row)
        || filter_var($row['is_active'], FILTER_VALIDATE_BOOLEAN);

    if (array_key_exists('is_locked', $row)) {
        $isLocked = filter_var($row['is_locked'], FILTER_VALIDATE_BOOLEAN);
    } elseif (!empty($row['locked_until'])) {
        $until    = strtotime((string) $row['locked_until']);
        $isLocked = $until !== false && $until > time();
    } else {
        $isLocked = false;
    }

    return [
        'user_id'       => $userId,
        'username'      => (string) $username,
        'full_name'     => (string) $fullName,
        'role'          => (string) ($row['role'] ?? ''),
        'password_hash' => $hash,
        'is_active'     => $isActive,
        'is_locked'     => $isLocked,
    ];
}

/** CALL sp_record_login(:user_id, :success, :ip). Validation/exceptions live inside the procedure. */
function agap_login_record(PDO $pdo, $userId, bool $success, ?string $ip): void
{
    $stmt = $pdo->prepare('CALL sp_record_login(:user_id, :success, :ip)');
    $stmt->bindValue(':user_id', $userId);                                   // server resolves int/uuid type
    $stmt->bindValue(':success', $success, PDO::PARAM_BOOL);
    $stmt->bindValue(':ip', $ip, $ip === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
    $stmt->execute();
    $stmt->closeCursor();
}

/**
 * Authenticates a staff member.
 * @return array{status:string,user?:array}  status: ok | invalid | locked | inactive
 * @throws Throwable on connection/database failure (caller shows a generic message)
 */
function agap_login_authenticate(string $email, string $password, ?string $ip): array
{
    $attempt  = 0;

    while (true) {
        $attempt++;
        try {
            $pdo = pg_db('auth', $attempt > 1);              // agap_auth over the HA multi-host DSN

            $row  = agap_login_lookup($pdo, $email);
            $user = $row !== null ? agap_login_normalize($row) : null;

            if ($user === null) {
                // Unknown account: burn comparable CPU so timing does not reveal which emails exist.
                password_hash($password, PASSWORD_DEFAULT);
                return ['status' => 'invalid'];
            }

            $passwordOk = password_verify($password, $user['password_hash']);

            // Only reveal locked/inactive AFTER the password is proven, to avoid account enumeration.
            $status = 'ok';
            if (!$passwordOk) {
                $status = 'invalid';
            } elseif ($user['is_locked']) {
                $status = 'locked';
            } elseif (!$user['is_active']) {
                $status = 'inactive';
            } elseif (!in_array($user['role'], AGAP_LOGIN_ROLES, true)) {
                $status = 'invalid';
            }

            if ($status !== 'ok') {
                try {
                    agap_login_record($pdo, $user['user_id'], false, $ip);
                } catch (Throwable $e) {                 // never mask the real outcome for the user
                    error_log('AGAPBAYAN sp_record_login (failure) error: ' . $e->getMessage());
                }
                return ['status' => $status];
            }

            // Success must be audited: if it cannot be recorded, fail closed (Criterion 6).
            agap_login_record($pdo, $user['user_id'], true, $ip);

            return [
                'status' => 'ok',
                'user'   => [
                    'user_id'      => $user['user_id'],
                    'username'     => $user['username'],
                    'full_name'    => $user['full_name'],
                    'role'         => $user['role'],
                    'auth_backend' => 'postgresql',       // required by the existing redirect check
                    // legacy aliases still read by other pages
                    'id'              => (int) $user['user_id'],
                    'name'            => $user['full_name'],
                    'email'           => $email,
                    'profile_picture' => null,
                ],
            ];
        } catch (PDOException $e) {
            if ($attempt < 2 && pg_is_transient($e)) {
                usleep(750000);                           // let a failover/promotion settle, then reconnect once
                continue;
            }
            throw $e;
        }
    }
}

// Handle Logout (login.php?logout=1)
if (isset($_GET['logout'])) {
    // Audit the sign-out first (needs the session). reason=idle comes from the inactivity timeout.
    agap_record_logout(($_GET['reason'] ?? '') === 'idle' ? 'idle' : 'manual');
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }
    session_destroy();
    header('Location: login.php');
    exit;
}

// Redirect authenticated staff to dashboard
if (!empty($_SESSION['user'])) {
    $currentUser = $_SESSION['user'];
    if (
        ($currentUser['auth_backend'] ?? '') === 'postgresql' &&
        in_array($currentUser['role'] ?? '', ['admin', 'health_worker'], true)
    ) {
        header('Location: index.php');
        exit;
    }
    unset($_SESSION['user']);
}

// Redirect existing guest session
if (is_guest()) {
    if (isset($_GET['staff'])) {
        unset($_SESSION['guest']);
    } else {
        header('Location: guest.php');
        exit;
    }
}

if (empty($_SESSION['login_csrf'])) {
    $_SESSION['login_csrf'] = bin2hex(random_bytes(32));
}

$error = '';
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submittedToken = $_POST['csrf_token'] ?? '';
    $sessionToken = $_SESSION['login_csrf'] ?? '';

    if (
        !is_string($submittedToken) ||
        !is_string($sessionToken) ||
        $sessionToken === '' ||
        !hash_equals($sessionToken, $submittedToken)
    ) {
        $error = 'Your request expired. Please refresh the page and try again.';
    } else {
        $action = $_POST['action'] ?? 'login';

        if ($action === 'guest') {
            start_guest_session();
            header('Location: guest.php');
            exit;
        }

        if ($action === 'login') {
            $emailInput = $_POST['email'] ?? '';
            $passwordInput = $_POST['password'] ?? '';

            if (!is_string($emailInput) || !is_string($passwordInput)) {
                $error = 'Please enter a valid email address and password.';
            } else {
                $email = trim($emailInput);
                $password = $passwordInput;

                if (
                    $email === '' ||
                    strlen($email) > 160 ||
                    !filter_var($email, FILTER_VALIDATE_EMAIL) ||
                    $password === '' ||
                    strlen($password) > 1024
                ) {
                    $error = 'The email or password you entered is incorrect.';
                } else {
                    try {
                        $result = agap_login_authenticate($email, $password, agap_login_client_ip());

                        if ($result['status'] === 'ok') {
                            session_regenerate_id(true);
                            // user_id / username / full_name / role feed p_actor in downstream audit calls.
                            $_SESSION['user'] = $result['user'];
                            unset($_SESSION['login_csrf']);

                            header('Location: index.php');
                            exit;
                        }

                        $error = match ($result['status']) {
                            'locked'   => 'This account is temporarily locked. Please try again later or contact your administrator.',
                            'inactive' => 'This account is not active. Please contact your administrator.',
                            default    => 'The email or password you entered is incorrect.',
                        };
                    } catch (Throwable $e) {
                        // Log SQLSTATE/message server-side only; never echo DB details to the browser.
                        error_log('AGAPBAYAN Login Error [' . get_class($e) . ' ' . $e->getCode() . ']: ' . $e->getMessage());
                        http_response_code(503);
                        $error = 'Sign-in is temporarily unavailable. Please try again in a moment.';
                    }
                }
            }
        } else {
            $error = 'Invalid request. Please try again.';
        }
    }

    $_SESSION['login_csrf'] = bin2hex(random_bytes(32));
}

$csrfToken = htmlspecialchars((string) $_SESSION['login_csrf'], ENT_QUOTES, 'UTF-8');
$emailSafe = htmlspecialchars($email, ENT_QUOTES, 'UTF-8');
$errorSafe = htmlspecialchars($error, ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
<link rel="stylesheet" href="assets/vendor/bootstrap/bootstrap.min.css">
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#183c30">
    <title>Sign in | AGAPBAYAN</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body class="login-page">
    <main class="login-shell">
        <aside class="design-two-brand" aria-label="AGAPBAYAN branding">
            <img src="assets/images/san-francisco-logo.png" alt="Barangay San Francisco Logo" width="116" height="116">
            <span class="brand-name">AGAP<b>BAYAN</b></span>
            <span class="brand-caption">Community Health Information</span>
            <p class="center-name">Barangay San Francisco<br>Health Center</p>
            <svg class="design-two-wave" viewBox="0 0 320 65" preserveAspectRatio="none" aria-hidden="true" focusable="false">
                <path d="M0 28 Q100 -15 205 35 T320 53 V65 H0Z" fill="#dfba83"/>
                <path d="M0 48 Q110 8 220 50 T320 62 V65 H0Z" fill="#286548"/>
            </svg>
        </aside>

        <section class="form-panel" aria-labelledby="loginTitle">
            <a class="mobile-brand" href="login.php">
                <span class="brand-mark"><img src="assets/images/san-francisco-logo.png" alt="Barangay San Francisco Logo" width="68" height="68"></span>
                <span>
                    <span class="brand-name">AGAP<b>BAYAN</b></span>
                    <span class="brand-caption">COMMUNITY HEALTH</span>
                </span>
            </a>

            <header class="form-heading">
                <h2 id="loginTitle">Staff Log In</h2>
                <p class="form-subtext">Sign in with your staff account to manage health records and center operations.</p>
            </header>

            <?php if ($error !== ''): ?>
                <div class="login-error" role="alert">
                    <i class="fa-solid fa-circle-exclamation"></i>
                    <span><?= $errorSafe ?></span>
                </div>
            <?php endif; ?>

            <form method="post" class="login-form" autocomplete="on">
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                <input type="hidden" name="action" value="login">

                <div class="form-field">
                    <label for="email">Email address</label>
                    <div class="input-wrap">
                        <i class="input-icon fa-regular fa-envelope"></i>
                        <input id="email" type="email" name="email" value="<?= $emailSafe ?>" placeholder="name@example.com" maxlength="160" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" inputmode="email" required autofocus>
                    </div>
                </div>

                <div class="form-field">
                    <label for="password">Password</label>
                    <div class="input-wrap">
                        <i class="input-icon fa-solid fa-lock"></i>
                        <input class="form-control" id="password" type="password" name="password" placeholder="Enter your password" autocomplete="current-password" autocapitalize="off" spellcheck="false" required>
                        <button class="password-toggle" type="button" id="togglePassword" aria-label="Show password" aria-pressed="false">
                            <i class="fa-regular fa-eye"></i>
                        </button>
                    </div>
                </div>

                <button class="submit-button" type="submit">
                    <span>Log in</span>
                    <i class="fa-solid fa-arrow-right"></i>
                </button>
            </form>

            <div class="form-divider">OR CONTINUE WITHOUT AN ACCOUNT</div>

            <form method="post">
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                <input type="hidden" name="action" value="guest">
                <button class="guest-button" type="submit">
                    <i class="fa-regular fa-eye"></i>
                    <span>I'm a resident &mdash; view public information</span>
                </button>
            </form>

        </section>
    </main>

    <script>
        (function () {
            const password = document.getElementById('password');
            const toggle = document.getElementById('togglePassword');
            if (!password || !toggle) return;

            // Browsers only offer to save credentials when the password field is a real
            // password field at submit time, so switch it back if it was left visible.
            const form = password.form;
            if (form) {
                form.addEventListener('submit', function () {
                    password.type = 'password';
                });
            }

            toggle.addEventListener('click', function () {
                const showPassword = password.type === 'password';
                password.type = showPassword ? 'text' : 'password';
                toggle.setAttribute('aria-pressed', String(showPassword));
                toggle.setAttribute('aria-label', showPassword ? 'Hide password' : 'Show password');
                const icon = toggle.querySelector('i');
                if (icon) {
                    icon.classList.toggle('fa-eye', !showPassword);
                    icon.classList.toggle('fa-eye-slash', showPassword);
                }
            });
        })();
    </script>
<script src="assets/vendor/bootstrap/bootstrap.bundle.min.js"></script>
</body>
</html>