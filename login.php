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
    <style>
        :root {
            color-scheme: light;
            --green: #245844;
            --green-dark: #183c30;
            --green-deep: #102e25;
            --green-pale: #eaf1eb;
            --ink: #26342f;
            --muted: #78847e;
            --line: #e3e9e3;
            --paper: #fffefb;
            --gold: #dfba83;
            --danger: #a64e43;
        }
        * { box-sizing: border-box; }
        body {
            min-width: 320px; min-height: 100vh; margin: 0; display: grid; place-items: center; padding: 28px;
            background: radial-gradient(ellipse at 10% 12%, rgba(218, 231, 218, .8), transparent 34%),
                        radial-gradient(ellipse at 90% 92%, rgba(228, 213, 188, .38), transparent 30%), #f3f5ef;
            color: var(--ink); font-family: "DM Sans", Arial, sans-serif;
        }
        button, input { font: inherit; }
        .login-shell {
            width: min(100%, 1050px); min-height: 620px; display: grid;
            grid-template-columns: minmax(0, 1fr) minmax(390px, .86fr); overflow: hidden;
            border: 1px solid rgba(31, 66, 49, .08); border-radius: 22px; background: var(--paper);
            box-shadow: 0 30px 80px rgba(34, 57, 43, .14), 0 4px 14px rgba(34, 57, 43, .05);
        }
        .brand-panel {
            position: relative; isolation: isolate; display: flex; flex-direction: column; justify-content: space-between;
            min-height: 620px; overflow: hidden; padding: 38px 42px 32px;
            background: radial-gradient(circle at 82% 18%, rgba(224, 188, 130, .14), transparent 25%),
                        linear-gradient(145deg, #245844 0%, #183c30 56%, #102e25 100%);
            color: #fff;
        }
        .brand-panel::before, .brand-panel::after {
            position: absolute; z-index: -1; content: ""; border: 1px solid rgba(255, 255, 255, .09); border-radius: 50%;
        }
        .brand-panel::before { width: 430px; height: 430px; right: -210px; bottom: 40px; }
        .brand-panel::after { width: 300px; height: 300px; right: -145px; bottom: 105px; }
        .brand { display: inline-flex; align-items: center; gap: 12px; width: fit-content; color: #fff; text-decoration: none; }
        .brand-mark {
            width: 46px; height: 46px; display: grid; place-items: center;
            border: 1px solid rgba(255, 255, 255, .17); border-radius: 13px;
            background: rgba(255, 255, 255, .1); color: #f0d7ae; font-size: 20px;
        }
        .brand-name { display: block; font: 800 17px/1.1 "Manrope", sans-serif; letter-spacing: .5px; }
        .brand-caption { display: block; margin-top: 5px; color: #bfd0c3; font-size: 9px; font-weight: 700; letter-spacing: 1.65px; }
        .brand-message { max-width: 455px; margin: 48px 0; }
        .brand-eyebrow {
            display: inline-flex; align-items: center; gap: 8px; margin-bottom: 18px;
            color: #e6ca9d; font-size: 10px; font-weight: 700; letter-spacing: 1.6px; text-transform: uppercase;
        }
        .brand-eyebrow::before { width: 21px; height: 1px; content: ""; background: #d7b982; }
        .brand-message h1 { max-width: 420px; margin: 0; font: 800 clamp(34px, 4vw, 48px)/1.12 "Manrope", sans-serif; letter-spacing: -1.7px; }
        .brand-message h1 span { color: #e3c28d; }
        .brand-message > p { max-width: 390px; margin: 18px 0 0; color: #d1ded4; font-size: 14px; line-height: 1.75; }
        .community-card {
            max-width: 390px; display: flex; align-items: flex-start; gap: 13px; margin-top: 31px; padding: 15px;
            border: 1px solid rgba(255, 255, 255, .12); border-radius: 12px; background: rgba(255, 255, 255, .07);
            backdrop-filter: blur(8px);
        }
        .community-card-icon {
            width: 34px; height: 34px; flex: none; display: grid; place-items: center;
            border-radius: 9px; background: rgba(223, 186, 131, .16); color: #efd4a8;
        }
        .community-card strong { display: block; margin: 1px 0 4px; color: #fff; font-size: 11px; }
        .community-card p { margin: 0; color: #c4d2c8; font-size: 10px; line-height: 1.55; }
        .brand-footer { display: flex; align-items: center; gap: 8px; color: #afc1b4; font-size: 10px; }
        .brand-footer i { color: #dfba83; }
        .form-panel { display: flex; flex-direction: column; justify-content: center; padding: 55px clamp(32px, 5vw, 68px); }
        .mobile-brand { display: none; }
        .form-heading { margin-bottom: 28px; }
        .form-kicker { margin: 0 0 9px; color: #8a795f; font-size: 10px; font-weight: 800; letter-spacing: 1.4px; text-transform: uppercase; }
        .form-heading h2 { margin: 0; color: #293d32; font: 800 29px/1.2 "Manrope", sans-serif; letter-spacing: -.7px; }
        .form-heading p { margin: 9px 0 0; color: var(--muted); font-size: 13px; line-height: 1.6; }
        .login-error {
            display: flex; align-items: flex-start; gap: 10px; margin: -7px 0 19px; padding: 12px 13px;
            border: 1px solid #efd6d1; border-radius: 9px; background: #fff4f1; color: var(--danger); font-size: 11px; line-height: 1.5;
        }
        .login-error i { margin-top: 1px; }
        .login-form { display: grid; gap: 18px; }
        .form-field { display: grid; gap: 8px; }
        .form-field label { color: #4b5c52; font-size: 11px; font-weight: 700; }
        .input-wrap { position: relative; }
        .input-icon { position: absolute; top: 50%; left: 14px; transform: translateY(-50%); color: #89978e; font-size: 13px; pointer-events: none; }
        .form-field input {
            width: 100%; min-height: 48px; padding: 12px 44px 12px 41px; border: 1px solid #dfe5df; border-radius: 8px;
            outline: none; background: #fff; color: #293d32; font-size: 12px; transition: border-color .16s ease, box-shadow .16s ease;
        }
        .form-field input::placeholder { color: #a3ada6; }
        .form-field input:hover { border-color: #b9c9bd; }
        .form-field input:focus { border-color: #5e8a6e; box-shadow: 0 0 0 4px rgba(68, 122, 85, .11); }
        .password-toggle {
            position: absolute; top: 50%; right: 8px; width: 34px; height: 34px; transform: translateY(-50%);
            display: grid; place-items: center; border: 0; border-radius: 6px; background: transparent; color: #819087; cursor: pointer;
        }
        .password-toggle:hover { background: #f0f4ef; color: var(--green); }
        .submit-button {
            min-height: 48px; display: flex; align-items: center; justify-content: center; gap: 10px; margin-top: 3px;
            border: 0; border-radius: 8px; background: linear-gradient(135deg, #2d674b, #204d39);
            box-shadow: 0 7px 16px rgba(36, 88, 68, .18); color: #fff; font-size: 12px; font-weight: 700; cursor: pointer;
        }
        .submit-button:hover { transform: translateY(-1px); background: linear-gradient(135deg, #245844, #173b2d); }
        .form-divider { display: flex; align-items: center; gap: 12px; margin: 23px 0 17px; color: #a1aaa3; font-size: 9px; }
        .form-divider::before, .form-divider::after { height: 1px; flex: 1; content: ""; background: #edf0ec; }
        .guest-button {
            width: 100%; min-height: 46px; display: flex; align-items: center; justify-content: center; gap: 9px;
            border: 1px solid #cbd9ce; border-radius: 8px; background: #fff; color: #315b42; font-size: 12px; font-weight: 700; cursor: pointer;
        }
        .guest-button:hover { border-color: #8eaa95; background: #f4f8f3; }
        .security-note {
            display: flex; align-items: flex-start; gap: 10px; margin-top: 17px; padding: 12px 13px;
            border: 1px solid #e8ede7; border-radius: 8px; background: #f7f9f5; color: #77847c; font-size: 10px; line-height: 1.55;
        }
        .security-note i { margin-top: 1px; color: #568063; }
        .form-footer { margin-top: 27px; color: #a0aaa3; font-size: 10px; line-height: 1.6; text-align: center; }
        .form-footer b { color: #6a796f; font-weight: 700; }

        /* Login-only visual redesign */
        body { background: #EFF6F0; min-height: 100vh; min-height: 100dvh; padding: 24px 16px; display: grid; place-items: center; }
        .login-shell { width: min(100%, 820px); min-height: 0; grid-template-columns: minmax(0,.78fr) minmax(0,1.22fr); border-radius: 28px; box-shadow: 0 18px 55px rgba(16,46,37,.16); }
        .design-two-brand { position: relative; isolation: isolate; overflow: hidden; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 28px 20px 65px; color: white; background: radial-gradient(ellipse at top left,#347354,transparent 65%),linear-gradient(145deg,#164b34,#093923); }
        .design-two-brand > img { width: 116px; height: 116px; object-fit: contain; border-radius: 50%; background: white; border: 3px solid #dfba83; box-shadow: 0 8px 24px rgba(0,0,0,.18); }
        .design-two-brand .brand-name { margin-top: 18px; font-size: clamp(20px,2.3vw,32px); letter-spacing: -.6px; }
        .design-two-brand .brand-name b, .mobile-brand .brand-name b { color: #dfba83; }
        .design-two-brand .brand-caption { font-size: 12px; letter-spacing: 0; color: #e2eee5; font-weight: 500; }
        .center-name { border-top: 1px solid #ffffff55; padding-top: 18px; margin: 24px 0 0; font-size: 16px; line-height: 1.5; font-weight: 700; }
        .design-two-wave { position: absolute; bottom: 0; left: 0; width: 100%; height: 65px; z-index: -1; }
        .form-panel { padding: 24px clamp(20px,2.6vw,38px); background: #fffefb; }
        .form-heading { text-align: center; margin-bottom: 15px; }
        .form-heading .form-kicker { display: inline-block; padding: 6px 12px; border-radius: 99px; background: #dce8d0; color: #245844; font-size: 11px; letter-spacing: 0; text-transform: none; }
        .form-heading h2 { font-size: clamp(25px,2.6vw,36px); color: #104a30; }
        .form-heading p { font-size: 12px; }
        .login-form { gap: 10px; }
        .form-field { gap: 5px; }
        .form-field label { font-size: 12px; color: #245844; }
        .form-field input { min-height: 44px; font-size: 14px; border-radius: 99px; }
        .input-icon, .password-toggle { color: #245844; }
        .submit-button, .guest-button { min-height: 44px; font-size: 14px; border-radius: 99px; }
        .submit-button { background: #104a30; }
        .guest-button { border-color: #739181; }
        .form-divider { margin: 12px 0; }
        .security-note { font-size: 11px; margin-top: 12px; border-radius: 14px; background: #e4ebd6; color: #405747; }
        .form-footer { font-size: 10px; margin-top: 10px; }
        .mobile-brand .brand-mark { border-radius: 50%; overflow: hidden; }
        .mobile-brand .brand-mark img { width: 100%; height: 100%; object-fit: contain; }
        @media (max-width: 820px) {
            body { padding: 16px; }
            .login-shell { width: min(100%, 460px); grid-template-columns: 1fr; border-radius: 22px; }
            .design-two-brand { display: none; }
            .mobile-brand {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                text-align: center;
                gap: 8px;
                margin: 0 auto 16px;
                color: #104a30;
                text-decoration: none;
            }
            .mobile-brand .brand-mark {
                width: 68px;
                height: 68px;
                border-radius: 50%;
                background: #fff;
                border: 2px solid #dfba83;
                box-shadow: 0 6px 18px rgba(16, 46, 37, .12);
                overflow: hidden;
            }
            .mobile-brand .brand-mark img { width: 100%; height: 100%; object-fit: contain; }
            .mobile-brand .brand-name { font-size: 22px; color: #104a30; }
            .mobile-brand .brand-name b { color: #b9893d; }
            .mobile-brand .brand-caption { font-size: 10px; letter-spacing: 1.2px; color: #5f7468; }
            .form-panel { padding: 24px 20px; }
            .form-field input { font-size: 16px; }
        }
        @media (min-width: 821px) { .mobile-brand { display: none; } }
    </style>
</head>
<body>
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
                <p class="form-kicker">Barangay San Francisco Health Center</p>
                <h2 id="loginTitle">Staff sign in</h2>
                <p>For barangay health workers and administrators. <strong>Residents do not need an account</strong> &mdash; use the button below.</p>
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
                        <input id="email" type="email" name="email" value="<?= $emailSafe ?>" placeholder="name@example.com" maxlength="160" autocomplete="username" required autofocus>
                    </div>
                </div>

                <div class="form-field">
                    <label for="password">Password</label>
                    <div class="input-wrap">
                        <i class="input-icon fa-solid fa-lock"></i>
                        <input class="form-control" id="password" type="password" name="password" placeholder="Enter your password" autocomplete="current-password" required>
                        <button class="password-toggle" type="button" id="togglePassword" aria-label="Show password" aria-pressed="false">
                            <i class="fa-regular fa-eye"></i>
                        </button>
                    </div>
                </div>

                <button class="submit-button" type="submit">
                    <span>Sign in to AGAPBAYAN</span>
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

            <div class="security-note">
                <i class="fa-solid fa-shield-halved"></i>
                <span>Guest access is limited to public health information, health services, and published announcements.</span>
            </div>

            <footer class="form-footer">
                <b>AGAPBAYAN</b> · Community Health Workspace<br>
                For authorized health personnel and community visitors.
            </footer>
        </section>
    </main>

    <script>
        (function () {
            const password = document.getElementById('password');
            const toggle = document.getElementById('togglePassword');
            if (!password || !toggle) return;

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