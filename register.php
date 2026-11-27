<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

if (isset($_SESSION['user_id'])) {
    header('Location: dashboard.php');
    exit;
}

$error = '';
$username = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $passwordConfirmation = (string) ($_POST['password_confirmation'] ?? '');

    if (!preg_match('/\A[a-zA-Z0-9_]{3,32}\z/', $username)) {
        $error = 'Choose a username with 3–32 letters, numbers, or underscores.';
    } elseif (!preg_match('/\A[0-9]{6}\z/', $password)) {
        $error = 'Your password must be exactly 6 digits.';
    } elseif ($password !== $passwordConfirmation) {
        $error = 'The passwords do not match.';
    } else {
        $statement = $db->prepare('SELECT id FROM `user` WHERE username = ?');
        $statement->bind_param('s', $username);
        $statement->execute();

        if ($statement->get_result()->fetch_assoc()) {
            $error = 'That username is already taken.';
        } else {
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            try {
                $statement = $db->prepare('INSERT INTO `user` (username, password_hash) VALUES (?, ?)');
                $statement->bind_param('ss', $username, $passwordHash);
                $statement->execute();
            } catch (mysqli_sql_exception $exception) {
                if ($exception->getCode() !== 1062) {
                    throw $exception;
                }
                $error = 'That username is already taken.';
            }

            if ($error === '') {
                session_regenerate_id(true);
                $_SESSION['user_id'] = (int) $db->insert_id;
                $_SESSION['username'] = $username;
                $_SESSION['role'] = 'member';
                header('Location: dashboard.php');
                exit;
            }
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Create account | Member Portal</title>
    <link rel="stylesheet" href="style.css">
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {
            theme: { extend: { colors: { portal: { 950: '#071426', 900: '#092240', 800: '#0f1c2a' } } } }
        }
    </script>
</head>
<body class="min-h-screen bg-portal-900 font-sans text-slate-100">
    <main class="grid min-h-screen lg:grid-cols-[0.92fr_1.08fr]">
        <section class="relative flex min-h-[260px] flex-col justify-between overflow-hidden bg-portal-950 p-7 lg:min-h-screen lg:p-12 xl:px-20">
            <a class="relative z-10 flex items-center gap-3 font-semibold text-white" href="index.php">
                <span class="grid h-8 w-8 place-items-center rounded-lg border border-white/40">M</span>
                Member Portal
            </a>
            <div class="relative z-10 my-10 max-w-xl lg:my-14">
                <p class="mb-5 text-xs font-bold tracking-[0.16em] text-slate-300">A GOOD PLACE TO START</p>
                <h1 class="text-4xl font-bold leading-tight tracking-tight text-white lg:text-6xl">Your account, ready when you are.</h1>
                <p class="mt-6 max-w-md leading-7 text-slate-300">Choose a username and password. We’ll take care of creating your unique account ID.</p>
            </div>
            <p class="relative z-10 hidden text-xs text-slate-400 lg:block">Simple setup. Your own space.</p>
        </section>

        <section class="grid place-items-center px-6 py-12 lg:p-12">
            <div class="w-full max-w-sm">
                <p class="mb-3 text-xs font-bold tracking-[0.16em] text-slate-400">JOIN THE PORTAL</p>
                <h2 class="text-3xl font-bold tracking-tight text-white">Create account</h2>
                <p class="mt-2 mb-7 text-sm leading-6 text-slate-400">It only takes a moment to get started.</p>

                <?php if ($error !== ''): ?>
                    <p class="mb-5 rounded-lg border border-red-300/40 bg-red-950/60 px-4 py-3 text-sm text-red-100" role="alert"><?= e($error) ?></p>
                <?php endif; ?>

                <form class="space-y-5" method="post" action="register.php">
                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                    <div>
                        <label class="mb-2 block text-sm font-semibold text-white" for="username">Username</label>
                        <input class="h-12 w-full rounded-lg border border-slate-500/70 bg-portal-950 px-3.5 text-white outline-none transition placeholder:text-slate-500 focus:border-sky-400 focus:ring-4 focus:ring-sky-400/10" id="username" name="username" type="text" autocomplete="username" required minlength="3" maxlength="32" pattern="[a-zA-Z0-9_]+" value="<?= e($username) ?>" aria-describedby="username-hint">
                        <small class="mt-2 block text-xs text-slate-400" id="username-hint">3–32 characters: letters, numbers, and underscores.</small>
                    </div>

                    <div>
                        <label class="mb-2 block text-sm font-semibold text-white" for="password">Password</label>
                        <input class="h-12 w-full rounded-lg border border-slate-500/70 bg-portal-950 px-3.5 text-white outline-none transition focus:border-sky-400 focus:ring-4 focus:ring-sky-400/10" id="password" name="password" type="password" autocomplete="new-password" inputmode="numeric" pattern="[0-9]{6}" required minlength="6" maxlength="6">
                        <small class="mt-2 block text-xs text-slate-400">Use exactly 6 digits.</small>
                    </div>

                    <div>
                        <label class="mb-2 block text-sm font-semibold text-white" for="password_confirmation">Confirm password</label>
                        <input class="h-12 w-full rounded-lg border border-slate-500/70 bg-portal-950 px-3.5 text-white outline-none transition focus:border-sky-400 focus:ring-4 focus:ring-sky-400/10" id="password_confirmation" name="password_confirmation" type="password" autocomplete="new-password" inputmode="numeric" pattern="[0-9]{6}" required minlength="6" maxlength="6">
                    </div>

                    <button class="flex h-12 w-full items-center justify-between rounded-lg bg-white px-4 font-semibold text-portal-950 transition hover:bg-slate-200" type="submit">Create account <span aria-hidden="true">&rarr;</span></button>
                </form>

                <p class="mt-6 text-center text-sm text-slate-400">Already have an account? <a class="font-semibold text-white hover:text-sky-200" href="index.php">Sign in</a></p>
            </div>
        </section>
    </main>
</body>
</html>
