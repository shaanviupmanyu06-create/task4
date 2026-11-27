<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';
require_role(['admin']);

$roles = ['member', 'editor', 'admin'];
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $userId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
    $role = (string) ($_POST['role'] ?? '');

    if ($userId === false || $userId === null || $userId < 1 || !in_array($role, $roles, true)) {
        http_response_code(422);
        $error = 'Choose a valid user and role.';
    } elseif ($userId === (int) $_SESSION['user_id']) {
        http_response_code(422);
        $error = 'You cannot change your own role.';
    } else {
        $db->begin_transaction();
        try {
            $adminStatement = $db->prepare('SELECT id FROM `user` WHERE role = ? FOR UPDATE');
            $adminRole = 'admin';
            $adminStatement->bind_param('s', $adminRole);
            $adminStatement->execute();
            $admins = $adminStatement->get_result()->fetch_all(MYSQLI_ASSOC);

            $targetStatement = $db->prepare('SELECT role FROM `user` WHERE id = ? FOR UPDATE');
            $targetStatement->bind_param('i', $userId);
            $targetStatement->execute();
            $targetUser = $targetStatement->get_result()->fetch_assoc();

            if (!$targetUser) {
                $db->rollback();
                http_response_code(404);
                $error = 'That account could not be found.';
            } elseif ($targetUser['role'] === 'admin' && $role !== 'admin' && count($admins) <= 1) {
                $db->rollback();
                http_response_code(422);
                $error = 'The last administrator cannot be demoted.';
            } else {
                $updateStatement = $db->prepare('UPDATE `user` SET role = ? WHERE id = ?');
                $updateStatement->bind_param('si', $role, $userId);
                $updateStatement->execute();
                $db->commit();
                header('Location: manage_users.php?updated=1');
                exit;
            }
        } catch (Throwable $exception) {
            $db->rollback();
            throw $exception;
        }
    }
}

$statement = $db->prepare('SELECT id, username, role FROM `user` ORDER BY username');
$statement->execute();
$users = $statement->get_result()->fetch_all(MYSQLI_ASSOC);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Manage users | Member Portal</title>
    <link rel="stylesheet" href="style.css">
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {
            theme: { extend: { colors: { portal: { 950: '#071426', 900: '#092240', 800: '#0f1c2a' } } } }
        }
    </script>
</head>
<body class="min-h-screen bg-portal-900 font-sans text-slate-100">
    <header class="flex h-20 items-center justify-between border-b border-slate-600/50 bg-portal-950 px-6 lg:px-20">
        <a class="flex items-center gap-3 font-semibold text-white" href="dashboard.php"><span class="grid h-8 w-8 place-items-center rounded-lg border border-slate-400/60">M</span> Member Portal</a>
        <a class="rounded-lg px-3 py-2 text-sm font-semibold text-slate-300 hover:bg-white/5 hover:text-white" href="dashboard.php">Back to dashboard</a>
    </header>
    <main class="mx-auto w-[calc(100%-3rem)] max-w-4xl py-14 lg:py-20">
        <p class="mb-4 text-xs font-bold tracking-[0.16em] text-slate-400">ADMINISTRATION</p>
        <h1 class="text-4xl font-bold tracking-tight text-white lg:text-5xl">Manage users</h1>
        <p class="mt-3 text-sm text-slate-400">Change account roles and permissions.</p>

        <?php if (isset($_GET['updated'])): ?>
            <p class="success mt-6" role="status">User role updated.</p>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <p class="alert mt-6" role="alert"><?= e($error) ?></p>
        <?php endif; ?>

        <div class="mt-8 grid gap-4">
            <?php foreach ($users as $user): ?>
                <section class="grid gap-4 rounded-xl border border-slate-500/50 bg-portal-800 p-5 sm:grid-cols-[1fr_auto] sm:items-center">
                    <div>
                        <p class="font-semibold text-white"><?= e($user['username']) ?></p>
                        <p class="mt-1 text-xs text-slate-400">Account #<?= e((string) $user['id']) ?> · Current role: <?= e(ucfirst($user['role'])) ?></p>
                    </div>
                    <?php if ((int) $user['id'] === (int) $_SESSION['user_id']): ?>
                        <p class="text-sm text-slate-400">Your own role cannot be changed here.</p>
                    <?php else: ?>
                        <form class="flex flex-wrap items-center gap-2" method="post" action="manage_users.php">
                            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="user_id" value="<?= e((string) $user['id']) ?>">
                            <label class="sr-only" for="role-<?= e((string) $user['id']) ?>">Role for <?= e($user['username']) ?></label>
                            <select class="h-10 rounded-lg border border-slate-500/70 bg-portal-950 px-3 text-sm text-white" id="role-<?= e((string) $user['id']) ?>" name="role">
                                <?php foreach ($roles as $role): ?>
                                    <option value="<?= e($role) ?>" <?= $user['role'] === $role ? 'selected' : '' ?>><?= e(ucfirst($role)) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <button class="rounded-lg bg-white px-4 py-2 text-sm font-semibold text-portal-950 transition hover:bg-slate-200" type="submit">Save role</button>
                        </form>
                    <?php endif; ?>
                </section>
            <?php endforeach; ?>
        </div>
    </main>
</body>
</html>
