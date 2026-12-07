<?php
session_start();

/* ΣΥΝΔΕΣΗ ΜΕ ΒΑΣΗ ΔΕΔΟΜΕΝΩΝ */

$host = "localhost";
$dbname = "todo_list";
$dbuser = "root";
$dbpass = "";

try {
$pdo = new PDO(
"mysql:host=$host;dbname=$dbname;charset=utf8mb4",
$dbuser,
$dbpass
);

$pdo->setAttribute(
PDO::ATTR_ERRMODE,
PDO::ERRMODE_EXCEPTION
);

} catch (PDOException $e) {
die("Σφάλμα σύνδεσης με τη βάση δεδομένων.");
}

/* ΒΟΗΘΗΤΙΚΕΣ ΣΥΝΑΡΤΗΣΕΙΣ */

function e($value) {
return htmlspecialchars(
(string)$value,
ENT_QUOTES,
'UTF-8'
);
}

function csrfToken() {
if (empty($_SESSION['csrf'])) {
$_SESSION['csrf'] = bin2hex(random_bytes(32));
}

return $_SESSION['csrf'];
}

function redirect() {
header("Location: index.php");
exit;
}

function checkCsrf() {
if (
!isset($_POST['csrf']) ||
!hash_equals(
csrfToken(),
$_POST['csrf']
)
) {
die("Μη έγκυρο αίτημα.");
}
}

$message = "";

/* ΔΙΑΧΕΙΡΙΣΗ ΜΗΝΥΜΑΤΩΝ */

if (isset($_SESSION['message'])) {
$message = $_SESSION['message'];
unset($_SESSION['message']);
}

/* ΕΠΕΞΕΡΓΑΣΙΑ ΦΟΡΜΩΝ */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

checkCsrf();

$action = $_POST['action'] ?? '';

/* ΕΓΓΡΑΦΗ ΧΡΗΣΤΗ */

if ($action === 'register') {

$username = trim($_POST['username'] ?? '');
$password = $_POST['password'] ?? '';

if (
!preg_match('/^[a-zA-Z0-9_]{3,50}$/', $username) ||
strlen($password) < 8
) {
$_SESSION['message'] =
"Το Username πρέπει να έχει 3-50 χαρακτήρες και ο κωδικός τουλάχιστον 8.";
redirect();
}

$stmt = $pdo->prepare(
"SELECT id FROM users WHERE username = ?"
);

$stmt->execute([$username]);

if ($stmt->fetch()) {

$_SESSION['message'] =
"Το Username υπάρχει ήδη.";

} else {

$hashedPassword = password_hash(
$password,
PASSWORD_DEFAULT
);

$stmt = $pdo->prepare(
"INSERT INTO users (username, password)
VALUES (?, ?)"
);

$stmt->execute([
$username,
$hashedPassword
]);

$_SESSION['message'] =
"Η εγγραφή ολοκληρώθηκε! Μπορείς να συνδεθείς.";
}

redirect();
}

/* ΣΥΝΔΕΣΗ ΧΡΗΣΤΗ */

if ($action === 'login') {

$username = trim($_POST['username'] ?? '');
$password = $_POST['password'] ?? '';

$stmt = $pdo->prepare(
"SELECT * FROM users WHERE username = ?"
);

$stmt->execute([$username]);

$user = $stmt->fetch(PDO::FETCH_ASSOC);

if (
$user &&
password_verify($password, $user['password'])
) {

session_regenerate_id(true);

$_SESSION['user_id'] = $user['id'];
$_SESSION['username'] = $user['username'];

$_SESSION['csrf'] = bin2hex(random_bytes(32));

$_SESSION['message'] =
"Καλώς ήρθες " . $user['username'] . "!";

} else {

$_SESSION['message'] =
"Λάθος Username ή Password.";
}

redirect();
}

/* ΑΠΟΣΥΝΔΕΣΗ */

if ($action === 'logout') {

session_unset();
session_destroy();

redirect();
}

/* ΕΛΕΓΧΟΣ ΣΥΝΔΕΣΗΣ */

if (!isset($_SESSION['user_id'])) {
die("Πρέπει πρώτα να συνδεθείς.");
}

$userId = $_SESSION['user_id'];

/* ΠΡΟΣΘΗΚΗ ΕΡΓΑΣΙΑΣ */

if ($action === 'add_task') {

$title = trim($_POST['title'] ?? '');
$description = trim($_POST['description'] ?? '');

if ($title === '' || strlen($title) > 150) {

$_SESSION['message'] =
"Ο τίτλος είναι υποχρεωτικός και πρέπει να έχει έως 150 χαρακτήρες.";

redirect();
}

$stmt = $pdo->prepare(
"INSERT INTO tasks
(user_id, title, description)
VALUES (?, ?, ?)"
);

$stmt->execute([
$userId,
$title,
$description
]);

$_SESSION['message'] =
"Η εργασία προστέθηκε επιτυχώς!";

redirect();
}

/* ΟΛΟΚΛΗΡΩΣΗ ΕΡΓΑΣΙΑΣ */

if ($action === 'complete_task') {

$taskId = (int)($_POST['task_id'] ?? 0);

$stmt = $pdo->prepare(
"UPDATE tasks
SET status = 'completed'
WHERE id = ? AND user_id = ?"
);

$stmt->execute([$taskId, $userId]);

$_SESSION['message'] =
"Η εργασία ολοκληρώθηκε!";

redirect();
}

/* ΕΠΑΝΑΦΟΡΑ ΕΡΓΑΣΙΑΣ */

if ($action === 'pending_task') {

$taskId = (int)($_POST['task_id'] ?? 0);

$stmt = $pdo->prepare(
"UPDATE tasks
SET status = 'pending'
WHERE id = ? AND user_id = ?"
);

$stmt->execute([$taskId, $userId]);

$_SESSION['message'] =
"Η εργασία επέστρεψε στις εκκρεμότητες.";

redirect();
}

/* ΔΙΑΓΡΑΦΗ ΕΡΓΑΣΙΑΣ */

if ($action === 'delete_task') {

$taskId = (int)($_POST['task_id'] ?? 0);

$stmt = $pdo->prepare(
"DELETE FROM tasks
WHERE id = ? AND user_id = ?"
);

$stmt->execute([$taskId, $userId]);

$_SESSION['message'] =
"Η εργασία διαγράφηκε.";

redirect();
}

/* ΕΠΕΞΕΡΓΑΣΙΑ ΕΡΓΑΣΙΑΣ */

if ($action === 'edit_task') {

$taskId = (int)($_POST['task_id'] ?? 0);
$title = trim($_POST['title'] ?? '');
$description = trim($_POST['description'] ?? '');

if ($title === '' || strlen($title) > 150) {

$_SESSION['message'] =
"Μη έγκυρος τίτλος εργασίας.";

redirect();
}

$stmt = $pdo->prepare(
"UPDATE tasks
SET title = ?, description = ?
WHERE id = ? AND user_id = ?"
);

$stmt->execute([
$title,
$description,
$taskId,
$userId
]);

$_SESSION['message'] =
"Η εργασία ενημερώθηκε.";

redirect();
}
}

$isLoggedIn = isset($_SESSION['user_id']);

$tasks = [];

if ($isLoggedIn) {

$stmt = $pdo->prepare(
"SELECT * FROM tasks
WHERE user_id = ?
ORDER BY created_at DESC"
);

$stmt->execute([$_SESSION['user_id']]);

$tasks = $stmt->fetchAll(PDO::FETCH_ASSOC);
}

$pending = 0;
$completed = 0;

foreach ($tasks as $task) {

if ($task['status'] === 'completed') {
$completed++;
} else {
$pending++;
}
}

$csrf = csrfToken();

?>

<!DOCTYPE html>
<html lang="el">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>Todo List - Διαχείριση Εργασιών</title>

<style>

* {
margin: 0;
padding: 0;
box-sizing: border-box;
}

body {
font-family: Arial, sans-serif;
background: #f1f5f9;
color: #1e293b;
min-height: 100vh;
}

.container {
max-width: 900px;
margin: 40px auto;
padding: 20px;
}

.header {
background: linear-gradient(135deg,#4f46e5,#7c3aed);
color: white;
padding: 30px;
border-radius: 15px;
margin-bottom: 25px;
}

.header h1 {
margin-bottom: 10px;
}

.card {
background: white;
padding: 25px;
border-radius: 15px;
box-shadow: 0 4px 15px rgba(0,0,0,0.06);
margin-bottom: 20px;
}

input, textarea {
width: 100%;
padding: 13px;
border: 1px solid #cbd5e1;
border-radius: 8px;
margin: 10px 0;
font-size: 15px;
}

textarea {
resize: vertical;
min-height: 80px;
}

button {
border: none;
padding: 11px 17px;
border-radius: 8px;
cursor: pointer;
font-size: 14px;
margin: 4px 2px;
}

.primary {
background: #4f46e5;
color: white;
}

.success {
background: #16a34a;
color: white;
}

.danger {
background: #dc2626;
color: white;
}

.secondary {
background: #64748b;
color: white;
}

.message {
background: #dbeafe;
padding: 15px;
border-radius: 8px;
margin-bottom: 20px;
}

.stats {
display: flex;
gap: 15px;
margin-bottom: 20px;
}

.stat {
flex: 1;
padding: 20px;
background: white;
border-radius: 12px;
text-align: center;
}

.stat h2 {
color: #4f46e5;
margin-bottom: 5px;
}

.task {
border: 1px solid #e2e8f0;
padding: 18px;
border-radius: 10px;
margin-top: 15px;
}

.task h3 {
margin-bottom: 8px;
}

.task p {
color: #64748b;
margin-bottom: 10px;
white-space: pre-wrap;
}

.done {
opacity: 0.65;
background: #f0fdf4;
}

.done h3 {
text-decoration: line-through;
}

.logout {
float: right;
}

.auth-form {
max-width: 450px;
margin: auto;
}

.auth-form h2 {
margin-bottom: 15px;
}

.auth-form form {
margin-bottom: 25px;
}

.edit-form {
background: #f8fafc;
padding: 15px;
margin-top: 15px;
border-radius: 8px;
}

small {
color: #64748b;
}

@media(max-width:600px) {

.container {
margin: 15px auto;
}

.stats {
flex-direction: column;
}

.header {
padding: 22px;
}

.logout {
float: none;
display: block;
margin-top: 15px;
}

}

</style>

</head>

<body>

<div class="container">

<?php if ($message): ?>

<div class="message">
<?= e($message) ?>
</div>

<?php endif; ?>


<?php if (!$isLoggedIn): ?>

<!-- ΣΕΛΙΔΑ ΣΥΝΔΕΣΗΣ ΚΑΙ ΕΓΓΡΑΦΗΣ -->

<div class="header">
<h1>📝 Todo List</h1>
<p>Οργάνωσε τις καθημερινές σου εργασίες!</p>
</div>

<div class="card auth-form">

<h2>Σύνδεση χρήστη</h2>

<form method="POST">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="login">

<input
type="text"
name="username"
placeholder="Username"
required>

<input
type="password"
name="password"
placeholder="Password"
required>

<button class="primary" type="submit">
Σύνδεση
</button>

</form>

<hr>

<br>

<h2>Δημιουργία λογαριασμού</h2>

<form method="POST">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="register">

<input
type="text"
name="username"
placeholder="Νέο Username"
minlength="3"
maxlength="50"
pattern="[a-zA-Z0-9_]+"
required>

<input
type="password"
name="password"
placeholder="Νέο Password (τουλάχιστον 8 χαρακτήρες)"
minlength="8"
required>

<button class="success" type="submit">
Εγγραφή
</button>

</form>

</div>


<?php else: ?>

<!-- ΚΕΝΤΡΙΚΗ ΣΕΛΙΔΑ ΕΦΑΡΜΟΓΗΣ -->

<div class="header">

<form method="POST" class="logout">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="logout">

<button class="danger" type="submit">
Αποσύνδεση
</button>

</form>

<h1>📝 Οι εργασίες μου</h1>

<p>
Καλώς ήρθες,
<?= e($_SESSION['username']) ?>!
</p>

</div>


<!-- ΣΤΑΤΙΣΤΙΚΑ -->

<div class="stats">

<div class="stat">

<h2><?= count($tasks) ?></h2>

<p>Σύνολο εργασιών</p>

</div>

<div class="stat">

<h2><?= $pending ?></h2>

<p>Εκκρεμότητες</p>

</div>

<div class="stat">

<h2><?= $completed ?></h2>

<p>Ολοκληρωμένες</p>

</div>

</div>


<!-- ΠΡΟΣΘΗΚΗ ΕΡΓΑΣΙΑΣ -->

<div class="card">

<h2>➕ Νέα εργασία</h2>

<form method="POST">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="add_task">

<input
type="text"
name="title"
placeholder="Τίτλος εργασίας"
maxlength="150"
required>

<textarea
name="description"
placeholder="Περιγραφή εργασίας..."></textarea>

<button class="primary" type="submit">
Προσθήκη εργασίας
</button>

</form>

</div>


<!-- ΛΙΣΤΑ ΕΡΓΑΣΙΩΝ -->

<div class="card">

<h2>📋 Η λίστα μου</h2>

<?php if (empty($tasks)): ?>

<p>Δεν υπάρχουν ακόμα εργασίες.</p>

<?php else: ?>

<?php foreach ($tasks as $task): ?>

<div class="task
<?= $task['status'] === 'completed' ? 'done' : '' ?>">

<h3><?= e($task['title']) ?></h3>

<p><?= e($task['description']) ?></p>

<small>
Ημερομηνία:
<?= e($task['created_at']) ?>
</small>

<br><br>

<?php if ($task['status'] === 'completed'): ?>

<span>✅ Ολοκληρωμένη</span>

<?php else: ?>

<span>⏳ Σε εκκρεμότητα</span>

<?php endif; ?>


<!-- ΟΛΟΚΛΗΡΩΣΗ / ΕΠΑΝΑΦΟΡΑ -->

<form method="POST" style="display:inline">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="task_id"
value="<?= (int)$task['id'] ?>">

<?php if ($task['status'] === 'completed'): ?>

<input type="hidden"
name="action"
value="pending_task">

<button class="secondary">
Επαναφορά
</button>

<?php else: ?>

<input type="hidden"
name="action"
value="complete_task">

<button class="success">
Ολοκλήρωση
</button>

<?php endif; ?>

</form>


<!-- ΔΙΑΓΡΑΦΗ -->

<form method="POST"
style="display:inline"
onsubmit="return confirm('Θέλεις σίγουρα να διαγράψεις την εργασία;')">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="delete_task">

<input type="hidden"
name="task_id"
value="<?= (int)$task['id'] ?>">

<button class="danger">
Διαγραφή
</button>

</form>


<!-- ΕΠΕΞΕΡΓΑΣΙΑ -->

<details style="margin-top:15px">

<summary style="cursor:pointer">
✏️ Επεξεργασία εργασίας
</summary>

<div class="edit-form">

<form method="POST">

<input type="hidden"
name="csrf"
value="<?= e($csrf) ?>">

<input type="hidden"
name="action"
value="edit_task">

<input type="hidden"
name="task_id"
value="<?= (int)$task['id'] ?>">

<input
type="text"
name="title"
value="<?= e($task['title']) ?>"
maxlength="150"
required>

<textarea
name="description"><?= e($task['description']) ?></textarea>

<button class="primary">
Αποθήκευση αλλαγών
</button>

</form>

</div>

</details>

</div>

<?php endforeach; ?>

<?php endif; ?>

</div>

<?php endif; ?>

</div>

</body>
</html>