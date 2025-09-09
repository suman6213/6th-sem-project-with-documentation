<?php
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Display success message
if (isset($_SESSION['success_alert'])) {
    echo '<div class="alert alert-success">' . $_SESSION['success_alert'] . '</div>';
    unset($_SESSION['success_alert']);
}

// Display error message
if (isset($_SESSION['error_alert'])) {
    echo '<div class="alert alert-danger">' . $_SESSION['error_alert'] . '</div>';
    unset($_SESSION['error_alert']);
}
?>

<style>
    .alert {
    padding: 10px 15px;
    margin: 10px 0;
    border-radius: 5px;
    font-weight: bold;
}

.alert-success {
    background-color: #d4edda;
    color: #155724;
    border: 1px solid #c3e6cb;
}

.alert-danger {
    background-color: #f8d7da;
    color: #721c24;
    border: 1px solid #f5c6cb;
}

</style>

<?php
// ---------------- Rate Limiting Configuration ----------------
define("MAX_LOGIN_ATTEMPTS", 3); 
define("LOGIN_ATTEMPTS_TIME_WINDOW", 60); 

// ---------------- Authentication ----------------
function checkAuth($isAdminRequired)
{
    if (!isset($_SESSION['user_id'])) {
        header('Location: index.php?page=login');
        exit;
    }
    if ($isAdminRequired && !isAdmin($_SESSION['user_id'])) {
        header('Location: index.php?page=user_dashboard');
        exit;
    }
}

function isAdmin($userId)
{
    global $conn;
    $sql = "SELECT id FROM admins WHERE id = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_num_rows($result) > 0;
}

// ---------------- Login / Register ----------------
function loginUser($username, $password)
{
    global $conn;
    $ip_address = $_SERVER['REMOTE_ADDR'];

    if (isLoginAttemptBlocked($ip_address)) {
        header('Location: index.php?page=login');
        exit;
    }

    $sql = "SELECT id, username, password FROM users WHERE username = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $user = mysqli_fetch_assoc($result);

    if ($user && password_verify($password, $user['password'])) {
        resetLoginAttempts($ip_address);
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['is_admin'] = false;
        $_SESSION['success_alert'] = 'Login successful!';
        header('Location: index.php?page=user_dashboard');
        exit;
    } else {
        logFailedLoginAttempt($ip_address);
        $_SESSION['error_alert'] = 'Invalid username or password.';
        header('Location: index.php?page=login');
        exit;
    }
}

function adminLoginUser($username, $password)
{
    global $conn;
    $ip_address = $_SERVER['REMOTE_ADDR'];

    if (isLoginAttemptBlocked($ip_address)) {
        header('Location: index.php?page=admin_login');
        exit;
    }

    $sql = "SELECT id, username, password FROM admins WHERE username = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $admin = mysqli_fetch_assoc($result);

    if ($admin && password_verify($password, $admin['password'])) {
        resetLoginAttempts($ip_address);
        $_SESSION['user_id'] = $admin['id'];
        $_SESSION['username'] = $admin['username'];
        $_SESSION['is_admin'] = true;
        $_SESSION['success_alert'] = 'Admin login successful!';
        header('Location: index.php?page=admin_dashboard');
        exit;
    } else {
        logFailedLoginAttempt($ip_address);
        $_SESSION['error_alert'] = 'Invalid admin username or password.';
        header('Location: index.php?page=admin_login');
        exit;
    }
}

function registerUser($username, $password)
{
    global $conn;
    $username = mysqli_real_escape_string($conn, trim($username));
    
    $sql_check_user = "SELECT username FROM users WHERE username = ? UNION ALL SELECT username FROM admins WHERE username = ?";
    $stmt_check = mysqli_prepare($conn, $sql_check_user);
    mysqli_stmt_bind_param($stmt_check, "ss", $username, $username);
    mysqli_stmt_execute($stmt_check);
    $result = mysqli_stmt_get_result($stmt_check);

    if (mysqli_num_rows($result) > 0) {
        $_SESSION['error_alert'] = 'Username already exists.';
        header('Location: index.php?page=register');
        exit;
    }

    $hashed_password = password_hash($password, PASSWORD_DEFAULT);

    $sql_insert = "INSERT INTO users (username, password) VALUES (?, ?)";
    $stmt_insert = mysqli_prepare($conn, $sql_insert);
    mysqli_stmt_bind_param($stmt_insert, "ss", $username, $hashed_password);

    if (mysqli_stmt_execute($stmt_insert)) {
        $_SESSION['success_alert'] = 'Registration successful! Please log in.';
        header('Location: index.php?page=login');
        exit;
    } else {
        $_SESSION['error_alert'] = 'Registration failed.';
        header('Location: index.php?page=register');
        exit;
    }
}

function logoutUser()
{
    session_destroy();
    header("Location: index.php?page=login");
    exit;
}

// ---------------- Admin User Management ----------------
function createUser($username, $password, $isAdmin)
{
    global $conn;
    checkAuth(true);

    $sql_check = "SELECT username FROM users WHERE username = ? UNION ALL SELECT username FROM admins WHERE username = ?";
    $stmt_check = mysqli_prepare($conn, $sql_check);
    mysqli_stmt_bind_param($stmt_check, "ss", $username, $username);
    mysqli_stmt_execute($stmt_check);
    $result = mysqli_stmt_get_result($stmt_check);

    if (mysqli_num_rows($result) > 0) {
        $_SESSION['error_alert'] = 'Username already exists.';
    } else {
        $hashed_password = password_hash($password, PASSWORD_DEFAULT);
        if ($isAdmin) {
            $sql = "INSERT INTO admins (username, password) VALUES (?, ?)";
        } else {
            $sql = "INSERT INTO users (username, password) VALUES (?, ?)";
        }
        $stmt_insert = mysqli_prepare($conn, $sql);
        mysqli_stmt_bind_param($stmt_insert, "ss", $username, $hashed_password);

        if (mysqli_stmt_execute($stmt_insert)) {
            $_SESSION['success_alert'] = 'User created successfully!';
        } else {
            $_SESSION['error_alert'] = 'Failed to create user.';
        }
    }
    header('Location: index.php?page=admin_dashboard');
    exit;
}

function deleteUser($userId)
{
    global $conn;
    checkAuth(true);
    $userId = (int)$userId;
    
    $sql_delete = "DELETE FROM users WHERE id = ?";
    $stmt_delete = mysqli_prepare($conn, $sql_delete);
    mysqli_stmt_bind_param($stmt_delete, "i", $userId);

    if (mysqli_stmt_execute($stmt_delete)) {
        $_SESSION['success_alert'] = 'User deleted successfully.';
    } else {
        $_SESSION['error_alert'] = 'Failed to delete user.';
    }
    header('Location: index.php?page=admin_dashboard');
    exit;
}

function getAllUsers()
{
    global $conn;
    $sql = "SELECT id, username, balance FROM users";
    $result = mysqli_query($conn, $sql);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function searchUsers($keyword)
{
    global $conn;
    $keyword = '%' . trim($keyword) . '%';
    
    $sql = "SELECT id, username, balance FROM users WHERE username LIKE ? ORDER BY username ASC";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "s", $keyword);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function findUserById($id)
{
    global $conn;
    $id = (int)$id;
    $sql = "SELECT id, username, password, balance FROM users WHERE id = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $id);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_assoc($result);
}

// ---------------- Admin: Count All Transactions ----------------
function countAllTransactions()
{
    global $conn;
    $sql = "SELECT COUNT(*) as total FROM transactions";
    $result = mysqli_query($conn, $sql);
    $row = mysqli_fetch_assoc($result);
    return $row['total'];
}

// ---------------- Admin: Get All Transactions with Pagination ----------------
function getAllTransactionsWithPagination($limit = 10, $offset = 0)
{
    global $conn;
    $limit = (int)$limit;
    $offset = (int)$offset;
    
    $sql = "SELECT t.*, 
                   s.username AS sender_username, 
                   r.username AS receiver_username
            FROM transactions t
            LEFT JOIN users s ON t.sender_id = s.id
            LEFT JOIN users r ON t.receiver_id = r.id
            ORDER BY t.transaction_date DESC
            LIMIT ? OFFSET ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "ii", $limit, $offset);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

// ---------------- Transactions ----------------
function transferMoney($senderId, $receiverUsername, $amount, $password)
{
    global $conn;
    checkAuth(false);
    $senderId = (int)$senderId;
    $amount = floatval($amount);

    if ($amount <= 0) {
        $_SESSION['error_alert'] = 'Invalid transfer amount.';
        header('Location: index.php?page=user_dashboard');
        exit;
    }

    $sender = findUserById($senderId);
    if (!$sender || !password_verify($password, $sender['password'])) {
        $_SESSION['error_alert'] = 'Invalid password for transfer.';
        header('Location: index.php?page=user_dashboard');
        exit;
    }

    $sql_receiver = "SELECT id, username FROM users WHERE username = ?";
    $stmt_receiver = mysqli_prepare($conn, $sql_receiver);
    mysqli_stmt_bind_param($stmt_receiver, "s", $receiverUsername);
    mysqli_stmt_execute($stmt_receiver);
    $result_receiver = mysqli_stmt_get_result($stmt_receiver);
    $receiver = mysqli_fetch_assoc($result_receiver);

    if (!$receiver) {
        $_SESSION['error_alert'] = 'Receiver not found.';
        header('Location: index.php?page=user_dashboard');
        exit;
    }

    if ($sender['id'] === $receiver['id']) {
        $_SESSION['error_alert'] = 'You cannot send money to yourself.';
        header('Location: index.php?page=user_dashboard');
        exit;
    }

    if ($sender['balance'] < $amount) {
        $_SESSION['error_alert'] = 'Insufficient balance.';
        header('Location: index.php?page=user_dashboard');
        exit;
    }
    
    mysqli_begin_transaction($conn);
    try {
        $sql_sender_update = "UPDATE users SET balance = balance - ? WHERE id = ?";
        $stmt_sender = mysqli_prepare($conn, $sql_sender_update);
        mysqli_stmt_bind_param($stmt_sender, "di", $amount, $senderId);
        mysqli_stmt_execute($stmt_sender);

        $sql_receiver_update = "UPDATE users SET balance = balance + ? WHERE id = ?";
        $stmt_receiver_update = mysqli_prepare($conn, $sql_receiver_update);
        mysqli_stmt_bind_param($stmt_receiver_update, "di", $amount, $receiver['id']);
        mysqli_stmt_execute($stmt_receiver_update);

        $sql_transaction = "INSERT INTO transactions (sender_id, receiver_id, amount) VALUES (?, ?, ?)";
        $stmt_transaction = mysqli_prepare($conn, $sql_transaction);
        mysqli_stmt_bind_param($stmt_transaction, "iid", $senderId, $receiver['id'], $amount);
        mysqli_stmt_execute($stmt_transaction);

        addNotification($senderId, "You sent NRS $amount to {$receiverUsername}");
        addNotification($receiver['id'], "You received NRS $amount from {$sender['username']}");

        mysqli_commit($conn);
        $_SESSION['success_alert'] = 'Money transferred successfully.';
    } catch (Exception $e) {
        mysqli_rollback($conn);
        $_SESSION['error_alert'] = 'Transaction failed.';
    }

    header('Location: index.php?page=user_dashboard');
    exit;
}

function getTransactionsForUser($userId)
{
    global $conn;
    $userId = (int)$userId;
    $sql = "SELECT t.*, s.username AS sender_username, r.username AS receiver_username
            FROM transactions t
            JOIN users s ON t.sender_id = s.id
            JOIN users r ON t.receiver_id = r.id
            WHERE t.sender_id = ? OR t.receiver_id = ?
            ORDER BY t.transaction_date DESC";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "ii", $userId, $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function bubbleSortTransactions($transactions, $key, $order = 'asc')
{
    $n = count($transactions);
    for ($i = 0; $i < $n - 1; $i++) {
        for ($j = 0; $j < $n - $i - 1; $j++) {
            $value1 = ($key === 'transaction_date') ? strtotime($transactions[$j][$key]) : $transactions[$j][$key];
            $value2 = ($key === 'transaction_date') ? strtotime($transactions[$j + 1][$key]) : $transactions[$j + 1][$key];
            if (($order === 'asc' && $value1 > $value2) || ($order === 'desc' && $value1 < $value2)) {
                $tmp = $transactions[$j];
                $transactions[$j] = $transactions[$j + 1];
                $transactions[$j + 1] = $tmp;
            }
        }
    }
    return $transactions;
}

// ---------------- Rate Limiting ----------------
function isLoginAttemptBlocked($ip_address)
{
    global $conn;

    $sql_check = "SELECT attempts, last_attempt, NOW() as db_now FROM login_attempts WHERE ip_address = ?";
    $stmt_check = mysqli_prepare($conn, $sql_check);
    mysqli_stmt_bind_param($stmt_check, "s", $ip_address);
    mysqli_stmt_execute($stmt_check);
    $result = mysqli_stmt_get_result($stmt_check);
    $attempt = mysqli_fetch_assoc($result);

    if ($attempt) {
        $db_now = new DateTime($attempt['db_now']);
        $last_attempt_time = new DateTime($attempt['last_attempt']);
        $time_diff = $db_now->getTimestamp() - $last_attempt_time->getTimestamp();

        if ($attempt['attempts'] >= MAX_LOGIN_ATTEMPTS && $time_diff < LOGIN_ATTEMPTS_TIME_WINDOW) {
            $remaining = LOGIN_ATTEMPTS_TIME_WINDOW - $time_diff;
            $_SESSION['error_alert'] = "Too many failed login attempts. Please wait <span id='countdown'>{$remaining}</span> seconds.";
            $_SESSION['login_block_remaining'] = $remaining;
            return true;
        }
    }
    return false;
}


function logFailedLoginAttempt($ip_address)
{
    global $conn;
    $sql_upsert = "INSERT INTO login_attempts (ip_address, attempts, last_attempt)
                   VALUES (?, 1, NOW())
                   ON DUPLICATE KEY UPDATE attempts = attempts + 1, last_attempt = NOW()";
    $stmt_upsert = mysqli_prepare($conn, $sql_upsert);
    mysqli_stmt_bind_param($stmt_upsert, "s", $ip_address);
    mysqli_stmt_execute($stmt_upsert);
}

function resetLoginAttempts($ip_address)
{
    global $conn;
    $sql_reset = "DELETE FROM login_attempts WHERE ip_address = ?";
    $stmt_reset = mysqli_prepare($conn, $sql_reset);
    mysqli_stmt_bind_param($stmt_reset, "s", $ip_address);
    mysqli_stmt_execute($stmt_reset);
}

// ---------------- Profile Updates ----------------
function requestProfileUpdate($userId, $newUsername, $newPassword = null)
{
    global $conn;
    checkAuth(false);
    $hashedPassword = $newPassword ? password_hash(trim($newPassword), PASSWORD_DEFAULT) : null;

    $sql = "INSERT INTO profile_update_requests (user_id, new_username, new_password, status) 
             VALUES (?, ?, ?, 'pending')";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "iss", $userId, $newUsername, $hashedPassword);
    mysqli_stmt_execute($stmt);

    $_SESSION['success_alert'] = 'Profile update request submitted.';
    header('Location: index.php?page=user_dashboard');
    exit;
}

function getUserProfileUpdateRequests($userId)
{
    global $conn;
    checkAuth(false);
    $query = "SELECT * FROM profile_update_requests WHERE user_id = ?";
    $stmt = mysqli_prepare($conn, $query);
    mysqli_stmt_bind_param($stmt, "i", $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function getPendingProfileUpdateRequests()
{
    global $conn;
    checkAuth(true);
    $sql = "SELECT pur.id, u.username, pur.new_username
            FROM profile_update_requests pur
            JOIN users u ON pur.user_id = u.id
            WHERE pur.status = 'pending'";
    $result = mysqli_query($conn, $sql);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function acceptProfileUpdateRequest($requestId)
{
    global $conn;
    checkAuth(true);
    $requestId = (int)$requestId;

    $sql = "SELECT * FROM profile_update_requests WHERE id = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $requestId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $request = mysqli_fetch_assoc($result);

    if ($request) {
        $userId = (int)$request['user_id'];
        $newUsername = $request['new_username'];
        $newPassword = $request['new_password'];

        mysqli_begin_transaction($conn);
        try {
            $updateSql = "UPDATE users SET username = ?";
            if ($newPassword) {
                $updateSql .= ", password = ?";
            }
            $updateSql .= " WHERE id = ?";
            $stmt = mysqli_prepare($conn, $updateSql);

            if ($newPassword) {
                mysqli_stmt_bind_param($stmt, "ssi", $newUsername, $newPassword, $userId);
            } else {
                mysqli_stmt_bind_param($stmt, "si", $newUsername, $userId);
            }
            mysqli_stmt_execute($stmt);

            $sql_status = "UPDATE profile_update_requests SET status = 'accepted' WHERE id = ?";
            $stmt_status = mysqli_prepare($conn, $sql_status);
            mysqli_stmt_bind_param($stmt_status, "i", $requestId);
            mysqli_stmt_execute($stmt_status);

            addNotification($userId, "Your profile update request has been accepted. New username: $newUsername");

            mysqli_commit($conn);
            $_SESSION['success_alert'] = 'Profile update request accepted.';
        } catch (Exception $e) {
            mysqli_rollback($conn);
            $_SESSION['error_alert'] = 'Failed to accept request.';
        }
    }
    header('Location: index.php?page=admin_dashboard');
    exit;
}

function rejectProfileUpdateRequest($requestId)
{
    global $conn;
    checkAuth(true);
    $requestId = (int)$requestId;

    $sql = "UPDATE profile_update_requests SET status = 'rejected' WHERE id = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $requestId);
    if (mysqli_stmt_execute($stmt)) {
        $_SESSION['success_alert'] = 'Profile update request rejected.';
    } else {
        $_SESSION['error_alert'] = 'Failed to reject request.';
    }
    header('Location: index.php?page=admin_dashboard');
    exit;
}

// ---------------- Notifications ----------------
function addNotification($userId, $message)
{
    global $conn;
    $userId = (int)$userId;
    $sql = "INSERT INTO notifications (user_id, message, is_read) VALUES (?, ?, 0)";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "is", $userId, $message);
    mysqli_stmt_execute($stmt);
}

function getUserNotifications($userId)
{
    global $conn;
    checkAuth(false);
    $sql = "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    return mysqli_fetch_all($result, MYSQLI_ASSOC);
}

function getUnreadNotificationCount($userId)
{
    global $conn;
    $query = "SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND is_read = 0";
    $stmt = mysqli_prepare($conn, $query);
    mysqli_stmt_bind_param($stmt, "i", $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_assoc($result);
    return $row['count'];
}

function markNotificationsAsRead($notificationId)
{
    global $conn;
    $notificationId = (int)$notificationId;
    $sql = "UPDATE notifications SET is_read = 1 WHERE id = ?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "i", $notificationId);
    mysqli_stmt_execute($stmt);
}
