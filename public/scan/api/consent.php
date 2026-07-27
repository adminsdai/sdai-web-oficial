<?php
header('Content-Type: application/json; charset=utf-8');
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/db.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

// Validar sesión de administrador
$session = Auth::getSession();
if (!$session || ($session['role'] ?? '') !== 'admin') {
    http_response_code(401);
    echo json_encode(['error' => 'No autorizado. Se requiere sesión activa de administrador.']);
    exit;
}

$input = json_decode(file_get_contents('php://input'), true) ?: [];
$urlScanned = trim($input['url_scanned'] ?? 'unknown');
$userAgent = trim($input['user_agent'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'));
$policyVersion = trim($input['policy_version'] ?? 'v1.0');

// Obtener IP tras proxy/CDN (Cloudflare)
$ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
if (strpos($ip, ',') !== false) {
    $parts = explode(',', $ip);
    $ip = trim($parts[0]);
}

// Anonimizar IP (ej: 192.168.1.123 -> 192.168.1.***)
$ipParts = explode('.', $ip);
if (count($ipParts) === 4) {
    $ipParts[3] = '***';
    $ip = implode('.', $ipParts);
}

try {
    $db = Database::connect();
    $id = Database::uuidv4();
    $userId = $session['user_id'] ?? 'unknown';

    $stmt = $db->prepare("
        INSERT INTO consent_logs (id, ip_anonymized, user_agent, url_scanned, action, user_id, policy_version)
        VALUES (:id, :ip, :ua, :url, 'AGREED_TO_POLICIES', :uid, :policy)
    ");
    $stmt->execute([
        ':id' => $id,
        ':ip' => $ip,
        ':ua' => $userAgent,
        ':url' => $urlScanned,
        ':uid' => $userId,
        ':policy' => $policyVersion
    ]);

    echo json_encode(['success' => true, 'message' => 'Consent recorded successfully']);
} catch (Exception $e) {
    error_log("Consent recording error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'Failed to record consent']);
}
