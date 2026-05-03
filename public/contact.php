<?php
/**
 * SDAI Chile - Contact Form Handler
 * Agnostic PHP script for sending emails without third-party services.
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Accept');

// Handle preflight OPTIONS request
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Get JSON data from fetch
    $json = file_get_contents('php://input');
    $data = json_decode($json, true);

    // If not JSON, try regular POST (for traditional form submits)
    if (!$data) {
        $data = $_POST;
    }

    $name = strip_tags(trim($data['name'] ?? ''));
    $email = filter_var(trim($data['email'] ?? ''), FILTER_SANITIZE_EMAIL);
    $message = strip_tags(trim($data['message'] ?? ''));

    if (empty($name) || empty($email) || empty($message)) {
        http_response_code(400);
        echo json_encode(['status' => 'error', 'message' => 'Todos los campos son obligatorios.']);
        exit;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        http_response_code(400);
        echo json_encode(['status' => 'error', 'message' => 'Email no válido.']);
        exit;
    }

    // Email Configuration
    $to = "contacto@sdaichile.com"; // User's email
    $subject = "Nuevo mensaje de contacto: $name";
    
    $email_content = "Has recibido un nuevo mensaje desde la web SDAI Chile.\n\n";
    $email_content .= "Nombre: $name\n";
    $email_content .= "Email: $email\n\n";
    $email_content .= "Mensaje:\n$message\n";

    $headers = "From: webmaster@sdaichile.com\r\n";
    $headers .= "Reply-To: $email\r\n";
    $headers .= "X-Mailer: PHP/" . phpversion();

    // Send email
    // NOTE: On Windows, ensure SMTP is configured in php.ini
    if (mail($to, $subject, $email_content, $headers)) {
        echo json_encode(['status' => 'success', 'message' => 'Mensaje enviado correctamente.']);
    } else {
        // Fallback for local testing: Log to a file if mail() is not configured
        $log_file = __DIR__ . '/contact_logs.txt';
        $log_entry = "--- " . date('Y-m-d H:i:s') . " ---\n" . $email_content . "\n";
        file_put_contents($log_file, $log_entry, FILE_APPEND);
        
        echo json_encode([
            'status' => 'success', 
            'message' => 'Mensaje procesado (Simulado localmente). El correo se guardó en contact_logs.txt ya que mail() no está configurado.'
        ]);
    }
} else {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Método no permitido.']);
}
