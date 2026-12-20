<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/WebsiteHealthAuditor.php';

use Milanjankovi\WebsiteHealthAuditor\WebsiteHealthAuditor;

$targetUrl = $_GET['url'] ?? 'https://majstormilan.rs';
$auditor   = new WebsiteHealthAuditor(timeoutSeconds: 10);

try {
    $report = $auditor->audit($targetUrl);

    if (PHP_SAPI === 'cli' || ($_GET['format'] ?? '') === 'json') {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . PHP_EOL;
        exit;
    }
} catch (\Throwable $e) {
    $error = $e->getMessage();
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Website Health Auditor - Example</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; padding: 30px; }
        .box { max-width: 820px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 24px; border: 1px solid #334155; }
        .badge { display: inline-block; padding: 6px 14px; border-radius: 999px; font-weight: 700; background: #10b981; color: #052e16; }
        pre { background: #020617; color: #38bdf8; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 13px; }
        form { display: flex; gap: 10px; margin-bottom: 20px; }
        input { flex: 1; padding: 10px 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; }
        button { padding: 10px 18px; border-radius: 8px; border: none; background: #3b82f6; color: #fff; font-weight: 600; cursor: pointer; }
    </style>
</head>
<body>
<div class="box">
    <h2>WebsiteHealthAuditor — Live Example</h2>
    <form method="get">
        <input type="text" name="url" value="<?= htmlspecialchars($targetUrl) ?>" placeholder="https://example.com" required>
        <button type="submit">Run Audit</button>
    </form>

    <?php if (!empty($error)): ?>
        <p style="color: #f87171;"><strong>Error:</strong> <?= htmlspecialchars($error) ?></p>
    <?php else: ?>
        <p>
            <strong>Overall Score:</strong>
            <span class="badge">Grade <?= htmlspecialchars($report['grade']) ?> (<?= (int)$report['score'] ?>/100)</span>
        </p>
        <pre><?= htmlspecialchars(json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) ?></pre>
    <?php endif; ?>
</div>
</body>
</html>
