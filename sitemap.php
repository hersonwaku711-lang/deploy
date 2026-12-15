<?php
$wpConfig = __DIR__ . '/wp-config.php';
if (!file_exists($wpConfig)) die('wp-config.php tidak ditemukan');

$cfg = file_get_contents($wpConfig);
function grab($cfg, $const) {
    if (preg_match("/define\(\s*['\"]" . preg_quote($const) . "['\"]\s*,\s*['\"](.+?)['\"]\s*\)/", $cfg, $m)) {
        return $m[1];
    }
    return null;
}
$DB_NAME = grab($cfg, 'DB_NAME');
$DB_USER = grab($cfg, 'DB_USER');
$DB_PASS = grab($cfg, 'DB_PASSWORD');
$DB_HOST = grab($cfg, 'DB_HOST') ?: 'localhost';

$PREFIX = 'wp_';
if (preg_match('/\$table_prefix\s*=\s*[\'"](.+?)[\'"]\s*;/', $cfg, $m)) {
    $PREFIX = $m[1];
}

$DOMAIN = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http')
        . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost');

$db = new mysqli($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
if ($db->connect_error) die('DB error: ' . $db->connect_error);
$db->set_charset('utf8mb4');

$sql = "SELECT ID, post_title, post_name, post_type, post_modified, post_parent
        FROM {$PREFIX}posts
        WHERE post_status = 'publish'
          AND post_type IN ('page','post')
        ORDER BY post_type, post_title";
$res = $db->query($sql);
$posts = []; $byId = [];
while ($r = $res->fetch_assoc()) { $posts[] = $r; $byId[$r['ID']] = $r; }

function buildUrl($p, $byId, $domain) {
    $domain = rtrim($domain, '/');
    if ($p['post_type'] === 'post') return $domain . '/' . $p['post_name'] . '/';
    $parts = [$p['post_name']]; $parent = $p['post_parent']; $g = 0;
    while ($parent && $g++ < 10 && isset($byId[$parent])) {
        array_unshift($parts, $byId[$parent]['post_name']);
        $parent = $byId[$parent]['post_parent'];
    }
    return $domain . '/' . implode('/', $parts) . '/';
}

$frontId = 0;
$fq = $db->query("SELECT option_value FROM {$PREFIX}options WHERE option_name='page_on_front'");
if ($fq && $row = $fq->fetch_assoc()) $frontId = (int)$row['option_value'];

$urls = [['loc' => $DOMAIN . '/', 'lastmod' => date('Y-m-d'), 'title' => 'Home', 'type' => 'front']];
foreach ($posts as $p) {
    if ($frontId && $p['ID'] == $frontId) continue;
    $urls[] = [
        'loc'     => buildUrl($p, $byId, $DOMAIN),
        'lastmod' => substr($p['post_modified'], 0, 10),
        'title'   => $p['post_title'],
        'type'    => $p['post_type'],
    ];
}

$msg = '';
if (($_POST['save'] ?? '') === '1') {
    $xml  = '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    $xml .= '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n";
    foreach ($urls as $u) {
        $prio = $u['loc'] === rtrim($DOMAIN,'/') . '/' ? '1.0' : '0.8';
        $xml .= "  <url>\n    <loc>" . htmlspecialchars($u['loc']) . "</loc>\n";
        $xml .= "    <lastmod>{$u['lastmod']}</lastmod>\n";
        $xml .= "    <changefreq>monthly</changefreq>\n";
        $xml .= "    <priority>{$prio}</priority>\n  </url>\n";
    }
    $xml .= '</urlset>';
    $msg = file_put_contents(__DIR__ . '/sitemap.xml', $xml) !== false
        ? "✅ sitemap.xml tersimpan (" . count($urls) . " URL)"
        : "❌ Gagal tulis. Cek permission.";
}
?>
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Sitemap</title>
<style>body{font-family:system-ui;max-width:1000px;margin:30px auto;padding:0 20px}
.btn{padding:10px 18px;background:#0066cc;color:#fff;border:0;border-radius:5px;cursor:pointer}
.msg{padding:10px 14px;background:#e7f7ec;color:#0a6b2e;border-radius:5px;margin:15px 0}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:15px}
th,td{padding:7px;border-bottom:1px solid #eee;text-align:left}th{background:#f5f5f5}</style></head><body>
<h1>🗺️ Sitemap Generator</h1>
<p>Domain: <code><?= htmlspecialchars($DOMAIN) ?></code> | DB: <code><?= htmlspecialchars($DB_NAME) ?></code> | Prefix: <code><?= htmlspecialchars($PREFIX) ?></code></p>
<?= $msg ? "<div class='msg'>$msg</div>" : '' ?>
<form method="post"><button class="btn" name="save" value="1">💾 Generate sitemap.xml</button></form>
<?php if (file_exists(__DIR__.'/sitemap.xml')): ?>
<p><a href="sitemap.xml" target="_blank">👁️ Lihat sitemap.xml</a></p>
<?php endif; ?>
<table><tr><th>#</th><th>Tipe</th><th>URL</th><th>Judul</th><th>Lastmod</th></tr>
<?php foreach ($urls as $i => $u): ?>
<tr><td><?= $i+1 ?></td><td><?= $u['type'] ?></td>
<td><a href="<?= htmlspecialchars($u['loc']) ?>" target="_blank"><?= htmlspecialchars($u['loc']) ?></a></td>
<td><?= htmlspecialchars($u['title']) ?></td><td><?= $u['lastmod'] ?></td></tr>
<?php endforeach; ?></table>
</body></html>
