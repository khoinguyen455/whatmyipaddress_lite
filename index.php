<?php
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

const CF_IPV4_URL   = 'https://www.cloudflare.com/ips-v4';
const CF_IPV6_URL   = 'https://www.cloudflare.com/ips-v6';
const CF_CACHE_DIR  = __DIR__ . '/cache';
const CF_CACHE_TTL  = 86400; // 24 giờ

// Bật hiển thị lỗi khi debug. Xong nhớ tắt đi.
// ini_set('display_errors', 1);
// error_reporting(E_ALL);

// Danh sách dự phòng, dùng khi không tải được từ Cloudflare
const CF_FALLBACK_IPV4 = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
];

const CF_FALLBACK_IPV6 = [
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
    '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
];

/**
 * Tải danh sách CIDR từ URL, có cache file.
 * Trả về null nếu không tải được và cũng không có cache.
 */
function loadCidrList(string $url, string $cacheFile, int $ttl): ?array {
    $fresh = is_file($cacheFile) && (time() - filemtime($cacheFile)) < $ttl;

    if (!$fresh) {
        $ctx  = stream_context_create(['http' => ['timeout' => 5]]);
        $data = @file_get_contents($url, false, $ctx);
        if ($data !== false && trim($data) !== '') {
            if (!is_dir(dirname($cacheFile))) {
                @mkdir(dirname($cacheFile), 0750, true);
            }
            @file_put_contents($cacheFile, $data, LOCK_EX);
        }
    }

    if (!is_file($cacheFile)) {
        return null;
    }

    $lines = array_filter(array_map('trim', file($cacheFile, FILE_IGNORE_NEW_LINES)));
    return $lines ? array_values($lines) : null;
}

/**
 * Kiểm tra IP có nằm trong CIDR không (IPv4 và IPv6).
 */
function ipInCidr(string $ip, string $cidr): bool {
    $parts  = explode('/', $cidr, 2);
    $subnet = $parts[0];
    $bits   = isset($parts[1]) ? (int) $parts[1] : null;

    $ipBin     = @inet_pton($ip);
    $subnetBin = @inet_pton($subnet);

    if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
        return false;
    }

    $maxBits = strlen($ipBin) * 8;
    if ($bits === null) {
        $bits = $maxBits;
    }
    if ($bits < 0 || $bits > $maxBits) {
        return false;
    }

    $fullBytes = intdiv($bits, 8);
    $remainder = $bits % 8;

    if (substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
        return false;
    }
    if ($remainder === 0) {
        return true;
    }

    $mask = (~(0xFF >> $remainder)) & 0xFF;
    return (ord($ipBin[$fullBytes]) & $mask) === (ord($subnetBin[$fullBytes]) & $mask);
}

/**
 * Kiểm tra IP có thuộc Cloudflare không.
 */
function isCloudflareIp(string $ip, array $ipv4Ranges, array $ipv6Ranges): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $ranges = $ipv4Ranges;
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $ranges = $ipv6Ranges;
    } else {
        return false;
    }

    foreach ($ranges as $cidr) {
        if (ipInCidr($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

/**
 * Trả về IP hợp lệ đã trim, hoặc null.
 */
function validIp(?string $ip): ?string {
    if ($ip === null) {
        return null;
    }
    $ip = trim($ip);
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
}

/**
 * Lấy IP client an toàn.
 * Chỉ tin CF-Connecting-IP khi REMOTE_ADDR thuộc dải Cloudflare.
 */
function getClientIp(): string {
    $remoteAddr = validIp($_SERVER['REMOTE_ADDR'] ?? null) ?? '0.0.0.0';

    $v4 = loadCidrList(CF_IPV4_URL, CF_CACHE_DIR . '/cf-ips-v4.txt', CF_CACHE_TTL) ?? CF_FALLBACK_IPV4;
    $v6 = loadCidrList(CF_IPV6_URL, CF_CACHE_DIR . '/cf-ips-v6.txt', CF_CACHE_TTL) ?? CF_FALLBACK_IPV6;

    if ($remoteAddr !== '0.0.0.0' && isCloudflareIp($remoteAddr, $v4, $v6)) {
        $cfIp = validIp($_SERVER['HTTP_CF_CONNECTING_IP'] ?? null);
        if ($cfIp !== null) {
            return $cfIp;
        }
    }

    return $remoteAddr;
}

echo getClientIp();
