<?php
namespace app\common;

/**
 * 安全工具类
 * 
 * 提供安全相关的辅助方法，包括 URL 验证、IP 获取、令牌生成、错误信息脱敏等
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class SecurityHelper
{
    /**
     * 验证 URL 是否在白名单中（防止开放重定向）
     * 
     * 只允许相对路径或配置的可信域名进行重定向
     * 防止攻击者利用重定向功能进行钓鱼攻击
     * 
     * @param string $url 待验证的 URL
     * @return bool 是否为安全的重定向 URL
     * 
     * Requirement 8.3
     */
    public static function isValidRedirectUrl($url): bool
    {
        // 空 URL 不允许
        if (empty($url)) {
            return false;
        }
        
        // 允许相对路径（以 / 开头但不是 // 开头）
        // 例如：/admin/index、/shop/goods/list
        if (strpos($url, '/') === 0 && strpos($url, '//') !== 0) {
            return true;
        }
        
        // 解析 URL
        $parsed = parse_url($url);
        
        // 如果没有 host，说明是相对路径，允许
        if (!isset($parsed['host'])) {
            return true;
        }
        
        // 从配置加载允许的重定向域名白名单
        $allowedHosts = config('security.allowed_redirect_hosts', []);
        
        // 检查域名是否在白名单中
        return in_array($parsed['host'], $allowedHosts, true);
    }

    /**
     * 安全获取客户端 IP 地址
     * 
     * 优先使用不可伪造的 REMOTE_ADDR，只有在配置了可信代理时才使用 X-Forwarded-For
     * 防止 IP 地址欺骗攻击
     * 
     * @return string 客户端 IP 地址
     * 
     * Requirement 10.2
     */
    public static function getClientIp(): string
    {
        // 优先使用 REMOTE_ADDR，因为它不可伪造
        $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        
        // 从配置加载可信代理列表
        $trustedProxies = config('security.trusted_proxies', []);
        
        // 只有当请求来自可信代理时，才使用 X-Forwarded-For
        if (!empty($trustedProxies) && in_array($ip, $trustedProxies, true)) {
            $forwardedFor = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
            
            if ($forwardedFor) {
                // X-Forwarded-For 可能包含多个 IP（客户端IP, 代理1IP, 代理2IP）
                // 取第一个 IP 作为真实客户端 IP
                $ips = explode(',', $forwardedFor);
                $clientIp = trim($ips[0]);
                
                // 验证 IP 格式是否有效
                if (filter_var($clientIp, FILTER_VALIDATE_IP)) {
                    $ip = $clientIp;
                }
            }
        }
        
        // 最终验证 IP 格式
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }

    /**
     * 生成安全的随机令牌
     * 
     * 使用加密安全的随机字节生成器，适用于 CSRF Token、API Token 等场景
     * 
     * @param int $length 令牌长度（字节数，默认 32 字节 = 64 个十六进制字符）
     * @return string 十六进制格式的随机令牌
     * 
     * Requirement 12.3
     */
    public static function generateToken($length = 32): string
    {
        // 使用 random_bytes 生成加密安全的随机字节
        // 转换为十六进制字符串，方便存储和传输
        return bin2hex(random_bytes($length));
    }

    /**
     * 脱敏错误信息（移除敏感信息）
     * 
     * 在生产环境中，错误信息可能包含敏感的系统信息（文件路径、IP 地址、SQL 语句等）
     * 此方法移除这些敏感信息，防止信息泄露
     * 
     * @param string $message 原始错误信息
     * @return string 脱敏后的错误信息
     * 
     * Requirements: 12.1, 12.2, 12.3
     */
    public static function sanitizeErrorMessage($message): string
    {
        if (empty($message)) {
            return $message;
        }
        
        // 1. 移除 Windows 文件路径（如 C:\www\project\app\controller\Index.php）
        // Requirement 12.2
        $message = preg_replace('/[A-Za-z]:\\\\[^\s:]+/', '[PATH]', $message);
        
        // 2. 移除 Linux/Unix 文件路径（如 /var/www/html/app/controller/Index.php）
        // Requirement 12.2
        $message = preg_replace('/\/[^\s:]+\/[^\s:]+/', '[PATH]', $message);
        
        // 3. 移除 IPv4 地址（如 192.168.1.100）
        // Requirement 12.1
        $message = preg_replace('/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/', '[IP]', $message);
        
        // 4. 移除 IPv6 地址（如 2001:0db8:85a3:0000:0000:8a2e:0370:7334）
        // Requirement 12.1
        $message = preg_replace('/\b([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/', '[IP]', $message);
        
        // 5. 移除 SQL 语句（SELECT、INSERT、UPDATE、DELETE 等）
        // Requirement 12.3
        $message = preg_replace('/\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE)\s+.+?(FROM|INTO|SET|TABLE|WHERE|VALUES)\s+/i', '[SQL] ', $message);
        
        // 6. 移除数据库表名（如 think_member、think_order）
        // Requirement 12.3
        $message = preg_replace('/\bthink_\w+\b/', '[TABLE]', $message);
        
        // 7. 移除数据库连接信息（如 mysql:host=localhost;dbname=shop）
        $message = preg_replace('/mysql:host=[^;]+;dbname=[^\s]+/', '[DB_CONNECTION]', $message);
        
        // 8. 移除端口号（如 :3306、:8080）
        $message = preg_replace('/:\d{2,5}\b/', ':[PORT]', $message);
        
        return $message;
    }

    /**
     * 验证请求来源是否合法（防止 SSRF 攻击）
     * 
     * 检查 URL 是否指向内网地址或本地地址，防止服务器端请求伪造攻击
     * 
     * @param string $url 待验证的 URL
     * @return bool 是否为安全的外部 URL
     */
    public static function isValidExternalUrl($url): bool
    {
        // 解析 URL
        $parsed = parse_url($url);
        
        if (!isset($parsed['host'])) {
            return false;
        }
        
        $host = $parsed['host'];
        
        // 解析主机名为 IP 地址
        $ip = gethostbyname($host);
        
        // 如果无法解析，拒绝
        if ($ip === $host && !filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        
        // 检查是否为内网 IP
        if (self::isPrivateIp($ip)) {
            return false;
        }
        
        return true;
    }

    /**
     * 判断 IP 是否为内网地址
     * 
     * @param string $ip IP 地址
     * @return bool 是否为内网 IP
     */
    public static function isPrivateIp($ip): bool
    {
        // 使用 PHP 内置函数检查是否为私有 IP
        return !filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
    }

    /**
     * 安全的字符串比较（防止时序攻击）
     * 
     * 使用恒定时间比较算法，防止通过响应时间推测密钥
     * 
     * @param string $known 已知的正确值
     * @param string $user 用户提供的值
     * @return bool 是否相等
     */
    public static function timingSafeEquals($known, $user): bool
    {
        // PHP 5.6+ 提供了 hash_equals 函数
        if (function_exists('hash_equals')) {
            return hash_equals($known, $user);
        }
        
        // 降级方案：手动实现恒定时间比较
        if (strlen($known) !== strlen($user)) {
            return false;
        }
        
        $result = 0;
        for ($i = 0; $i < strlen($known); $i++) {
            $result |= ord($known[$i]) ^ ord($user[$i]);
        }
        
        return $result === 0;
    }

    /**
     * 生成安全的文件名
     * 
     * 移除文件名中的危险字符，防止目录遍历攻击
     * 
     * @param string $filename 原始文件名
     * @return string 安全的文件名
     */
    public static function sanitizeFilename($filename): string
    {
        // 移除路径分隔符
        $filename = str_replace(['/', '\\', '..'], '', $filename);
        
        // 只保留字母、数字、下划线、连字符、点号
        $filename = preg_replace('/[^a-zA-Z0-9_\-\.]/', '', $filename);
        
        // 限制文件名长度
        if (strlen($filename) > 255) {
            $filename = substr($filename, 0, 255);
        }
        
        return $filename;
    }

    /**
     * 验证 Content-Type 是否匹配实际内容
     * 
     * @param string $content 响应内容
     * @param string $declaredType 声明的 Content-Type
     * @return bool 是否匹配
     */
    public static function validateContentType($content, $declaredType): bool
    {
        // 检测 JSON
        if (strpos($declaredType, 'application/json') !== false) {
            json_decode($content);
            return json_last_error() === JSON_ERROR_NONE;
        }
        
        // 检测 HTML
        if (strpos($declaredType, 'text/html') !== false) {
            return strpos(trim($content), '<!DOCTYPE') === 0 || 
                   strpos(trim($content), '<html') === 0;
        }
        
        // 其他类型默认通过
        return true;
    }
}
