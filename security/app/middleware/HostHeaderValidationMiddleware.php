<?php
namespace app\middleware;

/**
 * Host Header 验证中间件
 * 
 * 防止 Host Header 注入攻击
 * - 密码重置链接投毒
 * - 缓存投毒
 * - SSRF 攻击
 * - 开放重定向
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class HostHeaderValidationMiddleware
{
    /**
     * 允许的主机白名单
     * 
     * @var array
     */
    protected $allowedHosts = [];

    /**
     * 是否启用严格模式
     * 
     * @var bool
     */
    protected $strictMode = true;

    /**
     * 构造函数
     */
    public function __construct()
    {
        // 从配置文件加载允许的主机列表
        $this->allowedHosts = config('security.allowed_hosts', []);
        $this->strictMode = config('security.host_strict_mode', true);
    }

    /**
     * 处理请求
     * 
     * @param \think\Request $request
     * @param \Closure $next
     * @return \think\Response
     */
    public function handle($request, \Closure $next)
    {
        $host = $request->host();
        
        // 1. 验证 Host 头格式
        if (!$this->isValidHostFormat($host)) {
            $this->logSecurityEvent('Invalid Host header format', $request, $host);
            
            return json([
                'code' => 400,
                'msg' => 'Invalid Host header'
            ], 400);
        }
        
        // 2. 检查 Host 是否在白名单中
        if ($this->strictMode && !$this->isAllowedHost($host)) {
            $this->logSecurityEvent('Host header not in whitelist', $request, $host);
            
            return json([
                'code' => 403,
                'msg' => 'Forbidden: Invalid Host'
            ], 403);
        }
        
        // 3. 检查端口注入
        if ($this->hasPortInjection($host)) {
            $this->logSecurityEvent('Port injection attempt in Host header', $request, $host);
            
            return json([
                'code' => 400,
                'msg' => 'Invalid Host header'
            ], 400);
        }
        
        // 4. 规范化 Host 头（移除多余的端口号）
        $normalizedHost = $this->normalizeHost($host, $request);
        
        // 5. 将规范化后的 Host 存储到请求属性中
        $request->normalized_host = $normalizedHost;
        
        return $next($request);
    }

    /**
     * 验证 Host 头格式
     * 
     * @param string $host
     * @return bool
     */
    protected function isValidHostFormat($host): bool
    {
        if (empty($host)) {
            return false;
        }

        // 检查是否包含非法字符
        // Host 应该只包含：字母、数字、点、连字符、冒号（端口）、中括号（IPv6）
        if (!preg_match('/^[a-zA-Z0-9.\-:\[\]]+$/', $host)) {
            return false;
        }

        // 分离主机名和端口
        $parts = $this->parseHost($host);
        $hostname = $parts['hostname'];
        $port = $parts['port'];

        // 验证主机名格式
        if (!$this->isValidHostname($hostname)) {
            return false;
        }

        // 验证端口号
        if ($port !== null && !$this->isValidPort($port)) {
            return false;
        }

        return true;
    }

    /**
     * 验证主机名格式
     * 
     * @param string $hostname
     * @return bool
     */
    protected function isValidHostname($hostname): bool
    {
        // IPv6 地址
        if (preg_match('/^\[([a-fA-F0-9:]+)\]$/', $hostname, $matches)) {
            return filter_var($matches[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        }

        // IPv4 地址
        if (filter_var($hostname, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return true;
        }

        // 域名格式
        // 允许：字母、数字、连字符、点、中文域名
        if (preg_match('/^[a-zA-Z0-9\-.\x{4e00}-\x{9fa5}]+$/u', $hostname)) {
            // 域名不能以连字符开头或结尾
            if (preg_match('/^-|-$/', $hostname)) {
                return false;
            }
            return true;
        }

        return false;
    }

    /**
     * 验证端口号
     * 
     * @param int $port
     * @return bool
     */
    protected function isValidPort($port): bool
    {
        return is_numeric($port) && $port > 0 && $port <= 65535;
    }

    /**
     * 检查 Host 是否在白名单中
     * 
     * @param string $host
     * @return bool
     */
    protected function isAllowedHost($host): bool
    {
        // 如果白名单为空，允许所有（非严格模式）
        if (empty($this->allowedHosts)) {
            return true;
        }

        // 分离主机名和端口
        $parts = $this->parseHost($host);
        $hostname = $parts['hostname'];

        // 精确匹配
        if (in_array($hostname, $this->allowedHosts, true)) {
            return true;
        }

        // 通配符匹配（支持 *.example.com）
        foreach ($this->allowedHosts as $allowedHost) {
            if (strpos($allowedHost, '*') !== false) {
                $pattern = '/^' . str_replace(['.', '*'], ['\.', '.*'], $allowedHost) . '$/';
                if (preg_match($pattern, $hostname)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * 检查端口注入
     * 
     * 防止类似 "example.com:80@evil.com" 的注入
     * 
     * @param string $host
     * @return bool
     */
    protected function hasPortInjection($host): bool
    {
        // 检查是否包含 @ 符号（可能的注入）
        if (strpos($host, '@') !== false) {
            return true;
        }

        // 检查是否有多个冒号（IPv6 除外）
        if (!preg_match('/^\[.*\]/', $host)) {
            $colonCount = substr_count($host, ':');
            if ($colonCount > 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * 解析 Host 头
     * 
     * @param string $host
     * @return array ['hostname' => string, 'port' => int|null]
     */
    protected function parseHost($host): array
    {
        // IPv6 地址格式：[::1]:8080
        if (preg_match('/^(\[.*\]):(\d+)$/', $host, $matches)) {
            return [
                'hostname' => $matches[1],
                'port' => (int)$matches[2]
            ];
        }

        // IPv6 地址格式：[::1]
        if (preg_match('/^(\[.*\])$/', $host, $matches)) {
            return [
                'hostname' => $matches[1],
                'port' => null
            ];
        }

        // 普通格式：example.com:8080
        if (strpos($host, ':') !== false) {
            $parts = explode(':', $host);
            return [
                'hostname' => $parts[0],
                'port' => isset($parts[1]) ? (int)$parts[1] : null
            ];
        }

        // 无端口
        return [
            'hostname' => $host,
            'port' => null
        ];
    }

    /**
     * 规范化 Host 头
     * 
     * @param string $host
     * @param \think\Request $request
     * @return string
     */
    protected function normalizeHost($host, $request): string
    {
        $parts = $this->parseHost($host);
        $hostname = strtolower($parts['hostname']);
        $port = $parts['port'];

        // 如果端口是标准端口（80/443），移除端口号
        $scheme = $request->scheme();
        if (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443)) {
            return $hostname;
        }

        // 保留非标准端口
        if ($port !== null) {
            return $hostname . ':' . $port;
        }

        return $hostname;
    }

    /**
     * 记录安全事件日志
     * 
     * @param string $type 事件类型
     * @param \think\Request $request 请求对象
     * @param string $host Host 头值
     * @return void
     */
    protected function logSecurityEvent($type, $request, $host): void
    {
        $log = [
            'type' => $type,
            'ip' => $request->ip(),
            'url' => $request->url(),
            'method' => $request->method(),
            'host' => $host,
            'user_agent' => $request->header('User-Agent'),
            'referer' => $request->header('Referer'),
            'time' => date('Y-m-d H:i:s'),
        ];

        \think\facade\Log::channel('security')->warning(json_encode($log, JSON_UNESCAPED_UNICODE));
    }
}
