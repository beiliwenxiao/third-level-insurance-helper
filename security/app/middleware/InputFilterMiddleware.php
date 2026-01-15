<?php
namespace app\middleware;

use think\facade\Log;

/**
 * 输入过滤中间件
 * 
 * 检测和阻止 SQL 注入攻击和 XSS 跨站脚本攻击
 * 对所有用户输入进行安全过滤和验证
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class InputFilterMiddleware
{
    /**
     * SQL 注入特征模式
     * 
     * 这些正则表达式用于检测常见的 SQL 注入攻击特征
     * 
     * @var array
     */
    protected $sqlPatterns = [
        // 单引号、注释符号
        '/(\%27)|(\')|(\-\-)|(\%23)|(#)/i',
        
        // SQL 注入尝试：等号后跟单引号和 SQL 关键字
        '/((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i',
        
        // OR 注入
        '/\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i',
        
        // UNION 注入
        '/((\%27)|(\'))union/i',
        '/union(\s+)select/i',
        
        // 存储过程执行
        '/exec(\s|\+)+(s|x)p\w+/i',
        
        // SELECT 语句
        '/select\s+.+from\s+/i',
        
        // INSERT 语句
        '/insert(\s+)into/i',
        
        // DELETE 语句
        '/delete(\s+)from/i',
        
        // DROP 语句
        '/drop(\s+)(table|database)/i',
        
        // UPDATE 语句
        '/update\s+.+set\s+/i',
        
        // 十六进制编码的 SQL 注入
        '/0x[0-9a-f]+/i',
        
        // SQL 注释
        '/\/\*.*\*\//i',
    ];

    /**
     * XSS 跨站脚本特征模式
     * 
     * 这些正则表达式用于检测常见的 XSS 攻击特征
     * 
     * @var array
     */
    protected $xssPatterns = [
        // <script> 标签
        '/<script\b[^>]*>(.*?)<\/script>/is',
        
        // javascript: 协议
        '/javascript:/i',
        
        // 事件处理器 (onclick, onload, etc.)
        '/on\w+\s*=/i',
        
        // <iframe> 标签
        '/<iframe/i',
        
        // <object> 标签
        '/<object/i',
        
        // <embed> 标签
        '/<embed/i',
        
        // <applet> 标签
        '/<applet/i',
        
        // <meta> 标签（可能用于刷新重定向）
        '/<meta/i',
        
        // <link> 标签
        '/<link/i',
        
        // <style> 标签
        '/<style/i',
        
        // <base> 标签
        '/<base/i',
        
        // vbscript: 协议
        '/vbscript:/i',
        
        // data: 协议（可能包含恶意代码）
        '/data:text\/html/i',
    ];

    /**
     * 需要进行 XSS 过滤的参数白名单
     * 
     * 某些参数可能需要允许 HTML（如富文本编辑器内容）
     * 这些参数不在此列表中
     * 
     * @var array
     */
    protected $xssFilterWhitelist = [
        // 可以在配置中定义允许 HTML 的参数
    ];

    /**
     * 跳过输入过滤的路由白名单
     * 
     * 这些路由不进行严格的 SQL 注入检测（通常是需要传输 JSON 配置数据的接口）
     * 
     * @var array
     */
    protected $skipRoutes = [
        'diy/edit',                 // DIY 页面编辑（匹配 admin/diy/edit 和 shop/diy/edit）
        'diy/create',               // DIY 页面创建
        'diy/editnav',              // DIY 导航编辑
        'diy/addnav',               // DIY 导航添加
        'diy/memberindex',          // 会员中心装修
        'diy/authorize',            // 授权配置
    ];

    /**
     * 使用宽松 SQL 注入检测的参数白名单
     * 
     * 这些参数使用更宽松的检测规则（仅检测明显的 SQL 注入特征）
     * 适用于加密字符串、签名等可能包含特殊字符但不会直接用于 SQL 查询的参数
     * 
     * @var array
     */
    protected $sqlFilterRelaxedParams = [
        'token',                    // 用户认证 token（加密字符串,会被解密验证）
        'encrypt',                  // 加密参数（会被解密处理）
        'refreshtoken',             // 刷新 token（加密字符串）
        'access_token',             // 访问令牌（加密字符串）
        'signature',                // 签名数据（用于验证,不直接入库）
        'sign',                     // 签名（用于验证,不直接入库）
    ];

    /**
     * 构造函数
     * 加载配置
     */
    public function __construct()
    {
        // 从配置文件加载 XSS 过滤白名单
        $this->xssFilterWhitelist = config('security.xss_filter_whitelist', []);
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
        // 检查是否在跳过列表中（优先检查，避免不必要的处理）
        if ($this->shouldSkipFiltering($request)) {
            return $next($request);
        }
        
        // 检查 HTTP 头中的潜在 SQL 注入（特别是 Referer）
        $dangerousHeaders = ['referer', 'user-agent', 'x-forwarded-for'];
        foreach ($dangerousHeaders as $headerName) {
            $headerValue = $request->header($headerName);
            if ($headerValue && $this->detectSqlInjectionInHeader($headerValue, $headerName)) {
                // 记录安全日志
                $this->logSecurityEvent('SQL Injection attempt in HTTP header', $request, $headerName, $headerValue);
                
                // 返回错误响应
                return json([
                    'code' => 400,
                    'msg' => 'Invalid request header detected.'
                ], 400);
            }
        }
        
        // 获取所有请求参数
        $params = $request->param();
        
        // 遍历所有参数进行安全检查
        foreach ($params as $key => $value) {
            // 首先检查参数名是否包含XSS特征 (防止参数名注入)
            if ($this->detectXssInParamName($key)) {
                // 记录安全日志
                $this->logSecurityEvent('XSS attempt in parameter name', $request, $key, '');
                
                // 添加调试日志
                \think\facade\Log::write('InputFilterMiddleware blocked request - Malicious param name: ' . $key, 'error');
                
                // 返回错误响应
                return json([
                    'code' => 400,
                    'msg' => 'Invalid parameter name detected.'
                ], 400);
            }
            
            if (is_string($value)) {
                // 检测 SQL 注入
                // 对于加密参数使用宽松检测,其他参数使用严格检测
                $useRelaxedCheck = in_array($key, $this->sqlFilterRelaxedParams);
                
                if ($this->detectSqlInjection($value, $useRelaxedCheck)) {
                    // 记录安全日志
                    $this->logSecurityEvent('SQL Injection attempt', $request, $key, $value);
                    
                    // 添加调试日志
                    \think\facade\Log::write('InputFilterMiddleware blocked request - Param: ' . $key . ' = ' . substr($value, 0, 200), 'error');
                    
                    // 返回错误响应
                    return json([
                        'code' => 400,
                        'msg' => 'Invalid input detected. Please check your input and try again.'
                    ], 400);
                }
                
                // 过滤 XSS（除非在白名单中）
                if (!in_array($key, $this->xssFilterWhitelist)) {
                    $filteredValue = $this->filterXss($value);
                    
                    // 如果过滤后的值与原值不同，说明包含潜在的 XSS
                    if ($filteredValue !== $value) {
                        // 记录安全日志
                        $this->logSecurityEvent('XSS attempt', $request, $key, $value);
                    }
                    
                    // 更新参数值为过滤后的值
                    $params[$key] = $filteredValue;
                }
            } elseif (is_array($value)) {
                // 递归处理数组参数
                $params[$key] = $this->filterArray($value, $request, $key);
            }
        }
        
        // 将过滤后的参数重新设置到请求中
        // 注意：ThinkPHP 的 Request 对象不支持直接修改参数
        // 我们需要在控制器中使用过滤后的参数
        // 这里我们将过滤后的参数存储到请求属性中
        $request->filter_params = $params;
        
        return $next($request);
    }

    /**
     * 检查是否应该跳过输入过滤
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function shouldSkipFiltering($request): bool
    {
        // 获取原始路径
        $pathinfo = $request->pathinfo();
        
        // 移除 .html 后缀
        $path = str_replace('.html', '', $pathinfo);
        
        // 检查是否匹配跳过列表中的路由
        foreach ($this->skipRoutes as $route) {
            // 直接字符串包含匹配（不区分大小写）
            if (stripos($path, $route) !== false) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 递归过滤数组参数
     * 
     * @param array $array
     * @param \think\Request $request
     * @param string $parentKey
     * @return array
     */
    protected function filterArray($array, $request, $parentKey): array
    {
        $filtered = [];
        
        foreach ($array as $key => $value) {
            $fullKey = $parentKey . '[' . $key . ']';
            
            if (is_string($value)) {
                // 检测 SQL 注入（对加密参数使用宽松检测）
                $useRelaxedCheck = in_array($key, $this->sqlFilterRelaxedParams);
                
                if ($this->detectSqlInjection($value, $useRelaxedCheck)) {
                    $this->logSecurityEvent('SQL Injection attempt', $request, $fullKey, $value);
                    
                    // 对于数组中的恶意值，我们移除它而不是拒绝整个请求
                    continue;
                }
                
                // 过滤 XSS
                if (!in_array($fullKey, $this->xssFilterWhitelist)) {
                    $filteredValue = $this->filterXss($value);
                    
                    if ($filteredValue !== $value) {
                        $this->logSecurityEvent('XSS attempt', $request, $fullKey, $value);
                    }
                    
                    $filtered[$key] = $filteredValue;
                } else {
                    $filtered[$key] = $value;
                }
            } elseif (is_array($value)) {
                // 递归处理嵌套数组
                $filtered[$key] = $this->filterArray($value, $request, $fullKey);
            } else {
                $filtered[$key] = $value;
            }
        }
        
        return $filtered;
    }

    /**
     * 检测 SQL 注入
     * 
     * @param string $value 要检测的值
     * @param bool $relaxed 是否使用宽松检测（仅检测明显的 SQL 注入特征）
     * @return bool
     */
    protected function detectSqlInjection($value, $relaxed = false): bool
    {
        // URL 解码（防止编码绕过）
        $decodedValue = urldecode($value);
        
        // 宽松检测：仅检测明显的 SQL 注入特征
        // 用于加密字符串、签名等不会直接用于 SQL 查询的参数
        if ($relaxed) {
            $relaxedPatterns = [
                // UNION 注入（明显的攻击特征）
                '/((\%27)|(\'))union/i',
                '/union(\s+)select/i',
                
                // SELECT 语句（明显的攻击特征）
                '/select\s+.+from\s+/i',
                
                // INSERT 语句
                '/insert(\s+)into/i',
                
                // DELETE 语句
                '/delete(\s+)from/i',
                
                // DROP 语句
                '/drop(\s+)(table|database)/i',
                
                // UPDATE 语句
                '/update\s+.+set\s+/i',
                
                // 存储过程执行
                '/exec(\s|\+)+(s|x)p\w+/i',
                
                // SQL 注释（多行注释）
                '/\/\*.*\*\//i',
            ];
            
            foreach ($relaxedPatterns as $pattern) {
                if (preg_match($pattern, $decodedValue)) {
                    return true;
                }
            }
            
            return false;
        }
        
        // 严格检测：检查所有 SQL 注入模式 (Requirement 1.1)
        foreach ($this->sqlPatterns as $pattern) {
            if (preg_match($pattern, $decodedValue)) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 检测 HTTP 头中的 SQL 注入
     * 
     * 对 User-Agent 等头部使用更宽松的检测规则，避免误报
     * 
     * @param string $value
     * @param string $headerName
     * @return bool
     */
    protected function detectSqlInjectionInHeader($value, $headerName): bool
    {
        // URL 解码（防止编码绕过）
        $decodedValue = urldecode($value);
        
        // User-Agent 头使用更宽松的检测规则
        // 因为浏览器和客户端的 User-Agent 可能包含十六进制版本号等合法内容
        if ($headerName === 'user-agent') {
            // 只检测明显的 SQL 注入特征，排除十六进制模式
            $strictPatterns = [
                '/(\%27)|(\')|(\-\-)|(\%23)|(#)/i',
                '/((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i',
                '/\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i',
                '/((\%27)|(\'))union/i',
                '/union(\s+)select/i',
                '/exec(\s|\+)+(s|x)p\w+/i',
                '/select\s+.+from\s+/i',
                '/insert(\s+)into/i',
                '/delete(\s+)from/i',
                '/drop(\s+)(table|database)/i',
                '/update\s+.+set\s+/i',
                '/\/\*.*\*\//i',
            ];
            
            foreach ($strictPatterns as $pattern) {
                if (preg_match($pattern, $decodedValue)) {
                    return true;
                }
            }
            
            return false;
        }
        
        // 其他头部使用完整的检测规则
        return $this->detectSqlInjection($value);
    }

    /**
     * 检测参数名中的XSS特征
     * 
     * 参数名不应该包含任何HTML标签或JavaScript代码
     * 
     * @param string $paramName
     * @return bool
     */
    protected function detectXssInParamName($paramName): bool
    {
        // URL 解码（防止编码绕过）
        $decodedName = urldecode($paramName);
        
        // 检测 XSS 特征
        foreach ($this->xssPatterns as $pattern) {
            if (preg_match($pattern, $decodedName)) {
                return true;
            }
        }
        
        // 额外检查：参数名不应包含 < > 等HTML特殊字符
        if (preg_match('/[<>]/', $decodedName)) {
            return true;
        }
        
        return false;
    }
    
    /**
     * 过滤 XSS
     * 
     * 对用户输入进行 HTML 实体编码，防止 XSS 攻击
     * 
     * @param string $value
     * @return string
     */
    protected function filterXss($value): string
    {
        // HTML 实体编码 (Requirement 2.1, 2.2)
        // ENT_QUOTES: 同时编码单引号和双引号
        // ENT_HTML5: 使用 HTML5 标准
        // UTF-8: 字符编码
        $filtered = htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        
        // 额外检查：移除潜在的危险模式
        foreach ($this->xssPatterns as $pattern) {
            $filtered = preg_replace($pattern, '', $filtered);
        }
        
        return $filtered;
    }

    /**
     * 记录安全事件到日志
     * 
     * @param string $type 事件类型
     * @param \think\Request $request 请求对象
     * @param string $key 参数名
     * @param string $value 参数值
     * @return void
     */
    protected function logSecurityEvent($type, $request, $key, $value): void
    {
        // 构建日志数据 (Requirement 1.3)
        $log = [
            'type' => $type,
            'ip' => $this->getClientIp($request),
            'url' => $request->url(),
            'method' => $request->method(),
            'param' => $key,
            'value' => substr($value, 0, 200), // 限制长度，避免日志过大
            'user_agent' => $request->header('User-Agent'),
            'time' => date('Y-m-d H:i:s'),
        ];
        
        // 写入安全日志通道 (Requirement 1.3)
        Log::channel('security')->warning(json_encode($log, JSON_UNESCAPED_UNICODE));
    }

    /**
     * 获取客户端 IP 地址
     * 
     * @param \think\Request $request
     * @return string
     */
    protected function getClientIp($request): string
    {
        // 优先使用 REMOTE_ADDR，因为它不可伪造
        $ip = $request->ip();
        
        // 如果配置了可信代理，才使用 X-Forwarded-For
        $trustedProxies = config('security.trusted_proxies', []);
        if (!empty($trustedProxies) && in_array($ip, $trustedProxies)) {
            $forwardedFor = $request->header('X-Forwarded-For');
            if ($forwardedFor) {
                $ips = explode(',', $forwardedFor);
                $ip = trim($ips[0]);
            }
        }
        
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }
}
