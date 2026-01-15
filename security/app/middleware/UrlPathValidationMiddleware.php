<?php
namespace app\middleware;

/**
 * URL 路径验证中间件
 * 
 * 防止 URL 路径注入攻击
 * 检测并拒绝包含恶意字符的 URL 路径
 */
class UrlPathValidationMiddleware
{
    /**
     * 模板注入特征模式
     * 
     * @var array
     */
    protected $templateInjectionPatterns = [
        // Twig/Jinja2 模板语法
        '/\{\{.*\}\}/i',
        '/\{%.*%\}/i',
        '/\[\[.*\]\]/i',
        
        // Smarty 模板语法
        '/\{.*\}/i',
        
        // PHP 代码注入
        '/<\?php/i',
        '/<\?=/i',
        
        // 表达式语言注入
        '/\$\{.*\}/i',
        '/#\{.*\}/i',
    ];

    /**
     * 危险字符模式
     * 
     * @var array
     */
    protected $dangerousCharPatterns = [
        // 单引号和双引号（SQL注入）
        '/[\'"]/i',
        
        // HTML 标签
        '/[<>]/i',
        
        // 反斜杠（路径遍历）
        '/\\\\/',
        
        // 百分号（可能的编码绕过）
        '/%[0-9a-f]{2}/i',
    ];

    /**
     * 处理请求
     * 
     * @param \think\Request $request
     * @param \Closure $next
     * @return \think\Response
     */
    public function handle($request, \Closure $next)
    {
        try {
            // 获取原始 URL 路径
            $pathinfo = $request->pathinfo();
            
            // 快速检查：如果路径包含明显的恶意字符，直接拒绝
            if ($this->containsObviousMaliciousChars($pathinfo)) {
                $this->logSecurityEvent('Obvious malicious characters in URL path', $request, $pathinfo);
                
                return json([
                    'code' => 400,
                    'msg' => 'Invalid URL path detected.'
                ], 400);
            }
            
            // URL 解码（检测编码绕过）
            $decodedPath = urldecode($pathinfo);
            
            // 防止多次解码绕过
            $doubleDecodedPath = urldecode($decodedPath);
            if ($decodedPath !== $doubleDecodedPath) {
                $this->logSecurityEvent('Double URL encoding detected', $request, $pathinfo);
                
                return json([
                    'code' => 400,
                    'msg' => 'Invalid URL encoding detected.'
                ], 400);
            }
            
            // 1. 检测模板注入特征
            foreach ($this->templateInjectionPatterns as $pattern) {
                if (preg_match($pattern, $decodedPath)) {
                    $this->logSecurityEvent('Template Injection attempt in URL path', $request, $decodedPath);
                    
                    return json([
                        'code' => 400,
                        'msg' => 'Invalid URL path detected.'
                    ], 400);
                }
            }
            
            // 2. 检测危险字符
            $dangerousCharsFound = false;
            foreach ($this->dangerousCharPatterns as $pattern) {
                if (preg_match($pattern, $decodedPath)) {
                    $dangerousCharsFound = true;
                    break;
                }
            }
            
            if ($dangerousCharsFound) {
                $this->logSecurityEvent('Dangerous characters in URL path', $request, $decodedPath);
                
                return json([
                    'code' => 400,
                    'msg' => 'Invalid URL path detected.'
                ], 400);
            }
            
            // 3. 验证路径格式（只允许字母、数字、下划线、连字符、斜杠、点）
            if (!$this->isValidPathFormat($decodedPath)) {
                $this->logSecurityEvent('Invalid path format', $request, $decodedPath);
                
                return json([
                    'code' => 400,
                    'msg' => 'Invalid URL path format.'
                ], 400);
            }
            
            return $next($request);
            
        } catch (\Throwable $e) {
            // 如果在验证过程中出现任何异常，记录并拒绝请求
            $this->logSecurityEvent('Exception during path validation: ' . $e->getMessage(), $request, $request->pathinfo());
            
            return json([
                'code' => 400,
                'msg' => 'Invalid request.'
            ], 400);
        }
    }
    
    /**
     * 快速检查是否包含明显的恶意字符
     * 
     * @param string $path
     * @return bool
     */
    protected function containsObviousMaliciousChars($path): bool
    {
        // 检查是否包含明显的恶意字符组合
        $maliciousPatterns = array(
            '{{',
            '}}',
            '[[',
            ']]',
            '{%',
            '%}',
            '${',
            '#{',
            '<' . chr(63),  // PHP 标签 <? (使用 chr 避免语法错误)
            '<script',
            'javascript:',
            'onerror=',
            'onclick=',
        );
        
        $lowerPath = strtolower($path);
        
        foreach ($maliciousPatterns as $pattern) {
            if (strpos($lowerPath, strtolower($pattern)) !== false) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 验证路径格式是否合法
     * 
     * @param string $path
     * @return bool
     */
    protected function isValidPathFormat($path): bool
    {
        // 空路径是合法的(如首页)
        if (empty($path) || $path === '/') {
            return true;
        }
        
        // 移除 .html 后缀
        $path = str_replace('.html', '', $path);
        
        // 移除前后的斜杠
        $path = trim($path, '/');
        
        // 空路径是合法的
        if (empty($path)) {
            return true;
        }
        
        // 只允许：字母、数字、下划线、连字符、斜杠、点、中文字符
        // 注意：中文字符使用 \x{4e00}-\x{9fa5} 匹配
        return preg_match('/^[a-zA-Z0-9_\-\/.\x{4e00}-\x{9fa5}]+$/u', $path);
    }

    /**
     * 记录安全事件日志
     * 
     * @param string $type 事件类型
     * @param \think\Request $request 请求对象
     * @param string $path URL 路径
     * @return void
     */
    protected function logSecurityEvent($type, $request, $path): void
    {
        $log = [
            'type' => $type,
            'ip' => $request->ip(),
            'url' => $request->url(),
            'path' => substr($path, 0, 200),
            'method' => $request->method(),
            'user_agent' => $request->header('User-Agent'),
            'referer' => $request->header('Referer'),
            'time' => date('Y-m-d H:i:s'),
        ];
        
        \think\facade\Log::channel('security')->warning(json_encode($log, JSON_UNESCAPED_UNICODE));
    }
}
