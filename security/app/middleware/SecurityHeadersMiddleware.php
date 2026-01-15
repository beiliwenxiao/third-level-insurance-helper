<?php
namespace app\middleware;

/**
 * 安全响应头中间件
 * 
 * 为所有 HTTP 响应添加安全相关的响应头，防止点击劫持、XSS、内容类型嗅探等攻击
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
 
class SecurityHeadersMiddleware
{
    /**
     * 安全响应头配置
     * 
     * @var array
     */
    protected $headers = [];

    /**
     * 构造函数
     * 从配置文件加载安全头配置
     */
    public function __construct()
    {
        // 加载基础安全头配置
        $this->headers = config('security.headers', [
            'X-Frame-Options' => 'SAMEORIGIN',
            'X-Content-Type-Options' => 'nosniff',
            'X-XSS-Protection' => '1; mode=block',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
        ]);
        
        // 添加 HSTS 头部（HTTP Strict Transport Security）
        // 防止 SSL 剥离攻击和中间人攻击
        $this->addHstsHeader();
        
        // 构建 CSP 策略
        $this->headers['Content-Security-Policy'] = $this->buildCspPolicy();
    }

    /**
     * 添加 HSTS (HTTP Strict Transport Security) 头部
     * 
     * 强制浏览器只通过 HTTPS 访问网站，防止 SSL 剥离攻击
     * 
     * @return void
     */
    protected function addHstsHeader(): void
    {
        // 从配置文件读取 HSTS 设置
        $hstsConfig = config('security.hsts', []);
        
        // 如果配置为空或明确禁用，则不添加 HSTS 头
        if (empty($hstsConfig)) {
            return;
        }
        
        // HSTS 最大有效期（秒）
        // 默认 1 年 (31536000 秒)，建议至少 6 个月
        $maxAge = $hstsConfig['max_age'] ?? 31536000;
        
        // 是否包含子域名
        // 如果启用，所有子域名也必须使用 HTTPS
        $includeSubDomains = $hstsConfig['include_subdomains'] ?? false;
        
        // 是否启用 HSTS 预加载
        // 启用后可以提交到浏览器的 HSTS 预加载列表
        // 注意：启用前请确保所有子域名都支持 HTTPS
        $preload = $hstsConfig['preload'] ?? false;
        
        // 构建 HSTS 头部值
        $hstsValue = "max-age={$maxAge}";
        
        if ($includeSubDomains) {
            $hstsValue .= '; includeSubDomains';
        }
        
        if ($preload) {
            $hstsValue .= '; preload';
        }
        
        $this->headers['Strict-Transport-Security'] = $hstsValue;
    }

    /**
     * 构建内容安全策略 (CSP)
     * 
     * @return string
     */
    protected function buildCspPolicy(): string
    {
        $cspWhitelist = config('security.csp_whitelist', []);
        
        $policies = [
            "default-src 'self'",
        ];
        
        // 脚本来源
        if (!empty($cspWhitelist['script_src'])) {
            $policies[] = 'script-src ' . implode(' ', $cspWhitelist['script_src']);
        }
        
        // 样式来源
        if (!empty($cspWhitelist['style_src'])) {
            $policies[] = 'style-src ' . implode(' ', $cspWhitelist['style_src']);
        }
        
        // 图片来源
        if (!empty($cspWhitelist['img_src'])) {
            $policies[] = 'img-src ' . implode(' ', $cspWhitelist['img_src']);
        }
        
        // 字体来源
        if (!empty($cspWhitelist['font_src'])) {
            $policies[] = 'font-src ' . implode(' ', $cspWhitelist['font_src']);
        }
        
        // 连接来源
        if (!empty($cspWhitelist['connect_src'])) {
            $policies[] = 'connect-src ' . implode(' ', $cspWhitelist['connect_src']);
        }
        
        // 媒体来源
        if (!empty($cspWhitelist['media_src'])) {
            $policies[] = 'media-src ' . implode(' ', $cspWhitelist['media_src']);
        }
        
        // 框架来源
        if (!empty($cspWhitelist['frame_src'])) {
            $policies[] = 'frame-src ' . implode(' ', $cspWhitelist['frame_src']);
        }
        
        return implode('; ', $policies) . ';';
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
        // 先执行后续中间件和控制器逻辑
        $response = $next($request);
        
        // 为响应添加安全头（一次性传递所有头）
        $response->header($this->headers);
        
        return $response;
    }
}
