<?php
namespace app\middleware;

/**
 * HTTPS 强制跳转中间件
 * 
 * 强制所有 HTTP 请求重定向到 HTTPS，并添加 HSTS 响应头
 * 提高数据传输安全性，防止中间人攻击和数据窃听
 *
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class HttpsRedirectMiddleware
{
    /**
     * 处理请求
     * 
     * @param \think\Request $request
     * @param \Closure $next
     * @return \think\Response
     */
    public function handle($request, \Closure $next)
    {
        // 检查是否启用 HTTPS 强制跳转 (Requirement 11.3)
        if (!$this->isForceHttpsEnabled()) {
            return $next($request);
        }
        
        // 检查是否已经是 HTTPS 连接
        if ($this->isHttps($request)) {
            // 已经是 HTTPS，继续处理请求
            $response = $next($request);
            
            // 添加 HSTS 响应头 (Requirement 11.2)
            $this->addHstsHeader($response);
            
            return $response;
        }
        
        // HTTP 请求，重定向到 HTTPS (Requirement 11.1)
        return $this->redirectToHttps($request);
    }

    /**
     * 检查请求是否为 HTTPS
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function isHttps($request): bool
    {
        // 方法 1: 检查 HTTPS 环境变量
        if (isset($_SERVER['HTTPS']) && strtolower($_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        
        // 方法 2: 检查端口（标准 HTTPS 端口为 443）
        if (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443) {
            return true;
        }
        
        // 方法 3: 检查 REQUEST_SCHEME
        if (isset($_SERVER['REQUEST_SCHEME']) && $_SERVER['REQUEST_SCHEME'] === 'https') {
            return true;
        }
        
        // 方法 4: 检查反向代理设置的协议头
        // 注意：只有在配置了可信代理时才信任这些头
        $trustedProxies = $this->getTrustedProxies();
        $clientIp = $_SERVER['REMOTE_ADDR'] ?? '';
        
        if (!empty($trustedProxies) && in_array($clientIp, $trustedProxies, true)) {
            // 检查 X-Forwarded-Proto 头
            $forwardedProto = $request->header('X-Forwarded-Proto');
            if ($forwardedProto && strtolower($forwardedProto) === 'https') {
                return true;
            }
            
            // 检查 X-Forwarded-Ssl 头
            $forwardedSsl = $request->header('X-Forwarded-Ssl');
            if ($forwardedSsl && strtolower($forwardedSsl) === 'on') {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 重定向到 HTTPS
     * 
     * @param \think\Request $request
     * @return \think\Response
     */
    protected function redirectToHttps($request)
    {
        // 构建 HTTPS URL (Requirement 11.1)
        $httpsUrl = 'https://' . $request->host() . $request->url();
        
        // 保留查询参数
        // ThinkPHP 6 的 query() 方法需要传入 true 参数才返回数组
        $queryString = $request->query(true);
        if (!empty($queryString) && is_array($queryString)) {
            $httpsUrl .= '?' . http_build_query($queryString);
        }
        
        // 返回 301 永久重定向 (Requirement 11.1)
        return redirect($httpsUrl, 301);
    }

    /**
     * 添加 HSTS 响应头，使用要慎重，因为 HSTS 配置错误可能会导致浏览器无法访问站点
     * 
     * @param \think\Response $response
     * @return void
     */
    protected function addHstsHeader($response): void
    {
        // 获取 HSTS 配置 (Requirement 11.2)
        $hstsConfig = $this->getHstsConfig();
        
        // 构建 HSTS 头值
        $hstsValue = 'max-age=' . $hstsConfig['max_age'];
        
        // 添加 includeSubDomains 指令
        if ($hstsConfig['include_subdomains']) {
            $hstsValue .= '; includeSubDomains';
        }
        
        // 添加 preload 指令（可选）
        if ($hstsConfig['preload']) {
            $hstsValue .= '; preload';
        }
        
        // 设置 Strict-Transport-Security 响应头
        $response->header(['Strict-Transport-Security' => $hstsValue]);
    }

    /**
     * 检查是否启用 HTTPS 强制跳转
     * 
     * @return bool
     */
    protected function isForceHttpsEnabled(): bool
    {
        return config('security.force_https', false);
    }

    /**
     * 获取 HSTS 配置
     * 
     * @return array
     */
    protected function getHstsConfig(): array
    {
        return config('security.hsts', [
            'max_age' => 31536000,
            'include_subdomains' => true,
            'preload' => false,
        ]);
    }

    /**
     * 获取可信代理列表
     * 
     * @return array
     */
    protected function getTrustedProxies(): array
    {
        return config('security.trusted_proxies', []);
    }
}
