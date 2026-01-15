<?php
namespace app\middleware;

/**
 * CORS 跨域资源共享中间件
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 * 
 * 实现严格的 CORS 白名单验证，只允许配置的可信域名进行跨域访问
 * 防止未授权的跨域请求访问系统资源
 */
class CorsMiddleware
{
    /**
     * 允许的域名白名单
     * 从配置文件加载
     * 
     * @var array|null
     */
    protected $allowedOrigins = null;

    /**
     * 获取允许的域名白名单
     * 
     * @return array
     */
    protected function getAllowedOrigins(): array
    {
        if ($this->allowedOrigins === null) {
            // 从配置文件加载白名单 (Requirement 5.1)
            $this->allowedOrigins = config('security.cors_whitelist', []);
        }
        return $this->allowedOrigins;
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
        // 获取请求的 Origin 头
        $origin = $request->header('Origin');
        
        // 处理 OPTIONS 预检请求
        if ($request->isOptions()) {
            return $this->handlePreflightRequest($request, $origin);
        }
        
        // 处理实际请求
        $response = $next($request);
        
        // 只对白名单中的域名返回 CORS 头 (Requirement 5.2, 5.3)
        if ($origin && $this->isAllowedOrigin($origin)) {
            $this->addCorsHeaders($response, $origin);
        }
        
        return $response;
    }

    /**
     * 处理 OPTIONS 预检请求
     * 
     * @param \think\Request $request
     * @param string|null $origin
     * @return \think\Response
     */
    protected function handlePreflightRequest($request, $origin)
    {
        // 验证 Origin 是否在白名单中 (Requirement 5.3)
        if (!$origin || !$this->isAllowedOrigin($origin)) {
            // 不在白名单中，返回空响应，浏览器会阻止跨域请求
            return response('', 204);
        }
        
        // 创建预检响应
        $response = response('', 204);
        
        // 添加 CORS 头
        $this->addCorsHeaders($response, $origin);
        
        // 添加预检特定的头
        $response->header([
            'Access-Control-Allow-Methods' => 'GET, POST, PUT, DELETE, OPTIONS, PATCH',
            'Access-Control-Allow-Headers' => 'Content-Type, Authorization, X-Requested-With, X-CSRF-TOKEN',
            'Access-Control-Max-Age' => '86400', // 预检结果缓存 24 小时
        ]);
        
        return $response;
    }

    /**
     * 添加 CORS 响应头
     * 
     * @param \think\Response $response
     * @param string $origin
     * @return void
     */
    protected function addCorsHeaders($response, $origin)
    {
        // 一次性设置所有 CORS 头
        $response->header([
            // 设置允许的 Origin (Requirement 5.1)
            'Access-Control-Allow-Origin' => $origin,
            
            // 允许携带凭证（仅在必要时启用）(Requirement 5.4)
            // 注意：如果启用此项，Access-Control-Allow-Origin 不能为 *
            'Access-Control-Allow-Credentials' => 'true',
            
            // 暴露的响应头
            'Access-Control-Expose-Headers' => 'Content-Length, Content-Type',
            
            // 防止缓存投毒攻击：告知代理服务器响应会根据 Origin 变化
            'Vary' => 'Origin',
        ]);
    }

    /**
     * 验证 Origin 是否在白名单中
     * 
     * @param string $origin
     * @return bool
     */
    protected function isAllowedOrigin($origin): bool
    {
        $allowedOrigins = $this->getAllowedOrigins();
        
        // 空白名单表示不允许任何跨域请求 (Requirement 5.2)
        if (empty($allowedOrigins)) {
            return false;
        }
        
        // 精确匹配 Origin (Requirement 5.3)
        if (in_array($origin, $allowedOrigins, true)) {
            return true;
        }
        
        // 特殊处理：微信小程序的 Origin 可能包含路径
        // 例如：https://servicewechat.com/wxe23f626996f56952/0/page-frame.html
        // 需要提取域名部分进行匹配
        $parsedOrigin = parse_url($origin);
        if ($parsedOrigin && isset($parsedOrigin['scheme']) && isset($parsedOrigin['host'])) {
            $originDomain = $parsedOrigin['scheme'] . '://' . $parsedOrigin['host'];
            if (in_array($originDomain, $allowedOrigins, true)) {
                return true;
            }
        }
        
        return false;
    }
}
