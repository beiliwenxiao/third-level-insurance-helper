<?php
namespace app\middleware;

/**
 * 缓存控制中间件
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 * 
 * 为敏感页面设置严格的缓存控制策略,防止敏感信息被浏览器或代理服务器缓存
 * 确保用户数据和敏感操作不会被缓存泄露
 */
class CacheControlMiddleware
{
    /**
     * 需要禁用缓存的路由模式
     * 这些路由通常包含敏感数据或用户个人信息
     * 
     * @var array
     */
    protected $noCachePatterns = [];

    /**
     * 构造函数
     * 从配置文件加载需要禁用缓存的路由模式
     */
    public function __construct()
    {
        // 从配置文件加载路由模式
        $this->noCachePatterns = config('security.no_cache_patterns', [
            '/admin/',          // 平台管理后台
            '/shop/',           // 商家后台
            '/api/member/',     // 会员相关 API
            '/api/order/',      // 订单相关 API
            '/shopapi/',        // 商家端 API
            '/gateway/',        // WebSocket 网关
            '/promotion/admin/', // 推广插件后台
        ]);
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
        
        // 获取完整请求路径（包含应用名）
        $path = get_full_path($request);
        
        // 判断是否需要禁用缓存 (Requirement 9.1, 9.2)
        if ($this->shouldDisableCache($path)) {
            $this->setNoCacheHeaders($response);
        }
        
        return $response;
    }

    /**
     * 判断是否应该禁用缓存
     * 
     * @param string $path 请求路径
     * @return bool
     */
    protected function shouldDisableCache($path): bool
    {
        // 规范化路径（统一移除开头的斜杠进行比较）
        $path = ltrim($path, '/');
        
        // 移除 .html 后缀进行匹配
        $path = preg_replace('/\.html$/i', '', $path);
        
        // 确保路径以斜杠结尾便于匹配
        $pathWithSlash = $path . '/';
        
        // 检查路径是否匹配任何需要禁用缓存的模式
        foreach ($this->noCachePatterns as $pattern) {
            // 规范化模式（移除开头和结尾的斜杠）
            $pattern = trim($pattern, '/');
            
            if (empty($pattern)) {
                continue;
            }
            
            // 前缀匹配：路径以模式开头
            // 例如：admin/index/index 匹配 admin
            if (strpos($pathWithSlash, $pattern . '/') === 0) {
                return true;
            }
            
            // 精确匹配
            if ($path === $pattern) {
                return true;
            }
            
            // 支持通配符匹配
            if (strpos($pattern, '*') !== false) {
                $regex = '/^' . str_replace('\*', '.*', preg_quote($pattern, '/')) . '/i';
                if (preg_match($regex, $path)) {
                    return true;
                }
            }
        }
        
        return false;
    }

    /**
     * 设置禁用缓存的响应头
     * 
     * @param \think\Response $response
     * @return void
     */
    protected function setNoCacheHeaders($response): void
    {
        // 一次性设置所有缓存控制头
        $response->header([
            // HTTP/1.1 缓存控制 (Requirement 9.1)
            // no-store: 不存储任何缓存
            // no-cache: 每次使用前必须验证
            // must-revalidate: 缓存过期后必须重新验证
            // max-age=0: 立即过期
            'Cache-Control' => 'no-store, no-cache, must-revalidate, max-age=0',
            
            // HTTP/1.0 缓存控制（兼容旧浏览器）(Requirement 9.3)
            'Pragma' => 'no-cache',
            
            // 设置过期时间为过去的时间（兼容旧浏览器）(Requirement 9.3)
            'Expires' => 'Thu, 01 Jan 1970 00:00:00 GMT',
        ]);
    }
}
