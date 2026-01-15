<?php
namespace app\middleware;

use think\facade\Session;

/**
 * CSRF (跨站请求伪造) 防护中间件
 * 
 * 为每个用户会话生成唯一的 CSRF 令牌，并验证所有状态改变请求（POST/PUT/DELETE）
 * 防止恶意网站伪造用户请求
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class CsrfMiddleware
{
    /**
     * 排除的路由模式
     * 这些路由不进行 CSRF 验证（通常是 API 路由）
     * 
     * @var array
     */
    protected $except = [];

    /**
     * 构造函数
     * 加载 CSRF 排除路由配置
     */
    public function __construct()
    {
        // 从配置文件加载排除路由
        $this->except = config('security.csrf_except', []);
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
        // GET、HEAD、OPTIONS 请求不验证 CSRF
        if ($this->isReadRequest($request)) {
            return $next($request);
        }

        // 检查是否在排除列表中
        if ($this->isExcluded($request)) {
            return $next($request);
        }

        // 验证 CSRF Token
        $token = $this->getTokenFromRequest($request);
        
        if (!$this->validateToken($token)) {
            // CSRF 令牌验证失败，返回 403 错误
            return json([
                'code' => 403,
                'msg' => 'CSRF token mismatch. Please refresh the page and try again.'
            ], 403);
        }

        return $next($request);
    }

    /**
     * 判断是否为只读请求
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function isReadRequest($request): bool
    {
        return in_array($request->method(), ['GET', 'HEAD', 'OPTIONS']);
    }

    /**
     * 检查请求路径是否在排除列表中
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function isExcluded($request): bool
    {
        $path = $request->pathinfo();
        
        // 特殊处理：如果 pathinfo 不包含应用名，但 URL 包含，则使用完整 URL 路径
        // 这种情况发生在多应用中间件处理后，pathinfo 被修改的场景
        $fullPath = ltrim($request->url(), '/');
        $fullPath = str_replace('.html', '', $fullPath);
        
        foreach ($this->except as $pattern) {
            // 先尝试匹配 pathinfo
            if ($this->matchPattern($path, $pattern)) {
                return true;
            }
            
            // 如果 pathinfo 不匹配，尝试匹配完整 URL 路径
            if ($fullPath !== $path && $this->matchPattern($fullPath, $pattern)) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 路径模式匹配
     * 
     * @param string $path 请求路径
     * @param string $pattern 匹配模式（支持 * 通配符）
     * @return bool
     */
    protected function matchPattern($path, $pattern): bool
    {
        // 移除开头的斜杠
        $path = ltrim($path, '/');
        $pattern = ltrim($pattern, '/');
        
        // 先转义正则表达式特殊字符，再将通配符转换为正则表达式
        $pattern = preg_quote($pattern, '/');
        $pattern = str_replace('\*', '.*', $pattern);
        $pattern = '/^' . $pattern . '$/i';
        
        return (bool) preg_match($pattern, $path);
    }

    /**
     * 从请求中获取 CSRF Token
     * 
     * @param \think\Request $request
     * @return string|null
     */
    protected function getTokenFromRequest($request): ?string
    {
        // 优先从请求头获取（适用于 AJAX 请求）
        $token = $request->header('X-CSRF-TOKEN');
        
        // 其次从表单参数获取
        if (!$token) {
            $token = $request->param('_token');
        }
        
        // 最后从 POST 数据获取
        if (!$token) {
            $token = $request->post('_token');
        }
        
        return $token;
    }

    /**
     * 验证 CSRF Token
     * 
     * @param string|null $token
     * @return bool
     */
    protected function validateToken($token): bool
    {
        // Token 不能为空
        if (!$token) {
            return false;
        }
        
        // 从 Session 获取存储的 Token
        $sessionToken = Session::get('csrf_token');
        
        // Session 中没有 Token，可能是会话过期
        if (!$sessionToken) {
            return false;
        }
        
        // 使用时间安全的字符串比较，防止时序攻击
        return hash_equals($sessionToken, $token);
    }

    /**
     * 生成 CSRF Token
     * 
     * 为当前用户会话生成唯一的 CSRF 令牌
     * 此方法应在渲染表单时调用
     * 
     * @return string
     */
    public static function generateToken(): string
    {
        // 检查 Session 中是否已有 Token
        $token = Session::get('csrf_token');
        
        // 如果没有或已过期，生成新的 Token
        if (!$token) {
            // 使用加密安全的随机字节生成 Token
            $token = bin2hex(random_bytes(32));
            Session::set('csrf_token', $token);
        }
        
        // 同时设置为 HttpOnly Cookie,供前端框架(如 Axios)读取
        // 这样可以防止 XSS 攻击窃取 CSRF Token
        cookie('XSRF-TOKEN', $token, [
            'expire' => 0,  // 会话 Cookie
            'path' => '/',
            'domain' => '',
            'secure' => config('cookie.secure', true),  // HTTPS only
            'httponly' => true,  // 防止 JavaScript 访问
            'samesite' => config('cookie.samesite', 'Lax')  // 防止 CSRF
        ]);
        
        return $token;
    }

    /**
     * 刷新 CSRF Token
     * 
     * 在某些敏感操作后（如登录、登出）应刷新 Token
     * 
     * @return string
     */
    public static function refreshToken(): string
    {
        // 生成新的 Token
        $token = bin2hex(random_bytes(32));
        Session::set('csrf_token', $token);
        
        // 同时更新 Cookie
        cookie('XSRF-TOKEN', $token, [
            'expire' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => config('cookie.secure', true),
            'httponly' => true,
            'samesite' => config('cookie.samesite', 'Lax')
        ]);
        
        return $token;
    }

    /**
     * 获取当前 CSRF Token
     * 
     * @return string|null
     */
    public static function getToken(): ?string
    {
        return Session::get('csrf_token');
    }
}
