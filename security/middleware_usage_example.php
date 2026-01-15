<?php
/**
 * 安全中间件使用示例
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 * 
 * 本文件展示如何在 ThinkPHP 6.x 项目中配置和使用安全中间件
 */

// ============================================
// 1. 全局中间件配置
// ============================================
// 文件位置: config/middleware.php

return [
    // 全局中间件定义文件
    'alias' => [
        // 输入过滤中间件 - 防止 SQL 注入和 XSS 攻击
        'InputFilter' => \app\middleware\InputFilterMiddleware::class,
        
        // CSRF 防护中间件
        'Csrf' => \app\middleware\CsrfMiddleware::class,
        
        // CORS 跨域中间件
        'Cors' => \app\middleware\CorsMiddleware::class,
        
        // 安全响应头中间件
        'SecurityHeaders' => \app\middleware\SecurityHeadersMiddleware::class,
        
        // 缓存控制中间件
        'CacheControl' => \app\middleware\CacheControlMiddleware::class,
        
        // HTTPS 强制跳转中间件
        'HttpsRedirect' => \app\middleware\HttpsRedirectMiddleware::class,
        
        // Host Header 验证中间件
        'HostHeaderValidation' => \app\middleware\HostHeaderValidationMiddleware::class,
        
        // HTTP 请求规范化中间件
        'HttpRequestNormalization' => \app\middleware\HttpRequestNormalizationMiddleware::class,
        
        // URL 路径验证中间件
        'UrlPathValidation' => \app\middleware\UrlPathValidationMiddleware::class,
        
        // Content-Type 验证中间件
        'ContentTypeValidation' => \app\middleware\ContentTypeValidationMiddleware::class,
        
        // 错误信息脱敏中间件
        'ErrorSanitization' => \app\middleware\ErrorSanitizationMiddleware::class,
        
        // 参数类型验证中间件
        'ParamTypeValidation' => \app\middleware\ParamTypeValidationMiddleware::class,
    ],
];

// ============================================
// 2. 应用级中间件配置
// ============================================
// 文件位置: app/middleware.php

return [
    // 全局中间件(按执行顺序排列)
    // 注意:顺序很重要!
    \app\middleware\HttpsRedirectMiddleware::class,           // 1. HTTPS 强制跳转
    \app\middleware\HostHeaderValidationMiddleware::class,    // 2. Host Header 验证
    \app\middleware\HttpRequestNormalizationMiddleware::class,// 3. HTTP 请求规范化
    \app\middleware\UrlPathValidationMiddleware::class,       // 4. URL 路径验证
    \app\middleware\InputFilterMiddleware::class,             // 5. 输入过滤
    \app\middleware\CorsMiddleware::class,                    // 6. CORS 跨域
    \app\middleware\CsrfMiddleware::class,                    // 7. CSRF 防护
    \app\middleware\ParamTypeValidationMiddleware::class,     // 8. 参数类型验证
    \app\middleware\SecurityHeadersMiddleware::class,         // 9. 安全响应头
    \app\middleware\CacheControlMiddleware::class,            // 10. 缓存控制
    \app\middleware\ContentTypeValidationMiddleware::class,   // 11. Content-Type 验证
    \app\middleware\ErrorSanitizationMiddleware::class,       // 12. 错误信息脱敏
];

// ============================================
// 3. 路由中间件配置
// ============================================
// 文件位置: route/app.php

use think\facade\Route;

// 示例 1: 为特定路由组添加 CSRF 保护
Route::group('admin', function () {
    Route::get('index', 'admin/Index/index');
    Route::post('login', 'admin/Login/login');
})->middleware(['Csrf', 'SecurityHeaders']);

// 示例 2: 为 API 路由添加 CORS 支持
Route::group('api', function () {
    Route::get('goods/list', 'api/Goods/list');
    Route::post('order/create', 'api/Order/create');
})->middleware(['Cors', 'InputFilter']);

// 示例 3: 为敏感操作添加多重保护
Route::post('admin/user/delete', 'admin/User/delete')
    ->middleware([
        'Csrf',                    // CSRF 防护
        'InputFilter',             // 输入过滤
        'ParamTypeValidation',     // 参数类型验证
        'SecurityHeaders',         // 安全响应头
    ]);

// ============================================
// 4. 控制器中使用中间件
// ============================================

namespace app\admin\controller;

use app\Controller;

class User extends Controller
{
    // 方法 1: 在控制器中定义中间件
    protected $middleware = [
        'Csrf' => ['except' => ['login', 'logout']],  // 登录和登出不需要 CSRF
        'SecurityHeaders',
    ];
    
    public function index()
    {
        // 控制器逻辑
        return view();
    }
    
    public function delete()
    {
        // 删除用户逻辑
        return json(['code' => 0, 'msg' => '删除成功']);
    }
}

// ============================================
// 5. 在模板中使用 CSRF Token
// ============================================
?>

<!-- HTML 表单示例 -->
<form action="/admin/user/delete" method="post">
    <!-- 方法 1: 使用助手函数 -->
    <input type="hidden" name="_token" value="<?php echo \app\middleware\CsrfMiddleware::generateToken(); ?>">
    
    <!-- 方法 2: 使用模板标签(如果已配置) -->
    {:token()}
    
    <input type="text" name="id" value="1">
    <button type="submit">删除</button>
</form>

<!-- AJAX 请求示例 -->
<script>
// 方法 1: 在请求头中添加 CSRF Token
fetch('/admin/user/delete', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'X-CSRF-TOKEN': '<?php echo \app\middleware\CsrfMiddleware::getToken(); ?>'
    },
    body: JSON.stringify({ id: 1 })
});

// 方法 2: 在请求参数中添加 CSRF Token
$.ajax({
    url: '/admin/user/delete',
    type: 'POST',
    data: {
        id: 1,
        _token: '<?php echo \app\middleware\CsrfMiddleware::getToken(); ?>'
    },
    success: function(res) {
        console.log(res);
    }
});
</script>

<?php
// ============================================
// 6. 配置安全选项
// ============================================
// 文件位置: config/security.php

return [
    // CORS 白名单
    'cors_whitelist' => [
        'https://shop.yourdomain.com',
        'https://admin.yourdomain.com',
    ],
    
    // CSRF 排除路由
    'csrf_except' => [
        'api/*',        // API 路由不需要 CSRF
        'shopapi/*',    // 商家 API 不需要 CSRF
        'pay/*',        // 支付回调不需要 CSRF
    ],
    
    // 缓存控制路由
    'no_cache_patterns' => [
        '/admin/',      // 管理后台
        '/shop/',       // 商家后台
        '/api/member/', // 会员 API
    ],
    
    // XSS 过滤白名单(允许 HTML 的字段)
    'xss_filter_whitelist' => [
        'goods_content',    // 商品详情
        'article_content',  // 文章内容
    ],
    
    // HTTPS 强制跳转
    'force_https' => env('FORCE_HTTPS', false),
    
    // HSTS 配置
    'hsts' => [
        'max_age' => 31536000,          // 1 年
        'include_subdomains' => true,   // 包含子域名
        'preload' => false,             // 预加载
    ],
];

// ============================================
// 7. 特殊场景使用示例
// ============================================

// 场景 1: 动态跳过某个中间件
class GoodsController extends Controller
{
    public function detail()
    {
        // 商品详情页允许缓存
        // 可以在控制器中手动设置响应头
        $response = response(view());
        $response->header([
            'Cache-Control' => 'public, max-age=3600',
        ]);
        return $response;
    }
}

// 场景 2: 手动验证 CSRF Token
use app\middleware\CsrfMiddleware;

class CustomController extends Controller
{
    public function customAction()
    {
        $token = $this->request->param('_token');
        
        // 手动验证 CSRF Token
        if (!hash_equals(CsrfMiddleware::getToken(), $token)) {
            return json(['code' => 403, 'msg' => 'CSRF token mismatch']);
        }
        
        // 业务逻辑
        return json(['code' => 0, 'msg' => '操作成功']);
    }
}

// 场景 3: 刷新 CSRF Token(登录后)
class LoginController extends Controller
{
    public function login()
    {
        // 验证用户名密码...
        
        // 登录成功后刷新 CSRF Token
        CsrfMiddleware::refreshToken();
        
        return json(['code' => 0, 'msg' => '登录成功']);
    }
}

// ============================================
// 8. 日志查看
// ============================================

// 安全日志位置: runtime/log/security/
// 查看 SQL 注入尝试日志
// tail -f runtime/log/security/202601.log | grep "SQL Injection"

// 查看 XSS 攻击尝试日志
// tail -f runtime/log/security/202601.log | grep "XSS attempt"

// 查看 CSRF 攻击尝试日志
// tail -f runtime/log/security/202601.log | grep "CSRF"

// ============================================
// 9. 性能优化建议
// ============================================

/**
 * 1. 合理配置中间件顺序
 *    - 将轻量级验证放在前面(如 Host Header 验证)
 *    - 将重量级处理放在后面(如输入过滤)
 * 
 * 2. 使用中间件缓存
 *    - 对于不变的配置(如 CORS 白名单),使用静态变量缓存
 * 
 * 3. 合理使用排除规则
 *    - 对于不需要某些保护的路由,使用排除规则避免不必要的处理
 * 
 * 4. 日志级别控制
 *    - 生产环境只记录 warning 及以上级别
 *    - 开发环境可以记录 info 级别用于调试
 */

// ============================================
// 10. 常见问题排查
// ============================================

/**
 * 问题 1: CSRF Token 验证失败
 * 解决方案:
 * - 检查表单是否包含 _token 字段
 * - 检查 AJAX 请求是否在请求头或参数中包含 token
 * - 检查 Session 是否正常工作
 * - 检查路由是否在 csrf_except 配置中
 * 
 * 问题 2: CORS 跨域请求被拒绝
 * 解决方案:
 * - 检查请求的 Origin 是否在 cors_whitelist 中
 * - 检查是否正确处理 OPTIONS 预检请求
 * - 检查响应头是否包含正确的 CORS 头
 * 
 * 问题 3: 输入过滤误报
 * 解决方案:
 * - 检查是否需要将某些字段加入 xss_filter_whitelist
 * - 检查是否需要将某些路由加入跳过列表
 * - 调整 SQL 注入检测规则的严格程度
 * 
 * 问题 4: 缓存控制不生效
 * 解决方案:
 * - 检查路由是否匹配 no_cache_patterns
 * - 检查是否有其他中间件覆盖了缓存头
 * - 检查浏览器是否缓存了旧的响应
 */
