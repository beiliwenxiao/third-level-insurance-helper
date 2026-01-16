<?php
// 应用公共文件
/************************************************* CSRF 安全函数 *************************************************/

/**
 * 生成 CSRF Token
 * 
 * 为当前用户会话生成唯一的 CSRF 令牌
 * 用于在表单中添加 CSRF 保护
 * 
 * @return string CSRF Token
 */
function csrf_token(): string
{
    return \app\middleware\CsrfMiddleware::generateToken();
}

/**
 * 生成 CSRF Token 隐藏字段
 * 
 * 生成包含 CSRF Token 的隐藏表单字段 HTML
 * 可直接在表单中使用
 * 
 * @return string HTML 隐藏字段
 */
function csrf_field(): string
{
    $token = csrf_token();
    return '<input type="hidden" name="_token" value="' . htmlspecialchars($token, ENT_QUOTES, 'UTF-8') . '">';
}

/**
 * 生成 CSRF Token Meta 标签
 * 
 * 生成用于 AJAX 请求的 CSRF Token Meta 标签
 * 应放在 HTML 的 <head> 部分
 * 
 * @return string HTML Meta 标签
 */
function csrf_meta(): string
{
    $token = csrf_token();
    return '<meta name="csrf-token" content="' . htmlspecialchars($token, ENT_QUOTES, 'UTF-8') . '">';
}

/**
 * 刷新 CSRF Token
 * 
 * 在敏感操作后（如登录、登出）刷新 CSRF Token
 * 
 * @return string 新的 CSRF Token
 */
function csrf_refresh(): string
{
    return \app\middleware\CsrfMiddleware::refreshToken();
}


/*************************************************** JSON 安全函数 **************************************************/

/**
 * 安全输出 JSON 到 HTML
 * 防止 DOM-based JSON 注入攻击
 * @param mixed $data 要输出的数据
 * @return string HTML 转义后的 JSON 字符串
 */
function safe_json_encode($data)
{
    if (empty($data)) {
        return '';
    }
    
    // 编码为 JSON
    $json = json_encode($data, JSON_UNESCAPED_UNICODE);
    
    // HTML 实体编码，防止 XSS 和 JSON 注入
    $safe_json = htmlspecialchars($json, ENT_QUOTES, 'UTF-8');
    
    return $safe_json;
}

/**
 * 清理用户输入的 JSON 数据
 * @param string $json JSON 字符串
 * @return array|null 解析后的数组或 null
 */
function safe_json_decode($json)
{
    if (empty($json)) {
        return null;
    }
    
    // 解码 HTML 实体
    $decoded = htmlspecialchars_decode($json, ENT_QUOTES);
    
    // 解析 JSON
    $data = json_decode($decoded, true);
    
    if (json_last_error() !== JSON_ERROR_NONE) {
        return null;
    }
    
    return $data;
}


/*************************************************** 中间件公用函数 ******************************************************/

/**
 * 获取完整请求路径（包含应用名）
 * 
 * 此函数从 REQUEST_URI 获取原始完整路径，确保路径匹配正确
 * 
 * @param \think\Request|null $request 请求对象（可选）
 * @return string 完整请求路径
 */
function get_full_path($request = null): string
{
    // 优先从 REQUEST_URI 获取原始路径
    $requestUri = $_SERVER['REQUEST_URI'] ?? '';
    $path = parse_url($requestUri, PHP_URL_PATH);
    $path = ltrim($path, '/');
    
    // 移除 .html 后缀
    $path = preg_replace('/\.html$/i', '', $path);
    
    // 如果为空，尝试使用应用名 + pathinfo
    if (empty($path) && $request) {
        $appName = app('http')->getName();
        $pathinfo = $request->pathinfo();
        $path = $appName ? $appName . '/' . $pathinfo : $pathinfo;
    }
    
    return $path;
}

/**
 * 安全地获取当前请求的 Host
 * 
 * 防止 Host Header 注入攻击
 * 
 * @param bool $withPort 是否包含端口号
 * @return string
 */
function safe_host($withPort = true)
{
    $request = request();
    
    // 优先使用中间件规范化后的 Host
    if (isset($request->normalized_host)) {
        return $request->normalized_host;
    }
    
    // 获取 Host 头
    $host = $request->host();
    
    // 验证 Host 格式
    if (empty($host) || !preg_match('/^[a-zA-Z0-9.\-:\[\]]+$/', $host)) {
        // 使用配置的默认域名
        $defaultHost = config('app.default_host', 'localhost');
        return $defaultHost;
    }
    
    // 检查是否在白名单中
    $allowedHosts = config('security.allowed_hosts', []);
    if (!empty($allowedHosts)) {
        // 分离主机名和端口
        $parts = explode(':', $host);
        $hostname = $parts[0];
        
        $isAllowed = false;
        foreach ($allowedHosts as $allowedHost) {
            if ($hostname === $allowedHost) {
                $isAllowed = true;
                break;
            }
            // 支持通配符
            if (strpos($allowedHost, '*') !== false) {
                $pattern = '/^' . str_replace(['.', '*'], ['\.', '.*'], $allowedHost) . '$/';
                if (preg_match($pattern, $hostname)) {
                    $isAllowed = true;
                    break;
                }
            }
        }
        
        if (!$isAllowed) {
            // 不在白名单中，使用默认域名
            $defaultHost = config('app.default_host', 'localhost');
            return $defaultHost;
        }
    }
    
    // 是否包含端口
    if (!$withPort && strpos($host, ':') !== false) {
        $parts = explode(':', $host);
        return $parts[0];
    }
    
    return $host;
}

/**
 * 安全地获取完整的域名 URL
 * 
 * 防止 Host Header 注入攻击
 * 
 * @param bool $withScheme 是否包含协议（http:// 或 https://）
 * @return string
 */
function safe_domain($withScheme = true)
{
    $host = safe_host(true);
    
    if (!$withScheme) {
        return $host;
    }
    
    $request = request();
    $scheme = $request->scheme();
    
    return $scheme . '://' . $host;
}
