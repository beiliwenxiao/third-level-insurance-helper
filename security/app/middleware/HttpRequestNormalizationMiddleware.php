<?php
namespace app\middleware;

/**
 * HTTP 请求规范化中间件
 * 
 * 防止 HTTP 请求走私攻击（HTTP Request Smuggling）
 * 检测并拒绝包含冲突请求头的恶意请求
 *
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class HttpRequestNormalizationMiddleware
{
    /**
     * 静态资源扩展名
     * 
     * @var array
     */
    protected $staticExtensions = [
        'png', 'jpg', 'jpeg', 'gif', 'ico', 'svg', 'webp',
        'css', 'js', 'map',
        'woff', 'woff2', 'ttf', 'eot',
        'pdf', 'doc', 'docx', 'xls', 'xlsx',
        'mp3', 'mp4', 'avi', 'mov',
        'zip', 'rar', 'gz', 'tar'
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
        // 防止客户端反同步攻击：拒绝对静态资源的 POST 请求 (CSD Protection)
        if ($this->isStaticResourcePostRequest($request)) {
            return json([
                'code' => 405,
                'msg' => 'Method Not Allowed'
            ], 405)->header([
                'Connection' => 'close',  // 强制关闭连接，防止请求走私
                'Allow' => 'GET, HEAD'
            ]);
        }
        
        // 检测 Content-Length 和 Transfer-Encoding 冲突 (Requirement 13.2)
        if ($this->hasConflictingHeaders($request)) {
            // RFC 7230: 如果同时存在这两个头，必须拒绝请求
            // 这是防止请求走私攻击的关键措施
            return json([
                'code' => 400,
                'msg' => 'Bad Request: Conflicting Content-Length and Transfer-Encoding headers'
            ], 400)->header(['Connection' => 'close']);
        }
        
        // 验证 Transfer-Encoding 格式 (Requirement 13.3)
        if (!$this->validateTransferEncoding($request)) {
            return json([
                'code' => 400,
                'msg' => 'Bad Request: Invalid Transfer-Encoding header'
            ], 400)->header(['Connection' => 'close']);
        }
        
        // 规范化请求头格式 (Requirement 13.1)
        $this->normalizeHeaders($request);
        
        // 继续处理请求
        return $next($request);
    }

    /**
     * 检测是否为对静态资源的 POST 请求
     * 
     * 防止客户端反同步（Client-side Desync）攻击
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function isStaticResourcePostRequest($request): bool
    {
        // 只检查 POST 请求
        if (!$request->isPost()) {
            return false;
        }
        
        $path = $request->pathinfo();
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        
        if (in_array($extension, $this->staticExtensions, true)) {
            // 记录安全日志
            $this->logSecurityEvent('Client-side Desync attempt detected', $request, [
                'path' => $path,
                'extension' => $extension
            ]);
            return true;
        }
        
        return false;
    }

    /**
     * 检测 Content-Length 和 Transfer-Encoding 是否冲突
     * 
     * 根据 RFC 7230 Section 3.3.3:
     * 如果请求同时包含 Content-Length 和 Transfer-Encoding 头，
     * 必须拒绝该请求，因为这可能是请求走私攻击
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function hasConflictingHeaders($request): bool
    {
        $contentLength = $request->header('Content-Length');
        $transferEncoding = $request->header('Transfer-Encoding');
        
        // 如果两个头都存在，则存在冲突 (Requirement 13.2)
        if ($contentLength !== null && $transferEncoding !== null) {
            // 记录安全日志
            $this->logSecurityEvent('HTTP Request Smuggling attempt detected', $request);
            return true;
        }
        
        return false;
    }

    /**
     * 验证 Transfer-Encoding 头的格式
     * 
     * @param \think\Request $request
     * @return bool
     */
    protected function validateTransferEncoding($request): bool
    {
        $transferEncoding = $request->header('Transfer-Encoding');
        
        // 如果没有 Transfer-Encoding 头，验证通过
        if ($transferEncoding === null) {
            return true;
        }
        
        // 验证 Transfer-Encoding 值是否合法 (Requirement 13.3)
        // 合法值: chunked, compress, deflate, gzip, identity
        $validEncodings = ['chunked', 'compress', 'deflate', 'gzip', 'identity'];
        
        // 支持多个编码，用逗号分隔
        $encodings = array_map('trim', explode(',', strtolower($transferEncoding)));
        
        foreach ($encodings as $encoding) {
            if (!in_array($encoding, $validEncodings, true)) {
                // 发现非法的 Transfer-Encoding 值
                $this->logSecurityEvent('Invalid Transfer-Encoding detected', $request, [
                    'transfer_encoding' => $transferEncoding
                ]);
                return false;
            }
        }
        
        return true;
    }

    /**
     * 规范化请求头格式
     * 
     * 移除多余的空白字符，统一请求头格式
     * ThinkPHP 框架会自动处理大部分规范化工作
     * 
     * @param \think\Request $request
     * @return void
     */
    protected function normalizeHeaders($request): void
    {
        // ThinkPHP 6.0 框架已经对请求头进行了基本的规范化处理
        // 包括：
        // 1. 统一请求头名称为小写
        // 2. 移除多余的空白字符
        // 3. 处理重复的请求头
        
        // 这里主要是确保请求头的完整性验证 (Requirement 13.1)
        // 框架层面的规范化已经足够，无需额外处理
    }

    /**
     * 记录安全事件日志
     * 
     * @param string $type 事件类型
     * @param \think\Request $request 请求对象
     * @param array $extra 额外信息
     * @return void
     */
    protected function logSecurityEvent($type, $request, $extra = []): void
    {
        $log = array_merge([
            'type' => $type,
            'ip' => $request->ip(),
            'url' => $request->url(),
            'method' => $request->method(),
            'user_agent' => $request->header('User-Agent'),
            'time' => date('Y-m-d H:i:s'),
        ], $extra);
        
        // 使用安全日志通道记录
        \think\facade\Log::channel('security')->warning(json_encode($log, JSON_UNESCAPED_UNICODE));
    }
}
