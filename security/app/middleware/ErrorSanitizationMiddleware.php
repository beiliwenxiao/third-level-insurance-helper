<?php
namespace app\middleware;

use app\common\SecurityHelper;
use think\facade\Log;

/**
 * 错误信息脱敏中间件
 * 
 * 捕获应用程序异常并脱敏错误信息，防止敏感信息泄露
 * 在生产环境中移除内网 IP、文件路径、SQL 语句等敏感信息
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class ErrorSanitizationMiddleware
{
    /**
     * 处理请求
     * 
     * 捕获所有异常，在生产环境中脱敏错误信息后返回
     * 
     * @param \think\Request $request
     * @param \Closure $next
     * @return \think\Response
     */
    public function handle($request, \Closure $next)
    {
        try {
            // 执行后续中间件和控制器逻辑
            return $next($request);
            
        } catch (\think\exception\HttpResponseException $e) {
            // HttpResponseException 是正常的响应异常（如重定向），直接抛出
            throw $e;
            
        } catch (\Throwable $e) {
            // 记录异常信息到日志（无论是否生产环境）
            $this->logError($e, $request);
            
            // 判断是否为生产环境
            $isProduction = !config('app.app_debug', false);
            
            if ($isProduction) {
                // 生产环境：脱敏错误信息 (Requirements 12.1, 12.2, 12.3, 12.4)
                return $this->handleProductionError($e, $request);
            } else {
                // 开发环境：抛出原始异常，便于调试
                throw $e;
            }
        }
    }

    /**
     * 处理生产环境的错误
     * 
     * 记录详细错误日志，但返回脱敏后的通用错误信息
     * 
     * @param \Throwable $e 异常对象
     * @param \think\Request $request 请求对象
     * @return \think\Response
     */
    protected function handleProductionError(\Throwable $e, $request)
    {
        // 记录完整的错误信息到日志（包含敏感信息，仅供内部排查）
        $this->logError($e, $request);
        
        // 脱敏错误信息 (Requirements 12.1, 12.2, 12.3)
        $sanitizedMessage = SecurityHelper::sanitizeErrorMessage($e->getMessage());
        
        // 根据异常类型返回不同的 HTTP 状态码
        $statusCode = $this->getHttpStatusCode($e);
        
        // 判断请求类型，返回相应格式的响应
        if ($this->isApiRequest($request)) {
            // API 请求：返回 JSON 格式 (Requirement 12.4)
            return json([
                'code' => $statusCode,
                'msg' => $this->getGenericErrorMessage($statusCode),
                'data' => null,
            ], $statusCode);
        } else {
            // Web 请求：返回 HTML 错误页面 (Requirement 12.4)
            return response($this->getErrorHtml($statusCode), $statusCode);
        }
    }

    /**
     * 记录错误日志
     * 
     * 记录完整的错误信息，包括堆栈跟踪，供内部排查使用
     * 
     * @param \Throwable $e 异常对象
     * @param \think\Request $request 请求对象
     * @return void
     */
    protected function logError(\Throwable $e, $request): void
    {
        // 构建详细的错误日志
        $logData = [
            'message' => $e->getMessage(),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
            'code' => $e->getCode(),
            'type' => get_class($e),
            'url' => $request->url(true),
            'method' => $request->method(),
            'ip' => SecurityHelper::getClientIp(),
            'user_agent' => $request->header('user-agent', ''),
            'trace' => $e->getTraceAsString(),
        ];
        
        // 记录到错误日志
        Log::error('Application Error: ' . $e->getMessage(), $logData);
    }

    /**
     * 根据异常类型获取 HTTP 状态码
     * 
     * @param \Throwable $e 异常对象
     * @return int HTTP 状态码
     */
    protected function getHttpStatusCode(\Throwable $e): int
    {
        // 如果异常有自定义状态码，使用它
        if (method_exists($e, 'getStatusCode')) {
            $code = $e->getStatusCode();
            if ($code >= 400 && $code < 600) {
                return $code;
            }
        }
        
        // 根据异常类型判断状态码
        $exceptionClass = get_class($e);
        
        // ThinkPHP 框架异常
        if (strpos($exceptionClass, 'think\\exception\\') !== false) {
            if (strpos($exceptionClass, 'HttpException') !== false) {
                return 404;
            }
            if (strpos($exceptionClass, 'ValidateException') !== false) {
                return 422;
            }
        }
        
        // 数据库异常
        if (strpos($exceptionClass, 'PDOException') !== false || 
            strpos($exceptionClass, 'DbException') !== false) {
            return 500;
        }
        
        // 默认返回 500
        return 500;
    }

    /**
     * 获取通用错误信息
     * 
     * 根据状态码返回用户友好的通用错误信息，不暴露系统细节
     * 
     * @param int $statusCode HTTP 状态码
     * @return string 通用错误信息
     */
    protected function getGenericErrorMessage(int $statusCode): string
    {
        // 通用错误信息映射 (Requirement 12.4)
        $messages = [
            400 => '请求参数错误，请检查后重试',
            401 => '未授权访问，请先登录',
            403 => '没有权限访问该资源',
            404 => '请求的资源不存在',
            405 => '不支持的请求方法',
            422 => '数据验证失败，请检查输入',
            429 => '请求过于频繁，请稍后重试',
            500 => '服务器内部错误，请稍后重试',
            502 => '网关错误，请稍后重试',
            503 => '服务暂时不可用，请稍后重试',
        ];
        
        return $messages[$statusCode] ?? '服务器错误，请稍后重试';
    }

    /**
     * 判断是否为 API 请求
     * 
     * @param \think\Request $request 请求对象
     * @return bool 是否为 API 请求
     */
    protected function isApiRequest($request): bool
    {
        // 获取完整路径（包含应用名）
        $path = get_full_path($request);
        
        if (strpos($path, 'api/') === 0 || strpos($path, 'shopapi/') === 0) {
            return true;
        }
        
        // 检查 Accept 头是否为 JSON
        $accept = $request->header('accept', '');
        if (strpos($accept, 'application/json') !== false) {
            return true;
        }
        
        // 检查是否为 AJAX 请求
        if ($request->isAjax()) {
            return true;
        }
        
        return false;
    }

    /**
     * 获取错误页面 HTML
     * 
     * 返回简洁的错误页面，不暴露系统信息
     * 
     * @param int $statusCode HTTP 状态码
     * @return string HTML 内容
     */
    protected function getErrorHtml(int $statusCode): string
    {
        $message = $this->getGenericErrorMessage($statusCode);
        $title = $statusCode . ' Error';
        
        return <<<HTML
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{$title}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .error-container {
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.1);
            padding: 60px 40px;
            text-align: center;
            max-width: 500px;
            width: 100%;
        }
        .error-code {
            font-size: 72px;
            font-weight: bold;
            color: #667eea;
            margin-bottom: 20px;
        }
        .error-message {
            font-size: 18px;
            color: #666;
            margin-bottom: 30px;
            line-height: 1.6;
        }
        .back-button {
            display: inline-block;
            padding: 12px 30px;
            background: #667eea;
            color: white;
            text-decoration: none;
            border-radius: 5px;
            transition: background 0.3s;
        }
        .back-button:hover {
            background: #5568d3;
        }
    </style>
</head>
<body>
    <div class="error-container">
        <div class="error-code">{$statusCode}</div>
        <div class="error-message">{$message}</div>
        <a href="/" class="back-button">返回首页</a>
    </div>
</body>
</html>
HTML;
    }
}
