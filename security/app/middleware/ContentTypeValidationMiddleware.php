<?php
namespace app\middleware;

/**
 * Content-Type 验证中间件
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 * 
 * 功能：
 * 1. 自动检测响应内容类型
 * 2. 为响应设置正确的 Content-Type 头
 * 3. 防止 Content-Type 与实际内容不匹配导致的安全问题
 * 
 */
class ContentTypeValidationMiddleware
{
    /**
     * 处理请求
     *
     * @param \think\Request $request
     * @param \Closure $next
     * @return mixed
     */
    public function handle($request, \Closure $next)
    {
        $response = $next($request);
        
        // 获取响应数据（可能是字符串或数组）
        $data = $response->getData();
        
        // 如果响应数据是数组，ThinkPHP 会自动转换为 JSON，无需处理
        if (is_array($data)) {
            // 确保设置正确的 Content-Type
            if (!$response->getHeader('Content-Type')) {
                $response->header(['Content-Type' => 'application/json; charset=utf-8']);
            }
            return $response;
        }
        
        // 获取响应内容（字符串）
        $content = $response->getContent();
        
        // 如果没有设置 Content-Type，根据内容自动设置
        if (!$response->getHeader('Content-Type')) {
            $contentType = $this->detectContentType($content);
            $response->header(['Content-Type' => $contentType]);
        }
        
        return $response;
    }

    /**
     * 检测内容类型
     *
     * @param mixed $content 响应内容
     * @return string Content-Type 值
     */
    protected function detectContentType($content): string
    {
        // 检测 JSON
        if ($this->isJson($content)) {
            return 'application/json; charset=utf-8';
        }
        
        // 检测 HTML
        if ($this->isHtml($content)) {
            return 'text/html; charset=utf-8';
        }
        
        // 检测 XML
        if ($this->isXml($content)) {
            return 'application/xml; charset=utf-8';
        }
        
        // 默认返回 HTML
        return 'text/html; charset=utf-8';
    }

    /**
     * 判断内容是否为 JSON
     *
     * @param mixed $content
     * @return bool
     */
    protected function isJson($content): bool
    {
        if (!is_string($content)) {
            return false;
        }
        
        // 空字符串不是 JSON
        $trimmed = trim($content);
        if (empty($trimmed)) {
            return false;
        }
        
        // JSON 必须以 { 或 [ 开头
        $firstChar = $trimmed[0];
        if ($firstChar !== '{' && $firstChar !== '[') {
            return false;
        }
        
        // 尝试解析 JSON
        json_decode($content);
        return json_last_error() === JSON_ERROR_NONE;
    }

    /**
     * 判断内容是否为 HTML
     *
     * @param mixed $content
     * @return bool
     */
    protected function isHtml($content): bool
    {
        if (!is_string($content)) {
            return false;
        }
        
        $trimmed = trim($content);
        if (empty($trimmed)) {
            return false;
        }
        
        // 检测常见的 HTML 标记
        $htmlPatterns = [
            '/^<!DOCTYPE/i',
            '/^<html/i',
            '/^<\!--/i',
            '/<(div|span|p|a|table|form|input|button|h[1-6]|ul|ol|li)/i',
        ];
        
        foreach ($htmlPatterns as $pattern) {
            if (preg_match($pattern, $trimmed)) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * 判断内容是否为 XML
     *
     * @param mixed $content
     * @return bool
     */
    protected function isXml($content): bool
    {
        if (!is_string($content)) {
            return false;
        }
        
        $trimmed = trim($content);
        if (empty($trimmed)) {
            return false;
        }
        
        // 检测 XML 声明或根元素
        if (preg_match('/^<\?xml/i', $trimmed)) {
            return true;
        }
        
        // 尝试解析 XML
        libxml_use_internal_errors(true);
        $xml = simplexml_load_string($content);
        libxml_clear_errors();
        
        return $xml !== false;
    }
}
