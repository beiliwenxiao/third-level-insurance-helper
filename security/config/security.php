<?php
/**
 * 安全配置文件
 * 
 * @author 北里闻箫
 * @date 2026-01-14
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 * 
 * 本配置文件定义了系统的安全相关配置项，包括：
 * - CORS 跨域白名单
 * - URL 重定向白名单
 * - 可信代理配置
 * - 安全响应头
 * - CSRF 保护配置
 * - HTTPS 强制跳转
 * - JavaScript 依赖版本要求
 */

return [
    // ==================== CORS 配置 ====================
    
    /**
     * CORS 白名单
     * 只有在此列表中的域名才允许跨域访问
     */
    'cors_whitelist' => array_filter([
        // 生产环境域名（始终允许）
        'https://www.yourdomain.com',
        
        // 测试环境域名（始终允许）
        'https://test.yourdomain.com',
        
        // 微信小程序相关域名
        'https://servicewechat.com',    // 小程序请求来源域名
        'https://wx.qlogo.cn',          // 微信头像域名
        'https://res.wx.qq.com',        // 微信资源域名
        'https://mp.weixin.qq.com',     // 微信公众平台
        
        // 阿里云相关域名
        'https://at.alicdn.com',        // 阿里云图标字体
        'https://yourbucket.oss-cn-region.aliyuncs.com',  // 阿里云 OSS 存储
        
        // Google 服务（可选）
        'https://content-autofill.googleapis.com',
        'https://optimisationguide-pa.googleapis.com',
        
        // 高德地图服务
        'https://aps.amap.com',
        
        // 开发环境域名（仅在调试模式下）
        env('APP_DEBUG') ? 'http://localhost' : null,
        env('APP_DEBUG') ? 'http://localhost:8080' : null,
        env('APP_DEBUG') ? 'http://127.0.0.1' : null,
        env('APP_DEBUG') ? 'http://127.0.0.1:8080' : null,
        env('APP_DEBUG') ? 'http://admin.yourdomain.test' : null,
    ]),
    
    // ==================== Host Header 配置 ====================
    
    /**
     * 允许的 Host 白名单
     * 防止 Host Header 注入攻击
     */
    'allowed_hosts' => [
        // 主站域名
        'www.yourdomain.com',
        
        // 测试环境
        'test.yourdomain.com',
        
        // 移动端
        'm.yourdomain.com',
        
        // 本地开发
        'localhost',
        '127.0.0.1',
        
        // 支持通配符（可选）
        // '*.yourdomain.com',
    ],
    
    /**
     * Host 验证严格模式
     * true: 只允许白名单中的 Host
     * false: 仅验证格式，不限制白名单（开发环境可用）
     */
    'host_strict_mode' => !env('APP_DEBUG', false),
    
    // ==================== URL 重定向配置 ====================
    
    /**
     * 允许重定向的域名白名单
     * 防止开放重定向漏洞
     */
    'allowed_redirect_hosts' => [
        // 主站域名
        'www.yourdomain.com',
        
        // 测试环境
        'test.yourdomain.com',
        
        // 移动端
        'm.yourdomain.com',
        
        // 本地开发
        'localhost',
        '127.0.0.1',
    ],
    
    // ==================== 代理配置 ====================
    
    /**
     * 可信代理 IP 列表
     * 只有来自这些 IP 的请求才会信任 X-Forwarded-For 等头
     */
    'trusted_proxies' => [
        // 本地开发环境
        '127.0.0.1',
        '::1',
        
        // 内网 IP 段（根据实际网络环境配置）
        '192.168.0.0/16',
        '10.0.0.0/8',
        
        // 如果使用阿里云 SLB/CLB，添加其 IP
        // 如果使用 Nginx 反向代理，添加 Nginx 服务器 IP
        // 生产环境请根据实际情况配置具体 IP
    ],
    
    // ==================== 安全响应头配置 ====================
    
    /**
     * 内容安全策略 (CSP) 白名单配置
     */
    'csp_whitelist' => [
        // 字体来源白名单
        'font_src' => array_filter([
            "'self'",
            'data:',
            'https://at.alicdn.com',  // 阿里云图标字体 (HTTPS)
            // 仅在非 HTTPS 环境下允许 HTTP 阿里云图标
            !isset($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off' ? 'http://at.alicdn.com' : null,
        ]),
        
        // 脚本来源白名单
        'script_src' => array_filter([
            "'self'",
            "'unsafe-inline'",
            "'unsafe-eval'",
            'https://map.qq.com',  // 腾讯地图 API
            'https://mapapi.qq.com',  // 腾讯地图 API v2
            // CLodop 打印组件（仅本地开发环境）
            // 生产环境使用 HTTPS 时，这些 HTTP localhost 会被过滤掉
            !isset($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off' ? 'http://localhost:18000' : null,
            !isset($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off' ? 'http://localhost:8000' : null,
            'https://cdn.bootcdn.net',// 谷歌字体 CDN https://cdn.bootcdn.net/ajax/libs/highcharts/11.4.0/highcharts.min.js
            // 如需添加其他 CDN，在此添加
            'http://webapi.amap.com',
        ]),
        
        // 样式来源白名单
        'style_src' => array_filter([
            "'self'",
            "'unsafe-inline'",
            'https://at.alicdn.com',  // 阿里云图标样式 (HTTPS)
            // 仅在非 HTTPS 环境下允许 HTTP 阿里云图标
            !isset($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off' ? 'http://at.alicdn.com' : null,
        ]),
        
        // 图片来源白名单
        'img_src' => [
            "'self'",
            'data:',
            'https:',
        ],
        
        // 连接来源白名单（AJAX、WebSocket 等）
        'connect_src' => array_filter([
            "'self'",
            'https://pr.map.qq.com',  // 腾讯地图统计接口
            'https://mapapi.qq.com',  // 腾讯地图 API
            'https://test.yourdomain.com',  // 测试环境 API
            // 开发环境（仅在调试模式下）
            env('APP_DEBUG') ? 'http://test.yourdomain.test' : null,
        ]),
        
        // 媒体来源白名单（音频、视频）
        'media_src' => [
            "'self'",
            'https:',
        ],
        
        // 框架来源白名单（iframe）
        'frame_src' => [
            "'self'",
        ],
    ],
    
    /**
     * 安全响应头
     */
    'headers' => [
        // 防止点击劫持
        'X-Frame-Options' => 'SAMEORIGIN',
        
        // 防止 MIME 类型嗅探
        'X-Content-Type-Options' => 'nosniff',
        
        // XSS 保护
        'X-XSS-Protection' => '1; mode=block',
        
        // Referer 策略，防止信息泄露
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
    ],
    
    // ==================== CSRF 配置 ====================
    
    /**
     * CSRF 保护排除的路由
     * 这些路由不进行 CSRF 验证（通常是 API 路由）
     */
    'csrf_except' => [
        // API（使用 Token 认证）
        'api/*',

        // 插件 API 路由（使用 Token 认证，不需要 CSRF 验证）
        // 使用通配符匹配所有插件的 API 路由：插件名/api/*
        '*/api/*',              // 匹配所有插件 API（如 presale/api/*, seckill/api/* 等）

        // 管理后台接口（内部 AJAX 调用）
        'admin/*',
        
        // Workerman WebSocket 网关
        'gateway/*',
        
        // 支付回调（第三方回调无法携带 CSRF Token）
        'pay/*',
        
        // 第三方接口回调
        'callback/*',
        
        // 定时任务（内部调用）
        'cron/*',
        
        // 公开 API 接口
        'public/api/*',
    ],
    
    // ==================== HTTPS 配置 ====================
    
    /**
     * 是否强制 HTTPS 跳转
     * 生产环境建议设置为 true
     */
    'force_https' => env('FORCE_HTTPS', false),
    
    /**
     * HSTS (HTTP Strict Transport Security) 配置
     */
    'hsts' => [
        // HSTS 有效期（秒），建议 1 年
        'max_age' => 31536000,
        
        // 是否包含子域名
        'include_subdomains' => true,
        
        // 是否预加载（需要向浏览器厂商提交）
        'preload' => false,
    ],
    
    // ==================== 缓存控制配置 ====================
    
    /**
     * 需要禁用缓存的路由模式
     * 这些路由的响应将设置 no-store 缓存策略
     */
    'no_cache_patterns' => [
        // 管理后台（所有页面）
        '/admin/',

        // WebSocket 网关
        '/gateway/',
        
        // 支付相关
        '/pay/',
        
        // 定时任务
        '/cron/',
    ],
    
    // ==================== JavaScript 依赖版本要求 ====================
    
    /**
     * JavaScript 依赖库的最低安全版本
     */
    'js_dependencies' => [
        'jquery' => '3.7.1',
        'vue' => '2.7.18', // 由于各种原因无法使用vue 3.x 版本。只能在vue 2.7.16的基础上，作轻微调整。见/js/vue-2.7.18.js
    ],
    
    // ==================== 输入过滤配置 ====================
    
    /**
     * SQL 注入检测模式
     */
    'sql_injection_patterns' => [
        '/(\%27)|(\')|(\-\-)|(\%23)|(#)/i',
        '/((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i',
        '/\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i',
        '/((\%27)|(\'))union/i',
        '/exec(\s|\+)+(s|x)p\w+/i',
        '/UNION(\s+)SELECT/i',
        '/INSERT(\s+)INTO/i',
        '/DELETE(\s+)FROM/i',
        '/DROP(\s+)TABLE/i',
        '/UPDATE(\s+)\w+(\s+)SET/i',
    ],
    
    /**
     * XSS 检测模式
     */
    'xss_patterns' => [
        '/<script\b[^>]*>(.*?)<\/script>/is',
        '/javascript:/i',
        '/on\w+\s*=/i',
        '/<iframe/i',
        '/<object/i',
        '/<embed/i',
        '/<applet/i',
    ],
    
    /**
     * XSS 过滤白名单
     * 这些参数允许包含 HTML 内容（如富文本编辑器）
     */
    'xss_filter_whitelist' => [
        // 文本字段
        'description',          // 通用描述字段
        
        // 文章/帮助相关
        'content',              // 文章内容
    ],
    
    // ==================== 安全日志配置 ====================
    
    /**
     * 是否启用安全事件日志
     */
    'enable_security_log' => true,
    
    /**
     * 安全日志级别
     */
    'security_log_level' => 'warning',
    
    // ==================== 错误信息脱敏配置 ====================
    
    /**
     * 生产环境是否脱敏错误信息
     */
    'sanitize_errors' => !env('APP_DEBUG', false),
    
    /**
     * 通用错误信息（生产环境使用）
     */
    'generic_error_message' => '服务器内部错误，请稍后重试',
];
