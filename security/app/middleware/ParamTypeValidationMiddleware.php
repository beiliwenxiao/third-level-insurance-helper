<?php
namespace app\middleware;

use think\facade\Log;

/**
 * 参数类型验证中间件
 * 
 * 功能：
 * 1. 自动检测和转换整数类型参数
 * 2. 防止 SQL 注入攻击
 * 3. 支持自定义验证规则
 * 4. 记录异常参数日志
 * 
 * @author 北里闻箫(beiliwenxiao)
 * @date 2026-01-15
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
class ParamTypeValidationMiddleware
{
    /**
     * 需要强制转换为整数的参数名称
     * 
     * @var array
     */
    protected $integerParams = [
        // 通用 ID 参数
        'id',
        'uid',
        'user_id',
        
        // 分类相关
        'category_id',
        'pid',
        'parent_id',
        
        // 商品相关
        'goods_id',
        'sku_id',
        'spu_id',
        'attr_id',
        
        // 订单相关
        'oid',
        'order_id',
        'order_goods_id',
        
        // 其他常用参数
        'level',
        'sort',
        'status',
        'is_show',
        'is_delete',
        'page',
        'page_size',
        'limit',
        'offset',
        'type',
    ];
    
    /**
     * 路由特定的参数验证规则
     * 
     * @var array
     */
    protected $routeRules = [
        // 商品分类管理
        'admin/goods_category/*' => [
            'category_id' => 'integer|min:1',
            'pid' => 'integer|min:0',
            'level' => 'integer|between:1,3',
            'is_show' => 'integer|in:0,1',
        ],
        'shop/goods_category/*' => [
            'category_id' => 'integer|min:1',
            'pid' => 'integer|min:0',
            'level' => 'integer|between:1,2',
            'is_show' => 'integer|in:0,1',
        ],
    ];
    
    /**
     * 处理请求
     *
     * @param \think\Request $request
     * @param \Closure $next
     * @return mixed
     */
    public function handle($request, \Closure $next)
    {
        // 获取所有请求参数
        $params = $request->param();
        
        // 自动转换整数参数（收集需要转换的参数）
        $postUpdates = $this->convertIntegerParams($params, $request);
        
        // 将转换后的参数更新到 POST 和 GET 数据中
        if (!empty($postUpdates)) {
            $post = $request->post();
            $get = $request->get();
            $postChanged = false;
            $getChanged = false;
            foreach ($postUpdates as $key => $value) {
                if (is_array($post) && array_key_exists($key, $post)) {
                    $post[$key] = $value;
                    $postChanged = true;
                }
                if (is_array($get) && array_key_exists($key, $get)) {
                    $get[$key] = $value;
                    $getChanged = true;
                }
            }
            if ($postChanged) {
                $request->withPost($post);
            }
            if ($getChanged) {
                $request->withGet($get);
            }
        }
        
        // 应用路由特定的验证规则
        $this->applyRouteRules($request);
        
        return $next($request);
    }
    
    /**
     * 自动转换整数类型参数
     *
     * @param array $params
     * @param \think\Request $request
     * @return array 需要更新的参数键值对
     */
    protected function convertIntegerParams($params, $request)
    {
        $updates = [];
        foreach ($params as $key => $value) {
            // 跳过数组和对象
            if (is_array($value) || is_object($value)) {
                continue;
            }
            
            // 检查是否在整数参数列表中
            if (in_array($key, $this->integerParams)) {
                $originalValue = $value;
                $convertedValue = intval($value);
                
                // 记录可疑的转换（非数字字符串）
                if (!is_numeric($value) && $value !== '' && $value !== null) {
                    $this->logSuspiciousParam($request, $key, $originalValue, $convertedValue);
                }
                
                $updates[$key] = $convertedValue;
            }
        }
        return $updates;
    }
    
    /**
     * 应用路由特定的验证规则
     *
     * @param \think\Request $request
     * @return void
     */
    protected function applyRouteRules($request)
    {
        // 获取完整路径（包含应用名）
        $path = get_full_path($request);
        
        foreach ($this->routeRules as $pattern => $rules) {
            // 检查路由是否匹配
            if ($this->matchRoute($path, $pattern)) {
                $this->validateParams($request, $rules);
                break;
            }
        }
    }
    
    /**
     * 匹配路由模式
     *
     * @param string $path
     * @param string $pattern
     * @return bool
     */
    protected function matchRoute($path, $pattern)
    {
        // 将通配符转换为正则表达式
        $regex = str_replace(['/', '*'], ['\/', '.*'], $pattern);
        return preg_match('/^' . $regex . '$/', $path) === 1;
    }
    
    /**
     * 验证参数
     *
     * @param \think\Request $request
     * @param array $rules
     * @return void
     */
    protected function validateParams($request, $rules)
    {
        $post = $request->post();
        $get = $request->get();
        $postChanged = false;
        $getChanged = false;

        foreach ($rules as $param => $rule) {
            $value = $request->param($param);
            
            // 跳过空值（除非规则要求必填）
            if ($value === null || $value === '') {
                continue;
            }
            
            // 解析规则
            $ruleArray = explode('|', $rule);
            
            foreach ($ruleArray as $singleRule) {
                $result = $this->validateSingleRule($value, $singleRule, $param);
                if ($result === false) {
                    // 验证失败，记录日志
                    $this->logValidationFailure($request, $param, $value, $singleRule);
                    
                    // 设置为默认值
                    $defaultValue = $this->getDefaultValue($singleRule);
                    if (is_array($post) && array_key_exists($param, $post)) {
                        $post[$param] = $defaultValue;
                        $postChanged = true;
                    }
                    if (is_array($get) && array_key_exists($param, $get)) {
                        $get[$param] = $defaultValue;
                        $getChanged = true;
                    }
                    break;
                } elseif ($result !== true && $result !== null) {
                    // validateSingleRule 返回了转换后的值
                    if (is_array($post) && array_key_exists($param, $post)) {
                        $post[$param] = $result;
                        $postChanged = true;
                    }
                    if (is_array($get) && array_key_exists($param, $get)) {
                        $get[$param] = $result;
                        $getChanged = true;
                    }
                }
            }
        }

        if ($postChanged) {
            $request->withPost($post);
        }
        if ($getChanged) {
            $request->withGet($get);
        }
    }
    
    /**
     * 验证单个规则
     *
     * @param mixed $value
     * @param string $rule
     * @param string $param
     * @return bool|int false表示验证失败，true表示通过，int表示转换后的值
     */
    protected function validateSingleRule($value, $rule, $param)
    {
        // 整数类型验证
        if ($rule === 'integer') {
            if (!is_numeric($value)) {
                return false;
            }
            return intval($value);
        }
        
        // 最小值验证
        if (strpos($rule, 'min:') === 0) {
            $min = intval(substr($rule, 4));
            return intval($value) >= $min;
        }
        
        // 最大值验证
        if (strpos($rule, 'max:') === 0) {
            $max = intval(substr($rule, 4));
            return intval($value) <= $max;
        }
        
        // 范围验证
        if (strpos($rule, 'between:') === 0) {
            list($min, $max) = explode(',', substr($rule, 8));
            $intValue = intval($value);
            return $intValue >= intval($min) && $intValue <= intval($max);
        }
        
        // 枚举值验证
        if (strpos($rule, 'in:') === 0) {
            $allowedValues = explode(',', substr($rule, 3));
            return in_array($value, $allowedValues);
        }
        
        return true;
    }
    
    /**
     * 获取规则的默认值
     *
     * @param string $rule
     * @return mixed
     */
    protected function getDefaultValue($rule)
    {
        if (strpos($rule, 'min:') === 0) {
            return intval(substr($rule, 4));
        }
        
        if (strpos($rule, 'between:') === 0) {
            list($min, $max) = explode(',', substr($rule, 8));
            return intval($min);
        }
        
        return 0;
    }
    
    /**
     * 记录可疑参数日志
     *
     * @param \think\Request $request
     * @param string $param
     * @param mixed $originalValue
     * @param mixed $convertedValue
     * @return void
     */
    protected function logSuspiciousParam($request, $param, $originalValue, $convertedValue)
    {
        // 检测可能的 SQL 注入特征
        $sqlPatterns = [
            '/(\bor\b|\band\b)/i',
            '/[\'";]/',
            '/--/',
            '/\/\*/',
            '/\bunion\b/i',
            '/\bselect\b/i',
        ];
        
        $isSuspicious = false;
        foreach ($sqlPatterns as $pattern) {
            if (preg_match($pattern, $originalValue)) {
                $isSuspicious = true;
                break;
            }
        }
        
        if ($isSuspicious) {
            Log::channel('security')->warning('Suspicious parameter detected', [
                'type' => 'Potential SQL Injection',
                'ip' => $request->ip(),
                'url' => $request->url(true),
                'method' => $request->method(),
                'param' => $param,
                'original_value' => $originalValue,
                'converted_value' => $convertedValue,
                'user_agent' => $request->header('user-agent'),
                'time' => date('Y-m-d H:i:s'),
            ]);
        }
    }
    
    /**
     * 记录验证失败日志
     *
     * @param \think\Request $request
     * @param string $param
     * @param mixed $value
     * @param string $rule
     * @return void
     */
    protected function logValidationFailure($request, $param, $value, $rule)
    {
        Log::channel('security')->info('Parameter validation failed', [
            'type' => 'Validation Failure',
            'ip' => $request->ip(),
            'url' => $request->url(true),
            'method' => $request->method(),
            'param' => $param,
            'value' => $value,
            'rule' => $rule,
            'time' => date('Y-m-d H:i:s'),
        ]);
    }
}
