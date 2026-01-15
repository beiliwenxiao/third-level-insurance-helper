/**
 * JsonValidator - 前端 JSON 安全处理工具
 * 
 * 用于安全地解析、验证和清理 JSON 数据，防止 JSON 注入攻击
 * 
 * @version 1.0.0
 * @author 北里闻箫
 * @date 2025-12-27
 * @blog https://blog.csdn.net/beiliwenxiao
 * @repository https://github.com/beiliwenxiao/third-level-insurance-helper
 * @repository1 https://gitee.com/coderaaa/third-level-insurance-helper
 */
const JsonValidator = {
    /**
     * 安全解析 JSON
     * 
     * 使用 JSON.parse 而非 eval，并提供错误处理和默认值
     * 
     * @param {string} jsonString - 要解析的 JSON 字符串
     * @param {*} defaultValue - 解析失败时返回的默认值
     * @returns {*} 解析后的对象或默认值
     * 
     * @example
     * const data = JsonValidator.safeParse('{"name":"test"}', {});
     * const invalid = JsonValidator.safeParse('invalid json', null);
     */
    safeParse: function(jsonString, defaultValue) {
        // 设置默认值
        if (typeof defaultValue === 'undefined') {
            defaultValue = null;
        }

        try {
            // 验证输入类型
            if (typeof jsonString !== 'string') {
                console.warn('JsonValidator.safeParse: 输入不是字符串类型，类型为:', typeof jsonString);
                return defaultValue;
            }

            // 检查空字符串
            if (jsonString.trim() === '') {
                console.warn('JsonValidator.safeParse: 输入为空字符串');
                return defaultValue;
            }

            // 使用 JSON.parse 而非 eval（安全）
            const data = JSON.parse(jsonString);

            // 验证解析结果
            if (data === null || data === undefined) {
                console.warn('JsonValidator.safeParse: 解析结果为 null 或 undefined');
                return defaultValue;
            }

            return data;
        } catch (e) {
            // 输出详细的错误信息
            console.error('JsonValidator.safeParse: JSON 解析错误');
            console.error('错误信息:', e.message);
            console.error('JSON 字符串长度:', jsonString.length);
            console.error('JSON 前 200 字符:', jsonString.substring(0, 200));
            console.error('JSON 后 200 字符:', jsonString.substring(Math.max(0, jsonString.length - 200)));
            
            // 尝试找出问题位置
            if (e.message.includes('position')) {
                const match = e.message.match(/position (\d+)/);
                if (match) {
                    const pos = parseInt(match[1]);
                    const start = Math.max(0, pos - 50);
                    const end = Math.min(jsonString.length, pos + 50);
                    console.error('错误位置附近的字符:', jsonString.substring(start, end));
                    console.error('错误位置标记:', ' '.repeat(Math.min(50, pos - start)) + '^');
                }
            }
            
            return defaultValue;
        }
    },

    /**
     * 安全解析 URL 参数中的 JSON
     * 
     * 从 URL 参数中获取 JSON 数据并安全解析
     * 
     * @param {string} paramName - URL 参数名称
     * @param {*} defaultValue - 解析失败时返回的默认值
     * @returns {*} 解析后的对象或默认值
     * 
     * @example
     * // URL: ?config={"theme":"dark"}
     * const config = JsonValidator.parseFromUrlParam('config', {});
     */
    parseFromUrlParam: function(paramName, defaultValue) {
        if (typeof defaultValue === 'undefined') {
            defaultValue = null;
        }

        try {
            // 获取 URL 参数
            const urlParams = new URLSearchParams(window.location.search);
            const paramValue = urlParams.get(paramName);

            if (!paramValue) {
                return defaultValue;
            }

            // URL 解码
            const decodedValue = decodeURIComponent(paramValue);

            // 安全解析
            return this.safeParse(decodedValue, defaultValue);
        } catch (e) {
            console.warn('JsonValidator.parseFromUrlParam: 解析 URL 参数失败', e.message);
            return defaultValue;
        }
    },

    /**
     * 验证 JSON 结构
     * 
     * 根据提供的 schema 验证 JSON 数据结构
     * 
     * @param {*} data - 要验证的数据
     * @param {Object} schema - 验证规则
     * @returns {boolean} 验证是否通过
     * 
     * @example
     * const schema = {
     *   name: 'string',
     *   age: 'number',
     *   email: 'string'
     * };
     * const isValid = JsonValidator.validateStructure(data, schema);
     */
    validateStructure: function(data, schema) {
        if (!data || typeof data !== 'object') {
            return false;
        }

        if (!schema || typeof schema !== 'object') {
            return true; // 没有 schema 则认为验证通过
        }

        try {
            for (const key in schema) {
                if (!schema.hasOwnProperty(key)) {
                    continue;
                }

                const expectedType = schema[key];
                const actualValue = data[key];

                // 检查必需字段
                if (actualValue === undefined || actualValue === null) {
                    console.warn('JsonValidator.validateStructure: 缺少必需字段', key);
                    return false;
                }

                // 类型验证
                const actualType = typeof actualValue;
                
                if (expectedType === 'array') {
                    if (!Array.isArray(actualValue)) {
                        console.warn('JsonValidator.validateStructure: 字段类型不匹配', key, '期望: array, 实际:', actualType);
                        return false;
                    }
                } else if (actualType !== expectedType) {
                    console.warn('JsonValidator.validateStructure: 字段类型不匹配', key, '期望:', expectedType, '实际:', actualType);
                    return false;
                }
            }

            return true;
        } catch (e) {
            console.warn('JsonValidator.validateStructure: 验证过程出错', e.message);
            return false;
        }
    },

    /**
     * 清理 JSON 数据
     * 
     * 移除潜在的危险内容，如脚本标签、事件处理器等
     * 
     * @param {*} data - 要清理的数据
     * @returns {*} 清理后的数据
     * 
     * @example
     * const cleaned = JsonValidator.sanitize(userInput);
     */
    sanitize: function(data) {
        if (data === null || data === undefined) {
            return data;
        }

        // 处理字符串
        if (typeof data === 'string') {
            return this._sanitizeString(data);
        }

        // 处理数组
        if (Array.isArray(data)) {
            return data.map(item => this.sanitize(item));
        }

        // 处理对象
        if (typeof data === 'object') {
            const sanitized = {};
            for (const key in data) {
                if (data.hasOwnProperty(key)) {
                    sanitized[key] = this.sanitize(data[key]);
                }
            }
            return sanitized;
        }

        // 其他类型直接返回
        return data;
    },

    /**
     * 清理字符串（内部方法）
     * 
     * @private
     * @param {string} str - 要清理的字符串
     * @returns {string} 清理后的字符串
     */
    _sanitizeString: function(str) {
        if (typeof str !== 'string') {
            return str;
        }

        // 移除脚本标签
        str = str.replace(/<script[^>]*>.*?<\/script>/gi, '');
        
        // 移除事件处理器
        str = str.replace(/on\w+\s*=\s*["'][^"']*["']/gi, '');
        str = str.replace(/on\w+\s*=\s*[^\s>]*/gi, '');
        
        // 移除 javascript: 协议
        str = str.replace(/javascript:/gi, '');
        
        // 移除 iframe 标签
        str = str.replace(/<iframe[^>]*>.*?<\/iframe>/gi, '');
        
        // 移除 object 和 embed 标签
        str = str.replace(/<object[^>]*>.*?<\/object>/gi, '');
        str = str.replace(/<embed[^>]*>/gi, '');

        return str;
    },

    /**
     * 验证 JSON 字符串格式
     * 
     * 快速检查字符串是否为有效的 JSON 格式
     * 
     * @param {string} jsonString - 要验证的字符串
     * @returns {boolean} 是否为有效 JSON
     * 
     * @example
     * const isValid = JsonValidator.isValidJson('{"name":"test"}'); // true
     * const isInvalid = JsonValidator.isValidJson('invalid'); // false
     */
    isValidJson: function(jsonString) {
        if (typeof jsonString !== 'string') {
            return false;
        }

        try {
            JSON.parse(jsonString);
            return true;
        } catch (e) {
            return false;
        }
    },

    /**
     * 安全的 JSON 字符串化
     * 
     * 将对象转换为 JSON 字符串，并处理循环引用
     * 
     * @param {*} data - 要字符串化的数据
     * @param {*} defaultValue - 失败时返回的默认值
     * @returns {string} JSON 字符串或默认值
     * 
     * @example
     * const jsonStr = JsonValidator.safeStringify({name: 'test'}, '{}');
     */
    safeStringify: function(data, defaultValue) {
        if (typeof defaultValue === 'undefined') {
            defaultValue = '{}';
        }

        try {
            // 处理循环引用
            const seen = new WeakSet();
            const json = JSON.stringify(data, function(key, value) {
                if (typeof value === 'object' && value !== null) {
                    if (seen.has(value)) {
                        return '[Circular]';
                    }
                    seen.add(value);
                }
                return value;
            });

            return json;
        } catch (e) {
            console.warn('JsonValidator.safeStringify: JSON 字符串化失败', e.message);
            return defaultValue;
        }
    },

    /**
     * 深度克隆对象（通过 JSON）
     * 
     * 使用 JSON 序列化/反序列化进行深度克隆
     * 注意：会丢失函数、undefined、Symbol 等特殊值
     * 
     * @param {*} data - 要克隆的数据
     * @param {*} defaultValue - 克隆失败时返回的默认值
     * @returns {*} 克隆后的数据或默认值
     * 
     * @example
     * const cloned = JsonValidator.deepClone(original, {});
     */
    deepClone: function(data, defaultValue) {
        if (typeof defaultValue === 'undefined') {
            defaultValue = null;
        }

        try {
            const jsonStr = this.safeStringify(data);
            return this.safeParse(jsonStr, defaultValue);
        } catch (e) {
            console.warn('JsonValidator.deepClone: 深度克隆失败', e.message);
            return defaultValue;
        }
    },

    /**
     * 验证并清理 JSON 数据
     * 
     * 组合验证和清理功能
     * 
     * @param {string} jsonString - JSON 字符串
     * @param {Object} schema - 验证规则（可选）
     * @param {*} defaultValue - 默认值
     * @returns {*} 验证并清理后的数据
     * 
     * @example
     * const data = JsonValidator.validateAndSanitize(
     *   jsonString, 
     *   {name: 'string', age: 'number'}, 
     *   {}
     * );
     */
    validateAndSanitize: function(jsonString, schema, defaultValue) {
        if (typeof defaultValue === 'undefined') {
            defaultValue = null;
        }

        // 安全解析
        const data = this.safeParse(jsonString, defaultValue);
        
        if (data === defaultValue) {
            return defaultValue;
        }

        // 结构验证（如果提供了 schema）
        if (schema && !this.validateStructure(data, schema)) {
            console.warn('JsonValidator.validateAndSanitize: 结构验证失败');
            return defaultValue;
        }

        // 清理数据
        return this.sanitize(data);
    }
};

// 兼容性：支持 CommonJS 和 AMD
if (typeof module !== 'undefined' && module.exports) {
    module.exports = JsonValidator;
} else if (typeof define === 'function' && define.amd) {
    define(function() {
        return JsonValidator;
    });
}
