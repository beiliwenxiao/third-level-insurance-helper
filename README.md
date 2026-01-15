# 三级等保小帮手

#### 介绍
二级/三级等保
可能会用到的代码，以及修改方法。
因为二级/三级等保，涉及的细节比较多和繁琐。
同时，又经常会遇到老旧代码。因此很多繁琐的修改，是绕不过去的。
所以结合自身实践，特别原创与整合了一些通用的方法。
希望能对处理二级/三级等保有所帮助。

#### 使用说明

1、js文件夹下

1）vue2.7.18.js
因为vue2.x 官方只更新到了2.7.16。仍然会有以下漏洞
CVE-2024-9506: ReDoS vulnerability in vue package that is exploitable through inefficient regex evaluation in the parseHTML function

所以，用kiro修改了一个尝试的版本。
版本号改为vue2.7.18，本来想写17的，但是感觉18更吉利。

2)json-validator.js
用于处理json时的一些漏洞。
如：DOM-based JSON注入漏洞。

使用例子一：

首先包含json-validator.js文件。
<script src="__STATIC__/js/json-validator.js"></script>

// 修复前（不安全）
var info = JSON.parse($("#info").val().toString());
var data = JSON.parse(JSON.stringify(obj));

// 修复后（安全）
var info = JsonValidator.safeParse($("#info").val().toString(), {});
var data = JsonValidator.deepClone(obj, {});

2、secutiry文件夹下

包含了12个中间件，专门处理安全问题。
示例适用于 thinkPhp 6.x
说明文档：saveMiddlewareHelp.html
使用例子：middleware_usage_example.php












