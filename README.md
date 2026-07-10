# URL Privacy Inspector

一个离线的 URL 参数隐私/追踪参数分析器。

它适合对应创意「链接参数查询」：把一条分享链接丢进来，快速判断里面是否包含常见广告追踪参数、点击 ID、邮件营销标识、疑似个人标识符，并给出清理后的链接。

## 功能

- 识别常见追踪参数：`utm_*`、`gclid`、`fbclid`、`msclkid`、`mc_cid`、`spm` 等。
- 识别高风险值形态：邮箱、手机号、UUID、长 token、长十六进制串、疑似 Base64。
- 输出：
  - 人类可读报告
  - JSON 报告
  - 清理后的 URL
- 完全离线运行，不上传链接。

## 安装/运行

```bash
python -m url_privacy_inspector "https://example.com?a=1&utm_source=x&email=me@example.com"
```

输出 JSON：

```bash
python -m url_privacy_inspector --json "https://example.com/?fbclid=abc&id=42"
```

只打印清理后的 URL：

```bash
python -m url_privacy_inspector --clean-only "https://example.com/?utm_source=x&id=42"
```

也可以从文件批量读取，一行一个 URL：

```bash
python -m url_privacy_inspector --input urls.txt --json
```

## 示例

```text
URL: https://example.com/article?id=42&utm_source=newsletter&fbclid=abc123
Risk: medium

Parameters:
- id=42
  level: low
  reason: 未命中特定规则，通常风险较低
- utm_source=newsletter
  level: medium
  reason: 广告/活动归因参数
- fbclid=abc123
  level: medium
  reason: 平台点击追踪 ID

Clean URL:
https://example.com/article?id=42
```

## 设计取舍

这个工具只做启发式判断。它不能证明某个链接“一定泄露隐私”，但能帮你在分享前快速发现明显的追踪参数和不该出现在 URL 里的个人信息。

