# 主机发现与 DNS

## 主机详情与搜索

读取主机记录，并可选择历史或精简响应：

```bash
shodan-skill host info 8.8.8.8
shodan-skill host info 8.8.8.8 --history
shodan-skill host info 8.8.8.8 --minify
```

`--history` 请求历史服务记录（Banner）。默认 JSON 中的记录仍在 `data.data[]`，无需查找单独的 `history` 键。主机详情的 `--minify` 只保留端口列表和主机概况，会省略 Banner。查看历史记录时请省去该选项。

搜索、计数或查看当前查询元数据：

```bash
shodan-skill search hosts "product:nginx" --page 1 --facets country:5
shodan-skill search count "port:443" --facets country:5
shodan-skill search facets
shodan-skill search filters
shodan-skill search tokens "product:nginx"
```

`search hosts --limit N` 只在本地截断返回的匹配项，不会重写已记录的 API 请求。`--fields`、`--facets`、`--minify` 和分页参数会保持原意转发。过滤器和分面应查询动态端点，不要依赖复制的静态清单。

REST 搜索的国家分面应写作 `country`。误写为 `country_name` 或 `country.name` 时，CLI 会在 stderr 提示。要检查更多名称，可保存 `search facets` 输出到 stdout 的 JSON，再与 `--facets` 一起传入 `--facet-catalog FILE`。校验在本地完成，原请求保持不变。分面返回 null 不能认定为零命中。

### 如何判断是否需要主机详情

每条搜索命中对应一条服务记录，同一 IP 可以出现多次。搜索默认开启 `--minify`，可能截断较大的字段。若存在 `metadata.truncated`，可查看截断信息。`--no-minify` 关闭搜索精简选项，`--fields` 仍会独立限制返回字段。先核对[结果中的字段路径](../concepts/output.md)，避免把 Banner 文本当成完整记录。

只有任务需要主机维度的信息且现有数据不足时，才考虑额外查询。按范围内去重后的 IP 数估算请求量和耗时。共享 IP 或通配符记录本身不足以证明资产归属，零命中也不能证明资产不存在。

### 分页与覆盖率

开始前设定页数上限、截止时间和查询积分预算。含过滤器的首页可能消耗 1 个查询积分，按 [REST 计费规则](https://developer.shodan.io/api)，首页之后每 100 条结果消耗 1 个查询积分。`--limit` 只截断本地结果，不能用来控制费用。

逐页核对退出码、`data.matches` 数组和非负整数 `data.total`。达到总数或任一预算上限就停止。遇到意外空页、重复页、总数变化、缺失字段或请求失败时，停止并注明原因。可能已扣费的超时请求不要自动重试。

例如，接口报告 240 条匹配，收到两页共 200 条后预算用尽，应报告“已收到 200/240 条匹配，预算用尽，覆盖不完整”。重复记录、去重后的 IP 数和本地截断情况应分别说明。

## 社区查询目录

`query list` 的当前页条目在 `data.matches` 中，目录总数在 `data.total` 中。

```bash
shodan-skill query list --page 1 --sort timestamp --order desc
shodan-skill query search nginx --page 1
shodan-skill query tags --limit 10
```

这些命令用于浏览社区查询目录。保存的查询只是需要审阅的输入，并不构成扫描或监控目标的授权。

## DNS

```bash
shodan-skill dns domain example.com --history --type A --page 1
shodan-skill dns resolve example.com,example.net
shodan-skill dns reverse 8.8.8.8,1.1.1.1
```

域名信息每次查询消耗一个查询积分。解析和反向解析属于只读操作。程序会在本地校验域名、IPv4/IPv6、记录类型和正数页码。

## 账户、工具和本地参考

```bash
shodan-skill account profile
shodan-skill account api-info
shodan-skill tools httpheaders
shodan-skill tools myip
shodan-skill reference filters
shodan-skill reference datapedia
```

查询套餐及剩余查询或扫描积分应使用 `account api-info`。其他响应中的通用 `credits` 字段不能作为权威余额。返回的请求头、账户详情和 DNS 信息可能敏感，应保留默认脱敏行为。

官方 REST 参考：<https://developer.shodan.io/api>
