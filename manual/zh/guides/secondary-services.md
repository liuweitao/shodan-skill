# Trends 与 Exploits

这两个命令组使用独立服务主机，不应路由到普通主机搜索端点。

## Trends

```bash
shodan-skill trends search "product:nginx" --facets country:10
shodan-skill trends filters
shodan-skill trends facets
```

Trends 使用 `https://trends.shodan.io`，适用于付费 Shodan 账户。每次未命中缓存的搜索消耗 1 个查询积分，同一 API 密钥同一时间只允许执行一次搜索。可选参数 `--facets` 接受单个属性，最多返回 100 个值。

官方参考：<https://developer.shodan.io/api/trends>

## Exploits

```bash
shodan-skill exploits search apache --page 2 --facets platform:5
shodan-skill exploits count apache --facets platform:5
```

Exploits 使用 `https://exploits.shodan.io/api`。`--limit N` 只在本地截断搜索匹配项，不会作为未支持的 API 参数发送。漏洞利用代码默认保留，只有在明确要求时才缩减：

```bash
shodan-skill exploits search apache --omit-code
shodan-skill exploits search apache --truncate-code 2000
```

官方参考：

- <https://developer.shodan.io/api/exploits/rest>
- <https://developer.shodan.io/api/exploit-specification>
