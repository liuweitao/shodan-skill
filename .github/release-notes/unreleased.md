# Unreleased changes since [v2.1.0](v2.1.0.md)

- REST search now warns about common facet mistakes and missing facet data. Use `--facet-catalog FILE` for local comparisons with saved `search facets` JSON.
- Skill bundles now carry the package version and key declaration. Added guidance on credit budgets, zero counts, merged output, account timeouts and scan status.
- Uncached Trends searches now have a one-credit preview and no automatic retry.

## 简体中文

- REST 搜索会提示常见分面误写和分面数据缺失，可用 `--facet-catalog FILE` 对照已保存的 `search facets` JSON 进行本地校验。
- 四个平台的技能包增加版本和密钥变量声明，补充积分预算、零命中、混合输出、账户超时及扫描状态说明。
- Trends 搜索按未命中缓存时消耗一个查询积分预览，不自动重试。
