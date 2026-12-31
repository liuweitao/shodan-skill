# Agent 平台

规范架构如下：

```text
自然语言请求
  -> 平台 Skill
  -> 已安装的 shodan-skill CLI
  -> 共享校验、安全、传输、输出和脱敏
  -> Shodan 服务
```

先安装 Python CLI，再把生成的 Skill Bundle 安装到平台发现目录：

```bash
python -m pip install shodan-skill
python scripts/install_skill.py --platform codex
python scripts/install_skill.py --platform openclaw
python scripts/install_skill.py --platform claude-code
python scripts/install_skill.py --platform hermes
```

仓库根目录的 `SKILL.md` 是社区目录收录的规范入口。`platforms/` 中的文件由该 Skill 和聚焦参考生成，不得手工修改或作为多个独立 Skill 提交。替换已有 Bundle 前，安装程序会请求确认；仅在确实需要替换时使用 `--yes`。

## 更新与本地定制

同一发布版本的 CLI 和四个平台的 Bundle 使用相同版本号，需分别更新。建议将 `shodan-skill --version` 与已安装 `SKILL.md` 中的 `metadata.version` 对照，使用同一版本的发布文件。

安装程序会整体替换原目录，成功后不会保留旧副本。更新前请将本地改动备份到安装目录之外。仓库的一致性校验只覆盖随版本发布的文件，无法校验本地定制内容。

## 请求行为

明确的自然语言操作请求会按照当前安全模式，与显式 CLI 命令同样处理。Agent 必须校验指定目标、保持请求范围，并调用已安装的 CLI。已配置密钥、可用积分或 Enterprise 权限不能授权未声明的操作。

示例：

```text
显示 8.8.8.8 当前的 Shodan 主机记录。
统计匹配 port:443 的主机数量，不执行完整主机搜索。
对我明确授权的目标预演一次 Shodan 扫描请求。
获取端口 22 和 443 的十条实时记录。
```

Agent Skill 使用渐进式参考处理搜索、扫描、Streaming、Enterprise、Schema 和安全规则。面向用户的连续教程属于本说明书，平台 Bundle 应保持简洁并专注于操作。
