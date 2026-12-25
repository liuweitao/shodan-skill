# 扫描

只能扫描你有权评估的目标。执行前核对准确的目标列表，不得扩大用户要求的 CIDR 或地址集合。

## 参考和状态命令

```bash
shodan-skill scan ports
shodan-skill scan protocols
shodan-skill scan list --page 1
shodan-skill scan status SCAN_ID
```

端口和协议命令返回 Shodan 参考数据；列表和状态命令读取已有扫描元数据。

`scan status` 的 `data` 可能只有 `count`、`created`、`id` 和 `status`，即使状态为 `DONE` 也可能如此。CLI 没有 `scan results` 子命令。

一次教育套餐实测共提交 5 批、涉及 2,020 个目标。截至最后一次检查，各批次已等待 13 小时 39 分至 14 小时 33 分，全部仍为 `QUEUE`，最终等待时长未知。首批 20 个目标在提交时就已扣除 20 个扫描积分。排队可能跨夜，请保存任务 ID 后先返回，避免阻塞等待。需要跟踪进度时，为异步轮询设置截止时间，避免重复提交。

## 提交按需扫描

先进行不发送请求的预演：

```bash
shodan-skill --dry-run scan submit 192.0.2.10 --service 443:https
```

执行明确要求的扫描：

```bash
shodan-skill scan submit 192.0.2.10 --service 443:https
```

目标可以是经过校验的 IP 地址和 CIDR。重复使用 `--service PORT:PROTOCOL` 可以指定多个自定义服务。`--force` 请求与官方 SDK 兼容的 Enterprise 重新扫描行为，并会显示在预览中。按需扫描可能消耗扫描积分。

## 互联网范围扫描

```bash
shodan-skill --dry-run scan internet 443 https
shodan-skill scan internet 443 https
```

互联网范围扫描需要 Enterprise 权限，并具有广泛外部影响。direct 模式执行前，确定性预览会标明操作、目标范围、积分类别和可逆性。

严格模式下，应在叶子命令后添加 `--confirm --acknowledge-authorization`。direct 模式不要求这些兼容选项。

动态标识符和路径片段会在本地校验，防止分隔符或路径穿越片段改变请求端点。

官方 REST 参考：<https://developer.shodan.io/api>
