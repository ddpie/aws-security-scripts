# 多区域 GuardDuty / Inspector 告警汇总到一个区域

finding 只会发到所在区域的 EventBridge default 总线。推 webhook 的规则只建在一个区域时，其他区域的 finding 收不到。这个脚本在其他每个区域建一条转发规则，把 finding 送到中心区域的 default 总线，由那里已有的推送规则统一处理。webhook 地址、token、消息模板都只在中心区域配一份。

```
其他区域（每个区域一条转发规则）                  中心区域（--target-region）
GuardDuty / Inspector finding                     default 总线
  → default 总线                                    → 你的推送规则（输入转换器）
  → forward-findings-to-<中心区域> ──────────────▶   → API destination ──POST──► webhook
```

在委派管理员账号里执行：成员账号的 finding 会进委派管理员每个区域的 default 总线，一起转发。

## 第 1 步：在中心区域配推送规则

脚本不建推送规则。中心区域的 default 总线上没有启用的 GuardDuty 规则时，脚本会直接退出。在中心区域的 EventBridge 控制台：

1. **集成 → 连接 → 创建连接**：授权类型选「API 密钥」，填 webhook 校验用的请求头名和值。webhook 不校验时随便填一组。
2. **集成 → API 目标 → 创建 API 目标**：端点填 webhook 地址（https），方法 POST，连接选上一步建的。
3. **规则 → 创建规则**：事件总线选 `default`，事件模式填下面这段（只推 High 及以上）：
   ```json
   {"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"],"detail":{"severity":[{"numeric":[">=",7]}]}}
   ```
   目标选「EventBridge API 目标」，选第 2 步建的。需要改消息格式时，在目标上打开「输入转换器」，见下文。

事件模式里不要按 `region` 过滤，否则收不到转发过来的 finding。

### 输入转换器示例

输入路径（GuardDuty）：

```json
{"type":"$.detail.type","title":"$.detail.title","sev":"$.detail.severity","acct":"$.detail.accountId","region":"$.region","rtype":"$.detail.resource.resourceType","count":"$.detail.service.count","last":"$.detail.service.eventLastSeen","id":"$.detail.id"}
```

模板（通用 JSON）：

```json
{"title":"[GuardDuty] <type>","detail":"<title> | severity <sev> | 账号 <acct> · <region> | 资源 <rtype> | 累计 <count> 次 · 最近 <last>（UTC）","id":"<id>"}
```

模板（飞书自定义机器人，post 富文本）：

```json
{"msg_type":"post","content":{"post":{"zh_cn":{"title":"AWS安全告警 GuardDuty severity <sev>","content":[[{"tag":"text","text":"<title>"}],[{"tag":"text","text":"类型 <type> · 资源 <rtype>"}],[{"tag":"text","text":"账号 <acct> · <region>"}],[{"tag":"text","text":"累计 <count> 次 · 最近 <last>（UTC）"}],[{"tag":"a","text":"在 GuardDuty 控制台查看","href":"https://console.aws.amazon.com/guardduty/home?region=<region>#/findings?search=id%3D<id>"}]]}}}}
```

转发不改事件内容，`$.region` 还是 finding 所在的区域。

## 第 2 步：跑脚本

```bash
# 先看计划
./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --dry-run

# 执行：先打印计划，确认后执行，最后逐个区域验证
./forward-findings.sh --profile <委派管理员> --target-region us-west-2

# 只读验证
./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --verify

# 删除脚本建的规则和角色
./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --remove
```

CloudShell 里不用 `--profile`。每次运行都会在当前目录留一份 `forward-findings-<模式>-<时间>.log`，结尾有问题汇总。

| 参数 | 说明 |
|---|---|
| `--target-region` | 中心区域，必填 |
| `--profile` | AWS CLI profile；CloudShell 里不填 |
| `--account <账号ID>` | 可选：当前凭证不是这个账号就退出，防止在错误的账号里执行 |
| `--regions a,b` | 只处理这些源区域，默认所有已启用区域里开了 GuardDuty 的 |
| `--with-inspector` | 同时转发 Inspector finding（`Inspector2 Finding`）。中心区域也要有 Inspector 的推送规则 |
| `--rule-name` | 源区域的规则名，默认 `forward-findings-to-<中心区域>` |
| `--role-name` | IAM 角色名，默认 `EventBridgeForwardFindings-<中心区域>` |
| `--verify` | 只读验证 |
| `--remove` | 删除本脚本建的规则；角色只在带 `created-by=forward-findings.sh` 标签时删除 |
| `--dry-run` | 只打印要做什么 |
| `--yes` | 跳过确认 |

脚本建的资源：

- 每个源区域一条规则：匹配 `aws.guardduty` / `GuardDuty Finding`，目标是中心区域的 default 总线
- 一个 IAM 角色：信任 `events.amazonaws.com`，用 `aws:SourceAccount` 和 `aws:SourceArn` 限定为本账号的这条规则（[confused deputy 防护](https://docs.aws.amazon.com/eventbridge/latest/userguide/cross-service-confused-deputy-prevention.html)）；权限只有 `events:PutEvents` 到中心区域的 default 总线

执行账号要有 EventBridge 规则和 IAM 角色的读写权限。

## 测试

执行完成后脚本会打印一条测试命令，在一个源区域只生成一条 High 级别的测试 finding：

```bash
aws --profile <委派管理员> guardduty create-sample-findings --region <源区域> --detector-id <detector> \
  --finding-types Backdoor:EC2/DenialOfService.Udp
```

几分钟内 webhook 应收到一条消息，region 是这个源区域。

## 注意

- **不要在 GuardDuty 控制台点「生成示例发现」**。它给每种 finding type 各生成一条，webhook 会一下收到几十上百条。
- **以 webhook 实际收到为准**。规则「监控」页的 SuccessfulInvocationAttempts 只说明对方返回了 2xx。飞书收到格式不对的请求也返回 200，群里却没有消息。
- **控制台的输入转换器模板里不要写 `\n`**，实测会报「转换器无效：无效语法」。模板写成一行；飞书要换行就用 post 的多段落。
- **值不转义**：EventBridge 把字段值原样代进模板（[文档](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html)），拼出来不是合法 JSON 时事件不会投递。GuardDuty 的 `description` 可能带换行等控制字符，上面的模板都不用它。
- **规则只建在委派管理员账号里**。成员账号的 finding 会进委派管理员的 default 总线，不用在成员账号里建。
- **用 default 总线，不要新建自定义总线**。AWS 服务的事件只发到 default 总线。新版 EventBridge 控制台首页不列 default 总线，从左侧「事件总线」进入。
- **重复推送**：同一个 finding 再次出现时，按委派管理员设置的频率再推一次，默认 6 小时，可改成 15 分钟或 1 小时（[文档](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)），`id` 不变，可以用来去重。
- **源区域已有推送规则时会重复推送**。dry-run 会列出源区域已有的 GuardDuty / Inspector 规则，确认后删掉或用 `--regions` 跳过这个区域。
