# 多区域开通 AWS Config 和 Security Hub CSPM

Security Hub CSPM 的检查基于 AWS Config：Config 没开或只记录部分资源类型时，大部分控件看不到资源。两者都是区域级服务，资源分散在多个区域的账号要逐个区域开。这个脚本在一个账号里一次处理所有区域，不依赖组织和委派管理员，挂在 partner 组织下或独立的账号都能用。

默认配置：

- **Config**：记录全部资源类型，记录频率为每日（DAILY）。IAM 等全局资源只在 `--global-region`（默认 us-east-1）记录，其他区域不重复记录。投递到一个 S3 桶，不存在时自动创建，阻止公开访问，并按官方文档加桶策略。
- **Security Hub CSPM**：开通时不自动启用默认标准，只启用 `--standards` 里列出的标准（默认 AWS 基础安全最佳实践 FSBP）。不配委派管理员，不开跨区域汇总。

## 用法

在 CloudShell 或已配置好 profile 的机器上执行：

```bash
git clone https://github.com/ddpie/aws-security-scripts.git
cd aws-security-scripts/securityhub
chmod +x enable-config-cspm.sh

# 1. 先看各区域现状和计划
./enable-config-cspm.sh --dry-run

# 2. 执行（会再确认一次）
./enable-config-cspm.sh

# 3. 几分钟后查看状态，标准应为 READY
./enable-config-cspm.sh --verify
```

CloudShell 里不用填 `--profile`，用当前登录的账号。

## 参数

| 参数 | 说明 |
|---|---|
| `--profile` | AWS CLI profile，CloudShell 里不填 |
| `--account <账号ID>` | 核对当前凭证是不是这个账号，不是就退出 |
| `--regions a,b` | 只处理这些区域，默认所有已启用区域 |
| `--frequency DAILY\|CONTINUOUS` | Config 记录频率，默认 DAILY。CONTINUOUS 每次变更都记录，费用更高 |
| `--global-region <区域>` | IAM 等全局资源只在这个区域记录，默认 us-east-1。建议填主要使用的区域 |
| `--bucket <桶名>` | Config 投递用的 S3 桶，默认 `config-bucket-<账号ID>`。已存在的桶不改桶策略 |
| `--bucket-region <区域>` | 新建桶所在区域，默认同 `--global-region` |
| `--standards a,b` | 要启用的 CSPM 标准，默认 `fsbp`，可选值见下文。已启用的其他标准不会被关 |
| `--update-existing` | 已有的 Config recorder 改为全量记录和 `--frequency`。不加时只报告当前记录范围，不修改 |
| `--fix-incomplete` | 标准状态为 INCOMPLETE、原因是开 CSPM 时还没有 Config recorder 的，关掉再重新启用 |
| `--skip-config` / `--skip-cspm` | 只处理其中一项 |
| `--verify` | 只读查看各区域状态 |
| `--dry-run` | 只打印要做什么 |
| `--yes` | 跳过确认 |

每次运行的完整记录保存在当前目录 `enable-config-cspm-<模式>-<时间>.log`。

## `--standards` 可选值

| 值 | 标准 |
|---|---|
| `fsbp` | AWS Foundational Security Best Practices v1.0.0 |
| `cis-1.2` / `cis-1.4` / `cis-3.0` / `cis-5.0` | CIS AWS Foundations Benchmark |
| `nist-800-53` / `nist-800-171` | NIST SP 800-53 Rev.5 / 800-171 Rev.2 |
| `pci-3.2.1` / `pci-4.0.1` | PCI DSS |
| `tagging` | AWS Resource Tagging Standard |

例：`--standards fsbp,cis-3.0` 同时启用 FSBP 和 CIS 3.0。每多一个标准，控件检查次数和费用都会增加。

## 已有 Config 的账号

- 已有 recorder 时，默认只补投递通道、启动 recorder，不改记录范围和频率。dry-run 和问题汇总里会列出只记录部分资源类型的区域。
- 加 `--update-existing` 后改为全量记录和指定频率，沿用原 recorder 的名称和 IAM 角色。修改前建议截图或导出原配置：`aws configservice describe-configuration-recorders --region <区域>`。
- 改为全量记录后，Config 费用会增加；未限定资源类型的自定义 Config 规则触发次数也会增加。
- 其他服务建的 service-linked recorder 不会被改动。

## 其他说明

- 可重复运行，已完成的项自动跳过。某个区域失败（例如被 SCP 拒绝）只记录问题，继续处理其他区域，修好后重跑即可。
- 先有 Config recorder 再开 CSPM，标准才会正常就绪。如果某个区域先开了 CSPM、后开 Config，标准会停在 INCOMPLETE（原因 `NO_AVAILABLE_CONFIGURATION_RECORDER`），`--verify` 会提示，加 `--fix-incomplete` 重跑即可。
- 开通后控件结果一般需要一天左右出全。Config 规则以 `securityhub-` 开头，已有 EventBridge 规则推送 Config 不合规事件的，可按规则名排除这些规则，避免重复推送。
- 脚本不开新版 Security Hub（含 Inspector 计费），只开 Security Hub CSPM。
- 不提供关闭功能。要停止时，在各区域执行 `aws securityhub disable-security-hub` 和 `aws configservice stop-configuration-recorder --configuration-recorder-name default`。
