#!/usr/bin/env bash
# 各区域的 GuardDuty（可选 Inspector）finding 转发到一个中心区域的 default 总线，
# 由那里已有的规则（例如推 webhook 的规则）统一处理。在委派管理员账号里执行。
#
# 用法：
#   ./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --dry-run   # 只看计划
#   ./forward-findings.sh --profile <委派管理员> --target-region us-west-2             # 计划 → 确认 → 执行
#   ./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --verify    # 只读验证
#   ./forward-findings.sh --profile <委派管理员> --target-region us-west-2 --remove    # 删除本脚本建的规则和角色
#   每次运行的完整记录保存在当前目录 forward-findings-<模式>-<时间>.log
#
# 参数：
#   --target-region <区域> 中心区域（必填），它的 default 总线上要已有启用的 GuardDuty 规则
#   --profile <名称>       AWS CLI profile。CloudShell 里不填，用当前登录的账号
#   --account <账号ID>     可选：核对当前凭证是不是这个账号，不是就退出
#   --regions <a,b,...>    只处理这些源区域（默认：所有已启用区域里开了 GuardDuty 的，不含中心区域）
#   --with-inspector       同时转发 Inspector finding
#   --rule-name <名称>     源区域的规则名（默认 forward-findings-to-<中心区域>）
#   --role-name <名称>     转发用的 IAM 角色名（默认 EventBridgeForwardFindings-<中心区域>）
#   --verify               只读验证
#   --remove               删除本脚本建的规则和角色
#   --dry-run              只打印要做什么，不做修改
#   --yes                  跳过确认
#
# 只在源区域建规则，中心区域不建（否则会转给自己）；中心区域已有的规则、connection、
# API destination 都不改。可重复运行，已建好的按本次参数覆盖。
set -uo pipefail

PROFILE=""; ACCT=""; TGT=""; ONLY=""; INS=0; RULE=""; ROLE=""; MODE=apply; DRY=0; YES=0
die() { echo "[$(date '+%H:%M:%S')] ✗ 错误: $*" >&2; exit 1; }
val() { [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 需要一个值"; }
setmode() { [[ $MODE == apply ]] || die "--verify 和 --remove 只能选一个"; MODE=$1; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --target-region)  val "$@"; TGT=$2; shift 2;;
    --profile)        val "$@"; PROFILE=$2; shift 2;;
    --account)        val "$@"; ACCT=$2; shift 2;;
    --regions)        val "$@"; ONLY=$2; shift 2;;
    --with-inspector) INS=1; shift;;
    --rule-name)      val "$@"; RULE=$2; shift 2;;
    --role-name)      val "$@"; ROLE=$2; shift 2;;
    --verify)         setmode verify; shift;;
    --remove)         setmode remove; shift;;
    --dry-run)        DRY=1; shift;;
    --yes)            YES=1; shift;;
    -h|--help)        sed -n '2,26p' "$0"; exit 0;;
    *) die "未知参数 $1";;
  esac
done
RE='^[a-z]{2}(-[a-z]+)+-[0-9]+$'
[[ -n $TGT ]] || die "缺少 --target-region <中心区域>"
[[ $TGT =~ $RE ]] || die "--target-region 不对: ${TGT}"
[[ -z $ACCT || $ACCT =~ ^[0-9]{12}$ ]] || die "--account 必须是 12 位账号 ID"
[[ $MODE == verify && $DRY == 1 ]] && die "--verify 本身只读，不用加 --dry-run"
RULE=${RULE:-forward-findings-to-$TGT}
ROLE=${ROLE:-EventBridgeForwardFindings-$TGT}
[[ $RULE =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "--rule-name 只能用字母、数字、. _ -，最长 64 位"
[[ $ROLE =~ ^[A-Za-z0-9+=,.@_-]{1,64}$ ]] || die "--role-name 不合法或超过 64 位"
command -v aws >/dev/null || die "没找到 aws 命令，请先安装 AWS CLI v2"

# 屏幕输出同时写进记录文件
LOG="$PWD/forward-findings-$([[ $DRY == 1 ]] && echo dry-run || echo "$MODE")-$(date '+%Y%m%d-%H%M%S').log"
exec > >(tee -a "$LOG") 2>&1
SECONDS=0
ts()   { date '+%H:%M:%S'; }
step() { echo; echo "[$(ts)] ===== $* ====="; }
PROBLEMS=()
problem() { PROBLEMS+=("$*"); }
summary() {
  echo
  echo "[$(ts)] ===== 问题汇总 ====="
  if [[ ${#PROBLEMS[@]} -eq 0 ]]; then echo "  无"; else for p in "${PROBLEMS[@]}"; do echo "  - $p"; done; fi
  echo "用时 $((SECONDS / 60)) 分 $((SECONDS % 60)) 秒。完整记录: ${LOG}"
}

if [[ -n $PROFILE ]]; then a() { aws --profile "$PROFILE" "$@"; }; PF="--profile ${PROFILE} "; else a() { aws "$@"; }; PF=""; fi
ERR=$(mktemp); OUT=$(mktemp); trap 'rm -f "$ERR" "$OUT"' EXIT
lasterr() { grep -v '^[[:space:]]*$' "$ERR" | tail -n1; }
words() { tr '\t' '\n' | grep -v '^None$' | grep -v '^$' | tr '\n' ' ' | sed 's/ *$//'; }
# 去掉转发规则自己（本脚本的规则名和默认前缀），剩下的才是真正的接收/推送规则
not_fwd()  { tr ' ' '\n' | awk -v r="$RULE" 'NF && $0 != r && index($0, "forward-findings-to-") != 1' | tr '\n' ' ' | sed 's/ *$//'; }
only_fwd() { tr ' ' '\n' | awk -v r="$RULE" 'NF && ($0 == r || index($0, "forward-findings-to-") == 1)' | tr '\n' ' ' | sed 's/ *$//'; }
plhint() {
  local pl; pl=$(aws configure list-profiles 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
  [[ -n $pl ]] && echo " 本机的 profile 有: ${pl}，用 --profile <名称> 指定。"
}

case $MODE in apply) MN="执行";; verify) MN="只读验证";; remove) MN="删除";; esac
[[ $DRY == 1 ]] && MN="${MN}（dry-run，不修改）"
echo "[$(ts)] forward-findings.sh · 模式: ${MN}"
ME=$(a sts get-caller-identity --query Account --output text 2>"$ERR") || die "无法获取当前账号（检查凭证或 --profile）: $(lasterr)$([[ -z $PROFILE ]] && plhint)"
WHO=$(a sts get-caller-identity --query Arn --output text 2>/dev/null)
ALIAS=$(a iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null | words)
echo "当前凭证: ${WHO}"
[[ -z $ACCT || $ME == "$ACCT" ]] || die "当前凭证是账号 ${ME}${ALIAS:+（${ALIAS}）}，不是 --account 指定的 ${ACCT}，没有做任何修改。$([[ -z $PROFILE ]] && plhint)"
echo "  账号: ${ME}${ALIAS:+（别名 ${ALIAS}）}$([[ -n $ACCT ]] && echo '，和 --account 一致 ✓')"
BUS="arn:aws:events:${TGT}:${ME}:event-bus/default"
ROLE_ARN="arn:aws:iam::${ME}:role/${ROLE}"
TAG="forward-findings.sh"
if [[ $INS == 1 ]]; then
  PATTERN='{"source":["aws.guardduty","aws.inspector2"],"detail-type":["GuardDuty Finding","Inspector2 Finding"]}'
else
  PATTERN='{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}'
fi
# 信任策略加 aws:SourceAccount / aws:SourceArn（EventBridge 文档的 confused deputy 防护），只允许本账号这条规则使用
TRUST=$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"%s"},"ArnLike":{"aws:SourceArn":"arn:aws:events:*:%s:rule/%s"}}}]}' "$ME" "$ME" "$RULE")
PERM=$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"events:PutEvents","Resource":"%s"}]}' "$BUS")
TARGETS=$(printf '[{"Id":"to-%s","Arn":"%s","RoleArn":"%s"}]' "$TGT" "$BUS" "$ROLE_ARN")

if [[ -n $ONLY ]]; then
  RLIST=${ONLY//,/ }
else
  RLIST=$(a ec2 describe-regions --region "$TGT" --filters Name=opt-in-status,Values=opt-in-not-required,opted-in \
    --query 'Regions[].RegionName' --output text 2>"$ERR") || die "查询区域列表失败: $(lasterr)"
fi
SRC=()
for R in $RLIST; do
  [[ $R =~ $RE ]] || die "区域名不对: '${R}'（--regions 用逗号分隔，比如 us-east-1,ap-northeast-1）"
  [[ $R == "$TGT" ]] || SRC+=("$R")
done
N=${#SRC[@]}
[[ $N -gt 0 ]] || die "除了 ${TGT} 没有别的区域可处理"

echo "汇总到 ${TGT} 的 default 总线 · 转发 $([[ $INS == 1 ]] && echo 'GuardDuty + Inspector' || echo 'GuardDuty') finding"
echo "源区域规则名 ${RULE} · IAM 角色 ${ROLE}"

# ---------- 中心区域：确认有规则接收（只读） ----------
if [[ $MODE != remove ]]; then
  step "1 检查 ${TGT} 有没有接收规则"
  q="Rules[?!ManagedBy && State=='ENABLED' && EventPattern && contains(EventPattern, 'aws.guardduty')].Name"
  RECV=$(a events list-rules --region "$TGT" --query "$q" --output text 2>"$ERR" | words) || true
  [[ -s $ERR ]] && die "读取 ${TGT} 的规则失败: $(lasterr)"
  FWD_IN_TGT=$(echo "$RECV" | only_fwd)
  RECV=$(echo "$RECV" | not_fwd)
  [[ -n $RECV ]] || die "${TGT} 的 default 总线上没有启用的 GuardDuty 规则，转发过去没人接收。先在 ${TGT} 建好推送规则（见 README）再跑"
  echo "  ✓ 接收规则: ${RECV}（不会修改）"
  if [[ -n $FWD_IN_TGT ]]; then
    echo "  ⚠ ${TGT} 自己也有转发规则 ${FWD_IN_TGT}（之前用别的中心区域跑过？），可能来回转发"
    problem "${TGT}: 有转发规则 ${FWD_IN_TGT}，请确认不会和这次的转发形成循环"
  fi
  TD=$(a guardduty list-detectors --region "$TGT" --query 'DetectorIds[0]' --output text 2>/dev/null | words)
  if [[ -n $TD ]] && a guardduty describe-organization-configuration --region "$TGT" --detector-id "$TD" >/dev/null 2>&1; then
    echo "  ✓ 本账号是 GuardDuty 委派管理员，成员账号的 finding 也会一起转发"
  else
    echo "  ⚠ 本账号不是 GuardDuty 委派管理员（或无权限确认），只会转发本账号自己的 finding"
    problem "本账号不是 GuardDuty 委派管理员（或无权限确认），请确认在委派管理员账号里执行"
  fi
  q="Rules[?!ManagedBy && State=='ENABLED' && EventPattern && contains(EventPattern, 'aws.guardduty') && contains(EventPattern, '\"region\"')].Name"
  RF=$(a events list-rules --region "$TGT" --query "$q" --output text 2>/dev/null | words)
  if [[ -n $RF ]]; then
    echo "  ⚠ 规则 ${RF} 的匹配条件里有 region，可能只收 ${TGT} 自己的 finding"
    problem "${TGT}: 接收规则 ${RF} 按 region 过滤，请确认能收到其他区域的 finding"
  fi
  if [[ $INS == 1 ]]; then
    q="Rules[?!ManagedBy && State=='ENABLED' && EventPattern && contains(EventPattern, 'aws.inspector2')].Name"
    RI=$(a events list-rules --region "$TGT" --query "$q" --output text 2>/dev/null | words | not_fwd)
    if [[ -z $RI ]]; then
      echo "  ⚠ 没有启用的 Inspector 规则，转发过去的 Inspector finding 不会推出去"
      problem "${TGT}: 没有 Inspector 接收规则"
    fi
  fi
fi

# ---------- 源区域：只读预检 ----------
step "$([[ $MODE == remove ]] && echo 1 || echo 2) 检查 ${N} 个源区域（只读）"
TODO=(); DETS=(); C_NEW=0; C_OLD=0; C_SKIP=0; i=0
for R in "${SRC[@]}"; do
  i=$((i + 1)); pre="  [$(ts)] [${i}/${N}] ${R}:"
  cur=$(a events describe-rule --region "$R" --name "$RULE" --query State --output text 2>/dev/null) || cur=NONE
  if [[ $MODE == remove ]]; then
    if [[ $cur == NONE ]]; then echo "$pre 没有规则 ${RULE}，跳过"; C_SKIP=$((C_SKIP + 1))
    else echo "$pre 将删除规则 ${RULE}"; TODO+=("$R"); DETS+=(-); fi
    continue
  fi
  if ! det=$(a guardduty list-detectors --region "$R" --query 'DetectorIds[0]' --output text 2>"$ERR"); then
    echo "$pre ✗ 查询 GuardDuty 失败: $(lasterr)，跳过"
    problem "${R}: 查询 GuardDuty 失败，未处理（$(lasterr)）"; C_SKIP=$((C_SKIP + 1)); continue
  fi
  if [[ -z $det || $det == None ]]; then
    if [[ $cur == NONE ]]; then echo "$pre 没开 GuardDuty，跳过"
    else echo "$pre 没开 GuardDuty，但已有规则 ${RULE}（可用 --remove 清掉）"; fi
    C_SKIP=$((C_SKIP + 1)); continue
  fi
  q="Rules[?!ManagedBy && EventPattern && (contains(EventPattern, 'aws.guardduty') || contains(EventPattern, 'aws.inspector2'))].Name"
  others=$(a events list-rules --region "$R" --query "$q" --output text 2>/dev/null | words | not_fwd)
  if [[ $cur == NONE && $MODE == verify ]]; then line="$pre 没有规则 ${RULE}"; C_NEW=$((C_NEW + 1))
  elif [[ $cur == NONE ]]; then line="$pre 新建规则 → ${TGT}"; C_NEW=$((C_NEW + 1))
  elif [[ $MODE == verify ]]; then line="$pre 规则已存在(${cur})"; C_OLD=$((C_OLD + 1))
  else line="$pre 规则已存在(${cur})，按本次参数覆盖"; C_OLD=$((C_OLD + 1)); fi
  if [[ -n $others ]]; then
    line+=" | ⚠ 已有规则 ${others}"
    problem "${R}: 已有规则 ${others}，如果它也推同一个 webhook，会收到重复消息"
  fi
  echo "$line"; TODO+=("$R"); DETS+=("$det")
done
if [[ $MODE == remove ]]; then
  echo "  小计: 删除 ${#TODO[@]} · 跳过 ${C_SKIP}"
elif [[ $MODE == verify ]]; then
  echo "  小计: 已存在 ${C_OLD} · 缺少 ${C_NEW} · 跳过 ${C_SKIP}"
else
  echo "  小计: 新建 ${C_NEW} · 已存在 ${C_OLD} · 跳过 ${C_SKIP}"
fi

if [[ ${#TODO[@]} -eq 0 ]]; then echo; echo "没有要处理的区域"; summary; exit 0; fi
if [[ $DRY == 1 ]]; then summary; echo; echo "（dry-run，未做任何修改）"; exit 0; fi

verify() {
  local R=$1 st tg
  if ! st=$(a events describe-rule --region "$R" --name "$RULE" --query State --output text 2>/dev/null); then
    echo "  [$(ts)] ✗ ${R}: 规则不存在"; problem "${R}: 验证未通过，规则不存在"; return 1
  fi
  tg=$(a events list-targets-by-rule --region "$R" --rule "$RULE" \
    --query "Targets[?Arn=='${BUS}'].RoleArn" --output text 2>/dev/null)
  if [[ $st == ENABLED && $tg == "$ROLE_ARN" ]]; then echo "  [$(ts)] ✓ ${R}"; return 0; fi
  echo "  [$(ts)] ✗ ${R}: 状态 ${st}，目标 ${tg:-无}"
  problem "${R}: 验证未通过，状态 ${st}，目标 ${tg:-无}"; return 1
}

if [[ $MODE == verify ]]; then
  step "3 验证 ${#TODO[@]} 个区域"
  BAD=0; for R in "${TODO[@]}"; do verify "$R" || BAD=1; done
  summary
  [[ $BAD == 0 ]] && echo "验证通过：${#TODO[@]} 个区域" || { echo "验证未通过"; exit 1; }
  exit 0
fi

if [[ $YES == 0 ]]; then
  [[ -t 0 ]] || die "非交互环境请加 --yes"
  if [[ $MODE == apply ]]; then msg="在账号 ${ME}${ALIAS:+（${ALIAS}）}的 ${#TODO[@]} 个区域建转发规则"
  else msg="删除账号 ${ME}${ALIAS:+（${ALIAS}）}里 ${#TODO[@]} 个区域的规则和角色 ${ROLE}"; fi
  echo; read -rp "${msg}，确认执行? [y/N] " ans; echo
  [[ $ans == y || $ans == Y ]] || die "已取消，没有做任何修改"
fi

role_tagged() {
  a iam list-role-tags --role-name "$ROLE" --query "Tags[?Key=='created-by'].Value" --output text 2>/dev/null | grep -qx "$TAG"
}

# ---------- 删除 ----------
if [[ $MODE == remove ]]; then
  step "2 删除 ${#TODO[@]} 个区域的规则"
  FAILED=(); i=0
  for R in "${TODO[@]}"; do
    i=$((i + 1))
    ids=$(a events list-targets-by-rule --region "$R" --rule "$RULE" --query 'Targets[].Id' --output text 2>/dev/null | words)
    if { [[ -z $ids ]] || a events remove-targets --region "$R" --rule "$RULE" --ids $ids >/dev/null 2>"$ERR"; } \
       && a events delete-rule --region "$R" --name "$RULE" 2>"$ERR"; then
      echo "  [$(ts)] [${i}/${#TODO[@]}] ${R}: 已删除"
    else
      echo "  [$(ts)] [${i}/${#TODO[@]}] ${R}: ✗ 删除失败: $(lasterr)"
      problem "${R}: 删除失败（$(lasterr)）"; FAILED+=("$R")
    fi
  done
  step "3 删除 IAM 角色 ${ROLE}"
  if a iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
    if role_tagged; then
      a iam delete-role-policy --role-name "$ROLE" --policy-name put-events-to-target-bus 2>/dev/null
      if a iam delete-role --role-name "$ROLE" 2>"$ERR"; then echo "  已删除"
      else echo "  ✗ 删除失败: $(lasterr)"; problem "IAM 角色 ${ROLE} 删除失败（$(lasterr)）"; fi
    else
      echo "  不是本脚本建的，保留"
    fi
  else
    echo "  不存在，跳过"
  fi
  summary
  [[ ${#FAILED[@]} -eq 0 ]] || { echo "失败区域（修好后重跑同一条命令即可）: ${FAILED[*]}"; exit 1; }
  echo "删除完成"; exit 0
fi

# ---------- 执行 ----------
step "3 准备 IAM 角色 ${ROLE}（只允许往 ${TGT} 的 default 总线发事件）"
NEWROLE=0
if a iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  role_tagged || die "角色 ${ROLE} 已存在但不是本脚本建的，不覆盖。换一个 --role-name"
  a iam update-assume-role-policy --role-name "$ROLE" --policy-document "$TRUST" 2>"$ERR" || die "更新角色信任策略失败: $(lasterr)"
  echo "  [$(ts)] 已存在，信任策略已更新"
else
  a iam create-role --role-name "$ROLE" --assume-role-policy-document "$TRUST" \
    --description "EventBridge forwards security findings to ${TGT}" \
    --tags Key=created-by,Value="$TAG" >/dev/null 2>"$ERR" || die "创建角色失败: $(lasterr)"
  echo "  [$(ts)] 已新建"; NEWROLE=1
fi
a iam put-role-policy --role-name "$ROLE" --policy-name put-events-to-target-bus --policy-document "$PERM" 2>"$ERR" \
  || die "写入角色权限失败: $(lasterr)"
echo "  [$(ts)] 权限已写入"
[[ $NEWROLE == 1 ]] && { echo "  [$(ts)] 等 IAM 角色生效（15 秒）..."; sleep 15; }

step "4 在 ${#TODO[@]} 个区域建转发规则"
FAILED=(); i=0
for R in "${TODO[@]}"; do
  i=$((i + 1)); pre="  [$(ts)] [${i}/${#TODO[@]}] ${R}:"
  if ! a events put-rule --region "$R" --name "$RULE" --event-pattern "$PATTERN" --state ENABLED \
       --description "Forward security findings to ${TGT} default bus" >/dev/null 2>"$ERR"; then
    echo "$pre ✗ 建规则失败: $(lasterr)"; problem "${R}: 建规则失败（$(lasterr)）"; FAILED+=("$R"); continue
  fi
  if ! a events put-targets --region "$R" --rule "$RULE" --targets "$TARGETS" \
       --query 'FailedEntries[0].ErrorMessage' --output text >"$OUT" 2>"$ERR"; then
    echo "$pre ✗ 设目标失败: $(lasterr)"; problem "${R}: 设目标失败（$(lasterr)）"; FAILED+=("$R"); continue
  fi
  fe=$(cat "$OUT")
  if [[ -n $fe && $fe != None ]]; then
    echo "$pre ✗ 设目标失败: ${fe}"; problem "${R}: 设目标失败（${fe}）"; FAILED+=("$R"); continue
  fi
  echo "$pre 完成"
done

step "5 验证"
BAD=0; for R in "${TODO[@]}"; do verify "$R" || BAD=1; done
summary
echo
if [[ ${#FAILED[@]} -gt 0 || $BAD == 1 ]]; then
  echo "有区域未完成。修好后重跑同一条命令即可，已建好的会按原参数覆盖，不会重复建。"
  exit 1
fi
echo "完成：${#TODO[@]} 个区域的 finding 已转发到 ${TGT}，由 ${RECV} 处理。"
echo "测试：在一个源区域生成一条测试 finding（不要在控制台点「生成示例发现」，会一次生成几百条）："
echo "  aws ${PF}guardduty create-sample-findings --region ${TODO[0]} --detector-id ${DETS[0]} --finding-types Backdoor:EC2/DenialOfService.Udp"
echo "几分钟内应收到一条消息，region 是 ${TODO[0]}。"
exit 0
