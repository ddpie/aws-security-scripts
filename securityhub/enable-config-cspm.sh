#!/usr/bin/env bash
# 在一个账号的多个区域批量开通 AWS Config 和 Security Hub CSPM（每个账号单独执行，不需要组织/委派）。
# 默认配置：Config 记录全部资源类型、每日记录，IAM 等全局资源只在一个区域记录；
#          Security Hub CSPM 只启用 AWS 基础安全最佳实践（FSBP）标准，不自动启用其他默认标准。
#
# 用法：
#   ./enable-config-cspm.sh --dry-run                               # 所有已启用区域，只看计划
#   ./enable-config-cspm.sh                                         # 计划 → 确认 → 执行
#   ./enable-config-cspm.sh --regions us-west-2,ap-southeast-1      # 只处理这些区域
#   ./enable-config-cspm.sh --update-existing --dry-run             # 已有的 Config recorder 也改成全量记录
#   ./enable-config-cspm.sh --verify                                # 只读查看各区域状态
#   每次运行的完整记录保存在当前目录 enable-config-cspm-<模式>-<时间>.log
#
# 参数：
#   --profile <名称>       AWS CLI profile。CloudShell 里不填，用当前登录的账号
#   --account <账号ID>     可选：核对当前凭证是不是这个账号，不是就退出
#   --regions <a,b,...>    只处理这些区域（默认：所有已启用区域）
#   --frequency <值>       Config 记录频率：DAILY（默认）或 CONTINUOUS
#   --global-region <区域> IAM 等全局资源只在这个区域记录（默认 us-east-1），避免各区域重复记录和计费
#   --bucket <桶名>        Config 投递用的 S3 桶（默认 config-bucket-<账号ID>）。不存在就新建，并按官方文档加桶策略
#   --bucket-region <区域> 新建桶所在区域（默认同 --global-region）
#   --standards <a,b,...>  要启用的 CSPM 标准（默认 fsbp）。可选值见 README，已启用的其他标准不会被关
#   --update-existing      已有的 Config recorder 改成全量记录 + --frequency（默认不改，只报告当前记录范围）
#   --fix-incomplete       标准状态为 INCOMPLETE 且原因是开 CSPM 时还没有 Config recorder 的，关掉再重新启用
#   --skip-config          不处理 Config
#   --skip-cspm            不处理 Security Hub CSPM
#   --verify               只读查看各区域状态
#   --dry-run              只打印要做什么，不做修改
#   --yes                  跳过确认
#
# 可重复运行，已完成的项自动跳过。某个区域失败（例如被 SCP 拒绝）只记录问题，继续处理其他区域。
set -uo pipefail

PROFILE=""; ACCT=""; ONLY=""; FREQ=DAILY; GREG=us-east-1; BUCKET=""; BREG=""; STDS=fsbp
UPD=0; FIX=0; NOCFG=0; NOSH=0; MODE=apply; DRY=0; YES=0
die() { echo "[$(date '+%H:%M:%S')] ✗ 错误: $*" >&2; exit 1; }
val() { [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 需要一个值"; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --profile)         val "$@"; PROFILE=$2; shift 2;;
    --account)         val "$@"; ACCT=$2; shift 2;;
    --regions)         val "$@"; ONLY=$2; shift 2;;
    --frequency)       val "$@"; FREQ=$2; shift 2;;
    --global-region)   val "$@"; GREG=$2; shift 2;;
    --bucket)          val "$@"; BUCKET=$2; shift 2;;
    --bucket-region)   val "$@"; BREG=$2; shift 2;;
    --standards)       val "$@"; STDS=$2; shift 2;;
    --update-existing) UPD=1; shift;;
    --fix-incomplete)  FIX=1; shift;;
    --skip-config)     NOCFG=1; shift;;
    --skip-cspm)       NOSH=1; shift;;
    --verify)          MODE=verify; shift;;
    --dry-run)         DRY=1; shift;;
    --yes)             YES=1; shift;;
    -h|--help)         sed -n '2,31p' "$0"; exit 0;;
    *) die "未知参数 $1";;
  esac
done
RE='^[a-z]{2}(-[a-z]+)+-[0-9]+$'
[[ -z $ACCT || $ACCT =~ ^[0-9]{12}$ ]] || die "--account 必须是 12 位账号 ID"
[[ $FREQ == DAILY || $FREQ == CONTINUOUS ]] || die "--frequency 只能是 DAILY 或 CONTINUOUS"
[[ $GREG =~ $RE ]] || die "--global-region 不对: ${GREG}"
BREG=${BREG:-$GREG}
[[ $BREG =~ $RE ]] || die "--bucket-region 不对: ${BREG}"
[[ $NOCFG == 1 && $NOSH == 1 ]] && die "--skip-config 和 --skip-cspm 不能同时用"
[[ $MODE == verify && $DRY == 1 ]] && die "--verify 本身只读，不用加 --dry-run"

# 标准简称 → ARN 中的路径（ARN 按区域在 describe-standards 里查）
std_path() {
  case $1 in
    fsbp)        echo "standards/aws-foundational-security-best-practices/v/1.0.0";;
    cis-1.2)     echo "ruleset/cis-aws-foundations-benchmark/v/1.2.0";;
    cis-1.4)     echo "standards/cis-aws-foundations-benchmark/v/1.4.0";;
    cis-3.0)     echo "standards/cis-aws-foundations-benchmark/v/3.0.0";;
    cis-5.0)     echo "standards/cis-aws-foundations-benchmark/v/5.0.0";;
    nist-800-53) echo "standards/nist-800-53/v/5.0.0";;
    nist-800-171) echo "standards/nist-800-171/v/2.0.0";;
    pci-3.2.1)   echo "standards/pci-dss/v/3.2.1";;
    pci-4.0.1)   echo "standards/pci-dss/v/4.0.1";;
    tagging)     echo "standards/aws-resource-tagging-standard/v/1.0.0";;
    *) return 1;;
  esac
}
IFS=, read -ra SLIST <<<"${STDS// /}"
[[ ${#SLIST[@]} -gt 0 ]] || die "--standards 不能为空"
for s in "${SLIST[@]}"; do std_path "$s" >/dev/null || die "--standards 不认识: ${s}（可选: fsbp cis-1.2 cis-1.4 cis-3.0 cis-5.0 nist-800-53 nist-800-171 pci-3.2.1 pci-4.0.1 tagging）"; done
command -v aws >/dev/null || die "没找到 aws 命令，请先安装 AWS CLI v2"

# 屏幕输出同时写进记录文件
LOG="$PWD/enable-config-cspm-$([[ $DRY == 1 ]] && echo dry-run || echo "$MODE")-$(date '+%Y%m%d-%H%M%S').log"
exec > >(tee -a "$LOG") 2>&1
SECONDS=0
ts()   { date '+%H:%M:%S'; }
PROBLEMS=()
problem() { PROBLEMS+=("$*"); }
summary() {
  echo
  echo "[$(ts)] ===== 问题汇总 ====="
  if [[ ${#PROBLEMS[@]} -eq 0 ]]; then echo "  无"; else for p in "${PROBLEMS[@]}"; do echo "  - $p"; done; fi
  echo "用时 $((SECONDS / 60)) 分 $((SECONDS % 60)) 秒。完整记录: ${LOG}"
}
if [[ -n $PROFILE ]]; then a() { aws --profile "$PROFILE" "$@"; }; else a() { aws "$@"; }; fi
ERR=$(mktemp); trap 'rm -f "$ERR"' EXIT
lasterr() { grep -v '^[[:space:]]*$' "$ERR" | tail -n1; }

echo "[$(ts)] enable-config-cspm.sh · 模式: $([[ $MODE == verify ]] && echo 只读验证 || echo 执行)$([[ $DRY == 1 ]] && echo '（dry-run，不修改）')"
ME=$(a sts get-caller-identity --query Account --output text 2>"$ERR") || die "无法获取当前账号（检查凭证或 --profile）: $(lasterr)"
echo "当前凭证: $(a sts get-caller-identity --query Arn --output text 2>/dev/null)"
[[ -z $ACCT || $ME == "$ACCT" ]] || die "当前凭证是账号 ${ME}，不是 --account 指定的 ${ACCT}，没有做任何修改"
BUCKET=${BUCKET:-config-bucket-$ME}
SLR="arn:aws:iam::${ME}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"

if [[ -n $ONLY ]]; then
  IFS=, read -ra REGIONS <<<"${ONLY// /}"
else
  RL=$(a ec2 describe-regions --region us-east-1 --filters Name=opt-in-status,Values=opt-in-not-required,opted-in \
    --query 'Regions[].RegionName' --output text 2>"$ERR") || die "查询区域列表失败: $(lasterr)"
  read -ra REGIONS <<<"$RL"
fi
[[ ${#REGIONS[@]} -gt 0 ]] || die "区域列表为空"
for R in "${REGIONS[@]}"; do [[ $R =~ $RE ]] || die "区域名不对: '${R}'（--regions 用逗号分隔，比如 us-west-2,ap-southeast-1）"; done
[[ " ${REGIONS[*]} " == *" $GREG "* || $NOCFG == 1 || $MODE == verify ]] || echo "⚠ --global-region ${GREG} 不在本次处理的区域里，本次不会有区域记录 IAM 等全局资源"

echo "账号: ${ME}   区域(${#REGIONS[@]}个): ${REGIONS[*]}"
[[ $NOCFG == 0 ]] && echo "Config: 全部资源类型、${FREQ}，全局资源只在 ${GREG} 记录，投递到 s3://${BUCKET}$([[ $UPD == 1 ]] && echo '，已有 recorder 也按此修改' || echo '，已有 recorder 不改')"
[[ $NOSH == 0 ]] && echo "Security Hub CSPM: 启用标准 ${SLIST[*]}，不自动启用其他默认标准"

# ---------- 只读：各区域当前状态 ----------
# 只看客户自己的 recorder（排除其他服务建的 service-linked recorder）
rec_of() {   # 输出: 名称 角色ARN allSupported includeGlobal 频率；没有输出 None
  a configservice describe-configuration-recorders --region "$1" \
    --query 'ConfigurationRecorders[?!servicePrincipal]|[0].[name,roleARN,recordingGroup.allSupported,recordingGroup.includeGlobalResourceTypes,recordingMode.recordingFrequency]' \
    --output text 2>"$ERR"
}
recording_of() { a configservice describe-configuration-recorder-status --region "$1" --configuration-recorder-names "$2" \
  --query 'ConfigurationRecordersStatus[0].recording' --output text 2>"$ERR"; }
dc_of() { a configservice describe-delivery-channels --region "$1" --query 'DeliveryChannels[0].[name,s3BucketName]' --output text 2>"$ERR"; }
hub_on() { a securityhub describe-hub --region "$1" --query HubArn --output text >/dev/null 2>"$ERR"; }
enabled_stds() { a securityhub get-enabled-standards --region "$1" --query 'StandardsSubscriptions[].StandardsArn' --output text 2>"$ERR"; }
sub_of() {   # 区域 标准ARN → 订阅ARN 状态 原因
  a securityhub get-enabled-standards --region "$1" \
    --query "StandardsSubscriptions[?StandardsArn=='$2']|[0].[StandardsSubscriptionArn,StandardsStatus,StandardsStatusReason.StatusReasonCode]" --output text 2>"$ERR"
}
std_arn() {   # 区域 简称 → 该区域的标准 ARN
  local p; p=$(std_path "$2")
  a securityhub describe-standards --region "$1" --query "Standards[?ends_with(StandardsArn, '${p}')].StandardsArn|[0]" --output text 2>"$ERR"
}
# recorder 定义：全部资源类型 + 记录频率；全局资源只在 GREG 记录
recorder_json() {   # 区域 名称 角色ARN
  local g=false; [[ $1 == "$GREG" ]] && g=true
  printf '{"name":"%s","roleARN":"%s","recordingGroup":{"allSupported":true,"includeGlobalResourceTypes":%s},"recordingMode":{"recordingFrequency":"%s"}}' "$2" "$3" "$g" "$FREQ"
}
want_global() { [[ $1 == "$GREG" ]] && echo True || echo False; }

state_line() {   # 区域 → LINE 里放一行状态说明（verify / 预检用），发现的问题记入汇总
  local R=$1 line="" rec n role all glb fq r dc dn db stds s arn miss=""
  if [[ $NOCFG == 0 ]]; then
    if ! rec=$(rec_of "$R"); then line+=" Config 查询失败（权限/SCP？）: $(lasterr)"; problem "${R}: Config 查询失败: $(lasterr)"
    elif [[ $rec == None* || -z $rec ]]; then line+=" Config 未开"
    else
      read -r n role all glb fq <<<"$rec"
      r=$(recording_of "$R" "$n"); dc=$(dc_of "$R"); read -r dn db <<<"$dc"
      line+=" Config recorder=${n} 记录中=${r} 全量=${all} 全局资源=${glb} 频率=${fq} 投递=${db}"
      [[ $all == True ]] || problem "${R}: Config 只记录部分资源类型，CSPM 很多检查看不到资源$([[ $UPD == 1 ]] || echo '（加 --update-existing 可改为全量）')"
    fi
  fi
  if [[ $NOSH == 0 ]]; then
    if ! hub_on "$R"; then
      if grep -q InvalidAccessException "$ERR"; then line+=" | CSPM 未开"; else line+=" | CSPM 查询失败: $(lasterr)"; problem "${R}: CSPM 查询失败: $(lasterr)"; fi
    else
      stds=$(enabled_stds "$R")
      local stat="" sub ss sr
      for s in "${SLIST[@]}"; do
        arn=$(std_arn "$R" "$s")
        if [[ " $stds " == *"$arn"* ]]; then
          read -r sub ss sr <<<"$(sub_of "$R" "$arn")"; stat+=" ${s}=${ss}"
          if [[ $ss == INCOMPLETE ]]; then
            problem "${R}: 标准 ${s} 为 INCOMPLETE（${sr}）$([[ $sr == NO_AVAILABLE_CONFIGURATION_RECORDER && $FIX == 0 ]] && echo '：开 CSPM 时还没有 Config recorder，Config 开好后加 --fix-incomplete 重新启用')"
          fi
        else miss+="$s "; fi
      done
      line+=" | CSPM 已开，已启用标准 $(echo "$stds" | wc -w | tr -d ' ') 个${stat:+，}${stat# }$([[ -n $miss ]] && echo "，缺 ${miss% }")"
    fi
  fi
  LINE=${line# |}
}

echo
for R in "${REGIONS[@]}"; do state_line "$R"; echo "  ${R}:${LINE}"; done
if [[ $MODE == verify ]]; then summary; exit 0; fi
echo
[[ $DRY == 1 ]] && { echo "（dry-run，未做任何修改。执行时：Config 未开的新建；已有 recorder $([[ $UPD == 1 ]] && echo '改为全量和指定频率' || echo '不改')；CSPM 未开的开通；缺的标准启用）"; summary; exit 0; }
if [[ $YES == 0 ]]; then
  [[ -t 0 ]] || die "非交互环境请加 --yes"
  read -rp "确认执行? [y/N] " x; [[ $x == y || $x == Y ]] || exit 1
fi

PROBLEMS=()   # 执行阶段重新汇总
# ---------- 执行：账号级前提 ----------
if [[ $NOCFG == 0 ]]; then
  if ! a iam get-role --role-name AWSServiceRoleForConfig >/dev/null 2>"$ERR"; then
    if a iam create-service-linked-role --aws-service-name config.amazonaws.com >/dev/null 2>"$ERR"; then
      echo "  已创建 Config 服务关联角色 AWSServiceRoleForConfig"; sleep 10
    else
      die "创建 Config 服务关联角色失败: $(lasterr)"
    fi
  fi
  if a s3api head-bucket --bucket "$BUCKET" >/dev/null 2>"$ERR"; then
    echo "  S3 桶 ${BUCKET} 已存在，桶策略不改（需允许 config.amazonaws.com 写入，见 README）"
  else
    if [[ $BREG == us-east-1 ]]; then
      a s3api create-bucket --bucket "$BUCKET" --region us-east-1 >/dev/null 2>"$ERR"
    else
      a s3api create-bucket --bucket "$BUCKET" --region "$BREG" --create-bucket-configuration LocationConstraint="$BREG" >/dev/null 2>"$ERR"
    fi || die "创建 S3 桶 ${BUCKET} 失败（桶名可能已被别的账号占用，用 --bucket 换一个）: $(lasterr)"
    a s3api put-public-access-block --bucket "$BUCKET" \
      --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true 2>"$ERR" \
      || die "设置桶 ${BUCKET} 阻止公开访问失败: $(lasterr)"
    # 官方文档 Permissions for the Amazon S3 Bucket for the AWS Config Delivery Channel
    POL=$(printf '{"Version":"2012-10-17","Statement":[{"Sid":"AWSConfigBucketPermissionsCheck","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::%s","Condition":{"StringEquals":{"AWS:SourceAccount":"%s"}}},{"Sid":"AWSConfigBucketExistenceCheck","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::%s","Condition":{"StringEquals":{"AWS:SourceAccount":"%s"}}},{"Sid":"AWSConfigBucketDelivery","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/AWSLogs/%s/Config/*","Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","AWS:SourceAccount":"%s"}}}]}' \
      "$BUCKET" "$ME" "$BUCKET" "$ME" "$BUCKET" "$ME" "$ME")
    a s3api put-bucket-policy --bucket "$BUCKET" --policy "$POL" 2>"$ERR" || die "设置桶策略失败: $(lasterr)"
    echo "  已创建 S3 桶 ${BUCKET}（${BREG}），已阻止公开访问并加上 Config 投递桶策略"
  fi
fi

# ---------- 执行：各区域 ----------
OKN=0; FAILN=0
for R in "${REGIONS[@]}"; do
  ok=1
  if [[ $NOCFG == 0 ]]; then
    if ! rec=$(rec_of "$R"); then
      echo "  ${R}: Config 查询失败: $(lasterr)"; problem "${R}: Config 查询失败: $(lasterr)"; ok=0
    else
      if [[ $rec == None* || -z $rec ]]; then
        if a configservice put-configuration-recorder --region "$R" \
             --configuration-recorder "$(recorder_json "$R" default "$SLR")" 2>"$ERR"; then
          n=default; echo "  ${R}: 已建 Config recorder（全量、${FREQ}$([[ $R == "$GREG" ]] && echo '、含全局资源')）"
        else
          echo "  ${R}: 建 Config recorder 失败: $(lasterr)"; problem "${R}: 建 Config recorder 失败: $(lasterr)"; ok=0; n=""
        fi
      else
        read -r n role all glb fq <<<"$rec"
        if [[ $all == True && $glb == "$(want_global "$R")" && $fq == "$FREQ" ]]; then
          :
        elif [[ $UPD == 1 ]]; then
          if a configservice put-configuration-recorder --region "$R" \
               --configuration-recorder "$(recorder_json "$R" "$n" "$role")" 2>"$ERR"; then
            echo "  ${R}: 已把 recorder ${n} 改为全量、${FREQ}（原: 全量=${all} 全局资源=${glb} 频率=${fq}）"
          else
            echo "  ${R}: 修改 recorder 失败: $(lasterr)"; problem "${R}: 修改 recorder 失败: $(lasterr)"; ok=0
          fi
        else
          echo "  ${R}: 已有 recorder ${n}（全量=${all} 全局资源=${glb} 频率=${fq}），未修改；要改加 --update-existing"
          [[ $all == True ]] || problem "${R}: Config 只记录部分资源类型，CSPM 很多检查看不到资源（加 --update-existing 可改为全量）"
        fi
      fi
      if [[ -n ${n:-} ]]; then
        dc=$(dc_of "$R")
        if [[ $dc == None* || -z $dc ]]; then
          if a configservice put-delivery-channel --region "$R" --delivery-channel "name=default,s3BucketName=${BUCKET}" 2>"$ERR"; then
            echo "  ${R}: 已建投递通道 → s3://${BUCKET}"
          else
            echo "  ${R}: 建投递通道失败: $(lasterr)"; problem "${R}: 建投递通道失败: $(lasterr)"; ok=0
          fi
        fi
        if [[ $(recording_of "$R" "$n") != True ]]; then
          if a configservice start-configuration-recorder --region "$R" --configuration-recorder-name "$n" 2>"$ERR"; then
            echo "  ${R}: 已启动 recorder ${n}"
          else
            echo "  ${R}: 启动 recorder 失败: $(lasterr)"; problem "${R}: 启动 recorder 失败: $(lasterr)"; ok=0
          fi
        fi
      fi
    fi
  fi
  if [[ $NOSH == 0 ]]; then
    if ! hub_on "$R"; then
      if grep -q InvalidAccessException "$ERR"; then
        if a securityhub enable-security-hub --region "$R" --no-enable-default-standards \
             --control-finding-generator SECURITY_CONTROL 2>"$ERR"; then
          echo "  ${R}: 已开通 Security Hub CSPM（未启用默认标准）"
        else
          echo "  ${R}: 开通 CSPM 失败: $(lasterr)"; problem "${R}: 开通 CSPM 失败: $(lasterr)"; ok=0
        fi
      else
        echo "  ${R}: CSPM 查询失败: $(lasterr)"; problem "${R}: CSPM 查询失败: $(lasterr)"; ok=0
      fi
    fi
    if hub_on "$R"; then
      stds=$(enabled_stds "$R"); req=()
      for s in "${SLIST[@]}"; do
        arn=$(std_arn "$R" "$s")
        if [[ -z $arn || $arn == None ]]; then echo "  ${R}: 标准 ${s} 在该区域不可用，跳过"; problem "${R}: 标准 ${s} 不可用"; continue; fi
        if [[ " $stds " == *"$arn"* && $FIX == 1 ]]; then
          read -r sub ss sr <<<"$(sub_of "$R" "$arn")"
          if [[ $ss == INCOMPLETE && $sr == NO_AVAILABLE_CONFIGURATION_RECORDER ]]; then
            if [[ $NOCFG == 0 && $(recording_of "$R" "${n:-default}") != True ]]; then
              echo "  ${R}: 标准 ${s} INCOMPLETE，但 Config recorder 没在记录，先不重新启用"; problem "${R}: Config 未就绪，${s} 未重新启用"; continue
            fi
            if a securityhub batch-disable-standards --region "$R" --standards-subscription-arns "$sub" >/dev/null 2>"$ERR"; then
              echo "  ${R}: 标准 ${s} 为 INCOMPLETE，已关闭，等待后重新启用"
              for w in $(seq 1 24); do [[ $(sub_of "$R" "$arn" | cut -f1) == None ]] && break; sleep 5; done
              stds=$(enabled_stds "$R")
            else
              echo "  ${R}: 关闭标准 ${s} 失败: $(lasterr)"; problem "${R}: 关闭标准 ${s} 失败: $(lasterr)"; ok=0; continue
            fi
          fi
        fi
        [[ " $stds " == *"$arn"* ]] || req+=("StandardsArn=${arn}")
      done
      if [[ ${#req[@]} -gt 0 ]]; then
        names=$(printf '%s\n' "${req[@]}" | sed -E 's#^StandardsArn=arn:aws:securityhub:[^:]*::(standards|ruleset)/##' | tr '\n' ' ')
        if a securityhub batch-enable-standards --region "$R" --standards-subscription-requests "${req[@]}" >/dev/null 2>"$ERR"; then
          echo "  ${R}: 已启用标准 ${names% }"
        else
          echo "  ${R}: 启用标准失败: $(lasterr)"; problem "${R}: 启用标准失败: $(lasterr)"; ok=0
        fi
      fi
    fi
  fi
  if [[ $ok == 1 ]]; then OKN=$((OKN + 1)); echo "  ${R}: ✓"; else FAILN=$((FAILN + 1)); fi
done
echo
echo "完成: ${OKN} 个区域成功，${FAILN} 个区域有问题（修好后重跑即可）。标准启用和控件评估需要一段时间，可用 --verify 查看。"
summary
[[ $FAILN == 0 ]]
