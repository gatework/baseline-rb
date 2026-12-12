# frozen_string_literal: true

require "json"
require "ctx_parser/immutable"
require_relative "report"
require_relative "remediation_review"

module Baseline
  # 审计、变更意图及命令共同组成审核产物，任何受阻项都保留在整体状态中。
  class RemediationPlan
    REASONS = Report::REASONS.merge(
      remediation_unmodeled: "当前尚未实现此项修正配置，需补齐对应处理能力",
      credential_rotation_required: "需要批准的新凭据及人工轮换，普通方案不包含秘密值",
      credential_strength_verification_required: "需要外部凭据强度或存储证据，不能从密文推断原始口令强度",
      credential_storage_verification_required: "凭据存储格式尚未确定，需要补充对象存储证据",
      credential_material_required: "缺少指定职责的密钥材料，需批准并人工配置，方案不包含秘密值",
      credential_material_evidence_required: "指定职责的密钥状态未能解析，需要补充证据后再决定是否配置",
      authentication_chain_approval_required: "需要批准管理域、角色方法顺序及目标组，并核实本地后备访问后再修改认证链",
      authentication_chain_evidence_required: "管理认证链尚有未解析的域、方案、端点或 VTY 引用，需要先补充证据",
      resource_binding_changes_required: "需要批准绑定变更范围、明确保留或迁移的关系，并完成对应厂商命令验证",
      syslog_reference_match_required: "缺少已存在且已解析的日志匹配项，不能创建或猜测过滤条件",
      syslog_tls_peer_compatibility_required: "修改加密日志端点前需要核验对端和证书兼容性",
      missing_syslog_parameters: "缺少日志目标参数，请补齐所列的传输和格式设置",
      syslog_shared_scope_required: "共享日志匹配项需要明确批准全部规则和 zone 消费者",
      syslog_consumer_scope_mismatch: "批准的消费者集合或日志谓词与共享匹配项的完整范围不一致",
      syslog_reference_source_unresolved: "日志匹配项没有批准的来源或已迁移去向，需核对成员证据",
      syslog_reference_approval_required: "受影响的服务器需要明确批准迁移后的完整绑定集合",
      syslog_profile_references_required: "迁移后的日志 profile 仍有声明引用，不能移除其全部服务器",
      syslog_reference_order_conflict: "容量顺序会提前移除仍被引用的最后一台服务器，需要可容纳引用迁移的容量",
      unsupported_syslog_binding_migration: "该平台尚无此类日志引用迁移命令实现，不能忽略批准参数",
      unsupported_setting: "该厂商或当前设置组合尚无已验证的命令实现",
      invalid_command_parameter: "批准参数不符合厂商命令语法或包含非法字符",
      unresolved_prerequisites: "相关配置存在依赖，需先核对所列条件",
      approved_scope_required: "需要明确批准对象作用域，不能从现有错误配置推导",
      approved_targets_required: "需要批准的目标对象，不能根据最低数量编造地址",
      structured_policy_unresolved: "更精确的对象基线尚未解决，不能回退生成较粗的配置",
      resource_unresolved: "配置对象证据尚未完整解析，不能据此增删",
      policy_conflict: "批准参数或跨指标约束互相冲突，不能合并生成配置",
      native_resource_identity_unresolved: "多个地址写法指向同一原生端点，需先归一化对象身份，不能按独立目标增删或估算容量",
      capacity_confirmation_required: "新增目标前需要确认设备目标容量，不能假定有空余槽位",
      capacity_exceeded: "批准的最终目标数量超出已确认容量",
      capacity_evidence_conflict: "当前对象数量与提供的容量证据不一致",
      tacacs_reference_would_break: "最终端点集合会使现有域职责失去服务器，需要先批准引用迁移",
      tacacs_binding_change_required: "目标绑定与现有共享域引用不同，需要单独批准并验证认证链迁移命令",
      tacacs_key_dependency: "目标职责缺少已知的方案级密钥，需先补齐密钥材料及对端兼容证据",
      tacacs_context_unresolved: "路由、方案状态或原生端点身份尚未完整建模，不能安全生成变更",
      unsupported_tacacs_target: "当前命令配置仅支持明确的单播 IP 端点",
      unsupported_tacacs_options: "TACACS 目标包含当前未支持的选项，不能忽略后生成命令",
      unsupported_tacacs_port_transition: "同一备服务器地址的端口迁移尚未获得完整原生身份验证",
      tacacs_transition_would_disconnect: "命令过渡步骤会移除已引用职责的最后一个端点，需要安全迁移顺序",
      ntp_transition_capacity_required: "固定主备槽位没有满足既有最低数量的安全变更顺序，需要人工规划过渡",
      ntp_authentication_dependency: "时间认证切换或关联变更需要完整密钥引用、已核验材料及外部对端兼容证据",
      ntp_authentication_state_required: "认证开关的当前状态尚未确定，不能假定启用或关闭",
      ntp_authentication_consumers_required: "存在未建模的 NTP 消费者或关联证据不完整，不能修改全局认证开关",
      ntp_authentication_recreation_required: "启用认证前需暂时撤下全部既有关联，必须明确批准短暂中断及重建",
      ntp_authentication_syntax_required: "需要明确选择与本设备兼容的 NTP 关联命令 profile，不能由厂商名称猜测版本",
      vty_scope_unresolved: "VTY 范围不完整、交叠或协议证据未解决，不能逐范围修改",
      vty_authentication_dependency: "待修改范围缺少明确的兼容账户认证；不能假定认证继承不受协议命令影响",
      approved_access_limits_required: "需要本领域的批准来源上限，不能从设备当前配置推导",
      access_policy_unresolved: "管理访问的相关批准值尚未解决，不能绕过未知约束",
      access_endpoint_unresolved: "端点、范围、ACL 引用或有效来源尚未完整解析，不能逐范围重绑",
      access_protocol_dependency: "同一 VTY 范围的协议来源差异尚无已验证的基本 ACL 呈现",
      approved_access_targets_required: "首次建立或进一步收紧需要明确批准的端点允许来源",
      approved_acl_identity_required: "需要为待修改端点批准全新的专用 ACL 标识",
      acl_identity_in_use: "批准的 ACL 标识已在输入中出现，不能证明它是全新标识，拒绝覆盖或意外激活其他引用",
      acl_reference_evidence_required: "缺少与本次完整配置绑定的新 ACL 标识占用检查",
      snmp_permission_approval_required: "需要逐主体批准写权限撤回，保留读取、通知、安全级别及来源限制并核对 NMS 依赖",
      snmp_permission_evidence_required: "SNMP 主体权限或引用未能完整确定，需要补充证据后再选择迁移方式",
      snmp_group_identity_in_use: "新只读组名称已被配置或引用占用，不能覆盖或意外激活既有主体",
      snmp_consumer_scope_mismatch: "批准的用户集合与旧组的完整消费者不一致，不能迁移后删除共享组",
      snmp_global_acl_support_required: "备份中没有全局 SNMP ACL 命令证据；需确认固件支持并声明 global_acl_supported",
      snmp_service_dependency: "未确认 SNMP 服务已启用，来源修正不能隐式启用服务",
      access_vrf_scope_required: "IOS 首次绑定需明确批准 vrf_also，不能从来源网段推导 VRF 可达范围",
      access_vrf_scope_conflict: "批准的 VRF 范围与现有绑定不同；来源收紧不能改变原有 VRF 可达范围",
      access_target_expands_existing: "批准的操作目标会扩大当前有效许可，当前收紧方案拒绝放宽",
      access_intersection_empty: "现有许可与批准上限没有交集；拒绝全部来源需显式批准空目标",
      approved_protocols_required: "仅支持明确收紧到 SSH；其他传输目标需显式批准协议"
    ).freeze
    Check = Data.define(:id, :status, :reason, :operation_ids, :requirements, :details) do
      # 检查结果不持有调用方可变参数。
      def initialize(details: {}, **attributes)
        super(**CtxParser::Immutable.copy(attributes.merge(details: details)))
      end

      # 保留机器原因码，同时为审核者解释当前受阻条件。
      def explanation = reason ? RemediationPlan::REASONS.fetch(reason, reason.to_s) : status == :planned ? "已生成待审核变更" : "无需变更"
    end
    attr_reader :audit, :checks, :operations, :steps, :review

    # 所有数据都是独立快照；此对象不执行配置命令。
    def initialize(audit:, checks:, operations:, steps:, renderer:)
      order = { prepare: -1, create: 0, update: 1, remove: 2, activate: 3, verify: 4 }
      @audit, @checks = audit, checks.dup.freeze
      @operations = operations.each_with_index.sort_by { |operation, index| [ order.fetch(operation.phase), index ] }.map(&:first).freeze
      @steps = steps.each_with_index.sort_by { |step, index| [ order.fetch(step.phase), index ] }.map(&:first).freeze
      @commands = renderer.configuration_commands(@steps).freeze
      @review = RemediationReview.new.call(platform: audit.configuration.platform, operations: @operations, checks: @checks, renderer: renderer)
      freeze
    end

    # 有命令不代表所有指标已解决；未知或未支持项不能被隐藏。
    def status
      blocked = checks.any? { |check| check.status == :blocked }
      return steps.empty? ? :blocked : :partial if blocked
      steps.empty? ? :noop : :ready
    end

    # 每个非空命令块均需人工审核，不能当作自动执行许可。
    def requires_review? = steps.any?
    # 返回独立命令块；不包含 save、commit 或实际执行结果。
    def configuration_commands = @commands

    # 公开结构保留指纹、逐项结果和可审核操作。
    def to_h
      { status: status, requires_review: requires_review?, configuration_sha256: audit.configuration.sha256,
        policy_sha256: audit.policy_sha256, audit: audit.to_h, checks: checks.map(&:to_h),
        operations: operations.map(&:to_h), steps: steps.map(&:to_h), configuration_commands: configuration_commands, review: review }
    end

    # 参数值由审计结构导出，文字部分仅呈现单行命令及稳定原因码。
    def to_text
      output = [ "baseline remediation: #{status}; 配置命令需人工审核后执行", "配置 SHA256: #{audit.configuration.sha256}; 策略 SHA256: #{audit.policy_sha256}" ]
      checks.each do |check|
        output << "  [#{check.status}] #{check.id}#{check.reason ? " (#{check.reason})" : ''}"
        output << "    #{check.explanation}"
        output << "    规划依据: #{JSON.generate(check.details)}" if check.details.any?
        output << "    所需条件: #{check.requirements.join(', ')}" if check.requirements.any?
      end
      if operations.any?
        risk = operations.max_by { |operation| %w[low medium high critical].index(operation.risk) }.risk
        output << "操作最高风险: #{risk}"
      end
      output.concat([ "配置命令:", *configuration_commands ]) if configuration_commands.any?
      if configuration_commands.any?
        output.concat([ "只读复查（尚未执行；完整回显仅在受控通道处理）:", *review[:validation][:commands] ])
        output << "复查后以完整运行配置及同一策略重新审计；候选配置不等于已生效，仍须验证业务结果"
        output.concat([ "人工保存/提交提示（完成审核及验证后按目标版本决定）:", *review[:persistence][:commands] ])
        output << "该版本的候选提交与持久保存流程须单独人工确认" if review[:persistence][:requires_target_version_commit_decision]
        output << "回退需重新规划: #{review[:rollback][:status]}；逆操作意图不构成可执行回退命令，也不保证仍符合批准基线"
      end
      output.join("\n")
    end

    # 普通调试只展示状态及数量。
    def inspect = "#<#{self.class} status=#{status} checks=#{checks.size} operations=#{operations.size}>"
  end
end
