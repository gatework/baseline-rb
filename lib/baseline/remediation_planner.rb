# frozen_string_literal: true

require_relative "configuration_operation"
require_relative "remediation_plan"
require_relative "syslog_remediation"
require_relative "ntp_remediation"
require_relative "ntp_authentication_remediation"
require_relative "vty_remediation"
require_relative "cisco_nxos/telnet_remediation"
require_relative "access_remediation"
require_relative "snmp_access_remediation"
require_relative "snmp_service_remediation"
require_relative "snmp_permission_remediation"
require_relative "snmp_group_migration"
require_relative "credential_remediation"
require_relative "tacacs_key_remediation"
require_relative "authentication_remediation"
require_relative "aaa_chain_remediation"
require_relative "nxos_aaa_remediation"
require_relative "vty_authentication_remediation"
require_relative "resource_binding_remediation"
require_relative "tacacs_remediation"

module Baseline
  # 每个指标都必须有规划结果；缺少实现或前提时显式受阻。
  class RemediationPlanner
    REQUIREMENTS = CtxParser::Immutable.copy({
      "snmp.enabled" => [ "snmp_endpoint_configuration" ], "snmp.versions" => [ "approved_snmp_users" ],
      "snmp.write_enabled" => [ "approved_snmp_principal_permissions" ], "snmp.auth_priv" => [ "approved_snmp_users", "replacement_credential_reference" ],
      "snmp.acl_bound" => [ "approved_acl_identity", "shared_reference_evidence" ], "snmp.acl_restricted" => [ "approved_access_targets", "shared_reference_evidence" ],
      "snmp.sources" => [ "approved_acl_identity", "approved_access_targets" ],
      "ntp.minimum_servers" => [ "approved_ntp_targets" ], "ntp.servers" => [ "approved_ntp_associations" ],
      "ntp.authentication" => [ "ntp_key_reference_evidence" ], "ntp.source" => [],
      "syslog.minimum_servers" => [ "approved_syslog_targets" ], "syslog.servers" => [ "approved_syslog_destinations" ], "syslog.source" => [],
      "ssh.enabled" => [ "existing_key_material", "management_endpoint_scope" ], "ssh.versions" => [],
      "ssh.vty_ssh_only" => [ "management_endpoint_scope", "existing_ssh_service" ], "ssh.vty_aaa" => [ "approved_authentication_chain" ],
      "management.acl_bound" => [ "approved_acl_identity", "approved_access_targets", "shared_reference_evidence" ],
      "management.acl_restricted" => [ "approved_acl_identity", "approved_access_targets", "shared_reference_evidence" ],
      "management.sources" => [ "approved_acl_identity", "approved_access_targets", "shared_reference_evidence" ], "services.disabled" => [],
      "credentials.storage" => [ "credential_object_evidence", "approved_replacement_credential", "supported_protected_storage_format", "manual_rotation_procedure" ],
      "credentials.strength" => [ "credential_object_evidence", "external_password_strength_evidence", "approved_replacement_for_observed_weak_passwords", "manual_rotation_procedure" ],
      "tacacs.minimum_servers" => [ "approved_tacacs_targets" ], "tacacs.servers" => [ "approved_tacacs_endpoints", "authentication_reference_evidence" ],
      "tacacs.login" => [ "approved_authentication_chain", "local_fallback_evidence" ],
      "tacacs.authorization" => [ "approved_authorization_chain" ], "tacacs.accounting" => [ "approved_accounting_chain" ],
      "tacacs.keys" => [ "approved_tacacs_scheme", "approved_tacacs_key_material", "authentication_reference_evidence", "local_fallback_access_verified" ],
      "syslog.destinations" => [ "supported_resource_renderer" ], "ntp.associations" => [ "supported_resource_renderer" ],
      "tacacs.endpoints" => [ "supported_resource_renderer", "authentication_reference_evidence" ]
    })

    # 与本次审计绑定相同策略，禁止把其他策略的报告拿来生成方案。
    def initialize(policy:, renderer:, reserved_acl_identifiers: nil)
      @policy, @renderer = policy, renderer
      @reserved_acl_identifiers = reserved_acl_identifiers && CtxParser::Immutable.copy(reserved_acl_identifiers)
    end

    ACCESS_IDS = (AccessRemediation::IDS + SnmpAccessRemediation::IDS).freeze
    TARGET_IDS = (SyslogRemediation::IDS + NtpRemediation::IDS + TacacsRemediation::IDS).freeze
    private_constant :ACCESS_IDS, :TARGET_IDS

    # 每次规划使用一份独立的累积结果。只有已完整呈现的操作才可加入。
    class Compilation
      def initialize
        @operations = []
        @steps = []
      end

      def append(operations, steps)
        @operations.concat(operations)
        @steps.concat(steps)
      end

      def plan(audit:, checks:, renderer:)
        RemediationPlan.new(audit: audit, checks: checks, operations: @operations.uniq(&:id), steps: @steps.uniq(&:to_h), renderer: renderer)
      end
    end
    private_constant :Compilation

    # 独立指标按审计顺序输出，涉及共享操作的指标使用同一份规划结果。
    def call(audit)
      raise ArgumentError, "Remediation policy does not match audit" unless audit.policy_sha256 == @policy.sha256

      compilation = Compilation.new
      shared = plan_dependencies(audit, compilation)
      conflicts = conflicting_acl_allocations(audit)
      checks = audit.findings.map do |finding|
        planned = shared[finding.id]
        next check(finding, planned.fetch(:status), planned[:reason], **planned.except(:status, :reason)) if planned

        plan_finding(finding, audit, compilation, conflicts)
      end
      compilation.plan(audit: audit, checks: checks, renderer: @renderer)
    end

    private

    def plan_dependencies(audit, compilation)
      results = [
        NtpAuthenticationRemediation.new(policy: @policy, renderer: @renderer).call(audit),
        VtyAuthenticationRemediation.new(policy: @policy, renderer: @renderer).call(audit),
        CiscoNxos::TelnetRemediation.new(renderer: @renderer).call(audit)
      ]
      results.compact.each_with_object({}) do |result, checks|
        checks.merge!(result.checks) { raise ArgumentError, "Overlapping remediation checks" }
        compilation.append(result.operations, result.steps)
      end
    end

    def plan_finding(finding, audit, compilation, conflicts)
      return check(finding, :not_needed, nil) if finding.status == :pass
      return check(finding, :not_applicable, nil) if finding.status == :not_applicable

      specialized = domain_check(finding, audit, compilation)
      return specialized if specialized
      return unavailable_check(finding, audit.configuration) unless plannable?(finding, audit.configuration)
      return unsupported_check(finding) unless @renderer.supports?(finding.id)

      plan_supported(finding, audit, compilation, conflicts)
    rescue TargetRemediation::Blocked => error
      check(finding, :blocked, error.reason, requirements: error.requirements)
    rescue CommandRenderer::UnsupportedOperation
      check(finding, :blocked, :unsupported_setting)
    rescue InvalidCommandParameter
      check(finding, :blocked, :invalid_command_parameter)
    end

    # 专项审核要保留对象证据，即使厂商还没有对应的命令实现。
    def domain_check(finding, audit, compilation)
      evidence = audit.configuration
      return manual_check(CredentialRemediation, finding, evidence) if CredentialRemediation.applicable?(finding, evidence)
      if SnmpPermissionRemediation.applicable?(finding, evidence)
        return compile_snmp_permission(finding, audit, compilation) if @policy.fetch_rule(finding.id).remediation.fetch("group_migrations", []).any?
        return manual_check(SnmpPermissionRemediation, finding, evidence)
      end
      return manual_check(TacacsKeyRemediation, finding, evidence) if TacacsKeyRemediation.applicable?(finding, evidence)
      return compile_aaa_chain(finding, audit, compilation) if NxosAaaRemediation.applicable?(finding, evidence)
      if AuthenticationRemediation.applicable?(finding, evidence)
        return compile_aaa_chain(finding, audit, compilation) if AaaChainSchema::IDS.key?(finding.id) && @policy.fetch_rule(finding.id).remediation.any?
        return manual_check(AuthenticationRemediation, finding, evidence)
      end
      if finding.id == "syslog.destinations" && finding.status == :fail && evidence.complete? &&
          @policy.fetch_rule(finding.id).remediation.fetch("binding_migrations", []).any?
        return compile_targets(finding, audit, compilation)
      end
      if ResourceBindingRemediation.applicable?(finding, evidence) &&
          (!@renderer.supports?(finding.id) || finding.details.fetch(:binding_differences, []).any? || finding.reason == :resource_binding_unresolved)
        return manual_check(ResourceBindingRemediation, finding, evidence)
      end
      if finding.id == "snmp.enabled" && finding.status == :fail && evidence.complete? && @renderer.supports?(finding.id)
        compile_snmp_service(finding, audit, compilation)
      end
    end

    def manual_check(handler, finding, evidence)
      review = handler.new.call(finding, evidence)
      check(finding, :blocked, review.fetch(:reason), requirements: review.fetch(:requirements), details: review.fetch(:details))
    end

    def plannable?(finding, evidence)
      return false unless evidence.complete?
      return true unless finding.status == :unknown
      return true if NtpRemediation.explicit_native_attributes?(finding, evidence)
      return false unless finding.reason == :fact_unavailable && !finding.expected.nil?

      ACCESS_IDS.include?(finding.id) || @renderer.source_requires_associations?(finding.id) && evidence.fact_known?("ntp.associations")
    end

    def unavailable_check(finding, evidence)
      reason = if !evidence.complete?
        evidence.status == :unsupported ? :unsupported_platform : :input_incomplete
      elsif TacacsRemediation::IDS.include?(finding.id) && finding.diagnostics.any? { |issue| issue[:code] == :tacacs_context_unresolved }
        :tacacs_context_unresolved
      else
        finding.reason
      end
      check(finding, :blocked, reason)
    end

    def unsupported_check(finding)
      reason = finding.id.start_with?("credentials.") || finding.id == "tacacs.keys" ? :credential_rotation_required : :remediation_unmodeled
      check(finding, :blocked, reason, requirements: REQUIREMENTS.fetch(finding.id, [ "supported_rule_handler" ]))
    end

    def plan_supported(finding, audit, compilation, conflicts)
      if finding.id == "ssh.enabled" && finding.expected == true
        return check(finding, :blocked, :unresolved_prerequisites, requirements: REQUIREMENTS.fetch(finding.id))
      end
      return check(finding, :blocked, :policy_conflict) if policy_conflict?(finding.id, audit, conflicts)
      missing = missing_prerequisites(finding.id, audit)
      return check(finding, :blocked, :unresolved_prerequisites, requirements: missing) if missing.any?

      if ACCESS_IDS.include?(finding.id)
        compile_access(finding, audit, compilation)
      elsif TARGET_IDS.include?(finding.id) || @renderer.source_requires_associations?(finding.id)
        compile_targets(finding, audit, compilation)
      elsif finding.id == "ssh.vty_ssh_only"
        compile(finding, compilation, VtyRemediation.new.call(finding, audit))
      else
        compile_setting(finding, compilation)
      end
    end

    def policy_conflict?(id, audit, conflicts)
      case id
      when *ACCESS_IDS then conflicts.include?(id.split(".").first)
      when "ssh.enabled" then audit.findings.any? { |item| item.id == "ssh.vty_ssh_only" && item.status != :not_applicable && item.expected == true }
      when "snmp.versions" then audit.findings.any? { |item| item.id == "snmp.enabled" && item.status != :not_applicable && item.expected == false }
      else false
      end
    end

    def missing_prerequisites(id, audit)
      evidence = audit.configuration
      missing = @renderer.prerequisites(id).reject { |fact, expected| evidence.fact_known?(fact) && evidence.fact(fact) == expected }.keys
      return missing if missing.any? || id != "snmp.versions"

      snmp_version_requirements(audit)
    end

    # 先呈现整组命令，再同时公开操作与步骤，防止后续校验失败时泄漏前半段方案。
    def compile(finding, compilation, operations, details: {}, **verification)
      rendered = operations.flat_map do |operation|
        block_given? ? yield(operation) : @renderer.render(operation, **verification)
      end
      compilation.append(operations, rendered)
      check(finding, :planned, nil, operation_ids: operations.map(&:id), details: details)
    end

    def compile_snmp_service(finding, audit, compilation)
      result = SnmpServiceRemediation.new(policy: @policy).call(finding, audit)
      compile(finding, compilation, result.operations, details: result.details, verified_snmp_service_operation_ids: result.operations.map(&:id))
    end

    def compile_aaa_chain(finding, audit, compilation)
      handler = audit.configuration.platform == "cisco_nxos" ? NxosAaaRemediation : AaaChainRemediation
      operations = Array(handler.new(policy: @policy).call(finding, audit))
      compile(finding, compilation, operations, verified_aaa_operation_ids: operations.map(&:id),
        details: { verification_scope: :configured_inventory_and_external_management_approval })
    end

    def compile_snmp_permission(finding, audit, compilation)
      result = SnmpGroupMigration.new(policy: @policy).call(finding, audit)
      compile(finding, compilation, result.operations, details: result.details, verified_snmp_permission_operation_ids: result.operations.map(&:id))
    rescue TargetRemediation::Blocked => error
      review = SnmpPermissionRemediation.new.call(finding, audit.configuration)
      check(finding, :blocked, error.reason, requirements: error.requirements, details: review[:details])
    end

    # 同一设备上的不同端点不能分别创建同一 ACL，跨领域也不能靠命令顺序合并权限。
    def conflicting_acl_allocations(audit)
      applicable = audit.findings.reject { |item| item.status == :not_applicable }.map(&:id)
      targets = @policy.rules.select { |rule| applicable.include?(rule.id) }.flat_map do |rule|
        rule.remediation.fetch("access_targets", []).map { |target| [ rule.id.split(".").first, target ] }
      end
      targets.group_by do |_, target|
        name = target.fetch("acl")
        /\A[0-9]+\z/.match?(name) ? name.sub(/\A0+(?=[0-9])/, "") : name.downcase
      end.values.select { |uses| uses.map { |domain, target| [ domain, target.fetch("endpoint") ] }.uniq.size > 1 }
        .flat_map { |uses| uses.map(&:first) }.uniq
    end

    # 整个访问领域先完整渲染，再加入创建及重绑；不能只暴露前半段方案。
    def compile_access(finding, audit, compilation)
      handler = SnmpAccessRemediation::IDS.include?(finding.id) ? SnmpAccessRemediation : AccessRemediation
      result = handler.new(policy: @policy, reserved_identifiers: @reserved_acl_identifiers).call(finding, audit)
      compile(finding, compilation, result.operations, details: result.details)
    end

    # 认证材料不能单独证明可用；保留组引用证据并要求审核方确认已验证 v3 管理路径。
    def snmp_version_requirements(audit)
      rule = @policy.fetch_rule("snmp.versions")
      required = rule.remediation["existing_v3_access_verified"] == true ? [] : [ "existing_v3_access_verified" ]
      evidence = audit.configuration
      groups, users = evidence.fact("snmp.groups"), evidence.fact("snmp.users")
      usable = evidence.fact_known?("snmp.groups") && evidence.fact_known?("snmp.users") && groups.is_a?(Hash) && users.is_a?(Array) &&
        users.any? { |user| user[:auth] && user[:priv] && groups.key?(user[:group]) && !groups[user[:group]][:write].nil? }
      required << "snmp_v3_group_reference" unless usable
      required
    end

    # 整个指标的操作全部成功呈现后才加入方案，避免删除后才发现新增语法不支持。
    def compile_targets(finding, audit, compilation)
      handler = if TacacsRemediation::IDS.include?(finding.id)
        TacacsRemediation
      elsif NtpRemediation::IDS.include?(finding.id) || @renderer.source_requires_associations?(finding.id)
        NtpRemediation
      else
        SyslogRemediation
      end
      result = handler.new(policy: @policy).call(finding, audit)
      verification = { verified_ntp_key_ids: result.details.fetch(:verified_ntp_key_ids, []),
        verified_ntp_slots: result.details.fetch(:verified_ntp_slots, []) }
      verification[:verified_ntp_operation_ids] = result.details[:verified_ntp_operation_ids] if result.details.key?(:verified_ntp_operation_ids)
      syslog_ids = result.details[:verified_syslog_operation_ids]&.to_h { |id| [ id, true ] }
      compile(finding, compilation, result.operations, details: result.details) do |operation|
        context = syslog_ids ? verification.merge(verified_syslog_operation_ids: syslog_ids.key?(operation.id) ? [ operation.id ] : []) : verification
        @renderer.render(operation, **context)
      end
    end

    # 任何子命令失败都不把该操作部分加入输出；未知服务状态单独保留。
    def compile_setting(finding, compilation)
      operation = ConfigurationOperation.new(kind: "setting", identity: { "rule" => finding.id }, before: finding.actual,
        after: finding.expected, risk: %w[ssh.enabled snmp.versions].include?(finding.id) && finding.severity != "critical" ? "high" : finding.severity)
      compilation.append([ operation ], @renderer.render(operation))
      unresolved = if finding.id == "services.disabled"
        finding.expected.reject { |name| [ true, false ].include?(finding.actual[name]) }.map { |name| "service_state:#{name}" }
      else []
      end
      check(finding, unresolved.empty? ? :planned : :blocked, unresolved.empty? ? nil : :service_state_unknown,
        operation_ids: [ operation.id ], requirements: unresolved)
    end

    # 逐项状态保留原规则标识，便于与审计结果一一核对。
    def check(finding, status, reason, operation_ids: [], requirements: [], details: {})
      RemediationPlan::Check.new(id: finding.id, status: status, reason: reason, operation_ids: operation_ids, requirements: requirements, details: details)
    end
  end
end
