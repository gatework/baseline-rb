# frozen_string_literal: true

require_relative "configuration_operation"
require_relative "target_remediation"
require_relative "evaluator"

module Baseline
  # 原生协议开关保留既有主体与材料；启用前按同一策略和上下文验证投影状态。
  class SnmpServiceRemediation
    def initialize(policy:) = @policy = policy

    def call(finding, audit)
      evidence = audit.configuration
      require!(evidence.platform == "cisco_nxos" && evidence.complete? && evidence.fact_known?("snmp.enabled"), "complete_native_snmp_service_state")
      if finding.expected == true
        options = @policy.rules.find { |rule| rule.id == finding.id }.remediation
        require!(options["existing_snmp_access_verified"] == true, "existing_snmp_access_verified")
        require!(evidence.fact_known?("snmp.user_sync_complete") && evidence.fact("snmp.user_sync_complete") == true, "resolved_snmp_user_sync")
        require!(evidence.fact_known?("snmp.activation_inventory_complete") && evidence.fact("snmp.activation_inventory_complete") == true, "resolved_existing_snmp_access")
        facts = %w[snmp.users snmp.communities snmp.write_enabled snmp.versions]
        require!(facts.all? { |fact| evidence.fact_known?(fact) }, "resolved_existing_snmp_access")
        require!((evidence.fact("snmp.users") + evidence.fact("snmp.communities")).any?, "existing_snmp_principals_and_material")
        require!(evidence.fact_known?("snmp.v3_auth_priv"), "resolved_existing_snmp_security") if evidence.fact("snmp.users").any?
      end
      projected = projected_findings(audit, finding.expected)
      require!(projected.all? { |item| %i[pass not_applicable].include?(item.status) }, "projected_snmp_policy_compliance")
      operation = ConfigurationOperation.new(kind: "setting", identity: { "rule" => finding.id }, before: finding.actual, after: finding.expected,
        risk: finding.severity == "critical" ? "critical" : "high")
      TargetRemediation::Result.new(operations: [ operation ], details: { verification_scope: :configured_snmp_policy_projection,
        projected_snmp_checks: projected.to_h { |item| [ item.id, item.status ] }, external_access_verified: finding.expected == true })
    end

    private

    def require!(condition, requirement)
      raise TargetRemediation::Blocked.new(:unresolved_prerequisites, requirements: [ requirement ]) unless condition
    end

    # 只替换派生状态，不重新解析/回放秘密，不修改原输入或公开审计事实。
    def projected_findings(audit, enabled)
      source = audit.configuration
      record = { "facts" => source.facts.merge("snmp.enabled" => enabled), "sources" => source.sources, "resources" => source.resources.map(&:to_h) }
      result = CtxParser::Result.new(status: source.status, records: [ record ], issues: source.issues)
      evidence = Evidence.new(platform: source.platform, sha256: source.sha256, result: result, input_complete: source.input_complete?)
      Evaluator.new(policy: @policy).call(configuration: evidence, context: audit.context).findings.select { |item| item.id.start_with?("snmp.") }
    end
  end
end
