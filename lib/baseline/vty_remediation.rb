# frozen_string_literal: true

require_relative "configuration_operation"
require_relative "target_remediation"
require_relative "cisco_nxos/telnet_remediation"

module Baseline
  # 按原生端点控制或实际 VTY 范围收紧协议，不重写登录方式和已有 ACL。
  class VtyRemediation
    # 仅支持收紧到 SSH，不从布尔 false 推导应该开放哪些替代协议。
    def call(finding, audit)
      raise TargetRemediation::Blocked, :approved_protocols_required unless finding.expected == true
      enabled = audit.findings.find { |item| item.id == "ssh.enabled" && item.status != :not_applicable }
      raise TargetRemediation::Blocked, :policy_conflict if enabled&.expected == false
      evidence = audit.configuration
      return [ CiscoNxos::TelnetRemediation.operation(audit, ssh_only: finding) ] if evidence.platform == "cisco_nxos"
      raise TargetRemediation::Blocked, :vty_scope_unresolved unless evidence.fact_known?("ssh.vty")
      vtys = evidence.fact("ssh.vty")
      unless vtys.is_a?(Array) && AccessApproval.disjoint_ranges?(vtys.map { |vty| vty.is_a?(Hash) && vty[:name] })
        raise TargetRemediation::Blocked, :vty_scope_unresolved
      end
      vtys.filter_map do |vty|
        protocols = vty[:protocols]
        unless protocols.is_a?(Array) && protocols.any? && (protocols - %w[all none ssh stelnet telnet]).empty?
          raise TargetRemediation::Blocked, :vty_scope_unresolved
        end
        next if (protocols - %w[ssh stelnet]).empty?
        required = { "h3c" => "scheme", "huawei" => "aaa" }[evidence.platform]
        if required && vty[:local_authentication] != required
          raise TargetRemediation::Blocked, :vty_authentication_dependency
        end
        ConfigurationOperation.new(kind: "setting", identity: { "rule" => finding.id }, scope: { "vty" => vty.fetch(:name) },
          before: false, after: true, risk: finding.severity == "critical" ? "critical" : "high")
      end
    end
  end
end
