# frozen_string_literal: true

require_relative "audit"
require_relative "acl_reservations"
require_relative "remediation_capabilities"
require_relative "h3c/command_renderer"
require_relative "huawei/command_renderer"
require_relative "cisco_ios/command_renderer"
require_relative "cisco_nxos/command_renderer"
require_relative "palo_alto/command_renderer"
require_relative "hillstone/command_renderer"
require_relative "radware/command_renderer"

module Baseline
  # 同一次解析产生审计与修正意图，不接受另一份配置拼接既有报告。
  class Remediation
    RENDERERS = { "h3c" => H3c::CommandRenderer, "huawei" => Huawei::CommandRenderer,
      "cisco_ios" => CiscoIos::CommandRenderer, "cisco_nxos" => CiscoNxos::CommandRenderer,
      "palo_alto" => PaloAlto::CommandRenderer, "hillstone" => Hillstone::CommandRenderer, "radware" => Radware::CommandRenderer }.freeze

    # 查询的是实际生成覆盖，不将审计支持自动标记为生成支持。
    def self.capabilities(platform:)
      name = Audit.normalize_platform(platform)
      renderer = RENDERERS.fetch(name, CommandRenderer).new
      RemediationCapabilities.new(platform: name, renderer: renderer).call(Audit.capabilities(platform: name))
    end

    # 审计与规划器共用同一冻结策略。
    def initialize(policy:)
      @policy = policy
      @audit = Audit.new(policy: policy)
    end

    # 只生成审核产物，不读取文件、访问设备或提交配置。
    def call(configuration:, platform:, complete: false, context: {})
      snapshot = configuration.is_a?(String) ? configuration.dup.freeze : configuration
      audit = @audit.call(configuration: snapshot, platform: platform, complete: complete, context: context)
      renderer = RENDERERS.fetch(audit.configuration.platform, CommandRenderer).new
      identifiers = @policy.rules.select(&:enabled?).flat_map { |rule| rule.remediation.fetch("access_targets", []).map { |target| target.fetch("acl") } }
      reserved = audit.configuration.complete? ? AclReservations.from(configuration: snapshot, identifiers: identifiers) : nil
      RemediationPlanner.new(policy: @policy, renderer: renderer, reserved_acl_identifiers: reserved).call(audit)
    end

    # 不在调试输出中展示策略值或配置内容。
    def inspect = "#<#{self.class}>"
  end
end
