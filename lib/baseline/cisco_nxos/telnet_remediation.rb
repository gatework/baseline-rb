# frozen_string_literal: true

require_relative "../configuration_operation"
require_relative "../target_remediation"
require_relative "../command_renderer"

module Baseline
  module CiscoNxos
    # 两项批准可能指向同一个全局功能开关。先核对共同前提，再分别保留规则结果。
    class TelnetRemediation
      Result = Data.define(:operations, :steps, :checks)
      Blocked = TargetRemediation::Blocked

      def self.operation(audit, ssh_only:, services: nil)
        evidence = audit.configuration
        raise Blocked, :input_incomplete unless evidence.complete?
        if ssh_only&.expected == false || audit.findings.any? { |item| item.id == "ssh.enabled" && item.status != :not_applicable && item.expected == false }
          raise Blocked, :policy_conflict
        end
        raise Blocked, ssh_only.reason if ssh_only && ssh_only.expected.nil?
        unless evidence.fact_known?("ssh.enabled") && evidence.fact("ssh.enabled") == true
          raise Blocked.new(:unresolved_prerequisites, requirements: [ "ssh.enabled" ])
        end
        unless evidence.fact_known?("ssh.vty_ssh_only") && evidence.fact("ssh.vty_ssh_only") == false &&
            evidence.fact_known?("services") && evidence.fact("services")&.fetch("telnet", nil) == true
          raise Blocked.new(:unresolved_prerequisites, requirements: [ "explicit_native_telnet_feature_state" ])
        end

        risk = [ ssh_only, services ].compact.any? { |item| item.severity == "critical" } ? "critical" : "high"
        ConfigurationOperation.new(kind: "setting", identity: { "rule" => (ssh_only || services).id },
          before: ssh_only ? false : services.actual, after: ssh_only ? true : [ "telnet" ], risk: risk)
      end

      def initialize(renderer:)
        @renderer = renderer
      end

      def call(audit)
        return unless audit.configuration.platform == "cisco_nxos" && audit.configuration.complete?
        services = audit.findings.find { |item| item.id == "services.disabled" && item.status == :fail }
        return unless services && services.expected.include?("telnet") && services.actual["telnet"] == true

        ssh_only = audit.findings.find { |item| item.id == "ssh.vty_ssh_only" && item.status != :not_applicable }
        operations, steps, checks = [], [], {}
        shared = plan_telnet(audit, ssh_only, services, operations, steps)
        checks[ssh_only.id] = shared if ssh_only
        checks[services.id] = plan_services(services, shared, operations, steps)
        Result.new(operations: operations.freeze, steps: steps.freeze, checks: CtxParser::Immutable.copy(checks))
      end

      private

      def plan_telnet(audit, ssh_only, services, operations, steps)
        operation = self.class.operation(audit, ssh_only: ssh_only, services: services)
        steps.concat(@renderer.render(operation))
        operations << operation
        { status: :planned, reason: nil, operation_ids: [ operation.id ], requirements: [] }
      rescue Blocked => error
        { status: :blocked, reason: error.reason, operation_ids: [], requirements: error.requirements }
      rescue CommandRenderer::UnsupportedOperation
        { status: :blocked, reason: :unsupported_setting, operation_ids: [], requirements: [] }
      rescue InvalidCommandParameter
        { status: :blocked, reason: :invalid_command_parameter, operation_ids: [], requirements: [] }
      end

      # Telnet 受阻不应抹掉其他独立服务；未知服务也不能进入操作的目标集合。
      def plan_services(services, shared, operations, steps)
        remaining = services.expected - [ "telnet" ]
        unknown = remaining.select { |name| services.actual[name].nil? }
        requirements = shared[:requirements] + unknown.map { |name| "service_state:#{name}" }
        enabled = remaining.select { |name| services.actual[name] == true }
        reason = shared[:reason]
        if enabled.any?
          operation = ConfigurationOperation.new(kind: "setting", identity: { "rule" => services.id },
            before: services.actual, after: enabled, risk: services.severity)
          begin
            steps.concat(@renderer.render(operation))
            operations << operation
          rescue CommandRenderer::UnsupportedOperation
            reason ||= :unsupported_setting
          rescue InvalidCommandParameter
            reason ||= :invalid_command_parameter
          end
        end
        reason ||= :service_state_unknown if unknown.any?
        { status: reason ? :blocked : :planned, reason: reason, operation_ids: operations.map(&:id), requirements: requirements }
      end
    end
  end
end
