# frozen_string_literal: true

require_relative "../target_remediation"

module Baseline
  module Radware
    # 原生主备槽位的角色必须获批；两个固定槽位不能借用地址型默认 VRF。
    class NtpRemediation < TargetRemediation
      IDS = %w[ntp.minimum_servers ntp.servers ntp.associations].freeze
      KIND = "ntp.association"

      def call(finding, audit)
        evidence = audit.configuration
        unless evidence.fact_known?("ntp.enabled") && evidence.fact("ntp.enabled") == true
          raise Blocked.new(:unresolved_prerequisites, requirements: [ "existing_enabled_ntp_service" ])
        end
        approved = audit.findings.find { |item| item.id == "ntp.associations" && item.status != :not_applicable }
        unless approved&.expected
          raise Blocked.new(:approved_targets_required, requirements: [ "approved_named_ntp_slots" ])
        end
        rules = @policy.rules.select { |rule| IDS.include?(rule.id) && audit.findings.any? { |item| item.id == rule.id && item.status != :not_applicable } }
        if rules.any? { |rule| rule.remediation["maximum_targets"] && rule.remediation["maximum_targets"] != 2 }
          raise Blocked, :capacity_evidence_conflict
        end
        if audit.findings.any? { |item| item.id == "ntp.authentication" && item.status != :not_applicable && item.expected == true }
          raise Blocked.new(:ntp_authentication_dependency, requirements: [ "native_ntp_authentication_evidence" ])
        end
        result = super
        final = result.projected
        unless final.any? { |object| object["identity"] == { "name" => "primary" } } && final.all? { |object| native_slot?(object) } &&
            final.map { |object| object.fetch("attributes").fetch("address") }.uniq.size == final.size
          raise Blocked, :policy_conflict
        end
        current = evidence.fact("ntp.associations")
        minimum = audit.findings.find { |item| item.id == "ntp.minimum_servers" && item.status == :pass }&.expected || (current.empty? ? 0 : 1)
        ordered = result.operations.permutation.find { |items| safe_transition?(current, items, minimum) }
        raise Blocked.new(:ntp_transition_capacity_required, requirements: [ "manual_named_slot_transition" ]) unless ordered
        Result.new(operations: ordered, details: result.details.merge(native_capacity: 2, preserved_minimum: minimum,
          verified_ntp_operation_ids: ordered.map(&:id)), projected: final)
      end

      private

      def native_target_capacity = 2

      def native_slot?(object)
        object["scope"] == {} && object["identity"].keys == [ "name" ] && %w[primary secondary].include?(object["identity"]["name"]) &&
          object.fetch("attributes").keys == [ "address" ] && /\A\d+(?:\.\d+){3}\z/.match?(object["attributes"]["address"]) &&
          ResourceSchema.address?(object["attributes"]["address"]) && object["attributes"]["address"] != "0.0.0.0"
      end

      # 与 Plan 的阶段排序保持一致；不提供靠临时重复地址降低既有最低数量的方案。
      def safe_transition?(current, operations, minimum)
        phases = operations.map { |operation| { prepare: -1, create: 0, update: 1, remove: 2 }.fetch(operation.phase) }
        return false unless phases == phases.sort
        slots = current.to_h { |object| [ object["identity"]["name"], object["attributes"]["address"] ] }
        operations.all? do |operation|
          name = operation.identity.fetch("name")
          operation.after ? slots[name] = operation.after.fetch("address") : slots.delete(name)
          slots.values.uniq.size >= minimum
        end
      end
    end
  end
end
