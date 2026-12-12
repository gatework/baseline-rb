# frozen_string_literal: true

require_relative "acl"
require_relative "resource_schema"

module Baseline
  # 批准的目标按实际 VTY 范围声明，不接受任意视图或命令模板。
  module AccessApproval
    # 保留现有调用方使用的端点对，内部用闭区间检查范围。
    def self.range(name)
      interval = vty_range(name)
      [ interval.begin, interval.end ] if interval
    end

    def self.vty_range(name, views: nil)
      return unless name.is_a?(String)
      match = /\A((?:line|user-interface) vty) (\d+)(?: (\d+))?\z/.match(name)
      return unless match && (!views || views.include?(match[1]))

      first = match[2].to_i
      last = match[3] ? match[3].to_i : first
      first..last if first <= last && last <= 65_535
    end

    def self.disjoint_ranges?(names, views: nil)
      return false unless names.is_a?(Array) && !names.empty?
      ranges = names.map do |name|
        interval = vty_range(name, views: views)
        return false unless interval
        interval
      end
      ranges.sort_by(&:begin).each_cons(2).all? { |left, right| left.end < right.begin }
    end

    # 同一 ACL 标识只批准给一个端点，避免意外建立共享生命周期。
    def self.validate!(targets, domain: :management)
      unless targets.is_a?(Array) && targets.all? do |target|
        target.is_a?(Hash) && (target.keys - %w[endpoint acl sources vrf_also]).empty? && (domain == :snmp ? target["endpoint"] == "snmp.global" && !target.key?("vrf_also") : range(target["endpoint"])) && ResourceSchema.token?(target["acl"]) &&
          (!target.key?("vrf_also") || [ true, false ].include?(target["vrf_also"])) &&
          (!target.key?("sources") || target["sources"].is_a?(Array) && target["sources"].all? { |network| network.is_a?(String) && Acl.ipv4_range(network) })
      end
        raise ArgumentError, "Invalid ACL access targets"
      end
      unless targets.map { |target| target["endpoint"] }.uniq.size == targets.size && targets.map { |target| target["acl"] }.uniq.size == targets.size
        raise ArgumentError, "Duplicate ACL access target"
      end
      true
    rescue IPAddr::Error
      raise ArgumentError, "Invalid ACL access target network"
    end
  end
end
