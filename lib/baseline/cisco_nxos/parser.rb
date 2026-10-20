# frozen_string_literal: true

require_relative "../cisco/parser"
require_relative "authentication"

module Baseline
  module CiscoNxos
    # 解析 NX-OS 功能开关、角色权限及命名扩展 ACL。
    class Parser < Cisco::Parser
      NTP_AUTHENTICATION_STYLE = :nxos
      include Authentication
      private

      # 独立协议开关按最后一条声明校验，损坏更新不能复用旧状态或默认值。
      def nxos_snmp_protocol_state
        entry = matching_blocks(/\A(?:no )?snmp-server protocol(?:\s|\z)/).last
        return @fact_builder.complete? ? true : nil unless entry
        case entry.text
        when "snmp-server protocol enable" then analyze(entry) { true }
        when "no snmp-server protocol enable" then analyze(entry) { false }
        else
          record_unknown_fact("snmp.enabled", [ entry ], code: :snmp_service_unresolved)
          nil
        end
      end

      # 选择共享 Cisco 解析逻辑中的 NX-OS 分支。
      def nxos? = true
    end
  end
end
