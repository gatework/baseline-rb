# frozen_string_literal: true

require_relative "../cisco/command_renderer"
require_relative "../nxos_aaa_schema"

module Baseline
  module CiscoNxos
    # NX-OS 功能开关与源接口命令，不复用 IOS 的版本设置。
    class CommandRenderer < Baseline::Cisco::CommandRenderer
      SOURCE_COMMANDS = { "syslog.source" => "logging source-interface", "ntp.source" => "ntp source-interface" }.freeze
      DISABLE_COMMANDS = { "telnet" => "no feature telnet", "ftp" => "no feature ftp-server", "tftp" => "no feature tftp-server" }.freeze
      ENTER = "configure terminal"
      LEAVE = "end"
      RESOURCE_KINDS = %w[syslog.destination ntp.association].freeze
      NTP_STYLE = :nxos
      SSH_DISABLE_COMMAND = "no feature ssh"
      PREREQUISITES = { "ssh.vty_ssh_only" => { "ssh.enabled" => true }.freeze }.freeze

      def supports?(id) = %w[snmp.enabled ssh.vty_ssh_only].include?(id) || NxosAaaSchema::IDS.key?(id) || super

      def render(operation, verified_aaa_operation_ids: [], verified_snmp_service_operation_ids: [], **options)
        if operation.kind == "setting" && operation.identity["rule"] == "ssh.vty_ssh_only"
          unless operation.scope.empty? && operation.before == false && operation.after == true
            raise InvalidCommandParameter, "Invalid native management transport operation"
          end
          return [ CommandStep.new(view: [], command: DISABLE_COMMANDS.fetch("telnet"), phase: operation.phase, operation_id: operation.id) ]
        end
        if operation.kind == "setting" && operation.identity["rule"] == "snmp.enabled"
          unless verified_snmp_service_operation_ids.is_a?(Array) && verified_snmp_service_operation_ids.all? { |id| id.is_a?(String) && /\A[0-9a-f]{64}\z/.match?(id) } && verified_snmp_service_operation_ids.include?(operation.id)
            raise UnsupportedOperation, "snmp_service_preconditions_unverified"
          end
          unless operation.scope.empty? && [ true, false ].include?(operation.before) && [ true, false ].include?(operation.after) && operation.before != operation.after
            raise InvalidCommandParameter, "Invalid native SNMP service operation"
          end
          command = operation.after ? "snmp-server protocol enable" : "no snmp-server protocol enable"
          return [ CommandStep.new(view: [], command: command, phase: operation.phase, operation_id: operation.id) ]
        end
        return super(operation, verified_aaa_operation_ids: verified_aaa_operation_ids, **options) unless operation.kind == NxosAaaSchema::KIND
        unless verified_aaa_operation_ids.is_a?(Array) && verified_aaa_operation_ids.all? { |id| id.is_a?(String) && /\A[0-9a-f]{64}\z/.match?(id) } && verified_aaa_operation_ids.include?(operation.id)
          raise UnsupportedOperation, "management_method_preconditions_unverified"
        end
        NxosAaaSchema.validate!(identity: operation.identity, scope: operation.scope, before: operation.before, after: operation.after, action: operation.action, phase: operation.phase)
        role = operation.identity.fetch("role")
        methods = operation.after.fetch("methods")
        native = methods == [ { "kind" => "local" } ] ? "local" : "group #{methods.select { |method| method['kind'] == 'tacacs' }.map { |method| method.fetch('group') }.join(' ')}#{role == 'authorization' ? ' local' : ''}"
        prefix = case role
        when "authentication" then "aaa authentication login default"
        when "authorization" then "aaa authorization #{operation.identity.fetch('function')} default"
        when "accounting" then "aaa accounting default"
        end
        commands = []
        if role == "authentication" && operation.before["fallback_on_error"] != operation.after["fallback_on_error"]
          commands << "aaa authentication login default fallback error local"
        end
        commands << "#{prefix} #{native}" unless operation.before["methods"] == methods
        commands.map { |command| CommandStep.new(view: [], command: command, phase: operation.phase, operation_id: operation.id) }
      end

      private

      # NX-OS 地址族由地址本身决定，路由域使用 use-vrf。
      def syslog_removal(address, vrf)
        "no logging server #{address}#{vrf == 'default' ? '' : " use-vrf #{vrf}"}"
      end

      # 已核验的 NX-OS 命令子集；版本相关 port/transport 扩展保留受阻。
      def syslog_addition(address, vrf, attributes)
        facilities = %w[auth authpriv cron daemon ftp kernel local0 local1 local2 local3 local4 local5 local6 local7 lpr mail news syslog user uucp]
        unless (attributes.keys - %w[severity facility]).empty? && (!attributes.key?("facility") || facilities.include?(attributes["facility"]))
          raise UnsupportedOperation, "unsupported_nxos_syslog_options"
        end
        tail = []
        tail << attributes["severity"].to_s if attributes.key?("severity")
        tail << "use-vrf #{vrf}" unless vrf == "default"
        tail << "facility #{attributes['facility']}" if attributes.key?("facility")
        [ "logging server #{address}", *tail ].join(" ")
      end
    end
  end
end
