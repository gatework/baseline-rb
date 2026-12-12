# frozen_string_literal: true

require_relative "command_step"
require_relative "resource_schema"
require_relative "ntp_commands"
require_relative "access_commands"
require_relative "tacacs_commands"
require_relative "snmp_permission_commands"
require_relative "aaa_commands"

module Baseline
  # 共享单行参数校验和视图编排；厂商仅声明已支持的精确语法。
  class CommandRenderer
    include NtpCommands
    include AccessCommands
    include TacacsCommands
    include SnmpPermissionCommands
    include AaaCommands
    class UnsupportedOperation < StandardError; end
    SOURCE_COMMANDS = {}.freeze
    DISABLE_COMMANDS = {}.freeze
    SSH_VERSION_TWO = nil
    ENTER = nil
    LEAVE = nil
    EXIT_VIEW = "exit"
    PREREQUISITES = {}.freeze
    RESOURCE_KINDS = [].freeze
    RESOURCE_BY_RULE = ResourceSchema::FACTS.invert.merge(
      "syslog.servers" => "syslog.destination", "syslog.minimum_servers" => "syslog.destination",
      "ntp.servers" => "ntp.association", "ntp.minimum_servers" => "ntp.association"
    ).freeze
    private_constant :RESOURCE_BY_RULE
    VTY_PROTOCOL_COMMAND = nil
    VTY_AUTHENTICATION_PROFILE = nil
    SSH_DISABLE_COMMAND = nil
    SNMP_VERSION_REMOVAL = nil
    ACCESS_STYLE = nil
    SNMP_GLOBAL_ACL = nil
    SNMP_PERMISSION_PROFILES = [].freeze
    TACACS_STYLE = nil
    NTP_AUTHENTICATION_COMMANDS = {}.freeze
    NTP_AUTHENTICATION_BEFORE_ASSOCIATIONS = false

    def authentication_precedes_associations? = self.class::NTP_AUTHENTICATION_BEFORE_ASSOCIATIONS

    # 原生命令依赖的独立事实由规划器核验，而非在命令里假定成立。
    def prerequisites(id) = self.class::PREREQUISITES.fetch(id, {})

    # 某些平台的来源配置属于关联对象，不能伪装成一个全局设置命令。
    def source_requires_associations?(_id) = false

    # 查询当前呈现器确实可生成的设置类型。
    def supports?(id)
      return true if source_requires_associations?(id) || self.class::SOURCE_COMMANDS.key?(id)
      return true if self.class::RESOURCE_KINDS.include?(RESOURCE_BY_RULE[id])

      case id
      when *AaaChainSchema::IDS.keys then self.class::TACACS_STYLE == :h3c
      when "ssh.vty_aaa" then !self.class::VTY_AUTHENTICATION_PROFILE.nil?
      when "ntp.authentication" then self.class::NTP_AUTHENTICATION_COMMANDS.any?
      when "snmp.write_enabled" then self.class::SNMP_PERMISSION_PROFILES.any?
      when "services.disabled" then self.class::DISABLE_COMMANDS.any?
      when "ssh.vty_ssh_only" then !self.class::VTY_PROTOCOL_COMMAND.nil?
      when "ssh.enabled" then !self.class::SSH_DISABLE_COMMAND.nil?
      when "snmp.acl_bound", "snmp.acl_restricted", "snmp.sources" then !self.class::SNMP_GLOBAL_ACL.nil?
      when "snmp.versions" then !self.class::SNMP_VERSION_REMOVAL.nil?
      when "management.acl_bound", "management.acl_restricted", "management.sources" then !self.class::ACCESS_STYLE.nil?
      when "ssh.versions" then !self.class::SSH_VERSION_TWO.nil?
      when "tacacs.minimum_servers", "tacacs.servers", "tacacs.endpoints" then !self.class::TACACS_STYLE.nil?
      else false
      end
    end

    # 将完整操作转换为命令；任何一个子命令不受支持则整体拒绝该操作。
    def render(operation, verified_ntp_key_ids: [], verified_ntp_slots: [], verified_ntp_authentication_operation_ids: [], ntp_syntax_profile: nil,
      verified_snmp_permission_operation_ids: [], verified_aaa_operation_ids: [])
      if [ AaaChainSchema::KIND, VtyAuthenticationSchema::KIND ].include?(operation.kind)
        return render_aaa(operation, verified_ids: verified_aaa_operation_ids)
      end
      if SnmpGroupMigrationSchema::KINDS.include?(operation.kind)
        return render_snmp_permission(operation, verified_ids: verified_snmp_permission_operation_ids)
      end
      if operation.kind == "ntp.authentication"
        unless verified_ntp_authentication_operation_ids.is_a?(Array) && verified_ntp_authentication_operation_ids.all? { |id| id.is_a?(String) && /\A[0-9a-f]{64}\z/.match?(id) }
          raise InvalidCommandParameter, "Invalid verified NTP authentication operations"
        end
        command = self.class::NTP_AUTHENTICATION_COMMANDS[operation.after]
        raise UnsupportedOperation, "ntp_authentication_preconditions_unverified" unless command && verified_ntp_authentication_operation_ids.include?(operation.id)
        phase = operation.after && !authentication_precedes_associations? ? :activate : :prepare
        raise UnsupportedOperation, "invalid_ntp_authentication_order" unless operation.phase == phase
        return [ CommandStep.new(view: [], command: command, phase: operation.phase, operation_id: operation.id) ]
      end
      return render_tacacs(operation) if TacacsOperationSchema::KINDS.include?(operation.kind)
      return render_access(operation) if AccessOperationSchema::KINDS.include?(operation.kind)
      if operation.kind == "ntp.association" && self.class::RESOURCE_KINDS.include?(operation.kind)
        context = { verified_key_ids: verified_ntp_key_ids, verified_slots: verified_ntp_slots }
        context[:syntax_profile] = ntp_syntax_profile if ntp_syntax_profile
        return render_ntp(operation, **context)
      end
      return render_resource(operation) unless operation.kind == "setting"
      id = operation.identity.fetch("rule")
      if id == "ssh.vty_ssh_only" && self.class::VTY_PROTOCOL_COMMAND && operation.after == true
        view = operation.scope["vty"]
        unless AccessApproval.vty_range(view)
          raise InvalidCommandParameter, "Invalid VTY view"
        end
        return [ CommandStep.new(view: [ view ], command: self.class::VTY_PROTOCOL_COMMAND, phase: operation.phase, operation_id: operation.id) ]
      end
      commands = if id == "ssh.enabled" && operation.after == false && self.class::SSH_DISABLE_COMMAND
        [ self.class::SSH_DISABLE_COMMAND ]
      elsif id == "snmp.versions" && self.class::SNMP_VERSION_REMOVAL
        before = operation.before
        unless before.is_a?(Array) && (before - %w[v1 v2c v3]).empty? && before.include?("v3") && operation.after.include?("v3")
          raise UnsupportedOperation, "existing_snmp_v3_required"
        end
        removed = (before - operation.after).uniq.sort
        raise UnsupportedOperation, "no_version_removal" if removed.empty?
        [ "#{self.class::SNMP_VERSION_REMOVAL} #{removed.join(' ')}" ]
      elsif self.class::SOURCE_COMMANDS.key?(id)
        value = source_interface(operation.after)
        raise InvalidCommandParameter, "Invalid interface parameter" unless value
        [ "#{self.class::SOURCE_COMMANDS.fetch(id)} #{value}" ]
      elsif id == "ssh.versions" && self.class::SSH_VERSION_TWO && operation.after.include?("2")
        [ self.class::SSH_VERSION_TWO ]
      elsif id == "services.disabled" && operation.before.is_a?(Hash)
        operation.after.select { |name| operation.before[name] == true }.map do |name|
          self.class::DISABLE_COMMANDS.fetch(name) { raise UnsupportedOperation, "unsupported_service" }
        end
      else
        raise UnsupportedOperation, "unsupported_setting"
      end
      raise UnsupportedOperation, "no_supported_commands" if commands.empty?
      commands.map { |command| CommandStep.new(view: [], command: command, phase: operation.phase, operation_id: operation.id) }
    end

    # 命令块只进入和退出配置视图，不包含保存、提交或交互确认。
    def configuration_commands(steps)
      return [] if steps.empty?
      output = [ self.class::ENTER ]
      active = []
      steps.each do |step|
        common = active.zip(step.view).take_while { |left, right| left == right }.size
        (active.size - common).times { output << self.class::EXIT_VIEW }
        output.concat(step.view.drop(common))
        output << step.command
        active = step.view
      end
      output << self.class::LEAVE
      output.freeze
    end

    private

    # 未声明资源能力的厂商拒绝生成，不能通过通用字符串拼接伪装支持。
    def render_resource(_operation)
      raise UnsupportedOperation, "unsupported_resource"
    end

    # 通用接口词元归一化，厂商可收紧原生接口命名语法。
    def source_interface(value) = ResourceSchema.interface_name(value)
  end
end
