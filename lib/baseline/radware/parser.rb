# frozen_string_literal: true

require_relative "../parser"
require_relative "document"
require_relative "ntp_configuration"
require_relative "syslog_configuration"
require_relative "tacacs_configuration"
require_relative "management_configuration"

module Baseline
  module Radware
    # Alteon 的主备槽位独立于 IOS 命令；只声明已确认的原生领域。
    class Parser < Baseline::Parser
      include NtpConfiguration
      include SyslogConfiguration
      include TacacsConfiguration
      include ManagementConfiguration
      SUPPORTED_FACTS = %w[ntp.servers ntp.associations syslog.servers syslog.destinations
        tacacs.servers tacacs.keys_present tacacs.login tacacs.authorization tacacs.accounting tacacs.endpoints
        snmp.enabled snmp.acl.bound snmp.acl.restricted snmp.acl.sources
        ssh.enabled services management.acl.bound management.acl.restricted management.acl.sources].freeze
      UNSUPPORTED_FACTS = (Baseline::Parser::SUPPORTED_FACTS - SUPPORTED_FACTS).to_h { |fact| [ fact, :alteon_capability_unmodeled ] }.freeze

      PARTIAL_FACTS = { "tacacs.login" => :native_priority_semantics_unresolved, "tacacs.authorization" => :terminal_command_scope, "tacacs.accounting" => :terminal_command_scope,
        "services" => :runtime_service_states_unobservable, "snmp.acl.bound" => :ipv4_management_protocol_scope,
        "snmp.acl.restricted" => :ipv4_management_protocol_scope, "snmp.acl.sources" => :ipv4_management_protocol_scope, "management.acl.bound" => :ipv4_management_protocol_scope,
        "management.acl.restricted" => :ipv4_management_protocol_scope, "management.acl.sources" => :ipv4_management_protocol_scope }.freeze

      private

      # 绝对叶子仍属于其父菜单；只有目标菜单内部的词元交给对应领域。
      def native_statements(entries, menu:)
        context = nil
        entries.each do |entry|
          text = entry.text
          if text.start_with?("/")
            path, value = text.split(/\s+/, 2)
            path = path.sub(/\A\/cfg\//, "/c/").delete_suffix("/")
            context = path
            if path == menu
              yield entry, nil if value
              next
            end
            next unless path.start_with?("#{menu}/")
            context = menu
            text = [ path.delete_prefix("#{menu}/"), value ].compact.join(" ")
          else
            next unless context == menu
          end
          yield entry, text
        end
      end

      def flatten_entries
        entries = []
        stack = roots.reverse
        until stack.empty?
          entry = stack.pop
          entries << entry
          stack.concat(entry.children.reverse)
        end
        entries
      end

      def parse_output(text, complete:)
        text = CtxParser::Input.text(text, encoding: :utf8, max_bytes: 16 * 1024 * 1024)
        read_configuration(text, document_class: Document)
        issues = document.issues.dup
        issues << { code: :input_not_confirmed_complete } unless complete
        issues << { code: :incomplete_final_line } if issues.any? && exclude_incomplete_final_line
        # 末行过滤会重建配置树，所有领域必须读取过滤后的同一份记录。
        entries = flatten_entries
        product = entries.any? { |entry| /\Ascript start "Alteon [^"]+" \d+(?:\s|\z)/.match?(entry.text) }
        versions = document.versions.to_a
        unless product && versions.any? && versions.all? { |version| version && /\A(?:31|32|33)\./.match?(version) } && versions.uniq.length == 1
          return CtxParser::Result.new(status: :unsupported, issues: [ { code: :unsupported_product_profile } ])
        end
        facts, sources, resources, domain_issues = parse_ntp_configuration(entries)
        log_facts, log_sources, log_resources, log_issues = parse_syslog_configuration(entries, version: versions.first)
        facts.merge!(log_facts)
        sources.merge!(log_sources)
        resources.concat(log_resources)
        issues.concat(domain_issues).concat(log_issues)
        aaa_facts, aaa_sources, aaa_resources, aaa_issues = parse_tacacs_configuration(entries, version: versions.first)
        facts.merge!(aaa_facts)
        sources.merge!(aaa_sources)
        resources.concat(aaa_resources)
        issues.concat(aaa_issues)
        access_facts, access_sources, access_resources, access_issues = parse_management_configuration(entries, complete: complete && document.issues.empty?)
        facts.merge!(access_facts)
        sources.merge!(access_sources)
        resources.concat(access_resources)
        issues.concat(access_issues)
        UNSUPPORTED_FACTS.each_key { |fact| issues << { code: :unsupported_capability, fact: fact } }
        status = complete && document.issues.empty? ? :complete : :partial
        CtxParser::Result.new(status: status, records: [ { "facts" => facts, "sources" => sources, "resources" => resources } ], issues: issues)
      rescue ArgumentError, EncodingError
        CtxParser::Result.new(status: :failed, issues: [ { code: :invalid_configuration } ])
      end
    end
  end
end
