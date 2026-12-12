# frozen_string_literal: true

module Baseline
  module Radware
    # 全局守护进程、SCP 权限和逐协议来源表各自归约；运行时未观测服务保留可能性。
    module ManagementConfiguration
      ACCESS_ROOT = "/c/sys/access"
      ACCESS_MENUS = [ "#{ACCESS_ROOT}/sshd", "#{ACCESS_ROOT}/https", "#{ACCESS_ROOT}/mgmt", ACCESS_ROOT ].freeze
      MANAGEMENT_PROTOCOLS = %w[ssh telnet https http].freeze
      ACCESS_PROTOCOLS = %w[ssh telnet http https snmp report].freeze
      private

      def parse_management_configuration(entries, complete:)
        states = { "ssh" => complete ? true : nil, "https" => complete ? true : nil, "telnet" => nil, "http" => nil }
        rows, lines, ports, table_lines, global_lines = [], [], {}, [], []
        state_lines = { "ssh" => [], "https" => [], "telnet" => [] }
        extra_scope_lines = entries.filter_map { |entry| entry.line if /\A\/(?:c|cfg)\/vadc(?:\s|\/|\z)/.match?(entry.text) }
        extra_scope = extra_scope_lines.any?
        invalid, global_invalid, scp = false, false, nil
        snmp_mode, snmp_lines = nil, []
        access_statements(entries) do |scope, entry, text|
          lines << entry.line
          case scope
          when ACCESS_ROOT
            if text && (match = /\Atnet(?:\s+(.*))?\z/.match(text))
              states["telnet"] = native_access_boolean(match[1])
              state_lines["telnet"] = [ entry.line ]
            elsif text && /\Asnmp(?:\s|\z)/.match?(text)
              value = text.delete_prefix("snmp").strip
              snmp_mode = %w[d disabled r read-only w read-write].include?(value) ? value : nil
              snmp_lines = [ entry.line ]
            elsif text && /\A(?:idle|tnport)(?:\s|\z)/.match?(text)
              next
            else
              global_invalid = true
              global_lines << entry.line
            end
          when "#{ACCESS_ROOT}/sshd"
            if [ "on", "off", "on/ena" ].include?(text)
              states["ssh"] = text != "off"
              state_lines["ssh"] = [ entry.line ]
              scp = true if text == "on/ena"
            elsif text && /\A(?:ena|enable|enabled|e|dis|disable|disabled|d)(?:\s|\z)/.match?(text)
              scp = native_access_boolean(text)
            elsif text && /\Asshport(?:\s|\z)/.match?(text)
              ports["ssh"] = native_access_port(text.delete_prefix("sshport").strip)
            elsif !text || !/\A(?:scpadm|hkeygen|skeygen)(?:\s|\z)/.match?(text)
              states["ssh"] = nil
              state_lines["ssh"] = [ entry.line ]
            end
          when "#{ACCESS_ROOT}/https"
            if text && (match = /\Ahttps(?:\s+(.*))?\z/.match(text))
              states["https"] = native_access_boolean(match[1])
              state_lines["https"] = [ entry.line ]
            elsif text && /\Aport(?:\s|\z)/.match?(text)
              ports["https"] = native_access_port(text.delete_prefix("port").strip)
            elsif !text || !/\A(?:generate|cert|key)(?:\s|\z)/.match?(text)
              states["https"] = nil
              state_lines["https"] = [ entry.line ]
            end
          when "#{ACCESS_ROOT}/mgmt"
            table_lines << entry.line
            row = native_management_row(text, entry.line)
            row ? rows << row : invalid = true
          end
        end
        rows = rows.uniq { |row| [ row[:source], row[:protocols].sort, row[:maybe_http] ] }
        invalid ||= rows.size > 128 || rows.group_by { |row| row[:source] }.any? { |_, same_network| same_network.size > 1 }
        states.transform_values! { nil } if global_invalid
        scope_complete = complete && !global_invalid && !extra_scope
        services = states.compact
        services.select! { |_, state| state == true } if extra_scope
        defaults = %w[ssh https].select { |service| !states[service].nil? && state_lines[service].empty? }
        facts = { "services" => services, "management.alteon_services" => { states: states, scp_apply_save: scp, explicit_ports: ports,
          documented_defaults_used: defaults, scope_complete: scope_complete } }
        facts["ssh.enabled"] = states["ssh"] unless states["ssh"].nil? || extra_scope
        issues = []
        issues << { code: :service_state_unknown, fact: "ssh.enabled", lines: lines.uniq } if states["ssh"].nil? || extra_scope
        sources = facts.keys.to_h { |fact| [ fact, (lines + extra_scope_lines).uniq.sort ] }
        sources["ssh.enabled"] = (state_lines["ssh"] + global_lines + extra_scope_lines).uniq.sort
        sources["services"] = (state_lines.values.flatten + global_lines + extra_scope_lines).uniq.sort
        access_lines = (state_lines.values.flatten + table_lines + global_lines + extra_scope_lines).uniq.sort
        if scope_complete && !invalid
          record_native_management_access(facts, sources, issues, native_management_endpoints(states, rows), access_lines)
        else
          issues << { code: :management_source_scope_unresolved, fact: "management.acl", lines: access_lines }
        end
        record_native_snmp_access(facts, sources, issues, rows, mode: snmp_mode, lines: snmp_lines,
          table_lines: table_lines, scope_complete: scope_complete, table_valid: !invalid)
        [ facts, sources, [], issues ]
      end

      # 服务状态未知时，使用已确认和可能启用的端点分别计算来源上下界。
      def record_native_management_access(facts, sources, issues, endpoints, lines)
        facts["management.alteon_endpoints"] = endpoints
        known = endpoints.select { |endpoint| endpoint[:enabled] == true }
        possible = endpoints.reject { |endpoint| endpoint[:enabled] == false }
        lower = native_network_union(known.flat_map { |endpoint| endpoint[:known_sources] })
        upper = native_network_union(possible.flat_map { |endpoint| endpoint[:possible_sources] })
        bound = if known.any? { |endpoint| endpoint[:bound] == false }
          false
        elsif known.any? && possible.all? { |endpoint| endpoint[:bound] == true }
          true
        end
        restricted = if lower == [ "0.0.0.0/0" ]
          false
        elsif known.any? && upper != [ "0.0.0.0/0" ]
          true
        end
        values = { "management.acl.bound" => bound, "management.acl.restricted" => restricted,
          "management.acl.sources" => known.any? && lower == upper ? lower : nil }
        values.each do |fact, value|
          if value.nil?
            issues << { code: :management_source_scope_unresolved, fact: fact, lines: lines }
          else
            facts[fact] = value
          end
          sources[fact] = lines
        end
      end

      # SNMP 复用同一原生来源表，不把管理 TCP 服务的开关或来源集合借给 UDP 访问。
      def record_native_snmp_access(facts, sources, issues, rows, mode:, lines:, table_lines:, scope_complete:, table_valid:)
        facts["snmp.alteon_access"] = { mode: mode, scope_complete: scope_complete }
        sources["snmp.enabled"] = lines
        if scope_complete && mode
          facts["snmp.enabled"] = !%w[d disabled].include?(mode)
        else
          issues << { code: :snmp_access_state_unresolved, fact: "snmp.enabled", lines: lines }
        end
        unless scope_complete && table_valid
          issues << { code: :management_source_scope_unresolved, fact: "snmp.acl", lines: table_lines }
          return
        end
        selected = rows.select { |row| row[:protocols].include?("snmp") }
        allowed = selected.empty? ? [ "0.0.0.0/0" ] : native_network_union(selected.map { |row| row[:source] })
        facts.merge!("snmp.acl.bound" => selected.any?, "snmp.acl.restricted" => allowed != [ "0.0.0.0/0" ], "snmp.acl.sources" => allowed)
        %w[snmp.acl.bound snmp.acl.restricted snmp.acl.sources].each { |fact| sources[fact] = table_lines.uniq.sort }
      end

      # 绝对菜单和叶子使用原生作用域；用户/物理端口子菜单不借用为全局服务命令。
      def access_statements(entries)
        context = nil
        entries.each do |entry|
          text = entry.text
          if text.start_with?("/")
            path, value = text.split(/\s+/, 2)
            path = path.sub(/\A\/cfg\//, "/c/").delete_suffix("/")
            context = nil
            next unless path == ACCESS_ROOT || path.start_with?("#{ACCESS_ROOT}/")
            next if /\A#{Regexp.escape(ACCESS_ROOT)}\/(?:user|port)(?:\/|\z)/.match?(path)
            if ACCESS_MENUS.include?(path)
              context = path
              yield context, entry, nil if value
              next
            end
            context = ACCESS_MENUS.find { |menu| path.start_with?("#{menu}/") }
            text = [ path.delete_prefix("#{context}/"), value ].compact.join(" ")
          end
          yield context, entry, text if context
        end
      end

      def native_access_boolean(value)
        return true if %w[ena enable enabled e].include?(value)
        return false if %w[dis disable disabled d].include?(value)
        nil
      end

      def native_access_port(value)
        value.to_i if /\A\d{1,5}\z/.match?(value) && value.to_i.between?(1, 65_535)
      end

      def native_management_row(text, line)
        match = text && /\Aadd\s+(\S+)\s+(\S+)\s+(\S+)\z/.match(text)
        return unless match && /\A\d+(?:\.\d+){3}\z/.match?(match[1]) && /\A\d+(?:\.\d+){3}\z/.match?(match[2])
        network = IPAddr.new("#{match[1]}/#{match[2]}")
        return unless network.ipv4?
        protocols = match[3] == "all" ? ACCESS_PROTOCOLS - [ "http" ] : match[3].split("|", -1)
        return unless protocols.any? && (protocols - ACCESS_PROTOCOLS).empty?
        { source: "#{network}/#{network.prefix}", protocols: protocols.uniq, maybe_http: match[3] == "all", line: line }
      rescue IPAddr::Error, ArgumentError
        nil
      end

      def native_network_union(sources)
        Acl.cidrs_from_ranges(sources.map { |source| Acl.ipv4_range(source) })
      end

      def native_management_endpoints(states, rows)
        MANAGEMENT_PROTOCOLS.map do |protocol|
          selected = rows.select { |row| row[:protocols].include?(protocol) }
          maybe = protocol == "http" ? rows.select { |row| row[:maybe_http] } : []
          definite = native_network_union(selected.map { |row| row[:source] })
          upper = native_network_union((selected + maybe).map { |row| row[:source] })
          bound = selected.any? ? true : maybe.any? ? nil : false
          if bound == false
            definite = upper = [ "0.0.0.0/0" ]
          elsif bound.nil?
            upper = [ "0.0.0.0/0" ]
          end
          { transport: protocol, enabled: states.fetch(protocol), bound: bound, known_sources: definite, possible_sources: upper,
            lines: (selected + maybe).map { |row| row[:line] }.uniq.sort }
        end
      end
    end
  end
end
