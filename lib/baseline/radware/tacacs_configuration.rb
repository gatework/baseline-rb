# frozen_string_literal: true

module Baseline
  module Radware
    # 主备材料和终端 AAA 角色独立判断，不把服务器定义或恢复开关当作认证链证明。
    module TacacsConfiguration
      private

      def parse_tacacs_configuration(entries, version:)
        slots, keys, controls, settings, invalid = {}, {}, {}, {}, []
        native_statements(entries, menu: "/c/sys/tacacs") do |entry, text|
          if text && (match = /\A(prisrv|secsrv)(?:\s+(.*))?\z/.match(text))
            address = match[2].to_s
            valid = ResourceSchema.address?(address) && (/\A\d+(?:\.\d+){3}\z/.match?(address) ||
              address.include?(":") && address != "::" && native_tacacs_ipv6?(version))
            slots[match[1] == "prisrv" ? "primary" : "secondary"] = { address: valid ? ServerAddress.normalize(address) : nil, line: entry.line }
          elsif text && (match = /\A(e?secret2?)(?:\s+(.*))?\z/.match(text))
            priority = match[1].end_with?("2") ? "secondary" : "primary"
            keys[priority] = native_tacacs_material(match[1], match[2]).merge(line: entry.line)
          elsif text && /\A(?:on|off)(?:\s|\z)/.match?(text)
            controls["enabled"] = { value: { "on" => true, "off" => false }[text], line: entry.line }
          elsif text && (match = /\A(local|secbd|cmap|cauth|clog)(?:\s+(.*))?\z/.match(text))
            value = native_tacacs_boolean(match[2])
            controls[match[1]] = { value: value, line: entry.line }
          elsif text && (match = /\A(port|timeout|retries)(?:\s+(.*))?\z/.match(text))
            ranges = { "port" => 1..65_000, "timeout" => 1..15, "retries" => 1..3 }
            value = match[2].to_s
            valid = /\A\d{1,5}\z/.match?(value) && ranges.fetch(match[1]).cover?(value.to_i)
            settings[match[1]] = { value: valid ? value.to_i : nil, line: entry.line }
          else
            invalid << entry.line
          end
        end
        invalid += slots.values.filter_map { |slot| slot[:line] unless slot[:address] }
        invalid += settings.values.filter_map { |setting| setting[:line] if setting[:value].nil? }
        radius, radius_lines = native_radius_state(entries)
        enabled = controls.dig("enabled", :value)
        resources, materials = [], []
        slots.each do |priority, slot|
          next unless slot[:address] && slot[:address] != "0.0.0.0"
          material = keys.fetch(priority, { present: nil, format: "unknown" })
          attributes = { "address" => slot[:address] }
          %w[port timeout].each do |field|
            value = settings.dig(field, :value)
            attributes[field] = value unless value.nil?
          end
          attributes["key_present"] = material[:present] unless material[:present].nil?
          lines = [ slot[:line], material[:line], *settings.values.map { |setting| setting[:line] } ].compact
          resources << ConfigurationResource.new(kind: "tacacs.endpoint", identity: { "name" => priority, "role" => "all", "priority" => priority },
            scope: {}, attributes: attributes, lines: lines).to_h
          materials << { priority: priority, present: material[:present], format: material[:format], lines: [ material[:line] ].compact }
        end
        addresses = resources.map { |object| object[:attributes]["address"] }.uniq
        login = if enabled == false || enabled == true && addresses.empty?
          false
        elsif enabled == true && native_tacacs_legacy_priority?(version) && !controls.key?("local") && radius == false && invalid.empty?
          true
        end
        authorization = native_tacacs_role(enabled, controls.dig("cauth", :value), login)
        accounting = if controls.dig("cauth", :value) == false
          false
        else
          native_tacacs_role(enabled, controls.dig("clog", :value), authorization)
        end
        states = materials.map { |material| material[:present] }
        present = states.empty? || states.include?(false) ? false : states.include?(nil) ? nil : true
        facts = { "tacacs.servers" => enabled == false ? [] : addresses,
          "tacacs.endpoints" => resources.map { |object| { "identity" => object[:identity], "scope" => object[:scope], "attributes" => object[:attributes] } },
          "tacacs.alteon_keys" => materials,
          "tacacs.alteon" => { enabled: enabled, local_control: controls.dig("local", :value),
            priority_semantics_complete: native_tacacs_legacy_priority?(version) && !controls.key?("local"), radius_enabled: radius, console_recovery: controls.dig("secbd", :value),
            privilege_mapping: controls.dig("cmap", :value), command_authorization: controls.dig("cauth", :value),
            command_logging: controls.dig("clog", :value), command_scope: "terminal_commands" } }
        values = { "tacacs.keys_present" => present, "tacacs.login" => login, "tacacs.authorization" => authorization, "tacacs.accounting" => accounting }
        values.each { |fact, value| facts[fact] = value unless value.nil? }
        lines = (slots.values + keys.values + controls.values + settings.values).map { |item| item[:line] } + radius_lines
        sources = facts.keys.to_h { |fact| [ fact, lines.uniq.sort ] }
        issues = []
        issues << { code: :unsupported_syntax, fact: "tacacs", lines: invalid.uniq } if invalid.any?
        issues << { code: :tacacs_service_state_unresolved, fact: "tacacs.servers", lines: sources["tacacs.servers"] } if enabled.nil?
        values.each { |fact, value| issues << { code: :tacacs_role_evidence_unresolved, fact: fact, lines: lines.uniq.sort } if value.nil? }
        [ facts, sources, resources, issues ]
      end

      def native_tacacs_boolean(value)
        return true if %w[ena enable enabled e].include?(value)
        return false if %w[dis disable disabled d].include?(value)
        nil
      end

      def native_tacacs_role(enabled, role, prerequisite)
        return false if enabled == false || role == false
        true if enabled == true && role == true && prerequisite == true
      end

      def native_tacacs_ipv6?(version)
        major, minor, patch = version.split(".").map(&:to_i)
        major == 33 || major == 32 && (minor > 4 || minor == 4 && patch >= 2)
      end

      def native_tacacs_legacy_priority?(version)
        (version.split(".").map(&:to_i) <=> [ 31, 0, 8, 0 ]) < 0
      end

      # 只报告非空材料的配置存在性，不解密、不保留散列，也不推断密码强度或算法安全性。
      def native_tacacs_material(command, value)
        maximum = command.start_with?("e") ? 8192 : 32
        if !command.start_with?("e") && value == "none"
          { present: false, format: "cleared" }
        elsif value && value.bytesize <= maximum && !%w[none null redacted "" ''].include?(value.downcase) && /\A\S{1,8192}\z/.match?(value) && !/\A(?:[xX*]+|[<\[].*[>\]])\z/.match?(value)
          { present: true, format: command.start_with?("e") ? "opaque_encrypted" : "plain" }
        else
          { present: nil, format: "unknown" }
        end
      end

      # 只使用显式的竞争服务状态；未建模的 RADIUS 控制不能被当成默认停用。
      def native_radius_state(entries)
        state, lines, invalid = nil, [], false
        native_statements(entries, menu: "/c/sys/radius") do |entry, text|
          if text && /\A(?:on|off)(?:\s|\z)/.match?(text)
            state = { "on" => true, "off" => false }[text]
            lines << entry.line
          elsif !text || !/\A(?:prisrv|secsrv|e?secret2?|port|timeout|retries|fwdpass|secbd)(?:\s|\z)/.match?(text)
            invalid = true
            lines << entry.line
          end
        end
        [ invalid ? nil : state, lines ]
      end
    end
  end
end
