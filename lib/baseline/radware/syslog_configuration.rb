# frozen_string_literal: true

module Baseline
  module Radware
    # 目标槽位、日志功能开关和传输继承分别归约，不把对象定义当作实际投递证明。
    module SyslogConfiguration
      FEATURES = %w[all fastview ha iprep lacp vcluster appsvc audit bfd bgp cli console filter gslb ip ipv6 mgmt ntp ospf ospfv3 ratelim rmon security slb slb_atk ssh stp syn_atk system urlf vlan vrrp web].freeze
      GROUPS = %w[grpmng grpsys grpnw grpslb grpsec].freeze
      HOST_MODULES = (%w[all fastview ha appsvc audit bgp cli filter gslb ip ipv6 mgmt ntp ospf ospfv3 ratelim rmon security slb slb_atk ssh syn_atk system vlan vrrp web] + GROUPS).freeze
      private

      def parse_syslog_configuration(entries, version:)
        slots, invalid, control_lines, features = {}, [], [], {}
        default, protocol, protocol_line = nil, nil, nil
        protocol_invalid, features_invalid, audit_enabled = false, false, nil
        native_statements(entries, menu: "/c/sys/syslog") do |entry, text|
          if text && (match = /\Ahst([1-5])(?:\s+(.*))?\z/.match(text))
            slots["hst#{match[1]}"] = { attributes: syslog_host_attributes(match[2].to_s, version: version), line: entry.line }
          elsif text && /\Alog(?:\s|\z)/.match?(text)
            control_lines << entry.line
            match = /\Alog (\S+) (ena|enable|enabled|e|dis|disable|disabled|d)\z/.match(text)
            if match && FEATURES.include?(match[1])
              enabled = match[2].start_with?("e")
              if match[1] == "all"
                default = enabled
                features.clear
                features_invalid = false
              else
                features[match[1]] = enabled
              end
            else
              features_invalid = true
            end
          elsif text && /\Aproto(?:\s|\z)/.match?(text)
            control_lines << entry.line
            match = /\Aproto (udp|tcp|tls)\z/.match(text)
            protocol_invalid = match.nil? || !global_syslog_transport?(version)
            protocol_line = entry.line
            protocol = protocol_invalid ? nil : { "tls" => "secure-tcp" }.fetch(match[1], match[1])
          elsif text && /\Aaudit(?:\s|\z)/.match?(text)
            audit = /\Aaudit (ena|enable|enabled|e|dis|disable|disabled|d)\z/.match(text)
            audit_enabled = audit && audit[1].start_with?("e")
            control_lines << entry.line
          elsif !text || !/\A(?:console|extdlog|email|format)(?:\s|\z)/.match?(text)
            invalid << entry.line
          end
        end
        resources, active = [], []
        readiness_unknown = features_invalid
        slots.each do |name, slot|
          attributes = slot[:attributes]
          unless attributes
            invalid << slot[:line]
            next
          end
          next if attributes["address"] == "0.0.0.0"
          attributes = attributes.dup
          inherited = attributes.delete("protocol")
          effective = inherited == "inherit" || inherited.nil? ? protocol : inherited
          attributes["protocol"] = effective if effective
          provenance = [ slot[:line] ]
          provenance << protocol_line if effective && (inherited == "inherit" || inherited.nil?) && protocol_line
          object = ConfigurationResource.new(kind: "syslog.destination", identity: { "name" => name }, scope: {}, attributes: attributes, lines: provenance)
          resources << object.to_h
          selected = attributes.fetch("types").first
          ready = syslog_features_ready(selected, default: default, features: features)
          ready = nil if ready == false && audit_enabled != false && ([ "all", "audit" ] + GROUPS).include?(selected)
          readiness_unknown ||= ready.nil?
          active << attributes["address"] if ready
        end
        facts = { "syslog.servers" => active.uniq,
          "syslog.destinations" => resources.map { |object| { "identity" => object[:identity], "scope" => object[:scope], "attributes" => object[:attributes] } } }
        lines = (control_lines + slots.values.map { |slot| slot[:line] }).uniq.sort
        sources = %w[syslog.servers syslog.destinations].to_h { |fact| [ fact, lines ] }
        issues = []
        if invalid.any? || protocol_invalid
          %w[syslog.servers syslog.destinations].each { |fact| issues << { code: :unsupported_syntax, fact: fact, lines: (invalid + control_lines).uniq } }
        end
        issues << { code: :syslog_feature_state_unresolved, fact: "syslog.servers", lines: control_lines } if readiness_unknown
        [ facts, sources, resources, issues ]
      end

      # facility 保留原生 0..7 词元，不臆造到标准设施编号的映射；缺省属性保持缺失。
      def syslog_host_attributes(value, version:)
        match = /\A(\S+) ([0-7]) ([0-7]) (\S+)(?: (\d+)(?: (udp|tcp|tls|inherit))?)?\z/.match(value)
        return unless match && HOST_MODULES.include?(match[4]) && ResourceSchema.address?(match[1])
        address = ServerAddress.normalize(match[1])
        return unless /\A\d+(?:\.\d+){3}\z/.match?(address) || address.include?(":") && address != "::"
        return if match[5] && !(match[5].to_i.between?(1, 65_535) || address == "0.0.0.0" && match[5] == "0")
        major, minor, patch = version.split(".").map(&:to_i)
        return if match[6] && !(major == 33 && minor.zero? && patch >= 14)
        attributes = { "address" => address, "severity" => match[2].to_i, "facility" => match[3], "types" => [ match[4] ] }
        attributes["port"] = match[5].to_i if match[5] && match[5] != "0"
        attributes["protocol"] = { "tls" => "secure-tcp" }.fetch(match[6], match[6]) if match[6]
        attributes
      end

      def global_syslog_transport?(version)
        major, minor, patch = version.split(".").map(&:to_i)
        major == 33 || major == 32 && (minor == 4 && patch >= 11 || minor == 6 && patch >= 1 || minor > 6)
      end

      def syslog_features_ready(selected, default:, features:)
        if selected == "all"
          states = (FEATURES - [ "all" ]).map { |feature| features.fetch(feature, default) }
          return true if states.include?(true)
          return false if states.all? { |state| state == false }
          nil
        elsif GROUPS.include?(selected)
          features.empty? ? default : nil
        else
          features.fetch(selected, default)
        end
      end
    end
  end
end
