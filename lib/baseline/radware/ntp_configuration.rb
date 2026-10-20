# frozen_string_literal: true

module Baseline
  module Radware
    # 原生 NTP 的活动状态和配置槽位分别保留，避免与其他菜单同名字段混淆。
    module NtpConfiguration
      private

      def parse_ntp_configuration(entries)
        issues = []
        slots, state, invalid = {}, nil, []
        state_line = nil
        native_statements(entries, menu: "/c/sys/ntp") do |entry, text|
          unless text
            invalid << entry.line
            next
          end
          if /\A(?:on|off)(?:\s|\z)/.match?(text)
            state = { "on" => true, "off" => false }[text]
            state_line = entry.line
          elsif (match = /\A(prisrv|secsrv)(?:\s+(.*))?\z/.match(text))
            address = match[2].to_s
            valid = /\A\d+(?:\.\d+){3}\z/.match?(address) && ResourceSchema.address?(address)
            slots[match[1]] = { address: valid ? ServerAddress.normalize(address) : nil, line: entry.line }
          elsif !(/\Aintrval \d+\z/.match?(text) || /\Atzone [+-]\d{2}:\d{2}\z/.match?(text))
            invalid << entry.line
          end
        end
        invalid.concat(entries.filter_map { |entry| entry.line if /\A\/(?:c|cfg)\/vadc(?:\s|\/|\z)/.match?(entry.text) })
        facts, sources = {}, {}
        resources = slots.filter_map do |name, slot|
          next unless slot[:address] && slot[:address] != "0.0.0.0"
          ConfigurationResource.new(kind: "ntp.association", identity: { "name" => name == "prisrv" ? "primary" : "secondary" },
            scope: {}, attributes: { "address" => slot[:address] }, lines: [ slot[:line] ]).to_h
        end
        lines = [ state_line, *slots.values.map { |slot| slot[:line] } ].compact
        facts["ntp.enabled"] = state unless state.nil?
        facts["ntp.servers"] = state == false ? [] : resources.map { |resource| resource[:attributes]["address"] }.uniq
        facts["ntp.associations"] = resources.map { |resource| { "identity" => resource[:identity], "scope" => resource[:scope], "attributes" => resource[:attributes] } }
        %w[ntp.servers ntp.associations].each { |fact| sources[fact] = lines }
        invalid += slots.values.filter_map { |slot| slot[:line] unless slot[:address] }
        if invalid.any?
          %w[ntp.servers ntp.associations].each { |fact| issues << { code: :unsupported_syntax, fact: fact, lines: invalid.uniq } }
        end
        issues << { code: :ntp_service_state_unresolved, fact: "ntp.servers", lines: [ state_line ].compact } if state.nil?
        [ facts, sources, resources, issues ]
      end
    end
  end
end
