# frozen_string_literal: true

require_relative "../ntp_authentication"

module Baseline
  module Cisco
    # 只提取既有材料的非秘密属性；信任和关联按各自身份连接，不生成或复制密钥。
    module NtpAuthentication
      private

      def parse_ntp_authentication
        controls = matching_blocks(/\A(?:no )?ntp authenticate(?:\s|\z)/)
        entry = controls.last
        enabled = case entry&.text
        when "ntp authenticate" then true
        when "no ntp authenticate" then false
        end
        analyze(entry) { enabled } if entry && !enabled.nil?
        record_fact("ntp.authentication", enabled, controls.last(1))
        record_unknown_fact("ntp.authentication", [ entry ], code: :ntp_authentication_state_unresolved) if entry && enabled.nil?
        entries = matching_blocks(/\A(?:no )?ntp (?:authentication-key|trusted-key)(?:\s|\z)/)
        keys, trusts, unresolved = {}, [], []
        entries.each do |item|
          if (match = /\A(no )?ntp trusted-key (\d+)(?: - (\d+))?\z/.match(item.text)) &&
              valid_cisco_ntp_key?(match[2], trust: true) && (!match[3] || !nxos? && valid_cisco_ntp_key?(match[3], trust: true) && match[3].to_i >= match[2].to_i)
            trusts << { first: match[2].to_i, last: (match[3] || match[2]).to_i, trusted: match[1].nil?, line: item.line }
          elsif (match = /\Antp authentication-key (\d+)(?: (.*))?\z/.match(item.text)) && valid_cisco_ntp_key?(match[1])
            keys[match[1].to_i] = cisco_ntp_material(match[2].to_s).merge(entry: item)
          elsif (match = /\Ano ntp authentication-key (\d+)\z/.match(item.text)) && valid_cisco_ntp_key?(match[1])
            keys[match[1].to_i] = { present: false, complete: true, entry: item }
            trusts << { first: match[1].to_i, last: match[1].to_i, trusted: nil, line: item.line }
          else
            unresolved << item
          end
        end
        associations = @fact_builder.resources_for("ntp.association")
        references = associations.filter_map { |object| object[:attributes]["key_id"] }
        identities = keys.keys | references | trusts.select { |trust| trust[:first] == trust[:last] }.map { |trust| trust[:first] }
        slots = identities.map do |key_id|
          key = keys[key_id] || { present: @fact_builder.complete? && unresolved.empty? ? false : nil, complete: @fact_builder.complete? && unresolved.empty? }
          trust = trusts.reverse_each.find { |item| key_id.between?(item[:first], item[:last]) }
          if key[:present] == true
            record_credential("ntp-key:#{key_id}", "ntp", key[:format], key[:secret], key[:entry], purpose: "authentication")
          elsif key[:present].nil? && key[:entry]
            record_credential("ntp-key:#{key_id}", "ntp", "unknown", nil, key[:entry], purpose: "authentication")
          end
          { key_id: key_id, present: key[:present], complete: key[:complete], algorithm: key[:algorithm], format: key[:format],
            trusted: @fact_builder.complete? && unresolved.empty? ? (trust ? trust[:trusted] : false) : nil,
            lines: key[:entry] ? [ key[:entry].line ] : [], trust_lines: trust ? [ trust[:line] ] : [] }
        end
        record_fact("ntp.key_slots", slots, entries)
        if !@fact_builder.complete? || unresolved.any? || slots.any? { |slot| !slot[:complete] || slot[:trusted].nil? }
          record_unknown_fact("ntp.key_slots", unresolved, code: :ntp_key_inventory_unresolved)
        end
        bindings = Baseline::NtpAuthentication.bindings(associations, slots, enabled: enabled, complete: @fact_builder.complete?)
        record_fact("ntp.authentication_bindings", bindings)
        record_unknown_fact("ntp.authentication_bindings", unresolved, code: :ntp_authentication_unresolved) unless @fact_builder.complete? && unresolved.empty?
      end

      def valid_cisco_ntp_key?(value, trust: false)
        limit = nxos? || trust ? 65_535 : 4_294_967_295
        value.bytesize <= 10 && /\A\d+\z/.match?(value) && value.to_i.between?(1, limit)
      end

      # IOS/NX-OS 的编码类型位于秘密之后，不能套用其他厂商的前缀语法。
      def cisco_ntp_material(value)
        match = /\A(md5|aes128cmac) (\S+)(?: ([067]))?\z/.match(value)
        if match && (match[1] == "md5" || nxos?) && (!/\A[067]\z/.match?(match[2]) || match[3])
          return { present: true, complete: true, algorithm: match[1], secret: match[2], format: match[3] || "plain" }
        end
        { present: nil, complete: false }
      end
    end
  end
end
