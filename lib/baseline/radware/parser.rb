# frozen_string_literal: true

require_relative "../parser"
require_relative "document"

module Baseline
  module Radware
    # Alteon 的主备槽位独立于 IOS 命令；只声明已确认的原生领域。
    class Parser < Baseline::Parser
      SUPPORTED_FACTS = %w[ntp.servers ntp.associations].freeze
      UNSUPPORTED_FACTS = (Baseline::Parser::SUPPORTED_FACTS - SUPPORTED_FACTS).to_h { |fact| [ fact, :alteon_capability_unmodeled ] }.freeze

      private

      def parse_output(text, complete:)
        text = CtxParser::Input.text(text, encoding: :utf8, max_bytes: 16 * 1024 * 1024)
        read_configuration(text, document_class: Document)
        entries = []
        stack = roots.reverse
        until stack.empty?
          entry = stack.pop
          entries << entry
          stack.concat(entry.children.reverse)
        end
        product = entries.any? { |entry| /\Ascript start "Alteon [^"]+" \d+(?:\s|\z)/.match?(entry.text) }
        versions = document.versions.to_a
        unless product && versions.any? && versions.all? { |version| version && /\A(?:31|32|33)\./.match?(version) } && versions.uniq.length == 1
          return CtxParser::Result.new(status: :unsupported, issues: [ { code: :unsupported_product_profile } ])
        end
        issues = document.issues.dup
        issues << { code: :input_not_confirmed_complete } unless complete
        issues << { code: :incomplete_final_line } if (!complete || issues.any?) && exclude_incomplete_final_line
        slots, state, invalid = {}, nil, []
        state_line, context = nil, nil
        entries.each do |entry|
          text = entry.text
          if text.start_with?("/")
            path, value = text.split(/\s+/, 2)
            path = path.sub(/\A\/cfg\//, "/c/")
            context = path
            if path == "/c/sys/ntp"
              invalid << entry.line if value
              next
            end
            next unless path.start_with?("/c/sys/ntp/")
            context = "/c/sys/ntp"
            text = [ path.delete_prefix("/c/sys/ntp/"), value ].compact.join(" ")
          else
            next unless context == "/c/sys/ntp"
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
        UNSUPPORTED_FACTS.each_key { |fact| issues << { code: :unsupported_capability, fact: fact } }
        status = complete && document.issues.empty? ? :complete : :partial
        CtxParser::Result.new(status: status, records: [ { "facts" => facts, "sources" => sources, "resources" => resources } ], issues: issues)
      rescue ArgumentError, EncodingError
        CtxParser::Result.new(status: :failed, issues: [ { code: :invalid_configuration } ])
      end
    end
  end
end
