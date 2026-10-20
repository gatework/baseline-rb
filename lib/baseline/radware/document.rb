# frozen_string_literal: true

require_relative "../multiline_document"

module Baseline
  module Radware
    # 导出注释不作为命令；引号正文中的路径不会改变配置上下文。
    class Document < MultilineDocument
      attr_reader :versions

      protected

      def classify(line)
        if @pem_end_marker
          @pem_end_marker = nil if line.text == @pem_end_marker
          return :ignored
        end
        pending = @pem_import_pending
        if pending && line.text.empty?
          return :ignored
        end
        start = !@quote && /\A-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----\z/.match(line.text)
        if start
          issues << { code: :unexpected_pem_value, line: line.number } unless pending
          @pem_import_pending = false
          @pem_end_marker = "-----END #{start[1]}-----"
          return :ignored
        end
        if pending
          @pem_import_pending = false
          issues << { code: :invalid_pem_value, line: line.number }
          return :ignored
        end
        if !@quote && /\A-----END [A-Z0-9][A-Z0-9 ]*-----\z/.match?(line.text)
          issues << { code: :unexpected_pem_value, line: line.number }
          return :ignored
        end
        if !@quote && line.text.start_with?("/*")
          (@versions ||= []) << line.text[/\A\/\* Version (\d+\.\d+\.\d+\.\d+)(?:,|\s|\z)/, 1] if line.text.start_with?("/* Version ")
          return :ignored
        end
        kind = super
        if kind == :entry && !@quote && /\A\/(?:c|cfg)\/slb\/ssl\/certs\/import\s+\S+\s+(?:"[^"]*"|\S+)\s+text\z/.match?(line.text)
          @pem_import_pending = true
        end
        kind
      end

      # 截断的文本材料不能让后续缺失命令或默认值变成完整证据。
      def finish
        super
        issues << { code: :incomplete_pem_value } if @pem_end_marker || @pem_import_pending
      end
    end
  end
end
