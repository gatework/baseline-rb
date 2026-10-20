# frozen_string_literal: true

require_relative "../multiline_document"

module Baseline
  module Radware
    # 导出注释不作为命令；引号正文中的路径不会改变配置上下文。
    class Document < MultilineDocument
      attr_reader :versions

      protected

      def classify(line)
        if !@quote && line.text.start_with?("/*")
          (@versions ||= []) << line.text[/\A\/\* Version (\d+\.\d+\.\d+\.\d+)(?:,|\s|\z)/, 1] if line.text.start_with?("/* Version ")
          return :ignored
        end
        super
      end
    end
  end
end
