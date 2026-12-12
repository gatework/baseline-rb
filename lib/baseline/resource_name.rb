# frozen_string_literal: true

module Baseline
  # 资源和绑定共享名称语法，二者均可独立加载。
  module ResourceName
    # 白名单词元不接受空白、分号及 CLI 视图控制字符。
    def self.token?(value)
      value.is_a?(String) && value.bytesize.between?(1, 253) && /\A[a-zA-Z0-9_][a-zA-Z0-9_.:\/-]*\z/.match?(value)
    end

    # 某些厂商的引号对象名允许空格，但不接受换行及命令分隔符。
    def self.name?(value)
      value.is_a?(String) && value.bytesize.between?(1, 253) && /\A[a-zA-Z0-9_][a-zA-Z0-9_.:\/ -]*\z/.match?(value) && !value.end_with?(" ")
    end
  end
end
