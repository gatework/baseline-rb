# frozen_string_literal: true

module Baseline
  # 只表示原生参数校验失败。关键字拼写和方法签名错误不能转为受阻结论。
  class InvalidCommandParameter < ArgumentError; end
end
