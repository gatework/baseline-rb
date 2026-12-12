# frozen_string_literal: true

require "ctx_parser/immutable"

module Baseline
  # 操作本身已冻结；快照持有独立的集合与嵌套审核依据。
  class OperationResult < Data.define(:operations, :details)
    def initialize(operations:, details:)
      super(operations: operations.dup.freeze, details: CtxParser::Immutable.copy(details))
    end
  end
end
