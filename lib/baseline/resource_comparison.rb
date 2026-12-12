# frozen_string_literal: true

require_relative "resource_schema"

module Baseline
  # 比较受管对象身份和明确批准属性；其他作用域及未指定属性不产生删除建议。
  module ResourceComparison
    # 返回评估状态和结构化差异，损坏外部事实不能冒充已知空集。
    def self.call(kind:, actual:, expected:, managed_scopes:)
      begin
        ResourceSchema.validate_expected!(kind, actual)
        ResourceSchema.validate_expected!(kind, expected)
      rescue ArgumentError
        return [ :unknown, :fact_type_mismatch ]
      end
      expected = ResourceSchema.normalize_objects(kind, expected)
      actual = ResourceSchema.normalize_objects(kind, actual)
      actual_by_key = actual.to_h { |object| [ [ object["scope"], object["identity"] ], object ] }
      expected_keys = expected.to_h { |object| [ [ object["scope"], object["identity"] ], true ] }
      managed = (managed_scopes || []).to_h { |scope| [ scope, true ] }
      missing, changed, unresolved, bindings = [], [], [], []
      expected.each do |object|
        observed = actual_by_key[[ object["scope"], object["identity"] ]]
        unless observed
          missing << object
          next
        end
        key = { identity: object.fetch("identity"), scope: object.fetch("scope") }
        desired = object.fetch("attributes", {})
        attributes = observed.fetch("scope").merge(observed.fetch("attributes", {})).merge(observed.fetch("identity"))
        unknown = desired.keys - attributes.keys
        unresolved << key.merge(fields: unknown) if unknown.any?
        if desired.any? { |field, value| attributes.key?(field) && attributes[field] != value }
          changed << key.merge(expected: desired, actual: attributes.slice(*desired.keys))
        end
        next unless object.key?("bindings")
        compare_bindings(kind, key, observed["bindings"], object.fetch("bindings"), differences: bindings, unresolved: unresolved)
      end
      unexpected = actual.select do |object|
        managed.key?(object["scope"]) && !expected_keys.key?([ object["scope"], object["identity"] ])
      end
      details = { missing: missing, unexpected: unexpected, changed: changed }
      details[:binding_differences] = bindings if bindings.any?
      passed = details.values.all?(&:empty?)
      details[:verification_scope] = expected.any? { |object| object.key?("bindings") } ? :objects_and_requested_bindings : :objects_only
      if passed && unresolved.any?
        reason = unresolved.any? { |entry| entry[:fields].any? { |field| field.start_with?("bindings") } } ? :resource_binding_unresolved : :resource_attribute_unresolved
        return [ :unknown, reason, { unresolved: unresolved, verification_scope: details[:verification_scope] } ]
      end
      details[:unresolved] = unresolved if unresolved.any?
      [ passed ? :pass : :fail, passed ? nil : :deviation, details ]
    end

    def self.compare_bindings(kind, key, actual, expected, differences:, unresolved:)
      if actual.nil?
        unresolved << key.merge(fields: [ "bindings" ])
        return
      end

      changes = ResourceBindings.compare(actual, expected)
      if changes.delete(:unresolved).any?
        field = kind == "tacacs.endpoint" ? "bindings.selected" : "bindings.flags"
        unresolved << key.merge(fields: [ field ])
      end
      differences << key.merge(changes) if changes.values.any?(&:any?)
    end
    private_class_method :compare_bindings
  end
end
