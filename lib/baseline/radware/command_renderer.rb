# frozen_string_literal: true

require_relative "../command_renderer"

module Baseline
  module Radware
    # 只输出有完整槽位证明的绝对叶子；apply/save 独立为人工审核步骤。
    class CommandRenderer < Baseline::CommandRenderer
      def supports?(id) = %w[ntp.minimum_servers ntp.servers ntp.associations].include?(id)

      def render(operation, verified_ntp_operation_ids: [], **)
        unless operation.kind == "ntp.association" && verified_ntp_operation_ids.is_a?(Array) && verified_ntp_operation_ids.include?(operation.id)
          raise UnsupportedOperation, "native_ntp_preconditions_unverified"
        end
        slot = { "primary" => "prisrv", "secondary" => "secsrv" }[operation.identity["name"]]
        unless slot && operation.identity.keys == [ "name" ] && operation.scope == {} &&
            [ operation.before, operation.after ].compact.all? { |fields| fields.keys == [ "address" ] &&
              /\A\d+(?:\.\d+){3}\z/.match?(fields["address"]) && ResourceSchema.address?(fields["address"]) && fields["address"] != "0.0.0.0" }
          raise UnsupportedOperation, "unsupported_native_ntp_slot"
        end
        address = operation.after ? operation.after.fetch("address") : "0.0.0.0"
        [ CommandStep.new(view: [], command: "/cfg/sys/ntp/#{slot} #{address}", phase: operation.phase, operation_id: operation.id) ]
      end

      def configuration_commands(steps) = steps.map(&:command).freeze
    end
  end
end
