# frozen_string_literal: true

require_relative "ntp_targets"
require_relative "hillstone/ntp_remediation"
require_relative "radware/ntp_remediation"

module Baseline
  # 普通目标规划和认证切换共用同一平台选择，避免通过混入改变其他厂商的祖先链。
  class NtpRemediation < NtpTargets
    def call(finding, audit, authentication_transition: nil)
      case audit.configuration.platform
      when "hillstone"
        Hillstone::NtpRemediation.new(policy: @policy).call(finding, audit, authentication_transition: authentication_transition)
      when "radware"
        raise Blocked, :ntp_authentication_dependency if authentication_transition
        Radware::NtpRemediation.new(policy: @policy).call(finding, audit)
      else
        super
      end
    end
  end
end
