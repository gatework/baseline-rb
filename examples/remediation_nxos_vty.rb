# frozen_string_literal: true

require "baseline"

# 合成示例，仅生成待人工审核的原生关闭 Telnet 命令。
configuration = "hostname LAB\nfeature ssh\nfeature telnet\naaa authentication login default local\nline vty\n!\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "ssh.enabled" => { "expected" => true }, "ssh.vty_ssh_only" => { "expected" => true }
})
plan = Baseline::Remediation.new(policy: policy).call(configuration: configuration, platform: :cisco_nxos, complete: true)
raise "Expected native SSH-only correction" unless plan.status == :ready && plan.configuration_commands == [ "configure terminal", "no feature telnet", "end" ]
puts plan.to_text
