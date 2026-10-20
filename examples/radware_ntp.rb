# frozen_string_literal: true

require "baseline"

# 合成 Alteon 导出；其他领域保持明确未知，不生成设备命令。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/ntp\n on\n prisrv 192.0.2.10\n secsrv 192.0.2.11\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "ntp.minimum_servers" => { "expected" => 2 },
  "ntp.servers" => { "expected" => %w[192.0.2.10 192.0.2.11] },
  "ssh.versions" => { "expected" => [ "2" ] }
})
report = Baseline::Audit.new(policy: policy).call(configuration: text, platform: "radware", complete: true)
raise "Expected native slots and explicit unmodeled SSH versions" unless report.findings.map(&:status) == [ :pass, :pass, :unknown ]
puts report.to_text
