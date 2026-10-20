# frozen_string_literal: true

require "baseline"

# 合成逐协议来源表；HTTP 运行状态未知，但其可能的来源范围仍被限制。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n" \
  "/c/sys/access\n tnet dis\n/c/sys/access/sshd\n on\n/c/sys/access/https\n https ena\n" \
  "/c/sys/access/mgmt\n add 192.0.2.0 255.255.255.0 ssh|https|http\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "ssh.enabled" => { "expected" => true }, "management.acl_bound" => { "expected" => true },
  "management.acl_restricted" => { "expected" => true }, "management.sources" => { "expected" => [ "192.0.2.0/24" ] },
  "services.disabled" => { "expected" => [ "telnet", "http" ] }
})
report = Baseline::Audit.new(policy: policy).call(configuration: text, platform: "radware", complete: true)
raise "Expected bounded sources and unresolved HTTP state" unless report.findings.map(&:status) == [ :pass, :pass, :pass, :pass, :unknown ]
puts report.to_text
