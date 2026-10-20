# frozen_string_literal: true

require "baseline"

# 合成材料仅证明配置存在；新版认证优先级不推导默认值，不生成设备命令。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/tacacs\n" \
  " prisrv 192.0.2.30\n secsrv 192.0.2.31\n esecret SYNTHETIC-PRIMARY\n esecret2 SYNTHETIC-SECONDARY\n on\n cauth enabled\n clog enabled\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "tacacs.minimum_servers" => { "expected" => 2 }, "tacacs.servers" => { "expected" => %w[192.0.2.30 192.0.2.31] },
  "tacacs.keys" => { "expected" => true }, "tacacs.login" => { "expected" => true },
  "tacacs.authorization" => { "expected" => true }, "tacacs.accounting" => { "expected" => true }
})
service = Baseline::Audit.new(policy: policy)
report = service.call(configuration: text, platform: "radware", complete: true)
raise "Expected targets/materials and unresolved priorities" unless report.findings.map(&:status) == [ :pass, :pass, :pass, :unknown, :unknown, :unknown ]
raise "Unexpected secret export" if report.to_h.to_s.include?("SYNTHETIC-PRIMARY") || report.to_h.to_s.include?("SYNTHETIC-SECONDARY")
puts report.to_text
