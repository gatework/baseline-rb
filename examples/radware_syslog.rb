# frozen_string_literal: true

require "baseline"

# 合成槽位和显式日志功能证据；配置对象与活动目标分别审计。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/syslog\n log all ena\n proto udp\n hst1 192.0.2.20 6 6 all 514 inherit\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "syslog.minimum_servers" => { "expected" => 1 }, "syslog.servers" => { "expected" => [ "192.0.2.20" ] },
  "syslog.destinations" => { "expected" => [ { "identity" => { "name" => "hst1" }, "scope" => {},
    "attributes" => { "address" => "192.0.2.20", "port" => 514, "protocol" => "udp", "severity" => 6, "facility" => "6", "types" => [ "all" ] } } ] }
})
service = Baseline::Audit.new(policy: policy)
report = service.call(configuration: text, platform: "radware", complete: true)
raise "Expected native logging evidence" unless report.findings.map(&:status) == [ :pass, :pass, :pass ]
unknown = service.call(configuration: text.sub(" log all ena\n", ""), platform: "radware", complete: true)
raise "Missing feature state certified delivery" unless unknown.findings.map(&:status) == [ :unknown, :unknown, :pass ]
puts report.to_text
