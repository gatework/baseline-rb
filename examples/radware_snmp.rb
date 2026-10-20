# frozen_string_literal: true

require "baseline"

# 合成原生 SNMP 访问开关和逐协议来源表，不提供实际凭据或设备身份。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n" \
  "/c/sys/access\n snmp read-only\n/c/sys/access/mgmt\n add 192.0.2.0 255.255.255.0 snmp\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "snmp.enabled" => { "expected" => true }, "snmp.acl_bound" => { "expected" => true },
  "snmp.acl_restricted" => { "expected" => true }, "snmp.sources" => { "expected" => [ "192.0.2.0/24" ] },
  "snmp.versions" => { "expected" => [ "v3" ] }
})
report = Baseline::Audit.new(policy: policy).call(configuration: text, platform: "radware", complete: true)
raise "Expected explicit access/source evidence and unmodeled version" unless report.findings.map(&:status) == [ :pass, :pass, :pass, :pass, :unknown ]
puts report.to_text
