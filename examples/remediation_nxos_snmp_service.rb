# frozen_string_literal: true

require "baseline"

# 合成配置与批准，仅展示待审核的服务激活；用户材料不复制到生成命令中。
configuration = "hostname LAB\nsnmp-server disable snmp-aaa sync\n" \
  "snmp-server user observer network-operator auth sha SYNTHETIC-AUTH priv aes-128 SYNTHETIC-PRIV use-ipv4acl MGMT\n" \
  "ip access-list MGMT\n 10 permit ip 198.51.100.0/24 any\n!\nno snmp-server protocol enable\n"
checks = { "snmp.enabled" => { "expected" => true, "remediation" => { "existing_snmp_access_verified" => true } } }
{ "snmp.auth_priv" => true, "snmp.write_enabled" => false, "snmp.sources" => [ "198.51.100.0/24" ] }.each do |id, expected|
  checks[id] = { "expected" => expected, "applies_to" => { "facts" => { "snmp.enabled" => true } } }
end
plan = Baseline::Remediation.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: configuration, platform: :cisco_nxos, complete: true)
raise "Expected verified native SNMP activation" unless plan.status == :ready && plan.configuration_commands == [ "configure terminal", "snmp-server protocol enable", "end" ]
raise "Unexpected secret export" if plan.to_h.to_s.include?("SYNTHETIC-AUTH") || plan.to_h.to_s.include?("SYNTHETIC-PRIV")
puts plan.to_text
