# frozen_string_literal: true

require "baseline"

# 合成材料仅用于离线展示；生成命令只引用既有 key ID，不复制秘密。
text = "hostname LAB\nntp authentication-key 7 md5 SYNTHETICKEY\nntp trusted-key 7\nno ntp authenticate\nntp server 192.0.2.10 key 7\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "ntp.authentication" => { "expected" => true, "remediation" => { "ntp_peer_key_compatibility_verified" => true } }
})
%w[cisco_ios cisco_nxos].each do |platform|
  plan = Baseline::Remediation.new(policy: policy).call(configuration: text, platform: platform, complete: true)
  raise "Expected guarded native activation" unless plan.status == :ready && plan.configuration_commands == [ "configure terminal", "ntp authenticate", "end" ]
  raise "Unexpected secret export" if plan.to_h.to_s.include?("SYNTHETICKEY")
  puts plan.to_text
end
