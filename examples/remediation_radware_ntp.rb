# frozen_string_literal: true

require "baseline"

# 合成批准的主备角色，不根据真实备份自动生成组织批准值。
text = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n" \
  "/c/sys/ntp\n on\n prisrv 192.0.2.10\n secsrv 192.0.2.11\n intrval 60\n"
policy = Baseline::Policy.new("version" => 1, "checks" => {
  "ntp.associations" => { "expected" => [
    { "identity" => { "name" => "primary" }, "scope" => {}, "attributes" => { "address" => "192.0.2.20" } },
    { "identity" => { "name" => "secondary" }, "scope" => {}, "attributes" => { "address" => "192.0.2.21" } }
  ], "managed_scopes" => [ {} ] },
  "ntp.minimum_servers" => { "expected" => 2 }, "ntp.servers" => { "expected" => %w[192.0.2.20 192.0.2.21] }
})
result = Baseline::Remediation.new(policy: policy).call(configuration: text, platform: "radware", complete: true)
raise "Expected two approved slot updates" unless result.status == :ready && result.operations.size == 2
raise "Persistence must remain manual" if result.configuration_commands.any? { |command| %w[apply save].include?(command) }
puts result.to_text
