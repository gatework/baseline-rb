# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Syslog routing scope evidence" do
  {
    cisco_ios: "hostname LAB\nlogging host 192.0.2.1 vrf SITE_A\n",
    cisco_nxos: "hostname LAB\nlogging server 192.0.2.1 use-vrf SITE_A\n",
    h3c: "sysname LAB\ninfo-center loghost vpn-instance SITE_A 192.0.2.1\n",
    huawei: "sysname LAB\ninfo-center loghost vpn-instance SITE_A 192.0.2.1\n"
  }.each do |platform, source|
    it "does not infer empty inventory or spare capacity from a malformed #{platform} scope" do
      target = { "identity" => { "address" => "192.0.2.2" }, "scope" => { "vrf" => "default" } }
      [ [], [ target ] ].each do |expected|
        policy = Baseline::Policy.new("version" => 1, "checks" => { "syslog.destinations" => { "expected" => expected,
          "managed_scopes" => [ target["scope"] ], "remediation" => { "maximum_targets" => 1 } } })
        planner = Baseline::Remediation.new(policy: policy)
        valid = planner.call(platform: platform, configuration: source, complete: true)
        expect(valid.checks.first.reason).to eq(expected.empty? ? nil : :capacity_exceeded)
        result = planner.call(platform: platform, configuration: source.sub("SITE_A", "SITE@A"), complete: true)
        finding = result.audit.findings.first
        expect(finding.status).to eq(:unknown)
        expect(finding.diagnostics).to include(hash_including(code: :unsupported_resource_identity, lines: [ 2 ]))
        expect(result.audit.configuration.fact("syslog.servers")).to eq([ "192.0.2.1" ])
        expect(result.operations).to be_empty
      end
    end
  end
end
