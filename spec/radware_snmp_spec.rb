# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native SNMP access and IPv4 sources" do
  def header = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n"
  def source = header + "/c/sys/access\n snmp read-only\n/c/sys/access/mgmt\n add 192.0.2.0 255.255.255.0 snmp\n"
  def checks
    { "snmp.enabled" => { "expected" => true }, "snmp.acl_bound" => { "expected" => true },
      "snmp.acl_restricted" => { "expected" => true }, "snmp.sources" => { "expected" => [ "192.0.2.0/24" ] } }
  end
  def audit(text = source, complete: true, policy_checks: checks)
    Baseline::Audit.new(policy: Baseline::Policy.new("version" => 1, "checks" => policy_checks)).call(configuration: text, platform: "radware", complete: complete)
  end

  it "uses the independent disabled/read-only/read-write switch instead of inferring state from communities" do
    { "d" => false, "disabled" => false, "r" => true, "read-only" => true, "w" => true, "read-write" => true }.each do |mode, enabled|
      report = audit(header + "/cfg/sys/access/snmp #{mode}\n")
      expect(report.configuration.fact("snmp.enabled")).to eq(enabled)
      expect(report.configuration.fact("snmp.alteon_access")).to eq({ mode: mode, scope_complete: true })
    end
    expect(audit(header + "/c/sys/ssnmp\n rcomm \"SYNTHETIC_ONLY\"\n").findings.first.status).to eq(:unknown)
    expect(audit(header).findings.first.status).to eq(:unknown)
  end

  it "invalidates a malformed final mode and restores only after a valid explicit replacement" do
    bad = source + "/c/sys/access/snmp read-only extra\n"
    expect(audit(bad).findings.first.status).to eq(:unknown)
    expect(audit(bad + "/c/sys/access/snmp r\n").findings.first.status).to eq(:pass)
    expect(audit(source + "/c/sys/access/snmp ena\n").findings.first.status).to eq(:unknown)
  end

  it "keeps switch provenance separate from unrelated protocol and community declarations" do
    report = audit(source + "/c/sys/access/sshd/off\n/c/sys/ssnmp\n rcomm \"SYNTHETIC_ONLY\"\n")
    expect(report.findings.first.lines).to eq([ 4 ])
    expect(report.findings.drop(1).map(&:lines)).to eq([ [ 6 ] ] * 3)
    expect(JSON.generate(report.to_h)).not_to include("SYNTHETIC_ONLY")
  end

  it "audits SNMP rows independently of SSH and other management protocols" do
    expect(audit.findings.map(&:status)).to eq([ :pass ] * 4)
    text = source + " add 198.51.100.0 255.255.255.0 ssh|http\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass ] * 4)
    expect(audit(source.sub("255.255.255.0 snmp", "255.255.255.0 ssh")).findings.map(&:status)).to eq([ :pass, :fail, :fail, :fail ])
    expect(audit(source.sub("255.255.255.0 snmp", "255.255.255.0 all")).findings.map(&:status)).to eq([ :pass ] * 4)
  end

  it "does not interpret an empty table or a union covering all addresses as a restriction" do
    expect(audit(header + "/c/sys/access/snmp r\n").findings.map(&:status)).to eq([ :pass, :fail, :fail, :fail ])
    text = header + "/c/sys/access/snmp r\n/c/sys/access/mgmt\n add 0.0.0.0 128.0.0.0 snmp\n add 128.0.0.0 128.0.0.0 snmp\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass, :pass, :fail, :fail ])
    expect(audit(text).configuration.fact("snmp.acl.sources")).to eq([ "0.0.0.0/0" ])
  end

  it "keeps ambiguous, invalid, unsupported and over-capacity tables unknown" do
    [ "add 192.0.2.0 255.0.255.0 snmp", "rem 192.0.2.0 255.255.255.0 snmp", "add 2001:db8:: 64 snmp",
      "add 192.0.2.0 255.255.255.0 future", "add 192.0.2.0 255.255.255.0 ssh" ].each do |statement|
      expect(audit(source + " #{statement}\n").findings.map(&:status)).to eq([ :pass, :unknown, :unknown, :unknown ])
    end
    oversized = header + "/c/sys/access/snmp r\n/c/sys/access/mgmt\n" + (0..128).map { |n| " add 192.0.2.#{n} 255.255.255.255 snmp\n" }.join
    expect(audit(oversized).findings.drop(1).map(&:status)).to eq([ :unknown ] * 3)
    expect(audit(source + " add 192.0.2.0 255.255.255.0 snmp\n").findings.map(&:status)).to eq([ :pass ] * 4)
  end

  it "does not certify additional vADC scopes or unknown global access controls" do
    [ "/cfg/vadc 2\n", "/c/sys/access\n future ena\n" ].each do |suffix|
      expect(audit(source + suffix).findings.map(&:status)).to eq([ :unknown ] * 4)
    end
  end

  it "ignores lookalike controls in other menus and quoted values" do
    text = source + "/c/sys/ssnmp\n name \"/c/sys/access/snmp disabled\"\n/c/slb/virt 1\n snmp disabled\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass ] * 4)
  end

  it "withholds partial-input passes and leaves unmodeled versions and permissions unsupported" do
    expect(audit(complete: false).findings.map(&:status)).to eq([ :unknown ] * 4)
    unsupported = { "snmp.versions" => { "expected" => [ "v3" ] }, "snmp.write_enabled" => { "expected" => false }, "snmp.auth_priv" => { "expected" => true } }
    expect(audit(policy_checks: unsupported).findings.map(&:reason)).to eq([ :unsupported_capability ] * 3)
    plan = Baseline::Remediation.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: source, platform: "radware", complete: false)
    expect(plan.operations).to eq([])
    expect(plan.steps).to eq([])
  end
end
