# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native NTP evidence" do
  def source
    "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/ntp\n on\n prisrv 192.0.2.10\n secsrv 192.0.2.11\n intrval 60\n tzone +00:00\n/c/sys/access/user\n admpw SYNTHETICSECRET\n"
  end

  def audit(text = source, complete: true, checks: nil)
    checks ||= { "ntp.servers" => { "expected" => %w[192.0.2.10 192.0.2.11] }, "ntp.minimum_servers" => { "expected" => 2 } }
    Baseline::Audit.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: text, platform: "radware", complete: complete)
  end

  it "audits native slots with provenance and preserves their separate identities" do
    result = audit
    expect(result.findings.map(&:status)).to eq([ :pass, :pass ])
    expect(result.configuration.sources.fetch("ntp.servers")).to include(4, 5, 6)
    objects = result.configuration.resources
    expect(objects.map(&:identity)).to eq([ { "name" => "primary" }, { "name" => "secondary" } ])
    expect(objects.map(&:attributes)).to eq([ { "address" => "192.0.2.10" }, { "address" => "192.0.2.11" } ])
    expect(result.to_h.to_s).not_to include("SYNTHETICSECRET")
  end

  it "evaluates structured primary and secondary object approvals through the public contract" do
    objects = [ [ "primary", "192.0.2.10" ], [ "secondary", "192.0.2.11" ] ].map do |name, address|
      { "identity" => { "name" => name }, "scope" => {}, "attributes" => { "address" => address } }
    end
    result = audit(checks: { "ntp.associations" => { "expected" => objects } })
    expect(result.findings.first.status).to eq(:pass)
    expect(result.configuration.fact("ntp.associations")).to eq(objects)
  end

  it "retains native menu context after an absolute leaf command and rejects menu arguments" do
    text = source + "/cfg/sys/ntp/on\n prisrv INVALID\n"
    expect(audit(text).findings.map(&:status)).to eq([ :unknown, :unknown ])
    expect(audit(source + "/c/sys/ntp invalid\n").findings.map(&:status)).to eq([ :unknown, :unknown ])
  end

  it "does not count duplicate slot addresses twice or treat configured disabled slots as active" do
    expect(audit(source.sub("192.0.2.11", "192.0.2.10")).findings.last.status).to eq(:fail)
    expect(audit(source.sub("192.0.2.11", "0.0.0.0")).findings.last.status).to eq(:fail)
    result = audit(source.sub(" on\n", " off\n"))
    expect(result.configuration.fact("ntp.servers")).to eq([])
    expect(result.configuration.resources.length).to eq(2)
    expect(result.findings.map(&:status)).to eq([ :fail, :fail ])
  end

  it "keeps malformed final slot updates and missing enable state unknown" do
    [ source.sub("/c/sys/access/user", "/c/sys/ntp\n prisrv INVALID\n/c/sys/access/user"),
      source.sub(" on\n", ""), source.sub(" on\n", " on invalid\n"), source.sub(" intrval 60", " unknownmode value") ].each do |text|
      expect(audit(text).findings.map(&:status)).to eq([ :unknown, :unknown ])
    end
    repaired = source + "/c/sys/ntp\n prisrv INVALID\n prisrv 192.0.2.10\n"
    expect(audit(repaired).findings.map(&:status)).to eq([ :pass, :pass ])
  end

  it "does not import another section's identically named fields" do
    result = audit(source + "/c/sys/tacacs\n prisrv 192.0.2.99\n secsrv 192.0.2.98\n on\n")
    expect(result.findings.map(&:status)).to eq([ :pass, :pass ])
    expect(result.configuration.fact("ntp.servers")).not_to include("192.0.2.99")
  end

  it "supports documented absolute paths and repeated sections" do
    text = source.sub("/c/sys/ntp\n on\n prisrv 192.0.2.10\n secsrv 192.0.2.11\n intrval 60\n tzone +00:00\n", "/cfg/sys/ntp/on\n/cfg/sys/ntp/prisrv 192.0.2.10\n/cfg/sys/ntp/secsrv 192.0.2.11\n")
    expect(audit(text).findings.map(&:status)).to eq([ :pass, :pass ])
  end

  it "rejects non-Alteon, missing-version and unverified-version profiles" do
    [ "hostname LAB\nntp server 192.0.2.10\n", source.sub("Alteon", "OtherProduct"),
      source.sub("33.0.20.0", "99.0.0.0"), source.sub("/* Version 33.0.20.0, SYNTHETIC\n", "") ].each do |text|
      expect(audit(text).configuration.status).to eq(:unsupported)
      expect(audit(text).findings.map(&:status)).to eq([ :unknown, :unknown ])
    end
  end

  it "retains every unsupported metric explicitly and advertises only modeled native metrics" do
    capabilities = Baseline::Audit.capabilities(platform: "radware")
    expect(capabilities.select { |_, value| value[:status] == :supported }.keys).to match_array(%w[ntp.minimum_servers ntp.servers ntp.associations syslog.minimum_servers syslog.servers syslog.destinations tacacs.minimum_servers tacacs.servers tacacs.keys tacacs.endpoints ssh.enabled snmp.enabled])
    expect(capabilities.values.count { |value| value[:status] == :unsupported }).to eq(11)
    result = audit(checks: { "ssh.versions" => { "expected" => [ "2" ] }, "snmp.auth_priv" => { "expected" => true } })
    expect(result.findings.map(&:reason)).to eq([ :unsupported_capability, :unsupported_capability ])
    expect(Baseline::Remediation.capabilities(platform: "radware").select { |_, value| value[:status] == :conditional }.keys).to match_array(%w[ntp.minimum_servers ntp.servers ntp.associations])
  end

  it "cannot pass from partial input or quoted command-looking data" do
    expect(audit(complete: false).findings.map(&:status)).to eq([ :unknown, :unknown ])
    text = source.sub(" on\n", " off\n") + "/c/sys\n note \"multiline\n/c/sys/ntp\n on\n prisrv 192.0.2.10\n\"\n"
    expect(audit(text).findings.map(&:status)).to eq([ :fail, :fail ])
  end

  it "discards an incomplete final leaf before projecting facts, resources and source lines" do
    prefix = source.lines.take(4).join
    checks = { "ntp.servers" => { "expected" => [ "192.0.2.10" ] } }
    cut = prefix + " prisrv 192.0.2.1"
    partial = audit(cut, complete: false, checks: checks)
    expect(partial.configuration.issues).to include(hash_including(code: :incomplete_final_line))
    expect(partial.configuration.resources).to be_empty
    expect(partial.findings.first).to have_attributes(status: :unknown, reason: :input_incomplete, actual: [])
    expect(partial.findings.first.lines).not_to include(5)
    expect(audit(cut + "\n", complete: false, checks: checks).status).to eq(:fail)
    expect(audit(cut + "0", checks: checks).status).to eq(:pass)
  end
end
