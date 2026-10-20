# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native syslog slots" do
  def source
    "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/syslog\n log all ena\n proto udp\n hst1 192.0.2.20 6 6 all 514 inherit\n hst2 192.0.2.21 7 0 all 1514 tcp\n audit dis\n/c/sys/ntp\n on\n prisrv 192.0.2.10\n"
  end

  def audit(text = source, checks: nil, complete: true)
    checks ||= { "syslog.minimum_servers" => { "expected" => 2 }, "syslog.servers" => { "expected" => %w[192.0.2.20 192.0.2.21] } }
    Baseline::Audit.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: text, platform: "radware", complete: complete)
  end

  def objects
    [ { "identity" => { "name" => "hst1" }, "scope" => {}, "attributes" => { "address" => "192.0.2.20", "severity" => 6,
      "facility" => "6", "types" => [ "all" ], "port" => 514, "protocol" => "udp" } },
      { "identity" => { "name" => "hst2" }, "scope" => {}, "attributes" => { "address" => "192.0.2.21", "severity" => 7,
        "facility" => "0", "types" => [ "all" ], "port" => 1514, "protocol" => "tcp" } } ]
  end

  it "audits destinations and exact nonsecret slot attributes through all three public metrics" do
    result = audit
    expect(result.findings.map(&:status)).to eq([ :pass, :pass ])
    structured = audit(checks: { "syslog.destinations" => { "expected" => objects } })
    expect(structured.findings.first.status).to eq(:pass)
    expect(structured.configuration.fact("syslog.destinations")).to eq(objects)
    hosts = structured.configuration.resources.select { |item| item.kind == "syslog.destination" }
    expect(hosts.first.lines).to include(5, 6)
    expect(hosts.last.lines).not_to include(5)
    expect(structured.configuration.resources.select { |item| item.kind == "syslog.destination" }.map(&:lines).flatten).to include(6, 7)
  end

  it "preserves configured slots while disabled feature logging produces no active destinations" do
    result = audit(source.sub("log all ena", "log all dis"))
    expect(result.configuration.fact("syslog.servers")).to eq([])
    expect(result.configuration.resources.count { |item| item.kind == "syslog.destination" }).to eq(2)
    expect(result.findings.map(&:status)).to eq([ :fail, :fail ])
    unknown = audit(source.sub(" log all ena\n", ""))
    expect(unknown.findings.map(&:status)).to eq([ :unknown, :unknown ])
  end

  it "does not infer the audit-event switch when proving every feature disabled" do
    off = source.sub("log all ena", "log all dis")
    expect(audit(off.sub(" audit dis\n", "")).findings.map(&:status)).to eq([ :unknown, :unknown ])
    expect(audit(off.sub("audit dis", "audit ena")).findings.map(&:status)).to eq([ :unknown, :unknown ])
    expect(audit(off).findings.map(&:status)).to eq([ :fail, :fail ])
  end

  it "keeps other enabled features active when one feature is disabled" do
    expect(audit(source.sub("log all ena", "log all ena\n log ntp dis")).findings.map(&:status)).to eq([ :pass, :pass ])
    text = source.sub("log all ena", "log all dis\n log ntp ena")
    expect(audit(text).findings.map(&:status)).to eq([ :pass, :pass ])
    text = text.sub("hst1 192.0.2.20 6 6 all", "hst1 192.0.2.20 6 6 ssh")
    result = audit(text)
    expect(result.configuration.fact("syslog.servers")).to eq([ "192.0.2.21" ])
  end

  it "deduplicates addresses but retains physical slots and ignores cleared slots" do
    expect(audit(source.sub("192.0.2.21", "192.0.2.20")).findings.first.status).to eq(:fail)
    result = audit(source + "/c/sys/syslog\n hst1 0.0.0.0 7 0 all 0\n")
    expect(result.configuration.fact("syslog.servers")).to eq([ "192.0.2.21" ])
    expect(result.configuration.fact("syslog.destinations").map { |item| item["identity"]["name"] }).to eq([ "hst2" ])
  end

  it "invalidates malformed final slots and restores later valid replacements" do
    [ "hst1 INVALID 6 6 all 514", "hst1 192.0.2.20 8 6 all 514", "hst1 192.0.2.20 6 6 all 0",
      "hst6 192.0.2.22 6 6 all 514", "hst1 192.0.2.20 6 6 UNKNOWN 514", "hst1 192.0.2.20 6 6 console 514", "unexpected control" ].each do |command|
      result = audit(source + "/c/sys/syslog\n #{command}\n")
      expect(result.findings.map(&:status)).to eq([ :unknown, :unknown ])
    end
    repaired = source + "/c/sys/syslog\n hst1 INVALID\n hst1 192.0.2.20 6 6 all 514 inherit\n"
    expect(audit(repaired).findings.map(&:status)).to eq([ :pass, :pass ])
  end

  it "does not borrow newer per-host protocol syntax for an older export" do
    expect(audit(source.sub("33.0.20.0", "33.0.12.10")).findings.map(&:status)).to eq([ :unknown, :unknown ])
    text = source.sub("33.0.20.0", "31.0.9.0").sub(" proto udp\n", "").sub("514 inherit", "514").sub("1514 tcp", "1514")
    expect(audit(text).findings.map(&:status)).to eq([ :pass, :pass ])
    expect(audit(text + "/c/sys/syslog\n proto udp\n").findings.map(&:status)).to eq([ :unknown, :unknown ])
    expect(audit(source.sub("33.0.20.0", "33.5.1.0")).findings.map(&:status)).to eq([ :unknown, :unknown ])
    requested = objects.first.merge("attributes" => { "protocol" => "udp" })
    expect(audit(text, checks: { "syslog.destinations" => { "expected" => [ requested ] } }).findings.first.status).to eq(:unknown)
  end

  it "uses the final global protocol for inheritance without guessing missing defaults" do
    result = audit(source + "/c/sys/syslog\n proto tcp\n")
    expect(result.configuration.fact("syslog.destinations").first["attributes"]["protocol"]).to eq("tcp")
    unknown = audit(source.sub(" proto udp\n", ""), checks: { "syslog.destinations" => { "expected" => objects } })
    expect(unknown.findings.first.status).to eq(:unknown)
  end

  it "supports absolute leaves, repeated menus, IPv6 and scoped command boundaries" do
    absolute = source.sub("/c/sys/syslog\n", "/cfg/sys/syslog/\n").sub(" hst1 ", "/cfg/sys/syslog/hst1 ")
    expect(audit(absolute).findings.map(&:status)).to eq([ :pass, :pass ])
    text = source.sub("192.0.2.20", "2001:db8::20") + "/cfg/sys/syslog/audit ena\n/c/sys/tacacs\n hst1 192.0.2.99\n"
    result = audit(text, checks: { "syslog.servers" => { "expected" => [ "2001:db8::20", "192.0.2.21" ] } })
    expect(result.findings.first.status).to eq(:pass)
    expect(result.configuration.fact("ntp.servers")).to eq([ "192.0.2.10" ])
  end

  it "never accepts partial input or command-looking quoted text as positive evidence" do
    expect(audit(complete: false).findings.map(&:status)).to eq([ :unknown, :unknown ])
    text = source + "/c/sys\n note \"multiline\n/c/sys/syslog\n log all dis\n hst1 INVALID\n\"\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass, :pass ])
  end
end
