# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native TACACS evidence" do
  def source
    "script start \"Alteon Application Switch configuration\" 4\n/* Version 31.0.7.0, SYNTHETIC\n" \
      "/c/sys/radius\n off\n/c/sys/tacacs\n prisrv 192.0.2.30\n secsrv 192.0.2.31\n" \
      " esecret SYNTHETIC-ENCODED-PRIMARY\n esecret2 SYNTHETIC-ENCODED-SECONDARY\n on\n secbd enabled\n cmap enabled\n cauth enabled\n clog enabled\n port 49\n timeout 4\n"
  end

  def audit(text = source, checks: nil, complete: true)
    checks ||= { "tacacs.minimum_servers" => { "expected" => 2 }, "tacacs.servers" => { "expected" => %w[192.0.2.30 192.0.2.31] },
      "tacacs.keys" => { "expected" => true }, "tacacs.login" => { "expected" => true },
      "tacacs.authorization" => { "expected" => true }, "tacacs.accounting" => { "expected" => true } }
    Baseline::Audit.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: text, platform: "radware", complete: complete)
  end

  it "evaluates independent native targets, materials and role controls" do
    result = audit
    expect(result.findings.map(&:status)).to eq([ :pass ] * 6)
    expect(result.configuration.resources.map(&:identity)).to eq([ { "name" => "primary", "role" => "all", "priority" => "primary" },
      { "name" => "secondary", "role" => "all", "priority" => "secondary" } ])
    expect(result.configuration.resources.map(&:attributes)).to eq([ { "address" => "192.0.2.30", "port" => 49, "timeout" => 4, "key_present" => true },
      { "address" => "192.0.2.31", "port" => 49, "timeout" => 4, "key_present" => true } ])
    expect(result.to_h.to_s).not_to include("SYNTHETIC-ENCODED-PRIMARY", "SYNTHETIC-ENCODED-SECONDARY")
  end

  it "keeps physical priorities and exact endpoint attributes in structured approvals" do
    objects = [ [ "primary", "192.0.2.30" ], [ "secondary", "192.0.2.31" ] ].map do |priority, address|
      { "identity" => { "name" => priority, "role" => "all", "priority" => priority }, "scope" => {},
        "attributes" => { "address" => address, "port" => 49, "key_present" => true } }
    end
    expect(audit(checks: { "tacacs.endpoints" => { "expected" => objects } }).findings.first.status).to eq(:pass)
    swapped = source.sub("prisrv 192.0.2.30", "prisrv 192.0.2.31").sub("secsrv 192.0.2.31", "secsrv 192.0.2.30")
    expect(audit(swapped, checks: { "tacacs.endpoints" => { "expected" => objects } }).findings.first.status).to eq(:fail)
  end

  it "does not count duplicate addresses or treat disabled definitions as active references" do
    expect(audit(source.sub("192.0.2.31", "192.0.2.30")).findings.first.status).to eq(:fail)
    result = audit(source.sub(" on\n", " off\n"))
    expect(result.configuration.fact("tacacs.servers")).to eq([])
    expect(result.configuration.resources.length).to eq(2)
    expect(result.findings.map(&:status)).to eq([ :fail, :fail, :pass, :fail, :fail, :fail ])
  end

  it "does not infer missing global state, priority or another provider's default" do
    modern = source.sub("31.0.7.0", "33.0.20.0")
    [ source.sub(" on\n", ""), modern, modern + "/c/sys/tacacs\n local disabled\n", source.sub("/c/sys/radius\n off\n", ""),
      source.sub("/c/sys/radius\n off", "/c/sys/radius\n on") ].each do |text|
      expect(audit(text).findings.find { |item| item.id == "tacacs.login" }.status).to eq(:unknown)
    end
    result = audit(modern + "/c/sys/tacacs\n local enabled\n")
    expect(result.findings.find { |item| item.id == "tacacs.login" }.status).to eq(:unknown)
    expect(result.findings.find { |item| item.id == "tacacs.authorization" }.status).to eq(:unknown)
  end

  it "separates disabled command authorization from enabled command logging" do
    result = audit(source.sub("cauth enabled", "cauth disabled"))
    expect(result.findings.find { |item| item.id == "tacacs.authorization" }.status).to eq(:fail)
    expect(result.findings.find { |item| item.id == "tacacs.accounting" }.status).to eq(:fail)
    result = audit(source.sub("clog enabled", "clog disabled"))
    expect(result.findings.find { |item| item.id == "tacacs.authorization" }.status).to eq(:pass)
    expect(result.findings.find { |item| item.id == "tacacs.accounting" }.status).to eq(:fail)
  end

  it "does not infer secondary material from the primary key or opaque masks" do
    [ source.sub(" esecret2 SYNTHETIC-ENCODED-SECONDARY\n", ""), source.sub("SYNTHETIC-ENCODED-SECONDARY", "********"), source.sub("SYNTHETIC-ENCODED-SECONDARY", "none"),
      source.sub("SYNTHETIC-ENCODED-SECONDARY", "\"\""),
      source.sub("esecret2 SYNTHETIC-ENCODED-SECONDARY", "secret2 #{'L' * 33}") ].each do |text|
      expect(audit(text).findings.find { |item| item.id == "tacacs.keys" }.status).to eq(:unknown)
    end
    clear = source + "/c/sys/tacacs\n secret2 none\n"
    expect(audit(clear).findings.find { |item| item.id == "tacacs.keys" }.status).to eq(:fail)
  end

  it "invalidates final malformed updates and restores valid later native controls" do
    [ "prisrv INVALID", "port 65001", "esecret2", "unknownmode value" ].each do |command|
      result = audit(source + "/c/sys/tacacs\n #{command}\n")
      expect(result.findings.find { |item| item.id == (command == "esecret2" ? "tacacs.keys" : "tacacs.minimum_servers") }.status).to eq(:unknown)
    end
    text = source + "/c/sys/tacacs\n prisrv INVALID\n prisrv 192.0.2.30\n cauth invalid\n cauth enabled\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass ] * 6)
    expect(audit(source + "/c/sys/tacacs\n cauth invalid\n").findings.find { |item| item.id == "tacacs.authorization" }.status).to eq(:unknown)
  end

  it "models IPv6 on the documented modern profile without borrowing it for old exports" do
    text = source.sub("31.0.7.0", "33.0.20.0").sub("192.0.2.30", "2001:db8::30")
    checks = { "tacacs.servers" => { "expected" => [ "2001:db8::30", "192.0.2.31" ] }, "tacacs.keys" => { "expected" => true } }
    expect(audit(text, checks: checks).findings.map(&:status)).to eq([ :pass, :pass ])
    expect(audit(text.sub("33.0.20.0", "31.0.7.0"), checks: checks).findings.map(&:status)).to eq([ :unknown, :unknown ])
  end

  it "keeps other menus and quoted data outside TACACS and does not pass partial input" do
    text = source + "/c/sys/ntp\n prisrv 192.0.2.99\n/c/sys\n note \"multiline\n/c/sys/tacacs\n off\n secret none\n\"\n"
    expect(audit(text).findings.map(&:status)).to eq([ :pass ] * 6)
    expect(audit(complete: false).findings.map(&:status)).to eq([ :unknown ] * 6)
  end

  it "exposes terminal scope limitations and no native TACACS generation capability" do
    capabilities = Baseline::Audit.capabilities(platform: "radware")
    expect(capabilities.fetch("tacacs.login")).to include(status: :partial, reason: :native_priority_semantics_unresolved)
    %w[tacacs.authorization tacacs.accounting].each do |id|
      expect(capabilities.fetch(id)).to include(status: :partial, reason: :terminal_command_scope)
    end
    expect(Baseline::Remediation.capabilities(platform: "radware").select { |id, _| id.start_with?("tacacs.") }.values.map { |value| value[:status] }).to all(eq(:unsupported))
    expect(audit.configuration.fact("tacacs.alteon")[:command_scope]).to eq("terminal_commands")
  end
end
