# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native management services and sources" do
  def header = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n"
  def source = header + "/c/sys/access\n tnet dis\n/c/sys/access/sshd\n on\n/c/sys/access/https\n https ena\n/c/sys/access/mgmt\n add 192.0.2.0 255.255.255.0 ssh|https|http\n"

  def audit(text = source, checks:, complete: true)
    Baseline::Audit.new(policy: Baseline::Policy.new("version" => 1, "checks" => checks)).call(configuration: text, platform: "radware", complete: complete)
  end

  def access_checks
    { "management.acl_bound" => { "expected" => true }, "management.acl_restricted" => { "expected" => true },
      "management.sources" => { "expected" => [ "192.0.2.0/24" ] } }
  end

  it "audits explicit SSH state independently from SCP apply/save permission" do
    checks = { "ssh.enabled" => { "expected" => true } }
    expect(audit(header + "/c/sys/access/sshd\n on\n dis\n", checks: checks).findings.first.status).to eq(:pass)
    expect(audit(header + "/c/sys/access/sshd\n off\n ena\n", checks: checks).findings.first.status).to eq(:fail)
    expect(audit(header + "/cfg/sys/access/sshd/on/ena\n", checks: checks).findings.first.status).to eq(:pass)
  end

  it "attributes daemon state to its own control and labels documented defaults" do
    checks = { "ssh.enabled" => { "expected" => true } }
    expect(audit(checks: checks).findings.first.lines).to eq([ 6 ])
    implicit = audit(header + "/c/sys/access\n snmp read-write\n", checks: checks)
    expect(implicit.findings.first.lines).to eq([])
    expect(implicit.configuration.fact("management.alteon_services")[:documented_defaults_used]).to match_array(%w[ssh https])
  end

  it "uses only documented persistent defaults and retains unobservable runtime services" do
    result = audit(header, checks: { "ssh.enabled" => { "expected" => true }, "services.disabled" => { "expected" => [ "telnet", "http" ] } })
    expect(result.findings.map(&:status)).to eq([ :pass, :unknown ])
    expect(result.configuration.fact("services")).to include("ssh" => true, "https" => true)
    expect(audit(header + "/maint/debug/http\n", checks: { "services.disabled" => { "expected" => [ "http" ] } }).findings.first.status).to eq(:unknown)
  end

  it "evaluates explicit Telnet and HTTPS controls without inventing FTP/TFTP states" do
    checks = { "services.disabled" => { "expected" => [ "telnet", "https" ] } }
    text = header + "/c/sys/access\n tnet dis\n/c/sys/access/https\n https dis\n"
    expect(audit(text, checks: checks).findings.first.status).to eq(:pass)
    expect(audit(text + "/c/sys/access/tnet ena\n", checks: checks).findings.first.status).to eq(:fail)
    expect(audit(text, checks: { "services.disabled" => { "expected" => [ "ftp", "tftp" ] } }).findings.first.status).to eq(:unknown)
  end

  it "invalidates malformed final daemon controls and accepts a valid replacement" do
    checks = { "ssh.enabled" => { "expected" => true } }
    bad = source + "/c/sys/access/sshd\n on invalid\n"
    expect(audit(bad, checks: checks).findings.first.status).to eq(:unknown)
    expect(audit(bad + " on\n", checks: checks).findings.first.status).to eq(:pass)
  end

  it "audits per-protocol IPv4 restrictions over known and possibly enabled management services" do
    result = audit(checks: access_checks)
    expect(result.findings.map(&:status)).to eq([ :pass, :pass, :pass ])
    expect(result.configuration.fact("management.acl.sources")).to eq([ "192.0.2.0/24" ])
    expect(result.configuration.sources.fetch("management.acl.sources")).to include(10)
    spaced = source.sub("add 192.0.2.0 255.255.255.0", "add   192.0.2.0\t255.255.255.0")
    expect(audit(spaced, checks: access_checks).findings.map(&:status)).to eq([ :pass ] * 3)
  end

  it "does not let a table for another protocol restrict SSH or an empty table imply deny-all" do
    text = source.sub("ssh|https|http", "snmp")
    expect(audit(text, checks: access_checks).findings.map(&:status)).to eq([ :fail, :fail, :fail ])
    expect(audit(header, checks: access_checks).findings.map(&:status)).to eq([ :fail, :fail, :fail ])
    broad = source.sub("192.0.2.0 255.255.255.0", "0.0.0.0 0.0.0.0")
    expect(audit(broad, checks: access_checks).findings.map(&:status)).to eq([ :pass, :fail, :fail ])
  end

  it "does not certify unknown HTTP/Telnet runtime exposure from restrictions for SSH/HTTPS alone" do
    http = source.sub("ssh|https|http", "ssh|https")
    expect(audit(http, checks: access_checks).findings.map(&:status)).to eq([ :unknown, :unknown, :unknown ])
    telnet = source.sub(" tnet dis\n", "")
    expect(audit(telnet, checks: access_checks).findings.map(&:status)).to eq([ :unknown, :unknown, :unknown ])
  end

  it "unions protocol-specific rows and ignores a disabled transport's broader permission" do
    text = source + " add 198.51.100.0 255.255.255.0 telnet\n"
    expect(audit(text, checks: access_checks).findings.map(&:status)).to eq([ :pass, :pass, :pass ])
    text += "/c/sys/access\n tnet ena\n"
    expect(audit(text, checks: access_checks).findings.map(&:status)).to eq([ :pass, :pass, :fail ])
    expect(audit(text, checks: access_checks).configuration.fact("management.acl.sources")).to eq(%w[192.0.2.0/24 198.51.100.0/24])
  end

  it "retains unknown all-selector HTTP semantics rather than assuming its coverage" do
    expect(audit(source.sub("ssh|https|http", "all"), checks: access_checks).findings.map(&:status)).to eq([ :unknown, :unknown, :unknown ])
  end

  it "blocks unsupported withdrawals, bad masks/selectors and IPv6 source rules without dropping them" do
    [ "rem 1", "add 192.0.2.0 255.0.255.0 ssh", "add 192.0.2.0 255.255.255.0 ssh;save", "add 2001:db8:: 64 ssh" ].each do |command|
      expect(audit(source + " #{command}\n", checks: access_checks).findings.map(&:status)).to eq([ :unknown, :unknown, :unknown ])
    end
  end

  it "rejects ambiguous protocol changes for the same network and unknown table capacity" do
    changed = source + " add 192.0.2.0 255.255.255.0 snmp\n"
    expect(audit(changed, checks: access_checks).findings.map(&:status)).to eq([ :unknown ] * 3)
    duplicate = source + " add 192.0.2.0 255.255.255.0 http|https|ssh\n"
    expect(audit(duplicate, checks: access_checks).findings.map(&:status)).to eq([ :pass ] * 3)
    crowded = source + (0..128).map { |index| " add 198.51.100.#{index} 255.255.255.255 ssh\n" }.join
    expect(audit(crowded, checks: access_checks).findings.map(&:status)).to eq([ :unknown ] * 3)
  end

  it "does not certify nested vADC services from the global namespace" do
    text = source + "/c/vadc 1/sys/access\n tnet ena\n"
    checks = access_checks.merge("ssh.enabled" => { "expected" => true }, "services.disabled" => { "expected" => [ "telnet" ] })
    expect(audit(text, checks: checks).findings.map(&:status)).to eq([ :unknown ] * 5)
    unsafe = source + "/c/sys/access\n tnet ena\n/c/vadc 1/sys/access\n tnet dis\n"
    result = audit(unsafe, checks: checks)
    expect(result.findings.last.status).to eq(:fail)
  end

  it "does not import other menus or command-looking quoted values" do
    text = source + "/c/sys/tacacs\n off\n/c/sys\n note \"multiline\n/c/sys/access/sshd\n off\n/c/sys/access/mgmt\n add 0.0.0.0 0.0.0.0 ssh\n\"\n"
    expect(audit(text, checks: access_checks.merge("ssh.enabled" => { "expected" => true })).findings.map(&:status)).to eq([ :pass ] * 4)
  end

  it "keeps native PEM import bodies out of commands and version metadata" do
    [ "CERTIFICATE", "CERTIFICATE REQUEST", "RSA PRIVATE KEY" ].each do |label|
      body = "/c/slb/ssl/certs/import cert SYNTHETIC text\n-----BEGIN #{label}-----\n" \
        "/* Version 99.0.0.0, SYNTHETIC\n/c/sys/access/sshd/off\n/c/sys/access/mgmt/add 0.0.0.0 0.0.0.0 ssh\n-----END #{label}-----\n"
      result = audit(source + body, checks: access_checks.merge("ssh.enabled" => { "expected" => true }))
      expect(result.findings.map(&:status)).to eq([ :pass ] * 4)
    end
  end

  it "retains malformed or unexpected PEM framing as incomplete evidence" do
    checks = { "ssh.enabled" => { "expected" => true } }
    [ "/c/slb/ssl/certs/import cert SYNTHETIC text\n-----BEGIN CERTIFICATE-----\nDATA\n",
      "/c/slb/ssl/certs/import cert SYNTHETIC text\n",
      "-----BEGIN CERTIFICATE-----\n/c/sys/access/sshd/off\n-----END CERTIFICATE-----\n" ].each do |body|
      result = audit(source + body, checks: checks)
      expect(result.configuration.status).to eq(:partial)
      expect(result.findings.first.status).to eq(:unknown)
    end
  end

  it "keeps partial input from passing and exposes explicit scope limitations" do
    expect(audit(checks: access_checks, complete: false).findings.map(&:status)).to eq([ :unknown ] * 3)
    capabilities = Baseline::Audit.capabilities(platform: "radware")
    expect(capabilities.fetch("ssh.enabled")[:status]).to eq(:supported)
    expect(capabilities.fetch("services.disabled")).to include(status: :partial, reason: :runtime_service_states_unobservable)
    %w[management.acl_bound management.acl_restricted management.sources].each do |id|
      expect(capabilities.fetch(id)).to include(status: :partial, reason: :ipv4_management_protocol_scope)
    end
    expect(capabilities.fetch("ssh.versions")[:status]).to eq(:unsupported)
  end
end
