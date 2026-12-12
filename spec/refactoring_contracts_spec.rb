# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Policy and remediation contracts" do
  it "keeps declaration order, distinguishes disabled checks and preserves the policy fingerprint" do
    checks = { "ssh.enabled" => { "expected" => false }, "ntp.minimum_servers" => { "expected" => 2, "enabled" => false } }
    definition = { "version" => 1, "checks" => checks }
    policy = Baseline::Policy.new(definition)
    expect(policy.sha256).to eq(Digest::SHA256.hexdigest(JSON.generate(definition)))
    expect(policy.rules.map(&:id)).to eq(checks.keys)
    expect(policy.rule("ssh.enabled", enabled_only: true)).to equal(policy.rules.first)
    expect(policy.rule("ntp.minimum_servers", enabled_only: true)).to be_nil
    expect(policy.fetch_rule("ntp.minimum_servers")).to equal(policy.rules.last)
    expect(policy.rule("ntp.servers")).to be_nil
    expect { policy.fetch_rule("ntp.servers") }.to raise_error(KeyError)
  end

  it "keeps legacy target rule lists in minimum, address and object order" do
    { Baseline::NtpRemediation => %w[ntp.minimum_servers ntp.servers ntp.associations],
      Baseline::Radware::NtpRemediation => %w[ntp.minimum_servers ntp.servers ntp.associations],
      Baseline::SyslogRemediation => %w[syslog.minimum_servers syslog.servers syslog.destinations],
      Baseline::TacacsRemediation => %w[tacacs.minimum_servers tacacs.servers tacacs.endpoints] }.each do |handler, ids|
      expect(handler::IDS).to eq(ids)
      expect(handler::IDS).to be_frozen
      expect(handler::RULE_IDS.to_h).to eq(minimum: ids[0], servers: ids[1], objects: ids[2])
    end
  end

  it "preserves check order without carrying shared operations into the next call" do
    checks = { "services.disabled" => { "expected" => [ "telnet" ] }, "ssh.enabled" => { "expected" => true },
      "ssh.vty_ssh_only" => { "expected" => true } }
    policy = Baseline::Policy.new("version" => 1, "checks" => checks)
    auditor = Baseline::Audit.new(policy: policy)
    planner = Baseline::RemediationPlanner.new(policy: policy, renderer: Baseline::CiscoNxos::CommandRenderer.new)
    text = "hostname TEST\nfeature ssh\nfeature telnet\n"
    before = auditor.call(configuration: text, platform: :cisco_nxos, complete: true)
    after = auditor.call(configuration: text.sub("feature telnet", "no feature telnet"), platform: :cisco_nxos, complete: true)
    plan = planner.call(before)
    expect(plan.checks.map(&:id)).to eq(checks.keys)
    expect(plan.operations.size).to eq(1)
    expect(plan.checks.map(&:operation_ids)).to eq([ plan.operations.map(&:id), [], plan.operations.map(&:id) ])
    expect(planner.call(after).operations).to be_empty
    expect(planner.call(before).to_h).to eq(plan.to_h)
  end

  it "adds an evidence reader without changing the report or summary field" do
    policy = Baseline::Policy.new("version" => 1, "checks" => { "ssh.enabled" => { "expected" => true } })
    report = Baseline::Audit.new(policy: policy).call(configuration: "sysname TEST\nssh server enable\n", platform: :h3c, complete: true)
    expect(report.evidence).to be_a(Baseline::Evidence)
    expect(report.evidence).to equal(report.configuration)
    expect(report.to_h.fetch(:configuration)).to eq(report.evidence.to_h)
    [ report.to_h, report.summary ].each do |payload|
      expect(payload).to have_key(:configuration)
      expect(payload).not_to have_key(:evidence)
    end
  end

  it "preserves an explicit unsupported ACL alongside the predicate" do
    acl = Baseline::Acl.new(name: "ACL", rules: [], line: 1, supported: false)
    expect(acl).not_to be_supported
    expect(acl.supported).to be(false)
    expect(acl.to_h.fetch(:supported)).to be(false)
  end

  it "uses the public renderer for every operation, including access changes" do
    renderer = Baseline::H3c::CommandRenderer.new
    expect(renderer).to respond_to(:render)
    expect(renderer).not_to respond_to(:render_access)
  end

  it "retains false selector values and an explicit nil without falling back to the default" do
    options = { "expected" => { "by_host" => { "off" => false, "unset" => nil }, "default" => true } }
    policy = Baseline::Policy.new("version" => 1, "checks" => { "ssh.enabled" => options })
    rule = policy.fetch_rule("ssh.enabled")
    expect(policy.resolve(rule, "host" => "off")).to eq([ false, nil ])
    expect(policy.resolve(rule, "host" => "unset")).to eq([ nil, :policy_missing ])
    expect(policy.resolve(rule, "host" => "other")).to eq([ true, nil ])
  end
end
