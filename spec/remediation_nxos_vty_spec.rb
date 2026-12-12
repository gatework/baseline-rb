# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "NX-OS native SSH-only management transport" do
  let(:source) do
    "hostname LAB\nfeature ssh\nfeature telnet\naaa authentication login default local\n" \
      "aaa authentication login console local\nline vty\n access-class MGMT in\n!\ninterface Ethernet1/1\n description KEEP\n!\n"
  end

  def plan(text = source, expected: true, complete: true, extra: {})
    policy = Baseline::Policy.new("version" => 1, "checks" => { "ssh.vty_ssh_only" => { "expected" => expected } }.merge(extra))
    Baseline::Remediation.new(policy: policy).call(configuration: text, platform: :cisco_nxos, complete: complete)
  end

  # 原生功能开关独立归约；应用阶段只接受全局关闭 Telnet，保留其他字节。
  def apply(text, commands)
    expect(commands).to eq([ "configure terminal", "no feature telnet", "end" ])
    lines = text.lines.reject { |line| [ "feature telnet", "no feature telnet" ].include?(line.strip) }
    lines << "no feature telnet\n"
    lines.join
  end

  it "disables native Telnet without inventing IOS VTY commands and converges" do
    result = plan
    expect(result.status).to eq(:ready)
    after = apply(source, result.configuration_commands)
    expect(result.operations.first.scope).to eq({})
    expect(after).to include("feature ssh\n", "aaa authentication login console local\nline vty\n access-class MGMT in\n!\ninterface Ethernet1/1\n description KEEP\n!\n")
    expect(plan(after).status).to eq(:noop)
    expect(plan(after).audit).to be_compliant
  end

  it "uses the native global control even when no line-vty stanza is emitted" do
    result = plan("hostname LAB\nfeature telnet\n")
    expect(result.status).to eq(:ready)
    expect(plan(apply("hostname LAB\nfeature telnet\n", result.configuration_commands)).status).to eq(:noop)
  end

  it "retains unknown Telnet defaults or malformed final feature controls as blocked" do
    [ "hostname LAB\n", source + "feature telnet unsupported\n", source + "feature ssh unsupported\n" ].each do |text|
      result = plan(text)
      expect(result.status).to eq(:blocked)
      expect(result.configuration_commands).to be_empty
    end
  end

  it "does not remove Telnet while SSH is disabled or when the policy requires SSH disabled" do
    [ plan(source + "no feature ssh\n"), plan(extra: { "ssh.enabled" => { "expected" => false } }) ].each do |result|
      expect(result.status).to eq(:blocked)
      expect(result.operations).to be_empty
      expect(result.configuration_commands).to be_empty
    end
  end

  it "never generates from partial input or chooses alternative protocols from false" do
    expect(plan(complete: false).operations).to be_empty
    result = plan(source.sub("feature telnet\n", "no feature telnet\n"), expected: false)
    expect(result.status).to eq(:blocked)
    expect(result.operations).to be_empty
  end

  it "does not repair or conceal a separate missing account-authentication approval" do
    result = plan(source.sub("login default local", "login default none"), extra: { "ssh.vty_aaa" => { "expected" => true } })
    expect(result.status).to eq(:partial)
    expect(result.configuration_commands).to eq([ "configure terminal", "no feature telnet", "end" ])
    expect(result.checks.find { |check| check.id == "ssh.vty_aaa" }.status).to eq(:blocked)
  end

  context "when a service policy also controls the global Telnet feature" do
    let(:service) { { "services.disabled" => { "expected" => [ "telnet" ], "severity" => "critical" } } }

    it "uses one operation at the highest risk and links both checks in either policy order" do
      checks = service.merge("ssh.vty_ssh_only" => { "expected" => true })
      results = [ checks, checks.to_a.reverse.to_h ].map do |ordered|
        policy = Baseline::Policy.new("version" => 1, "checks" => ordered)
        planner = Baseline::Remediation.new(policy: policy)
        result = planner.call(configuration: source, platform: :cisco_nxos, complete: true)
        expect(result.status).to eq(:ready)
        expect(result.operations.size).to eq(1)
        operation = result.operations.first
        expect(operation.risk).to eq("critical")
        expect(result.checks.map(&:id)).to eq(ordered.keys)
        expect(result.checks.map(&:operation_ids)).to all(eq([ operation.id ]))
        after = apply(source, result.configuration_commands)
        expect(planner.call(configuration: after, platform: :cisco_nxos, complete: true).audit).to be_compliant
        operation.id
      end
      expect(results.uniq.size).to eq(1)
    end

    it "does not bypass missing SSH evidence, disabled SSH or conflicting approvals" do
      [ plan(source + "no feature ssh\n", extra: service), plan(source + "feature ssh invalid\n", extra: service),
        plan(extra: service.merge("ssh.enabled" => { "expected" => false })), plan(expected: false, extra: service) ].each do |result|
        expect(result.status).to eq(:blocked)
        expect(result.steps).to be_empty
        expect(result.operations).to be_empty
      end
    end

    it "keeps unrelated corrections and unknown service evidence separate from blocked Telnet" do
      extra = { "services.disabled" => { "expected" => %w[telnet ftp http] } }
      result = plan(source + "feature ftp-server\nno feature ssh\n", extra: extra)
      expect(result.status).to eq(:partial)
      expect(result.steps.map(&:command)).to eq([ "no feature ftp-server" ])
      expect(result.checks.last.requirements).to include("ssh.enabled", "service_state:http")
      expect(result.operations.first.after).to eq([ "ftp" ])
    end

    it "retains a single shared change while the default service check is partially blocked" do
      result = Baseline::Remediation.new(policy: Baseline::Policy.default).call(configuration: source, platform: :cisco_nxos, complete: true)
      expect(result.steps.count { |step| step.command == "no feature telnet" }).to eq(1)
      ssh, services = %w[ssh.vty_ssh_only services.disabled].map { |id| result.checks.find { |check| check.id == id } }
      expect(ssh.operation_ids).not_to be_empty
      expect(services.operation_ids).to eq(ssh.operation_ids)
      expect(services.reason).to eq(:service_state_unknown)
    end

    it "also checks the existing SSH service for an independent Telnet approval" do
      policy = Baseline::Policy.new("version" => 1, "checks" => service)
      planner = Baseline::Remediation.new(policy: policy)
      ready = planner.call(configuration: source, platform: :cisco_nxos, complete: true)
      expect(ready.operations.first.identity).to eq("rule" => "services.disabled")
      expect(ready.steps.map(&:command)).to eq([ "no feature telnet" ])
      blocked = planner.call(configuration: source + "no feature ssh\n", platform: :cisco_nxos, complete: true)
      expect(blocked.steps).to be_empty
      expect(blocked.checks.first.requirements).to include("ssh.enabled")
      expect(planner.call(configuration: source, platform: :cisco_nxos).steps).to be_empty
    end

    it "links only the native transport change to the SSH check and preserves independent service steps" do
      result = plan(source + "feature ftp-server\n", extra: { "services.disabled" => { "expected" => %w[telnet ftp] } })
      expect(result.steps.map(&:command)).to eq([ "no feature telnet", "no feature ftp-server" ])
      expect(result.checks.first.operation_ids).to eq([ result.steps.first.operation_id ])
      expect(result.checks.last.operation_ids).to eq(result.steps.map(&:operation_id))
    end
  end

  it "rejects a numeric IOS range or missing false-before proof in direct native rendering" do
    good = Baseline::ConfigurationOperation.new(kind: "setting", identity: { "rule" => "ssh.vty_ssh_only" }, before: false, after: true)
    renderer = Baseline::CiscoNxos::CommandRenderer.new
    expect(renderer.render(good).first.to_h).to include(view: [], command: "no feature telnet")
    [ { scope: { "vty" => "line vty 0 4" } }, { before: nil }, { after: false } ].each do |change|
      bad = Baseline::ConfigurationOperation.new(**good.to_h.except(:id).merge(change))
      expect { renderer.render(bad) }.to raise_error(ArgumentError)
    end
  end

  it "advertises only the conditional native capability and required existing SSH evidence" do
    capability = Baseline::Remediation.capabilities(platform: :cisco_nxos).fetch("ssh.vty_ssh_only")
    expect(capability).to include(status: :conditional, prerequisites: { "ssh.enabled" => true })
  end
end
