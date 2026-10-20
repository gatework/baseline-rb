# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Alteon native NTP slot remediation" do
  def source
    "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n" \
      "/c/sys/ntp\n on\n prisrv 192.0.2.10\n secsrv 192.0.2.11\n intrval 60\n tzone +08:00\n/c/sys/access/sshd/on\n"
  end
  def object(name, address, attributes = {})
    { "identity" => { "name" => name }, "scope" => {}, "attributes" => { "address" => address }.merge(attributes) }
  end
  def checks(targets = [ object("primary", "192.0.2.20"), object("secondary", "192.0.2.21") ])
    { "ntp.associations" => { "expected" => targets, "managed_scopes" => [ {} ] },
      "ntp.servers" => { "expected" => targets.map { |entry| entry["attributes"]["address"] }.uniq },
      "ntp.minimum_servers" => { "expected" => targets.size } }
  end
  def plan(text = source, values: checks, complete: true)
    Baseline::Remediation.new(policy: Baseline::Policy.new("version" => 1, "checks" => values)).call(configuration: text, platform: "radware", complete: complete)
  end

  # 独立状态模型仅接受原生绝对叶子更新；不调用解析器或呈现器来应用命令。
  def apply_slots(text, commands)
    slots = { "prisrv" => "192.0.2.10", "secsrv" => "192.0.2.11" }
    commands.each do |command|
      match = %r{\A/cfg/sys/ntp/(prisrv|secsrv) (\d+\.\d+\.\d+\.\d+)\z}.match(command)
      raise "Unexpected native command" unless match
      slots[match[1]] = match[2]
    end
    text.lines.reject { |line| /\A (?:prisrv|secsrv) /.match?(line) }.join + slots.map { |name, address| "/c/sys/ntp/#{name} #{address}\n" }.join
  end

  it "replaces named slots and converges every enabled NTP target rule without apply/save" do
    first = plan
    expect(first.status).to eq(:ready)
    expect(first.configuration_commands).to eq([ "/cfg/sys/ntp/prisrv 192.0.2.20", "/cfg/sys/ntp/secsrv 192.0.2.21" ])
    after = apply_slots(source, first.configuration_commands)
    expect(after).to include(" intrval 60\n tzone +08:00\n/c/sys/access/sshd/on\n")
    second = plan(after)
    expect(second.status).to eq(:noop)
    expect(second.audit.findings.map(&:status)).to eq([ :pass ] * 3)
    expect(second.operations).to eq([])
    expect(first.operations.size).to eq(2)
    expect(first.review[:validation][:commands]).to include("/cfg/dump", "/stats/sys/ntp")
    expect(first.review[:persistence][:commands]).to eq([ "apply", "save" ])
  end

  it "requires exact operation proofs and labels pending activation separately from runtime evidence" do
    first = plan
    renderer = Baseline::Radware::CommandRenderer.new
    expect { renderer.render(first.operations.first) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
    altered = Baseline::ConfigurationOperation.new(**first.operations.first.to_h.except(:id).merge(after: { "address" => "192.0.2.99" }))
    expect { renderer.render(altered, verified_ntp_operation_ids: first.operations.map(&:id)) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
    expect(first.review[:validation][:scope]).to eq(:candidate)
    expect(first.review[:validation][:requires_activation_before_runtime_validation]).to eq(true)
  end

  it "does not audit a global slot as the complete NTP inventory of an extra vADC namespace" do
    result = plan(source + "/cfg/vadc 2\n")
    expect(result.audit.findings.map(&:status)).to eq([ :unknown ] * 3)
    expect(result.operations).to eq([])
  end

  it "preserves a correct primary slot and clears only the explicitly removed secondary" do
    target = [ object("primary", "192.0.2.10") ]
    first = plan(values: checks(target))
    expect(first.configuration_commands).to eq([ "/cfg/sys/ntp/secsrv 0.0.0.0" ])
    expect(plan(apply_slots(source, first.configuration_commands), values: checks(target)).status).to eq(:noop)
    expect(first.operations.first.before).to eq({ "address" => "192.0.2.11" })
  end

  it "fills an empty secondary without enabling or reconfiguring the service" do
    text = source.sub(" secsrv 192.0.2.11", " secsrv 0.0.0.0")
    values = checks([ object("primary", "192.0.2.10"), object("secondary", "192.0.2.11") ])
    expect(plan(text, values: values).configuration_commands).to eq([ "/cfg/sys/ntp/secsrv 192.0.2.11" ])
  end

  it "requires named slot approvals and never infers their roles from an address set" do
    values = checks.reject { |id, _| id == "ntp.associations" }
    first = plan(values: values)
    expect(first.status).to eq(:blocked)
    expect(first.operations).to eq([])
    expect(first.checks.map(&:requirements).flatten).to include("approved_named_ntp_slots")
  end

  it "rejects cross-rule conflicts and refuses to remove the required primary slot" do
    [ checks.merge("ntp.minimum_servers" => { "expected" => 3 }),
      checks.merge("ntp.servers" => { "expected" => [ "192.0.2.99" ] }),
      checks([ object("secondary", "192.0.2.20") ]) ].each do |values|
      expect(plan(values: values).operations).to eq([])
    end
  end

  it "uses an update order that preserves an already passing minimum throughout the transition" do
    targets = [ object("primary", "192.0.2.11"), object("secondary", "192.0.2.20") ]
    first = plan(values: checks(targets))
    expect(first.configuration_commands).to eq([ "/cfg/sys/ntp/secsrv 192.0.2.20", "/cfg/sys/ntp/prisrv 192.0.2.11" ])
    expect(plan(apply_slots(source, first.configuration_commands), values: checks(targets)).status).to eq(:noop)
    swap = [ object("primary", "192.0.2.11"), object("secondary", "192.0.2.10") ]
    expect(plan(values: checks(swap)).operations).to eq([])
  end

  it "does not change a disabled, unknown, partial, malformed or additional vADC service scope" do
    [ source.sub(" on\n", " off\n"), source.sub(" on\n", ""), source + "/c/sys/ntp\n future ena\n",
      source + "/c/vadc 2\n" ].each do |text|
      expect(plan(text).operations).to eq([])
    end
    expect(plan(complete: false).operations).to eq([])
  end

  it "blocks unmodeled authentication and slot attributes instead of emitting partial commands" do
    auth = checks.merge("ntp.authentication" => { "expected" => true })
    expect(plan(values: auth).operations).to eq([])
    unsupported = checks([ object("primary", "192.0.2.20", "source" => "Loopback0"), object("secondary", "192.0.2.21") ])
    expect(plan(values: unsupported).operations).to eq([])
    unsupported_name = checks([ object("tertiary", "192.0.2.20") ])
    expect(plan(values: unsupported_name).operations).to eq([])
    expect(plan(values: checks([ object("primary", "ntp.example.invalid") ])).operations).to eq([])
  end

  it "rejects impossible policy capacity and invalidates an entire render on an unsupported slot" do
    values = checks
    values["ntp.associations"]["remediation"] = { "maximum_targets" => 3 }
    expect(plan(values: values).operations).to eq([])
    expect(Baseline::Remediation.capabilities(platform: "radware").fetch("ntp.associations")[:status]).to eq(:conditional)
  end
end
