# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "NX-OS SNMP service lifecycle" do
  let(:source) do
    "hostname LAB\nsnmp-server disable snmp-aaa sync\n" \
      "snmp-server user observer network-operator auth sha SYNTHETIC-AUTH priv aes-128 SYNTHETIC-PRIV use-ipv4acl MGMT\n" \
      "ip access-list MGMT\n 10 permit ip 198.51.100.0/24 any\n!\nno snmp-server protocol enable\n"
  end

  def plan(text = source, enabled: true, approval: true, extra: {}, complete: true, context: {})
    options = approval.nil? ? {} : { "existing_snmp_access_verified" => approval }
    policy = Baseline::Policy.new("version" => 1, "checks" => { "snmp.enabled" => { "expected" => enabled, "remediation" => options } }.merge(extra))
    Baseline::Remediation.new(policy: policy).call(configuration: text, platform: :cisco_nxos, complete: complete, context: context)
  end

  # 独立原生开关模型，不解释或重写原始用户、权限、材料和 ACL。
  def apply(text, commands)
    expect(commands.size).to eq(3)
    expect(commands.first).to eq("configure terminal")
    expect(commands.last).to eq("end")
    command = commands[1]
    expect([ "snmp-server protocol enable", "no snmp-server protocol enable" ]).to include(command)
    text.lines.reject { |line| [ "snmp-server protocol enable", "no snmp-server protocol enable" ].include?(line.strip) }.join + "#{command}\n"
  end

  it "enables only existing verified access and rechecks applicable policy before activation" do
    extra = { "snmp.auth_priv" => { "expected" => true, "applies_to" => { "facts" => { "snmp.enabled" => true } } },
      "snmp.sources" => { "expected" => [ "198.51.100.0/24" ], "applies_to" => { "facts" => { "snmp.enabled" => true } } } }
    result = plan(extra: extra)
    expect(result.status).to eq(:ready), result.checks.map(&:to_h).inspect
    expect(result.configuration_commands).to eq([ "configure terminal", "snmp-server protocol enable", "end" ])
    expect(result.audit.findings.first.actual).to be(false)
    expect(result.audit.findings.last.status).to eq(:not_applicable)
    after = apply(source, result.configuration_commands)
    expect(after).to include("snmp-server user observer network-operator auth sha SYNTHETIC-AUTH priv aes-128 SYNTHETIC-PRIV use-ipv4acl MGMT\n", "ip access-list MGMT\n 10 permit ip 198.51.100.0/24 any\n!")
    expect(plan(after, extra: extra).status).to eq(:noop)
    expect(result.to_h.to_s).not_to include("SYNTHETIC-AUTH", "SYNTHETIC-PRIV")
  end

  it "disables the native protocol without deleting existing users or requiring activation approval" do
    text = source.sub("no snmp-server protocol enable", "snmp-server protocol enable")
    result = plan(text, enabled: false, approval: nil)
    expect(result.status).to eq(:ready)
    expect(result.configuration_commands).to eq([ "configure terminal", "no snmp-server protocol enable", "end" ])
    expect(plan(apply(text, result.configuration_commands), enabled: false, approval: nil).status).to eq(:noop)
  end

  it "requires verified existing access before enabling and does not create new material" do
    [ false, nil ].each do |approval|
      result = plan(approval: approval)
      expect(result.status).to eq(:blocked)
      expect(result.operations).to be_empty
      expect(result.checks.first.requirements).to include("existing_snmp_access_verified")
    end
    result = plan("hostname LAB\nno snmp-server protocol enable\n")
    expect(result.status).to eq(:blocked)
    expect(result.operations).to be_empty
  end

  it "does not hide projected security deviations behind a currently disabled service" do
    weak = source.sub(" priv aes-128 SYNTHETIC-PRIV", "")
    extra = { "snmp.auth_priv" => { "expected" => true, "applies_to" => { "facts" => { "snmp.enabled" => true } } } }
    result = plan(weak, extra: extra)
    expect(result.audit.findings.last.status).to eq(:not_applicable)
    expect(result.status).to eq(:blocked)
    expect(result.operations).to be_empty
    expect(result.checks.first.requirements).to include("projected_snmp_policy_compliance")
  end

  it "blocks projected unknown approval values and preserves scoped context selection" do
    extra = { "snmp.sources" => { "expected" => { "by_site" => { "LAB" => [ "198.51.100.0/24" ] } }, "applies_to" => { "facts" => { "snmp.enabled" => true } } } }
    expect(plan(extra: extra, context: { "site" => "LAB" }).status).to eq(:ready)
    result = plan(extra: extra, context: { "site" => "OTHER" })
    expect(result.status).to eq(:blocked)
    expect(result.operations).to be_empty
  end

  it "does not activate unresolved roles or implicit CLI-to-SNMP users" do
    [ source.sub("network-operator", "CUSTOM"), source.sub("snmp-server disable snmp-aaa sync\n", "username ADMIN password 5 SYNTHETIC-CLI role network-admin\n") ].each do |text|
      result = plan(text)
      expect(result.status).to eq(:blocked)
      expect(result.operations).to be_empty
    end
  end

  it "does not revive a prior enabled value after malformed native declarations" do
    [ "snmp-server protocol enable unsupported", "no snmp-server protocol", "snmp-server protocol" ].each do |command|
      result = plan(source + command + "\n", enabled: false, approval: nil)
      expect(result.audit.findings.first.status).to eq(:unknown)
      expect(result.operations).to be_empty
    end
    restored = plan(source + "snmp-server protocol unsupported\nsnmp-server protocol enable\n", enabled: false)
    expect(restored.status).to eq(:ready)
  end

  it "does not generate from partial input and validates the verification flag type" do
    expect(plan(complete: false).operations).to be_empty
    expect { plan(approval: "true") }.to raise_error(ArgumentError)
  end

  it "binds native service rendering to the exact operation and leaves rollback manual" do
    result = plan
    operation = result.operations.fetch(0)
    renderer = Baseline::CiscoNxos::CommandRenderer.new
    expect { renderer.render(operation) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
    changed = Baseline::ConfigurationOperation.new(**operation.to_h.except(:id).merge(after: false, before: true))
    expect { renderer.render(changed, verified_snmp_service_operation_ids: [ operation.id ]) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
    expect(result.review[:rollback][:configuration_commands]).to be_empty
    expect(result.review[:validation][:runtime_requirements]).to include("nms_read_notify_and_denied_write")
  end

  it "does not let a known write grant mask another unresolved role before activation" do
    [ source.sub("network-operator", "CUSTOM") + "snmp-server user ADMIN network-admin auth sha SYNTHETIC-OTHER\n",
      source + "snmp-server user observer CUSTOM\n" ].each do |text|
      result = plan(text)
      expect(result.status).to eq(:blocked)
      expect(result.operations).to be_empty
    end
  end

  it "does not activate role-only users with unavailable security evidence" do
    text = source.lines.map { |line| line.start_with?("snmp-server user") ? "snmp-server user observer network-operator\n" : line }.join
    expect(plan(text).operations).to be_empty
  end

  it "does not assume existing material survived unmodelled user or community withdrawals" do
    [ "no snmp-server user observer", "no snmp-server community SYNTHETIC-REMOVED" ].each do |withdrawal|
      result = plan(source + withdrawal + "\n")
      expect(result.status).to eq(:blocked)
      expect(result.operations).to be_empty
    end
  end
end
