# frozen_string_literal: true

require_relative "spec_helper"
require "baseline/remediation"

RSpec.describe "Cisco native NTP authentication" do
  def source
    "hostname LAB\nntp authentication-key 7 md5 SYNTHETICKEY\nntp trusted-key 7\nno ntp authenticate\nntp server 192.0.2.10 key 7\n"
  end

  def plan(text, platform, expected: true, verified: true, complete: true, checks: {})
    policy = Baseline::Policy.new("version" => 1, "checks" => { "ntp.authentication" => { "expected" => expected,
      "remediation" => { "ntp_peer_key_compatibility_verified" => verified } } }.merge(checks))
    Baseline::Remediation.new(policy: policy).call(configuration: text, platform: platform, complete: complete)
  end

  # 独立只接受原生全局开关，既有对象、材料和 ACL 逐字保留。
  def apply_toggle(text, commands)
    expect(commands.length).to eq(3)
    expect(commands.values_at(0, 2)).to eq([ "configure terminal", "end" ])
    expect([ "ntp authenticate", "no ntp authenticate" ]).to include(commands[1])
    lines = text.lines.reject { |line| [ "ntp authenticate", "no ntp authenticate" ].include?(line.chomp) }
    lines.join + "#{commands[1]}\n"
  end

  %w[cisco_ios cisco_nxos].each do |platform|
    it "activates #{platform} with existing trusted material and independently converges" do
      result = plan(source, platform)
      expect(result.status).to eq(:ready), result.checks.map(&:to_h).inspect
      expect(result.configuration_commands).to eq([ "configure terminal", "ntp authenticate", "end" ])
      expect(result.audit.configuration.fact("ntp.key_slots").first).to include(key_id: 7, present: true, trusted: true, complete: true)
      after = apply_toggle(source, result.configuration_commands)
      expect(after).to include("ntp authentication-key 7 md5 SYNTHETICKEY\n", "ntp server 192.0.2.10 key 7\n")
      expect(plan(after, platform).status).to eq(:noop)
      expect(result.to_h.to_s).not_to include("SYNTHETICKEY")
    end

    it "disables #{platform} without deleting material or peers" do
      text = source.sub("no ntp authenticate", "ntp authenticate")
      result = plan(text, platform, expected: false)
      expect(result.status).to eq(:ready)
      after = apply_toggle(text, result.configuration_commands)
      expect(after).to include("ntp authentication-key 7 md5 SYNTHETICKEY", "ntp trusted-key 7", "ntp server 192.0.2.10 key 7")
      expect(plan(after, platform, expected: false).status).to eq(:noop)
    end

    it "requires #{platform} peer approval, trust, material and every association reference" do
      texts = [ source.sub("ntp trusted-key 7\n", ""), source.sub("ntp authentication-key 7 md5 SYNTHETICKEY\n", ""),
        source + "ntp peer 192.0.2.11\n", source.sub(" key 7\n", "\n") ]
      texts.each do |text|
        result = plan(text, platform)
        expect(result.status).to eq(:blocked)
        expect(result.operations).to be_empty
      end
      expect(plan(source, platform, verified: false).operations).to be_empty
    end

    it "invalidates stale #{platform} switch and key replacements" do
      [ "ntp authenticate invalid\n", "ntp authentication-key 7 md5\n", "ntp trusted-key 7 invalid\n", "no ntp authentication-key 7\n", "no ntp trusted-key 7\n" ].each do |tail|
        result = plan(source + tail, platform)
        expect(result.status).to eq(:blocked)
        expect(result.operations).to be_empty
      end
      repaired = source + "ntp authentication-key 7 md5\nntp authentication-key 7 md5 SYNTHETICNEW\n"
      expect(plan(repaired, platform).status).to eq(:ready)
    end

    it "blocks #{platform} unresolved dynamic/interface consumers and partial input" do
      [ "ntp broadcast client\n", "ntp multicast client\n", "ntp access-group peer UNKNOWN\n", "interface Ethernet1/1\n ntp broadcast client\n", "no ntp\n" ].each do |tail|
        result = plan(source + tail, platform)
        expect(result.status).to eq(:blocked)
        expect(result.operations).to be_empty
      end
      expect(plan(source, platform, complete: false).operations).to be_empty
    end

    it "adds an approved #{platform} key reference before activating authentication" do
      object = { "identity" => { "address" => "192.0.2.10", "role" => "server" }, "scope" => { "vrf" => "default" }, "attributes" => { "key_id" => 7 } }
      checks = { "ntp.associations" => { "expected" => [ object ], "managed_scopes" => [ { "vrf" => "default" } ] } }
      text = source.sub(" key 7\n", "\n")
      result = plan(text, platform, checks: checks)
      expect(result.status).to eq(:ready), result.checks.map(&:to_h).inspect
      commands = result.configuration_commands
      expect(commands).to eq([ "configure terminal", "no ntp server 192.0.2.10", "ntp server 192.0.2.10 key 7", "ntp authenticate", "end" ])
      after = text
      commands[1...-1].each do |command|
        case command
        when "no ntp server 192.0.2.10"
          after = after.lines.reject { |line| line.start_with?("ntp server 192.0.2.10") }.join
        when "ntp server 192.0.2.10 key 7"
          after += "#{command}\n"
        when "ntp authenticate"
          after = after.sub("no ntp authenticate\n", "#{command}\n")
        else raise "Unexpected native command"
        end
      end
      expect(plan(after, platform, checks: checks).status).to eq(:noop)
      expect(after).to include("ntp authentication-key 7 md5 SYNTHETICKEY", "ntp trusted-key 7")
      peer = platform == "cisco_ios" ? "ntp peer vrf OPS 192.0.2.11" : "ntp peer 192.0.2.11 use-vrf OPS"
      unmanaged = plan(text + "#{peer}\n", platform, checks: checks)
      expect(unmanaged.status).to eq(:blocked)
      expect(unmanaged.operations).to be_empty
    end

    it "requires new trust evidence after #{platform} key deletion and recreation" do
      text = source + "no ntp authentication-key 7\nntp authentication-key 7 md5 SYNTHETICNEW\n"
      expect(plan(text, platform).operations).to be_empty
      expect(plan(text + "ntp trusted-key 7\n", platform).status).to eq(:ready)
    end

    it "retains #{platform} encoded material as metadata and rejects unknown algorithms" do
      result = plan(source.sub("SYNTHETICKEY", "SYNTHETICENC 7"), platform)
      expect(result.status).to eq(:ready)
      expect(result.audit.configuration.fact("ntp.key_slots").first).to include(format: "7")
      expect(result.to_h.to_s).not_to include("SYNTHETICENC")
      expect(plan(source.sub("md5 SYNTHETICKEY", "UNKNOWN SYNTHETICKEY"), platform).operations).to be_empty
    end
  end

  it "binds both native renderers to the verified transition and activation phase" do
    operation = Baseline::ConfigurationOperation.new(kind: "ntp.authentication", identity: {}, before: false, after: true, phase: :activate)
    opposite = Baseline::ConfigurationOperation.new(kind: "ntp.authentication", identity: {}, before: true, after: false, phase: :prepare)
    [ Baseline::CiscoIos::CommandRenderer.new, Baseline::CiscoNxos::CommandRenderer.new ].each do |renderer|
      expect { renderer.render(operation) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
      expect { renderer.render(operation, verified_ntp_authentication_operation_ids: [ opposite.id ]) }.to raise_error(Baseline::CommandRenderer::UnsupportedOperation)
      expect(renderer.render(operation, verified_ntp_authentication_operation_ids: [ operation.id ]).map(&:command)).to eq([ "ntp authenticate" ])
    end
  end

  it "reduces IOS trust ranges without enumerating unreferenced identities" do
    text = source.sub("ntp trusted-key 7", "ntp trusted-key 1 - 65535") + "no ntp trusted-key 7\nntp trusted-key 7\n"
    result = plan(text, "cisco_ios")
    expect(result.status).to eq(:ready)
    expect(result.audit.configuration.fact("ntp.key_slots").length).to eq(1)
  end

  it "does not borrow IOS key ranges for NX-OS" do
    result = plan(source.sub("ntp trusted-key 7", "ntp trusted-key 1 - 65535"), "cisco_nxos")
    expect(result.status).to eq(:blocked)
    expect(result.operations).to be_empty
  end
end
