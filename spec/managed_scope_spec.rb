# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Resource-specific managed scopes" do
  def policy(id, scope)
    options = { "expected" => [], "managed_scopes" => [ scope ] }
    Baseline::Policy.new("version" => 1, "checks" => { id => options })
  end

  it "rejects foreign resource fields even when approval has no objects" do
    { "ntp.associations" => %w[group profile source], "syslog.destinations" => [ "group" ],
      "tacacs.endpoints" => %w[source vrf_mode] }.each do |id, fields|
      fields.each do |field|
        scope = field == "vrf_mode" ? { "vrf" => "default", "vrf_mode" => "named" } : { field => "P" }
        expect { policy(id, scope) }.to raise_error(ArgumentError, /managed resource scopes/)
      end
    end
  end

  it "preserves global, named and explicit default scopes valid for their resource kind" do
    expect(policy("ntp.associations", {}).rules.first.managed_scopes).to eq([ {} ])
    expect(policy("ntp.associations", { "vrf" => "default", "vrf_mode" => "named" })).to be_a(Baseline::Policy)
    expect(policy("tacacs.endpoints", { "group" => "G" })).to be_a(Baseline::Policy)
    expect(policy("syslog.destinations", { "profile" => "P" })).to be_a(Baseline::Policy)
  end
end
