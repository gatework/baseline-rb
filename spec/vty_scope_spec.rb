# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "VTY scope contracts" do
  def operation(name)
    Baseline::ConfigurationOperation.new(kind: "setting", identity: { "rule" => "ssh.vty_ssh_only" },
      scope: { "vty" => name }, before: false, after: true)
  end

  it "keeps the public endpoint pair and checks closed, disjoint intervals without enumeration" do
    expect(Baseline::AccessApproval.range("line vty 65535")).to eq([ 65_535, 65_535 ])
    expect(Baseline::AccessApproval.range("user-interface vty 0 65535")).to eq([ 0, 65_535 ])
    expect(Baseline::VtyAuthenticationSchema.ranges?([ "line vty 5 8", "line vty 0 4" ])).to be(true)
    expect(Baseline::VtyAuthenticationSchema.ranges?([ "line vty 4", "line vty 0 4" ])).to be(false)
    expect(Baseline::VtyAuthenticationSchema.ranges?([ "user-interface vty 0" ])).to be(false)
  end

  it "rejects invalid scopes in approval, direct operation construction and direct rendering" do
    renderer = Baseline::H3c::CommandRenderer.new
    [ "line vty 9 2", "user-interface vty 65536", "line vty 0 65536", "line vty 1\nother" ].each do |name|
      expect(Baseline::AccessApproval.range(name)).to be_nil
      expect { operation(name) }.to raise_error(ArgumentError)
      invalid = operation("line vty 0").dup
      allow(invalid).to receive(:scope).and_return({ "vty" => name })
      expect { renderer.render(invalid) }.to raise_error(ArgumentError)
    end
  end

  it "checks cardinality even when an extra protocol is false or nil" do
    [ [ "ssh", nil ], [ "ssh", false ], [ "ssh", "telnet" ], [] ].each do |protocols|
      expect(Baseline::VtyAuthenticationSchema.protocols?(protocols)).to be(false)
      expect do
        Baseline::ConfigurationOperation.new(kind: "aaa.vty", identity: { "vty" => "line vty 0 3" },
          scope: { "syntax_profile" => "comware7" }, action: :replace, phase: :activate,
          before: { "authentication" => "none", "protocols" => [ "all" ], "local_protocols" => nil },
          after: { "authentication" => "scheme", "protocols" => protocols })
      end.to raise_error(ArgumentError)
    end
  end
end
