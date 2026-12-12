# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Domain error boundaries" do
  it "preserves keyword argument errors from unrelated evaluator branches" do
    evaluator = Class.new(Baseline::Evaluator) do
      private

      def password_strength(actual, expected, profile:) = nil
    end
    policy = Baseline::Policy.new("version" => 1, "checks" => { "credentials.strength" => {
      "expected" => { "min_length" => 8, "min_classes" => 2 }
    } })
    result = CtxParser::Result.new(status: :complete, records: [ { "facts" => { "credentials.records" => [] } } ])
    evidence = Baseline::Evidence.new(platform: "h3c", sha256: "synthetic", result: result)
    expect { evaluator.new(policy: policy).call(configuration: evidence) }.to raise_error(ArgumentError, /profile/)
  end

  it "does not turn an internal parser signature error into invalid input" do
    parser = Class.new(Baseline::Radware::Parser) do
      private

      def parse_syslog_configuration(entries, profile:) = nil
    end
    source = "script start \"Alteon Application Switch configuration\" 4\n/* Version 33.0.20.0, SYNTHETIC\n/c/sys/ntp\n on\n"
    expect { parser.parse(source, complete: true) }.to raise_error(ArgumentError, /profile|version/)
    invalid = parser.parse("\xFF".b, complete: true)
    expect(invalid.status).to eq(:failed)
    expect(invalid.issues).to include(hash_including(code: :invalid_configuration))
  end

  it "distinguishes a bad renderer signature from rejected command parameters" do
    renderer = Class.new(Baseline::H3c::CommandRenderer) do
      def render(operation, profile:) = []
    end
    policy = Baseline::Policy.new("version" => 1, "checks" => { "syslog.source" => { "expected" => "LoopBack0" } })
    audit = Baseline::Audit.new(policy: policy).call(configuration: "sysname LAB\ninfo-center loghost source LoopBack1\n", platform: :h3c, complete: true)
    planner = Baseline::RemediationPlanner.new(policy: policy, renderer: renderer.new)
    expect { planner.call(audit) }.to raise_error(ArgumentError, /profile/)
  end
end
