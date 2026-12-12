# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe "Immutable planning snapshots" do
  [ Baseline::AccessRemediation, Baseline::SnmpAccessRemediation, Baseline::TargetRemediation ].each do |planner|
    it "owns immutable operation and detail containers in #{planner}" do
      operations = []
      details = { endpoints: [ { name: +"initial" } ] }
      snapshot = planner::Result.new(operations: operations, details: details)
      operations << :other
      details[:endpoints].first[:name].replace("changed")
      expect(snapshot.operations).to be_empty
      expect(snapshot.details.dig(:endpoints, 0, :name)).to eq("initial")
      expect { snapshot.operations << :other }.to raise_error(FrozenError)
      expect { snapshot.details[:endpoints].clear }.to raise_error(FrozenError)
    end
  end

  it "never exposes a mutable VTY collection from a builder" do
    builder = Baseline::FactBuilder.new(complete: true)
    expect(builder.vtys).to be_frozen
    builder.record_management_access(vtys: [ { name: "line vty 0 4" } ])
    expect(builder.vtys.first).to be_frozen
  end

  it "explains blocked Syslog checks without requiring reviewers to interpret machine codes" do
    %i[syslog_tls_peer_compatibility_required missing_syslog_parameters].each do |reason|
      check = Baseline::RemediationPlan::Check.new(id: "syslog.destinations", status: :blocked,
        reason: reason, operation_ids: [], requirements: [])
      expect(check.explanation).to match(/\p{Han}/)
    end
  end
end
