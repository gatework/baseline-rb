# frozen_string_literal: true

require_relative "spec_helper"
require_relative "../script/verify_backups"
require "tmpdir"

RSpec.describe BackupVerification do
  def replay(vendors, policy: Baseline::Policy.default)
    Dir.mktmpdir do |root|
      devices = vendors.each_with_index.map do |vendor, index|
        source = "sysname LAB-PRIVATE\nlocal-user admin class manage\n password simple SYNTHETIC-CANDIDATE\nreturn\n"
        name = "private-#{index}.txt"
        File.binwrite(File.join(root, name), source)
        { status: "backed_up", path: "/archived/#{name}", vendor: vendor, sha256: Digest::SHA256.hexdigest(source), bytes: source.bytesize }
      end
      File.write(File.join(root, "backups.json"), JSON.generate(devices: devices))
      verifier = described_class.new(root, policy)
      block_given? ? yield(verifier) : verifier.call
    end
  end

  it "aggregates normalized aliases and redacts unknown vendor labels, paths and configuration" do
    report = replay(%w[h3c comware PRIVATE-NAME])
    expect(report[:samples]).to eq(3)
    expect(report[:vendors].keys).to contain_exactly("h3c", "unsupported")
    expect(report[:vendors]["h3c"][:parse_status]).to eq(complete: 2)
    expect(report[:benchmark][:vendors]["h3c"]).to include(count: 6, seconds: be_positive)
    expect(report[:validation].values).to all(eq(0))
    expect(JSON.generate(report)).not_to match(/private|archived|SYNTHETIC-CANDIDATE/i)
  end

  it "keeps repeated runs independent, including the previously returned summary" do
    replay([ "h3c" ]) do |verifier|
      first = verifier.call
      second = verifier.call
      expect(first[:vendors]).not_to equal(second[:vendors])
      [ first, second ].each do |report|
        expect(report[:vendors]["h3c"][:parse_status]).to eq(complete: 1)
        expect(report[:benchmark][:vendors]["h3c"][:count]).to eq(3)
      end
    end
  end

  it "reports a candidate match only as a count when the approval repeats a sensitive value" do
    policy = Baseline::Policy.new("version" => 1, "checks" => { "syslog.source" => { "expected" => "SYNTHETIC-CANDIDATE" } })
    report = replay([ "h3c" ], policy: policy)
    expect(report[:validation][:candidate_secret_matches]).to eq(1)
    expect(JSON.generate(report)).not_to include("SYNTHETIC-CANDIDATE")
  end
end
