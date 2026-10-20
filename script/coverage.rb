# frozen_string_literal: true

require_relative "../lib/baseline"
require "baseline/remediation"

# 从公开能力接口生成静态交付清单；能力声明不等于配置或实机验收。
platforms = (Baseline::Audit::PARSERS.keys + %w[centec radware]).uniq
metrics = Baseline::Rule::DEFINITIONS.keys
coverage = platforms.to_h do |platform|
  audit = Baseline::Audit.capabilities(platform: platform)
  remediation = Baseline::Remediation.capabilities(platform: platform)
  abort "Incomplete capability catalog: #{platform}" unless audit.keys.sort == metrics.sort && remediation.keys.sort == metrics.sort
  [ platform, { audit: audit, remediation: remediation } ]
end
escape = ->(value) { value.to_s.gsub("|", "\\|").gsub("\n", " ") }
rows = [ "# Baseline metric coverage", "",
  "Generated from the current public capability APIs by `bundle exec ruby script/coverage.rb`. Run with `--check` to detect stale declarations in this document.", "",
  "All 30 default and 3 optional metrics are listed. Audit support describes modeled evidence extraction; conditional generation requires the listed evidence and approval. Neither proves runtime behavior, firmware compatibility or full objective completion. Unsupported entries remain delivery gaps. Missing secrets and external runtime evidence require manual work.", "",
  "## Audit / generation matrix", "",
  "| Metric | #{platforms.join(' | ')} |", "|#{([ '---' ] * (platforms.length + 1)).join('|')}|" ]
metrics.each do |metric|
  cells = platforms.map { |platform| "#{coverage[platform][:audit][metric][:status]} / #{coverage[platform][:remediation][metric][:status]}" }
  rows << "| #{metric} | #{cells.join(' | ')} |"
end
rows.concat([ "", "## Platform aliases", "", "| Alias | Canonical platform |", "|---|---|" ])
Baseline::Audit::ALIASES.sort.each { |name, canonical| rows << "| #{name} | #{canonical} |" }
platforms.each do |platform|
  rows.concat([ "", "## #{platform} requirements", "",
    "Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.", "",
    "| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |", "|---|---|---|---|---|" ])
  metrics.each do |metric|
    audit = coverage[platform][:audit][metric]
    generation = coverage[platform][:remediation][metric]
    values = [ metric, audit[:reason] || "-", generation[:reason] || "-",
      Array(generation[:requirements]).join(", "), generation.fetch(:prerequisites, {}).map { |key, value| "#{key}=#{value.inspect}" }.join(", ") ]
    rows << "| #{values.map { |value| escape.call(value.to_s.empty? ? '-' : value) }.join(' | ')} |"
  end
end
content = "#{rows.join("\n")}\n"
path = File.expand_path("../docs/metric-coverage.md", __dir__)
case ARGV
when []
  File.write(path, content)
  puts "Generated #{metrics.length} metrics across #{platforms.length} platforms"
when [ "--check" ]
  abort "Stale metric coverage; run bundle exec ruby script/coverage.rb" unless File.file?(path) && File.read(path) == content
  puts "Metric coverage is current (#{metrics.length} metrics, #{platforms.length} platforms)"
else
  abort "Usage: ruby script/coverage.rb [--check]"
end
