# frozen_string_literal: true

require_relative "../lib/baseline"
require "digest"
require "json"

# 仅离线回放清单。配置、文件名、设备名、命令及异常原文均不得进入输出。
class BackupVerification
  class InvalidInput < StandardError; end

  MAX_BYTES = 16 * 1024 * 1024
  RUNS = 3
  PLATFORMS = (Baseline::Audit::PARSERS.keys + [ "centec" ]).freeze

  def initialize(root, policy)
    @root = root
    @planner = Baseline::Remediation.new(policy: policy)
    @checks = policy.rules.count(&:enabled?)
    @vendors = {}
    @timings = {}
    @validation = { errors: 0, failed_parses: 0, partial_passes: 0, partial_operations: 0, candidate_secret_matches: 0 }
  end

  def call
    devices = manifest_devices
    failed = devices.count { |device| device["status"] == "failed" }
    seen = {}
    devices.each do |device|
      next if device["status"] == "failed"
      text = read_sample(device, seen)
      platform = Baseline::Audit.normalize_platform(device.fetch("vendor"))
      replay(PLATFORMS.include?(platform) ? platform : "unsupported", text)
    end
    samples = devices.size - failed
    { samples: samples, failed_backups: failed, checks: @checks, vendors: @vendors, validation: @validation,
      benchmark: { kind: "offline_planning_only", samples: samples, measured_runs_after_warmup: RUNS, vendors: @timings } }
  end

  private

  def manifest_devices
    raise InvalidInput unless File.lstat(@root).directory?
    names = Dir.children(@root).grep(/\.json\z/i)
    raise InvalidInput unless names.size == 1
    manifest = JSON.parse(read_file(names.first), allow_duplicate_key: false)
    devices = manifest["devices"] if manifest.is_a?(Hash)
    unless devices.is_a?(Array) && devices.all? { |device| device.is_a?(Hash) && %w[backed_up failed].include?(device["status"]) }
      raise InvalidInput
    end
    devices
  end

  # 清单路径可来自另一台主机，只在本目录按文件名读取普通文件。
  def read_file(name, seen = nil)
    path = File.join(@root, name)
    raise InvalidInput unless File.lstat(path).file?
    File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
      stat = file.stat
      raise InvalidInput unless stat.file? && stat.size <= MAX_BYTES
      if seen
        identity = [ stat.dev, stat.ino ]
        raise InvalidInput if seen.key?(identity)
        seen[identity] = true
      end
      text = file.binmode.read(MAX_BYTES + 1)
      raise InvalidInput unless text && text.bytesize <= MAX_BYTES
      text
    end
  end

  def read_sample(device, seen)
    path, vendor, bytes, checksum = device.values_at("path", "vendor", "bytes", "sha256")
    unless path.is_a?(String) && !path.empty? && !path.include?("\0") && vendor.is_a?(String) && !vendor.strip.empty? &&
        bytes.is_a?(Integer) && bytes.between?(1, MAX_BYTES) && checksum.is_a?(String)
      raise InvalidInput
    end
    name = File.basename(path)
    raise InvalidInput if name.downcase.end_with?(".json") || %w[. .. /].include?(name)
    text = read_file(name, seen)
    raise InvalidInput unless bytes == text.bytesize && checksum == Digest::SHA256.hexdigest(text)
    text
  end

  def replay(platform, text)
    # 首轮完整规划用于验证和预热，部分输入必须重新经过真实规划入口。
    plan = @planner.call(platform: platform, configuration: text, complete: true)
    partial = @planner.call(platform: platform, configuration: text, complete: false)
    vendor = @vendors[platform] ||= { parse_status: Hash.new(0), metrics: {}, operations: 0 }
    vendor[:parse_status][plan.audit.configuration.status] += 1
    vendor[:operations] += plan.operations.size
    plan.audit.findings.each do |finding|
      counts = vendor[:metrics][finding.id] ||= Hash.new(0)
      counts[finding.status] += 1
    end
    @validation[:failed_parses] += 1 if plan.audit.configuration.status == :failed
    @validation[:partial_passes] += partial.audit.findings.count { |finding| finding.status == :pass }
    @validation[:partial_operations] += partial.operations.size
    @validation[:candidate_secret_matches] += secret_matches(text, plan, partial)
    measure(platform, text, plan)
  end

  # 只统计疑似泄露的配置值，不记录匹配内容。此启发式检查不能证明所有格式均已脱敏。
  def secret_matches(text, *plans)
    candidates = text.scan(/\b(?:password|secret|phash|community|admpw|shared-key)\s+(?:(?:simple|cipher|hash|irreversible-cipher|read|write|\d+)\s+)*["']?([^\s"']{8,})/i).flatten.uniq
    return 0 if candidates.empty?

    output = plans.flat_map { |plan| [ JSON.generate(plan.to_h), plan.to_text, plan.audit.to_text ] }.join("\n").b
    candidates.count { |candidate| output.include?(candidate) }
  end

  def measure(platform, text, original)
    timing = @timings[platform] ||= { count: 0, seconds: 0.0 }
    RUNS.times do
      start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      repeated = @planner.call(platform: platform, configuration: text, complete: true)
      timing[:seconds] += Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
      timing[:count] += 1
      @validation[:errors] += 1 unless repeated.to_h == original.to_h
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    raise BackupVerification::InvalidInput unless ARGV.size.between?(1, 2)
    policy = begin
      ARGV[1] ? Baseline::Policy.load(ARGV[1]) : Baseline::Policy.default
    rescue ArgumentError
      raise BackupVerification::InvalidInput
    end
    report = BackupVerification.new(ARGV.first, policy).call
    puts JSON.generate(report)
    exit 1 if report[:validation].values.any?(&:positive?)
  rescue BackupVerification::InvalidInput, JSON::ParserError, SystemCallError, EncodingError
    warn JSON.generate(error: "invalid_backup_input")
    exit 2
  rescue StandardError
    # 命令行是最后的脱敏边界。内部错误必须非零退出，不能展开包含备份内容的异常。
    warn JSON.generate(error: "backup_verification_failed")
    exit 1
  end
end
