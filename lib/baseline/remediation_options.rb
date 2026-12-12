# frozen_string_literal: true

require "ctx_parser/immutable"
require_relative "access_approval"
require_relative "syslog_reference_schema"
require_relative "snmp_group_migration_schema"
require_relative "aaa_chain_schema"
require_relative "nxos_aaa_schema"
require_relative "vty_authentication_schema"

module Baseline
  # 每条规则只接受本领域有明确含义的修正参数。带 profile 的复杂批准交给对应领域校验。
  module RemediationOptions
    FIELDS = CtxParser::Immutable.copy({
      "snmp.enabled" => %w[existing_snmp_access_verified],
      "snmp.versions" => %w[existing_v3_access_verified],
      "snmp.write_enabled" => %w[group_migrations syntax_profile snmp_group_migration_verified snmp_user_group_transition_verified available_group_slots],
      "snmp.acl_bound" => %w[access_targets global_acl_supported],
      "snmp.acl_restricted" => %w[access_targets global_acl_supported],
      "snmp.sources" => %w[access_targets global_acl_supported],
      "management.acl_bound" => %w[access_targets],
      "management.acl_restricted" => %w[access_targets],
      "management.sources" => %w[access_targets],
      "ntp.authentication" => %w[ntp_peer_key_compatibility_verified ntp_association_recreation_approved syntax_profile],
      "ntp.associations" => %w[maximum_targets order ntp_peer_key_compatibility_verified],
      "ntp.minimum_servers" => %w[maximum_targets order],
      "ntp.servers" => %w[maximum_targets order],
      "syslog.destinations" => %w[maximum_targets order syslog_tls_peer_compatibility_verified binding_migrations],
      "syslog.minimum_servers" => %w[maximum_targets order],
      "syslog.servers" => %w[maximum_targets order],
      "tacacs.endpoints" => %w[maximum_targets order syntax_profile local_fallback_access_verified tacacs_key_compatibility_verified]
    })
    APPROVAL_FLAGS = %w[ntp_peer_key_compatibility_verified local_fallback_access_verified temporary_vty_protocol_rebind_approved
      management_consumers_verified tacacs_peer_compatibility_verified tacacs_key_compatibility_verified syslog_tls_peer_compatibility_verified
      ntp_association_recreation_approved snmp_group_migration_verified snmp_user_group_transition_verified].freeze
    LIMITS = { "maximum_targets" => 1..65_535, "available_group_slots" => 0..65_535 }.freeze

    def self.validate!(id, options)
      return if options == {}
      unless options.is_a?(Hash) && (options.keys - allowed_fields(id, options["syntax_profile"])).empty? && valid_limits?(options)
        raise ArgumentError, "Invalid baseline remediation options"
      end
      valid_profile = !options.key?("syntax_profile") || syntax_profiles(id).include?(options["syntax_profile"])
      unless valid_profile && boolean_flags?(options, APPROVAL_FLAGS)
        raise ArgumentError, "Invalid baseline remediation approval"
      end
      AccessApproval.validate!(options["access_targets"], domain: id.start_with?("snmp.") ? :snmp : :management) if options.key?("access_targets")
      SyslogReferenceSchema.validate_migrations!(options["binding_migrations"]) if options.key?("binding_migrations")
      SnmpGroupMigrationSchema.validate_approvals!(options["group_migrations"]) if options.key?("group_migrations")
      validate_authentication!(id, options) if NxosAaaSchema::IDS.key?(id)
    end

    def self.allowed_fields(id, profile)
      return FIELDS.fetch(id, []) unless NxosAaaSchema::IDS.key?(id)

      fields = AaaChainSchema::APPROVALS
      fields |= NxosAaaSchema::APPROVALS if profile.nil? || profile == "nxos"
      fields += %w[vty_ranges temporary_vty_protocol_rebind_approved] if id == "ssh.vty_aaa"
      fields
    end

    def self.valid_limits?(options)
      return false unless boolean_flags?(options, %w[global_acl_supported existing_snmp_access_verified existing_v3_access_verified])
      return false if options.key?("order") && !%w[add_before_remove remove_before_add].include?(options["order"])

      LIMITS.all? do |field, range|
        !options.key?(field) || options[field].is_a?(Integer) && range.cover?(options[field])
      end
    end

    def self.boolean_flags?(options, flags)
      flags.all? { |field| !options.key?(field) || [ true, false ].include?(options[field]) }
    end

    def self.syntax_profiles(id)
      case id
      when "ntp.authentication" then %w[comware_legacy comware7 vrp_s_series]
      when "snmp.write_enabled" then SnmpGroupMigrationSchema::PROFILES
      when "ssh.vty_aaa" then VtyAuthenticationSchema::PROFILES.keys + [ "nxos" ]
      when *AaaChainSchema::IDS.keys then %w[comware7 nxos]
      else [ "comware7" ]
      end
    end

    def self.validate_authentication!(id, options)
      if options["syntax_profile"] == "nxos"
        NxosAaaSchema.validate_approval!(options, id: id)
      else
        AaaChainSchema.validate_approval!(options)
      end
      if options.key?("vty_ranges") && !VtyAuthenticationSchema.ranges?(options["vty_ranges"], syntax_profile: options["syntax_profile"])
        raise ArgumentError, "Invalid approved VTY scope"
      end
    end

    private_class_method :allowed_fields, :valid_limits?, :boolean_flags?, :syntax_profiles, :validate_authentication!
  end
end
