# frozen_string_literal: true

require_relative "remediation_planner"

module Baseline
  # 结合审计覆盖与命令实现，列出当前平台每个指标的审批和证据要求。
  class RemediationCapabilities
    def initialize(platform:, renderer:)
      @platform, @renderer = platform, renderer
    end

    def call(capabilities)
      CtxParser::Immutable.copy(capabilities.to_h do |id, capability|
        available = capability[:status] != :unsupported
        supported = available && @renderer.supports?(id)
        requirements = if supported
          requirements_for(id)
        elsif available && id == "snmp.write_enabled"
          SnmpPermissionRemediation::REQUIREMENTS
        elsif available && authentication_review?(id)
          AuthenticationRemediation.requirements_for(id)
        else
          default_requirements(id)
        end
        [ id, { status: supported ? :conditional : :unsupported,
          reason: reason_for(id, capability, supported),
          requirements: requirements, prerequisites: @renderer.prerequisites(id) } ]
      end)
    end

    private

    def default_requirements(id) = RemediationPlanner::REQUIREMENTS.fetch(id, [ "supported_rule_handler" ])

    def authentication_review?(id) = AuthenticationRemediation::ROLES.key?(id) && %w[h3c huawei].include?(@platform)

    def reason_for(id, capability, supported)
      return capability[:reason] || :remediation_unmodeled if capability[:status] == :unsupported
      return :credential_rotation_required if id == "credentials.storage"
      return :credential_strength_verification_required if id == "credentials.strength"
      return :snmp_permission_approval_required if id == "snmp.write_enabled"
      return :credential_material_required if id == "tacacs.keys" && %w[h3c huawei].include?(@platform)
      return :authentication_chain_approval_required if authentication_review?(id)

      supported ? nil : capability[:reason] || :remediation_unmodeled
    end

    def requirements_for(id)
      return nxos_requirements(id) if @platform == "cisco_nxos" && (NxosAaaSchema::IDS.key?(id) || %w[ssh.vty_ssh_only services.disabled].include?(id))
      return %w[approved_ntp_associations managed_scopes resolved_ntp_inventory] if @renderer.source_requires_associations?(id)

      case id
      when "ssh.vty_aaa"
        requirements = AaaChainSchema::APPROVALS + %w[vty_ranges complete_matching_vty_scope existing_approved_management_method_chain
          exact_existing_methods_including_local_case resolved_management_login_roles known_vty_authentication_and_protocols]
        requirements << (@platform == "h3c" ? "temporary_vty_protocol_rebind_approved_for_inherited_protocol_changes" : "existing_shared_tacacs_key_for_remote_roles")
      when *AaaChainSchema::IDS.keys
        AaaChainSchema::APPROVALS + %w[resolved_selected_management_domain stable_approved_tacacs_endpoints existing_scheme_role_key]
      when "ntp.authentication"
        requirements = %w[known_ntp_authentication_state resolved_ntp_authentication_consumers ntp_peer_key_compatibility_verified
          complete_final_ntp_key_references existing_ntp_key_material]
        requirements += %w[known_trusted_ntp_keys native_ntp_syntax_profile ntp_association_recreation_approved_for_existing_associations] if @renderer.authentication_precedes_associations?
        requirements
      when "snmp.enabled"
        %w[complete_native_snmp_service_state existing_snmp_access_verified_for_enable resolved_existing_snmp_access
          existing_snmp_principals_and_material_for_enable projected_snmp_policy_compliance]
      when "snmp.versions"
        %w[existing_v3_access_verified snmp_v3_group_reference existing_enabled_snmp_v3]
      when "snmp.write_enabled"
        requirements = SnmpPermissionRemediation::REQUIREMENTS + %w[group_migrations fresh_snmp_group_identities complete_matching_snmp_users
          snmp_group_migration_verified native_snmp_permission_syntax_profile available_snmp_group_slots]
        requirements << (@platform == "h3c" ? "snmp_user_material_provisioning_for_populated_groups" : "snmp_user_group_transition_verified_for_populated_groups")
      when *SnmpAccessRemediation::IDS
        %w[fresh_acl_identity approved_access_limits global_acl_support_evidence explicit_targets_for_unbound_principals]
      when *AccessRemediation::IDS
        requirements = %w[fresh_acl_identity approved_access_limits access_targets_for_initial_binding resolved_endpoint_protocol_permissions]
        requirements << "vrf_scope_for_initial_binding" if @platform == "cisco_ios"
        requirements
      when *SyslogRemediation::IDS then syslog_requirements(id)
      when *NtpRemediation::IDS then ntp_requirements(id)
      when *TacacsRemediation::IDS
        %w[approved_tacacs_endpoints managed_scopes syntax_profile local_fallback_access_verified
          tacacs_key_compatibility_verified existing_scheme_role_key preserved_domain_references maximum_targets_for_net_additions]
      else default_requirements(id)
      end
    end

    def nxos_requirements(id)
      return %w[complete_configuration existing_ssh_service explicit_native_telnet_feature_state] if id == "ssh.vty_ssh_only"
      return %w[existing_ssh_service_for_telnet_removal compatible_management_transport_policy] if id == "services.disabled"

      requirements = %w[native_management_method_syntax_profile approved_ordered_native_methods resolved_native_management_method_scope
        resolved_management_login_roles local_fallback_access_verified management_consumers_verified stable_approved_tacacs_endpoints
        existing_enabled_tacacs_feature_for_remote_methods existing_tacacs_endpoint_keys_for_remote_methods tacacs_peer_compatibility_verified_for_remote_methods]
      requirements << "local_fallback_on_error_for_remote_authentication" if NxosAaaSchema::IDS.fetch(id) == "authentication"
      requirements
    end

    def syslog_requirements(id)
      if @platform == "palo_alto"
        requirements = %w[approved_syslog_server_and_profile_names managed_scopes resolved_syslog_reference_inventory
          explicit_native_server_parameters preserved_profile_references syslog_tls_peer_compatibility_verified_for_tls_endpoint_changes]
        requirements += %w[approved_binding_migrations_for_reference_changes complete_shared_consumer_scope_for_migrations] if id == "syslog.destinations"
      else
        requirements = %w[approved_syslog_targets maximum_targets_for_additions]
        requirements << "managed_scopes" if id == "syslog.destinations"
      end
      requirements
    end

    def ntp_requirements(id)
      case @platform
      when "radware"
        %w[complete_native_ntp_inventory existing_enabled_ntp_service approved_named_ntp_slots approved_global_scope
          native_two_slot_capacity supported_ipv4_slot_attributes preserved_passing_minimum]
      when "palo_alto"
        %w[approved_ntp_slot_identities managed_scopes explicit_authentication_for_new_slots ntp_peer_key_compatibility_verified_for_authenticated_address_changes]
      when "hillstone"
        %w[approved_ntp_associations managed_scopes native_global_address_identity native_three_server_capacity
          ntp_peer_key_compatibility_verified_for_new_or_rerouted_key_references existing_ntp_key_material]
      else
        requirements = %w[approved_ntp_associations maximum_targets_for_net_additions authentication_dependencies]
        requirements += %w[managed_scopes ntp_peer_key_compatibility_verified known_trusted_ntp_key] if id == "ntp.associations"
        requirements
      end
    end
  end
end
