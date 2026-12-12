# frozen_string_literal: true

require_relative "audit"
require_relative "acl_reservations"
require_relative "remediation_planner"
require_relative "h3c/command_renderer"
require_relative "huawei/command_renderer"
require_relative "cisco_ios/command_renderer"
require_relative "cisco_nxos/command_renderer"
require_relative "palo_alto/command_renderer"
require_relative "hillstone/command_renderer"
require_relative "radware/command_renderer"

module Baseline
  # 同一次解析产生审计与修正意图，不接受另一份配置拼接既有报告。
  class Remediation
    RENDERERS = { "h3c" => H3c::CommandRenderer, "huawei" => Huawei::CommandRenderer,
      "cisco_ios" => CiscoIos::CommandRenderer, "cisco_nxos" => CiscoNxos::CommandRenderer,
      "palo_alto" => PaloAlto::CommandRenderer, "hillstone" => Hillstone::CommandRenderer, "radware" => Radware::CommandRenderer }.freeze

    # 查询的是实际生成覆盖，不将审计支持自动标记为生成支持。
    def self.capabilities(platform:)
      name = Audit.normalize_platform(platform)
      renderer = RENDERERS.fetch(name, CommandRenderer).new
      CtxParser::Immutable.copy(Audit.capabilities(platform: name).to_h do |id, capability|
        supported = capability[:status] != :unsupported && renderer.supports?(id)
        requirements = RemediationPlanner::REQUIREMENTS.fetch(id, [ "supported_rule_handler" ])
        if supported && name == "radware"
          requirements = %w[complete_native_ntp_inventory existing_enabled_ntp_service approved_named_ntp_slots approved_global_scope
            native_two_slot_capacity supported_ipv4_slot_attributes preserved_passing_minimum]
        elsif supported && name == "cisco_nxos" && NxosAaaSchema::IDS.key?(id)
          requirements = %w[native_management_method_syntax_profile approved_ordered_native_methods resolved_native_management_method_scope
            resolved_management_login_roles local_fallback_access_verified management_consumers_verified stable_approved_tacacs_endpoints
            existing_enabled_tacacs_feature_for_remote_methods existing_tacacs_endpoint_keys_for_remote_methods tacacs_peer_compatibility_verified_for_remote_methods]
          requirements << "local_fallback_on_error_for_remote_authentication" if NxosAaaSchema::IDS[id] == "authentication"
        elsif supported && name == "cisco_nxos" && id == "ssh.vty_ssh_only"
          requirements = %w[complete_configuration existing_ssh_service explicit_native_telnet_feature_state]
        elsif supported && name == "cisco_nxos" && id == "services.disabled"
          requirements = %w[existing_ssh_service_for_telnet_removal compatible_management_transport_policy]
        elsif supported && id == "ssh.vty_aaa"
          requirements = AaaChainSchema::APPROVALS + %w[vty_ranges complete_matching_vty_scope existing_approved_management_method_chain
            exact_existing_methods_including_local_case resolved_management_login_roles known_vty_authentication_and_protocols]
          requirements += name == "h3c" ? [ "temporary_vty_protocol_rebind_approved_for_inherited_protocol_changes" ] : [ "existing_shared_tacacs_key_for_remote_roles" ]
        elsif supported && AaaChainSchema::IDS.key?(id)
          requirements = AaaChainSchema::APPROVALS + %w[resolved_selected_management_domain stable_approved_tacacs_endpoints existing_scheme_role_key]
        elsif supported && id == "ntp.authentication"
          requirements = %w[known_ntp_authentication_state resolved_ntp_authentication_consumers ntp_peer_key_compatibility_verified
            complete_final_ntp_key_references existing_ntp_key_material]
          requirements += %w[known_trusted_ntp_keys native_ntp_syntax_profile ntp_association_recreation_approved_for_existing_associations] if renderer.authentication_precedes_associations?
        elsif supported && id == "snmp.enabled"
          requirements = %w[complete_native_snmp_service_state existing_snmp_access_verified_for_enable resolved_existing_snmp_access
            existing_snmp_principals_and_material_for_enable projected_snmp_policy_compliance]
        elsif supported && id == "snmp.versions"
          requirements = [ "existing_v3_access_verified", "snmp_v3_group_reference", "existing_enabled_snmp_v3" ]
        elsif capability[:status] != :unsupported && id == "snmp.write_enabled"
          requirements = SnmpPermissionRemediation::REQUIREMENTS
          if supported
            requirements += %w[group_migrations fresh_snmp_group_identities complete_matching_snmp_users snmp_group_migration_verified native_snmp_permission_syntax_profile available_snmp_group_slots]
            requirements += name == "h3c" ? [ "snmp_user_material_provisioning_for_populated_groups" ] : [ "snmp_user_group_transition_verified_for_populated_groups" ]
          end
        elsif supported && SnmpAccessRemediation::IDS.include?(id)
          requirements = [ "fresh_acl_identity", "approved_access_limits", "global_acl_support_evidence", "explicit_targets_for_unbound_principals" ]
        elsif supported && AccessRemediation::IDS.include?(id)
          requirements = [ "fresh_acl_identity", "approved_access_limits", "access_targets_for_initial_binding", "resolved_endpoint_protocol_permissions" ]
          requirements += [ "vrf_scope_for_initial_binding" ] if name == "cisco_ios"
        elsif supported && SyslogRemediation::IDS.include?(id)
          requirements = [ "approved_syslog_targets", "maximum_targets_for_additions" ]
          requirements += [ "managed_scopes" ] if id == "syslog.destinations"
          if name == "palo_alto"
            requirements = %w[approved_syslog_server_and_profile_names managed_scopes resolved_syslog_reference_inventory
              explicit_native_server_parameters preserved_profile_references syslog_tls_peer_compatibility_verified_for_tls_endpoint_changes]
            requirements += %w[approved_binding_migrations_for_reference_changes complete_shared_consumer_scope_for_migrations] if id == "syslog.destinations"
          end
        elsif supported && renderer.source_requires_associations?(id)
          requirements = %w[approved_ntp_associations managed_scopes resolved_ntp_inventory]
        elsif supported && NtpRemediation::IDS.include?(id)
          requirements = [ "approved_ntp_associations", "maximum_targets_for_net_additions", "authentication_dependencies" ]
          requirements += %w[managed_scopes ntp_peer_key_compatibility_verified known_trusted_ntp_key] if id == "ntp.associations"
          if name == "palo_alto"
            requirements = %w[approved_ntp_slot_identities managed_scopes explicit_authentication_for_new_slots
              ntp_peer_key_compatibility_verified_for_authenticated_address_changes]
          elsif name == "hillstone"
            requirements = %w[approved_ntp_associations managed_scopes native_global_address_identity native_three_server_capacity
              ntp_peer_key_compatibility_verified_for_new_or_rerouted_key_references existing_ntp_key_material]
          end
        elsif supported && TacacsRemediation::IDS.include?(id)
          requirements = %w[approved_tacacs_endpoints managed_scopes syntax_profile local_fallback_access_verified
            tacacs_key_compatibility_verified existing_scheme_role_key preserved_domain_references maximum_targets_for_net_additions]
        elsif capability[:status] != :unsupported && AuthenticationRemediation::ROLES.key?(id) && %w[h3c huawei].include?(name)
          requirements = AuthenticationRemediation.requirements_for(id)
        end
        reason = if capability[:status] != :unsupported && CredentialRemediation::IDS.include?(id)
          id == "credentials.storage" ? :credential_rotation_required : :credential_strength_verification_required
        elsif capability[:status] != :unsupported && id == "snmp.write_enabled"
          :snmp_permission_approval_required
        elsif capability[:status] != :unsupported && id == "tacacs.keys" && %w[h3c huawei].include?(name)
          :credential_material_required
        elsif capability[:status] != :unsupported && AuthenticationRemediation::ROLES.key?(id) && %w[h3c huawei].include?(name)
          :authentication_chain_approval_required
        else
          supported ? nil : capability[:reason] || :remediation_unmodeled
        end
        [ id, { status: supported ? :conditional : :unsupported,
          reason: reason,
          requirements: requirements, prerequisites: renderer.prerequisites(id) } ]
      end)
    end

    # 审计与规划器共用同一冻结策略。
    def initialize(policy:)
      @policy = policy
      @audit = Audit.new(policy: policy)
    end

    # 只生成审核产物，不读取文件、访问设备或提交配置。
    def call(configuration:, platform:, complete: false, context: {})
      snapshot = configuration.is_a?(String) ? configuration.dup.freeze : configuration
      audit = @audit.call(configuration: snapshot, platform: platform, complete: complete, context: context)
      renderer = RENDERERS.fetch(audit.configuration.platform, CommandRenderer).new
      identifiers = @policy.rules.select(&:enabled?).flat_map { |rule| rule.remediation.fetch("access_targets", []).map { |target| target.fetch("acl") } }
      reserved = audit.configuration.complete? ? AclReservations.from(configuration: snapshot, identifiers: identifiers) : nil
      RemediationPlanner.new(policy: @policy, renderer: renderer, reserved_acl_identifiers: reserved).call(audit)
    end

    # 不在调试输出中展示策略值或配置内容。
    def inspect = "#<#{self.class}>"
  end
end
