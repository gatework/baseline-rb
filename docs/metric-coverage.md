# Baseline metric coverage

Generated from the current public capability APIs by `bundle exec ruby script/coverage.rb`. Run with `--check` to detect stale declarations in this document.

All 30 default and 3 optional metrics are listed. Audit support describes modeled evidence extraction; conditional generation requires the listed evidence and approval. Neither proves runtime behavior, firmware compatibility or full objective completion. Unsupported entries remain delivery gaps. Missing secrets and external runtime evidence require manual work.

## Audit / generation matrix

| Metric | h3c | huawei | cisco_ios | cisco_nxos | hillstone | palo_alto | radware | centec |
|---|---|---|---|---|---|---|---|---|
| snmp.enabled | supported / unsupported | supported / unsupported | supported / unsupported | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |
| snmp.versions | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| snmp.write_enabled | supported / conditional | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| snmp.auth_priv | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| snmp.acl_bound | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| snmp.acl_restricted | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| snmp.sources | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| ntp.minimum_servers | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | unsupported / unsupported |
| ntp.servers | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | unsupported / unsupported |
| ntp.authentication | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| ntp.source | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | unsupported / unsupported | unsupported / unsupported |
| syslog.minimum_servers | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | unsupported / unsupported |
| syslog.servers | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | unsupported / unsupported |
| syslog.source | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | supported / conditional | unsupported / unsupported | unsupported / unsupported |
| ssh.enabled | supported / conditional | supported / conditional | supported / unsupported | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |
| ssh.versions | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported |
| ssh.vty_ssh_only | supported / conditional | supported / conditional | supported / conditional | supported / conditional | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported |
| ssh.vty_aaa | supported / conditional | supported / conditional | supported / unsupported | supported / conditional | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported | unsupported / unsupported |
| management.acl_bound | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| management.acl_restricted | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| management.sources | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| services.disabled | supported / conditional | supported / conditional | supported / conditional | supported / conditional | partial / unsupported | partial / unsupported | partial / unsupported | unsupported / unsupported |
| credentials.storage | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| credentials.strength | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported | unsupported / unsupported |
| tacacs.minimum_servers | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |
| tacacs.servers | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |
| tacacs.login | supported / conditional | supported / unsupported | supported / unsupported | supported / conditional | supported / unsupported | supported / unsupported | partial / unsupported | unsupported / unsupported |
| tacacs.authorization | supported / conditional | supported / unsupported | supported / unsupported | supported / conditional | supported / unsupported | unsupported / unsupported | partial / unsupported | unsupported / unsupported |
| tacacs.accounting | supported / conditional | supported / unsupported | supported / unsupported | supported / conditional | unsupported / unsupported | unsupported / unsupported | partial / unsupported | unsupported / unsupported |
| tacacs.keys | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |
| syslog.destinations | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / unsupported | unsupported / unsupported |
| ntp.associations | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | supported / conditional | unsupported / unsupported |
| tacacs.endpoints | supported / conditional | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | supported / unsupported | unsupported / unsupported |

## Platform aliases

| Alias | Canonical platform |
|---|---|
| cisco_ios_xe | cisco_ios |
| comware | h3c |
| h3c_wireless | h3c |
| huawei_wireless | huawei |
| ios | cisco_ios |
| ios_xe | cisco_ios |
| iosxe | cisco_ios |
| nx_os | cisco_nxos |
| nxos | cisco_nxos |
| paloalto | palo_alto |
| pan_os | palo_alto |
| panos | palo_alto |
| stone_os | hillstone |
| stoneos | hillstone |
| vrp | huawei |

## h3c requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | - | - | existing_v3_access_verified, snmp_v3_group_reference, existing_enabled_snmp_v3 | snmp.enabled=true, snmp.v3_auth_priv=true |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition, group_migrations, fresh_snmp_group_identities, complete_matching_snmp_users, snmp_group_migration_verified, native_snmp_permission_syntax_profile, available_snmp_group_slots, snmp_user_material_provisioning_for_populated_groups | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | - | fresh_acl_identity, approved_access_limits, global_acl_support_evidence, explicit_targets_for_unbound_principals | snmp.enabled=true |
| snmp.acl_restricted | - | - | fresh_acl_identity, approved_access_limits, global_acl_support_evidence, explicit_targets_for_unbound_principals | snmp.enabled=true |
| snmp.sources | - | - | fresh_acl_identity, approved_access_limits, global_acl_support_evidence, explicit_targets_for_unbound_principals | snmp.enabled=true |
| ntp.minimum_servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.authentication | - | - | known_ntp_authentication_state, resolved_ntp_authentication_consumers, ntp_peer_key_compatibility_verified, complete_final_ntp_key_references, existing_ntp_key_material, known_trusted_ntp_keys, native_ntp_syntax_profile, ntp_association_recreation_approved_for_existing_associations | - |
| ntp.source | - | - | - | - |
| syslog.minimum_servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.source | - | - | - | - |
| ssh.enabled | - | - | existing_key_material, management_endpoint_scope | - |
| ssh.versions | - | - | - | - |
| ssh.vty_ssh_only | - | - | management_endpoint_scope, existing_ssh_service | ssh.enabled=true |
| ssh.vty_aaa | - | authentication_chain_approval_required | management_domain, methods, syntax_profile, local_fallback_access_verified, management_consumers_verified, tacacs_peer_compatibility_verified, vty_ranges, complete_matching_vty_scope, existing_approved_management_method_chain, exact_existing_methods_including_local_case, resolved_management_login_roles, known_vty_authentication_and_protocols, temporary_vty_protocol_rebind_approved_for_inherited_protocol_changes | - |
| management.acl_bound | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| management.acl_restricted | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| management.sources | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| services.disabled | - | - | - | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | - | approved_tacacs_endpoints, managed_scopes, syntax_profile, local_fallback_access_verified, tacacs_key_compatibility_verified, existing_scheme_role_key, preserved_domain_references, maximum_targets_for_net_additions | - |
| tacacs.servers | - | - | approved_tacacs_endpoints, managed_scopes, syntax_profile, local_fallback_access_verified, tacacs_key_compatibility_verified, existing_scheme_role_key, preserved_domain_references, maximum_targets_for_net_additions | - |
| tacacs.login | - | authentication_chain_approval_required | management_domain, methods, syntax_profile, local_fallback_access_verified, management_consumers_verified, tacacs_peer_compatibility_verified, resolved_selected_management_domain, stable_approved_tacacs_endpoints, existing_scheme_role_key | - |
| tacacs.authorization | - | authentication_chain_approval_required | management_domain, methods, syntax_profile, local_fallback_access_verified, management_consumers_verified, tacacs_peer_compatibility_verified, resolved_selected_management_domain, stable_approved_tacacs_endpoints, existing_scheme_role_key | - |
| tacacs.accounting | - | authentication_chain_approval_required | management_domain, methods, syntax_profile, local_fallback_access_verified, management_consumers_verified, tacacs_peer_compatibility_verified, resolved_selected_management_domain, stable_approved_tacacs_endpoints, existing_scheme_role_key | - |
| tacacs.keys | - | credential_material_required | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_targets, maximum_targets_for_additions, managed_scopes | - |
| ntp.associations | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies, managed_scopes, ntp_peer_key_compatibility_verified, known_trusted_ntp_key | - |
| tacacs.endpoints | - | - | approved_tacacs_endpoints, managed_scopes, syntax_profile, local_fallback_access_verified, tacacs_key_compatibility_verified, existing_scheme_role_key, preserved_domain_references, maximum_targets_for_net_additions | - |

## huawei requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | - | remediation_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition, group_migrations, fresh_snmp_group_identities, complete_matching_snmp_users, snmp_group_migration_verified, native_snmp_permission_syntax_profile, available_snmp_group_slots, snmp_user_group_transition_verified_for_populated_groups | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | remediation_unmodeled | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | - | remediation_unmodeled | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.authentication | - | - | known_ntp_authentication_state, resolved_ntp_authentication_consumers, ntp_peer_key_compatibility_verified, complete_final_ntp_key_references, existing_ntp_key_material, known_trusted_ntp_keys, native_ntp_syntax_profile, ntp_association_recreation_approved_for_existing_associations | - |
| ntp.source | - | - | - | - |
| syslog.minimum_servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.source | - | - | - | - |
| ssh.enabled | - | - | existing_key_material, management_endpoint_scope | - |
| ssh.versions | - | - | - | - |
| ssh.vty_ssh_only | - | - | management_endpoint_scope, existing_ssh_service | ssh.enabled=true |
| ssh.vty_aaa | - | authentication_chain_approval_required | management_domain, methods, syntax_profile, local_fallback_access_verified, management_consumers_verified, tacacs_peer_compatibility_verified, vty_ranges, complete_matching_vty_scope, existing_approved_management_method_chain, exact_existing_methods_including_local_case, resolved_management_login_roles, known_vty_authentication_and_protocols, existing_shared_tacacs_key_for_remote_roles | - |
| management.acl_bound | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| management.acl_restricted | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| management.sources | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions | - |
| services.disabled | - | - | - | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | - | authentication_chain_approval_required | approved_management_domain, approved_ordered_method_chain, approved_tacacs_group, local_fallback_access_verified | - |
| tacacs.authorization | - | authentication_chain_approval_required | approved_management_domain, approved_ordered_method_chain, approved_tacacs_group, local_fallback_access_verified | - |
| tacacs.accounting | - | authentication_chain_approval_required | approved_management_domain, approved_ordered_method_chain, approved_tacacs_group, local_fallback_access_verified | - |
| tacacs.keys | - | credential_material_required | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_targets, maximum_targets_for_additions, managed_scopes | - |
| ntp.associations | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies, managed_scopes, ntp_peer_key_compatibility_verified, known_trusted_ntp_key | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## cisco_ios requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | - | remediation_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | remediation_unmodeled | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | - | remediation_unmodeled | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.authentication | - | - | known_ntp_authentication_state, resolved_ntp_authentication_consumers, ntp_peer_key_compatibility_verified, complete_final_ntp_key_references, existing_ntp_key_material | - |
| ntp.source | - | - | - | - |
| syslog.minimum_servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.source | - | - | - | - |
| ssh.enabled | - | remediation_unmodeled | existing_key_material, management_endpoint_scope | - |
| ssh.versions | - | - | - | - |
| ssh.vty_ssh_only | - | - | management_endpoint_scope, existing_ssh_service | ssh.enabled=true |
| ssh.vty_aaa | - | remediation_unmodeled | approved_authentication_chain | - |
| management.acl_bound | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions, vrf_scope_for_initial_binding | - |
| management.acl_restricted | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions, vrf_scope_for_initial_binding | - |
| management.sources | - | - | fresh_acl_identity, approved_access_limits, access_targets_for_initial_binding, resolved_endpoint_protocol_permissions, vrf_scope_for_initial_binding | - |
| services.disabled | - | - | - | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | - | remediation_unmodeled | approved_authentication_chain, local_fallback_evidence | - |
| tacacs.authorization | - | remediation_unmodeled | approved_authorization_chain | - |
| tacacs.accounting | - | remediation_unmodeled | approved_accounting_chain | - |
| tacacs.keys | - | remediation_unmodeled | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_targets, maximum_targets_for_additions, managed_scopes | - |
| ntp.associations | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies, managed_scopes, ntp_peer_key_compatibility_verified, known_trusted_ntp_key | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## cisco_nxos requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | - | complete_native_snmp_service_state, existing_snmp_access_verified_for_enable, resolved_existing_snmp_access, existing_snmp_principals_and_material_for_enable, projected_snmp_policy_compliance | - |
| snmp.versions | - | remediation_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | remediation_unmodeled | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | - | remediation_unmodeled | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.servers | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies | - |
| ntp.authentication | - | - | known_ntp_authentication_state, resolved_ntp_authentication_consumers, ntp_peer_key_compatibility_verified, complete_final_ntp_key_references, existing_ntp_key_material | - |
| ntp.source | - | - | - | - |
| syslog.minimum_servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.source | - | - | - | - |
| ssh.enabled | - | - | existing_key_material, management_endpoint_scope | - |
| ssh.versions | - | remediation_unmodeled | - | - |
| ssh.vty_ssh_only | - | - | complete_configuration, existing_ssh_service, explicit_native_telnet_feature_state | ssh.enabled=true |
| ssh.vty_aaa | - | - | native_management_method_syntax_profile, approved_ordered_native_methods, resolved_native_management_method_scope, resolved_management_login_roles, local_fallback_access_verified, management_consumers_verified, stable_approved_tacacs_endpoints, existing_enabled_tacacs_feature_for_remote_methods, existing_tacacs_endpoint_keys_for_remote_methods, tacacs_peer_compatibility_verified_for_remote_methods, local_fallback_on_error_for_remote_authentication | - |
| management.acl_bound | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.acl_restricted | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| services.disabled | - | - | existing_ssh_service_for_telnet_removal, compatible_management_transport_policy | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | - | - | native_management_method_syntax_profile, approved_ordered_native_methods, resolved_native_management_method_scope, resolved_management_login_roles, local_fallback_access_verified, management_consumers_verified, stable_approved_tacacs_endpoints, existing_enabled_tacacs_feature_for_remote_methods, existing_tacacs_endpoint_keys_for_remote_methods, tacacs_peer_compatibility_verified_for_remote_methods, local_fallback_on_error_for_remote_authentication | - |
| tacacs.authorization | - | - | native_management_method_syntax_profile, approved_ordered_native_methods, resolved_native_management_method_scope, resolved_management_login_roles, local_fallback_access_verified, management_consumers_verified, stable_approved_tacacs_endpoints, existing_enabled_tacacs_feature_for_remote_methods, existing_tacacs_endpoint_keys_for_remote_methods, tacacs_peer_compatibility_verified_for_remote_methods | - |
| tacacs.accounting | - | - | native_management_method_syntax_profile, approved_ordered_native_methods, resolved_native_management_method_scope, resolved_management_login_roles, local_fallback_access_verified, management_consumers_verified, stable_approved_tacacs_endpoints, existing_enabled_tacacs_feature_for_remote_methods, existing_tacacs_endpoint_keys_for_remote_methods, tacacs_peer_compatibility_verified_for_remote_methods | - |
| tacacs.keys | - | remediation_unmodeled | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_targets, maximum_targets_for_additions, managed_scopes | - |
| ntp.associations | - | - | approved_ntp_associations, maximum_targets_for_net_additions, authentication_dependencies, managed_scopes, ntp_peer_key_compatibility_verified, known_trusted_ntp_key | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## hillstone requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | - | remediation_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | remediation_unmodeled | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | - | remediation_unmodeled | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | approved_ntp_associations, managed_scopes, native_global_address_identity, native_three_server_capacity, ntp_peer_key_compatibility_verified_for_new_or_rerouted_key_references, existing_ntp_key_material | - |
| ntp.servers | - | - | approved_ntp_associations, managed_scopes, native_global_address_identity, native_three_server_capacity, ntp_peer_key_compatibility_verified_for_new_or_rerouted_key_references, existing_ntp_key_material | - |
| ntp.authentication | - | - | known_ntp_authentication_state, resolved_ntp_authentication_consumers, ntp_peer_key_compatibility_verified, complete_final_ntp_key_references, existing_ntp_key_material | - |
| ntp.source | - | - | approved_ntp_associations, managed_scopes, resolved_ntp_inventory | - |
| syslog.minimum_servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.servers | - | - | approved_syslog_targets, maximum_targets_for_additions | - |
| syslog.source | - | remediation_unmodeled | - | - |
| ssh.enabled | - | remediation_unmodeled | existing_key_material, management_endpoint_scope | - |
| ssh.versions | ssh_version_unmodeled | ssh_version_unmodeled | - | - |
| ssh.vty_ssh_only | native_management_endpoint | native_management_endpoint | management_endpoint_scope, existing_ssh_service | - |
| ssh.vty_aaa | native_management_endpoint | native_management_endpoint | approved_authentication_chain | - |
| management.acl_bound | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.acl_restricted | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| services.disabled | service_states_partially_modeled | service_states_partially_modeled | - | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | - | remediation_unmodeled | approved_authentication_chain, local_fallback_evidence | - |
| tacacs.authorization | - | remediation_unmodeled | approved_authorization_chain | - |
| tacacs.accounting | platform_semantics_unresolved | platform_semantics_unresolved | approved_accounting_chain | - |
| tacacs.keys | - | remediation_unmodeled | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_targets, maximum_targets_for_additions, managed_scopes | - |
| ntp.associations | - | - | approved_ntp_associations, managed_scopes, native_global_address_identity, native_three_server_capacity, ntp_peer_key_compatibility_verified_for_new_or_rerouted_key_references, existing_ntp_key_material | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## palo_alto requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | - | remediation_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | - | snmp_permission_approval_required | approved_snmp_principal_permissions, verified_vendor_permission_transition | - |
| snmp.auth_priv | - | remediation_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | - | remediation_unmodeled | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | - | remediation_unmodeled | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | approved_ntp_slot_identities, managed_scopes, explicit_authentication_for_new_slots, ntp_peer_key_compatibility_verified_for_authenticated_address_changes | - |
| ntp.servers | - | - | approved_ntp_slot_identities, managed_scopes, explicit_authentication_for_new_slots, ntp_peer_key_compatibility_verified_for_authenticated_address_changes | - |
| ntp.authentication | - | remediation_unmodeled | ntp_key_reference_evidence | - |
| ntp.source | - | - | - | ntp.source_address_present=false |
| syslog.minimum_servers | - | - | approved_syslog_server_and_profile_names, managed_scopes, resolved_syslog_reference_inventory, explicit_native_server_parameters, preserved_profile_references, syslog_tls_peer_compatibility_verified_for_tls_endpoint_changes | - |
| syslog.servers | - | - | approved_syslog_server_and_profile_names, managed_scopes, resolved_syslog_reference_inventory, explicit_native_server_parameters, preserved_profile_references, syslog_tls_peer_compatibility_verified_for_tls_endpoint_changes | - |
| syslog.source | - | - | - | syslog.source_address_present=false |
| ssh.enabled | - | remediation_unmodeled | existing_key_material, management_endpoint_scope | - |
| ssh.versions | ssh_version_unmodeled | ssh_version_unmodeled | - | - |
| ssh.vty_ssh_only | native_management_endpoint | native_management_endpoint | management_endpoint_scope, existing_ssh_service | - |
| ssh.vty_aaa | native_management_endpoint | native_management_endpoint | approved_authentication_chain | - |
| management.acl_bound | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.acl_restricted | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.sources | - | remediation_unmodeled | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| services.disabled | service_states_partially_modeled | service_states_partially_modeled | - | - |
| credentials.storage | - | credential_rotation_required | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | - | credential_strength_verification_required | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | - | remediation_unmodeled | approved_authentication_chain, local_fallback_evidence | - |
| tacacs.authorization | platform_semantics_unresolved | platform_semantics_unresolved | approved_authorization_chain | - |
| tacacs.accounting | platform_semantics_unresolved | platform_semantics_unresolved | approved_accounting_chain | - |
| tacacs.keys | - | remediation_unmodeled | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | - | approved_syslog_server_and_profile_names, managed_scopes, resolved_syslog_reference_inventory, explicit_native_server_parameters, preserved_profile_references, syslog_tls_peer_compatibility_verified_for_tls_endpoint_changes, approved_binding_migrations_for_reference_changes, complete_shared_consumer_scope_for_migrations | - |
| ntp.associations | - | - | approved_ntp_slot_identities, managed_scopes, explicit_authentication_for_new_slots, ntp_peer_key_compatibility_verified_for_authenticated_address_changes | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## radware requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | - | remediation_unmodeled | snmp_endpoint_configuration | - |
| snmp.versions | alteon_capability_unmodeled | alteon_capability_unmodeled | approved_snmp_users | - |
| snmp.write_enabled | alteon_capability_unmodeled | alteon_capability_unmodeled | approved_snmp_principal_permissions | - |
| snmp.auth_priv | alteon_capability_unmodeled | alteon_capability_unmodeled | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | - | - | complete_native_ntp_inventory, existing_enabled_ntp_service, approved_named_ntp_slots, approved_global_scope, native_two_slot_capacity, supported_ipv4_slot_attributes, preserved_passing_minimum | - |
| ntp.servers | - | - | complete_native_ntp_inventory, existing_enabled_ntp_service, approved_named_ntp_slots, approved_global_scope, native_two_slot_capacity, supported_ipv4_slot_attributes, preserved_passing_minimum | - |
| ntp.authentication | alteon_capability_unmodeled | alteon_capability_unmodeled | ntp_key_reference_evidence | - |
| ntp.source | alteon_capability_unmodeled | alteon_capability_unmodeled | - | - |
| syslog.minimum_servers | - | remediation_unmodeled | approved_syslog_targets | - |
| syslog.servers | - | remediation_unmodeled | approved_syslog_destinations | - |
| syslog.source | alteon_capability_unmodeled | alteon_capability_unmodeled | - | - |
| ssh.enabled | - | remediation_unmodeled | existing_key_material, management_endpoint_scope | - |
| ssh.versions | alteon_capability_unmodeled | alteon_capability_unmodeled | - | - |
| ssh.vty_ssh_only | alteon_capability_unmodeled | alteon_capability_unmodeled | management_endpoint_scope, existing_ssh_service | - |
| ssh.vty_aaa | alteon_capability_unmodeled | alteon_capability_unmodeled | approved_authentication_chain | - |
| management.acl_bound | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.acl_restricted | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.sources | ipv4_management_protocol_scope | ipv4_management_protocol_scope | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| services.disabled | runtime_service_states_unobservable | runtime_service_states_unobservable | - | - |
| credentials.storage | alteon_capability_unmodeled | alteon_capability_unmodeled | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | alteon_capability_unmodeled | alteon_capability_unmodeled | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | - | remediation_unmodeled | approved_tacacs_targets | - |
| tacacs.servers | - | remediation_unmodeled | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | native_priority_semantics_unresolved | native_priority_semantics_unresolved | approved_authentication_chain, local_fallback_evidence | - |
| tacacs.authorization | terminal_command_scope | terminal_command_scope | approved_authorization_chain | - |
| tacacs.accounting | terminal_command_scope | terminal_command_scope | approved_accounting_chain | - |
| tacacs.keys | - | remediation_unmodeled | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | - | remediation_unmodeled | supported_resource_renderer | - |
| ntp.associations | - | - | complete_native_ntp_inventory, existing_enabled_ntp_service, approved_named_ntp_slots, approved_global_scope, native_two_slot_capacity, supported_ipv4_slot_attributes, preserved_passing_minimum | - |
| tacacs.endpoints | - | remediation_unmodeled | supported_resource_renderer, authentication_reference_evidence | - |

## centec requirements

Requirements below are capability-level prerequisites. A specific plan may report additional inventory, reference, context, policy or native-profile constraints; inspect every blocked check before execution.

| Metric | Audit reason | Generation reason | Generation requirements | Setting prerequisites |
|---|---|---|---|---|
| snmp.enabled | unsupported_platform | unsupported_platform | snmp_endpoint_configuration | - |
| snmp.versions | unsupported_platform | unsupported_platform | approved_snmp_users | - |
| snmp.write_enabled | unsupported_platform | unsupported_platform | approved_snmp_principal_permissions | - |
| snmp.auth_priv | unsupported_platform | unsupported_platform | approved_snmp_users, replacement_credential_reference | - |
| snmp.acl_bound | unsupported_platform | unsupported_platform | approved_acl_identity, shared_reference_evidence | - |
| snmp.acl_restricted | unsupported_platform | unsupported_platform | approved_access_targets, shared_reference_evidence | - |
| snmp.sources | unsupported_platform | unsupported_platform | approved_acl_identity, approved_access_targets | - |
| ntp.minimum_servers | unsupported_platform | unsupported_platform | approved_ntp_targets | - |
| ntp.servers | unsupported_platform | unsupported_platform | approved_ntp_associations | - |
| ntp.authentication | unsupported_platform | unsupported_platform | ntp_key_reference_evidence | - |
| ntp.source | unsupported_platform | unsupported_platform | - | - |
| syslog.minimum_servers | unsupported_platform | unsupported_platform | approved_syslog_targets | - |
| syslog.servers | unsupported_platform | unsupported_platform | approved_syslog_destinations | - |
| syslog.source | unsupported_platform | unsupported_platform | - | - |
| ssh.enabled | unsupported_platform | unsupported_platform | existing_key_material, management_endpoint_scope | - |
| ssh.versions | unsupported_platform | unsupported_platform | - | - |
| ssh.vty_ssh_only | unsupported_platform | unsupported_platform | management_endpoint_scope, existing_ssh_service | - |
| ssh.vty_aaa | unsupported_platform | unsupported_platform | approved_authentication_chain | - |
| management.acl_bound | unsupported_platform | unsupported_platform | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.acl_restricted | unsupported_platform | unsupported_platform | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| management.sources | unsupported_platform | unsupported_platform | approved_acl_identity, approved_access_targets, shared_reference_evidence | - |
| services.disabled | unsupported_platform | unsupported_platform | - | - |
| credentials.storage | unsupported_platform | unsupported_platform | credential_object_evidence, approved_replacement_credential, supported_protected_storage_format, manual_rotation_procedure | - |
| credentials.strength | unsupported_platform | unsupported_platform | credential_object_evidence, external_password_strength_evidence, approved_replacement_for_observed_weak_passwords, manual_rotation_procedure | - |
| tacacs.minimum_servers | unsupported_platform | unsupported_platform | approved_tacacs_targets | - |
| tacacs.servers | unsupported_platform | unsupported_platform | approved_tacacs_endpoints, authentication_reference_evidence | - |
| tacacs.login | unsupported_platform | unsupported_platform | approved_authentication_chain, local_fallback_evidence | - |
| tacacs.authorization | unsupported_platform | unsupported_platform | approved_authorization_chain | - |
| tacacs.accounting | unsupported_platform | unsupported_platform | approved_accounting_chain | - |
| tacacs.keys | unsupported_platform | unsupported_platform | approved_tacacs_scheme, approved_tacacs_key_material, authentication_reference_evidence, local_fallback_access_verified | - |
| syslog.destinations | unsupported_platform | unsupported_platform | supported_resource_renderer | - |
| ntp.associations | unsupported_platform | unsupported_platform | supported_resource_renderer | - |
| tacacs.endpoints | unsupported_platform | unsupported_platform | supported_resource_renderer, authentication_reference_evidence | - |
