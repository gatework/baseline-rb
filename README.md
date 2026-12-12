# baseline-rb

[简体中文](README-zh.md) | [Source](https://github.com/gatework/baseline-rb) | [Changelog](CHANGELOG.md)

Policy-driven configuration baseline checks for network devices. It turns previously collected configuration text into normalized facts, evaluates explicit approved values, and produces explainable compliance reports.

## Features

- Configuration adapters for H3C, Huawei, Cisco IOS/IOS-XE, Cisco NX-OS, Hillstone, Palo Alto, and Radware Alteon.
- SNMP, NTP, Syslog, SSH, management ACLs, services, credential metadata, and TACACS.
- Declarative YAML policies with host/model/site/role/vendor scopes.
- Source fingerprints, safe findings, coverage, and readable or structured reports.

## Installation

Requires **Ruby 4.0.6 or newer**. Add this line to your application's `Gemfile`:

```ruby
gem "baseline-rb", require: "baseline"
```

Then run `bundle install`, or install directly with `gem install baseline-rb`. The require path is `baseline` and the public namespace is `Baseline`; package names and Ruby namespaces are intentionally separate.

Internal runtime dependencies: [`ctx_parser`](https://github.com/gatework/ctx_parser). The gemspec declares `ctx_parser` without a version constraint for the shared configuration API. Applications should commit their own `Gemfile.lock` to make deployments reproducible. No Rails boot or sibling checkout paths are required.

Release artifacts and checksums are available from [GitHub Releases](https://github.com/gatework/baseline-rb/releases). Check [RubyGems](https://rubygems.org/gems/baseline-rb) for published versions.

## Offline example

From a development checkout after installing dependencies:

```sh
bundle exec ruby examples/offline.rb
```

The example uses synthetic data and performs no network access:

```ruby
require "baseline"

# 批准值独立于本例的合成配置声明。
policy = Baseline::Policy.new(
  "version" => 1,
  "checks" => { "ssh.enabled" => { "expected" => true, "severity" => "high" } }
)
report = Baseline::Audit.new(policy: policy).call(
  configuration: "sysname EXAMPLE-SWITCH\nssh server enable\nreturn\n",
  platform: :h3c,
  complete: true,
  context: { host: "192.0.2.10" }
)
puts report.to_text
# 仅检查显式选择的 SSH 配置项；不据此判断设备可达性。
```

## Public contract and limits

When upgrading to 0.10.0, load existing policies with `Baseline::Policy.load` to check resource-specific scopes and VTY ranges. `Report#evidence` and `Report#configuration` return the same normalized evidence. JSON reports retain the `configuration` key. See the [upgrade notes](CHANGELOG.md#0100-2026-12-12) for changes to internal renderers and error handling.

`Policy.new(definition)`, `Policy.load(path)`, and `Policy.default` construct validated policies. `Audit.new(policy:).call(configuration:, platform:, complete: false, context: {})` returns a `Report` with `to_text`, `to_h`, `summary`, and `compliant?`. The bundled [policy.yml](policy.yml) is a starting point; organization-specific approved values are intentionally unset.

Checks use `pass`, `fail`, `unknown`, and `not_applicable`. Missing approved values and unsupported syntax remain unknown. Partial input can preserve independently proven violations but cannot prove compliance. Configuration cannot prove reachability, NTP synchronization, or an authentication server being available.

Management-source checks currently model supported IPv4 ACL semantics. PAN-OS input is a local complete `set` export, not XML or expanded Panorama templates. Password ciphertext is never decrypted or used to claim strength. Raw configuration and secrets must not enter report storage.

The library performs no device access, backup collection, remediation execution, or database writes. Motor persistence and `Baseline::Check` belong to the host application.

`Evidence#resources` exposes immutable syslog, NTP, and TACACS objects with vendor identities, scopes, options, and source lines. `ConfigurationResource#complete?` describes understood object syntax; it does not establish input completeness, active references, or compliance. Unsupported options are excluded from resource data.

`Remediation.new(policy:).call(configuration:, platform:, complete: false, context: {})` returns a manual-review plan with its audit, per-check results, operations, steps, configuration commands, and serialization. Statuses are `noop/ready/partial/blocked`; unresolved checks remain visible. Commands never execute or save configuration. Rendering includes conditional native object, ACL, SNMP, service and authentication-chain corrections; support varies by platform and profile. The [all-metric matrix](docs/metric-coverage.md) lists every audit and generation capability, prerequisite and remaining gap. `Remediation.capabilities(platform:)` reports actual command coverage separately from parsing capabilities. See [the offline example](examples/remediation.rb).

`plan.review` separates unexecuted configuration-inspection entrypoints, manual persistence hints, runtime checks and rollback intentions from `configuration_commands`. PAN-OS candidate inspection requires a separate running-config re-audit after manual commit; its native output is not automatically a complete set-format audit input. Huawei commit/persistence behavior requires a target-version decision. Known nonsecret inverse intentions remain typed and linked to their original operations, but have no executable rollback commands: collect a fresh snapshot, reapprove dependencies/capacity and recheck the baseline first. Recovery involving authentication, material or unmodelled restoration remains explicitly manual. See the [review contract](docs/baseline-metrics.md).

Optional `syslog.destinations`, `ntp.associations`, and `tacacs.endpoints` rules compare arrays of objects containing `identity`, `scope`, and optional `attributes`. Only declared attributes are managed. `managed_scopes` explicitly enables detection of unwanted objects within those scopes; omitting it checks approved objects and attributes without treating unrelated objects as unwanted. Unverified attribute defaults remain unknown. The default policy retains its original 30 checks; these three object rules require explicit approval data.

H3C syslog plans can add/remove destinations and replace attributes while retaining unmanaged options and checking related server-count/address constraints. Structured changes require explicit managed scopes. Net additions require verified device capacity in the rule's `remediation.maximum_targets`; a pure swap may use observed occupancy as a conservative capacity lower bound and remove wrong targets first. Plans expose the capacity source and ordering. `remediation.order: remove_before_add` explicitly prioritizes removal. No generated command is executed by this library.

Additional syslog renderers support a verified subset of Huawei domain/VPN targets, IOS transport/port targets, NX-OS severity/facility/VRF targets, and StoneOS transport/port event/config category targets. Unknown native options block an entire metric's operations before any command is exposed. NX-OS port extensions, IOS parallel transport identity, and PAN-OS target changes remain unsupported by these renderers.

NTP target planning supports modelled server/peer objects on H3C, Huawei, IOS, and NX-OS. Legacy server-list rules retain peer associations; structured association rules explicitly manage their declared scopes. Server counts and approved addresses constrain the same projected configuration. Existing key references may be retained, but a new key ID does not establish key material. Authentication requirements block unauthenticated additions; new material and trust provisioning remain manual prerequisites. H3C, Huawei and StoneOS can plan global authentication transitions with complete consumer evidence and explicit external peer verification. Comware/VRP enablement additionally requires approval of temporary association withdrawal/recreation and a compatible native syntax profile. See the [manual review example](examples/remediation_ntp_authentication_switch.rb) and [authentication contract](docs/baseline-metrics.md).

VTY protocol narrowing is available for non-overlapping H3C/Huawei/IOS ranges when SSH enable evidence exists. NX-OS uses the native global Telnet feature control with known SSH-enabled and Telnet-enabled evidence; it does not emit IOS line commands. See the [native example](examples/remediation_nxos_vty.rb). H3C/Huawei additionally require explicit compatible authentication in each edited range (scheme/aaa); inherited authentication alone blocks generation because range protocol edits can change its effective behavior. Authentication and ACL commands are preserved. Explicit approved SSH shutdowns are supported for H3C/Huawei/NX-OS and marked high risk. Conflicting SSH-only and SSH-disabled requirements block changes. SSH key provisioning and selecting new authentication chains remain unresolved prerequisites, not silently generated defaults.

H3C SNMP version narrowing only disables unapproved versions. It requires existing enabled v3, authPriv users with resolved group references, and `remediation: {existing_v3_access_verified: true}` on the `snmp.versions` rule. This records manual verification of a working v3 management path; backups cannot establish it. User/group withdrawal evidence blocks generation until fully modelled. Operations are high risk, retain users/communities/ACLs, and neither provision v3 users nor remove all active versions. Other vendors and complete SNMP permission/authentication correction remain pending.

IPv4 management ACL planning creates fresh ACLs before rebinding H3C `line vty`, Huawei `user-interface vty`, and IOS `line vty` ranges. H3C/Huawei use basic ACL numbers 2000–2999; IOS uses standard ACL numbers 1–99/1300–1999 or names beginning with a letter and passing the library token whitelist (at most 253 bytes). Supply approved `management.sources` limits and `remediation.access_targets`; initial bindings also require explicit `sources`. IOS preserves existing `vrf-also`; initial bindings require a boolean `vrf_also` approval, and source tightening cannot change an existing VRF scope.

Existing access is intersected with approved limits; explicit targets cannot expand it. A proposed ACL identity occurring anywhere in the same input is conservatively occupied, including unmodelled commands, comments, and banners; numeric matches recognize leading zeros. Old ACLs and their SNMP/business references remain untouched. Empty intersections require explicit `sources: []`. Unresolved evidence, overlapping ranges, and unrepresentable protocol/port differences block the metric. NX-OS/firewalls, IPv6, legacy H3C `user-interface`, and complex ACL rendering remain pending. See the [example](examples/remediation_access.rb).

H3C SNMP source planning can create a fresh basic ACL and bind it with `snmp-agent acl`, retaining communities, users, groups, and tighter per-principal ACLs. Supply `snmp.sources` limits and `remediation.access_targets` with `{endpoint: "snmp.global", acl: "2005"}`; unbound principals also require explicit `sources`. If the backup has no global command evidence, `global_acl_supported: true` must confirm firmware support. Existing global permissions cannot expand. Management and SNMP plans allocating the same fresh ACL on one device block each other. See the [SNMP example](examples/remediation_snmp_access.rb).

SNMP assessment now intersects H3C global/group/user ACLs, identifies communities by anonymous sequence numbers, and keeps IPv6-only ACLs separate from IPv4 controls. Completely parsed unbound principals are unrestricted; malformed/unsupported access remains unknown. H3C VACM users use their latest complete definition and credential records; Huawei split configuration remains incremental. Nonsecret group view/security definitions are retained. Explicit read-only group migrations use the guarded contract below; complete MIB-view permission modelling remains pending.

Detailed vendor behavior, historical validation notes, and Motor-only integration are preserved in [the architecture reference](docs/architecture-zh.md). Host integration examples in that reference require Motor; they are not standalone gem APIs. Motor adapters live under `backend/lib/baseline`, `backend/lib/vxlan`, and `backend/lib/wireless` in the [Motor repository](https://github.com/gatework/motor/tree/main/backend/lib).

## Domain vocabulary

`FactBuilder` assembles configuration evidence; `Policy` supplies approved values; `Evaluator` produces compliance findings. `Acl#permitted_source_networks` returns the IPv4 networks permitted by ordered rules for a protocol and destination port: `nil` means unresolved evidence, while `[]` means no permitted sources. `FactBuilder#record_credential` records safe credential attributes. Partial evidence may establish a conclusive violation, but cannot establish compliance.

Vendor-specific code lives in a vendor namespace: `Baseline::Hillstone::Parser` and `Baseline::Hillstone::Document` reside in `baseline/hillstone/`; Palo Alto uses the same layout. Platform parsers inherit shared behavior from `Baseline::Parser`, `Comware::Parser`, or `Cisco::Parser`. Load only one platform with `require "baseline/hillstone/parser"`, or load the assessment API with `require "baseline"`.

Parser helpers describe the evidence they extract: `matching_blocks`, `configured_values`, `last_configured_value`, `configured_state`, and `parse_acl_source_network`. SNMP write permission uses the policy key `snmp.write_enabled` (`expected: false` to prohibit writes). Update custom policies that used `snmp.read_only`; old class names and rule keys have no compatibility aliases.

Context accepts string or symbol keys, but rejects duplicate keys after normalization with `ArgumentError` rather than selecting a device policy by insertion order.

`complete: true` asserts that the caller supplied the entire snapshot. Reports retain that assertion as `input_complete`, separately from parser status. A partial ordered ACL cannot prove an out-of-policy source: an unseen earlier deny may change its meaning, so the finding stays `unknown`.

## Shared vendor capabilities

All adapters follow the same management, NTP, Syslog, SNMP, and authentication pipeline and return the same `Evidence` / `Report` contracts. Cisco and Comware families share syntax where it is equivalent; native firewall endpoints use their own syntax and produce the same management-source facts. `FactBuilder` owns cross-command permission and evidence reduction; `Evaluator` does not branch on vendor.

Query implementation coverage without supplying a device configuration:

```ruby
Baseline::Audit.capabilities(platform: :stoneos)["snmp.auth_priv"]
# => { fact: "snmp.v3_auth_priv", status: :supported, reason: nil }
Baseline::Audit.capabilities(platform: :panos)["tacacs.accounting"]
# => { fact: "tacacs.accounting", status: :unsupported, reason: :platform_semantics_unresolved }
```

The deeply frozen result contains every public rule. New facts require explicit adapter capability declarations; adding a policy rule alone does not advertise implementation support. Status is `supported`, `partial`, or `unsupported`; it describes implemented evidence extraction, not runtime availability or support for every vendor release. The same platform aliases apply to queries and audits. `Audit.normalize_platform(name)` exposes the canonical platform name.

| Capability | H3C / Huawei | IOS / NX-OS | Hillstone | Palo Alto |
| --- | --- | --- | --- | --- |
| NTP servers, authentication, source | Supported | Supported | Supported | Supported |
| Syslog servers and source | Supported | Supported | Supported | Supported |
| SNMP versions, writes, v3 auth/privacy | Supported | Supported | Supported | Supported |
| IPv4 management / SNMP source ranges | Supported | Supported | Supported | Supported |
| SSH enabled | Supported | Supported | Supported | Supported |
| Explicit SSH versions and VTY checks | Supported | Supported | Unmodeled | Unmodeled |
| Credential storage and observable strength | Supported | Supported | Supported | Supported |
| TACACS servers, keys, login | Supported | Supported | Supported | Supported |
| TACACS authorization | Supported | Supported | Supported | Unmodeled |
| TACACS accounting | Supported | Supported | Unmodeled | Unmodeled |
| Disabled service set | Supported | Supported | Partial | Partial |

Hillstone service state covers Telnet, HTTP, HTTPS, and FTP; Palo Alto covers Telnet, HTTP, and HTTPS. Missing service states remain unknown. Native firewall endpoints do not provide router-style VTY facts. These checks are retained as `unknown` with `unsupported_capability` diagnostics, rather than excluded or treated as compliance. Protocol reachability and opaque password strength remain unobservable across all vendors.

Hillstone v3 extraction follows the formal group/user syntax in the [StoneOS CLI guide](https://kb.hillstonenet.com/en/wp-content/uploads/2017/11/StoneOS_CLI_User_Guide_Complete_Book_5.5R5-1.pdf): `auth-protocol` and `enc-protocol` user options, explicit group write views, and IPv4 remote hosts. Unsupported algorithms, IPv6 remote users, removals, unresolved groups, or v3 host entries without user evidence remain unknown. User security comes from configured user evidence, not the group's required security level.

## Naming and object responsibilities

Names identify the object lifecycle and the method's result or side effect. `FactBuilder` accumulates evidence and `build` returns an independent parser result; `Evidence` owns the immutable snapshot used for evaluation; `MultilineDocument` isolates multiline quoted values; `PaloAlto::CommandIndex` searches commands by token prefix. Vendor `Parser` and command-mapped names retain their domain meaning.

| Previous name | Current name | Meaning |
| --- | --- | --- |
| `Facts`, `baseline/facts` | `FactBuilder`, `baseline/fact_builder` | Mutable fact assembly |
| `Configuration`, `baseline/configuration` | `Evidence`, `baseline/evidence` | Immutable evidence snapshot |
| `QuotedDocument`, `baseline/quoted_document` | `MultilineDocument`, `baseline/multiline_document` | Multiline quoted-value boundaries |
| `PaloAlto::Statements#at` | `PaloAlto::CommandIndex#matching_prefix` | All statements with a token prefix |
| `Facts#result` | `FactBuilder#build` | Build a fresh result snapshot |
| `Facts#record` / `unknown` | `FactBuilder#record_fact` / `record_unknown_fact` | Record facts or diagnostics |
| `Facts#management` / `snmp` | `FactBuilder#record_management_access` / `record_snmp_access` | Update management or SNMP evidence |
| `Facts#direct_acl` | `FactBuilder#record_source_restriction` | Record native source ranges, without a named ACL |
| `Configuration#value` / `known?` / `scope_known?` | `Evidence#fact` / `fact_known?` / `applicability_fact_known?` | Query a fact and its evidence availability |
| `Policy#resolve_with_source` | `Policy#resolve_with_path` | Return the value, reason, and policy branch path |
| `Acl.address_range` / `network_prefixes` | `Acl.ipv4_range` / `cidrs_from_ranges` | Convert IPv4 CIDRs and integer ranges |

Internal pipeline steps use `parse_*`; writers use `record_*`; regex providers use `*_pattern`. A tristate result uses `*_state` rather than a boolean predicate, and parsing/validation helpers name what they parse. Plain established names such as `Policy`, `Rule`, `Acl`, `Credential`, `Evaluator`, `Report`, `to_h`, and `inspect` remain appropriate. Old names and require paths have no aliases. Rule IDs, fact keys, and report JSON retain their business vocabulary.

PAN-OS NTP object planning uses `ntp.associations` with `primary-ntp-server` / `secondary-ntp-server` names and explicit empty managed scope (`managed_scopes: [{}]`). Address updates preserve the slot's authentication subtree; authenticated address changes require `ntp_peer_key_compatibility_verified: true`. New slots require an explicit `authenticated: false`; creation or changes of authentication material remain blocked. Removal deletes only the approved slot and is blocked for unmodelled options or if it would erase evidence required by an enabled authentication rule. See the [offline example](examples/remediation_palo_alto_ntp.rb). Commands do not commit the candidate configuration.

StoneOS NTP supports approved server targets, per-server source/preference updates and routing moves. Declare `ntp.associations` and managed routing scopes; a common `ntp.source` value applies through those approved objects and cannot expand the scope. Native operations use global server-address identity, preserve omitted fields, and enforce the documented three-server limit. Existing key references require known material; new or rerouted references also need external peer compatibility verification. Keys and service switches are never generated; global authentication transitions follow the separate guarded contract. See the [manual review example](examples/remediation_hillstone_ntp.rb) and [StoneOS contract](docs/baseline-metrics.md).

PAN-OS `syslog.destinations` can also require typed `syslog.device`, `syslog.forwarding` and `syslog.zone` bindings. These distinguish a server definition from device-log references and shared forwarding profiles attached to local or explicit-vsys security rules. Profile, match and rule names retain case; requested `disabled`, `log_start` and `log_end` flags need explicit evidence. Filters and action payloads are not exported or interpreted as delivery proof. Unsupported references, templates or partial input remain unknown. See the [configured-reference example](examples/palo_alto_syslog_bindings.rb).

Reference changes can use explicit `remediation.binding_migrations` for existing device-log or shared forwarding matches. Declare source/destination profiles, managed scopes and final server bindings; shared matches additionally require the complete approved rule/zone consumer set. The plan adds receiver memberships before removing old memberships, preserves filters, actions and other receivers, and blocks incomplete evidence or unsafe capacity ordering. See the [manual review example](examples/remediation_palo_alto_syslog_migration.rb) and [reference contract](docs/baseline-metrics.md).

PAN-OS shared Syslog server objects now support additions, exact server removal and changed-leaf updates through named `syslog.destinations` approvals. New servers need explicit address, protocol, port, format and facility. Profile custom formats and forwarding configuration remain intact; deleting the last server of any referenced profile, including an unused forwarding definition, is blocked. Activating a dangling profile needs explicit matching bindings. SSL endpoint changes require `syslog_tls_peer_compatibility_verified: true` after external certificate/peer checks. Native capacity is four servers per profile; candidate commands must also fit approved overall capacity. See the [manual-review example](examples/remediation_palo_alto_syslog.rb). No commit or save command is generated.

## Development and tests

Name shared classes by their responsibility and use the namespace for platform context. Preserve filenames and class names that directly match device commands.

```sh
bundle install
bundle exec rake
bundle exec ruby examples/offline.rb
bundle exec rake build
```

`bundle exec rake` runs RSpec, RuboCop, and the offline examples. Tests live in `spec/`, following the existing project's RSpec convention; fixtures use synthetic or sanitized evidence. Add regression cases for successful, incomplete, unsupported, and malformed inputs when extending a parser. Offline tests do not certify all device versions or replace live integration checks.

Run `bundle exec ruby -Ilib script/benchmark.rb` for synthetic network-coverage, credential-lookup, rejected-source report, PAN-OS account parsing, fact snapshots, and shared TACACS domain-binding timings. It reports the median of three runs at two input sizes; compare revisions on the same runtime and machine.

Use the declared minimum Ruby version for compatibility checks. Document source methods and non-obvious business logic in concise Chinese, preserve public return/error contracts, and never add raw device captures or credentials to examples, fixtures, logs, or release archives.

## Release

This directory can be maintained as the independent [baseline-rb](https://github.com/gatework/baseline-rb) repository. Update `VERSION` and `CHANGELOG.md`, run the validation and build commands above, and inspect the packaged file list before tagging `vVERSION`.

CI runs tests, lint, examples, build, and an isolated installation on Linux and macOS. After CI passes on `main`, push `vVERSION` to run the release workflow. It publishes the tested Linux artifact to RubyGems and GitHub Releases, attaches `SHA256SUMS`, and verifies downloaded bytes. The GitHub `release` environment accepts a `RUBYGEMS_API_KEY` secret; without it, configure RubyGems Trusted Publishing for this repository, `release.yml`, and the `release` environment. Retry a failed publish job to reuse its CI artifact; an already published version must have identical bytes. See [release details](docs/release.md).

Publish dependency gems first. A Git tag, a successful build, or a workflow file does not establish that the gem has reached RubyGems; confirm the registry result separately. See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT. See [LICENSE](LICENSE).

Credential review plans identify unsafe-storage and observable weak-password objects in `check.details[:credentials]`, with source lines, purpose, deviations, material requirements, and consumer/recovery dependencies. Opaque strength requires external evidence rather than an assertion of weakness. SNMP authentication/privacy material remains distinct. These checks stay blocked: ordinary plans contain neither replacement secrets nor placeholder commands. Command capabilities remain unsupported and explain the manual material requirements. See the [credential example](examples/remediation_credentials.rb).

Comware/VRP TACACS key requirements retain the final key state across replacement, withdrawal, and reopened schemes. `check.details[:key_slots]` distinguishes missing H3C authentication/authorization/accounting material from Huawei shared material, associates known endpoints, and lists peer, AAA-reference, and recovery prerequisites. Malformed key state requires evidence; plans stay blocked and contain no secret commands. This models scheme-level keys, not endpoint-private-key inheritance. See the [TACACS material example](examples/remediation_tacacs.rb).

NX-OS management AAA auditing uses native global login methods, independent local error fallback and both command/config-command authorization. Sanitized `aaa.nxos` evidence preserves these distinctions; disabled TACACS and malformed final declarations cannot certify remote use. SSH defaults are modelled for complete input, while unknown product-specific Telnet defaults remain unknown. Explicit `nxos` approvals can correct default login, both authorization actions and accounting using existing verified groups/keys; native login fallback is approved separately. Console and shared objects stay unchanged. See the [offline example](examples/remediation_nxos_aaa.rb). See the [metric contract](docs/baseline-metrics.md).

Comware/VRP `aaa.bindings` describes the selected management domain's ordered methods, TACACS role/group/endpoint references, source lines, and login VTY evidence. Local fallback and `none` are separate declarations; neither proves working recovery access. TACACS usage checks share this evidence and reject stale/malformed references. Plans list concrete chain evidence and approval requirements without selecting a candidate group. Explicitly approved Comware 7 login-chain corrections can bind an existing selected domain to a verified role group with local fallback, or to an approved local alternative; endpoint changes remain separate prerequisites. Comware 7 VTY account-mode corrections also accept explicit complete range approval, preserve the existing approved method chain and effective protocols, and project requested SSH-only and TACACS-login constraints together; inherited protocol rebinding needs separate temporary-transition approval. Huawei S-series VTY corrections use `authentication-mode aaa` with an explicit `vrp_s_series` profile and complete `user-interface vty` scope, preserving the selected domain, shared schemes/templates and exact current methods, including `local-case` username matching. Both mode planners require resolved authentication, authorization and accounting roles plus external recovery verification. `aaa.bindings` retains the selected-domain view; `aaa.domain_bindings` inventories explicitly modelled domains and their shared TACACS references. Actual per-user paths, other providers and vendor bindings remain separate evidence gaps. See the [AAA review example](examples/remediation_authentication.rb).

`tacacs.endpoints` objects may declare typed `bindings: [{kind: "aaa.domain", domain: "ADMIN", role: "authentication", position: "primary", selected: true}]`. On supported Comware/VRP profiles this compares the exact domain-reference set, including unselected shared uses; `position` is method-chain preference, separate from server priority. Omitted bindings check definitions only; `[]` needs known unbound evidence. Partial/unmodelled references stay unknown, and capability entries separate binding support from object support. Current plans expose shared-reference requirements without binding-change commands. See the [binding-policy example](examples/resource_bindings.rb).


H3C `tacacs.endpoints` can generate nonsecret Comware 7 endpoint changes inside existing default-routing schemes. Declare exact role/priority targets and `managed_scopes`, and provide `syntax_profile: "comware7"`, `local_fallback_access_verified: true`, and `tacacs_key_compatibility_verified: true` only after external verification. Existing role keys are required; additions need capacity evidence. Primary addresses replace a physical slot; secondary deletion includes its address and port. Shared domain references remain unchanged. Group VPNs, private keys, ambiguous native identities, binding migrations and unsupported port transitions stay blocked. Capacity is checked throughout the transition, including the native sixteen-secondary limit; an explicit `order: "remove_before_add"` may be necessary when full. Before manually applying a reviewed plan, verify server availability and that affected authentication sessions permit removal. These are offline configuration proofs, not live authentication tests. See the [endpoint example](examples/remediation_tacacs_targets.rb).


`snmp.write_enabled: false` review plans expose known and unresolved grants in `details.permission_grants`: anonymous community ordinals, group security/view/ACL definitions where parsed, known user references, source lines and material/NMS prerequisites. Explicit `remediation.group_migrations` can create fresh read-only groups with preserved security, read/notify views and ACLs, then retire the old writable definitions. Huawei `vrp_v600` additionally requires verified group-only transitions for the complete approved user set before old groups are deleted. Comware 7 supports confirmed unused groups; populated groups still require material provisioning. Writable communities and incomplete principal/engine/context evidence block the entire permission transaction. No secret or placeholder command is generated. See the [review example](examples/remediation_snmp_permissions.rb), [migration example](examples/remediation_snmp_group_migration.rb), and [profile contract](docs/baseline-metrics.md).


Comware/VRP `ntp.key_slots` retains final nonsecret material and trusted-key state; `ntp.authentication_bindings` connects server/peer objects to those slots and the global switch. `configured_ready` means the modelled configuration prerequisites are present, not that peer material matches or time synchronization works. Replacement, withdrawal and malformed updates cannot certify stale keys. H3C key deletion clears trust; unconfirmed VRP deletion behavior stays unknown until an explicit trust declaration. Final key credentials participate in storage/strength review without retaining material. Unknown NTP material does not hide a separately proven unsafe credential.

New approved `ntp.associations` key references may reuse known trusted Comware/VRP material when `ntp_peer_key_compatibility_verified: true` records external peer verification. Numeric IDs alone remain insufficient; new material is never generated. Renderers receive verified key IDs from the planner and refuse to assume that context independently. Existing modelled key references also stay blocked if their material is missing or untrusted. Key ACLs, other vendor material profiles and native authentication/trust changes still need implementation. See the [authenticated association example](examples/remediation_ntp_authentication.rb).


Server addresses share one canonical identity in resources, resolved approvals, legacy address sets, withdrawals, reference metadata and typed operation fingerprints. IPv6 variants and ASCII DNS case variants no longer count as distinct targets or produce an add/remove pair; structured duplicate identities are rejected before planning. Named object identifiers, roles, interfaces and scopes keep their own semantics; relative and absolute DNS spellings remain distinct. No DNS lookup occurs, and IPv4-mapped IPv6 remains distinct from IPv4. Explicit unresolved NTP authentication evidence blocks new unkeyed targets. See the [address identity example](examples/address_identity.rb).

NX-OS SNMP protocol transitions preserve existing users and ACLs. Activation requires `existing_snmp_access_verified: true`, resolved access evidence and successful evaluation of the configured SNMP policy against the projected enabled state. See the [offline example](examples/remediation_nxos_snmp_service.rb).

Cisco IOS/NX-OS NTP authentication transitions require explicit peer compatibility approval, complete static consumers and existing trusted material for every final association. Approved key-reference updates precede activation. See the [offline example](examples/remediation_cisco_ntp_authentication.rb) and [metric details](docs/baseline-metrics.md).

The Radware adapter now audits native Alteon 31.x/32.x/33.x NTP slot configuration when the export includes its product/version header. It supports the three NTP and three Syslog target/object metrics plus TACACS endpoint/material audits; TACACS role checks retain their priority and terminal-scope limitations. Remaining audit gaps are explicit; conditional NTP slot generation is described below. Syslog activity requires explicit feature-logging evidence, while object audits retain configured slots separately. See the [example](examples/radware_ntp.rb) and [profile limitations](docs/baseline-metrics.md).

See the [Alteon Syslog example](examples/radware_syslog.rb) for version-gated slot transport inheritance and explicit logging prerequisites.

The [Alteon TACACS example](examples/radware_tacacs.rb) separates known server/material evidence from unresolved native authentication priority and command-role evidence.

The [Alteon management example](examples/radware_management.rb) audits SSH state and protocol-specific IPv4 source restrictions while retaining unknown runtime services. SSH/SCP switches are independent; source rows for one protocol do not restrict others. Audit coverage now models 22 metrics on this adapter, including 10 partial capabilities; remaining audit metrics and non-NTP generation stay unsupported.

The [Alteon SNMP example](examples/radware_snmp.rb) checks explicit access mode and protocol-specific IPv4 restrictions. Community strings do not establish enabled state, allowed versions or complete SNMPv3 permissions.

The [Alteon NTP correction example](examples/remediation_radware_ntp.rb) generates absolute primary/secondary slot edits from approved named objects. It requires an already enabled service, complete native inventory and safe transition order; candidate activation and saving remain manual.
