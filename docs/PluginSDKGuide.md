# Unbin Plugin SDK & Compatibility Guide

This guide documents the **Unbin Plugin SDK (`sdk_contract_version` `1.0.0`)**, semantic versioning rules, fail-closed permission model, provenance verification, fault isolation, and upgrade compatibility policy.

## 1. Contract Versions & Discovery

Query the live machine-readable SDK and MCP contract from any Unbin binary:

```bash
RevoReverse cli protocol-contract
RevoReverse cli capability-matrix
```

Key contract identifiers:
- `sdk_contract_version`: `1.0.0` (governed by SemVer `Major.Minor.Patch`)
- `cli_schema_version`: `1`
- `plugin_contract_version`: `1` (`UnifiedAnalysisArtifact.currentSchemaVersion`)
- `manifest_schema_version`: `unbin.plugin-manifest.v1`

## 2. Semantic Versioning & Compatibility Matrix

All built-in backends (`BackendPluginRegistry.shared`), skills (`SkillRegistry`), and external plugin manifests (`ExternalPluginManifest`) use strict `Major.Minor.Patch` SemVer (`PluginSemanticVersion`):

| Expression | Meaning | Example |
|---|---|---|
| `1.0.0` / `=1.0.0` | Exact version match | `1.0.0` matches `1.0.0` only |
| `^1.0.0` | Caret compatible within major (`>=1.0.0 <2.0.0`) | Matches `1.2.3`, rejects `2.0.0` |
| `^0.2.0` | Zero-major compatible within minor (`>=0.2.0 <0.3.0`) | Matches `0.2.5`, rejects `0.3.0` |
| `~1.0.0` | Tilde compatible within minor (`>=1.0.0 <1.1.0`) | Matches `1.0.9`, rejects `1.1.0` |
| `>=1.0.0 <2.0.0` | Explicit comparator bounds | Comma- or space-separated |

- **MAJOR** bump: breaking change to `UnifiedAnalysisArtifact`, `BackendPluginDescriptor`, or MCP JSON schema.
- **MINOR** bump: backward-compatible additive fields, new optional tools, or new format/architecture enums.
- **PATCH** bump: bug fixes, bounds hardening, or diagnostics improvements without schema breaks.

## 3. Fail-Closed Permission Model

External plugins MUST explicitly declare all capabilities in `permissions`:

- **Default read-only permissions**:
  - `read_only_binary_inspect`
  - `read_only_metadata_emit`
- **Privileged permissions (denied fail-closed under `PluginTrustPolicy.defaultPublicReadOnly`)**:
  - `shell_execution`
  - `network_access`
  - `sensitive_project_access`

Invariants enforced by `PluginProvenanceVerifier.validate`:
1. `allows_silent_escalation` MUST be `false`.
2. When `read_only` is `true`, declaring any privileged permission (`shell_execution`, `network_access`, `sensitive_project_access`) or non-empty `allowed_host_tools` is rejected fail-closed.
3. Under default policy, any privileged permission is rejected unless explicitly present in `PluginTrustPolicy.grantedPrivilegedPermissions`.
4. `entrypoint` and `provenance.artifact_relative_path` reject absolute paths, `..`, `.`, `\`, and NUL bytes.

## 4. Provenance, SHA-256 & Fault Isolation

- `provenance.expected_sha256` MUST be a 64-character lowercase/uppercase hex SHA-256 digest. When `artifactData` is provided, `ExternalPluginLoader.loadSafely` verifies the exact SHA-256 digest before accepting the plugin.
- When `PluginTrustPolicy.requireSignedProvenance == true`, v0.1 enforces non-empty even-length hex `signature_hex` (with `signature_algorithm != "unsigned"`) and requires a non-empty `trustedPublishers` allowlist containing `provenance.publisher` (full asymmetric cryptographic verification over artifact digests is deferred post-v0.1 pending public-key distribution).
- `ExternalPluginLoader.loadSafely` executes manifest decoding and validation inside an isolated error boundary (`PluginValidationReport`), returning `accepted: false` and `isolatedFault` instead of throwing unhandled exceptions into the workbench.

## 5. Example Manifest & Upgrade Checklist

See the canonical read-only example at [`docs/examples/sample_readonly_plugin.manifest.json`](examples/sample_readonly_plugin.manifest.json).

When upgrading Unbin across SDK versions:
1. Check `RevoReverse cli protocol-contract` for `sdk_contract_version` and `plugin_contract_version`.
2. Recompute `expected_sha256` whenever plugin artifacts change (`shasum -a 256 <artifact>`).
3. Keep `compatible_unbin_sdk_version_range` bounded (`^1.0.0`) and avoid unbounded ranges for breaking major releases.
4. Re-validate all external manifests with `ExternalPluginLoader.loadSafely` after upgrade; reject and quarantine incompatible plugins cleanly without losing existing project databases.
