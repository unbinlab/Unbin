# Security Policy

## Scope & Execution Boundaries

Unbin is a local-first reverse engineering workbench designed to inspect untrusted binaries safely:

1. **Default Non-Execution**: Importing or statically analyzing Mach-O, `.app`, `.ipa`, `.asar`, `.apk`, or `.dex` targets does **not** execute the target binary or embedded scripts.
2. **Explicit Authorization Gates**: Any dynamic execution, differential verification, or remote AI model request requires explicit user authorization and fails closed when authorization is missing, expired, or ambiguous.
3. **Read-Only MCP/CLI Mode**: The local MCP server (`RevoReverse mcp`) and CLI (`RevoReverse cli`) expose strictly read-only inspection tools, enforce target path isolation, and refuse path traversal or unapproved writes.
4. **Prompt Injection Isolation**: Untrusted binary strings, symbols, and metadata passed to AI assistants are sanitized and fenced inside `<UNTRUSTED_BINARY_DATA>` boundaries, and fabricated addresses/citations are rejected by `WorkbenchClaimValidator`.

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public issue:

- Include a minimal reproducible proof of concept (e.g., malformed archive/Mach-O/ASAR/APK, path traversal payload, or prompt-injection bypass).
- Specify your macOS version, CPU architecture, and Unbin commit hash.
- Do **not** include proprietary or unauthorized third-party binaries in reports.

We aim to acknowledge reports within 72 hours and provide a fix or mitigation guidance after reproduction.
