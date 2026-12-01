import Foundation

// MARK: - Unbin Read-Only MCP Tool Schemas

extension WorkbenchMCPServer {
    static func toolDefinitions() -> [[String: Any]] {
        protocolAndCapabilityToolDefinitions()
            + targetAndQueryToolDefinitions()
            + staticAndPackageToolDefinitions()
            + feasibilityAndDeliveryToolDefinitions()
    }

    private static var readOnlyToolAnnotations: [String: Any] {
        [
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        ]
    }

    private static var targetIDProperty: [String: Any] {
        [
            "type": "string",
            "description": "Registered target identifier from unbin_list_targets. Optional when exactly one target is loaded."
        ]
    }

    private static func makeToolSchema(
        name: String,
        description: String,
        properties: [String: Any],
        required: [String] = []
    ) -> [String: Any] {
        var schema: [String: Any] = [
            "type": "object",
            "properties": properties,
            "additionalProperties": false
        ]
        if !required.isEmpty {
            schema["required"] = required
        }
        return [
            "name": name,
            "description": description,
            "inputSchema": schema,
            "annotations": readOnlyToolAnnotations
        ]
    }

    private static func protocolAndCapabilityToolDefinitions() -> [[String: Any]] {
        [
            makeToolSchema(
                name: "unbin_server_info",
                description: "Discover Unbin read-only MCP server capabilities, schema version, supported protocol versions, and permission semantics.",
                properties: [:]
            ),
            makeToolSchema(
                name: "unbin_protocol_contract",
                description: "Return the frozen MCP/CLI/SDK/Plugin protocol contract, least-privilege invariants, untrusted-data isolation guarantees, and registered backend plugin descriptors.",
                properties: [:]
            ),
            makeToolSchema(
                name: "unbin_isolate_untrusted_excerpt",
                description: "Wrap untrusted binary text (strings, symbols, pseudocode) in an escaped <UNTRUSTED_BINARY_DATA> fence and report detected prompt-injection patterns.",
                properties: [
                    "text": ["type": "string", "description": "Untrusted text extracted from a binary artifact."],
                    "source": ["type": "string", "description": "Source label (e.g. string_table, pseudocode, symbol)."]
                ],
                required: ["text"]
            ),
            makeToolSchema(
                name: "unbin_list_ai_provider_capabilities",
                description: "List registered unified AI provider adapters, their deployment scopes, auth modes, structured output support, and remote authorization requirements (zero secrets, zero network calls).",
                properties: [:]
            )
        ]
    }

    private static func targetAndQueryToolDefinitions() -> [[String: Any]] {
        [
            makeToolSchema(
                name: "unbin_list_targets",
                description: "List all isolated read-only targets registered in this MCP/CLI session.",
                properties: [:]
            ),
            makeToolSchema(
                name: "unbin_get_target_overview",
                description: "Get target format, architecture, SHA-256, function/string counts, and backend availability.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_search_functions",
                description: "Search and paginate functions by name, address, signature, or user annotation.",
                properties: [
                    "target_id": targetIDProperty,
                    "query": ["type": "string", "description": "Case-insensitive substring filter."],
                    "filter": ["type": "string", "enum": ["all", "decompiled", "thunk", "nonThunk"], "description": "Function category filter."],
                    "offset": ["type": "integer", "minimum": 0, "description": "Pagination offset."],
                    "limit": ["type": "integer", "minimum": 1, "maximum": WorkbenchQueryService.maxPageSize, "description": "Page size (max 200)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_get_function_detail",
                description: "Fetch function metadata, callers/callees, and bounded decompiled pseudocode by entry address.",
                properties: [
                    "target_id": targetIDProperty,
                    "entry_address": ["type": "string", "description": "Function entry address (e.g. 0x100003f40)."],
                    "include_pseudocode": ["type": "boolean", "description": "Whether to include decompiled pseudocode (default true)."],
                    "max_chars": ["type": "integer", "minimum": 0, "maximum": WorkbenchQueryService.maxPseudocodeChars, "description": "Maximum pseudocode characters to return."]
                ],
                required: ["entry_address"]
            ),
            makeToolSchema(
                name: "unbin_search_strings",
                description: "Search and paginate extracted binary strings and their referencing functions.",
                properties: [
                    "target_id": targetIDProperty,
                    "query": ["type": "string", "description": "Case-insensitive substring filter."],
                    "offset": ["type": "integer", "minimum": 0],
                    "limit": ["type": "integer", "minimum": 1, "maximum": WorkbenchQueryService.maxPageSize]
                ]
            ),
            makeToolSchema(
                name: "unbin_get_call_graph",
                description: "Traverse bounded callers/callees call graph starting from a function entry address.",
                properties: [
                    "target_id": targetIDProperty,
                    "entry_address": ["type": "string", "description": "Root function entry address."],
                    "direction": ["type": "string", "enum": ["callers", "callees", "both"]],
                    "depth": ["type": "integer", "minimum": 1, "maximum": 2],
                    "limit": ["type": "integer", "minimum": 1, "maximum": WorkbenchQueryService.maxPageSize]
                ],
                required: ["entry_address"]
            ),
            makeToolSchema(
                name: "unbin_correlate_macho_evidence",
                description: "Correlate Mach-O metadata (ObjC classes/categories/protocols/methods, Swift types, load commands, entitlements, Info.plist) to Ghidra functions.",
                properties: ["target_id": targetIDProperty]
            )
        ]
    }

    private static func staticAndPackageToolDefinitions() -> [[String: Any]] {
        [
            makeToolSchema(
                name: "unbin_inspect_static_facts",
                description: "Inspect read-only static binary facts (Mach-O, IPA, Electron ASAR, Android APK/DEX) without executing the target.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_inspect_package_format",
                description: "Inspect Electron (.asar) or Android (.apk/.dex) package details including IPC channels, security flags, manifest, DEX tables, missing dependencies, and support boundaries.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_analyze_electron_modules",
                description: "Analyze an Electron (.asar) target's JS/TS module import/export graph, source-map recoverability, native .node addons, and opaque bytecode boundaries without executing target code.",
                properties: ["target_id": targetIDProperty]
            )
        ]
    }

    private static func feasibilityAndDeliveryToolDefinitions() -> [[String: Any]] {
        [
            makeToolSchema(
                name: "unbin_get_capability_matrix",
                description: "Return Unbin's honest format/architecture/host/backend capability matrix and registered read-only backend plugin descriptors.",
                properties: [:]
            ),
            makeToolSchema(
                name: "unbin_evaluate_cross_build_feasibility",
                description: "Evaluate static, source candidate, isolated cross-build, and behavioral verification feasibility for a native format/architecture on the current host without executing any target.",
                properties: [
                    "format": ["type": "string", "enum": ["macho", "elf", "pe_coff"], "description": "Target binary format."],
                    "architecture": ["type": "string", "description": "Target CPU architecture (e.g. arm64, x86_64, x86, arm32, armv7)."]
                ],
                required: ["format", "architecture"]
            ),
            makeToolSchema(
                name: "unbin_inspect_source_delivery_plan",
                description: "Inspect the multi-language sourcecode.zip delivery plan (language, full/partial/static-only status, build environment, unresolved dependencies, bounded verification) for a registered target without writing files.",
                properties: [
                    "target_id": ["type": "string", "description": "Optional registered target ID."]
                ]
            ),
            makeToolSchema(
                name: "unbin_assess_cross_platform_feasibility",
                description: "Return the cross-platform CLI/Core feasibility report for macOS, Linux, and Windows hosts.",
                properties: [:]
            ),
            makeToolSchema(
                name: "unbin_compare_binaries",
                description: "Compare two registered read-only targets (baseline vs candidate) across static metadata, symbols, strings, ObjC/Swift/entitlements, and optional Ghidra function/call-graph diffs with confidence scoring.",
                properties: [
                    "baseline_target_id": ["type": "string", "description": "Registered target ID for the baseline binary."],
                    "candidate_target_id": ["type": "string", "description": "Registered target ID for the candidate binary."],
                    "minimum_confidence": ["type": "number", "description": "Optional minimum structural match confidence threshold (0.0-1.0, default 0.55)."]
                ],
                required: ["baseline_target_id", "candidate_target_id"]
            ),
            makeToolSchema(
                name: "unbin_list_unknowns",
                description: "List formal unknown-ledger entries (attached or deterministically derived from static/decompilation gaps) for a registered target.",
                properties: [
                    "target_id": targetIDProperty,
                    "status": ["type": "string", "enum": ["open", "investigating", "resolved", "wont_fix", "blocked"], "description": "Optional status filter."],
                    "severity": ["type": "string", "enum": ["low", "medium", "high", "critical"], "description": "Optional severity filter."]
                ]
            ),
            makeToolSchema(
                name: "unbin_evaluate_reconstruction_coverage",
                description: "Evaluate honest decompilation coverage, open/critical unknowns, and full/partial/static-only readiness tier for a registered target.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_inspect_evidence_bundle",
                description: "Inspect a registered target's portable evidence bundle summary (target SHA-256 binding, coverage tier, unknown counts, and non-execution guarantees) without writing files.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_inspect_go_rust_binary",
                description: "Read-only static inspection of Go (buildinfo, gopclntab, stripped function names) and Rust (rustc version/commit, cargo crates, panic markers, legacy/v0 symbol demangling) metadata in a registered binary without executing it.",
                properties: ["target_id": targetIDProperty]
            ),
            makeToolSchema(
                name: "unbin_inspect_apple_artifacts",
                description: "Read-only static inspection of Apple artifacts on a registered target: .ips crash reports (faulting thread frames resolved to usedImages), NSKeyedArchiver binary/XML plists (safe UID/class decoding without NSKeyedUnarchiver), and Mach-O @rpath/@loader_path/@executable_path dylib resolution tracing.",
                properties: [
                    "target_id": targetIDProperty,
                    "artifact_kind": ["type": "string", "enum": ["auto", "ips_crash", "keyed_archive", "dylib_resolution"], "description": "Optional explicit artifact kind (default: auto)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_sqlite_database",
                description: "Strict read-only immutable inspection of a registered SQLite 3 database artifact (100-byte header, journal mode, schema tables/indexes/views/triggers, column metadata, exact row counts, and optional bounded sample rows without creating WAL/SHM or modifying the file).",
                properties: [
                    "target_id": targetIDProperty,
                    "max_tables": ["type": "integer", "description": "Optional maximum number of tables to inspect (1..128, default 64)."],
                    "max_sample_rows": ["type": "integer", "description": "Optional bounded sample rows per table (0..10, default 0)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_binary_bytes",
                description: "Read-only low-level binary byte inspector on a registered target: bounded byte reads (by file offset or virtual address), wildcard hex pattern search (e.g. 'FD 7B ?? A9'), sliding-window & per-section Shannon entropy profile, and virtual-address <-> file-offset translation for Mach-O, ELF, and PE/COFF.",
                properties: [
                    "target_id": targetIDProperty,
                    "operation": ["type": "string", "enum": ["read_bytes", "search_bytes", "entropy", "address_to_offset", "offset_to_address"], "description": "Inspection operation to run."],
                    "offset": ["type": "integer", "description": "File offset in bytes (for read_bytes or offset_to_address)."],
                    "virtual_address": ["type": "string", "description": "Hex (0x...) or decimal virtual address (for read_bytes or address_to_offset)."],
                    "length": ["type": "integer", "description": "Number of bytes to read (1..4096, default 64)."],
                    "pattern": ["type": "string", "description": "Hex byte pattern with optional '??' wildcards (for search_bytes)."],
                    "max_hits": ["type": "integer", "description": "Maximum search hits to return (1..256, default 64)."],
                    "window_size": ["type": "integer", "description": "Sliding window size in bytes for entropy analysis (256..65536, default 4096)."]
                ],
                required: ["operation"]
            ),
            makeToolSchema(
                name: "unbin_inspect_packet_capture",
                description: "Read-only static inspection of a registered PCAP or PCAPNG capture file: extracts link/IP/TCP/UDP/ICMP summaries, 5-tuple flows, DNS queries, plaintext HTTP requests/hosts, and TLS ClientHello SNI. Never performs network access or target execution.",
                properties: [
                    "target_id": targetIDProperty,
                    "max_packets": ["type": "integer", "description": "Maximum packet summaries to return (1..512, default 64)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_apple_ui_resources",
                description: "Read-only static inspection of Apple UI resource artifacts: NIBArchive (.nib Interface Builder) and BOMStore (Assets.car asset catalogs). Extracts classes, keys, strings, objects, BOMStore variables, CARHEADER, and EXTENDED_METADATA without executing targets.",
                properties: [
                    "target_id": targetIDProperty,
                    "mode": ["type": "string", "description": "Artifact mode: auto (default), nib_archive, or asset_catalog."],
                    "max_items": ["type": "integer", "description": "Maximum entries to return per table (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_kernel_module",
                description: "Read-only static inspection of Linux kernel modules (.ko .modinfo & exported kernel symbols), ELF notes (PT_NOTE/SHT_NOTE GNU Build-ID, ABI tag, CET/BTI/PAC properties), and macOS KEXT bundles/MH_KEXT_BUNDLE binaries (Info.plist OSBundleLibraries, IOKitPersonalities, LC_UUID). Never loads or executes kernel code.",
                properties: [
                    "target_id": targetIDProperty,
                    "mode": ["type": "string", "description": "Inspection mode: auto (default), linux_ko, elf_notes, or macos_kext."],
                    "max_items": ["type": "integer", "description": "Maximum entries to return per table (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_pe_deep",
                description: "Read-only deep static inspection of PE/COFF binaries: extracts resource directory trees (RT_MANIFEST UAC level, RT_VERSION VS_FIXEDFILEINFO & StringFileInfo), Load Config security mitigations (GS cookie, SafeSEH, CFG/XFG/CastGuard), and Authenticode WIN_CERTIFICATE entries (PKCS#7 SHA-256, OIDs, printable hints). Never executes PE targets.",
                properties: [
                    "target_id": targetIDProperty,
                    "mode": ["type": "string", "description": "Inspection mode: auto (default), resources, load_config, or certificates."],
                    "max_items": ["type": "integer", "description": "Maximum entries to return per table (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_erlang_beam",
                description: "Read-only static inspection of Erlang/Elixir BEAM (.beam FOR1/BEAM) bytecode files: extracts AtU8/Atom tables, ExpT exports, ImpT imports, Code header metadata, StrT strings, LitT/Dbgi/Abst/Line/CInf/Attr chunk indicators. Never executes BEAM bytecode.",
                properties: [
                    "target_id": targetIDProperty,
                    "max_items": ["type": "integer", "description": "Maximum entries to return per table (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_evm_interface",
                description: "Read-only static inspection of Ethereum Virtual Machine (EVM) smart contract bytecode (raw binary or 0x/plain hex): extracts 4-byte function selectors, ERC/Ownable/EIP-1967 interface hints, opcode histogram, Solidity/Vyper CBOR metadata trailer (solc version & IPFS/Swarm hash), and security indicators (DELEGATECALL, SELFDESTRUCT, CREATE2, tx.origin). Never executes bytecode.",
                properties: [
                    "target_id": targetIDProperty,
                    "max_items": ["type": "integer", "description": "Maximum selectors to return (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_model_artifact",
                description: "Read-only static inspection of ML model artifacts (Safetensors, GGUF, PyTorch ZIP/Pickle): extracts model metadata, tensor shapes/dtypes/parameter counts, and statically scans pickle opcodes (GLOBAL/STACK_GLOBAL/INST) for dangerous code-execution imports without ever unpickling or executing.",
                properties: [
                    "target_id": targetIDProperty,
                    "max_items": ["type": "integer", "description": "Maximum tensors/imports to return (1..512, default 128)."]
                ]
            ),
            makeToolSchema(
                name: "unbin_inspect_apk_signature",
                description: "Read-only static inspection of Android APK signatures: detects v1 JAR META-INF signatures and parses APK Signing Block (v2/v3/v3.1/Source Stamp) ID-value pairs, signer counts, signature algorithms, SDK version ranges, and X.509 certificate SHA-256 fingerprints without executing code or external tools.",
                properties: [
                    "target_id": targetIDProperty
                ]
            ),
            makeToolSchema(
                name: "unbin_compare_wasm_interfaces",
                description: "Read-only static ABI and interface comparison between two registered WebAssembly (.wasm) targets: diffs exports, imports, WASI surface, custom sections, structural counts, and classifies breaking vs non-breaking changes without executing Wasm.",
                properties: [
                    "baseline_target_id": ["type": "string", "description": "Registered target_id for the baseline .wasm module."],
                    "candidate_target_id": ["type": "string", "description": "Registered target_id for the candidate .wasm module."]
                ],
                required: ["baseline_target_id", "candidate_target_id"]
            )
        ]
    }
}
