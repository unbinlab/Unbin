#!/usr/bin/env python3
"""
Unbin Read-Only Python SDK (zero third-party dependencies).
Supports both stdio MCP (JSON-RPC 2.0) and direct local CLI invocation.
Strict least-privilege client: never executes targets and never initiates remote network I/O.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


SDK_CONTRACT_VERSION = "1.1.0"


@dataclass
class UnbinSDKError(Exception):
    error_code: str
    message: str
    retryable: bool = False
    target_id: Optional[str] = None

    def __str__(self) -> str:
        return f"[{self.error_code}] {self.message}"


class UnbinMCPClient:
    """Stdio JSON-RPC 2.0 MCP client for Unbin's read-only server."""

    def __init__(
        self,
        binary_path: str | Path,
        *,
        target_id: str = "default",
        ghidra_json: str | Path | None = None,
        facts_json: str | Path | None = None,
        binary: str | Path | None = None,
        project_root: str | Path | None = None,
        protocol_version: str = "2025-06-18",
        client_name: str = "unbin-python-sdk",
    ) -> None:
        self.binary_path = str(binary_path)
        self.target_id = target_id
        self.ghidra_json = str(ghidra_json) if ghidra_json else None
        self.facts_json = str(facts_json) if facts_json else None
        self.binary = str(binary) if binary else None
        self.project_root = str(project_root) if project_root else None
        self.protocol_version = protocol_version
        self.client_name = client_name
        self._proc: Optional[subprocess.Popen[str]] = None
        self._next_id = 1
        self.negotiated_protocol_version: Optional[str] = None
        self.server_info: Dict[str, Any] = {}

    def __enter__(self) -> "UnbinMCPClient":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self) -> Dict[str, Any]:
        cmd = [self.binary_path, "mcp", "--target-id", self.target_id]
        if self.ghidra_json:
            cmd.extend(["--ghidra-json", self.ghidra_json])
        if self.facts_json:
            cmd.extend(["--facts-json", self.facts_json])
        if self.binary:
            cmd.extend(["--binary", self.binary])
        if self.project_root:
            cmd.extend(["--project-root", self.project_root])

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        init = self.request(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": self.client_name, "version": SDK_CONTRACT_VERSION},
            },
        )
        self.negotiated_protocol_version = init.get("protocolVersion")
        self.server_info = init.get("serverInfo", {})
        self.notify("notifications/initialized", {})
        return init

    def close(self) -> None:
        if not self._proc:
            return
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()
        finally:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self._proc or not self._proc.stdin or not self._proc.stdout:
            raise UnbinSDKError("CLIENT_NOT_STARTED", "MCP client process is not running.")
        req_id = self._next_id
        self._next_id += 1
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise UnbinSDKError("EOF", "Unexpected EOF from Unbin MCP server.")
        parsed = json.loads(line)
        if "error" in parsed:
            err = parsed["error"]
            raise UnbinSDKError(str(err.get("code", "RPC_ERROR")), err.get("message", "Unknown JSON-RPC error"))
        return parsed.get("result", {})

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        if not self._proc or not self._proc.stdin:
            return
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def list_tools(self) -> List[Dict[str, Any]]:
        return self.request("tools/list", {}).get("tools", [])

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        text = result.get("content", [{}])[0].get("text", "{}")
        payload = json.loads(text)
        if result.get("isError"):
            raise UnbinSDKError(
                error_code=payload.get("error_code", "TOOL_ERROR"),
                message=payload.get("message", "Tool call failed"),
                retryable=bool(payload.get("retryable", False)),
                target_id=payload.get("target_id"),
            )
        return payload

    def protocol_contract(self) -> Dict[str, Any]:
        return self.call_tool("unbin_protocol_contract")

    def capability_matrix(self) -> Dict[str, Any]:
        return self.call_tool("unbin_get_capability_matrix")

    def ai_provider_capabilities(self) -> Dict[str, Any]:
        return self.call_tool("unbin_list_ai_provider_capabilities")

    def isolate_untrusted_excerpt(self, text: str, source: str = "binary_artifact") -> Dict[str, Any]:
        return self.call_tool("unbin_isolate_untrusted_excerpt", {"text": text, "source": source})

    def list_targets(self) -> Dict[str, Any]:
        return self.call_tool("unbin_list_targets")

    def target_overview(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_get_target_overview", args)

    def search_functions(
        self,
        query: str = "",
        *,
        target_id: Optional[str] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"query": query, "limit": limit, "offset": offset}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_search_functions", args)

    def search_strings(
        self,
        query: str = "",
        *,
        target_id: Optional[str] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"query": query, "limit": limit, "offset": offset}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_search_strings", args)

    def inspect_package_format(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_inspect_package_format", args)

    def inspect_binary_bytes(
        self,
        operation: str = "entropy",
        *,
        target_id: Optional[str] = None,
        offset: Optional[int] = None,
        length: Optional[int] = None,
        pattern: Optional[str] = None,
        address: Optional[str] = None,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"operation": operation}
        if target_id:
            args["target_id"] = target_id
        if offset is not None:
            args["offset"] = offset
        if length is not None:
            args["length"] = length
        if pattern is not None:
            args["pattern"] = pattern
        if address is not None:
            args["address"] = address
        return self.call_tool("unbin_inspect_binary_bytes", args)

    def inspect_go_rust_binary(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_go_rust_binary", {"target_id": target_id} if target_id else {})

    def inspect_apple_artifacts(self, mode: str = "auto", *, target_id: Optional[str] = None) -> Dict[str, Any]:
        args: Dict[str, Any] = {"mode": mode}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_inspect_apple_artifacts", args)

    def inspect_sqlite_database(self, target_id: Optional[str] = None, *, include_samples: bool = False) -> Dict[str, Any]:
        args: Dict[str, Any] = {"include_samples": include_samples}
        if target_id:
            args["target_id"] = target_id
        return self.call_tool("unbin_inspect_sqlite_database", args)

    def inspect_packet_capture(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_packet_capture", {"target_id": target_id} if target_id else {})

    def inspect_apple_ui_resources(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_apple_ui_resources", {"target_id": target_id} if target_id else {})

    def inspect_kernel_module(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_kernel_module", {"target_id": target_id} if target_id else {})

    def inspect_pe_deep(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_pe_deep", {"target_id": target_id} if target_id else {})

    def inspect_erlang_beam(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_erlang_beam", {"target_id": target_id} if target_id else {})

    def inspect_evm_interface(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_evm_interface", {"target_id": target_id} if target_id else {})

    def inspect_model_artifact(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_model_artifact", {"target_id": target_id} if target_id else {})

    def inspect_apk_signature(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_apk_signature", {"target_id": target_id} if target_id else {})

    def compare_binaries(self, baseline_target_id: str, candidate_target_id: str) -> Dict[str, Any]:
        return self.call_tool(
            "unbin_compare_binaries",
            {"baseline_target_id": baseline_target_id, "candidate_target_id": candidate_target_id},
        )

    def compare_wasm_interfaces(self, baseline_target_id: str, candidate_target_id: str) -> Dict[str, Any]:
        return self.call_tool(
            "unbin_compare_wasm_interfaces",
            {"baseline_target_id": baseline_target_id, "candidate_target_id": candidate_target_id},
        )

    def list_unknowns(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_list_unknowns", {"target_id": target_id} if target_id else {})

    def evaluate_reconstruction_coverage(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool(
            "unbin_evaluate_reconstruction_coverage",
            {"target_id": target_id} if target_id else {},
        )

    def inspect_evidence_bundle(self, target_id: Optional[str] = None) -> Dict[str, Any]:
        return self.call_tool("unbin_inspect_evidence_bundle", {"target_id": target_id} if target_id else {})


class UnbinCLIClient:
    """Direct local CLI client for Unbin."""

    def __init__(self, binary_path: str | Path) -> None:
        self.binary_path = str(binary_path)

    def run(self, subcommand: str, args: Optional[List[str]] = None, timeout: int = 15) -> Dict[str, Any]:
        cmd = [self.binary_path, "cli", subcommand] + (args or [])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        payload = json.loads(res.stdout.strip() or "{}")
        if res.returncode != 0:
            raise UnbinSDKError(
                error_code=payload.get("error_code", f"EXIT_{res.returncode}"),
                message=payload.get("message", res.stderr.strip() or "CLI error"),
                retryable=bool(payload.get("retryable", False)),
                target_id=payload.get("target_id"),
            )
        return payload


class UnbinAgentCLIClient:
    """Direct local headless Agent CLI client for Unbin (`RevoReverse agent ...`)."""

    def __init__(self, binary_path: str | Path) -> None:
        self.binary_path = str(binary_path)

    def run(self, subcommand: str, args: Optional[List[str]] = None, timeout: int = 15) -> Dict[str, Any]:
        cmd = [self.binary_path, "agent", subcommand] + (args or [])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        raw_out = res.stdout.strip()
        raw_err = res.stderr.strip()
        payload: Dict[str, Any] = {}
        for candidate in (raw_out, raw_err):
            if candidate.startswith("{"):
                try:
                    payload = json.loads(candidate)
                    break
                except json.JSONDecodeError:
                    pass
        if res.returncode != 0:
            raise UnbinSDKError(
                error_code=str(payload.get("error_code", f"EXIT_{res.returncode}")),
                message=str(payload.get("message", raw_err or raw_out or "Agent CLI error")),
                retryable=bool(payload.get("retryable", False)),
                target_id=payload.get("target_id"),
            )
        return payload

    def tool_catalog(self) -> Dict[str, Any]:
        return self.run("tool-catalog")

    def role_policies(self) -> Dict[str, Any]:
        return self.run("role-policies")

    def list_sessions(self, sessions_dir: str | Path) -> Dict[str, Any]:
        return self.run("list-sessions", ["--sessions-dir", str(sessions_dir)])

    def inspect_session(self, session_id: str, sessions_dir: str | Path) -> Dict[str, Any]:
        return self.run("inspect-session", ["--session-id", session_id, "--sessions-dir", str(sessions_dir)])

    def verify_action_policy(
        self,
        *,
        role: str,
        tool_name: str,
        target_sha256: Optional[str] = None,
        granted_side_effects: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        args = ["--role", role, "--tool", tool_name]
        if target_sha256:
            args.extend(["--target-sha256", target_sha256])
        if granted_side_effects:
            args.extend(["--granted-side-effects", ",".join(granted_side_effects)])
        return self.run("verify-action-policy", args)
