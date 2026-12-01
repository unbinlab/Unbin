#!/usr/bin/env python3
"""Clean-environment install & missing-dependency diagnostic verification (G04 / I01 / 8.1).

Simulates a fresh macOS user account by isolating HOME and UNBIN_APP_SUPPORT_DIR
inside a temporary 0700 directory, running:
1. `cli check-environment` (healthy host detection)
2. `cli check-environment` with overridden UNBIN_GHIDRA_HOME=/nonexistent,
   UNBIN_JAVA_HOME=/nonexistent, REVO_Z3_PATH=/nonexistent (missing-tool diagnostics)
3. `cli static-facts` on a self-compiled ARM64 Mach-O fixture
4. `cli recover-build` on the fixture (zero target execution)
5. Optional `--zip <path>` mode verifying `ditto -x -k` + `codesign --verify --deep --strict`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

FIXTURE_C = """#include <stdint.h>
#include <stdio.h>

static uint32_t mix_tag(uint32_t x) {
    return (x * 0x45d9f3bu) ^ (x >> 16);
}

int main(int argc, char **argv) {
    uint32_t v = (argc > 1) ? (uint32_t)argv[1][0] : 42u;
    printf("%u\\n", mix_tag(v));
    return 0;
}
"""


def run_cmd(cmd: list[str], env: dict[str, str], cwd: Path, timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def resolve_binary(explicit: Path | None, scratch_root: Path, env: dict[str, str]) -> Path:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"Specified --binary does not exist: {explicit}")
        return explicit.resolve()
    default_bin = REPO_ROOT / ".build" / "debug" / "RevoReverse"
    if default_bin.is_file():
        return default_bin
    build_res = run_cmd(["xcrun", "swift", "build"], env=env, cwd=REPO_ROOT, timeout=300.0)
    if build_res.returncode != 0 or not default_bin.is_file():
        raise RuntimeError(f"swift build failed:\n{build_res.stderr}")
    return default_bin


def verify_clean_environment(bin_path: Path, zip_path: Path | None) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="unbin-clean-install-") as tmp:
        root = Path(tmp)
        os.chmod(root, 0o700)
        fresh_home = root / "home"
        fresh_app_support = root / "app-support"
        work_dir = root / "work"
        fresh_home.mkdir(parents=True, exist_ok=True)
        fresh_app_support.mkdir(parents=True, exist_ok=True)
        work_dir.mkdir(parents=True, exist_ok=True)

        clean_env = {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(fresh_home),
            "UNBIN_APP_SUPPORT_DIR": str(fresh_app_support),
        }

        target_bin = bin_path
        zip_verified = False
        if zip_path is not None:
            if not zip_path.is_file():
                raise FileNotFoundError(f"ZIP not found: {zip_path}")
            extract_dir = root / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)
            ditto_res = run_cmd(["/usr/bin/ditto", "-x", "-k", str(zip_path), str(extract_dir)], env=clean_env, cwd=root)
            if ditto_res.returncode != 0:
                raise RuntimeError(f"ditto extraction failed: {ditto_res.stderr}")
            app_path = extract_dir / "unbin.app"
            cs_res = run_cmd(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app_path)], env=clean_env, cwd=root)
            if cs_res.returncode != 0:
                raise RuntimeError(f"codesign --verify failed: {cs_res.stderr}")
            target_bin = app_path / "Contents" / "MacOS" / "RevoReverse"
            zip_verified = True

        is_bundled_app = (
            zip_verified
            or (
                target_bin.parent.name == "MacOS"
                and target_bin.parent.parent.name == "Contents"
                and target_bin.parent.parent.parent.suffix == ".app"
            )
        )
        if not is_bundled_app:
            clean_env["UNBIN_REPO_ROOT"] = str(REPO_ROOT)

        # 1. Healthy check-environment
        env_ok = run_cmd([str(target_bin), "cli", "check-environment"], env=clean_env, cwd=work_dir)
        if env_ok.returncode != 0:
            raise RuntimeError(f"cli check-environment failed ({env_ok.returncode}): {env_ok.stderr}")
        ok_report = json.loads(env_ok.stdout)
        if ok_report.get("schema_version") != "unbin.environment-diagnostics.v1":
            raise AssertionError(f"Unexpected schema_version: {ok_report.get('schema_version')}")
        if not ok_report.get("core_ready"):
            raise AssertionError(f"Expected core_ready=True, got: {ok_report}")
        if ok_report.get("decompile_ready") is not True:
            raise AssertionError(f"Expected decompile_ready=True, got: {ok_report}")
        tools_by_id = {t["tool_id"]: t for t in ok_report.get("tools", [])}
        for req_id in ("ghidra", "openjdk", "z3", "clang", "cmake", "codesign"):
            if req_id not in tools_by_id:
                raise AssertionError(f"Missing tool entry '{req_id}' in check-environment output")

        # 2. Missing-dependency override check
        missing_env = dict(clean_env)
        missing_env["UNBIN_GHIDRA_HOME"] = "/nonexistent/ghidra"
        missing_env["UNBIN_JAVA_HOME"] = "/nonexistent/openjdk"
        missing_env["REVO_Z3_PATH"] = "/nonexistent/z3"
        env_missing = run_cmd([str(target_bin), "cli", "check-environment"], env=missing_env, cwd=work_dir)
        if env_missing.returncode != 0:
            raise RuntimeError(f"cli check-environment (missing override) failed: {env_missing.stderr}")
        miss_report = json.loads(env_missing.stdout)
        miss_tools = {t["tool_id"]: t for t in miss_report.get("tools", [])}
        if miss_report.get("decompile_ready") is not False:
            raise AssertionError("Expected decompile_ready=False when UNBIN_GHIDRA_HOME=/nonexistent")
        for tid in ("ghidra", "openjdk", "z3"):
            if miss_tools[tid]["available"] is not False:
                raise AssertionError(f"Expected {tid} available=False under /nonexistent override")
            if "/nonexistent" not in miss_tools[tid]["remediation"]:
                raise AssertionError(f"Expected actionable remediation referencing override for {tid}")

        strict_missing = run_cmd([str(target_bin), "cli", "check-environment", "--strict"], env=missing_env, cwd=work_dir)
        if strict_missing.returncode == 0:
            raise AssertionError("Expected --strict to exit non-zero when required decompile tools are missing")

        # 3. Compile fixture & run static-facts + recover-build in isolated HOME
        src_c = work_dir / "clean_install_demo.c"
        bin_fixture = work_dir / "clean_install_demo"
        src_c.write_text(FIXTURE_C, encoding="utf-8")
        cc = run_cmd(["/usr/bin/clang", "-arch", "arm64", "-O2", str(src_c), "-o", str(bin_fixture)], env=clean_env, cwd=work_dir)
        if cc.returncode != 0:
            raise RuntimeError(f"clang failed: {cc.stderr}")
        fixture_sha = hashlib.sha256(bin_fixture.read_bytes()).hexdigest()

        sf_res = run_cmd([str(target_bin), "cli", "static-facts", "--binary", str(bin_fixture)], env=clean_env, cwd=work_dir)
        if sf_res.returncode != 0:
            raise RuntimeError(f"cli static-facts failed: {sf_res.stderr}\n{sf_res.stdout}")
        sf_json = json.loads(sf_res.stdout)
        facts_obj = sf_json.get("facts") or sf_json
        if facts_obj.get("sha256") != fixture_sha:
            raise AssertionError(f"static-facts sha256 mismatch: {facts_obj.get('sha256')} != {fixture_sha}")

        recovered_dir = work_dir / "recovered"
        rb_res = run_cmd(
            [str(target_bin), "cli", "recover-build", "--binary", str(bin_fixture), "--output-dir", str(recovered_dir)],
            env=clean_env,
            cwd=work_dir,
            timeout=240.0,
        )
        if rb_res.returncode != 0:
            raise RuntimeError(f"cli recover-build failed: {rb_res.stderr}\n{rb_res.stdout}")
        rb_json = json.loads(rb_res.stdout)
        if not (rb_json.get("ghidraOK") and rb_json.get("buildOK")):
            raise AssertionError(f"Expected ghidraOK and buildOK true, got: {rb_json}")

        return {
            "status": "PASS",
            "binary": str(target_bin),
            "zip_verified": zip_verified,
            "core_ready": ok_report.get("core_ready"),
            "decompile_ready": ok_report.get("decompile_ready"),
            "z3_ready": ok_report.get("z3_ready"),
            "missing_override_verified": True,
            "static_facts_sha256": fixture_sha,
            "recover_build_status": rb_json.get("buildStatus"),
            "recover_build_coverage": rb_json.get("userFunctionCoverage"),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify clean-environment Unbin install & diagnostics")
    parser.add_argument("--binary", type=Path, default=None, help="Path to RevoReverse binary")
    parser.add_argument("--zip", type=Path, default=None, help="Optional Ad Hoc ZIP to extract & verify")
    args = parser.parse_args()

    base_env = dict(os.environ)
    bin_path = resolve_binary(args.binary, REPO_ROOT, base_env)
    summary = verify_clean_environment(bin_path, args.zip)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
