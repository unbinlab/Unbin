#!/usr/bin/env python3
"""Source-bound release audit gates; separate from Ralph checkbox completion."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import runpy
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = Path.home() / ".local/state/unbin-supervisor"
MATRIX = ROOT / "docs/StableReleaseReadiness20.json"
AUDIT_ROOT = STATE / "release-audits"
FINAL = STATE / "release-progress.json"
AUDIT_MODEL = "gemini-4-neon-high"
EXPECTED = 20

def read(path: Path) -> dict:
    try:
        obj=json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj,dict) else {}
    except (OSError,ValueError):
        return {}

def fingerprint() -> str:
    module=runpy.run_path(str(ROOT/"scripts/self_check_gate.py"),run_name="release_fingerprint")
    return module["source_fingerprint"]()

def validate_evidence(item: dict, fp: str) -> tuple[bool, str]:
    if item.get("status") != "PASS":
        return False, str(item.get("status") or "PENDING")
    if item.get("source_fingerprint") != fp:
        return False, "EVIDENCE_OUTDATED"
    files=item.get("evidence")
    if not isinstance(files,list) or not files:
        return False, "MISSING_EVIDENCE"
    # A hash-matching random text file is not proof that the item has been
    # tested. Require at least one source-bound execution log with the
    # registered item ID, explicit command/exit status, and separate artifact.
    verified_test=False
    verified_artifact=False
    item_id=item.get("id")
    for record in files:
        if not isinstance(record,dict):return False,"INVALID_EVIDENCE"
        rel=record.get("path")
        digest=record.get("sha256")
        kind=record.get("kind")
        if (not isinstance(rel,str) or not rel or
            not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest)):
            return False,"INVALID_EVIDENCE"
        if kind not in ("test_log","artifact"):
            return False,"EVIDENCE_KIND_REQUIRED"
        p=ROOT / rel
        try:
            if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(ROOT.resolve()):
                return False,"UNSAFE_EVIDENCE_PATH"
            if p.stat().st_size > 64*1024*1024:
                return False,"EVIDENCE_TOO_LARGE"
            actual=hashlib.sha256(p.read_bytes()).hexdigest()
            if actual != digest: return False,"EVIDENCE_HASH_MISMATCH"
            if kind=="test_log":
                if (not rel.startswith("benchmarks/")
                    or not isinstance(record.get("command"),str)
                    or not record["command"].strip()
                    or record.get("exit_code") != 0
                    or record.get("source_fingerprint") != fp):
                    return False,"TEST_PROVENANCE_REQUIRED"
                text=p.read_text("utf8",errors="replace")
                if (f"RELEASE_ITEM_{item_id}_PASS" not in text
                    or fp not in text
                    or not re.search(r"(?:self-check exit_code=0|CHECK_PASSED|TESTS_PASSED)",text)):
                    return False,"SOURCE_BOUND_TEST_MISSING"
                verified_test=True
            if kind=="artifact":
                verified_artifact=True
        except (OSError,ValueError):return False,"UNREADABLE_EVIDENCE"
    if not verified_test or not verified_artifact:
        return False,"TEST_AND_ARTIFACT_REQUIRED"
    return True, "PASS"


def validate_matrix_markdown(items: list[dict]) -> None:
    """Markdown is the user-visible acceptance document, not a stale copy."""
    path=ROOT/"docs/StableReleaseReadiness20.md"
    content=path.read_text("utf8")
    rows={}
    for line in content.splitlines():
        match=re.match(r"^\|\s*(\d+)\s*\|",line)
        if match:
            id_number=int(match.group(1))
            if id_number in rows:
                raise ValueError(f"Markdown contains duplicate acceptance row {id_number}")
            rows[id_number]=[x.strip() for x in line.strip().strip("|").split("|")]
    if len(rows)!=EXPECTED:
        raise ValueError("Markdown acceptance rows missing or duplicated")
    for item in items:
        row=rows.get(item["id"])
        if (not row or len(row)!=4 or row[1]!=item.get("name")
            or row[2]!=item.get("criterion")
            or row[3]!=item.get("status")):
            raise ValueError(f"Markdown and JSON disagree on acceptance item {item['id']}")


def _required_candidate_for_items(items: list[dict], passed: int, fp: str) -> None:
    # Fail closed for GUI, installer, packaging and final acceptance even
    # if someone creates matching arbitrary evidence log files.
    protected={15,16,18,20}
    if any(item.get("status")=="PASS" and item.get("id") in protected for item in items):
        sentinel=runpy.run_path(str(Path.home()/".local/bin/unbin-release-sentinel"),
                                run_name="candidate_gate")
        if not sentinel["automated_release_candidate"](fp).get("verified"):
            raise ValueError("Protected item requires a verified signed release candidate")

def matrix_sha256() -> str:
    return hashlib.sha256(MATRIX.read_bytes()).hexdigest()


def criteria_definition_hash() -> str:
    """Bind Flash's first-stage approval to stable release *requirements*.

    Mutable PASS/PENDING/evidence entries intentionally do not affect this
    digest, or stage 2 (20-item review) would invalidate stage 1. A change to
    the goals, descriptions or acceptance criteria DOES invalidate Flash.
    """
    matrix=read(MATRIX)
    normalized={
        "schema_version":matrix.get("schema_version"),
        "release":matrix.get("release"),
        "target":matrix.get("target"),
        "description":matrix.get("description"),
        "items":[{
            "id":item.get("id"),
            "name":item.get("name"),
            "criterion":item.get("criterion"),
        } for item in matrix.get("items",[]) if isinstance(item,dict)],
    }
    content=json.dumps(normalized,ensure_ascii=False,sort_keys=True,
                       separators=(",",":")).encode("utf8")
    return hashlib.sha256(content).hexdigest()


def flash_status(fp: str) -> tuple[bool, dict]:
    """Gate 1: independent Flash declares 100% and release-ready first."""
    final = read(FINAL)
    ok = (
        final.get("model") == "gemini-3.8-flash-high"
        and final.get("review_ok") is True
        and final.get("progress_percent") == 100
        and final.get("release_ready") is True
        and final.get("source_fingerprint") == fp
        and final.get("criteria_definition_hash") == criteria_definition_hash()
    )
    if ok:
        try:
            checked = datetime.fromisoformat(final["checked_at"].replace("Z", "+00:00"))
            age=(datetime.now(timezone.utc)-checked.astimezone(timezone.utc)).total_seconds()
            ok = 0 <= age <= 900
        except (KeyError,TypeError,ValueError):
            ok = False
    return ok, final


def evaluate() -> dict:
    fp=fingerprint()
    matrix=read(MATRIX)
    raw=matrix.get("items",[])
    if matrix.get("schema_version")!=1 or len(raw)!=EXPECTED or [i.get("id") for i in raw]!=list(range(1,EXPECTED+1)):
        raise ValueError("Release matrix must contain exactly 20 numbered criteria.")
    validate_matrix_markdown(raw)
    reviewed=[]
    for it in raw:
        ok, reason=validate_evidence(it,fp)
        reviewed.append({"id":it["id"],"title":it.get("name",""),
                         "status":"PASS" if ok else reason})
    passed=sum(x["status"]=="PASS" for x in reviewed)
    _required_candidate_for_items(raw,passed,fp)
    # Required sequence: Flash 100% first, evidence-bound 20/20 second,
    # three distinct fresh Neon High audits THIRD. No outcome is preordained.
    flash, flash_record = flash_status(fp)
    digest = matrix_sha256()
    audits=[]
    path=AUDIT_ROOT/fp
    for index in range(1,4):
        a=read(path/f"neon-{index}/verdict.json")
        try:
            started=datetime.fromisoformat(str(a.get("review_started_at","")).replace("Z","+00:00"))
            finished=datetime.fromisoformat(str(a.get("review_finished_at","")).replace("Z","+00:00"))
            first_flash=datetime.fromisoformat(str(flash_record.get("first_ready_at","")).replace("Z","+00:00"))
            utcnow=datetime.now(timezone.utc)
            # No future reviews, negative durations or implausible historical
            # audit sessions. The actual session is created only after Flash.
            after_flash=(started.tzinfo is not None and finished.tzinfo is not None
                         and first_flash.tzinfo is not None
                         and first_flash<=started<=finished<=utcnow
                         and (finished-started).total_seconds()<=2500)
        except (ValueError,TypeError,OverflowError):
            after_flash=False
        success=(
            flash and passed==EXPECTED and after_flash
            and a.get("source_fingerprint")==fp
            and a.get("matrix_sha256")==digest
            and a.get("model")==AUDIT_MODEL
            and a.get("review_id")==index
            and a.get("release_ready") is True
            and a.get("verdict")=="READY_FOR_FIRST_STABLE_RELEASE"
            and isinstance(a.get("conversation_id"),str)
            and len(a["conversation_id"])>12
            and isinstance(a.get("blockers"),list)
            and len(a["blockers"])==0
            and isinstance(a.get("evidence"),list)
            and len(a["evidence"])>=2)
        audits.append({"id":index,"pass":success,"conversation_id":a.get("conversation_id") if success else None,
                       "verdict":a.get("verdict","PENDING")})
    ids=[x["conversation_id"] for x in audits if x["pass"]]
    unique=len(set(ids))==len(ids)
    audit_ok=len(ids)==3 and unique
    runtime=runpy.run_path(str(ROOT/"scripts/release_runtime.py"),run_name="release_runtime_status")
    hours=runtime["status"]()
    release_ready=flash and passed==EXPECTED and audit_ok and hours["eligible"]
    stage=("WAIT_FLASH_100" if not flash else
           "CHECK_20" if passed<EXPECTED else
           "NEON_HIGH_FINAL" if not audit_ok else
           "WAIT_24H" if not hours["eligible"] else "READY")
    return {"stage":stage,"source_fingerprint":fp,"matrix_sha256":digest,
            "minimum_runtime":hours,
            "count":EXPECTED,"passed":passed,"items":reviewed,
            "flash_confirmed":flash,
            "audit_passed":sum(x["pass"] for x in audits) if unique else 0,
            "audits_unique":unique,"audits":audits,
            "eligible_for_audits":flash and passed==EXPECTED,
            "release_ready":release_ready}

def main() -> int:
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=("report","check-ready","check-audits"))
    args=p.parse_args()
    try:
        res=evaluate()
    except Exception as e:
        print("RELEASE_GATE_BLOCKED: "+str(e)[:220],file=sys.stderr)
        return 3
    if args.command=="report":
        print(json.dumps(res,ensure_ascii=False,indent=2))
        return 0
    if args.command=="check-audits":
        print(f"RELEASE_AUDITS {res['audit_passed']}/3; GATES {res['passed']}/20")
        return 0 if res["eligible_for_audits"] and res["audit_passed"] == 3 else 3
    print(f"RELEASE {'READY' if res['release_ready'] else 'BLOCKED'} | "
          f"gates={res['passed']}/20 | neon={res['audit_passed']}/3 | "
          f"flash_100={res['flash_confirmed']} | stage={res['stage']} | fingerprint={res['source_fingerprint'][:12]}")
    return 0 if res["release_ready"] else 3

if __name__=="__main__":
    raise SystemExit(main())
