#!/usr/bin/env python3
"""24h minimum main-agent run time, counted from the new stable-release campaign."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

H=Path.home()
STATE=H/".local/state/unbin-supervisor"
CLOCK=STATE/"stable-release-runtime.json"
MINIMUM=24*60*60

def get(p):
    try:
        d=json.loads(p.read_text("utf8"))
        return d if isinstance(d,dict) else {}
    except (OSError,ValueError):return {}

def atomic(d):
    STATE.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=STATE,prefix=".release-runtime-")
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(d,f,ensure_ascii=False,indent=2)
            f.write("\n");f.flush();os.fsync(f.fileno())
        os.replace(tmp,CLOCK)
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass

def _verified_adapter(pid:int, supervisor_pid:int, started_at:float) -> bool:
    """Require the live Ralph adapter, expected parent and process start time.

    kill(pid, 0) alone accepts unrelated reused PIDs, potentially
    manufacturing the 24h release requirement after a crash.
    """
    if pid<=1 or supervisor_pid<=1:
        return False
    try:
        parent_cmd=subprocess.check_output(
            ["/bin/ps","-p",str(pid),"-o","ppid=","-o","command="],
            stderr=subprocess.DEVNULL,text=True,timeout=3).strip()
        fields=parent_cmd.split(maxsplit=1)
        if len(fields)!=2 or int(fields[0])!=supervisor_pid:
            return False
        command=fields[1]
        if "scripts/agent-supervisor/ralph-safe-adapter.sh" not in command:
            return False
        if not command.lstrip().startswith(("bash ","/bin/bash ","/usr/bin/bash ")):
            return False
        # Terminal may run with LANG=zh_TW.UTF-8. In that locale macOS
        # ps emits localized dates such as 日 11月/22, which cannot be parsed
        # by the English %a %b time pattern. Force C for this subprocess.
        ps_locale={**os.environ,"LANG":"C","LC_ALL":"C","LC_TIME":"C"}
        started_text=subprocess.check_output(
            ["/bin/ps","-p",str(pid),"-o","lstart="],
            stderr=subprocess.DEVNULL,text=True,timeout=3,
            env=ps_locale).strip()
        process_started=dt.datetime.strptime(
            started_text,"%a %b %d %H:%M:%S %Y").timestamp()
        # Runtime round begins before Popen; allow small scheduling delay.
        if not -2 <= process_started-started_at <= 30:
            return False
        # Cross-check the parent is actually the Unbin Supervisor, not
        # an unrelated process which happened to use the same number.
        supervisor_cmd=subprocess.check_output(
            ["/bin/ps","-p",str(supervisor_pid),"-o","command="],
            stderr=subprocess.DEVNULL,text=True,timeout=3).strip()
        if "scripts/agent-supervisor/unbin-supervisor start" not in supervisor_cmd:
            return False
        os.kill(pid,0)
        return True
    except (OSError,ValueError,subprocess.SubprocessError):
        return False


def status(now:float|None=None,st:dict|None=None,rt:dict|None=None,cfg:dict|None=None):
    now=time.time() if now is None else now
    st=get(STATE/"supervisor_state.json") if st is None else st
    rt=get(STATE/"runtime.json") if rt is None else rt
    cfg=get(CLOCK) if cfg is None else cfg
    baseline=cfg.get("supervisor_baseline_seconds")
    if not isinstance(baseline,(int,float)) or cfg.get("version")!=1:
        return {"initialized":False,"active_seconds":0,"required_seconds":MINIMUM,"eligible":False}
    accumulated=st.get("total_runtime_seconds",0)
    accumulated=float(accumulated) if isinstance(accumulated,(int,float)) else 0
    #  Only a currently running Supervisor Agent contributes time. Reviewing
    #  audits, shell monitor and model introspection alone do not count.
    active_extra=0
    pid=st.get("agent_pid")
    started=rt.get("started_at")
    identity_verified=False
    supervisor_pid=st.get("supervisor_pid")
    if (st.get("status")=="RUNNING" and isinstance(pid,int) and pid>1
        and isinstance(supervisor_pid,int) and supervisor_pid>1
        and supervisor_pid==rt.get("supervisor_pid")
        and isinstance(started,(int,float))
        and st.get("ralph_round")==rt.get("ralph_round")
        and now>=started):
        identity_verified=_verified_adapter(pid,supervisor_pid,started)
        if identity_verified:
            active_extra=min(now-started,24*60*60*2)
    sec=max(0,accumulated+active_extra-baseline)
    return {"initialized":True,"started_at":cfg.get("started_at"),
            "active_seconds":round(sec,1),"required_seconds":MINIMUM,
            "active_process_verified":identity_verified,
            "eligible":sec>=MINIMUM,
            "remaining_seconds":round(max(0,MINIMUM-sec),1)}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("command",choices=("init","report","check"))
    args=parser.parse_args()
    if args.command=="init":
        if CLOCK.exists():
            print("Clock already initialized, refusing reset.")
            print(json.dumps(status(),ensure_ascii=False))
            return 0
        st=get(STATE/"supervisor_state.json")
        if st.get("status")=="RUNNING":
            print("Refusing init while main agent is already running; avoid miscount.",flush=True)
            return 3
        d={"version":1,"started_at":dt.datetime.now().astimezone().isoformat(timespec="seconds"),
           "supervisor_baseline_seconds":float(st.get("total_runtime_seconds",0)),
           "campaign":"Unbin v0.1 stable release WP3"}
        atomic(d)
        print(json.dumps(d,ensure_ascii=False))
        return 0
    s=status()
    print(json.dumps(s,ensure_ascii=False))
    if args.command=="check":
        return 0 if s["eligible"] else 3
    return 0

if __name__=="__main__":
    raise SystemExit(main())
