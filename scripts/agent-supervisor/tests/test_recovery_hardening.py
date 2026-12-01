from __future__ import annotations
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from supervisor.classifier import FailureClassifier
from supervisor.models import FailureCategory, SupervisorState, SupervisorStatus
from supervisor.engine import default_ralph_runner, UnbinSupervisor
from supervisor.state_manager import StateManager
from supervisor.watchdog import maybe_recover


class TimeoutClassificationPriorityTests(unittest.TestCase):
    def test_supervisor_inactivity_ignores_task_text_config_keyword(self):
        raw=("task output: ls: no such file or directory\n"
             "unknown option in pasted source code\n"
             "SUPERVISOR_INACTIVITY_TIMEOUT: elapsed=2900s silent=2700s\n")
        r=FailureClassifier.classify(124,raw,ralph_state_exists=True)
        self.assertEqual(r.category,FailureCategory.AGENT_TIMEOUT)
        self.assertTrue(r.should_retry)
        self.assertFalse(r.is_fatal)

    def test_supervisor_inactivity_takes_precedence_over_quota_and_auth_logs(self):
        raw=("HTTP 401 Unauthorized (historical log)\n"
             "quota exhausted (previous test log)\n"
             "SUPERVISOR_WALL_TIMEOUT: elapsed=14400s\n")
        r=FailureClassifier.classify(124,raw,ralph_state_exists=True)
        self.assertEqual(r.category,FailureCategory.AGENT_TIMEOUT)

    def test_real_unsupported_flag_still_fails_closed(self):
        r=FailureClassifier.classify(1,"error: unknown option --unsupported",
                                     ralph_state_exists=True)
        self.assertEqual(r.category,FailureCategory.CONFIG_ERROR)
        self.assertFalse(r.should_retry)


class RunnerRecoveryTests(unittest.TestCase):
    def test_empty_conversation_id_is_transient(self) -> None:
        err="error: failed to start conversation: backend returned an empty conversation id"
        cls=FailureClassifier.classify(1,err,ralph_state_exists=True)
        self.assertEqual(cls.category,FailureCategory.NETWORK_TRANSIENT)
        self.assertTrue(cls.should_retry)

    def test_runner_keeps_real_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            received=[]
            cmd=["/bin/sh","-c","printf 'task one\\ntask two\\n'"]
            status,output=default_ralph_runner(cmd,Path(td),os.environ.copy(),
                                              received.append,lambda pid:None,lambda:False)
            self.assertEqual(status,0)
            self.assertEqual(received,["task one\n","task two\n"])
            self.assertEqual(output,"task one\ntask two\n")

    def test_runner_silent_hang_exits_without_leaking_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            received=[]
            env=os.environ.copy()
            env.update(UNBIN_AGENT_IDLE_TIMEOUT_SECONDS="5",
                       UNBIN_AGENT_WALL_TIMEOUT_SECONDS="6",
                       UNBIN_AGENT_TERMINATION_GRACE_SECONDS=".2")
            t=time.monotonic()
            status,output=default_ralph_runner(["/bin/sh","-c","sleep 60"],
                     Path(td),env,received.append,lambda pid:None,lambda:False)
            self.assertEqual(status,124)
            self.assertIn("SUPERVISOR_INACTIVITY_TIMEOUT",output)
            self.assertLess(time.monotonic()-t,10)

    def test_runner_user_stop_is_not_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            started=time.monotonic()
            env=os.environ.copy()
            env["UNBIN_AGENT_TERMINATION_GRACE_SECONDS"]=".2"
            status,output=default_ralph_runner(["/bin/sh","-c","sleep 60"],
                     Path(td),env,lambda s:None,lambda pid:None,
                     lambda:time.monotonic()-started>0.7)
            self.assertNotEqual(status,124)
            self.assertLess(time.monotonic()-started,5)


class WatchdogRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.project=self.root/"project"
        self.state=self.root/"state"
        self.project.mkdir()
        (self.project/".ralph").mkdir()
        (self.project/".ralph/state.env").write_text("ITERATION=4\n",encoding="utf8")
        (self.project/".ralph/fix_plan.md").write_text("- [ ] 106. fixture\n",encoding="utf8")
        self.binary=self.root/"unbin-supervisor"
        self.binary.write_text("#!/bin/sh\n")
        self.binary.chmod(0o700)
        mgr=StateManager(self.state)
        st=SupervisorState(status="RUNNING",supervisor_pid=998877)
        mgr.save_state(st)
        self.calls=[]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def call(self,now=1000):
        with patch("supervisor.watchdog._is_supervisor_process",return_value=False), \
             patch("supervisor.watchdog._held_lock",return_value=False), \
             patch("supervisor.watchdog.find_running_ralph_or_agent",return_value=[]), \
             patch("supervisor.watchdog.subprocess.check_output",return_value=""):
            return maybe_recover(self.project,self.state,self.binary,clock=lambda:now,
                 start=lambda p,s,b:self.calls.append((p,s,b)) or 919191)

    def test_dead_supervisor_restarts_only_once(self) -> None:
        self.assertEqual(self.call(1000),"WATCHDOG_LAUNCHED")
        self.assertEqual(self.call(1050),"RESTART_BACKOFF")
        self.assertEqual(len(self.calls),1)
        state=json.loads((self.state/"watchdog-restarts.json").read_text())
        self.assertEqual(state["attempts"],[1000])

    def test_live_supervisor_never_duplicates(self) -> None:
        with patch("supervisor.watchdog._is_supervisor_process",return_value=True):
            result=maybe_recover(self.project,self.state,self.binary,
                                 clock=lambda:1000,
                                 start=lambda *a: self.fail("must not spawn"))
        self.assertEqual(result,"SUPERVISOR_ALIVE")

    def test_operator_stopped_and_paused_never_restart(self) -> None:
        mgr=StateManager(self.state)
        mgr.set_stop(True)
        self.assertEqual(self.call(),"STOP_REQUESTED")
        mgr.set_stop(False)
        mgr.set_pause(True)
        self.assertEqual(self.call(),"PAUSE_REQUESTED")
        mgr.set_pause(False)
        st=SupervisorState(status=SupervisorStatus.ACTION_REQUIRED.value,supervisor_pid=None)
        mgr.save_state(st)
        self.assertEqual(self.call(),"TERMINAL_ACTION_REQUIRED")
        self.assertFalse(self.calls)

    def test_unrecognized_fatal_error_is_not_auto_retried(self) -> None:
        st=SupervisorState(status=SupervisorStatus.FAILED.value,
                           last_error_category=FailureCategory.CONFIG_ERROR.value)
        StateManager(self.state).save_state(st)
        self.assertEqual(self.call(),"FATAL_ERROR_MANUAL_ACTION")
        self.assertFalse(self.calls)

    def test_failed_transient_enforces_longer_cooldown_and_budget(self) -> None:
        st=SupervisorState(status=SupervisorStatus.FAILED.value,
                           last_error_category=FailureCategory.NETWORK_TRANSIENT.value)
        StateManager(self.state).save_state(st)
        self.assertEqual(self.call(1000),"WATCHDOG_LAUNCHED")
        self.assertEqual(self.call(1500),"RESTART_BACKOFF")
        self.assertEqual(self.call(3000),"WATCHDOG_LAUNCHED")
        self.assertEqual(len(self.calls),2)

    def test_sighup_handoff_is_restartable_and_preserves_ralph(self) -> None:
        owner = {"sup": None}
        def interrupted_runner(command,cwd,env,on_line,on_spawn,stop_check):
            owner["sup"]._handoff_requested=True
            owner["sup"]._stop_requested=True
            return 130,"Ralph adapter received signal; preserving .ralph state"
        sup=UnbinSupervisor(
            project_dir=self.project,state_dir=self.state,
            ralph_command=["/bin/true"],runner=interrupted_runner,
        )
        owner["sup"]=sup
        with patch("supervisor.engine.find_running_ralph_or_agent",return_value=[]):
            final=sup.run()
        self.assertEqual(final.status,SupervisorStatus.RETRY_BACKOFF.value)
        self.assertEqual(final.last_error_category,FailureCategory.NETWORK_TRANSIENT.value)
        self.assertTrue((self.project/".ralph/state.env").is_file())
        self.assertFalse((self.state/"stop.flag").exists())

    def test_orphan_agent_blocks_restart(self) -> None:
        with patch("supervisor.watchdog._is_supervisor_process",return_value=False), \
             patch("supervisor.watchdog._held_lock",return_value=False), \
             patch("supervisor.watchdog.find_running_ralph_or_agent",return_value=[(100,"ralph-safe-adapter.sh")]):
            result=maybe_recover(self.project,self.state,self.binary,
                                 clock=lambda:1000,
                                 start=lambda *a:self.fail("must not spawn"))
        self.assertEqual(result,"AGENT_STILL_ACTIVE")

    def test_crashed_state_file_never_triggers_uncertain_start(self) -> None:
        (self.state/"supervisor_state.json").write_text("{broken json",encoding="utf8")
        self.assertEqual(self.call(),"STATE_CORRUPT_ACTION_REQUIRED")
        self.assertFalse(self.calls)


class CLIStreamVisibilityTests(unittest.TestCase):
    def test_real_agy_event_schema_tool_start_end_and_response(self) -> None:
        from supervisor.monitor import ChineseTerminalMonitor
        render=ChineseTerminalMonitor(stream=io.StringIO())
        events=[
            {"event":"init","init":{"model":"gemini-3.8-flash-high"}},
            {"event":"step_update","step_update":{"step_index":2,"state":"ACTIVE",
                 "step_type":"tool","tool_name":"read_file",
                 "tool_info":{"name":"read_file","parameters":{"Path":"README.md"}}}},
            {"event":"step_update","step_update":{"step_index":2,"state":"DONE",
                 "step_type":"tool","tool_name":"read_file","duration_seconds":0.3,
                 "tool_info":{"name":"read_file","parameters":{"Path":"README.md"},
                              "output":"1 lines, 18 bytes"}}},
            {"event":"step_update","step_update":{"step_index":3,"state":"ACTIVE",
                 "step_type":"agent_response","text_delta":"Finished **It"}},
            {"event":"step_update","step_update":{"step_index":3,"state":"DONE",
                 "step_type":"agent_response","text_delta":"em 109**\nPASS\n"}},
            {"event":"step_update","step_update":{"step_index":4,"state":"DONE",
                 "step_type":"thinking","text_delta":"private reasoning never shown"}},
            {"event":"result","result":{"status":"SUCCESS","duration_seconds":19,
                                           "usage":{"total_tokens":4100}}},
        ]
        lines=[]
        for ev in events:
            lines.extend(render.format_cli_stream_line(json.dumps(ev,ensure_ascii=False)))
        self.assertEqual(len(lines),6)
        self.assertIn("▶ 读取文件 · README.md",lines[1])
        self.assertIn("✓ 已返回 · 读取文件  0.3s",lines[2])
        self.assertIn("Finished **Item 109**",lines[3])
        self.assertIn("PASS",lines[4])
        self.assertIn("Tokens 4100",lines[5])
        self.assertNotIn("private reasoning"," ".join(lines))
        self.assertNotIn('"step_update"'," ".join(lines))

    def test_no_synthetic_tool_events_from_unrelated_stream_updates(self) -> None:
        from supervisor.monitor import ChineseTerminalMonitor
        render=ChineseTerminalMonitor(stream=io.StringIO())
        for step in ["user_input","thinking","tool_spec","other"]:
            ev={"event":"step_update","step_update":{
                "step_type":step,"state":"DONE","text_delta":"sensitive unshown"}}
            self.assertEqual(render.format_cli_stream_line(json.dumps(ev)),[])
        self.assertEqual(render.format_cli_stream_line('=== [Iteration 11] ==='),
                         ['=== [Iteration 11] ==='])


if __name__=="__main__":
    unittest.main()
