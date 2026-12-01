from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import plistlib
import runpy
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from supervisor.state_manager import StateManager
from supervisor.models import SupervisorState
from supervisor.watchdog import maybe_recover

REPO=Path(__file__).resolve().parents[3]
SENTINEL=Path.home()/'.local/bin/unbin-release-sentinel'
NEON=Path.home()/'.local/bin/unbin-neon-final-audits'

def hash_file(path:Path)->str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

class ReleaseEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code=runpy.run_path(str(REPO/'scripts/release_readiness.py'),run_name="read_only_test")

    def test_criteria_revision_invalidates_flash_but_status_change_does_not(self):
        fn=self.code['criteria_definition_hash']
        with tempfile.TemporaryDirectory() as td:
            file=Path(td)/'matrix.json'
            original=json.loads((REPO/'docs/StableReleaseReadiness20.json').read_text())
            file.write_text(json.dumps(original,ensure_ascii=False))
            with patch.dict(fn.__globals__,{'MATRIX':file}):
                initial=fn()
                original['items'][0]['status']='PASS'
                file.write_text(json.dumps(original,ensure_ascii=False))
                self.assertEqual(fn(),initial)
                original['items'][0]['criterion']+=' revision'
                file.write_text(json.dumps(original,ensure_ascii=False))
                self.assertNotEqual(fn(),initial)

    def test_future_dated_flash_verdict_rejected(self):
        fn=self.code['flash_status']
        with tempfile.TemporaryDirectory() as td:
            rec=Path(td)/'flash.json'
            rec.write_text(json.dumps({
                'model':'gemini-3.8-flash-high','review_ok':True,
                'progress_percent':100,'release_ready':True,
                'source_fingerprint':'fp123',
                'checked_at':(datetime.datetime.now(datetime.timezone.utc)
                    +datetime.timedelta(days=7)).isoformat()}))
            ns=fn.__globals__
            with patch.dict(ns,{'FINAL':rec}):
                self.assertFalse(fn('fp123')[0])

    def test_random_sha_artifact_cannot_become_pass(self):
        fn=self.code['validate_evidence']
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'benchmarks').mkdir()
            a=root/'benchmarks/random.txt'
            a.write_text('PASS')
            item={'id':1,'status':'PASS','source_fingerprint':'fp',
                  'evidence':[{'kind':'artifact','path':'benchmarks/random.txt',
                               'sha256':hash_file(a)}]}
            with patch.dict(fn.__globals__,{'ROOT':root}):
                success,reason=fn(item,'fp')
            self.assertFalse(success)
            self.assertEqual(reason,'TEST_AND_ARTIFACT_REQUIRED')

    def test_real_source_bound_test_plus_artifact_accepted(self):
        fn=self.code['validate_evidence']
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'benchmarks').mkdir()
            log=root/'benchmarks/test.log'
            log.write_text('fpabc RELEASE_ITEM_3_PASS CHECK_PASSED\n')
            artifact=root/'benchmarks/screenshot.txt'
            artifact.write_text('SAMPLE')
            item={'id':3,'status':'PASS','source_fingerprint':'fpabc',
                  'evidence':[
                      {'kind':'test_log','path':'benchmarks/test.log',
                       'sha256':hash_file(log),'source_fingerprint':'fpabc',
                       'command':'python3 test_real.py','exit_code':0},
                      {'kind':'artifact','path':'benchmarks/screenshot.txt',
                       'sha256':hash_file(artifact)}]}
            with patch.dict(fn.__globals__,{'ROOT':root}):
                self.assertEqual(fn(item,'fpabc'),(True,'PASS'))
                log.write_text(log.read_text().replace('CHECK_PASSED','CHECK_FAILED'))
                self.assertEqual(fn(item,'fpabc')[1],'EVIDENCE_HASH_MISMATCH')

    def test_markdown_status_mismatch_rejected(self):
        fn=self.code['validate_matrix_markdown']
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'docs').mkdir()
            items=[{'id':i,'name':'Case '+str(i),
                    'criterion':'actual test '+str(i),'status':'PENDING'}
                   for i in range(1,21)]
            rows=['| # | Name | Criterion | Status |',
                  '|---|---|---|---|']
            for item in items:
                status='PASS' if item['id']==9 else item['status']
                rows.append(f"| {item['id']} | {item['name']} | {item['criterion']} | {status} |")
            (root/'docs/StableReleaseReadiness20.md').write_text('\n'.join(rows))
            with patch.dict(fn.__globals__,{'ROOT':root}):
                with self.assertRaisesRegex(ValueError,'item 9'):
                    fn(items)

    def test_signing_requires_cleared_gate_in_both_build_paths(self):
        wrapper=(REPO/'scripts/build-app.sh').read_text()
        internal=(REPO/'scripts/.build-app-impl.sh').read_text()
        self.assertIn('run --action release-packaging --',wrapper)
        self.assertIn('check release-packaging',internal)

class CandidateArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code=runpy.run_path(str(SENTINEL),run_name="read_only_test")

    def test_full_signed_bundle_resource_tamper_is_rejected(self):
        fn=self.code['automated_release_candidate']
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'docs').mkdir()
            app=root/'dist/Test.app'
            (app/'Contents/MacOS').mkdir(parents=True)
            (app/'Contents/Resources').mkdir()
            exe=app/'Contents/MacOS/Test'
            exe.write_bytes(b'MOCK_MACHO')
            resource=app/'Contents/Resources/dataset.bin'
            resource.write_bytes(b'ORIGINAL_SIGNED_RESOURCE')
            (app/'Contents/Info.plist').write_bytes(plistlib.dumps({'RevoSourceFingerprint':'fp1','CFBundleExecutable':'Test'}))
            gui=root/'gui.log';gui.write_text('fp1 GUI_ACCEPTANCE_PASS')
            regress=root/'regression.log';regress.write_text('fp1 CHECK_PASSED')
            archive=root/'dist/release.zip'
            def verify(bad:bool):
                with zipfile.ZipFile(archive,'w') as z:
                    for f in app.rglob('*'):
                        if f.is_file():
                            rel=str(Path('Test.app')/f.relative_to(app))
                            if bad and f==resource:
                                z.writestr(rel,b'MALICIOUS_REPLACEMENT')
                            else:
                                z.write(f,rel)
                d={'source_fingerprint':'fp1','signature_kind':'ad-hoc',
                   'app_bundle':'dist/Test.app',
                   'app_executable':'dist/Test.app/Contents/MacOS/Test',
                   'release_archive':'dist/release.zip','gui_log':'gui.log',
                   'full_regression_log':'regression.log'}
                for k in ('app_executable','release_archive','gui_log','full_regression_log'):
                    d[k+'_sha256']=hash_file(root/d[k])
                (root/'docs/AutomatedReleaseCandidate.json').write_text(json.dumps(d))
                return d
            def fake_codesign(args,**kwargs):
                return SimpleNamespace(returncode=0,stdout='',stderr='Signature=adhoc')
            with patch.dict(fn.__globals__,{'REPO':root}), \
                 patch.object(fn.__globals__['subprocess'],'run',side_effect=fake_codesign):
                verify(False)
                self.assertTrue(fn('fp1')['verified'])
                verify(True)
                self.assertFalse(fn('fp1')['verified'])
                # The signed bundle can be internally consistent but stale:
                # a different build fingerprint must still fail.
                (app/'Contents/Info.plist').write_bytes(plistlib.dumps({
                    'RevoSourceFingerprint':'previous-source',
                    'CFBundleExecutable':'Test'}))
                verify(False)
                self.assertFalse(fn('fp1')['verified'])

class NeonRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.needs=staticmethod(runpy.run_path(str(NEON),run_name='read_only_test')['needs_review'])

    def _with_flash_state(self,first_ready_ts):
        td=tempfile.TemporaryDirectory()
        state_dir=Path(td.name)
        (state_dir/'release-progress.json').write_text(json.dumps({
            'first_ready_at':datetime.datetime.fromtimestamp(
                first_ready_ts,datetime.timezone.utc).isoformat()
        }))
        return td,patch.dict(self.needs.__globals__,{'STATE':state_dir})

    def test_transport_error_retry_with_backoff_and_limit(self):
        now=time.time()
        td,state_patch=self._with_flash_state(now-3600)
        with td,state_patch:
            record={'source_fingerprint':'fp','matrix_sha256':'digest',
                    'verdict':'NOT_READY','failure_kind':'MODEL_SESSION',
                    'attempt_count':1,
                    'review_started_at':datetime.datetime.fromtimestamp(
                        now-1900,datetime.timezone.utc).isoformat(),
                    'review_finished_at':datetime.datetime.fromtimestamp(
                        now-1800,datetime.timezone.utc).isoformat()}
            self.assertTrue(self.needs(record,'digest','fp',now=now))
            self.assertFalse(self.needs(record,'digest','fp',now=now-1000))
            self.assertFalse(self.needs({**record,'attempt_count':3},'digest','fp',now=now))

    def test_genuine_veto_remains_veto_until_new_evidence(self):
        now=time.time()
        td,state_patch=self._with_flash_state(now-3600)
        with td,state_patch:
            record={'source_fingerprint':'fp','matrix_sha256':'digest',
                    'verdict':'NOT_READY','failure_kind':'REVIEW_REJECTED',
                    'attempt_count':1,
                    'review_started_at':datetime.datetime.fromtimestamp(
                        now-120,datetime.timezone.utc).isoformat(),
                    'review_finished_at':datetime.datetime.fromtimestamp(
                        now-60,datetime.timezone.utc).isoformat()}
            self.assertFalse(self.needs(record,'digest','fp',now=now))
            self.assertTrue(self.needs(record,'new_digest','fp',now=now))

    def test_pre_flash_record_requires_fresh_review(self):
        now=time.time()
        td,state_patch=self._with_flash_state(now-1000)
        with td,state_patch:
            record={'source_fingerprint':'fp','matrix_sha256':'digest',
                    'verdict':'NOT_READY','failure_kind':'REVIEW_REJECTED',
                    'attempt_count':1,
                    'review_started_at':datetime.datetime.fromtimestamp(
                        now-1800,datetime.timezone.utc).isoformat(),
                    'review_finished_at':datetime.datetime.fromtimestamp(
                        now-1700,datetime.timezone.utc).isoformat()}
            self.assertTrue(self.needs(record,'digest','fp',now=now))

class RuntimeIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.status=staticmethod(runpy.run_path(str(REPO/'scripts/release_runtime.py'),
                                   run_name='read_only_test')['status'])

    def test_localized_mac_ps_start_time_is_forced_to_c(self):
        clock=runpy.run_path(str(REPO/'scripts/release_runtime.py'),
                             run_name='read_only_test')
        fn=clock['_verified_adapter']
        start=datetime.datetime.strptime(
            'Sun Nov 22 21:00:08 2026','%a %b %d %H:%M:%S %Y').timestamp()
        calls=[]
        def ps_output(argv,**kwargs):
            calls.append((argv,kwargs))
            if 'ppid=' in argv:
                return f'123 bash {REPO}/scripts/agent-supervisor/ralph-safe-adapter.sh'
            if 'lstart=' in argv:
                if kwargs.get('env',{}).get('LC_ALL')!='C':
                    return '日 11月/22 21:00:08 2026'
                return 'Sun Nov 22 21:00:08 2026'
            return f'python {REPO}/scripts/agent-supervisor/unbin-supervisor start --caffeinate'
        with patch.object(fn.__globals__['subprocess'],'check_output',side_effect=ps_output), \
             patch.object(fn.__globals__['os'],'kill',return_value=None), \
             patch.dict(os.environ,{'LANG':'zh_TW.UTF-8','LC_TIME':'zh_TW.UTF-8'}):
            self.assertTrue(fn(456,123,start+0.5))
        dates=[kw for args,kw in calls if 'lstart=' in args]
        self.assertEqual(len(dates),1)
        self.assertEqual(dates[0]['env']['LANG'],'C')
        self.assertEqual(dates[0]['env']['LC_ALL'],'C')

    def test_unrelated_live_pid_does_not_count_as_twenty_four_hours(self):
        now=time.time()
        st={'status':'RUNNING','agent_pid':os.getpid(),
            'supervisor_pid':os.getppid(),'ralph_round':1,
            'total_runtime_seconds':0}
        rt={'started_at':now-86410,'supervisor_pid':os.getppid(),
            'ralph_round':1}
        cfg={'version':1,'supervisor_baseline_seconds':0}
        result=self.status(now=now,st=st,rt=rt,cfg=cfg)
        self.assertFalse(result['eligible'])
        self.assertFalse(result['active_process_verified'])

class WatchdogMissingPidTests(unittest.TestCase):
    def test_hidden_project_prompt_orphan_prevents_duplicate(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);project=root/'project';state=root/'state'
            (project/'.ralph').mkdir(parents=True)
            (project/'.ralph/state.env').write_text('ITERATION=1\n')
            (project/'.ralph/fix_plan.md').write_text('- [ ] 1. work\n')
            exe=root/'supervisor'
            exe.write_text('#!/bin/sh\n');exe.chmod(0o700)
            StateManager(state).save_state(
                SupervisorState(status='RUNNING',supervisor_pid=988821))
            with patch('supervisor.watchdog._is_supervisor_process',return_value=False), \
                 patch('supervisor.watchdog._held_lock',return_value=False), \
                 patch('supervisor.watchdog.find_running_ralph_or_agent',return_value=[]), \
                 patch('supervisor.watchdog.subprocess.check_output',
                       return_value=f'4444 {Path.home()}/.local/bin/agy --output-format stream-json -p prompt'), \
                 patch('supervisor.watchdog._in_project_cwd',return_value=True):
                result=maybe_recover(project,state,exe,clock=lambda:2000,
                    start=lambda *args:self.fail('duplicate writer started'))
            self.assertEqual(result,'ORPHAN_AGENT_ALIVE')


    def test_dedicated_read_only_flash_reviewer_not_an_orphan_writer(self):
        reviewer = (
            f'4444 {Path.home()}/.local/bin/agy --model gemini-3.8-flash-high '
            '--mode plan --output-format json -p '
            '你是独立的 Unbin v0.1 发布状态审核员，不是开发者。'
            f'只处理提供的数据。{REPO}'
        )
        def ps_output(cmd, **kwargs):
            if '-axo' in cmd:
                return reviewer
            if '-o' in cmd and 'ppid=' in cmd:
                return '5555'
            if 'command=' in cmd:
                return f'/opt/homebrew/bin/python3 {SENTINEL}'
            return ''
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);project=root/'project';state=root/'state'
            (project/'.ralph').mkdir(parents=True)
            (project/'.ralph/state.env').write_text('ITERATION=1\n')
            (project/'.ralph/fix_plan.md').write_text('- [ ] 156. real repair\n')
            exe=root/'supervisor';exe.write_text('#!/bin/sh\n');exe.chmod(0o700)
            StateManager(state).save_state(
                SupervisorState(status='RETRY_BACKOFF',supervisor_pid=988821))
            launches=[]
            with patch('supervisor.watchdog._is_supervisor_process',return_value=False), \
                 patch('supervisor.watchdog._held_lock',return_value=False), \
                 patch('supervisor.watchdog.find_running_ralph_or_agent',return_value=[]), \
                 patch('supervisor.watchdog.subprocess.check_output',side_effect=ps_output):
                result=maybe_recover(project,state,exe,clock=lambda:2000,
                    start=lambda *args:launches.append(1) or 10011)
            self.assertEqual(result,'WATCHDOG_LAUNCHED')
            self.assertEqual(launches,[1])

    def test_scheduler_prompt_mentions_agy_but_is_not_a_live_writer(self):
        """A non-agent scheduler with embedded review prompt must not deadlock."""
        scheduler = (
            '11074 /Applications/Antigravity.app/Contents/Resources/bin/language_server '
            'multicall schedule CRON_TZ=Asia/Taipei 30 * * * * agentapi new-conversation '
            f'-- Monitor Unbin in {REPO}; '
            'if stopped test agy -p to diagnose'
        )
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);project=root/'project';state=root/'state'
            (project/'.ralph').mkdir(parents=True)
            (project/'.ralph/state.env').write_text('ITERATION=1\n')
            (project/'.ralph/fix_plan.md').write_text('- [ ] 156. real fix\n')
            exe=root/'supervisor';exe.write_text('#!/bin/sh\n');exe.chmod(0o700)
            StateManager(state).save_state(
                SupervisorState(status='RETRY_BACKOFF',supervisor_pid=988821))
            launches=[]
            with patch('supervisor.watchdog._is_supervisor_process',return_value=False), \
                 patch('supervisor.watchdog._held_lock',return_value=False), \
                 patch('supervisor.watchdog.find_running_ralph_or_agent',return_value=[]), \
                 patch('supervisor.watchdog.subprocess.check_output',return_value=scheduler), \
                 patch('supervisor.watchdog._in_project_cwd',return_value=True):
                result=maybe_recover(project,state,exe,clock=lambda:2000,
                    start=lambda *args:launches.append(1) or 10011)
            self.assertEqual(result,'WATCHDOG_LAUNCHED')
            self.assertEqual(launches,[1])

    def test_untrusted_reviewer_lookalike_still_blocks_concurrent_writer(self):
        import supervisor.watchdog as wd
        command=(f'{Path.home()}/.local/bin/agy --model gemini-3.8-flash-high '
                 '--mode plan --output-format json -p '
                 '你是独立的 Unbin v0.1 发布状态审核员')
        with patch('supervisor.watchdog.subprocess.check_output',
                   side_effect=lambda cmd,**k: '5555' if 'ppid=' in cmd
                   else '/tmp/untrusted-review-clone'):
            self.assertFalse(wd._is_known_read_only_sentinel(4444,command))
        with patch('supervisor.watchdog.subprocess.check_output',
                   side_effect=lambda cmd,**k: '5555' if 'ppid=' in cmd
                   else str(SENTINEL)):
            self.assertFalse(wd._is_known_read_only_sentinel(
                4444,command.replace('--mode plan','--mode execute')))
            self.assertFalse(wd._is_known_read_only_sentinel(
                4444,command.replace('--output-format json','--output-format stream-json')))


class AuditOrderAndStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.funcs=runpy.run_path(str(REPO/'scripts/release_readiness.py'),run_name='isolated_order_test')

    def test_duplicate_markdown_row_rejected_even_when_all_twenty_present(self):
        fn=self.funcs['validate_matrix_markdown']
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'docs').mkdir()
            items=[{'id':i,'name':f'Item {i}',
                    'criterion':f'criterion {i}','status':'PENDING'} for i in range(1,21)]
            content=['| # | Name | Criterion | Status |','|---|---|---|---|']
            content += [f"| {i['id']} | {i['name']} | {i['criterion']} | PENDING |" for i in items]
            content.append(content[3])
            (root/'docs/StableReleaseReadiness20.md').write_text('\n'.join(content))
            with patch.dict(fn.__globals__,{'ROOT':root}):
                with self.assertRaisesRegex(ValueError,'duplicate acceptance row 2'):
                    fn(items)

    def test_future_dated_neon_cannot_qualify_even_with_three_unique_ids(self):
        fn=self.funcs['evaluate']
        now=datetime.datetime.now(datetime.timezone.utc)
        first=(now-datetime.timedelta(hours=2)).isoformat()
        future=(now+datetime.timedelta(days=7)).isoformat()
        matrix={'schema_version':1,'items':[{'id':i,'name':str(i),
                    'criterion':str(i),'status':'PASS'} for i in range(1,21)]}
        audits={}
        for index in range(1,4):
            audits[index]={'source_fingerprint':'test-source','matrix_sha256':'matrix-digest',
                           'review_id':index,'model':'gemini-4-neon-high',
                           'review_started_at':future,'review_finished_at':future,
                           'release_ready':True,'verdict':'READY_FOR_FIRST_STABLE_RELEASE',
                           'conversation_id':f'independent-conversation-{index}-uuid',
                           'blockers':[],'evidence':['mock-file-A','mock-file-B']}
        def mock_read(path):
            if path==self.funcs['MATRIX']:
                return matrix
            for index in audits:
                if str(path).endswith(f'neon-{index}/verdict.json'):
                    return audits[index]
            return {}
        with patch.dict(fn.__globals__,{
                 'fingerprint':lambda:'test-source',
                 'read':mock_read,
                 'validate_matrix_markdown':lambda items:None,
                 'validate_evidence':lambda item,fp:(True,'PASS'),
                 '_required_candidate_for_items':lambda *a:None,
                 'flash_status':lambda fp:(True,{'first_ready_at':first}),
                 'matrix_sha256':lambda:'matrix-digest'}):
            report=fn()
        self.assertEqual(report['passed'],20)
        self.assertEqual(report['audit_passed'],0)
        self.assertEqual(report['stage'],'NEON_HIGH_FINAL')

    def test_flash_definition_digest_rejected_if_criteria_changed(self):
        fn=self.funcs['flash_status']
        with tempfile.TemporaryDirectory() as td:
            final=Path(td)/'progress.json'
            final.write_text(json.dumps({
                'model':'gemini-3.8-flash-high','review_ok':True,
                'progress_percent':100,'release_ready':True,
                'source_fingerprint':'test-source',
                'criteria_definition_hash':'older-criteria',
                'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}))
            with patch.dict(fn.__globals__,{'FINAL':final,
                'criteria_definition_hash':lambda:'new-criteria'}):
                self.assertFalse(fn('test-source')[0])

if __name__=='__main__':
    unittest.main()
