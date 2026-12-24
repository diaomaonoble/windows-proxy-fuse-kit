"""One ordinary-user observer process; never starts, stops or repairs a production fuse."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import logging
from logging.handlers import TimedRotatingFileHandler
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import win32api,win32con,win32event,win32gui,win32process
from collector import Collector,atomic_json,ROOT
import envjournal

MUTEX_NAME='Local\\ProxyFuseMonitor.v1'
SHOW_MESSAGE='ProxyFuseMonitor.ShowPanel.v1'
STATE=ROOT/'state.json'
UI_STATE=ROOT/'ui-runtime.json'
PROCESS=ROOT/'process.json'

class InstanceLock:
    def __init__(self,name=MUTEX_NAME):
        self.handle=win32event.CreateMutex(None,False,name)
        self.first=win32api.GetLastError()!=183
    def close(self):
        if self.handle is not None:self.handle.Close();self.handle=None

def startup_command(hidden=True):
    exe=str(Path(sys.executable).with_name('pythonw.exe'))
    return subprocess.list2cmdline([exe,'-B',str(ROOT/'independent_start.py'),'observer']+(['--hidden'] if hidden else []))

def state_signature(doc):
    return json.dumps({i:{k:r.get(k) for k in ('guard_pid','guard_created','gate','decision_ok','binding_ok','frozen_ok','errors')}
                       for i,r in doc.get('instances',{}).items()},sort_keys=True,ensure_ascii=True)

def journal_due(previous,current,last_mono,now_mono):
    return previous is None or previous!=current or now_mono-last_mono>=60.

def journal_summary(doc):
    keys=('guard_pid','guard_created','heartbeat_at','gate','runtime_node','decision_ok','dns_ok','dns_approved','binding_ok','frozen_ok','errors')
    return {'at':dt.datetime.now().astimezone().isoformat(),'sequence':doc.get('seq'),
            'sampled_at':doc.get('sampled_at'),'instances':{i:{k:r.get(k) for k in keys}
                       for i,r in doc.get('instances',{}).items()}}

def logger():
    folder=ROOT/'logs';folder.mkdir(exist_ok=True)
    log=logging.getLogger('claude-fuse-observer');log.setLevel(logging.INFO);log.propagate=False
    if not log.handlers:
        handler=TimedRotatingFileHandler(folder/'heartbeat.jsonl',when='midnight',backupCount=14,encoding='utf-8',delay=True)
        handler.setFormatter(logging.Formatter('%(message)s'));log.addHandler(handler)
    return log

def publish(document,state_path=STATE,log_dir=None,journal_state=None):
    """状态快照 + Claude 环境变动日志；日志失败绝不影响采集与显示。"""
    atomic_json(state_path,document)
    try:
        if journal_state is None:
            journal_state=(Path(log_dir).parent/'env-journal-state.json') if log_dir else (ROOT/'state'/'env-journal-state.json')
        return len(envjournal.record(document,log_dir=log_dir,state_path=journal_state))
    except Exception as exc:
        try:
            (ROOT/'logs').mkdir(exist_ok=True)
            with (ROOT/'logs'/'envjournal-errors.jsonl').open('a',encoding='utf-8') as handle:
                handle.write(json.dumps({'at':dt.datetime.now().astimezone().isoformat(),
                                         'env_journal_error':type(exc).__name__},ensure_ascii=False)+'\n')
        except OSError:
            pass
        return 0

def collect_loop(stop_event, additional=None):
    log=logger();previous=None;last_log=0.;counter=0;c=None
    while not stop_event.is_set():
        started=time.monotonic();counter+=1
        try:
            if c is None:c=Collector()
            doc=c.collect()
        except Exception as exc:
            doc={'schema':'claude-fuse-monitor/1','seq':counter,'sampled_at':time.time(),'read_only':True,
                 'instances':{i:{'binding_ok':False,'error_type':type(exc).__name__} for i in ('native','sandbox1','sandbox2','sandbox3')}}
        if additional is not None:
            from observer_extensions import attach
            doc=attach(doc,additional)
        try:
            publish(doc);signature=state_signature(doc);now=time.monotonic()
            if journal_due(previous,signature,last_log,now):
                log.info(json.dumps(journal_summary(doc),ensure_ascii=False));previous=signature;last_log=now
        except Exception as exc:
            # No raw exception string: it may contain private paths/configuration.
            log.error(json.dumps({'at':dt.datetime.now().astimezone().isoformat(),'observer_write_error':type(exc).__name__}))
        stop_event.wait(max(.25,3.-(time.monotonic()-started)))

def request_existing():
    """Contact only the independently verified observer's own hidden message window."""
    try:
        import psutil
        record=json.loads(UI_STATE.read_text(encoding='utf-8'))
        pid=record.get('pid');hwnd=record.get('message_hwnd')
        if type(pid) is not int or type(hwnd) is not int or not win32gui.IsWindow(hwnd):return False
        if win32process.GetWindowThreadProcessId(hwnd)[1]!=pid:return False
        p=psutil.Process(pid);args=p.cmdline()
        if len(args)<3 or Path(args[2]).resolve()!=ROOT/'run_monitor.py':return False
        if Path(p.exe()).resolve()!=Path(sys.executable).with_name('pythonw.exe').resolve():return False
        win32gui.PostMessage(hwnd,win32gui.RegisterWindowMessage(SHOW_MESSAGE),0,0)
        return True
    except (OSError,ValueError,KeyError,TypeError):return False

def main():
    p=argparse.ArgumentParser();p.add_argument('--hidden',action='store_true');args=p.parse_args()
    lock=InstanceLock()
    if not lock.first:
        try:return 0 if request_existing() else 2
        finally:lock.close()
    try:
        import psutil
        from ui.monitor_ui import MonitorApp
        own=psutil.Process(os.getpid())
        atomic_json(PROCESS,{'pid':own.pid,'created':own.create_time(),'exe':own.exe(),
                            'script':str(ROOT/'run_monitor.py'),'started_at':time.time(),'read_only_observer':True})
        from monitor_la import LACollector
        from monitor_h import HCollector
        panel=MonitorApp(STATE,runtime_path=UI_STATE,start_hidden=args.hidden,include_la=True,include_h=True)
        thread=threading.Thread(target=collect_loop,args=(panel.stop_event,{'antigravity_la':LACollector(),'antigravity_h':HCollector()}),name='FourFuseCollector',daemon=True)
        thread.start()
        panel.run()
        panel.stop_event.set();thread.join(timeout=8.)
        return 0
    finally:lock.close()

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as exc:
        logger().error(json.dumps({'at':dt.datetime.now().astimezone().isoformat(),'observer_fatal':type(exc).__name__}))
        raise SystemExit(1)
