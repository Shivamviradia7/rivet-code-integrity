"""Bounded, explicitly trusted local execution. This is not an OS sandbox."""
import json
import math
import os
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from .inspection import digest
from .providers import redact

OUTPUT_LIMIT = 64_000
RETAIN_LIMIT = 16_000
TOTAL_SECONDS = 120


def write_sources(root, files):
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))


def execute(root, argv, timeout=45, input_bytes=None, output_limit=OUTPUT_LIMIT, retain_limit=RETAIN_LIMIT):
    """No shell, inherited secrets or unbounded output spool; trusted code only."""
    started = time.monotonic()
    if input_bytes is not None and (not isinstance(input_bytes,bytes) or len(input_bytes)>4_000_000):raise ValueError("Command input exceeded its byte budget")
    command = [sys.executable if arg == "{python}" else arg for arg in argv]
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "LANG", "LC_ALL"}
    env = {k:v for k,v in os.environ.items() if k.upper() in allowed}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", NO_COLOR="1")
    output, overflow = bytearray(), threading.Event()
    code, reason, cleanup = None, None, True
    try:
        process = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, shell=False,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0,
            start_new_session=os.name!="nt")
    except (OSError, subprocess.SubprocessError):
        return {"status":"failed","exitCode":None,"reason":"launch_failed","durationMs":round((time.monotonic()-started)*1000),
                "output":"Could not run the configured command; check its executable and dependencies.","command":argv,"outputTruncated":False,"cleanupComplete":True}

    def drain():
        try:
            while True:
                chunk=process.stdout.read1(4096)
                if not chunk:break
                room=output_limit-len(output)
                output.extend(chunk[:room])
                if len(chunk)>room:
                    overflow.set()
                    break
        except OSError:pass
    reader=threading.Thread(target=drain,daemon=True,name="rivet-command-output")
    reader.start()
    writer=None
    if input_bytes is not None:
        def feed():
            try:process.stdin.write(input_bytes);process.stdin.close()
            except (OSError,BrokenPipeError):pass
        writer=threading.Thread(target=feed,daemon=True,name="rivet-command-input");writer.start()
    deadline=started+max(.01,timeout)
    while True:
        code=process.poll()
        if overflow.is_set():reason="output_limit";break
        if code is not None and not reader.is_alive():break
        if time.monotonic()>=deadline:reason="timeout";break
        time.sleep(.01)
    if reason:
        try:
            if os.name=="nt":
                subprocess.run(["taskkill","/PID",str(process.pid),"/T","/F"],capture_output=True,timeout=5,shell=False)
            else:os.killpg(process.pid,signal.SIGKILL)
        except (OSError,subprocess.SubprocessError):cleanup=False
        try:
            if process.poll() is None:process.kill()
            code=process.wait(timeout=5)
        except (OSError,subprocess.SubprocessError):cleanup=False
    reader.join(timeout=1)
    if reader.is_alive():cleanup=False
    else:process.stdout.close()
    if writer:
        writer.join(timeout=1)
        if writer.is_alive():cleanup=False
    return {"status":"passed" if code==0 and not reason and cleanup else "failed","exitCode":code,"reason":reason,
            "durationMs":round((time.monotonic()-started)*1000),"output":redact(bytes(output[:retain_limit]).decode("utf-8",errors="replace")),
            "command":argv,"outputTruncated":len(output)>retain_limit or overflow.is_set(),"cleanupComplete":cleanup}


def regression_check(root, argv):
    result=execute(root,argv)
    note={"timeout":"Timed out after 45 seconds. ","output_limit":"Stopped at the 64 KB output budget. ",
          "launch_failed":"Command could not be started. "}.get(result["reason"],f"Exit code {result['exitCode']}. ")
    return {"name":"Repository regression tests","status":result["status"],"detail":note+result["output"],
            "command":argv,"execution":result,
            "environment":"Disposable source copy; not an OS sandbox. Provider keys and home variables are not inherited."}


def compare_tests(files, updated, argv, runner=regression_check):
    with tempfile.TemporaryDirectory(prefix="rivet-baseline-") as before_dir, tempfile.TemporaryDirectory(prefix="rivet-patched-") as after_dir:
        before_root,after_root=Path(before_dir),Path(after_dir)
        write_sources(before_root,files);write_sources(after_root,updated)
        before=runner(before_root,argv)
        after=runner(after_root,argv)
    verdict=("passed" if before["status"]==after["status"]=="passed" else
             "regression" if before["status"]=="passed" else
             "baseline-failed")
    return {"runner":"local-trusted","verdict":verdict,"baseline":before,"patched":after,
            "sourceHash":digest(json.dumps(files,sort_keys=True)),"patchedHash":digest(json.dumps(updated,sort_keys=True)),
            "limit":"Exit-code comparison of the configured command, not exhaustive test equivalence or OS isolation."}


def metric(output):
    try:
        value=json.loads(output)
        if not isinstance(value,dict) or set(value)!={"metric","unit","value"}:raise ValueError()
        if not isinstance(value["metric"],str) or not re.fullmatch(r"[A-Za-z0-9_. /-]{1,80}",value["metric"]):raise ValueError()
        if not isinstance(value["unit"],str) or not re.fullmatch(r"[A-Za-z0-9_/.-]{1,24}",value["unit"]):raise ValueError()
        if type(value["value"]) not in {int,float} or not math.isfinite(value["value"]) or value["value"]<=0:raise ValueError()
        return value
    except (ValueError,TypeError,KeyError,OverflowError):
        raise ValueError('Benchmark must emit only {"metric":"name","unit":"ms","value":positive_finite_number}') from None


def compare_benchmark(files,updated,repo):
    argv=repo["benchmarkCommand"];samples={"baseline":[],"patched":[]};executions=[];identity=None
    started=time.monotonic();failure=None
    for iteration in range(repo.get("benchmarkIterations",3)):
        # Alternate order and start each observation in a fresh source copy.
        for side in (["baseline","patched"] if iteration%2==0 else ["patched","baseline"]):
            remaining=TOTAL_SECONDS-(time.monotonic()-started)
            if remaining<=0:failure="Benchmark comparison exhausted its 120-second total budget";break
            with tempfile.TemporaryDirectory(prefix="rivet-benchmark-") as directory:
                root=Path(directory);write_sources(root,files if side=="baseline" else updated)
                result=execute(root,argv,timeout=min(15,remaining))
            executions.append({"side":side,"iteration":iteration+1,**result})
            if result["status"]!="passed" or result["outputTruncated"]:
                failure="Benchmark command failed, timed out or exceeded its output budget";break
            try:measurement=metric(result["output"])
            except ValueError as exc:failure=str(exc);break
            current=(measurement["metric"],measurement["unit"])
            if identity is not None and current!=identity:failure="Benchmark metric or unit changed between samples";break
            identity=current;samples[side].append(measurement["value"])
        if failure:break
    receipt={"runner":"local-trusted","command":argv,"samples":samples,"executions":executions,
             "direction":repo.get("benchmarkDirection","lower"),"tolerancePercent":repo.get("benchmarkTolerancePercent",10),
             "durationMs":round((time.monotonic()-started)*1000),"status":"incomplete" if failure else "completed",
             "error":failure,"limits":{"perCommandSeconds":15,"totalSeconds":TOTAL_SECONDS,"outputBytes":OUTPUT_LIMIT},
             "caveat":"Measured command metric on this host; shared-host noise, command fidelity and unmeasured workloads remain outside this evidence."}
    if failure:return receipt
    medians={side:statistics.median(values) for side,values in samples.items()}
    spread={side:statistics.median(abs(v-medians[side]) for v in values)/medians[side] for side,values in samples.items()}
    delta=(medians["patched"]/medians["baseline"]-1)*100
    regression=delta if receipt["direction"]=="lower" else -delta
    receipt.update(metric=identity[0],unit=identity[1],medians=medians,relativeMad=spread,changePercent=round(delta,3),
                   verdict="noisy" if max(spread.values())>.2 else "regression" if regression>receipt["tolerancePercent"] else "within-budget")
    return receipt
