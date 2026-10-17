"""Fixed container entrypoint. Never used as a host execution fallback."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0,"/opt/rivet")
from rivet.sandbox import validate_bundle,validate_isolation
from rivet.verification import execute,write_sources


def isolation_probe():
    status={line.split(":",1)[0]:line.split(":",1)[1].strip() for line in Path("/proc/self/status").read_text().splitlines() if ":" in line}
    cgroup=Path("/sys/fs/cgroup")
    quota,period=(cgroup/"cpu.max").read_text().split()
    interfaces=sorted(line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line)
    space=os.statvfs("/work")
    return validate_isolation({"uid":os.getuid(),"pid":os.getpid(),"seccomp":int(status["Seccomp"]),"capEff":int(status["CapEff"],16),"noNewPrivileges":int(status["NoNewPrivs"]),
        "rootReadonly":bool(os.statvfs("/").f_flag & os.ST_RDONLY),"interfaces":interfaces,
        "memoryMax":int((cgroup/"memory.max").read_text()),"pidsMax":int((cgroup/"pids.max").read_text()),
        "cpuQuota":int(quota),"cpuPeriod":int(period),"workBytes":space.f_blocks*space.f_frsize})


def main():
    try:
        raw=sys.stdin.buffer.read(4_000_001)
        if len(raw)>4_000_000:raise ValueError()
        job=json.loads(raw);validate_bundle(job)
        proof=isolation_probe()  # Refuse execution when any enforcement evidence is absent.
        write_sources(Path("/work"),job["files"])
        result=execute(Path("/work"),job["argv"],timeout=45)
        print(json.dumps({"probe":proof,"execution":result}),flush=True)
        return 0
    except Exception:
        print('{"error":"Sandbox refused incomplete source or isolation configuration"}',flush=True)
        return 2


if __name__=="__main__":raise SystemExit(main())
