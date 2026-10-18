"""Optional real JS/TS syntax parsing in a bounded, secret-filtered worker."""
import importlib.metadata
import json
import sys
import threading
from collections import OrderedDict
from pathlib import Path

from .inspection import digest
from .verification import execute

EXTENSIONS={".js",".mjs",".cjs",".jsx",".ts",".tsx"}
WORKER=Path(__file__).with_name("parser_worker.py")
CACHE=OrderedDict()
LOCK=threading.Lock()


def public():
    versions={}
    for name in ["tree-sitter","tree-sitter-javascript","tree-sitter-typescript"]:
        try:versions[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:versions[name]=None
    return {"versions":versions,"available":all(versions.values()),"mode":"optional-native-subprocess","python":sys.version.split()[0]}


def fingerprint():
    return digest(json.dumps(public(),sort_keys=True)+digest(WORKER.read_bytes()))


def require_current(receipt):
    if receipt.get("parserPolicyHash") and receipt["parserPolicyHash"]!=fingerprint():
        raise ValueError("Parser runtime or grammar changed; verify again")


def scan(files):
    selected={path:source for path,source in files.items() if Path(path).suffix in EXTENSIONS}
    if not selected:return {}
    policy=fingerprint();versions=public()["versions"];results={};pending={}
    with LOCK:
        for path,source in selected.items():
            grammar="tree-sitter-typescript" if Path(path).suffix in {".ts",".tsx"} else "tree-sitter-javascript"
            if not versions["tree-sitter"] or not versions[grammar]:
                results[path]={"status":"unavailable","parser":"tree-sitter","imports":[],"symbols":[],"risks":[],
                    "diagnostics":[{"line":1,"message":"Optional grammar is not installed in the app's Python environment"}]}
                continue
            key=(policy,Path(path).suffix,digest(source))
            if key in CACHE:results[path]=json.loads(CACHE[key]);CACHE.move_to_end(key)
            else:pending[path]=source
    if pending:
        execution=execute(WORKER.parent,["{python}","-I",str(WORKER)],timeout=15,
            input_bytes=json.dumps(pending,ensure_ascii=False).encode(),output_limit=256_000,retain_limit=256_000)
        try:
            if execution["status"]!="passed" or execution["outputTruncated"]:raise ValueError()
            records=json.loads(execution["output"])
            if not isinstance(records,dict) or set(records)!=set(pending):raise ValueError()
            for path,record in records.items():
                if not isinstance(record,dict) or record.get("status") not in ("parsed","invalid","incomplete","unavailable") or not isinstance(record.get("parser"),str):raise ValueError()
                if any(not isinstance(record.get(k),list) or len(record[k])>601 for k in ["imports","symbols","risks","diagnostics"]):raise ValueError()
                for kind in ["imports","symbols","risks","diagnostics"]:
                    for item in record[kind]:
                        if not isinstance(item,dict) or type(item.get("line")) is not int or not 1<=item["line"]<=100_000:raise ValueError()
                        if kind=="imports" and (not isinstance(item.get("module"),str) or not 0<len(item["module"])<=500 or not isinstance(item.get("kind"),str)):raise ValueError()
                        if kind=="symbols" and (not isinstance(item.get("name"),str) or len(item["name"])>100 or not isinstance(item.get("kind"),str)):raise ValueError()
                        if kind=="risks" and item.get("rule") not in ("security.js-eval","security.dom-html","performance.sync-io"):raise ValueError()
                        if kind=="diagnostics" and (not isinstance(item.get("message"),str) or len(item["message"])>500):raise ValueError()
            results.update(records)
            with LOCK:
                for path,record in records.items():
                    # Failures/timeouts are deliberately retried on an explicit later scan.
                    if record["status"] in {"parsed","invalid"}:
                        CACHE[(policy,Path(path).suffix,digest(pending[path]))]=json.dumps(record)
                while len(CACHE)>128:CACHE.popitem(last=False)
        except (ValueError,TypeError):
            for path in pending:
                results[path]={"status":"incomplete","parser":"tree-sitter","imports":[],"symbols":[],"risks":[],
                    "diagnostics":[{"line":1,"message":"Syntax worker failed, timed out or exceeded its output budget"}]}
    return results
