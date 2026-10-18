"""Bounded source inspection, optional native grammars and explicit Python taint models."""
import ast
import fnmatch
import hashlib
import os
import re
import subprocess
from pathlib import Path

SOURCE_EXT = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".yaml", ".yml", ".toml"}
DEPENDENCY_NAMES={"package.json","package-lock.json","npm-shrinkwrap.json","uv.lock","poetry.lock","Pipfile.lock","yarn.lock","pnpm-lock.yaml","bun.lock","bun.lockb","Cargo.lock","Cargo.toml","go.mod","go.sum","Gemfile.lock","composer.lock","composer.json","pom.xml","build.gradle","build.gradle.kts"}
SKIP = {".git", ".rivet", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".next", ".data", ".codex", ".agents"}
MAX_FILES, MAX_FILE, MAX_TOTAL = 400, 96_000, 2_000_000
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def digest(value):
    return hashlib.sha256(value.encode("utf-8") if isinstance(value, str) else value).hexdigest()


_LOADED_INSPECTION_HASH=digest(Path(__file__).read_bytes())


def dependency_file(path):
    p=Path(path);name=p.name
    return name in DEPENDENCY_NAMES or name=="pyproject.toml" or name.startswith("pylock.") and name.endswith(".toml") or name.endswith((".txt",".in")) and (name.startswith(("requirements","constraints")) or "requirements" in p.parts)


def inspectable(path):
    return Path(path).suffix in SOURCE_EXT or dependency_file(path)


def reparse(path):
    try:
        return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except OSError:
        return True


def confined(root, relative):
    root = Path(root).resolve()
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("Expected a repository-relative POSIX path")
    part = Path(relative)
    if part.is_absolute() or any(p in {"..", ".git", ".rivet", ".data"} for p in part.parts) or ":" in relative:
        raise ValueError("Path is outside the source boundary")
    current = root
    for item in part.parts:
        current = current / item
        if reparse(current):
            raise ValueError("Symlinks, junctions and missing paths are not writable source")
    result = current.resolve()
    if not result.is_relative_to(root) or not result.is_file():
        raise ValueError("Path is outside the repository")
    return result


def git(root, *args):
    try:
        p = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=", "-C", str(root), *args],
                           capture_output=True, timeout=12, shell=False)
        return p.stdout.decode("utf-8", errors="replace") if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def inventory(root, ignores=(), use_git=True):
    root = Path(root).resolve()
    if not root.is_dir() or reparse(root):
        raise ValueError("Choose an existing local directory, not a symlink or junction")
    git_files = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z") if use_git else None
    if git_files is not None:
        paths = sorted(set(p for p in git_files.split("\0") if p))
    else:
        paths = []
        for directory, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith(".") and not reparse(Path(directory) / d))
            for name in sorted(names):
                paths.append((Path(directory) / name).relative_to(root).as_posix())
            if len(paths) > 12_000:
                break
    files, skipped, total = {}, [], 0
    for relative in paths:
        parts = Path(relative).parts
        if any(p in SKIP or p.startswith(".env") for p in parts) or any(fnmatch.fnmatch(relative, pat) for pat in ignores):
            continue
        if not inspectable(relative):
            continue
        if len(files) >= MAX_FILES or total >= MAX_TOTAL:
            skipped.append("Inventory budget reached; remaining files omitted")
            break
        try:
            path = confined(root, relative)
            size = path.stat().st_size
            if size > MAX_FILE or total + size > MAX_TOTAL:
                skipped.append(relative + " (size limit)")
                continue
            raw = path.read_bytes()
            if b"\0" in raw:
                skipped.append(relative + " (binary source or dependency document)")
                continue
            text = raw.decode("utf-8")
            files[relative] = text
            total += len(raw)
        except (OSError, UnicodeError, ValueError):
            skipped.append(relative + " (unreadable/non-UTF8/symlink)")
    return files, {"files": len(files), "bytes": total, "skipped": skipped[:100],
                   "limits": {"files": MAX_FILES, "fileBytes": MAX_FILE, "totalBytes": MAX_TOTAL}}


def qual(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return qual(node.value) + "." + node.attr
    return ""


def finding(path, line, rule, title, category, severity, explanation, evidence, confidence=0.9, fix=None):
    fingerprint = digest(f"{path}|{rule}|{evidence.strip()}")[:24]
    return {"path": path, "line": max(1, line), "rule": rule, "title": title, "category": category,
            "severity": severity, "explanation": explanation, "evidence": evidence[:1000],
            "confidence": confidence, "origin": "local", "fingerprint": fingerprint,
            "status": "open", "fix": fix, "aiAssessment": None}


def analyze(files, policies=None, baseline=None):
    from .dataflow import policy_hash
    analysis_policy=policy_hash()
    from .parsing import scan as parse_sources
    parsed_js=parse_sources(files)
    policies = policies or {}
    findings, edges, symbols, parse_errors = [], [], {}, []
    module_paths = {}
    for path in files:
        module = path.rsplit(".", 1)[0].replace("/", ".")
        module_paths[module.removesuffix(".__init__")] = path
    def resolve(module, path):
        module = module.removeprefix("./").replace("/", ".")
        if module.startswith("."):
            package = path.rsplit("/", 1)[0].replace("/", ".") if "/" in path else ""
            dots = len(module) - len(module.lstrip("."))
            bits = package.split(".") if package else []
            module = ".".join(bits[:max(0, len(bits) - dots + 1)] + [module.lstrip(".")]).strip(".")
        if module in module_paths:
            return module_paths[module]
        # JS relative imports resolve from importer, not repository root.
        base = (Path(path).parent / module.replace(".", "/")).as_posix()
        for candidate in [module.replace(".", "/"), base]:
            for ext in [".js", ".ts", ".tsx", ".jsx", "/index.ts", "/index.js"]:
                if candidate + ext in files:
                    return candidate + ext
        return None

    all_py_names = set()
    trees = {}
    for path, text in files.items():
        if path.endswith(".py"):
            try:
                tree = ast.parse(text, filename=path)
                trees[path] = tree
                all_py_names.update(n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load))
                all_py_names.update(n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute))
                all_py_names.update(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str))
                all_py_names.update(n.name.split(".")[-1] for n in ast.walk(tree) if isinstance(n, ast.alias))
            except (SyntaxError, ValueError) as exc:
                parse_errors.append({"path": path, "error": str(exc)})
    for path, text in files.items():
        lines = text.splitlines()
        def add(node, rule, title, category, severity, explanation, confidence=0.9, replacement=None):
            line = node if isinstance(node, int) else node.lineno
            evidence = lines[line-1] if line <= len(lines) else ""
            fix = None
            if replacement is not None and evidence.strip():
                fix = {"path": path, "old": evidence, "new": replacement}
            findings.append(finding(path, line, rule, title, category, severity, explanation, evidence, confidence, fix))

        tree = trees.get(path)
        symbols[path] = []
        if tree is not None:
            aliases = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        aliases[alias.asname or alias.name] = alias.name
                        target = resolve(alias.name, path)
                        if target:
                            edges.append({"source": path, "target": target, "line": node.lineno})
                elif isinstance(node, ast.ImportFrom):
                    module = "." * node.level + (node.module or "")
                    target = resolve(module, path)
                    if target:
                        edges.append({"source": path, "target": target, "line": node.lineno})
                    for alias in node.names:
                        aliases[alias.asname or alias.name] = (node.module or "") + "." + alias.name
                        target = resolve(module + "." + alias.name, path)
                        if target:
                            edges.append({"source": path, "target": target, "line": node.lineno})
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    symbols[path].append({"name": node.name, "line": node.lineno, "kind": type(node).__name__})
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node in tree.body and node.name.startswith("_") and not node.name.startswith("__") and not node.decorator_list and node.name not in all_py_names:
                    add(node, "dead.private-helper", "Private helper has no static callers", "dead_code", "low",
                        "No name references were found in the inspected Python files. Dynamic calls or external consumers may still exist.", 0.72)
                if isinstance(node, ast.Call):
                    name = qual(node.func)
                    prefix = name.split(".")[0]
                    name = aliases.get(prefix, prefix) + name[len(prefix):]
                    if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and node.args and not isinstance(node.args[0], ast.Constant):
                        add(node, "security.dynamic-execution", "Dynamic expression reaches code execution", "security", "critical",
                            "Dynamic eval/exec can execute arbitrary code. Replace expression parsing with a constrained format such as JSON; confirm the accepted input contract.", 0.97)
                    if name.endswith(".execute") and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                        add(node, "security.sql-interpolation", "SQL is built through string interpolation", "security", "high",
                            "The query is constructed in the execute call. User-controlled values can alter SQL semantics. Use driver-specific bound parameters.", 0.94)
                    if name.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                        if node.args and not isinstance(node.args[0], (ast.Constant, ast.List, ast.Tuple)):
                            add(node, "security.shell-injection", "Dynamic command runs through a shell", "security", "high",
                                "A dynamic command combined with shell=True can enable shell metacharacter injection. Construct a validated argument list and remove shell execution.", 0.95)
                    if name.startswith(("requests.", "httpx.")) and name.split(".")[-1] in {"get", "post", "put", "delete", "request", "patch"}:
                        timeout = next((k.value for k in node.keywords if k.arg == "timeout"), None)
                        disabled_timeout = isinstance(timeout, ast.Constant) and timeout.value is None
                        missing_timeout = name.startswith("requests.") and timeout is None and not any(k.arg is None for k in node.keywords)
                        # HTTPX has a real default timeout; do not flag its ordinary calls.
                        if missing_timeout or disabled_timeout:
                            old = lines[node.lineno - 1]
                            replacement = None
                            if disabled_timeout and timeout.lineno == node.lineno and node.end_lineno == node.lineno:
                                old = lines[timeout.lineno - 1]
                                raw = old.encode("utf-8")
                                replacement = (raw[:timeout.col_offset] + b"10" + raw[timeout.end_col_offset:]).decode("utf-8")
                            elif node.end_lineno == node.lineno and not any(k.arg is None for k in node.keywords):
                                col = node.end_col_offset - 1
                                # AST offsets are UTF-8 bytes, not Unicode codepoints.
                                raw = old.encode("utf-8")
                                replacement = (raw[:col] + (b", timeout=10" if node.args or node.keywords else b"timeout=10") + raw[col:]).decode("utf-8")
                            add(node, "performance.http-timeout", "Network request has no timeout", "performance", "medium",
                                "An unbounded outbound request can occupy a worker indefinitely. Add a timeout and handle timeout errors at the caller.", 0.94, replacement)
                        for kw in node.keywords:
                            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                                old = lines[kw.value.lineno - 1]
                                replacement = None
                                if kw.value.end_lineno == kw.value.lineno:
                                    raw = old.encode("utf-8")
                                    replacement = (raw[:kw.value.col_offset] + b"True" + raw[kw.value.end_col_offset:]).decode("utf-8")
                                add(kw.value, "security.tls-verification", "TLS certificate verification is disabled", "security", "high",
                                    "verify=False accepts untrusted certificates and enables interception. Restore certificate verification; use a trusted CA bundle for private services.", 0.99, replacement)
                    if name in {"yaml.load", "yaml.unsafe_load"} and not any(k.arg == "Loader" for k in node.keywords):
                        add(node, "security.unsafe-yaml", "YAML loader can construct arbitrary objects", "security", "high",
                            "Use yaml.safe_load for data-only input. Custom Python object tags should not be accepted from untrusted sources.", 0.95)
                if isinstance(node, (ast.For, ast.AsyncFor)):
                    for inner in ast.walk(node):
                        if inner is node:
                            continue
                        if isinstance(inner, (ast.For, ast.AsyncFor)) and ast.dump(node.iter) == ast.dump(inner.iter):
                            add(inner, "performance.nested-iteration", "Collection is rescanned inside its own loop", "performance", "medium",
                                "Nested iteration over the same collection grows quadratically. Check whether an index/set can preserve semantics. This is static complexity evidence, not a runtime benchmark.", 0.86)
                            break
                        if isinstance(inner, ast.Call) and qual(inner.func).endswith((".execute", ".find_one", ".get_by_id")):
                            add(inner, "performance.query-in-loop", "Database access occurs inside a loop", "performance", "medium",
                                "This may create an N+1 query pattern. Consider a batch query; verify transaction ordering and measure query count before changing behavior.", 0.82)
                            break
        if Path(path).suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            parsed=parsed_js[path]
            real=parsed["status"]=="parsed"
            if parsed["status"] in {"invalid","incomplete"}:
                parse_errors.append({"path":path,"error":"; ".join(d["message"] for d in parsed["diagnostics"]) or "Parser rejected incomplete source"})
            imports=parsed["imports"] if real else ([{"module":m.group(1),"line":text.count("\n",0,m.start())+1} for m in re.finditer(r'''(?:from\s*|require\s*\(\s*|import\s*)['"]([^'"]+)['"]''',text)] if parsed["status"]=="unavailable" else [])
            if real:symbols[path]=parsed["symbols"]
            for imported in imports:
                module = imported["module"]
                if module.startswith("."):
                    import posixpath
                    base = posixpath.normpath(posixpath.join(posixpath.dirname(path), module))
                    target = next((p for p in [base] + [base + e for e in [".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js"]] if p in files), None)
                    if target:
                        edges.append({"source": path, "target": target, "line": imported["line"]})
            rules = [
                (r"\beval\s*\(", "security.js-eval", "Dynamic JavaScript execution", "security", "high", "Review eval input provenance. Prefer constrained parsing; this lightweight check does not establish taint flow."),
                (r"\.innerHTML\s*=", "security.dom-html", "Raw HTML reaches a DOM sink", "security", "high", "If the assigned value is untrusted it can introduce XSS. Use textContent for text or a reviewed sanitizer for intentional markup."),
                (r"\b(?:readFileSync|writeFileSync|execSync)\s*\(", "performance.sync-io", "Synchronous I/O can block the event loop", "performance", "medium", "In request handlers synchronous I/O blocks concurrent work. Startup/build scripts may be appropriate; inspect the caller context."),
            ]
            for i, line in enumerate(lines, 1):
                if line.lstrip().startswith(("//", "/*", "*")):
                    continue
                for pattern, rule, title, cat, sev, explanation in rules:
                    if (any(r["line"]==i and r["rule"]==rule for r in parsed["risks"]) if real else parsed["status"]=="unavailable" and re.search(pattern, line)):
                        findings.append(finding(path, i, rule, title, cat, sev, explanation, line, 0.77))
        for i, line in enumerate(lines, 1):
            if re.search(r'''(?i)\b(api_key|secret_key|access_token|password)\s*[:=]\s*['"][^'"]{12,}['"]''', line):
                if "example" not in line.lower() and "placeholder" not in line.lower():
                    findings.append(finding(path, i, "security.embedded-secret", "Credential-like literal is embedded in source", "security", "high",
                        "Move credentials to environment/configured secret storage and rotate any exposed value. Detection does not verify whether this credential is live.", "[credential-like value redacted]", 0.85))
    from .dataflow import analyze as flow_analysis
    flow_issues,flow_coverage=flow_analysis(trees)
    from .jsflow import scan as js_flow_analysis
    js_flow=js_flow_analysis(files,parsed_js)
    for issue in flow_issues+js_flow["issues"]:
        existing=next((f for f in findings if f["path"]==issue["path"] and f["line"]==issue["line"] and f["rule"]==issue["rule"]),None)
        if not existing:
            source_lines=files[issue["path"]].splitlines()
            severity="critical" if issue["rule"]=="security.dynamic-execution" else "high"
            confidence=.82 if issue["uncertain"] else .88 if issue["rule"]=="security.sql-interpolation" else .94
            existing=finding(issue["path"],issue["line"],issue["rule"],issue["title"],"security",severity,
                "A bounded static path connects a modeled untrusted input to this call. "+issue["dataflow"]["assumption"]+". Inspect the trace and callers; this does not establish exploitability.",
                source_lines[issue["line"]-1],confidence)
            findings.append(existing)
        existing["dataflow"]=issue["dataflow"]
        if issue["dataflow"]["kind"]=="bounded-js-ts-taint":existing["confidence"]=max(existing["confidence"],.82 if issue["uncertain"] else .88)
    unique_edges = {f'{e["source"]}>{e["target"]}': e for e in edges}
    edges = list(unique_edges.values())
    for boundary in policies.get("boundaries", []):
        for edge in edges:
            if fnmatch.fnmatch(edge["source"], boundary["from"]) and fnmatch.fnmatch(edge["target"], boundary["to"]):
                findings.append(finding(edge["source"], edge["line"], "architecture.boundary", "Import crosses a forbidden module boundary", "architecture", "medium",
                    boundary.get("reason") or "This dependency violates a repository boundary policy. Introduce an interface in the appropriate layer.", f'{edge["source"]} → {edge["target"]}', 1.0))
    if baseline is not None:
        known = {f'{e["source"]}>{e["target"]}' for e in baseline.get("edges", [])}
        for key, edge in unique_edges.items():
            if key not in known:
                findings.append(finding(edge["source"], edge["line"], "architecture.drift", "New dependency since architecture baseline", "architecture", "low",
                    "A new import edge appeared after the accepted baseline. Review whether the dependency matches the intended architecture; drift is not inherently a bug.", key, 1.0))
    # Bounded DFS detects cycle-closing edges without enumerating every possible cycle.
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge["source"], []).append(edge)
    visited, active = set(), set()
    def visit(path):
        if path in visited:
            return
        visited.add(path)
        active.add(path)
        for edge in adjacency.get(path, []):
            if edge["target"] in active:
                findings.append(finding(path, edge["line"], "architecture.cycle", "Circular module dependency", "architecture", "medium",
                    "A cycle in the static import graph couples initialization and ownership. Consider extracting a shared contract; runtime imports may behave differently.", f'{path} → {edge["target"]}', 0.96))
            elif edge["target"] not in visited:
                visit(edge["target"])
        active.remove(path)
    for path in files:
        visit(path)
    dedup = {f["fingerprint"]: f for f in findings}
    result = sorted(dedup.values(), key=lambda f: (RANK[f["severity"]], -f["confidence"], f["path"], f["line"]))
    return result, {"nodes": [{"path": p, "symbols": symbols[p], "lines": len(files[p].splitlines())} for p in files],
                    "edges": edges, "parseErrors": parse_errors,
                    "parserCoverage":[{"path":p,"status":r["status"],"parser":r["parser"]} for p,r in parsed_js.items()],"dataflow":flow_coverage,"jsDataflow":js_flow["coverage"],"analysisPolicyHash":analysis_policy}
