# Stage 3 analysis depth

Research/design checkpoint: 18 October 2026. This pillar remains in progress; parser work alone does not complete dataflow, dependency vulnerability, reachability or SBOM requirements.

## Contracts and decisions

- [Official Tree-sitter Python bindings](https://tree-sitter.github.io/py-tree-sitter/) and [grammar setup](https://github.com/tree-sitter/py-tree-sitter) provide compiled wheels, real syntax trees and versioned grammar ABI compatibility. Use the individual official JavaScript and TypeScript grammars instead of a large all-language pack. [TypeScript and TSX use separate grammars](https://github.com/tree-sitter/tree-sitter-typescript). Reject recovery/error/missing nodes as successful syntax validation; a recovered tree is not evidence of valid source.
- Parser execution will be a bounded, secret-filtered subprocess using only app-installed libraries, not imports from the inspected checkout. Source is data on stdin. No dependency installation, project build, test execution or cloud call occurs during parsing. Bound input, output, time and node traversal; label missing/incompatible parsers and truncated work explicitly. A subprocess is not an OS sandbox.
- Python's built-in AST now supports [bounded interprocedural traces](DATAFLOW.md): explicit sources, assignments, direct helper calls and sinks, with visible unsupported/dynamic cases. No claim of complete whole-program analysis or proof that an absent trace is safe.
- [OSV query](https://google.github.io/osv.dev/post-v1-query/) and [batch query](https://google.github.io/osv.dev/post-v1-querybatch/) operate on exact package/version or commit coordinates. Batch responses contain advisory IDs/modified times and per-query pagination. Query private coordinates only after explicit opt-in; bound requests/pages/advisory bodies and mark failed or incomplete feeds. Do not interpret absence of data after an error as no vulnerabilities.
- [CycloneDX's pinned 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json) supports component identities, dependency edges and incomplete compositions. Export a pre-build inventory with stable component references and explicit completeness; do not invent installed versions, reachability, fixes, licenses or signatures. Validate generated exports against the pinned official schema. Version 1.6 is a deliberate compatibility target, not a claim that it is the latest specification.

## Parser installation and behavior

Optional, free and lightweight. Python AST inspection and the original workbench require no packages. To add the native JS/TS grammars on Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-stage3.txt
.\.venv\Scripts\python.exe app.py
```

`start.bat` and `start.ps1` select `.venv\Scripts\python.exe` when present. Other platforms can create `.venv`, install using `.venv/bin/python -m pip` and start with `.venv/bin/python app.py`. Existing optional Stage 2 capabilities still require their separately documented packages in the same environment. No scan installs dependencies. Windows acceptance used the three official pinned wheels (approximately 470 KB of downloads), not a local model or compiler.

Settings → Local data lists active grammar versions. Analysis receipts record per-file parser/status and syntax errors. Missing grammars retain explicitly counted heuristic inspection; JSX/TS/TSX patches remain blocked when their syntax cannot be validated. Valid native syntax enables structural verification, not automatic approval, runtime proof or TypeScript type checking. Comments and strings do not become imports or sink calls in the native path. Dynamic imports with nonliteral paths, escaped module specifiers and runtime module resolution are outside the current static graph.

The fixed worker accepts up to 400 supported files/2 MB total/96 KB each through bounded stdin, has a 15-second batch deadline and 256 KB output bound, and caps traversal at 50,000 nodes/two seconds/600 evidence items per file. It imports only app-environment grammar packages, with no inherited provider/home variables or project imports. Failure, invalid recovered syntax and incomplete traversal are visible. These are process budgets, not hard OS CPU/memory isolation. Cached evidence is bounded in memory and binds exact source, dialect and parser policy.

Verification binds worker code, runtime and grammar-version fingerprints. Parser changes during a check fail the receipt; later changes block apply/publication. Evaluation receipts also retain parser identity and withhold complete status for parser failures. The 28-case synthetic native-parser baseline is TP 12 / FP 1 / FN 2 (F1 88.9%); the prior heuristic baseline was TP 12 / FP 2 / FN 2. The removed false positive was `eval(...)` inside a string. A constant HTML assignment remains noisy and two Python cases remain missed. This small authored fixture is not production precision/recall. See [native result](evaluation-parser-baseline.json).

## Acceptance still required

Current tests exercise real Windows grammar wheels on valid/invalid JSX/TSX/TypeScript, comment/string noise, import edges, missing grammar, incomplete/failed worker output, node limits and patch syntax/apply guards. Browser parser evidence shows three parsed files, one deliberate syntax failure, one real import edge and one DOM candidate, with no project execution or cloud calls during parsing. Other-platform and incompatible-binary operator validation remains separate. Bounded Python flow and [native JS/TS flow](JS_DATAFLOW.md) now have separate automated/browser acceptance, explicit assumptions and model-bound patch verification. [Dependency intelligence](DEPENDENCIES.md) adds supported lock/manifest inventory, explicit live OSV lookup, incomplete-feed tests, static import candidates and schema-validated CycloneDX export. Next: fuller semantic and dependency symbol/call reachability, verified lock upgrades, expanded ecosystem coverage and final pillar audit.
