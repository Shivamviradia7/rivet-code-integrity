# Cross-module JavaScript remediation fixture

The assumed request interface in `api.mjs` passes input through a helper into an HTML-named receiver in `render.mjs`. No server, DOM library, package installation or build is needed. The native JS/TS grammar must be installed in Rivet's Python environment for source-to-sink evidence; generic syntax warnings remain separately labeled without it.

Run local analysis, inspect the cross-file path, and request an AI patch only through a consented cloud author route. The intended contract is literal text. Review the entire diff before verification. A textContent fix should preserve ordinary plain/empty text behavior. Use the separately reviewed compatibility command:

```json
["node", "--test", "tests/contracts.test.mjs"]
```

The two real Node tests use a limited property-setter double. They do not run a browser or establish an XSS exploit. A reviewed Python assertion probe can separately observe which setter the real proposed JavaScript module invokes:

```python
import json
import subprocess

script = """
import { renderMessage } from './render.mjs';
const writes = [];
const element = {
  set innerHTML(value) { writes.push(['html', value]); },
  get innerHTML() { return ''; },
  set textContent(value) { writes.push(['text', value]); },
  get textContent() { return ''; }
};
renderMessage(element, '<em>controlled text</em>');
process.stdout.write(JSON.stringify(writes));
"""
observed = json.loads(subprocess.check_output(
    ['node', '--input-type=module', '-e', script], text=True, timeout=5))
assert observed == [['text', '<em>controlled text</em>']], 'Input reached the HTML setter'
```

Save the probe, review its complete revision and explicitly approve trusted local execution before selecting it in verification. This executes the actual JS module on disposable source copies and records a setter observation: assertion failure before, pass after. It is not browser exploitability, full compatibility or OS isolation evidence. No source is applied automatically; keep the intentionally unsafe fixture out of production.
