# Small measured-performance fixture

`count_collisions` counts ordered equal pairs for a list of integer product IDs. The existing implementation repeats a scan. A histogram implementation can preserve the contract while reducing the work; verify that claim against tests and measurements rather than trusting its complexity label.

Open this directory as a local repository. In Repository Settings, explicitly trust tests `["{python}","-m","unittest","discover","-s","tests"]`. Separately configure/trust benchmark `["{python}","benchmark.py"]`, three paired iterations, lower is better, 10% allowed regression. Nothing from this README is automatically trusted or run.

Scan, propose/review a patch, then select baseline/patched tests and performance during verification. The benchmark uses only Python's standard library and emits a measured JSON value. It exercises a small synthetic integer workload, not production traffic. Each fresh process warms up and reports a median of seven observations, with 20 operations per observation; Rivet compares three or five independent baseline/patched samples.

To run manually: `python -m unittest discover -s tests` and `python benchmark.py`. Do so only when you intend to execute this local fixture.
