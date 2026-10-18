# Dependency intelligence fixture

This authored pre-build fixture declares one intentionally old public coordinate, `npm / lodash@4.17.20`. It is for dependency inventory, native static import evidence, explicitly consented OSV lookup and CycloneDX export. No packages need to be installed, imported or executed. Do not deploy it.

Add this folder in Rivet, run local analysis with cloud review off, then open **Dependencies**. Inspect the component and coverage. Select only this coordinate, choose **Review selected**, inspect the exact destination/payload list and consent to that one request scope. The free OSV response may change over time; failures and partial pages remain visible. Package metadata is sent to `api.osv.dev`; project source and provider credentials are not sent.

Inspect an advisory and any upstream fixed-version events. A literal import is not evidence that the vulnerable function executes. Fixed events do not establish a safe upgrade across all advisories or a tested drop-in patch. No package-manager command runs and no lockfile changes automatically. Export **CycloneDX 1.6** for the pre-build snapshot; composition is explicitly incomplete.
