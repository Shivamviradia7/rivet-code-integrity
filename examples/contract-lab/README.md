# Declared cross-repository contract example

Register provider/ and consumer/ as two separate repositories and scan both with cloud review off. Create a Repository group, select those two members, and declare the provider's schema.json and consumer's schema.json as an exact-artifact contract using their IDs from the editor. These files start with identical UTF-8 bytes. No packages, service, model call or source execution is required.

Enable new-edge enforcement, run a group check to observe the missing baseline, review the baseline preview and accept its exact saved import edges. Recheck to observe matching artifacts and no new edges. Save a new revision with a forbidden boundary from main.py to domain/* on the provider to observe policy failure. Old revisions/baselines/checks remain reviewable. A differing or omitted schema produces failed or incomplete contract evidence after rescanning; it never fetches a referenced document or calls a service.

This demonstrates a declared artifact policy over saved snapshots. It does not validate the schema, prove API compatibility, discover actual network consumers or grant repository permissions. See ../../docs/CROSS_REPOSITORY.md for enforcement, CI and limits.
