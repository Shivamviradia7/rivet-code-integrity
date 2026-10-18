"""Explicit workbench orchestration of trusted, pinned remote test jobs."""
import json
import os

from .inspection import digest
from .sandbox import Client, IMAGE


class RemoteVerification:
    def __init__(self, engine):
        self.engine, self.store = engine, engine.store

    def configuration(self):
        client = Client()
        image = os.getenv("RIVET_RUNNER_IMAGE", "")
        if not IMAGE.fullmatch(image):
            raise ValueError("Pin RIVET_RUNNER_IMAGE to the operator-reviewed immutable sha256 image on the app server")
        return client, image

    def policy(self, repo):
        policy = self.engine.repository(repo["id"])
        connection = None
        if repo.get("remote"):
            connection = self.store.get("connections", repo.get("connectionId"))
            if not connection or not connection.get("enabled") or not connection.get("policyRepoId"):
                raise ValueError("Remote snapshots require an enabled connection with an owner-selected execution policy")
            policy = self.engine.repository(connection["policyRepoId"])
            if policy.get("remote"):
                raise ValueError("Execution policy must come from an owner-configured local repository")
        return {"policyRepoId": policy["id"], "connectionId": connection["id"] if connection else None,
                "allowed": policy.get("allowRemoteExecution") is True,
                "command": policy.get("remoteTestCommand", [])}

    def fingerprint(self, repo):
        client, image = self.configuration()
        return digest(json.dumps({"origin": client.url, "image": image, "policy": self.policy(repo)}, sort_keys=True))

    def public(self, repo=None):
        # No network request, source, token value or token hash is exposed here.
        result = {"configured": False, "allowed": False, "command": [], "origin": None, "image": None}
        try:
            client, image = self.configuration()
            result.update(configured=True, origin=client.url, image=image)
        except ValueError:
            pass
        if repo:
            try:
                policy = self.policy(repo)
                result.update(allowed=policy["allowed"] and bool(policy["command"]), command=policy["command"])
            except ValueError:
                pass
        return result

    def health(self):
        client, image = self.configuration()
        capabilities = client.capabilities()
        if capabilities["image"] != image:
            raise ValueError("Runner image changed; operator review and an updated pin are required")
        self.store.event("runner.health-checked", image=image)
        return {**capabilities, "origin": client.url, "caveat": "Trusted worker reports; not cryptographic attestation or live adversarial isolation validation."}

    def compare(self, repo, files, updated, consent=False):
        if consent is not True:
            raise ValueError("Explicit per-verification source-sharing consent is required for the remote runner")
        policy = self.policy(repo)
        if not policy["allowed"] or not policy["command"]:
            raise ValueError("An owner must configure and permit the separate remote test command first")
        client, image = self.configuration()
        expected = self.fingerprint(repo)
        results = {}
        for side, source in [("baseline", files), ("patched", updated)]:
            try:
                if self.fingerprint(repo) != expected:
                    raise ValueError("Remote execution configuration or permission changed during verification")
                # The client checks the current image BEFORE sending source.
                remote = client.run(source, policy["command"], source_consent=True, expected_image=image)
                execution = remote["execution"]
                results[side] = {"name": "Repository regression tests", "status": execution["status"],
                    "detail": f"Remote {side} command: {execution['status']}. " + execution["output"],
                    "execution": execution, "remote": remote}
            except ValueError as exc:
                results[side] = {"name": "Repository regression tests", "status": "unavailable",
                    "detail": str(exc), "execution": None}
                break
        if "patched" not in results:
            results["patched"] = {"name": "Repository regression tests", "status": "unavailable",
                "detail": "Not submitted after an incomplete remote job. No host fallback or automatic retry.", "execution": None}
        verdict = ("incomplete" if any(r["status"] == "unavailable" for r in results.values()) else
                   "passed" if all(r["status"] == "passed" for r in results.values()) else
                   "regression" if results["baseline"]["status"] == "passed" else "baseline-failed")
        self.store.event("runner.compared", repoId=repo["id"], verdict=verdict, image=image)
        return {"runner": "remote-isolated", "verdict": verdict, **results, "configurationHash": expected,
                "origin": client.url, "image": image,
                "sourceHash": digest(json.dumps(files, sort_keys=True)), "patchedHash": digest(json.dumps(updated, sort_keys=True)),
                "limit": "Two fresh remote jobs. Worker reports namespace/resource enforcement and cleanup; this is not cryptographic attestation or exhaustive correctness."}

    def require_current(self, repo, receipt):
        expected = receipt.get("remoteExecutionHash")
        if expected and expected != self.fingerprint(repo):
            raise ValueError("Remote execution policy, origin or image changed; verify again")
