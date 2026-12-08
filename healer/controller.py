"""Trusted 5-stage GitHub controller for privilege-separated self-healing.

Trusted stages (`prepare`, `publish`, `finalize`) run ONLY from trusted default-branch code
and never execute model-proposed code. AI stages (`repair`, `review`) run in read-only,
dropped-sudo jobs with zero GitHub write or application secrets.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from healer.policy import (
    PolicyError,
    canonical_digest,
    classify_incident,
    commit_sha,
    identifier,
    load_policy,
    require,
    validate_proposal,
    validate_review,
)
from healer.redaction import collect_env_secrets, compute_fingerprint, redact_text
from healer.schema_validate import load_schema, validate_json

BOT_LOGIN = "github-actions[bot]"
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024


def _validate_github_api_path(path: str) -> None:
    path_only = path.split("?", 1)[0]
    lowered = path_only.lower()
    segments = path_only.split("/")
    require(
        (path == "" or path.startswith("/"))
        and "://" not in path
        and "\\" not in path
        and "%2e" not in lowered
        and "%2f" not in lowered
        and all(seg not in (".", "..") for seg in segments),
        f"Unsafe GitHub API path: {path!r}",
    )


class GitHubClient:
    """Thin, path-validated wrapper over `gh api` (no token echoing)."""

    def __init__(self, repo: str) -> None:
        require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) is not None, f"Invalid repository: {repo!r}")
        self.repo = repo

    def api(self, path: str, method: str = "GET", body: Any = None, binary: bool = False) -> Any:
        _validate_github_api_path(path)
        args = ["gh", "api", f"repos/{self.repo}{path}", "--method", method]
        data = None
        if body is not None:
            args += ["--input", "-"]
            data = json.dumps(body).encode("utf-8")
        proc = subprocess.run(args, input=data, capture_output=True, timeout=90)
        if proc.returncode != 0:
            err_detail = redact_text(
                (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip(),
                collect_env_secrets(),
                max_bytes=512,
            )
            msg = f"GitHub API request failed: {method} {path}"
            if err_detail:
                msg = f"{msg} ({err_detail})"
            require(False, msg)
        if binary:
            return proc.stdout
        return json.loads(proc.stdout) if proc.stdout else None

    def branch_sha(self, branch: str) -> str:
        require(re.fullmatch(r"[A-Za-z0-9_./-]+", branch) is not None and ".." not in branch, "Invalid branch name")
        return commit_sha(self.api(f"/git/ref/heads/{branch}")["object"]["sha"])

    def comment(self, issue_number: int | str, body: str) -> None:
        identifier(str(issue_number), "issue number")
        safe_body = redact_text(body, collect_env_secrets(), max_bytes=16000)
        self.api(f"/issues/{issue_number}/comments", "POST", {"body": safe_body})


def write_github_outputs(values: Mapping[str, str], output_path: str | None = None) -> None:
    target = os.environ.get("GITHUB_OUTPUT") if output_path is None else output_path
    if not target:
        return
    with open(target, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            sval = str(value)
            require(
                re.fullmatch(r"[a-z_]+", key) is not None and "\n" not in sval and "\r" not in sval,
                f"Unsafe workflow output key/value: {key!r}",
            )
            fh.write(f"{key}={sval}\n")


def load_json_bounded(path: Path, max_bytes: int = MAX_EVIDENCE_BYTES + 512 * 1024) -> Any:
    require(path.is_file(), f"Missing recovery file: {path.name}")
    require(path.stat().st_size <= max_bytes, f"Recovery file exceeds size limit: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def dedupe_marker(service: str, fingerprint: str) -> str:
    return f"<!-- self-heal:{service}:{fingerprint} -->"


def has_existing_attempt(
    gh: GitHubClient,
    marker: str,
    *,
    max_attempts: int = 1,
    cooldown_hours: int = 24,
    now: datetime | None = None,
) -> bool:
    """Return True if bot-authored tracking issues for `marker` already meet max_attempts within cooldown."""
    current = datetime.now(timezone.utc) if now is None else now
    found = 0
    for page in range(1, 6):
        issues = gh.api(f"/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100&page={page}")
        for issue in issues:
            if issue.get("user", {}).get("login") != BOT_LOGIN:
                continue
            if marker not in (issue.get("body") or ""):
                continue
            if cooldown_hours > 0 and issue.get("created_at"):
                created = datetime.fromisoformat(issue["created_at"].replace("Z", "+00:00"))
                age_hours = (current - created).total_seconds() / 3600.0
                if age_hours > cooldown_hours:
                    continue
            found += 1
            if found >= max_attempts:
                return True
        if len(issues) < 100:
            break
    return False


def prepare_incident(
    *,
    gh: GitHubClient,
    repo_root: Path,
    policy: Mapping[str, Any],
    incident: dict[str, Any],
    recovery_dir: Path,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Trusted stage 1: validate incident, deduplicate, open tracking issue, classify non-code vs repair."""
    validate_json(incident, load_schema("incident"))
    require(incident["repo"] == gh.repo, "Incident repository mismatch")
    allowed_services = {policy["service"], *(policy.get("service_aliases") or ())}
    require(incident["service"] in allowed_services, "Incident service does not match repo policy")

    repo_info = gh.api("")
    default_branch = str(repo_info["default_branch"])
    base_sha = gh.branch_sha(default_branch)

    fp = incident["fingerprint"]
    marker = dedupe_marker(incident["service"], fp)
    if has_existing_attempt(
        gh,
        marker,
        max_attempts=int(policy.get("max_attempts_per_fingerprint", 1)),
        cooldown_hours=int(policy.get("cooldown_hours", 24)),
        now=now,
    ):
        result = {"mode": "skip", "reason": "Duplicate incident within cooldown window", "base_sha": base_sha}
        save_json(recovery_dir / "evidence.json", result)
        return result

    secrets = collect_env_secrets()
    safe_summary = redact_text(incident["summary"], secrets, max_bytes=2000)
    safe_tb = redact_text(incident.get("traceback_redacted", ""), secrets, max_bytes=24576)

    issue_payload: dict[str, Any] = {
        "title": f"Self-heal [{policy['service']}]: {safe_summary[:110]}",
        "body": (
            f"{marker}\n"
            f"- **Service:** `{policy['service']}`\n"
            f"- **Source:** `{incident['source']}`\n"
            f"- **Incident ID:** `{incident['incident_id']}`\n"
            f"- **Fingerprint:** `{fp}`\n"
            f"- **Autonomy Mode:** `{policy['autonomy_mode']}`\n\n"
            f"### Summary\n{safe_summary}\n"
        ),
    }
    if repo_info.get("owner", {}).get("type") == "User":
        issue_payload["assignees"] = [repo_info["owner"]["login"]]
    issue = gh.api("/issues", "POST", issue_payload)
    issue_num = int(issue["number"])

    classification = classify_incident(
        policy,
        summary=safe_summary,
        traceback_text=safe_tb,
        error_class=incident.get("error_class", ""),
    )

    mode = "repair" if classification["eligible"] else "manual"
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "service": policy["service"],
        "repo": gh.repo,
        "incident_id": incident["incident_id"],
        "fingerprint": fp,
        "default_branch": default_branch,
        "base_sha": base_sha,
        "issue": issue_num,
        "mode": mode,
        "classification": classification,
        "summary": safe_summary,
        "traceback_redacted": safe_tb,
        "error_class": incident.get("error_class", ""),
        "failing_ref": incident.get("failing_ref", ""),
        "context_artifact_ref": incident.get("context_artifact_ref", ""),
        "observed_at": (datetime.now(timezone.utc) if now is None else now).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    save_json(recovery_dir / "evidence.json", evidence)

    if mode == "manual":
        gh.comment(
            issue_num,
            f"Classified as **human action required** (`{classification['matched_rule']}`): "
            f"{classification['reason']}\n\nAI code repair was intentionally skipped.",
        )

    return evidence


def dispatch_and_wait(
    gh: GitHubClient,
    workflow: str,
    branch: str,
    inputs: dict[str, str],
    expected_sha: str,
    *,
    timeout: int = 1200,
    poll_interval: int = 10,
    notify_issue: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    before = {
        r["id"]
        for r in gh.api(f"/actions/workflows/{workflow}/runs?event=workflow_dispatch&per_page=100")["workflow_runs"]
    }
    gh.api(f"/actions/workflows/{workflow}/dispatches", "POST", {"ref": branch, "inputs": inputs})
    deadline = time.monotonic() + timeout
    selected: int | None = None
    while time.monotonic() < deadline:
        if selected is None:
            runs = gh.api(f"/actions/workflows/{workflow}/runs?event=workflow_dispatch&per_page=100")["workflow_runs"]
            matches = [
                r
                for r in runs
                if r["id"] not in before
                and r["head_sha"] == expected_sha
                and r["head_branch"] == branch
                and r["actor"]["login"] == BOT_LOGIN
            ]
            require(len(matches) <= 1, "Ambiguous dispatched workflow run")
            if matches:
                selected = int(matches[0]["id"])
                if notify_issue is not None:
                    gh.comment(notify_issue, f"Dispatched `{workflow}`: https://github.com/{gh.repo}/actions/runs/{selected}")
        if selected is not None:
            run = gh.api(f"/actions/runs/{selected}")
            if run["status"] == "completed":
                return run
        sleep_fn(poll_interval)
    raise PolicyError(f"Dispatched workflow {workflow} did not complete within {timeout}s")


def verify_ci_run(
    gh: GitHubClient,
    run: Mapping[str, Any],
    candidate: Mapping[str, Any],
    policy: Mapping[str, Any],
    workflow_id: int,
) -> None:
    require(
        run["workflow_id"] == workflow_id and run["head_repository"]["full_name"] == gh.repo,
        "Untrusted CI workflow or repository",
    )
    require(
        run["event"] == "workflow_dispatch"
        and run["head_sha"] == candidate["head_sha"]
        and run["head_branch"] == candidate["branch"],
        "CI run is not bound to exact recovery commit and branch",
    )
    require(run["actor"]["login"] == BOT_LOGIN and run["run_attempt"] == 1, "CI run was not original bot dispatch")
    require(run["status"] == "completed" and run["conclusion"] == "success", "Recovery CI did not pass")

    required_jobs = list(policy.get("verify_required_jobs") or ())
    if required_jobs:
        jobs = gh.api(f"/actions/runs/{run['id']}/jobs")["jobs"]
        passed = {j["name"] for j in jobs if j.get("conclusion") == "success"}
        missing = [name for name in required_jobs if name not in passed]
        require(not missing, f"Required CI job(s) missing or failed: {', '.join(missing)}")


def publish_candidate(
    *,
    gh: GitHubClient,
    repo_root: Path,
    policy: Mapping[str, Any],
    evidence: Mapping[str, Any],
    proposal: dict[str, Any],
    recovery_dir: Path,
    workflow_run_id: str,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Trusted stage 3: validate proposal against policy, create branch/PR via Git Data API, dispatch exact-head CI."""
    if proposal.get("files") == [] and isinstance(proposal.get("summary"), str):
        safe_summary = redact_text(proposal["summary"], collect_env_secrets(), max_bytes=4000)
        gh.comment(evidence["issue"], f"Repair advisor declined to propose a patch:\n\n```text\n{safe_summary}\n```")
        raise PolicyError("No safe repair proposed; manual intervention required")

    # Collect baseline file contents from trusted checkout for proposed paths.
    base_files: dict[str, str] = {}
    for entry in proposal.get("files", ()):
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            p = repo_root / entry["path"]
            if p.is_file() and not p.is_symlink():
                base_files[entry["path"]] = p.read_text(encoding="utf-8")

    contents = validate_proposal(proposal, policy, base_files)
    require(
        gh.branch_sha(evidence["default_branch"]) == evidence["base_sha"],
        "Default branch moved during repair; automatic recovery stopped",
    )

    base_tree = gh.api(f"/git/commits/{evidence['base_sha']}")["tree"]["sha"]
    tree_entries = []
    for path, content in sorted(contents.items()):
        blob = gh.api("/git/blobs", "POST", {"content": content, "encoding": "utf-8"})
        tree_entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})

    new_tree = gh.api("/git/trees", "POST", {"base_tree": base_tree, "tree": tree_entries})
    commit = gh.api(
        "/git/commits",
        "POST",
        {
            "message": f"fix({policy['service']}): bounded self-heal for {evidence['incident_id']}",
            "tree": new_tree["sha"],
            "parents": [evidence["base_sha"]],
        },
    )
    head_sha = commit_sha(commit["sha"])
    slug = re.sub(r"[^a-z0-9-]+", "-", f"{policy['service']}-{evidence['fingerprint'][:12]}".lower()).strip("-")
    branch = f"self-heal/{slug}"

    gh.api("/git/refs", "POST", {"ref": f"refs/heads/{branch}", "sha": head_sha})
    pr = gh.api(
        "/pulls",
        "POST",
        {
            "title": f"fix({policy['service']}): self-heal {evidence['incident_id']}",
            "head": branch,
            "base": evidence["default_branch"],
            "body": (
                f"{dedupe_marker(policy['service'], evidence['fingerprint'])}\n"
                f"Automated recovery proposal for #{evidence['issue']}.\n\n"
                f"**Autonomy mode:** `{policy['autonomy_mode']}`\n\n"
                f"{redact_text(proposal['summary'], collect_env_secrets(), max_bytes=4000)}\n"
            ),
        },
    )

    candidate: dict[str, Any] = {
        "head_sha": head_sha,
        "base_sha": evidence["base_sha"],
        "branch": branch,
        "pr": int(pr["number"]),
        "pr_url": pr["html_url"],
        "proposal_sha256": canonical_digest(contents),
        "ci_run_id": "",
    }
    save_json(recovery_dir / "candidate.json", candidate)
    gh.comment(evidence["issue"], f"Repair PR opened: {pr['html_url']}. Dispatching exact-head CI.")

    verify_wf = policy["verify_workflow"]
    wf_id = int(gh.api(f"/actions/workflows/{verify_wf}")["id"])
    ci_run = dispatch_and_wait(
        gh,
        verify_wf,
        branch,
        {
            "recovery_head_sha": head_sha,
            "recovery_incident_id": str(evidence["incident_id"]),
            "recovery_workflow_run_id": str(workflow_run_id),
        },
        head_sha,
        notify_issue=int(evidence["issue"]),
        sleep_fn=sleep_fn,
    )
    candidate["ci_run_id"] = str(ci_run["id"])
    save_json(recovery_dir / "candidate.json", candidate)
    verify_ci_run(gh, ci_run, candidate, policy, wf_id)
    return candidate


def verify_pr_tree_and_blobs(
    *,
    gh: GitHubClient,
    repo_root: Path,
    policy: Mapping[str, Any],
    evidence: Mapping[str, Any],
    proposal: dict[str, Any],
    candidate: Mapping[str, Any],
) -> str:
    """Re-verify live PR blobs, regular-file modes (100644), exact SHA, CI run, and unchanged default branch."""
    base_files: dict[str, str] = {}
    for entry in proposal.get("files", ()):
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            p = repo_root / entry["path"]
            if p.is_file() and not p.is_symlink():
                base_files[entry["path"]] = p.read_text(encoding="utf-8")
    contents = validate_proposal(proposal, policy, base_files)

    head = commit_sha(candidate["head_sha"])
    identifier(str(candidate["ci_run_id"]), "CI run ID")
    require(candidate["base_sha"] == evidence["base_sha"], "Candidate base SHA mismatch")

    pr = gh.api(f"/pulls/{candidate['pr']}")
    require(pr["state"] == "open" and not pr.get("draft") and pr["user"]["login"] == BOT_LOGIN,
            "PR is not an open bot-authored recovery PR")
    require(
        pr["head"]["repo"]["full_name"] == gh.repo
        and pr["head"]["ref"] == candidate["branch"]
        and pr["head"]["sha"] == head
        and pr["base"]["ref"] == evidence["default_branch"],
        "PR head/base/repository changed after publish",
    )
    require(
        gh.branch_sha(evidence["default_branch"]) == evidence["base_sha"]
        and gh.branch_sha(candidate["branch"]) == head,
        "Default or recovery branch moved; new verification required",
    )

    comp = gh.api(f"/compare/{evidence['base_sha']}...{head}")
    require(comp["total_commits"] == 1 and len(comp["files"]) == len(contents), "PR commit count or file set changed")

    actual: dict[str, str] = {}
    max_file_bytes = int(policy.get("max_file_bytes", 128 * 1024))
    for f in comp["files"]:
        path = f["filename"]
        require(path in contents and f["status"] in ("added", "modified"), f"Unexpected PR file change: {path}")
        blob = gh.api(f"/git/blobs/{f['sha']}")
        require(blob["size"] <= max_file_bytes and blob["encoding"] == "base64", f"Invalid PR blob for {path}")
        actual[path] = base64.b64decode(blob["content"]).decode("utf-8")

    require(
        actual == contents and canonical_digest(actual) == candidate["proposal_sha256"],
        "Live PR blob contents do not match validated proposal digest",
    )

    tree = gh.api(f"/git/trees/{head}?recursive=1")
    require(not tree.get("truncated"), "Cannot verify truncated Git tree")
    modes = {item["path"]: (item["mode"], item["type"]) for item in tree["tree"]}
    require(
        all(modes.get(path) == ("100644", "blob") for path in contents),
        "Non-regular, executable, or symlink files are prohibited",
    )

    wf_id = int(gh.api(f"/actions/workflows/{policy['verify_workflow']}")["id"])
    ci_run = gh.api(f"/actions/runs/{candidate['ci_run_id']}")
    verify_ci_run(gh, ci_run, candidate, policy, wf_id)
    return commit_sha(tree["sha"])


def merge_exact_tree(
    gh: GitHubClient,
    candidate: Mapping[str, Any],
    evidence: Mapping[str, Any],
    policy: Mapping[str, Any],
    tree_sha: str,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    """Two-parent exact-tree merge with atomic `force: false` update; refuses protected branches."""
    require(
        gh.api(f"/branches/{evidence['default_branch']}")["protected"] is False,
        "Protected default branches require manual/App merge; indirect auto-merge is prohibited",
    )
    merged = gh.api(
        "/git/commits",
        "POST",
        {
            "message": f"Merge pull request #{candidate['pr']}: bounded {policy['service']} self-heal",
            "tree": commit_sha(tree_sha),
            "parents": [evidence["base_sha"], candidate["head_sha"]],
        },
    )
    merge_sha = commit_sha(merged["sha"])
    pr = gh.api(f"/pulls/{candidate['pr']}")
    require(pr["state"] == "open" and pr["head"]["sha"] == candidate["head_sha"], "PR changed immediately before merge")
    require(gh.branch_sha(evidence["default_branch"]) == evidence["base_sha"], "Default branch moved before merge")
    require(
        gh.api(f"/branches/{evidence['default_branch']}")["protected"] is False,
        "Default branch became protected before merge",
    )
    gh.api(f"/git/refs/heads/{evidence['default_branch']}", "PATCH", {"sha": merge_sha, "force": False})
    for _ in range(12):
        pr = gh.api(f"/pulls/{candidate['pr']}")
        if pr.get("merged"):
            require(pr["head"]["sha"] == candidate["head_sha"], "PR head changed during merge confirmation")
            return merge_sha
        sleep_fn(5)
    raise PolicyError("Exact-tree merge pushed but GitHub has not confirmed PR merge")


def finalize_recovery(
    *,
    gh: GitHubClient,
    repo_root: Path,
    policy: Mapping[str, Any],
    evidence: Mapping[str, Any],
    proposal: dict[str, Any],
    candidate: Mapping[str, Any],
    review: dict[str, Any],
    workflow_run_id: str,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Trusted stage 5: revalidate review + PR + CI, then either assign PR (`pr-only`) or exact-tree merge."""
    validate_review(review, candidate)
    tree_sha = verify_pr_tree_and_blobs(
        gh=gh,
        repo_root=repo_root,
        policy=policy,
        evidence=evidence,
        proposal=proposal,
        candidate=candidate,
    )

    run_url = f"https://github.com/{gh.repo}/actions/runs/{workflow_run_id}"
    gh.api(
        f"/statuses/{candidate['head_sha']}",
        "POST",
        {
            "state": "success",
            "context": "self-heal/independent-review",
            "description": "Independent read-only AI review approved this tested commit",
            "target_url": run_url,
        },
    )
    gh.comment(
        candidate["pr"],
        f"**Independent read-only AI review approved** `{candidate['head_sha']}` after recovery CI "
        f"(run `{candidate['ci_run_id']}`).\n\n{redact_text(review['reason'], collect_env_secrets(), max_bytes=4000)}",
    )

    if policy["autonomy_mode"] == "pr-only":
        repo_info = gh.api("")
        if repo_info.get("owner", {}).get("type") == "User":
            gh.api(f"/issues/{candidate['pr']}", "PATCH", {"assignees": [repo_info["owner"]["login"]]})
        gh.comment(
            evidence["issue"],
            f"PR ready for human merge (`pr-only` policy): {candidate.get('pr_url') or '#' + str(candidate['pr'])}.",
        )
        return {"action": "pr_ready_for_human", "pr": candidate["pr"], "tree_sha": tree_sha}

    merge_sha = merge_exact_tree(gh, candidate, evidence, policy, tree_sha, sleep_fn=sleep_fn)
    gh.comment(evidence["issue"], f"Merged bounded self-heal PR #{candidate['pr']} at `{merge_sha}`.")

    # Adapter A: dispatch one non-looping replacement workflow run when configured.
    replacement_wf = (policy.get("replacement_workflow") or "").strip()
    if policy.get("deploy_adapter") == "github-actions" and replacement_wf:
        rep_run = dispatch_and_wait(
            gh,
            replacement_wf,
            evidence["default_branch"],
            {"recovery_origin_incident_id": str(evidence["incident_id"])},
            merge_sha,
            notify_issue=int(evidence["issue"]),
            sleep_fn=sleep_fn,
        )
        gh.comment(
            evidence["issue"],
            f"Replacement run `{replacement_wf}`: {rep_run['html_url']} — **{rep_run['conclusion']}**.",
        )
        if rep_run["conclusion"] == "success":
            gh.api(f"/issues/{evidence['issue']}", "PATCH", {"state": "closed", "state_reason": "completed"})
        else:
            raise PolicyError("Replacement run failed; leaving issue open for manual intervention")

    return {"action": "merged", "pr": candidate["pr"], "merge_sha": merge_sha}


def _format_telemetry_line(label: str, path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        data = load_json_bounded(path, max_bytes=256 * 1024)
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    provider = data.get("provider") or "unknown"
    model = data.get("model") or "default"
    attempts = data.get("attempts")
    attempt_note = f" ({len(attempts)} attempt(s))" if isinstance(attempts, list) else ""
    return f"- **{label}:** `{provider}` (`{model}`){attempt_note}"


def escalate_incomplete_recovery(
    *,
    gh: GitHubClient,
    evidence: Mapping[str, Any],
    recovery_dir: Path,
    reason: str,
    review: Mapping[str, Any] | None = None,
    candidate: Mapping[str, Any] | None = None,
    workflow_run_id: str = "",
) -> dict[str, Any]:
    """Post a redacted escalation comment on the tracking issue when automated recovery cannot complete."""
    secrets = collect_env_secrets()
    lines = [
        f"Automated recovery stopped before completion: {redact_text(reason, secrets, max_bytes=1000)}",
    ]
    if workflow_run_id:
        lines.append(f"- **Workflow run:** https://github.com/{gh.repo}/actions/runs/{workflow_run_id}")
    if candidate and candidate.get("pr_url"):
        lines.append(f"- **Candidate PR:** {candidate['pr_url']}")
    for label, fname in (
        ("Repair backend", "repair_telemetry.json"),
        ("Review backend", "review_telemetry.json"),
    ):
        tline = _format_telemetry_line(label, recovery_dir / fname)
        if tline:
            lines.append(tline)
    if review and isinstance(review, Mapping):
        rev_reason = redact_text(str(review.get("reason") or ""), secrets, max_bytes=2000)
        if rev_reason:
            lines.append(f"\n### Reviewer notes\n{rev_reason}")
        risks = review.get("risks")
        if isinstance(risks, list) and risks:
            lines.append("\n### Risks flagged")
            for r in risks[:10]:
                lines.append(f"- {redact_text(str(r), secrets, max_bytes=400)}")
    gh.comment(evidence["issue"], "\n".join(lines))
    return {"action": "escalated", "issue": evidence["issue"], "reason": reason}
