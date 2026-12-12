"""Command-line interface for the `self-heal` engine."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from healer.agy_worker import serve_forever
from healer.aws_ssm import export_to_github_env, fetch_ssm_backend_env
from healer.backends import parse_chain, run_chain
from healer.controller import (
    GitHubClient,
    escalate_incomplete_recovery,
    finalize_recovery,
    load_json_bounded,
    prepare_incident,
    publish_candidate,
    save_json,
    write_github_outputs,
)
from healer.loki_notify import push_loki_event
from healer.policy import classify_incident, load_policy, validate_proposal
from healer.redaction import collect_env_secrets, redact_text
from healer.schema_validate import load_schema


def _cmd_run_backend(args: argparse.Namespace) -> int:
    chain = parse_chain(args.chain)
    prompt = Path(args.prompt_file).read_text(encoding="utf-8")
    schema = load_schema(args.schema)

    avoid_provider = args.avoid_provider or None
    if not avoid_provider and args.avoid_provider_from:
        tel_path = Path(args.avoid_provider_from)
        if tel_path.is_file():
            tel = json.loads(tel_path.read_text(encoding="utf-8"))
            if isinstance(tel, dict) and tel.get("provider"):
                avoid_provider = str(tel["provider"])

    res = run_chain(
        chain=chain,
        repo_root=Path(args.repo_root),
        prompt=prompt,
        schema=schema,
        timeout_seconds=args.timeout,
        avoid_provider=avoid_provider,
        schema_retries=args.schema_retries,
    )
    save_json(Path(args.output_file), res.output)
    telemetry = {
        "provider": res.provider,
        "model": res.model,
        "duration_seconds": res.duration_seconds,
        "usage": res.usage,
        "attempts": res.attempts,
    }
    if args.telemetry_file:
        save_json(Path(args.telemetry_file), telemetry)
    print(json.dumps(telemetry))
    return 0


def _cmd_validate_policy(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    print(json.dumps({"valid": True, "service": policy["service"], "autonomy_mode": policy["autonomy_mode"]}))
    return 0


def _cmd_validate_proposal(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    proposal = json.loads(Path(args.proposal).read_text(encoding="utf-8"))
    root = Path(args.repo_root)
    base_files = {}
    for entry in proposal.get("files", ()):
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            p = root / entry["path"]
            if p.is_file() and not p.is_symlink():
                base_files[entry["path"]] = p.read_text(encoding="utf-8")
    contents = validate_proposal(proposal, policy, base_files)
    print(json.dumps({"valid": True, "files": sorted(contents.keys())}))
    return 0


def _cmd_classify_incident(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    incident = json.loads(Path(args.incident).read_text(encoding="utf-8"))
    res = classify_incident(
        policy,
        summary=incident.get("summary", ""),
        traceback_text=incident.get("traceback_redacted", ""),
        error_class=incident.get("error_class", ""),
    )
    print(json.dumps(res))
    return 0


def _cmd_loki_push(args: argparse.Namespace) -> int:
    ok, detail = push_loki_event(
        service=args.service,
        event=args.event,
        status=args.status,
        summary=args.summary,
        repo=args.repo,
        run_id=args.run_id,
    )
    print(json.dumps({"ok": ok, "detail": detail}))
    return 0 if (ok or args.soft_fail) else 1


def _cmd_agy_worker(args: argparse.Namespace) -> int:
    serve_forever(bind=args.bind, port=args.port, max_concurrent=args.max_concurrent)
    return 0


def _cmd_fetch_ssm(args: argparse.Namespace) -> int:
    loaded, skipped_placeholders, ignored_keys = fetch_ssm_backend_env(
        prefix=args.prefix,
        region=args.region,
        access_key=os.environ.get("AWS_ACCESS_KEY_ID", ""),
        secret_key=os.environ.get("AWS_SECRET_ACCESS_KEY", ""),
        session_token=os.environ.get("AWS_SESSION_TOKEN") or None,
    )
    github_env = args.github_env or os.environ.get("GITHUB_ENV", "")
    if not github_env:
        raise RuntimeError("GITHUB_ENV is not set and --github-env was not provided")
    exported = export_to_github_env(
        loaded,
        github_env_path=Path(github_env),
        env_prefix=args.env_prefix,
        clear_aws_env=args.clear_aws_env,
    )
    print(json.dumps({
        "loaded_keys": exported,
        "skipped_placeholders": skipped_placeholders,
        "ignored_count": len(ignored_keys),
        "aws_env_cleared": bool(args.clear_aws_env),
    }))
    return 0


def _cmd_prepare(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    incident = load_json_bounded(Path(args.incident))
    gh = GitHubClient(os.environ["GITHUB_REPOSITORY"])
    ev = prepare_incident(
        gh=gh,
        repo_root=Path(args.repo_root),
        policy=policy,
        incident=incident,
        recovery_dir=Path(args.directory),
    )
    outs = {"mode": ev["mode"], "base_sha": ev.get("base_sha", "")}
    if ev.get("issue"):
        outs["issue"] = str(ev["issue"])
    write_github_outputs(outs)
    print(json.dumps({"mode": ev["mode"], "issue": ev.get("issue")}))
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    rec = Path(args.directory)
    evidence = load_json_bounded(rec / "evidence.json")
    proposal = load_json_bounded(rec / "proposal.json")
    gh = GitHubClient(os.environ["GITHUB_REPOSITORY"])
    cand = publish_candidate(
        gh=gh,
        repo_root=Path(args.repo_root),
        policy=policy,
        evidence=evidence,
        proposal=proposal,
        recovery_dir=rec,
        workflow_run_id=os.environ["GITHUB_RUN_ID"],
    )
    write_github_outputs({"ci_ok": "true", "pr": str(cand["pr"]), "head_sha": cand["head_sha"]})
    print(json.dumps({"ci_ok": True, "pr": cand["pr"], "head_sha": cand["head_sha"]}))
    return 0


def _cmd_finalize(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    rec = Path(args.directory)
    evidence = load_json_bounded(rec / "evidence.json")
    if evidence.get("mode") != "repair":
        print(json.dumps({"action": "noop", "mode": evidence.get("mode")}))
        return 0
    gh = GitHubClient(os.environ["GITHUB_REPOSITORY"])
    run_id = os.environ.get("GITHUB_RUN_ID", "")

    proposal_path = rec / "proposal.json"
    candidate_path = rec / "candidate.json"
    review_path = rec / "review.json"
    if not proposal_path.is_file():
        res = escalate_incomplete_recovery(
            gh=gh, evidence=evidence, recovery_dir=rec,
            reason="Repair stage produced no proposal artifact (all backends failed or timed out).",
            workflow_run_id=run_id,
        )
        print(json.dumps(res))
        return 1
    proposal = load_json_bounded(proposal_path)

    if not candidate_path.is_file():
        res = escalate_incomplete_recovery(
            gh=gh, evidence=evidence, recovery_dir=rec,
            reason="Publish stage did not produce a passing CI candidate.",
            workflow_run_id=run_id,
        )
        print(json.dumps(res))
        return 1
    candidate = load_json_bounded(candidate_path)

    if not review_path.is_file():
        res = escalate_incomplete_recovery(
            gh=gh, evidence=evidence, recovery_dir=rec,
            reason="Independent review stage produced no verdict artifact (CI failed or reviewer unavailable).",
            candidate=candidate,
            workflow_run_id=run_id,
        )
        print(json.dumps(res))
        return 1
    review = load_json_bounded(review_path)

    if not review.get("approved"):
        res = escalate_incomplete_recovery(
            gh=gh, evidence=evidence, recovery_dir=rec,
            reason="Independent reviewer did not approve the candidate PR.",
            review=review,
            candidate=candidate,
            workflow_run_id=run_id,
        )
        print(json.dumps(res))
        return 1

    res = finalize_recovery(
        gh=gh,
        repo_root=Path(args.repo_root),
        policy=policy,
        evidence=evidence,
        proposal=proposal,
        candidate=candidate,
        review=review,
        workflow_run_id=run_id,
    )
    print(json.dumps(res))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="self-heal", description="Privilege-separated AI self-healing engine")
    sub = p.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run-backend", help="Execute ordered AI backend fallback chain")
    p_run.add_argument("--chain", required=True, help="Comma-separated provider[:model[:effort]] chain")
    p_run.add_argument("--repo-root", default=".", help="Read-only repository checkout path")
    p_run.add_argument("--prompt-file", required=True)
    p_run.add_argument("--schema", required=True, help="Schema name (proposal/review) or file path")
    p_run.add_argument("--output-file", required=True)
    p_run.add_argument("--telemetry-file", default="")
    p_run.add_argument("--avoid-provider", default="")
    p_run.add_argument("--avoid-provider-from", default="")
    p_run.add_argument("--timeout", type=int, default=300)
    p_run.add_argument("--schema-retries", type=int, default=1)
    p_run.set_defaults(func=_cmd_run_backend)

    p_vp = sub.add_parser("validate-policy", help="Validate a repository self-heal policy JSON")
    p_vp.add_argument("--policy", required=True)
    p_vp.set_defaults(func=_cmd_validate_policy)

    p_vpr = sub.add_parser("validate-proposal", help="Validate a repair proposal against policy and checkout")
    p_vpr.add_argument("--policy", required=True)
    p_vpr.add_argument("--proposal", required=True)
    p_vpr.add_argument("--repo-root", default=".")
    p_vpr.set_defaults(func=_cmd_validate_proposal)

    p_cl = sub.add_parser("classify-incident", help="Run non-code classifier on an incident envelope")
    p_cl.add_argument("--policy", required=True)
    p_cl.add_argument("--incident", required=True)
    p_cl.set_defaults(func=_cmd_classify_incident)

    p_lk = sub.add_parser("loki-push", help="Push a metadata-only event to Grafana Cloud Loki")
    p_lk.add_argument("--service", required=True)
    p_lk.add_argument("--event", required=True)
    p_lk.add_argument("--status", required=True)
    p_lk.add_argument("--summary", required=True)
    p_lk.add_argument("--repo", default="")
    p_lk.add_argument("--run-id", default="")
    p_lk.add_argument("--soft-fail", action="store_true")
    p_lk.set_defaults(func=_cmd_loki_push)

    p_wk = sub.add_parser("agy-worker", help="Run hardened sandboxed HTTP worker for agy CLI")
    p_wk.add_argument("--bind", default=os.environ.get("AGY_WORKER_BIND", "127.0.0.1"))
    p_wk.add_argument("--port", type=int, default=int(os.environ.get("AGY_WORKER_PORT", "8795")))
    p_wk.add_argument("--max-concurrent", type=int, default=int(os.environ.get("AGY_WORKER_MAX_CONCURRENT", "1")))
    p_wk.set_defaults(func=_cmd_agy_worker)

    p_ssm = sub.add_parser("fetch-ssm", help="Fetch allowlisted backend secrets from AWS SSM into GITHUB_ENV")
    p_ssm.add_argument("--prefix", default="/ci/self-heal/", help="Slash-delimited AWS SSM parameter path prefix")
    p_ssm.add_argument("--region", default=os.environ.get("AWS_REGION", "us-west-2"))
    p_ssm.add_argument("--env-prefix", default="", help="Optional prefix for exported env variable names (e.g. SSM_)")
    p_ssm.add_argument("--github-env", default="", help="Override GITHUB_ENV file path (defaults to $GITHUB_ENV)")
    p_ssm.add_argument("--clear-aws-env", action="store_true", help="Clear AWS_* STS variables in GITHUB_ENV after fetch")
    p_ssm.set_defaults(func=_cmd_fetch_ssm)

    p_prep = sub.add_parser("prepare", help="Trusted stage 1: validate, dedupe, open issue, classify")
    p_prep.add_argument("--policy", required=True)
    p_prep.add_argument("--incident", required=True)
    p_prep.add_argument("--directory", required=True)
    p_prep.add_argument("--repo-root", default=".")
    p_prep.set_defaults(func=_cmd_prepare)

    p_pub = sub.add_parser("publish", help="Trusted stage 3: validate proposal, create PR, run exact-head CI")
    p_pub.add_argument("--policy", required=True)
    p_pub.add_argument("--directory", required=True)
    p_pub.add_argument("--repo-root", default=".")
    p_pub.set_defaults(func=_cmd_publish)

    p_fin = sub.add_parser("finalize", help="Trusted stage 5: revalidate review/PR/CI, assign or exact-tree merge")
    p_fin.add_argument("--policy", required=True)
    p_fin.add_argument("--directory", required=True)
    p_fin.add_argument("--repo-root", default=".")
    p_fin.set_defaults(func=_cmd_finalize)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        msg = redact_text(str(exc), collect_env_secrets(), max_bytes=1000)
        print(json.dumps({"error": msg, "error_type": type(exc).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
