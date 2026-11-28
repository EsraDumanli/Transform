"""agent-discovery: find workloads, propose SPIFFE IDs, gate them on human approval, register them.

  python -m spiffe_identity.cli discover --config config.json
  python -m spiffe_identity.cli plan     --config config.json [--json]
  python -m spiffe_identity.cli apply    --config config.json --approver "you" [--issue-dir out/] [--approve-all]
  python -m spiffe_identity.cli entries  --config config.json
  python -m spiffe_identity.cli portal   --config config.json --approver "you"
  python -m spiffe_identity.cli jwt      --config config.json --spiffe-id spiffe://td/x --audience my-service
  python -m spiffe_identity.cli trace    --config config.json [--denied] [--trace-id ID] [--tool server.]
  python -m spiffe_identity.cli verify-x509 --cert svid.pem --bundle bundle.pem
  python -m spiffe_identity.cli verify-jwt  --token-file t.jwt --jwks jwks.json --audience my-service
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import approval, ca, config as config_mod, discovery, pipeline
from .client import Client, ServerError
from .toolpolicy import ToolDenied, ToolPolicy, ToolPolicyError, gate_from_config
from .trace import TraceError
from .policy import PolicyError, Proposal


def _print_results(results: list[discovery.Result]) -> None:
    for r in results:
        status = f"ERROR: {r.error}" if r.error else f"{len(r.workloads)} workload(s)"
        print(f"[{r.source}] {status}")
        for w in r.warnings:
            print(f"  warning: {w}")


def _plan(cfg: dict, gate, use_llm: bool | None) -> tuple[list[discovery.Result], list[Proposal]]:
    scan = pipeline.plan(cfg, gate, use_llm)
    for note in scan.notes:
        print(note, file=sys.stderr)
    path = pipeline.scan_file(cfg)
    if path:
        pipeline.save_snapshot(path, pipeline.snapshot(cfg, scan))
        print(f"scan saved to {path}", file=sys.stderr)
    return scan.results, scan.proposals


def _print_plan(proposals: list[Proposal]) -> None:
    assigned = [p for p in proposals if p.assignable]
    unassigned = [p for p in proposals if not p.assignable]
    print(f"\n{len(assigned)} proposed identity(ies):")
    for p in assigned:
        print(f"  {p.spiffe_id:<60} <- {p.workload.name} ({p.workload.kind}) [{p.assigned_by}]")
    print(f"\n{len(unassigned)} workload(s) left unassigned (not enough data to assign an identity):")
    for p in unassigned:
        print(f"  {p.workload.name} ({p.workload.kind}, {p.workload.source}): {'; '.join(p.problems)}")


def cmd_discover(args, cfg, gate) -> int:
    results = pipeline.discover(cfg, gate)
    if args.json:
        print(json.dumps([{**r.__dict__, "workloads": [w.to_dict() for w in r.workloads]} for r in results], indent=2))
    else:
        _print_results(results)
        for r in results:
            for w in r.workloads:
                print(f"  {w.kind:<16} {w.name:<40} {', '.join(w.selectors)}")
    return 0


def cmd_plan(args, cfg, gate) -> int:
    results, proposals = _plan(cfg, gate, args.llm)
    if args.json:
        print(json.dumps([p.to_dict() for p in proposals], indent=2))
    else:
        _print_results(results)
        _print_plan(proposals)
    return 0


def cmd_apply(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    results, proposals = _plan(cfg, gate, args.llm)
    _print_results(results)
    _print_plan(proposals)
    approved = approval.gate(proposals, approve_all=args.approve_all)
    if not approved:
        print("\nNo proposals approved; nothing registered.")
        return 0
    issue_dir = Path(args.issue_dir) if args.issue_dir else None
    failures = 0
    for p in approved:
        try:
            entry = client.create_entry({
                "spiffe_id": p.spiffe_id, "selectors": p.workload.selectors, "source": p.workload.source,
                "assigned_by": p.assigned_by, "approved_by": args.approver, "rationale": p.rationale,
            })
            print(f"{'registered' if entry.get('created') else 'already registered'}: {p.spiffe_id} (entry {entry['id']})")
            if issue_dir:
                cert, key, bundle = client.x509_svid(p.spiffe_id)
                d = issue_dir / p.spiffe_id.removeprefix("spiffe://").replace("/", "_")
                d.mkdir(parents=True, exist_ok=True)
                (d / "svid.pem").write_bytes(cert)
                fd = os.open(d / "svid-key.pem", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(key)
                (d / "bundle.pem").write_bytes(bundle)
                print(f"  X.509-SVID written to {d}/")
        except ServerError as e:
            failures += 1
            print(f"FAILED {p.spiffe_id}: {e}", file=sys.stderr)
    return 1 if failures else 0


def cmd_entries(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    print(json.dumps(client.list_entries(), indent=2))
    return 0


def _delegation_arg(args):
    if not getattr(args, "grant", None):
        if getattr(args, "scope", None):
            raise config_mod.ConfigError("--scope needs --grant")
        return None
    return {"grant": args.grant, **({"scopes": args.scope} if args.scope else {})}


def cmd_jwt(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    print(client.jwt_svid(args.spiffe_id, args.audience, _delegation_arg(args)))
    return 0


def cmd_svids(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    rows = client.list_svids()
    print(f"{len(rows)} active identity(ies):")
    for r in rows:
        d = r.get("delegation")
        who = f"acts for {d['principal']} (unverified) · {len(d['scopes'])} scope(s)" if d else "service identity"
        flag = "  REVOKED" if r.get("revoked") else ""
        print(f"  {r['kind']:<4} {r['ident']:<34} {r['spiffe_id']:<45} until {r['expires_at']}  {who}{flag}")
    return 0


def cmd_revoke_svid(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    kind, ident = ("x509", args.serial) if args.serial else ("jwt", args.jti)
    rev = client.revoke_svid(kind, ident, args.reason, args.approver, args.note or "")
    print(f"{'revoked' if rev.get('created') else 'already revoked'}: {kind} {ident} ({rev['spiffe_id']}), reason {rev['reason']}")
    return 0


def cmd_grants(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    for g in client.list_grants():
        print(f"  {g['id']}  {g['state']:<9} {g['principal']} (unverified) -> {g['agent_spiffe_id']}  until {g['not_after']}  {', '.join(g['scopes'])}")
    return 0


def cmd_grant(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    g = client.create_grant(args.principal, args.agent, args.scope, args.minutes, args.approver, args.note or "")
    print(f"grant {g['id']}: {g['principal']} (unverified name) delegates {g['scopes']} to {g['agent_spiffe_id']} until {g['not_after']}")
    return 0


def cmd_withdraw_grant(args, cfg, gate) -> int:
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    g = client.withdraw_grant(args.grant, args.approver)
    print(f"grant {g['id']} withdrawn; identities already issued under it expire by {g['not_after']} at the latest")
    return 0


def _revocation_checker(args, bundle_pem: bytes, jwks: dict | None):
    """Build a fail-closed checker from --crl/--revoked-jwt files or --server; None if skipped."""
    from cryptography import x509 as _x509
    from .lifecycle import RevocationChecker
    if args.no_revocation_check:
        print("WARNING: revocation NOT checked (--no-revocation-check)", file=sys.stderr)
        return None
    ca_cert = _x509.load_pem_x509_certificates(bundle_pem)[0]
    if args.server:
        import ssl
        import urllib.request
        ctx = ssl.create_default_context(cadata=bundle_pem.decode())
        get = lambda p: urllib.request.urlopen(args.server.rstrip("/") + p, timeout=10, context=ctx).read()  # noqa: E731
        if jwks is None:
            jwks = json.loads(get("/v1/bundle/jwks"))
        chk = RevocationChecker(ca_cert, jwks, refresh_seconds=60,
                                fetch_crl=lambda: get("/v1/crl"), fetch_jwt_list=lambda: get("/v1/revoked-jwt").decode())
        chk.refresh(force=True)
        return chk
    chk = RevocationChecker(ca_cert, jwks or {"keys": []}, refresh_seconds=60)
    if getattr(args, "crl", None):
        chk.load_crl(Path(args.crl).read_bytes())
    if getattr(args, "revoked_jwt", None):
        chk.load_jwt_list(Path(args.revoked_jwt).read_text().strip())
    return chk


def cmd_portal(args, cfg, gate) -> int:
    import logging

    from .portal import Portal, PortalError, serve

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    logging.getLogger().addHandler(console)  # the trace handler is already attached; also show logs here
    from .auth import GoogleAuth, load_auth_config
    client = Client.from_config(cfg, lambda p: config_mod.resolve_path(cfg, p), gate)
    auth_cfg, why_not = load_auth_config(cfg, lambda p: config_mod.resolve_path(cfg, p))
    auth = None
    if auth_cfg is not None:
        try:
            import google.oauth2.id_token  # noqa: F401
        except ImportError as e:
            raise config_mod.ConfigError("Google sign-in is configured but google-auth isn't installed: "
                                         'pip install -e ".[google]"') from e
        if "portal.auth.google" not in gate.policy.tools:
            raise config_mod.ConfigError("Google sign-in is configured but the tool policy doesn't allow portal.auth.google")
        auth = GoogleAuth(auth_cfg)
        print(f"Google sign-in: ON ({len(auth_cfg.admins)} admin(s), {len(auth_cfg.users)} user(s) on the allowlist)")
    else:
        print(f"Google sign-in: off ({why_not}); using the typed --approver name (unverified)")
    try:
        portal = Portal(cfg, args.approver or "", client, gate, use_llm=args.llm, auth=auth)
    except PortalError as e:
        raise config_mod.ConfigError(str(e)) from e
    httpd = serve(portal)
    host = f"[{portal.host}]" if ":" in portal.host else portal.host
    shown = "localhost" if auth else host
    print(f"Agent Identity Portal: http://{shown}:{portal.port}/  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_trace(args) -> int:
    from . import trace as trace_mod

    if args.file:
        path = args.file
    else:
        cfg = config_mod.load(args.config)
        if not cfg.get("tool_policy_file"):
            raise config_mod.ConfigError("tool_policy_file is required to find the trace file (or pass --file)")
        path = ToolPolicy.load(config_mod.resolve_path(cfg, cfg["tool_policy_file"])).trace_file
    if not Path(path).exists():
        print(f"no trace yet at {path}")
        return 0
    events = trace_mod.read_events(path)
    if args.trace_id:
        events = [e for e in events if e.get("trace_id", "").startswith(args.trace_id)]
    if args.tool:
        events = [e for e in events if e.get("tool", "").startswith(args.tool)]
    if args.denied:
        events = [e for e in events if e.get("decision") == "deny"]
    if args.component:
        events = [e for e in events if e.get("component") == args.component]
    if args.last:
        events = events[-args.last:]
    if args.json:
        for e in events:
            print(json.dumps(e))
        return 0
    print(f"trace file: {path}  ({len(events)} event(s) shown)")
    for e in events:
        ts = e.get("ts", "")[11:23]
        tid = (e.get("trace_id") or "")[:8]
        ev = e.get("event", "")
        if ev == "action.decision":
            line = f"{e.get('decision', '').upper():<5} {e.get('tool', '')}  {e.get('reason', '')}  {json.dumps(e.get('args', {}))}"
        elif ev == "action.result":
            line = f"{e.get('outcome', ''):<5} {e.get('tool', '')}  {e.get('duration_ms', '')}ms  {json.dumps(e.get('summary', {}))}"
            if e.get("error"):
                line += f"  {e['error']}"
        elif ev in ("run.start", "run.end"):
            line = f"{ev:<9} {e.get('name', '')}" + (f"  {e.get('status')}  {e.get('duration_ms')}ms" if ev == "run.end" else "")
        elif ev == "log":
            line = f"log   {e.get('level', '')} {e.get('logger', '')}: {e.get('message', '')}"
        else:
            line = json.dumps(e)
        print(f"{ts}  {tid}  {e.get('component', ''):<7} {line}")
    return 0


def cmd_verify_x509(args) -> int:
    cert, bundle = Path(args.cert).read_bytes(), Path(args.bundle).read_bytes()
    sid = ca.verify_x509_svid(cert, bundle)
    chk = _revocation_checker(args, bundle, None)
    if chk is not None:
        chk.check_x509(cert)   # fails closed: raises if revoked or if no fresh list
    print(f"valid X.509-SVID for {sid}" + ("" if chk is None else " (not revoked)"))
    return 0


def cmd_verify_jwt(args) -> int:
    token = Path(args.token_file).read_text().strip()
    jwks = json.loads(Path(args.jwks).read_text())
    sid = ca.verify_jwt_svid(token, jwks, args.audience)
    claims = ca.jwt_claims_unverified(token)   # already verified above
    if args.no_revocation_check:
        print("WARNING: revocation NOT checked (--no-revocation-check)", file=sys.stderr)
    else:
        if not args.bundle:
            raise ca.CAError("--bundle is required to check revocation (or pass --no-revocation-check)")
        chk = _revocation_checker(args, Path(args.bundle).read_bytes(), jwks)
        chk.check_jwt(claims.get("jti", ""))
    d = claims.get("del")
    extra = f"; acts for {d['principal']} (unverified) with {d['scopes']}" if d else ""
    print(f"valid JWT-SVID for {sid} (audience {args.audience}){extra}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-discovery", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def with_config(p):
        p.add_argument("--config", required=True)
        return p

    p = with_config(sub.add_parser("discover", help="run discovery sources and list what they found"))
    p.add_argument("--json", action="store_true")
    for name, helptext in (("plan", "discover + propose identities (no changes made)"), ("apply", "plan + approval gate + register on the server")):
        p = with_config(sub.add_parser(name, help=helptext))
        g = p.add_mutually_exclusive_group()
        g.add_argument("--llm", dest="llm", action="store_true", default=None, help="force the Claude step on")
        g.add_argument("--no-llm", dest="llm", action="store_false", help="force the Claude step off")
        if name == "plan":
            p.add_argument("--json", action="store_true")
        else:
            p.add_argument("--approver", required=True, help="your name, recorded on every entry you approve")
            p.add_argument("--issue-dir", help="also mint an X.509-SVID per approved identity into this directory")
            p.add_argument("--approve-all", action="store_true", help="DEMO ONLY: approve every proposal without prompting")
    with_config(sub.add_parser("entries", help="list registration entries on the server"))
    p = with_config(sub.add_parser("portal", help="local web portal: workloads, attributes, identities; approve and revoke"))
    p.add_argument("--approver", help="your name, recorded on approvals; required only without Google sign-in")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--llm", dest="llm", action="store_true", default=None, help="force the Claude step on for scans")
    g.add_argument("--no-llm", dest="llm", action="store_false", help="force the Claude step off for scans")
    p = with_config(sub.add_parser("jwt", help="mint a JWT-SVID for a registered SPIFFE ID"))
    p.add_argument("--spiffe-id", required=True)
    p.add_argument("--audience", required=True, action="append", help="repeat for several audiences")
    p.add_argument("--grant", help="issue under this delegation grant (acts on behalf of its person)")
    p.add_argument("--scope", action="append", help="subset of the grant's scopes (repeatable; default: all)")
    with_config(sub.add_parser("svids", help="list active issued identities (and their delegation)"))
    p = with_config(sub.add_parser("revoke-svid", help="revoke one issued identity"))
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--serial", help="X.509-SVID serial number (hex)")
    g.add_argument("--jti", help="JWT-SVID ID")
    p.add_argument("--reason", required=True, choices=["key_compromise", "device_lost", "superseded", "decommissioned", "policy_violation"])
    p.add_argument("--approver", required=True, help="your name, recorded as revoked_by")
    p.add_argument("--note")
    with_config(sub.add_parser("grants", help="list delegation grants"))
    p = with_config(sub.add_parser("grant", help="create a human -> agent delegation grant"))
    p.add_argument("--principal", required=True, help="the person the agent will act for (typed name, not verified)")
    p.add_argument("--agent", required=True, help="the agent's SPIFFE ID (must be registered)")
    p.add_argument("--scope", required=True, action="append", help="tool:<server>.<tool> | data:path:<glob> | data:host:<host>")
    p.add_argument("--minutes", required=True, type=int, help="how long the grant lasts (policy maximum applies)")
    p.add_argument("--approver", required=True, help="your name, recorded as created_by")
    p.add_argument("--note")
    p = with_config(sub.add_parser("withdraw-grant", help="withdraw a delegation grant"))
    p.add_argument("--grant", required=True)
    p.add_argument("--approver", required=True)
    p = sub.add_parser("trace", help="show the trace of every action (from the tool policy's trace file)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--config", help="config whose tool policy names the trace file")
    src.add_argument("--file", help="read this trace file directly")
    p.add_argument("--trace-id", help="only this trace (a prefix is enough)")
    p.add_argument("--tool", help="only this tool (a prefix is enough, e.g. server. or discovery.)")
    p.add_argument("--component", choices=["agent", "portal", "server"])
    p.add_argument("--denied", action="store_true", help="only actions the policy denied")
    p.add_argument("--last", type=int, help="only the last N events")
    p.add_argument("--json", action="store_true", help="raw JSON lines")
    def revocation_args(p, kind):
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--server", help="fetch the revocation list live from this SPIFFE server URL")
        g.add_argument("--crl" if kind == "x509" else "--revoked-jwt", help="revocation list file")
        g.add_argument("--no-revocation-check", action="store_true", help="skip the revocation check (prints a warning)")
    p = sub.add_parser("verify-x509", help="verify an X.509-SVID against a trust bundle and the revocation list")
    p.add_argument("--cert", required=True)
    p.add_argument("--bundle", required=True)
    revocation_args(p, "x509")
    p = sub.add_parser("verify-jwt", help="verify a JWT-SVID against a JWKS bundle and the revocation list")
    p.add_argument("--token-file", required=True)
    p.add_argument("--jwks", required=True)
    p.add_argument("--audience", required=True)
    p.add_argument("--bundle", help="trust bundle (needed for the revocation check)")
    revocation_args(p, "jwt")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify-x509":
            return cmd_verify_x509(args)
        if args.cmd == "verify-jwt":
            return cmd_verify_jwt(args)
        if args.cmd == "trace":
            return cmd_trace(args)
        cfg = config_mod.load(args.config)
        commands = {"discover": cmd_discover, "plan": cmd_plan, "apply": cmd_apply, "entries": cmd_entries,
                    "jwt": cmd_jwt, "portal": cmd_portal, "svids": cmd_svids, "revoke-svid": cmd_revoke_svid,
                    "grants": cmd_grants, "grant": cmd_grant, "withdraw-grant": cmd_withdraw_grant}
        component = "portal" if args.cmd == "portal" else "agent"
        gate = gate_from_config(cfg, component, actor=getattr(args, "approver", "") or "")
        if args.cmd == "portal":  # the portal traces each request as its own run
            return cmd_portal(args, cfg, gate)
        with gate.run(f"cli.{args.cmd}", config=str(Path(args.config).resolve())) as tid:
            print(f"trace id: {tid}", file=sys.stderr)
            return commands[args.cmd](args, cfg, gate)
    except BrokenPipeError:  # output piped into e.g. `head`, which closed early
        sys.stderr.close()
        return 0
    except (ToolDenied, ToolPolicyError, TraceError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except (config_mod.ConfigError, discovery.ConfigError, PolicyError, ServerError, ca.CAError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
