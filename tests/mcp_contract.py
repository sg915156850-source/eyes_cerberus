"""Run with the optional SDK installed. Uses the real stdio client and server."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def check(path, state):
    now = int(time.time())
    (state / "heartbeat").write_text(f"{now}\t3.0.0\t30\t0\t0\t1\n")
    (state / "services.tsv").write_text("web\tWeb\tweb.service\n")
    (state / "alert_state.tsv").write_text(
        f"{now}\t{now}\t{now}\tpersistence|new in root_authorized_keys: PRIVATE-DATA\n")
    (state / "events.jsonl").write_text(json.dumps({
        "ts": "2026-01-01T00:00:00+00:00", "severity": "SOFT", "category": "ssh_burst",
        "detail": "peer=192.0.2.3 failures=5 PRIVATE-DATA",
    }))
    (state / "ssh_window.json").write_text(json.dumps({
        "status": "ok", "checked_at": now, "sources": 1, "failed": 5, "accepted": 0, "correlated": 0,
        "threshold": 5, "capped": False, "peers": [
            {"peer": "192.0.2.3", "first": now, "last": now, "failed": 5, "accepted": 0, "correlated": 0},
        ],
    }))
    config = StdioServerParameters(
        command=sys.executable, args=["-I", "-B", str(path)],
        env={"CERBERUS_STATE_DIR": str(state), "CERBERUS_CONF_DIR": str(state)},
    )
    async with stdio_client(config) as channels, ClientSession(*channels) as session:
        await session.initialize()
        tools = (await session.list_tools()).tools
        assert {t.name for t in tools} == {
            "server_status", "service_status", "alert_totals", "recent_alerts",
            "monitor_health", "incident_triage", "ssh_activity", "review_findings",
        }
        results = {}
        for tool in tools:
            hints = tool.annotations
            assert hints.read_only_hint and not hints.destructive_hint and not hints.open_world_hint
            args = {"service": "cerberus"} if tool.name == "service_status" else {}
            result = await session.call_tool(tool.name, args)
            assert not result.is_error and result.structured_content
            text = result.model_dump_json()
            assert "PRIVATE-DATA" not in text and "192.0.2.3" not in text
            results[tool.name] = result.structured_content
        item = results["review_findings"]["items"][0]
        detail = await session.call_tool("review_findings", {"finding_id": item["id"]})
        assert detail.structured_content["items"] == [item] and "PRIVATE-DATA" not in detail.model_dump_json()
        assert results["incident_triage"]["groups"][0]["surface"] == "root_authorized_keys"
        assert results["ssh_activity"]["peers"][0]["peer_ref"] == results["recent_alerts"]["result"][0]["peer_ref"]
        assert not (await session.call_tool("service_status", {"service": "web"})).is_error
        for name, args in [
            ("review_findings", {"offset": -1}), ("review_findings", {"finding_id": "invalid"}),
            ("incident_triage", {"limit": 21}), ("recent_alerts", {"limit": True}),
            ("service_status", {"service": "unconfigured"}), ("service_status", {"service": "--help"}),
        ]:
            assert (await session.call_tool(name, args)).is_error
        assert (await session.get_prompt("security_brief")).messages
        print("MCP OK: 8 read-only tools, security_brief, structured results, redaction and input checks")


if __name__ == "__main__":
    script = Path(__file__).resolve().parents[1] / "lib" / "telemetry_mcp.py"
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(check(script, Path(folder)))
