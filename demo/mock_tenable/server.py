"""A MOCK Tenable One tenant as an MCP server, for demos without Tenable One access.

Everything it returns is fictional (tenant.json, Harborview Logistics). Tool
names follow the read tools that Tenable's documentation shows for the Tenable
Hexa AI MCP server (tenable_one_search_assets, tenable_one_search_findings) and
one write tool (tagging_add_tags_assets), so a playbook written against the
mock reads naturally against the real server. The arguments and result shapes
here are invented: an agent reads each server's tool schemas when it connects,
so it adapts to the real ones.

Like the real server, it acts with the role of its API key. MOCK_TENABLE_ROLE
is "read" by default, so the write tool refuses, as a read-only key would.

    python demo/mock_tenable/server.py      (stdio)
"""
import json
import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

TENANT = json.loads((Path(__file__).with_name("tenant.json")).read_text(encoding="utf-8"))
READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)

server = MCPServer(
    "tenable-one-MOCK",
    instructions=("MOCK Tenable One tenant for demos. All data is fictional (Harborview Logistics). "
                  "Scores use Tenable One's scales: ACR 1-10, AES 0-1000, VPR 0.1-10."),
    version="0.1.0",
)
TAGS: dict[str, set] = {}


def aes_category(aes):
    return "High" if aes >= 650 else "Medium" if aes >= 350 else "Low"


def identity_view(identity):
    return {"id": identity["id"], "class": "identity", "name": identity["name"], "email": identity["email"],
            "title": identity["title"], "acr": identity["acr"], "aes": identity["aes"],
            "aes_category": aes_category(identity["aes"]), "groups": identity["groups"],
            "weakness_count": len(identity["weaknesses"]), "tags": sorted(TAGS.get(identity["id"], []))}


def device_view(device):
    return {"id": device["id"], "class": "device", "name": device["name"], "owner": device["owner"],
            "os": device["os"], "acr": device["acr"], "aes": device["aes"], "aes_category": aes_category(device["aes"]),
            "finding_count": len(device["findings"]), "tags": sorted(TAGS.get(device["id"], []))}


@server.tool(annotations=READ, structured_output=True)
def tenable_one_search_assets(query: str, asset_class: str = "") -> dict[str, Any]:
    """MOCK. Search the tenant's assets. query matches part of an identity's email or name, or a device's
    name or owner's email. asset_class is "identity", "device" or empty for both. Returns ACR, AES and,
    for devices, the owner."""
    needle = query.strip().lower()
    if not needle:
        raise ToolError("query is required")
    results = []
    if asset_class in ("", "identity"):
        results += [identity_view(i) for i in TENANT["identities"]
                    if needle in i["email"].lower() or needle in i["name"].lower()]
    if asset_class in ("", "device"):
        results += [device_view(d) for d in TENANT["devices"]
                    if needle in d["name"].lower() or needle in d["owner"].lower()]
    return {"mock": True, "total": len(results), "assets": results}


@server.tool(annotations=READ, structured_output=True)
def tenable_one_search_findings(asset_id: str, min_vpr: float = 0.0) -> dict[str, Any]:
    """MOCK. Weaknesses on one asset (an identity's misconfigurations or a device's vulnerabilities), with
    VPR, highest first. min_vpr filters out lower ratings."""
    for identity in TENANT["identities"]:
        if identity["id"] == asset_id:
            findings = identity["weaknesses"]
            break
    else:
        device = next((d for d in TENANT["devices"] if d["id"] == asset_id), None)
        if device is None:
            raise ToolError(f"No asset with id {asset_id!r}")
        findings = device["findings"]
    kept = sorted((f for f in findings if f["vpr"] >= min_vpr), key=lambda f: f["vpr"], reverse=True)
    return {"mock": True, "asset_id": asset_id, "total": len(kept), "findings": kept}


@server.tool(annotations=WRITE, structured_output=True)
def tagging_add_tags_assets(asset_ids: list[str], tag: str) -> dict[str, Any]:
    """MOCK. Apply a tag to assets. Needs the Write tier; refused when this server runs with a read role."""
    role = os.environ.get("MOCK_TENABLE_ROLE", "read")
    if role != "write":
        raise ToolError("403 Forbidden (mock): this API key's role is read-only and can't tag assets. "
                        "Ask someone with the Write role to apply the tag.")
    known = {a["id"] for a in TENANT["identities"] + TENANT["devices"]}
    unknown = [a for a in asset_ids if a not in known]
    if unknown:
        raise ToolError(f"Unknown asset ids: {unknown}")
    for asset in asset_ids:
        TAGS.setdefault(asset, set()).add(tag)
    return {"mock": True, "tagged": asset_ids, "tag": tag}


if __name__ == "__main__":
    server.run("stdio")
