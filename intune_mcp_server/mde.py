"""Microsoft Defender for Endpoint read/write operations.

Uses either Microsoft Graph advanced hunting or the native Defender API,
with separate resource authentication and confirmation guards for writes.
"""
from __future__ import annotations

from typing import Any

from .graph_client import GraphClient

MDE_API_BASE = "https://api.security.microsoft.com"
MDE_SCOPE = "https://api.security.microsoft.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"


def _require_confirm(confirm: bool, action: str) -> dict[str, Any] | None:
    if not confirm:
        return {"status": "confirmation_required", "message": f"Action '{action}' changes tenant/device security state. Resend with confirm=True."}
    return None


async def hunting_query(client: GraphClient, query: str) -> dict[str, Any]:
    """Run an advanced-hunting KQL query through Microsoft Graph."""
    return await client.post("/security/runHuntingQuery", json={"Query": query})


async def get_machines(client: GraphClient, top: int = 100) -> dict[str, Any]:
    r = await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/machines?$top={max(1, min(top, 10000))}")
    return r


async def get_machine(client: GraphClient, machine_id: str) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/machines/{machine_id}")


async def get_alerts(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/alerts?$top={max(1, min(top, 10000))}")


async def get_alert(client: GraphClient, alert_id: str) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/alerts/{alert_id}")


async def get_incidents(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/incidents?$top={max(1, min(top, 10000))}")


async def get_incident(client: GraphClient, incident_id: str) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/incidents/{incident_id}")


async def get_machine_alerts(client: GraphClient, machine_id: str) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/machines/{machine_id}/alerts")


async def get_machine_vulnerabilities(client: GraphClient, machine_id: str, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/machines/{machine_id}/vulnerabilities?$top={max(1, min(top, 10000))}")


async def get_vulnerabilities(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/vulnerabilities/machinesVulnerabilities?$top={max(1, min(top, 10000))}")


async def get_software(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/Software?$top={max(1, min(top, 10000))}")


async def get_recommendations(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/recommendations?$top={max(1, min(top, 10000))}")


async def get_exposure_score(client: GraphClient) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", "/api/exposureScore")


async def get_machine_actions(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/machineactions?$top={max(1, min(top, 10000))}")


async def get_indicators(client: GraphClient, top: int = 100) -> dict[str, Any]:
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "GET", f"/api/indicators?$top={max(1, min(top, 10000))}")


async def raw_request(client: GraphClient, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    method = method.upper()
    if method not in {"GET", "POST", "PATCH", "PUT", "DELETE"}:
        raise ValueError("method must be GET, POST, PATCH, PUT or DELETE")
    kwargs = {"json": body} if body is not None and method != "GET" else {}
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, method, path, **kwargs)


async def isolate_machine(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "isolate_machine")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/isolate", json=body)


async def unisolate_machine(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "unisolate_machine")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/unisolate", json=body)


async def run_scan(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "run_av_scan")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/runAntiVirusScan", json=body)


async def collect_package(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "collect_investigation_package")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/collectInvestigationPackage", json=body)


async def stop_and_quarantine(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "stop_and_quarantine")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/StopAndQuarantineFile", json=body)


async def offboard_machine(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "offboard_machine")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/offboard", json=body)


async def set_machine_tag(client: GraphClient, machine_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "set_machine_tag")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", f"/api/machines/{machine_id}/tags", json=body)


async def update_indicator(client: GraphClient, indicator_id: str, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "update_indicator")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "PATCH", f"/api/indicators/{indicator_id}", json=body)


async def create_indicator(client: GraphClient, body: dict[str, Any], confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "create_indicator")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "POST", "/api/indicators", json=body)


async def delete_indicator(client: GraphClient, indicator_id: str, confirm: bool) -> dict[str, Any]:
    guarded = _require_confirm(confirm, "delete_indicator")
    if guarded:
        return guarded
    return await client.request_resource(MDE_API_BASE, MDE_SCOPE, "DELETE", f"/api/indicators/{indicator_id}")
