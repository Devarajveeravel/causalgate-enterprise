"""A mock Jira REST API (v2-shaped) backed by its own tables, plus the connector that talks to it over HTTP.

The connector only speaks HTTP + Jira JSON, so pointing ``CG_JIRA_BASE_URL`` at another Jira-compatible endpoint
requires no workflow change. Refunds are not a Jira concept; the mock exposes them under a clearly separate
``/rest/causalgate-mock/1.0`` namespace.
"""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING, Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from sqlalchemy import func, or_, select

from causalgate.db.models import JiraComment, JiraIssue, JiraRefund
from causalgate.resolveops.connectors.base import ConnectorError, TicketConnector, refund_params_hash

if TYPE_CHECKING:
    from causalgate.db import Database

_JQL_TEXT = re.compile(r'text\s*~\s*"([^"]*)"', re.I)
_JQL_STATUS = re.compile(r'status\s*=\s*"([^"]*)"', re.I)
_STATUS_TO_JIRA = {"open": "Open", "pending": "Waiting for customer", "resolved": "Resolved", "closed": "Closed"}
_JIRA_TO_STATUS = {v: k for k, v in _STATUS_TO_JIRA.items()}


def build_mock_jira_app(db: Database, token: str) -> FastAPI:
    app = FastAPI(title="Mock Jira REST API", docs_url=None, redoc_url=None, openapi_url=None)

    def _auth(authorization: str | None) -> None:
        if authorization != f"Bearer {token}":
            raise HTTPException(401, detail={"errorMessages": ["authentication required"]})

    def _issue_json(i: JiraIssue, comments: list[JiraComment] | None = None, full: bool = False) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "summary": i.summary,
            "status": {"name": i.status},
            "priority": {"name": i.priority},
            "reporter": {"displayName": i.reporter_name, "emailAddress": i.reporter_email},
            "created": i.created,
            "customfield_10100": i.order_ref,  # order reference
        }
        if full:
            fields["description"] = i.description
            fields["customfield_10101"] = {
                "amount": i.order_amount,
                "category": i.order_category,
                "status": i.order_status,
                "deliveredAt": i.delivered_at,
            }
            fields["comment"] = {
                "comments": [
                    {
                        "id": str(c.id),
                        "body": c.body,
                        "author": {"displayName": c.author},
                        "created": c.created.isoformat(),
                        "jsdPublic": not c.internal,
                    }
                    for c in (comments or [])
                ]
            }
        return {"key": i.key, "fields": fields}

    @app.get("/rest/api/2/search")
    def search(
        jql: str = "",
        startAt: int = 0,
        maxResults: int = Query(5, le=25),
        authorization: str | None = Header(None),
    ) -> dict[str, Any]:
        _auth(authorization)
        with db.session() as s:
            q = select(JiraIssue)
            m = _JQL_TEXT.search(jql)
            if m and m.group(1).strip():
                like = f"%{m.group(1).strip()}%"
                q = q.where(
                    or_(
                        JiraIssue.summary.ilike(like),
                        JiraIssue.description.ilike(like),
                        JiraIssue.order_ref.ilike(like),
                        JiraIssue.key.ilike(like),
                        JiraIssue.reporter_email.ilike(like),
                        JiraIssue.reporter_name.ilike(like),
                    )
                )
            m2 = _JQL_STATUS.search(jql)
            if m2:
                q = q.where(JiraIssue.status == m2.group(1))
            total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
            issues = s.scalars(q.order_by(JiraIssue.key).offset(startAt).limit(maxResults)).all()
            return {
                "startAt": startAt,
                "maxResults": maxResults,
                "total": total,
                "issues": [_issue_json(i) for i in issues],
            }

    @app.get("/rest/api/2/issue/{key}")
    def get_issue(key: str, authorization: str | None = Header(None)) -> dict[str, Any]:
        _auth(authorization)
        with db.session() as s:
            i = s.get(JiraIssue, key)
            if i is None:
                raise HTTPException(404, detail={"errorMessages": ["Issue does not exist"]})
            comments = s.scalars(
                select(JiraComment).where(JiraComment.issue_key == key).order_by(JiraComment.id)
            ).all()
            refunds = s.scalars(select(JiraRefund).where(JiraRefund.issue_key == key)).all()
            out = _issue_json(i, list(comments), full=True)
            out["fields"]["customfield_10102"] = [
                {"id": r.id, "amount": r.amount, "currency": r.currency} for r in refunds
            ]
            return out

    @app.post("/rest/api/2/issue/{key}/comment", status_code=201)
    async def add_comment(key: str, request: Request, authorization: str | None = Header(None)) -> dict[str, Any]:
        _auth(authorization)
        body = await request.json()
        internal = any(
            p.get("key") == "sd.public.comment" and p.get("value", {}).get("internal")
            for p in body.get("properties", [])
        )
        with db.session() as s:
            if s.get(JiraIssue, key) is None:
                raise HTTPException(404, detail={"errorMessages": ["Issue does not exist"]})
            c = JiraComment(
                issue_key=key,
                body=str(body.get("body", ""))[:4000],
                author=str(body.get("author", "agent")),
                internal=internal,
            )
            s.add(c)
            s.flush()
            return {"id": str(c.id), "created": c.created.isoformat()}

    @app.post("/rest/causalgate-mock/1.0/issue/{key}/refund")
    async def refund(
        key: str,
        request: Request,
        authorization: str | None = Header(None),
        idempotency_key: str | None = Header(None),
    ) -> dict[str, Any]:
        _auth(authorization)
        if not idempotency_key:
            raise HTTPException(400, detail={"errorMessages": ["Idempotency-Key header required"]})
        body = await request.json()
        amount = round(float(body["amount"]), 2)
        currency = str(body.get("currency", "USD")).upper()
        phash = refund_params_hash(key, amount, currency)
        with db.session() as s:
            ex = s.scalar(select(JiraRefund).where(JiraRefund.idempotency_key == idempotency_key))
            if ex is not None:
                if ex.params_hash != phash:
                    raise HTTPException(409, detail={"errorMessages": ["IDEMPOTENCY_CONFLICT"]})
                return {"id": ex.id, "amount": ex.amount, "currency": ex.currency, "replayed": True}
            i = s.get(JiraIssue, key)
            if i is None:
                raise HTTPException(404, detail={"errorMessages": ["Issue does not exist"]})
            done = (
                s.scalar(
                    select(func.coalesce(func.sum(JiraRefund.amount), 0.0)).where(JiraRefund.issue_key == key)
                )
                or 0.0
            )
            if i.order_amount is not None and done + amount > i.order_amount + 1e-9:
                raise HTTPException(422, detail={"errorMessages": ["REFUND_EXCEEDS_ORDER"]})
            r = JiraRefund(
                id=f"JRF-{uuid.uuid4().hex[:8].upper()}",
                issue_key=key,
                amount=amount,
                currency=currency,
                reason=str(body.get("reason", ""))[:1000],
                idempotency_key=idempotency_key,
                params_hash=phash,
            )
            s.add(r)
            i.status = "Resolved"
            return {"id": r.id, "amount": amount, "currency": currency, "replayed": False}

    return app


class MockJiraConnector(TicketConnector):
    backend = "jira"

    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    @classmethod
    def in_process(cls, app: FastAPI, token: str) -> MockJiraConnector:
        return cls(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://mock-jira",
                headers={"Authorization": f"Bearer {token}"},
                timeout=10,
            )
        )

    @classmethod
    def remote(cls, base_url: str, token: str) -> MockJiraConnector:  # pragma: no cover - external deployments
        return cls(httpx.AsyncClient(base_url=base_url, headers={"Authorization": f"Bearer {token}"}, timeout=10))

    @staticmethod
    def _err(resp: httpx.Response) -> ConnectorError:
        try:
            msgs = resp.json().get("detail", {}).get("errorMessages", [])
        except Exception:
            msgs = []
        msg = msgs[0] if msgs else resp.text[:120]
        code = {
            404: "TICKET_NOT_FOUND",
            409: "IDEMPOTENCY_CONFLICT",
            422: "REFUND_EXCEEDS_ORDER",
            401: "UPSTREAM_AUTH_FAILED",
        }.get(resp.status_code, f"JIRA_HTTP_{resp.status_code}")
        return ConnectorError(code, msg)

    async def search_tickets(self, query: str, status: str | None, page: int, page_size: int) -> dict[str, Any]:
        page = max(1, page)
        page_size = max(1, min(page_size, 25))
        safe = query.replace('"', " ").strip()
        jql = f'text ~ "{safe}"'
        if status:
            jql += f' AND status = "{_STATUS_TO_JIRA.get(status, status)}"'
        r = await self.client.get(
            "/rest/api/2/search", params={"jql": jql, "startAt": (page - 1) * page_size, "maxResults": page_size}
        )
        if r.status_code != 200:
            raise self._err(r)
        data = r.json()
        items = [
            {
                "ticket_id": i["key"],
                "subject": i["fields"]["summary"],
                "status": _JIRA_TO_STATUS.get(
                    i["fields"]["status"]["name"], i["fields"]["status"]["name"].lower()
                ),
                "priority": i["fields"]["priority"]["name"].lower(),
                "customer_name": i["fields"]["reporter"]["displayName"],
                "order_id": i["fields"].get("customfield_10100"),
                "created_at": i["fields"]["created"],
            }
            for i in data["issues"]
        ]
        return {
            "items": items,
            "page": page,
            "page_size": page_size,
            "total": data["total"],
            "has_more": data["startAt"] + len(items) < data["total"],
            "backend": self.backend,
        }

    async def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        r = await self.client.get(f"/rest/api/2/issue/{ticket_id}")
        if r.status_code != 200:
            raise self._err(r)
        f = r.json()["fields"]
        order = f.get("customfield_10101") or {}
        return {
            "ticket_id": ticket_id,
            "subject": f["summary"],
            "body": f.get("description", ""),
            "status": _JIRA_TO_STATUS.get(f["status"]["name"], f["status"]["name"].lower()),
            "priority": f["priority"]["name"].lower(),
            "created_at": f["created"],
            "customer": {
                "customer_id": None,
                "name": f["reporter"]["displayName"],
                "email": f["reporter"]["emailAddress"],
                "tier": None,
            },
            "order": {
                "order_id": f.get("customfield_10100"),
                "item": None,
                "category": order.get("category"),
                "amount": order.get("amount"),
                "currency": "USD",
                "status": order.get("status"),
                "ordered_at": None,
                "delivered_at": order.get("deliveredAt"),
            }
            if f.get("customfield_10100")
            else None,
            "notes": [
                {
                    "note_id": c["id"],
                    "author": c["author"]["displayName"],
                    "body": c["body"],
                    "created_at": c["created"],
                }
                for c in f.get("comment", {}).get("comments", [])
            ],
            "refunds": [
                {"refund_id": x["id"], "amount": x["amount"], "currency": x["currency"], "status": "issued"}
                for x in f.get("customfield_10102", [])
            ],
            "backend": self.backend,
        }

    async def add_internal_note(self, ticket_id: str, note: str, author: str) -> dict[str, Any]:
        r = await self.client.post(
            f"/rest/api/2/issue/{ticket_id}/comment",
            json={
                "body": note,
                "author": author,
                "properties": [{"key": "sd.public.comment", "value": {"internal": True}}],
            },
        )
        if r.status_code != 201:
            raise self._err(r)
        d = r.json()
        return {"note_id": d["id"], "ticket_id": ticket_id, "created_at": d["created"], "backend": self.backend}

    async def issue_refund(
        self, ticket_id: str, amount: float, currency: str, reason: str, idempotency_key: str
    ) -> dict[str, Any]:
        r = await self.client.post(
            f"/rest/causalgate-mock/1.0/issue/{ticket_id}/refund",
            json={"amount": amount, "currency": currency, "reason": reason},
            headers={"Idempotency-Key": idempotency_key},
        )
        if r.status_code != 200:
            raise self._err(r)
        d = r.json()
        return {
            "refund_id": d["id"],
            "ticket_id": ticket_id,
            "amount": d["amount"],
            "currency": d["currency"],
            "status": "duplicate" if d["replayed"] else "issued",
            "backend": self.backend,
        }

    async def aclose(self) -> None:
        await self.client.aclose()
