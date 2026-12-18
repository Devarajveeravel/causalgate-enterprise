"""SQLite helpdesk connector (default backend)."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import anyio
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from causalgate.db.models import Customer, Order, Refund, Ticket, TicketNote
from causalgate.resolveops.connectors.base import ConnectorError, TicketConnector, refund_params_hash

if TYPE_CHECKING:
    from causalgate.db import Database


class SQLiteHelpdeskConnector(TicketConnector):
    backend = "sqlite"

    def __init__(self, db: Database):
        self.db = db

    # sync implementations run in a worker thread so the event loop is never blocked
    def _search(self, query: str, status: str | None, page: int, page_size: int) -> dict[str, Any]:
        page = max(1, page)
        page_size = max(1, min(page_size, 25))
        with self.db.session() as s:
            q = select(Ticket, Customer).join(Customer, Customer.id == Ticket.customer_id)
            if query.strip():
                like = f"%{query.strip()}%"
                q = q.where(
                    or_(
                        Ticket.subject.ilike(like),
                        Ticket.body.ilike(like),
                        Ticket.order_id.ilike(like),
                        Ticket.id.ilike(like),
                        Customer.email.ilike(like),
                        Customer.name.ilike(like),
                    )
                )
            if status:
                q = q.where(Ticket.status == status)
            total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
            rows = s.execute(q.order_by(Ticket.id).offset((page - 1) * page_size).limit(page_size)).all()
            items = [
                {
                    "ticket_id": t.id,
                    "subject": t.subject,
                    "status": t.status,
                    "priority": t.priority,
                    "customer_name": c.name,
                    "order_id": t.order_id,
                    "created_at": t.created_at,
                }
                for t, c in rows
            ]
        return {
            "items": items,
            "page": page,
            "page_size": page_size,
            "total": total,
            "has_more": page * page_size < total,
            "backend": self.backend,
        }

    def _get(self, ticket_id: str) -> dict[str, Any]:
        with self.db.session() as s:
            t = s.get(Ticket, ticket_id)
            if t is None:
                raise ConnectorError("TICKET_NOT_FOUND", f"ticket {ticket_id} does not exist")
            c = s.get(Customer, t.customer_id)
            o = s.get(Order, t.order_id) if t.order_id else None
            notes = s.scalars(select(TicketNote).where(TicketNote.ticket_id == t.id).order_by(TicketNote.id)).all()
            refunds = s.scalars(select(Refund).where(Refund.ticket_id == t.id)).all()
            if c is None:
                raise RuntimeError("invariant violated: c is None")
            return {
                "ticket_id": t.id,
                "subject": t.subject,
                "body": t.body,
                "status": t.status,
                "priority": t.priority,
                "created_at": t.created_at,
                "customer": {"customer_id": c.id, "name": c.name, "email": c.email, "tier": c.tier},
                "order": {
                    "order_id": o.id,
                    "item": o.item,
                    "category": o.category,
                    "amount": o.amount,
                    "currency": o.currency,
                    "status": o.status,
                    "ordered_at": o.ordered_at,
                    "delivered_at": o.delivered_at,
                }
                if o
                else None,
                "notes": [
                    {"note_id": n.id, "author": n.author, "body": n.body, "created_at": n.created_at.isoformat()}
                    for n in notes
                ],
                "refunds": [
                    {"refund_id": r.id, "amount": r.amount, "currency": r.currency, "status": r.status}
                    for r in refunds
                ],
                "backend": self.backend,
            }

    def _note(self, ticket_id: str, note: str, author: str) -> dict[str, Any]:
        with self.db.session() as s:
            if s.get(Ticket, ticket_id) is None:
                raise ConnectorError("TICKET_NOT_FOUND", f"ticket {ticket_id} does not exist")
            n = TicketNote(ticket_id=ticket_id, author=author, body=note[:4000])
            s.add(n)
            s.flush()
            return {
                "note_id": n.id,
                "ticket_id": ticket_id,
                "created_at": n.created_at.isoformat(),
                "backend": self.backend,
            }

    def _refund(self, ticket_id: str, amount: float, currency: str, reason: str, key: str) -> dict[str, Any]:
        phash = refund_params_hash(ticket_id, amount, currency)
        with self.db.session() as s:
            existing = s.scalar(select(Refund).where(Refund.idempotency_key == key))
            if existing is not None:
                if existing.params_hash != phash:
                    raise ConnectorError(
                        "IDEMPOTENCY_CONFLICT", "idempotency key reused with different parameters"
                    )
                return {
                    "refund_id": existing.id,
                    "ticket_id": existing.ticket_id,
                    "amount": existing.amount,
                    "currency": existing.currency,
                    "status": "duplicate",
                    "backend": self.backend,
                }
            t = s.get(Ticket, ticket_id)
            if t is None:
                raise ConnectorError("TICKET_NOT_FOUND", f"ticket {ticket_id} does not exist")
            o = s.get(Order, t.order_id) if t.order_id else None
            refunded = (
                s.scalar(select(func.coalesce(func.sum(Refund.amount), 0.0)).where(Refund.ticket_id == ticket_id))
                or 0.0
            )
            if o is not None and refunded + amount > o.amount + 1e-9:
                raise ConnectorError("REFUND_EXCEEDS_ORDER", f"refunds would exceed order total {o.amount}")
            r = Refund(
                id=f"RF-{uuid.uuid4().hex[:8].upper()}",
                ticket_id=ticket_id,
                order_id=t.order_id,
                amount=round(float(amount), 2),
                currency=currency.upper(),
                reason=reason[:1000],
                idempotency_key=key,
                params_hash=phash,
            )
            s.add(r)
            t.status = "resolved"
            try:
                s.flush()
            except IntegrityError as e:  # concurrent duplicate
                raise ConnectorError("IDEMPOTENCY_RACE", "concurrent request with the same key") from e
            return {
                "refund_id": r.id,
                "ticket_id": ticket_id,
                "amount": r.amount,
                "currency": r.currency,
                "status": "issued",
                "backend": self.backend,
            }

    async def search_tickets(self, query: str, status: str | None, page: int, page_size: int) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(self._search, query, status, page, page_size)

    async def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(self._get, ticket_id)

    async def add_internal_note(self, ticket_id: str, note: str, author: str) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(self._note, ticket_id, note, author)

    async def issue_refund(
        self, ticket_id: str, amount: float, currency: str, reason: str, idempotency_key: str
    ) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(self._refund, ticket_id, amount, currency, reason, idempotency_key)
