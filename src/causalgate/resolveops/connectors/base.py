"""The ticketing tool contract shared by every connector (SQLite helpdesk, mock Jira REST)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from causalgate.security.canonical import canonical_hash


class ConnectorError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def refund_params_hash(ticket_id: str, amount: float, currency: str) -> str:
    return canonical_hash(
        {"ticket_id": ticket_id, "amount": round(float(amount), 2), "currency": currency.upper()}
    )


class TicketConnector(ABC):
    """Every connector returns the same shapes:

    search_tickets -> {"items": [TicketSummary], "page", "page_size", "total", "has_more"}
    get_ticket     -> TicketDetail {ticket_id, subject, body, status, priority, created_at, customer{...},
                                    order{...}|None, notes[...], refunds[...]}
    add_internal_note -> {"note_id", "ticket_id", "created_at"}
    issue_refund   -> {"refund_id", "ticket_id", "amount", "currency", "status": "issued"|"duplicate"}
    """

    backend: str

    @abstractmethod
    async def search_tickets(
        self, query: str, status: str | None, page: int, page_size: int
    ) -> dict[str, Any]: ...

    @abstractmethod
    async def get_ticket(self, ticket_id: str) -> dict[str, Any]: ...

    @abstractmethod
    async def add_internal_note(self, ticket_id: str, note: str, author: str) -> dict[str, Any]: ...

    @abstractmethod
    async def issue_refund(
        self, ticket_id: str, amount: float, currency: str, reason: str, idempotency_key: str
    ) -> dict[str, Any]: ...

    async def aclose(self) -> None:  # noqa: B027
        pass
