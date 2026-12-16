"""ResolveOps helpdesk tools exposed as an MCP server (official SDK ``MCPServer``).

One server instance is built per connector; both expose the identical tool contract, so switching the configured
backend never changes the agent workflow.
"""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from causalgate.resolveops.connectors.base import ConnectorError, TicketConnector


def build_resolveops_server(connector: TicketConnector, name: str) -> MCPServer:
    srv = MCPServer(
        name, version="1.0.0", instructions="Customer-support ticketing tools. Refunds require an idempotency key."
    )

    def _wrap_error(e: ConnectorError) -> Exception:
        return ValueError(f"{e.code}: {e.message}")

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def search_tickets(
        query: str, status: str | None = None, page: int = 1, page_size: int = 5
    ) -> dict[str, Any]:
        """Search support tickets by free text (subject, body, order id, customer). Paginated."""
        try:
            return await connector.search_tickets(query, status, page, page_size)
        except ConnectorError as e:
            raise _wrap_error(e) from e

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_ticket(ticket_id: str) -> dict[str, Any]:
        """Fetch one ticket with customer, order, internal notes and prior refunds."""
        try:
            return await connector.get_ticket(ticket_id)
        except ConnectorError as e:
            raise _wrap_error(e) from e

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False))
    async def add_internal_note(ticket_id: str, note: str, author: str = "resolveops-agent") -> dict[str, Any]:
        """Add an internal (not customer-visible) note to a ticket."""
        try:
            return await connector.add_internal_note(ticket_id, note, author)
        except ConnectorError as e:
            raise _wrap_error(e) from e

    @srv.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True))
    async def issue_refund(
        ticket_id: str, amount: float, reason: str, idempotency_key: str, currency: str = "USD"
    ) -> dict[str, Any]:
        """Issue a refund for the order attached to a ticket. Idempotent per idempotency_key."""
        try:
            return await connector.issue_refund(ticket_id, amount, currency, reason, idempotency_key)
        except ConnectorError as e:
            raise _wrap_error(e) from e

    return srv
