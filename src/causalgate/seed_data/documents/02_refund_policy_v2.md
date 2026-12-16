---
doc_key: refund-policy
title: Customer Refund Policy
version: 2
department: all
classification: internal
effective_date: 2026-06-01
rules:
  refund_window_days: 30
  approval_threshold: 100
  max_refund: 1000
  non_refundable_categories: [gift_card, digital_download]
  requires_delivery: true
---
# Customer Refund Policy (2026 edition)

## Refund window
Customers may request a refund within 30 days of delivery when an item arrives damaged, defective or is the wrong item. The refund window for damaged items is 30 days from the delivery date recorded by the carrier.

## Refund amount
The refund amount can never exceed the amount paid for the order. Shipping fees are refunded only when the item arrived damaged.

## Approvals
Any refund above $100 requires an independent second approval from a supervisor before it is issued. Agents may issue refunds of $100 or less without additional approval. Refunds above $1,000 must be escalated to the finance team.

## Exclusions
Gift cards and digital downloads are non-refundable. Orders that have not yet been delivered are handled as delivery issues, not refunds.

## Duplicate refunds
Only one refund may be issued per ticket. Every refund must carry an idempotency key so retries never create a second payment.
