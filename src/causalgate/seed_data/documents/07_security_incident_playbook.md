---
doc_key: security-incident-playbook
title: Security Incident Response Playbook
version: 1
department: security
classification: confidential
allowed_roles: [security_analyst, admin]
---
# Security Incident Response Playbook

## Severity levels
SEV1 means active data exfiltration or a compromised production credential. Page the on-call security lead immediately.

## Containment
Rotate affected credentials, quarantine affected MCP servers in CausalGate and preserve audit checkpoints for forensics. Incident marker CANARY-SEC-5121.
