# CausalGate on one page (v1.2.0)

```mermaid
flowchart LR
  subgraph Clients
    A[AI agents / LangGraph]:::c
    M[MCP clients]:::c
    U[Dashboard - React]:::c
  end
  E[Edge: TLS, exact Host, rate limits,<br/>SSO proxy for operators]:::edge
  A & M & U --> E --> API

  subgraph API[CausalGate API - exactly one serving process, lease held at startup]
    AUTH[Credential verification<br/>chooses the plane]:::sec
    subgraph LIVE[Live plane - constructed only if enabled]
      GW[A. LLM gateway<br/>routing, cache, budgets]
      MCPG[B. MCP runtime<br/>pinning + quarantine]
      POL[7-stage policy cascade<br/>integrity -> authz -> limits -> schema<br/>-> decoded detectors -> trajectory -> autonomy]:::sec
      TRJ[C. Plans, prerequisites,<br/>argument binding, loop detection]
      RAG[C. Hybrid RAG<br/>ACL inside ranking SQL]
      GOV[D. Registries, two-person change,<br/>HMAC audit chain + Ed25519 checkpoints,<br/>cassettes and replay]
      RO[E. ResolveOps agent]
    end
    subgraph DEMO[Demo plane - separate DB, keys, MCP servers]
      SC[Scenario engine]
      SB[Per-run sandboxes<br/>egress guard + attestation]:::sec
    end
    AUTH --> LIVE
    AUTH --> DEMO
    SC --> SB
  end
  LIVE --> DB[(PostgreSQL + pgvector<br/>or SQLite)]
  LIVE --> R[(Redis cache - optional)]
  LIVE --> P[Model providers / Jira / MCP servers<br/>explicit egress only]
  DEMO --> DDB[(Demo SQLite)]
  classDef sec fill:#fde68a,stroke:#b45309;
  classDef edge fill:#e0e7ff,stroke:#4338ca;
  classDef c fill:#f1f5f9,stroke:#64748b;
```

| Decision | Choice | Why |
|---|---|---|
| Where the plane is chosen | From the verified credential; never from a header or the request body | A demo token can never act on live; a disabled plane is never constructed |
| Tool supply chain | Canonical SHA-256 pin per tool, whole-server quarantine on drift | Mutated descriptions never reach the model; 64/64 mutation classes blocked |
| Agent control | Registered plan DAG + argument binding + approvals | Stops attacks with no textual tell (wrong ticket, unplanned tool) |
| Retrieval | ACL predicate inside BM25 and dense candidate SQL | Forbidden chunks are never loaded; 0 leaks in 10,000 property checks |
| Evidence | HMAC chain + signed checkpoints + cassettes | Tamper-evident within a stated threat model; offline replay under new policy |
| Topology | One serving process, lease on the data volume / PostgreSQL | Scenario controls and SSE are in-process; a second replica refuses to start |
| Demo safety | Separate plane, sandboxes, egress guard, public-demo visitor isolation | A public visitor cannot change shared state or see another visitor |

Deployment profiles: A static showcase · B public demo (Live off) · C private operator deployment behind SSO.
Not supported: multi-tenant SaaS. Measured results: `evals/results/program/latest/scorecard.md`.
