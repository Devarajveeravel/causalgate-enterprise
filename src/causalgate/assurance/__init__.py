"""The assurance loop (1.4.0): Decision Receipts, Autonomy Budget, Policy Time Machine and Autonomous Red Team.

These four pieces close one loop around the security engine without changing how the engine decides:

* every *governed* decision (a real agent tool call, not a benchmark or a dry run) is journaled with the inputs
  needed to replay it, gets a receipt, and is charged against the acting agent's autonomy budget;
* the Policy Time Machine replays journaled decisions under a candidate policy (after first checking that each one
  reproduces under the policy that actually decided it);
* the Autonomous Red Team mutates development-split attacks against a policy, finds bypasses, and drafts a policy
  patch whose evidence includes a Time Machine replay of real traffic.
"""
