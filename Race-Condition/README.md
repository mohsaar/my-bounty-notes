# Race Condition Notes & PoCs

## Overview
Notes, payloads, and mitigation patterns for Race Condition vulnerabilities.

## Common Targets
- Seat / invitation limits & plan quotas
- Coupons, referral bonuses, and gift cards
- Balance transfers, withdrawals, and likes/votes

## Turbo Intruder PoC

### Reproduction Steps
1. Prepare the base request and place `%s` inside the target header (such as `User-Agent`) or the relevant fields for the scenario.
2. Send the request to Turbo Intruder in Burp Suite to mark the reference insertion point.
3. Attach the gate script from [pocs/turbo-intruder-gate.py](./pocs/turbo-intruder-gate.py) that queues sequential values into a shared `Gate` and opens it.
4. - Multi-connection variant: see [pocs/turbo-intruder-multi-conn.py](./pocs/turbo-intruder-multi-conn.py) for `concurrentConnections=30`, `requestsPerConnection=100`, `pipeline=False`, and `engine.complete(timeout=60)`[cite: 4].

5. Review the responses and verify the actual state change in the application (DB/limits), rather than relying on status codes alone.

See `pocs/turbo-intruder-gate.py` for synchronized request queuing using gates.

## Impact & Triage Notes
- Verify persistence (DB state), not just HTTP status codes.
- Document business impact clearly.

## Remediation
- Use atomic database operations / transactions with proper locking.
- Enforce idempotency keys on state-changing endpoints.
