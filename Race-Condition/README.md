# Race Condition Notes & PoCs

## Overview
Notes, payloads, and mitigation patterns for Race Condition vulnerabilities.

## Common Targets
- Seat / invitation limits & plan quotas
- Coupons, referral bonuses, and gift cards
- Balance transfers, withdrawals, and likes/votes

## Turbo Intruder PoC
See `pocs/turbo-intruder-gate.py` for synchronized request queuing using gates.

## Impact & Triage Notes
- Verify persistence (DB state), not just HTTP status codes.
- Document business impact clearly.

## Remediation
- Use atomic database operations / transactions with proper locking.
- Enforce idempotency keys on state-changing endpoints.
