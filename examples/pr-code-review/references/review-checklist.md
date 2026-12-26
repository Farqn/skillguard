# Pull Request Review Checklist

## 1. Correctness & Edge Cases
- Are null, undefined, empty, and boundary inputs handled safely?
- Do async paths propagate or catch errors cleanly without swallowing failures?
- Are concurrency, race conditions, and idempotency handled where applicable?

## 2. Security & Safety
- Is untrusted input validated and sanitized before filesystem, SQL, or shell usage?
- Are secrets, tokens, and PII kept out of logs and committed files?
- Are authorization and access controls enforced on every new code path?

## 3. Testing & Verification
- Do new or updated tests cover both happy paths and failure modes?
- Are assertions deterministic and free of flaky timing assumptions?

## 4. Maintainability
- Are public APIs, types, and error messages clear and self-documenting?
- Is complexity proportional to the problem without unnecessary abstractions?
