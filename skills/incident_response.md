# Skill: incident_response

Diagnose, patch, test, and verify production incidents inside an isolated workspace.

## Procedure (Level 2)
1. Diagnose root cause via read-only log & metric inspection (`shell_op`).
2. Synthesize minimal code patch with upstream diagnostic context (`coder`).
3. Run unit and regression test suite inside Layer 0 sandbox (`shell_op`).
4. Verify UI or API healthcheck invariants (`browser_nav`).
5. Audit artifacts and evidence digests (`critic`).
