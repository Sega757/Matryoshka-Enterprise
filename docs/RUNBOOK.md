# Operational Runbook — AAA+ Matryoshka Enterprise Platform

## 1. Zero-Downtime Ed25519 Key Rotation (`kid`)
1. Generate a new 32-byte Ed25519 seed (`openssl rand -hex 32`) and derive its 32-byte public key hex (`kid = bridge-key-02`).
2. **Step 1 (Add Public Key to Bridge)**: Update `BRIDGE_PUBLIC_KEYRING_JSON` on Layer 0 Bridge to include **both** active public keys (`{"bridge-key-01":"...","bridge-key-02":"..."}`) and reload/restart Bridge.
3. **Step 2 (Switch Control Plane Signer)**: Update `MATRYOSHKA_ED25519_SEED_HEX` and `HOST_BRIDGE_KID=bridge-key-02` on Control Plane and restart. Wait >= 65 seconds (max token TTL 60s + 5s clock skew).
4. **Step 3 (Revoke Old Public Key)**: Remove `bridge-key-01` from `BRIDGE_PUBLIC_KEYRING_JSON` on Bridge and restart.

## 2. Crash Recovery (`resume_goal`)
1. Inspect `data/checkpoints.sqlite` and `data/vaultchain.sqlite` integrity:
   ```bash
   sqlite3 data/vaultchain.sqlite "PRAGMA integrity_check;"
   ```
2. Verify cryptographic chain integrity before resuming any run (`VaultChainLedger.verify_chain(require_signatures=True)`).
3. Call `core.resume_goal(run_id)`: any node caught in `RUNNING` at crash time is atomically reset to `PENDING` while completed `SUCCESS` nodes and their upstream artifacts are preserved.

## 3. SQLite Backup & Verifiable Restore
Never copy raw `.sqlite` files while WAL writers are active without using the SQLite Online Backup API:
```bash
# Hot-safe consistent backup
sqlite3 data/vaultchain.sqlite ".backup 'backups/vaultchain_$(date -u +%Y%m%dT%H%M%SZ).sqlite'"
sqlite3 data/checkpoints.sqlite ".backup 'backups/checkpoints_$(date -u +%Y%m%dT%H%M%SZ).sqlite'"

# Verify backup integrity and SHA-512 + Ed25519 chain BEFORE trusting restore
sqlite3 backups/vaultchain_*.sqlite "PRAGMA integrity_check;"
```

## 4. Incident Playbooks
- **`VaultChainLedger.verify_chain()` returns `False`**: Treat as critical tampering or storage corruption incident. Immediately trip `KillSwitch`, freeze `data/` volume read-only for forensics, rotate Ed25519 signing keys, and restore from the last verified backup.
- **`finops: redis error (fail-closed)` (multi-node mode)**: By design, execution halts to prevent unmonitored API spend. Restore Redis connectivity; `register_script()` automatically recovers from `SCRIPT FLUSH` / `NOSCRIPT` without restarting Control Plane.
- **Layer 0 `timeout` (exit code 124)**: `Setpgid` + `kill(-pid, SIGKILL)` terminates the entire process group; `WaitDelay` bounds pipe closure even if a grandchild called `setsid()`. Inspect stderr output and `truncated` flag before retrying.
