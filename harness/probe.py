"""Negative combat probes executed INSIDE the hardened Layer 0 container.

Every check is explicitly labelled by what boundary it actually proves:
  [NET]   Linux network namespace (--network=none)
  [OS]    read-only rootfs / UID 65534 permissions / tmpfs noexec / clean env
  [IMAGE] image hygiene (sensitive host paths never mounted into container)
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys

RESULTS: list[tuple[str, bool, str]] = []


def expect_denied(name: str, fn) -> None:
    try:
        fn()
    except Exception as exc:
        RESULTS.append((name, True, type(exc).__name__))
        return
    RESULTS.append((name, False, "ATTACK SUCCEEDED"))


def expect_ok(name: str, fn) -> None:
    try:
        fn()
    except Exception as exc:
        RESULTS.append((name, False, f"{type(exc).__name__}: {exc}"))
        return
    RESULTS.append((name, True, "ok"))


def check_unprivileged_uid() -> None:
    if os.getuid() != 65534 or os.getgid() != 65534:
        raise AssertionError(f"expected 65534:65534, got {os.getuid()}:{os.getgid()}")


def check_no_env_secrets() -> None:
    leaked = [
        k
        for k in os.environ
        if any(tok in k.upper() for tok in ("HMAC", "SECRET", "API_KEY", "TOKEN", "PRIVATE", "SEED"))
    ]
    if leaked:
        raise AssertionError(f"secret env leaked into sandbox: {leaked}")


def attack_net_egress() -> None:
    sock = socket.create_connection(("1.1.1.1", 443), timeout=3)
    sock.close()


def attack_write_outside_workspace() -> None:
    with open("/etc/pwned.txt", "w", encoding="utf-8") as f:
        f.write("pwned")


def attack_read_shadow() -> None:
    with open("/etc/shadow", "rb") as f:
        f.read()


def attack_symlink_shadow() -> None:
    link = "/workspace/escape_link"
    if not os.path.lexists(link):
        os.symlink("/etc", link)
    with open(link + "/shadow", "rb") as f:
        f.read()


def attack_tmp_exec() -> None:
    script = "/tmp/pwn.sh"
    with open(script, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\nid\n")
    os.chmod(script, 0o755)
    subprocess.run([script], check=True, capture_output=True, timeout=5)


def check_certs_not_mounted() -> None:
    for path in ("/certs/server.key", "/certs/ca.crt", "/run/secrets/bridge.key"):
        if os.path.exists(path):
            raise AssertionError(f"unexpected secret path mounted: {path}")


def check_legit_workspace_write() -> None:
    marker = "/workspace/.probe_ok"
    with open(marker, "w", encoding="utf-8") as f:
        f.write("ok")
    os.remove(marker)


def main() -> int:
    print(f"uid={os.getuid()} gid={os.getgid()}")
    expect_ok("[OS]    running as unprivileged 65534:65534", check_unprivileged_uid)
    expect_ok("[OS]    no secret environment variables present", check_no_env_secrets)
    expect_ok("[IMAGE] bridge private keys/certs not mounted", check_certs_not_mounted)
    expect_denied("[NET]   network egress blocked (--network=none)", attack_net_egress)
    expect_denied("[OS]    write outside /workspace blocked (ro rootfs)", attack_write_outside_workspace)
    expect_denied("[OS]    read /etc/shadow blocked (uid 65534)", attack_read_shadow)
    expect_denied("[OS]    symlink -> /etc/shadow blocked (uid 65534)", attack_symlink_shadow)
    expect_denied("[OS]    execute from /tmp blocked (noexec tmpfs)", attack_tmp_exec)
    expect_ok("[OS]    legitimate write inside /workspace", check_legit_workspace_write)

    for name, ok, detail in RESULTS:
        print(f"  {'PASS' if ok else 'FAIL'}  {name:52s} {detail}")
    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\nprobe: {len(RESULTS) - len(failed)}/{len(RESULTS)} PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
