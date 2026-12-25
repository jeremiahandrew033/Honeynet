"""Portable builder for Cowrie's emulated Linux shell environment (Live Lab).

Produces an isolated, deterministic Debian 12 ('ops-staging-02') Cowrie `etc/`
bundle (`cowrie.cfg`, `userdb.txt`, `fs.pickle`, `cmdoutput.json`, `txtcmds/`)
from a base Cowrie `fs.pickle` without exposing host filesystems or executing
host commands. Keep generated runtime configs and disposable passwords outside
version control.
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import pickle
import secrets
import stat
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

# Cowrie fs.pickle 10-element node indices and entry types
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2

DEFAULT_HOSTNAME = "ops-staging-02"
DEFAULT_SENSOR_NAME = "intelligent-honeypot"
DEFAULT_FAKE_ADDR = "10.24.10.22"
FIXED_MTIME = 1733904000  # 2024-12-11T08:00:00Z

# Fictional lab accounts (UID, GID, GECOS, home, shell)
LAB_ACCOUNTS: Tuple[Tuple[str, int, int, str, str, str], ...] = (
    ("labops", 1001, 1001, "Lab Operations,,,", "/home/labops", "/bin/bash"),
    ("svc_deploy", 1002, 1002, "Staging Deploy Service,,,", "/home/svc_deploy", "/bin/bash"),
    ("mchen", 1003, 1003, "Maya Chen,Platform Engineering,,", "/home/mchen", "/bin/bash"),
    ("arivera", 1004, 1004, "Alex Rivera,Site Reliability,,", "/home/arivera", "/bin/bash"),
)

CONTAINER_MARKERS: Tuple[Tuple[str, ...], ...] = (
    (".dockerenv",),
    (".dockerinit",),
    ("proc", "docker"),
)


def _dir_node(name: str, uid: int = 0, gid: int = 0, mode: int = 0o755) -> List[Any]:
    return [name, T_DIR, uid, gid, 4096, stat.S_IFDIR | mode, FIXED_MTIME, [], None, None]


def _file_node(
    name: str,
    content: bytes,
    uid: int = 0,
    gid: int = 0,
    mode: int = 0o644,
) -> List[Any]:
    return [name, T_FILE, uid, gid, len(content), stat.S_IFREG | mode, FIXED_MTIME, content, None, None]


def _find_child(parent: List[Any], name: str) -> Optional[List[Any]]:
    children = parent[A_CONTENTS]
    if not isinstance(children, list):
        return None
    for child in children:
        if child[A_NAME] == name:
            return child
    return None


def _ensure_dir(root: List[Any], parts: Sequence[str], uid: int = 0, gid: int = 0, mode: int = 0o755) -> List[Any]:
    node = root
    for idx, part in enumerate(parts):
        is_leaf = idx == len(parts) - 1
        existing = _find_child(node, part)
        if existing is None:
            created = _dir_node(part, uid=uid if is_leaf else 0, gid=gid if is_leaf else 0, mode=mode if is_leaf else 0o755)
            node[A_CONTENTS].append(created)
            node = created
        else:
            if existing[A_TYPE] != T_DIR:
                node[A_CONTENTS].remove(existing)
                created = _dir_node(part, uid=uid if is_leaf else 0, gid=gid if is_leaf else 0, mode=mode if is_leaf else 0o755)
                node[A_CONTENTS].append(created)
                node = created
            else:
                node = existing
    return node


def _put_file(
    root: List[Any],
    virtual_path: str,
    text_or_bytes: str | bytes,
    *,
    uid: int = 0,
    gid: int = 0,
    mode: int = 0o644,
) -> None:
    parts = [p for p in virtual_path.strip("/").split("/") if p]
    if not parts:
        raise ValueError("Virtual file path cannot be root")
    parent = _ensure_dir(root, parts[:-1]) if len(parts) > 1 else root
    raw = text_or_bytes.encode("utf-8") if isinstance(text_or_bytes, str) else bytes(text_or_bytes)
    leaf = parts[-1]
    existing = _find_child(parent, leaf)
    if existing is not None:
        parent[A_CONTENTS].remove(existing)
    parent[A_CONTENTS].append(_file_node(leaf, raw, uid=uid, gid=gid, mode=mode))


def _remove_path(root: List[Any], parts: Sequence[str]) -> None:
    if not parts:
        return
    node = root
    for part in parts[:-1]:
        child = _find_child(node, part)
        if child is None or child[A_TYPE] != T_DIR:
            return
        node = child
    leaf = _find_child(node, parts[-1])
    if leaf is not None and isinstance(node[A_CONTENTS], list):
        node[A_CONTENTS].remove(leaf)


def build_simulated_files(hostname: str = DEFAULT_HOSTNAME, fake_addr: str = DEFAULT_FAKE_ADDR) -> Dict[str, Tuple[str, int, int, int]]:
    """Return {virtual_path: (content, uid, gid, mode)} for the simulated Debian 12 node."""
    passwd_lines = [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
        "sync:x:4:65534:sync:/bin:/bin/sync",
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
        "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin",
    ]
    group_lines = [
        "root:x:0:",
        "daemon:x:1:",
        "bin:x:2:",
        "sys:x:3:",
        "adm:x:4:labops,arivera",
        "sudo:x:27:labops,arivera",
        "www-data:x:33:",
        "backup:x:34:",
        "staff:x:50:mchen",
        "users:x:100:labops,svc_deploy,mchen,arivera",
        "nogroup:x:65534:",
        "ssh:x:104:",
    ]
    shadow_lines = [
        "root:*:19880:0:99999:7:::",
        "daemon:*:19880:0:99999:7:::",
        "bin:*:19880:0:99999:7:::",
        "sys:*:19880:0:99999:7:::",
        "www-data:*:19880:0:99999:7:::",
        "nobody:*:19880:0:99999:7:::",
        "sshd:*:19880:0:99999:7:::",
    ]
    for username, uid, gid, gecos, home, shell in LAB_ACCOUNTS:
        passwd_lines.append(f"{username}:x:{uid}:{gid}:{gecos}:{home}:{shell}")
        group_lines.append(f"{username}:x:{gid}:")
        shadow_lines.append(f"{username}:!:19950:0:99999:7:::")

    os_release = (
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        'NAME="Debian GNU/Linux"\n'
        'VERSION_ID="12"\n'
        'VERSION="12 (bookworm)"\n'
        "VERSION_CODENAME=bookworm\n"
        "ID=debian\n"
        'HOME_URL="https://www.debian.org/"\n'
        'SUPPORT_URL="https://www.debian.org/support"\n'
        'BUG_REPORT_URL="https://bugs.debian.org/"\n'
    )

    files: Dict[str, Tuple[str, int, int, int]] = {
        "/etc/hostname": (f"{hostname}\n", 0, 0, 0o644),
        "/etc/hosts": (
            f"127.0.0.1\tlocalhost\n{fake_addr}\t{hostname}.lab.internal {hostname}\n"
            "::1\t\tlocalhost ip6-localhost ip6-loopback\n",
            0, 0, 0o644,
        ),
        "/etc/issue": ("Debian GNU/Linux 12 \\n \\l\n\n", 0, 0, 0o644),
        "/etc/issue.net": ("Debian GNU/Linux 12\n", 0, 0, 0o644),
        "/etc/motd": (
            f"\nStaging Node: {hostname}.lab.internal (Debian GNU/Linux 12 bookworm)\n"
            "Authorized laboratory operations and scheduled validation checks only.\n\n",
            0, 0, 0o644,
        ),
        "/usr/lib/os-release": (os_release, 0, 0, 0o644),
        "/etc/debian_version": ("12.7\n", 0, 0, 0o644),
        "/etc/resolv.conf": ("domain lab.internal\nnameserver 10.24.10.2\n", 0, 0, 0o644),
        "/etc/passwd": ("\n".join(passwd_lines) + "\n", 0, 0, 0o644),
        "/etc/group": ("\n".join(group_lines) + "\n", 0, 0, 0o644),
        "/etc/shadow": ("\n".join(shadow_lines) + "\n", 0, 42, 0o640),
        "/proc/version": (
            "Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
            "(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) "
            "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)\n",
            0, 0, 0o444,
        ),
        "/root/.bashrc": (
            "export PS1='\\u@\\h:\\w# '\nalias ll='ls -la'\n",
            0, 0, 0o644,
        ),
        "/root/maintenance-notes.txt": (
            f"Node: {hostname}\n"
            "Role: Non-production staging telemetry relay\n"
            "Patch cycle: Monthly Debian 12 bookworm security updates\n"
            "Reminder: Keep external egress disabled on staging sandboxes.\n",
            0, 0, 0o600,
        ),
        # labops (1001)
        "/home/labops/.bashrc": ("alias ll='ls -la'\n", 1001, 1001, 0o644),
        "/home/labops/.profile": ("PATH=/usr/local/bin:/usr/bin:/bin\nexport PATH\n", 1001, 1001, 0o644),
        "/home/labops/README-LAB.txt": (
            "Staging Sandbox Environment (Fictional Test Fixture)\n"
            "----------------------------------------------------\n"
            "Host: ops-staging-02.lab.internal\n"
            "Dataset: Synthetic inventory and service health checks only.\n"
            "No production systems or customer records reside on this node.\n",
            1001, 1001, 0o644,
        ),
        "/home/labops/notes/maintenance-window.txt": (
            "Scheduled Maintenance Window\n"
            "- Window: Sundays 02:00-03:00 UTC\n"
            "- Contacts: arivera (SRE), mchen (Platform)\n"
            "- Checks: verify nginx worker status and disk free space.\n",
            1001, 1001, 0o644,
        ),
        "/home/labops/scripts/check_services.sh": (
            "#!/bin/sh\n"
            "echo \"[check] host=$(hostname) kernel=$(uname -r)\"\n"
            "ps aux | grep -E 'nginx|sshd'\n"
            "df -h\n",
            1001, 1001, 0o755,
        ),
        # svc_deploy (1002)
        "/home/svc_deploy/.bashrc": ("umask 027\n", 1002, 1002, 0o644),
        "/home/svc_deploy/releases/manifest-2026.12.yaml": (
            "service: inventory-gateway-staging\n"
            "version: 2026.12.4-rc1\n"
            "environment: staging-isolated\n"
            "listen_address: 127.0.0.1:8080\n"
            "checksum_sha256: 3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a\n",
            1002, 1002, 0o644,
        ),
        "/home/svc_deploy/releases/rollout-checklist.md": (
            "# Staging Rollout Checklist\n"
            "1. Confirm artifact digest before deployment.\n"
            "2. Run local smoke health check against 127.0.0.1:8080.\n"
            "3. Record rollout completion in /var/log/staging-deploy.log.\n",
            1002, 1002, 0o644,
        ),
        "/home/svc_deploy/logs/deploy-dryrun.log": (
            "2026-12-20T09:15:02Z INFO Starting staging dry-run build 2026.12.4-rc1\n"
            "2026-12-20T09:15:04Z INFO Config schema validated (0 warnings)\n"
            "2026-12-20T09:15:05Z INFO Dry-run complete; no external endpoints contacted\n",
            1002, 1002, 0o644,
        ),
        # mchen (1003)
        "/home/mchen/.bashrc": ("alias gs='git status'\n", 1003, 1003, 0o644),
        "/home/mchen/workspace/inventory-sample.csv": (
            "asset_code,rack,status,notes\n"
            "STG-APP-01,RACK-B02,STANDBY,Fictional lab sample fixture\n"
            "STG-APP-02,RACK-B02,ONLINE,Staging telemetry node\n"
            "STG-CACHE-01,RACK-B03,ONLINE,Loopback cache worker\n",
            1003, 1003, 0o644,
        ),
        "/home/mchen/workspace/todo.txt": (
            "- Verify log rotation retention on ops-staging-02\n"
            "- Archive December staging benchmark summary\n"
            "- Review synthetic fixture throughput numbers\n",
            1003, 1003, 0o644,
        ),
        # arivera (1004)
        "/home/arivera/.bashrc": ("export EDITOR=nano\n", 1004, 1004, 0o644),
        "/home/arivera/runbooks/log-rotation-notes.md": (
            "# Log Rotation Runbook\n"
            "Daily UTC log rotation is enabled for /var/log/syslog and /var/log/nginx.\n"
            "Retain 14 compressed archives on staging volumes.\n",
            1004, 1004, 0o644,
        ),
        "/home/arivera/runbooks/backup-schedule.txt": (
            "Daily snapshot: 01:30 UTC (local staging volume only)\n"
            "Integrity check: SHA-256 manifest verification enabled\n",
            1004, 1004, 0o644,
        ),
        # Shared staging directories & harmless documents
        "/srv/staging/app-config.sample.ini": (
            "[service]\n"
            "name = inventory-gateway-staging\n"
            "bind = 127.0.0.1\n"
            "port = 8080\n"
            "mode = fictional-sample\n\n"
            "[cache]\n"
            "backend = memory\n"
            "ttl_seconds = 120\n",
            0, 0, 0o644,
        ),
        "/srv/staging/healthcheck.json": (
            '{\n  "service": "inventory-gateway-staging",\n  "status": "ok",\n  "environment": "fictional-lab"\n}\n',
            0, 0, 0o644,
        ),
        "/opt/ops-tools/README.txt": (
            "ops-tools staging utilities\n"
            "Read-only status helpers for non-production verification.\n",
            0, 0, 0o644,
        ),
        "/var/log/staging-deploy.log": (
            "2026-12-21T11:00:00Z ops-staging-02 deploy-agent[1412]: healthcheck ok\n"
            "2026-12-22T11:00:00Z ops-staging-02 deploy-agent[1412]: healthcheck ok\n",
            0, 4, 0o640,
        ),
        "/var/log/auth.log": (
            f"2026-12-24T08:12:10Z {hostname} sshd[1184]: Accepted publickey for arivera from 192.0.2.14 port 51422 ssh2\n"
            f"2026-12-24T08:19:44Z {hostname} sshd[1184]: pam_unix(sshd:session): session closed for user arivera\n",
            0, 4, 0o640,
        ),
    }
    return files


def build_filesystem_tree(
    base_tree: List[Any],
    *,
    hostname: str = DEFAULT_HOSTNAME,
    fake_addr: str = DEFAULT_FAKE_ADDR,
) -> List[Any]:
    """Return a deep-copied Cowrie fs.pickle tree customized for the lab persona."""
    tree = copy.deepcopy(base_tree)

    for marker in CONTAINER_MARKERS:
        _remove_path(tree, marker)

    # Remove default 'phil' home directory if present so user list is consistent
    _remove_path(tree, ("home", "phil"))

    # Ensure home directories have realistic 0750 permissions and ownership
    _ensure_dir(tree, ("root",), uid=0, gid=0, mode=0o700)
    for username, uid, gid, _, home, _ in LAB_ACCOUNTS:
        parts = [p for p in home.strip("/").split("/") if p]
        _ensure_dir(tree, parts, uid=uid, gid=gid, mode=0o750)

    for vpath, (content, uid, gid, mode) in build_simulated_files(hostname, fake_addr).items():
        _put_file(tree, vpath, content, uid=uid, gid=gid, mode=mode)

    # Ensure ip and df exist as executable nodes under both /bin and /usr/bin
    for exec_bin in ("/bin/ip", "/sbin/ip", "/usr/bin/ip", "/usr/sbin/ip", "/bin/df", "/usr/bin/df"):
        _put_file(tree, exec_bin, b"", uid=0, gid=0, mode=0o755)

    return tree


def build_cmdoutput(hostname: str = DEFAULT_HOSTNAME) -> Dict[str, Any]:
    """Build realistic `ps` process table matching `/etc/passwd` users."""
    return {
        "command": {
            "ps": [
                {"USER": "root", "PID": 1, "CPU": 0.0, "MEM": 0.2, "VSZ": 168940, "RSS": 11420, "TTY": "?", "STAT": "Ss", "START": "Dec20", "TIME": 0.42, "COMMAND": "/sbin/init"},
                {"USER": "root", "PID": 384, "CPU": 0.0, "MEM": 0.3, "VSZ": 72360, "RSS": 14120, "TTY": "?", "STAT": "Ss", "START": "Dec20", "TIME": 0.19, "COMMAND": "/lib/systemd/systemd-journald"},
                {"USER": "root", "PID": 612, "CPU": 0.0, "MEM": 0.2, "VSZ": 15420, "RSS": 9320, "TTY": "?", "STAT": "Ss", "START": "Dec20", "TIME": 0.08, "COMMAND": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"},
                {"USER": "root", "PID": 740, "CPU": 0.0, "MEM": 0.1, "VSZ": 55640, "RSS": 5840, "TTY": "?", "STAT": "Ss", "START": "Dec20", "TIME": 0.05, "COMMAND": "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"},
                {"USER": "www-data", "PID": 742, "CPU": 0.0, "MEM": 0.2, "VSZ": 56212, "RSS": 8140, "TTY": "?", "STAT": "S", "START": "Dec20", "TIME": 0.14, "COMMAND": "nginx: worker process"},
                {"USER": "svc_deploy", "PID": 1412, "CPU": 0.1, "MEM": 0.8, "VSZ": 714280, "RSS": 32840, "TTY": "?", "STAT": "Sl", "START": "Dec21", "TIME": 1.85, "COMMAND": f"/usr/bin/python3 /srv/staging/gateway.py --node {hostname}"},
                {"USER": "root", "PID": 1590, "CPU": 0.0, "MEM": 0.1, "VSZ": 8536, "RSS": 2640, "TTY": "?", "STAT": "Ss", "START": "Dec20", "TIME": 0.03, "COMMAND": "/usr/sbin/cron -f"},
            ]
        }
    }


def build_txtcmds(fake_addr: str = DEFAULT_FAKE_ADDR) -> Dict[str, str]:
    """Return {relative_txtcmd_path: output_text} for realistic command responses."""
    ip_output = (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
        "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "       valid_lft forever preferred_lft forever\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
        "    link/ether 52:54:00:24:10:22 brd ff:ff:ff:ff:ff:ff\n"
        f"    inet {fake_addr}/24 brd 10.24.10.255 scope global eth0\n"
        "       valid_lft forever preferred_lft forever\n"
    )
    df_output = (
        "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
        "udev             1998848       0   1998848   0% /dev\n"
        "tmpfs             405476    1120    404356   1% /run\n"
        "/dev/vda1       39987200 6428160  31510528  17% /\n"
        "tmpfs            2027372       0   2027372   0% /dev/shm\n"
        "tmpfs               5120       0      5120   0% /run/lock\n"
    )
    return {
        "bin/df": df_output,
        "usr/bin/df": df_output,
        "bin/ip": ip_output,
        "sbin/ip": ip_output,
        "usr/bin/ip": ip_output,
        "usr/sbin/ip": ip_output,
    }


def build_cowrie_cfg(
    *,
    hostname: str = DEFAULT_HOSTNAME,
    sensor_name: str = DEFAULT_SENSOR_NAME,
    fake_addr: str = DEFAULT_FAKE_ADDR,
) -> str:
    """Build a strict, isolated Cowrie override config (`etc/cowrie.cfg`)."""
    return (
        "# Honeynet Phase 13A — Isolated Interactive Cowrie Lab Configuration\n"
        "# Emulated shell only; no host execution, forwarding, proxy, or external feeds.\n\n"
        "[honeypot]\n"
        f"sensor_name = {sensor_name}\n"
        f"hostname = {hostname}\n"
        "backend = shell\n"
        "auth_class = UserDB\n"
        "log_path = var/log/cowrie\n"
        "download_path = ${honeypot:state_path}/downloads\n"
        "state_path = var/lib/cowrie\n"
        "etc_path = etc\n"
        "txtcmds_path = etc/txtcmds\n"
        "download_limit_size = 10485760\n"
        "ttylog = true\n"
        "ttylog_path = ${honeypot:state_path}/tty\n"
        "idle_timeout = 180\n"
        "authentication_timeout = 120\n"
        "logtype = rotating\n"
        "timezone = UTC\n"
        "out_addr = 127.0.0.1\n"
        f"fake_addr = {fake_addr}\n\n"
        "[shell]\n"
        "filesystem = etc/fs.pickle\n"
        "processes = etc/cmdoutput.json\n"
        "arch = linux-x64-lsb\n"
        "kernel_version = 6.1.0-21-amd64\n"
        "kernel_build_string = #1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)\n"
        "hardware_platform = x86_64\n"
        "operating_system = GNU/Linux\n"
        "ssh_version = OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.11 19 Sep 2023\n"
        "scp_max_files_per_session = 10\n\n"
        "[ssh]\n"
        "enabled = true\n"
        "version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\n"
        "listen_endpoints = tcp:2222:interface=0.0.0.0\n"
        "sftp_enabled = true\n"
        "forwarding = false\n"
        "forward_redirect = false\n"
        "forward_tunnel = false\n"
        "auth_publickey_allow_any = false\n"
        "auth_keyboard_interactive_enabled = false\n\n"
        "[telnet]\n"
        "enabled = false\n\n"
        "[output_jsonlog]\n"
        "enabled = true\n"
        "logfile = ${honeypot:log_path}/cowrie.json\n"
        "epoch_timestamp = false\n"
    )


def build_userdb(account_passwords: Mapping[str, str]) -> str:
    """Build deterministic `etc/userdb.txt` allowing only explicit disposable lab credentials.

    Ends with `* : x : !*` so invalid passwords reliably emit `cowrie.login.failed`
    instead of granting wildcard access.
    """
    if not account_passwords:
        raise ValueError("At least one disposable lab account password is required")
    lines = [
        "# Disposable laboratory accounts for authorized Honeynet testing only.",
        "# Any unlisted username/password pair is rejected to record failed auth telemetry.",
    ]
    for username, password in account_passwords.items():
        clean_user = username.strip()
        clean_pw = password.strip()
        if (
            not clean_user
            or not clean_pw
            or ":" in clean_user
            or ":" in clean_pw
            or clean_pw.startswith(("!", "/"))
            or clean_user == "*"
            or clean_pw == "*"
        ):
            raise ValueError(f"Invalid disposable lab credential format for '{username}'")
        lines.append(f"{clean_user}:x:{clean_pw}")
    lines.append("*:x:!*")
    return "\n".join(lines) + "\n"


def generate_disposable_passwords(usernames: Iterable[str] = ("labops", "svc_deploy", "mchen", "arivera", "root")) -> Dict[str, str]:
    """Generate fresh, random, disposable laboratory passwords at provisioning time."""
    return {user: f"Lab-{secrets.token_urlsafe(9)}" for user in usernames}


def write_cowrie_etc_bundle(
    etc_dir: Path,
    base_tree: List[Any],
    account_passwords: Mapping[str, str],
    *,
    hostname: str = DEFAULT_HOSTNAME,
    sensor_name: str = DEFAULT_SENSOR_NAME,
    fake_addr: str = DEFAULT_FAKE_ADDR,
) -> Dict[str, Path]:
    """Write `cowrie.cfg`, `userdb.txt`, `fs.pickle`, `cmdoutput.json`, and `txtcmds/` to `etc_dir`."""
    target = Path(etc_dir)
    target.mkdir(parents=True, exist_ok=True)

    tree = build_filesystem_tree(base_tree, hostname=hostname, fake_addr=fake_addr)
    fs_path = target / "fs.pickle"
    with fs_path.open("wb") as handle:
        pickle.dump(tree, handle, protocol=pickle.HIGHEST_PROTOCOL)

    cmdoutput_path = target / "cmdoutput.json"
    cmdoutput_path.write_text(json.dumps(build_cmdoutput(hostname), indent=2) + "\n", encoding="utf-8")

    txtcmds_root = target / "txtcmds"
    for rel_path, output_text in build_txtcmds(fake_addr).items():
        dest = txtcmds_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(output_text, encoding="utf-8")

    cfg_path = target / "cowrie.cfg"
    cfg_path.write_text(
        build_cowrie_cfg(hostname=hostname, sensor_name=sensor_name, fake_addr=fake_addr),
        encoding="utf-8",
    )

    userdb_path = target / "userdb.txt"
    userdb_path.write_text(build_userdb(account_passwords), encoding="ascii")

    return {
        "cowrie.cfg": cfg_path,
        "userdb.txt": userdb_path,
        "fs.pickle": fs_path,
        "cmdoutput.json": cmdoutput_path,
        "txtcmds": txtcmds_root,
    }


def _load_base_tree(source: Path) -> List[Any]:
    if source.suffix == ".tar":
        import tarfile
        with tarfile.open(source, "r") as archive:
            member = archive.extractfile("cowrie/cowrie-git/src/cowrie/data/fs.pickle")
            if member is None:
                raise RuntimeError("Bundled fs.pickle not found in tar archive")
            return pickle.load(member)
    with source.open("rb") as handle:
        return pickle.load(handle)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-fs", type=Path, required=True, help="Path to base Cowrie fs.pickle or exported container tar")
    parser.add_argument("--output-etc", type=Path, required=True, help="Target Cowrie etc directory")
    parser.add_argument("--hostname", default=DEFAULT_HOSTNAME)
    parser.add_argument("--sensor-name", default=DEFAULT_SENSOR_NAME)
    args = parser.parse_args()

    base_tree = _load_base_tree(args.base_fs)
    passwords = generate_disposable_passwords()
    write_cowrie_etc_bundle(
        args.output_etc,
        base_tree,
        passwords,
        hostname=args.hostname,
        sensor_name=args.sensor_name,
    )
    print(f"Provisioned isolated Cowrie lab profile in {args.output_etc} (accounts: {', '.join(passwords)}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
