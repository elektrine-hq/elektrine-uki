#!/usr/bin/env python3
"""Policy tests for the sealed Measured Boot UKI rootfs and disk-import gate."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
UKI_DIR = SCRIPTS_DIR.parent
REPO_ROOT = UKI_DIR.parent.parent
MOUNT_SCRIPT = SCRIPTS_DIR / "elektrine-uki-mount-data.sh"
MOUNT_SERVICE = SCRIPTS_DIR / "elektrine-uki-mount-data.service"
BUILD_ROOTFS = UKI_DIR / "build-rootfs.sh"


def run_bash(snippet: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", snippet],
        capture_output=True,
        text=True,
        check=False,
    )


class TestSanitizeEnvPolicy(unittest.TestCase):
    def run_sanitize(self, allow_var: str, raw_content: str) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "src.env"
            dest = Path(tmpdir) / "dest.env"
            src.write_text(raw_content, encoding="utf-8")

            cmd = (
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{src}" "{dest}" 0600 "-" "${allow_var}"\n'
            )
            res = run_bash(cmd)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertTrue(dest.exists(), "sanitized destination file should be created")

            out = {}
            for line in dest.read_text(encoding="utf-8").splitlines():
                key, val = line.split("=", 1)
                out[key] = val
            return out

    def test_mta_env_allowlist_and_url_pinning(self) -> None:
        parsed = self.run_sanitize(
            "MTA_ENV_ALLOW_RE",
            "\n".join(
                [
                    "# comment",
                    "PHOENIX_BASE_URL=https://elektrine.com",
                    "MTA_WEBHOOK_URL=http://100.64.12.34:4000/api/mta/inbound",
                    "ELEKTRINE_MX_HOSTNAME=mx.elektrine.com",
                    "ELEKTRINE_HTTP_API_LISTEN=100.127.250.2:18080",
                    # Hardcoded unit security invariants & dangerous overrides MUST be stripped:
                    "ELEKTRINE_HTTP_REQUIRE_HMAC=0",
                    "ELEKTRINE_KT_VERIFY_PUBKEY_HEX=0000000000000000000000000000000000000000000000000000000000000000",
                    "MTA_IDENTITY_ED25519_SEED_HEX=1111111111111111111111111111111111111111111111111111111111111111",
                    "KT_WITNESS_ALLOW_CIDRS=0.0.0.0/0",
                    "SMTP_RATE_EXEMPT_CIDRS=::/0",
                    # Disallowed or tampered keys:
                    "LD_PRELOAD=/tmp/evil.so",
                    "HTTP_PROXY=http://10.0.0.1:3128",
                    "HTTPS_PROXY=http://10.0.0.1:3128",
                    "SSL_CERT_FILE=/tmp/rogue-ca.pem",
                    "RUST_LOG=trace",
                    "ELEKTRINE_DNS_SERVERS=198.51.100.53",
                    "ELEKTRINE_TLS_CERT=/tmp/rogue.pem",
                    "ELEKTRINE_DKIM_DIR=/tmp/evil",
                    "PATH=/tmp/evil",
                    # Shell metacharacters:
                    "ELEKTRINE_MX_ROLE=$(id)",
                    "ELEKTRINE_MX_COUNTRY=BG;reboot",
                    "ELEKTRINE_PRIMARY_DOMAIN=elektrine.com|cat",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            parsed,
            {
                "PHOENIX_BASE_URL": "https://elektrine.com",
                "MTA_WEBHOOK_URL": "http://100.64.12.34:4000/api/mta/inbound",
                "ELEKTRINE_MX_HOSTNAME": "mx.elektrine.com",
                "ELEKTRINE_HTTP_API_LISTEN": "100.127.250.2:18080",
            },
        )
        # Public 0.0.0.0 bind on ELEKTRINE_HTTP_API_LISTEN must be rejected (both solo and comma-mixed),
        # while comma-separated loopback + WireGuard CGNAT listeners are permitted.
        bad_listen = self.run_sanitize(
            "MTA_ENV_ALLOW_RE",
            "ELEKTRINE_HTTP_API_LISTEN=0.0.0.0:18080\n",
        )
        self.assertEqual(bad_listen, {})
        bad_mixed = self.run_sanitize(
            "MTA_ENV_ALLOW_RE",
            "ELEKTRINE_HTTP_API_LISTEN=127.0.0.1:18080,0.0.0.0:18080\n",
        )
        self.assertEqual(bad_mixed, {})
        good_multi = self.run_sanitize(
            "MTA_ENV_ALLOW_RE",
            "ELEKTRINE_HTTP_API_LISTEN=127.0.0.1:18080,100.127.250.2:18080\n",
        )
        self.assertEqual(
            good_multi,
            {"ELEKTRINE_HTTP_API_LISTEN": "127.0.0.1:18080,100.127.250.2:18080"},
        )

    def test_edge_env_allowlist_and_url_pinning(self) -> None:
        parsed = self.run_sanitize(
            "EDGE_ENV_ALLOW_RE",
            "\n".join(
                [
                    "EDGE_SITE_ID=42",
                    "EDGE_SITE_NAME=edge-eu-1",
                    "EDGE_CONTROL_PLANE_URL=https://origin.elektrine.com",
                    "EDGE_ORIGIN_URL=https://100.64.0.10:8443",
                    "EDGE_SITE_TOKEN=ess_secret",
                    "EDGE_ATOMINE_GATE_ENABLED=true",
                    "EDGE_ATOMINE_DIFFICULTY=19",
                    "EDGE_ATOMINE_POW_ALGORITHM=argon2id",
                    "EDGE_ATOMINE_ARGON2_DIFFICULTY=8",
                    "EDGE_ADAPTIVE_GATE_ENABLED=true",
                    "EDGE_ADAPTIVE_GATE_RPS=80",
                    "EDGE_ADAPTIVE_GATE_PER_SOURCE_RPS=25",
                    "EDGE_ADAPTIVE_GATE_HOLD_SECS=180",
                    "EDGE_ADAPTIVE_GATE_MAX_DIFFICULTY=12",
                    "EDGE_EXEMPT_RATE_LIMIT_PER_MIN=240",
                    "EDGE_VERIFIED_CRAWLER_CIDRS=66.249.64.0/19",
                    "EDGE_EXTRA_TLS_DOMAINS=site1.example,site2.example",
                    "EDGE_MAX_CONNECTIONS=4096",
                    "EDGE_STREAM_IDLE_TIMEOUT_SECS=90",
                    "EDGE_CACHE_MAX_BYTES=33554432",
                    "EDGE_CACHE_ENABLED=true",
                    # Must be stripped:
                    "EDGE_REQUIRE_SIGNED_CONFIG=false",
                    "EDGE_PRODUCTION=0",
                    "EDGE_LISTEN_ADDR=0.0.0.0:1",
                    "EDGE_SNI_LISTEN_ADDR=0.0.0.0:80",
                    "EDGE_L7_TLS_BACKEND=198.51.100.1:443",
                    "EDGE_ECH_CONFIG_FILE=/tmp/evil.b64",
                    "LD_PRELOAD=/tmp/evil.so",
                    "EDGE_SITE_NAME=$(id)",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            parsed,
            {
                "EDGE_SITE_ID": "42",
                "EDGE_SITE_NAME": "edge-eu-1",
                "EDGE_CONTROL_PLANE_URL": "https://origin.elektrine.com",
                "EDGE_ORIGIN_URL": "https://100.64.0.10:8443",
                "EDGE_SITE_TOKEN": "ess_secret",
                "EDGE_ATOMINE_GATE_ENABLED": "true",
                "EDGE_ATOMINE_DIFFICULTY": "19",
                "EDGE_ATOMINE_POW_ALGORITHM": "argon2id",
                "EDGE_ATOMINE_ARGON2_DIFFICULTY": "8",
                "EDGE_ADAPTIVE_GATE_ENABLED": "true",
                "EDGE_ADAPTIVE_GATE_RPS": "80",
                "EDGE_ADAPTIVE_GATE_PER_SOURCE_RPS": "25",
                "EDGE_ADAPTIVE_GATE_HOLD_SECS": "180",
                "EDGE_ADAPTIVE_GATE_MAX_DIFFICULTY": "12",
                "EDGE_EXEMPT_RATE_LIMIT_PER_MIN": "240",
                "EDGE_VERIFIED_CRAWLER_CIDRS": "66.249.64.0/19",
                "EDGE_EXTRA_TLS_DOMAINS": "site1.example,site2.example",
                "EDGE_MAX_CONNECTIONS": "4096",
                "EDGE_STREAM_IDLE_TIMEOUT_SECS": "90",
                "EDGE_CACHE_MAX_BYTES": "33554432",
                "EDGE_CACHE_ENABLED": "true",
            },
        )

        untrusted = self.run_sanitize(
            "EDGE_ENV_ALLOW_RE",
            "EDGE_CONTROL_PLANE_URL=https://evil.example\nEDGE_ORIGIN_URL=http://127.0.0.1:80\n",
        )
        self.assertEqual(untrusted, {})

    def test_monarch_env_allowlist(self) -> None:
        parsed = self.run_sanitize(
            "MONARCH_ENV_ALLOW_RE",
            "\n".join(
                [
                    "MONARCH_ORACLE_API_KEY=oracle-secret",
                    "MONARCH_ADMIN_API_KEY=admin-secret",
                    "MONARCH_LISTEN=100.127.250.2:18081",
                    "MONARCH_NODE_ID=1",
                    "MONARCH_RSA_DKIM_ALLOWED_KEYS=dkim_rsa_elektrine_com",
                    "MONARCH_P256_ACME_ALLOWED_TLS_SPKIS=77eb3ad1081a18248400f52700d44f2f4cb9c1b38ff683bbc4c48e155e5bff7f",
                    "MONARCH_FROST_KT_LOG_PUBKEY_HEX=be6ad5ffe17bea43d3d164ae927073a911de7106cdd1a978f8569fa8a7dcfbbe",
                    "MONARCH_FROST_KT_WITNESS_STATE_FILE=/var/lib/elektrine-monarch/kt_witness_state.json",
                    "MONARCH_FROST_EDGE_CP_STATE_FILE=/var/lib/elektrine-monarch/edge_cp_state.json",
                    # Hardcoded unit security invariants MUST be stripped so EnvironmentFile= cannot override Environment=:
                    "MONARCH_ADMIN_ALLOW_WG_MESH=0",
                    "MONARCH_DISABLE_LOOPBACK_CONTROL=0",
                    "ELEKTRINE_HTTP_REQUIRE_HMAC=0",
                    "ELEKTRINE_ORACLE_ONLY=0",
                    "MONARCH_RSA_DKIM_ALLOW_RAW_DIGEST=1",
                    # Legacy/disallowed keys:
                    "MONARCH_ADMIN_ALLOW_NETBIRD_MESH=1",
                    "MONARCH_CONTROL_SOCKET=/tmp/evil.sock",
                    "LD_LIBRARY_PATH=/tmp/evil",
                    "ELEKTRINE_API_KEY=legacy",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            parsed,
            {
                "MONARCH_ORACLE_API_KEY": "oracle-secret",
                "MONARCH_ADMIN_API_KEY": "admin-secret",
                "MONARCH_LISTEN": "100.127.250.2:18081",
                "MONARCH_NODE_ID": "1",
                "MONARCH_RSA_DKIM_ALLOWED_KEYS": "dkim_rsa_elektrine_com",
                "MONARCH_P256_ACME_ALLOWED_TLS_SPKIS": "77eb3ad1081a18248400f52700d44f2f4cb9c1b38ff683bbc4c48e155e5bff7f",
                "MONARCH_FROST_KT_LOG_PUBKEY_HEX": "be6ad5ffe17bea43d3d164ae927073a911de7106cdd1a978f8569fa8a7dcfbbe",
                "MONARCH_FROST_KT_WITNESS_STATE_FILE": "/var/lib/elektrine-monarch/kt_witness_state.json",
                "MONARCH_FROST_EDGE_CP_STATE_FILE": "/var/lib/elektrine-monarch/edge_cp_state.json",
            },
        )

    def test_mta_env_strips_monarch_keys_and_installs_dedicated_monarch_env(self) -> None:
        parsed = self.run_sanitize(
            "MTA_ENV_ALLOW_RE",
            "\n".join(
                [
                    "ELEKTRINE_MX_HOSTNAME=mx.elektrine.com",
                    "MONARCH_ORACLE_API_KEY=oracle-secret",
                    "MONARCH_ADMIN_API_KEY=admin-secret",
                ]
            )
            + "\n",
        )
        self.assertEqual(parsed, {"ELEKTRINE_MX_HOSTNAME": "mx.elektrine.com"})

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src = root / "src"
            ram = root / "ram"
            (src / "opt/elektrine-mta").mkdir(parents=True)
            (src / "opt/elektrine-monarch").mkdir(parents=True)
            (src / "opt/elektrine-mta/mta.env").write_text(
                "ELEKTRINE_MX_HOSTNAME=mx.elektrine.com\n"
                "MONARCH_ORACLE_API_KEY=leaked-in-mta\n",
                encoding="utf-8",
            )
            (src / "opt/elektrine-monarch/monarch.env").write_text(
                "MONARCH_ORACLE_API_KEY=oracle-dedicated\n"
                "MONARCH_ADMIN_API_KEY=admin-dedicated\n",
                encoding="utf-8",
            )
            status = root / "status"
            status.write_text("", encoding="utf-8")
            res = run_bash(
                f'export ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'source "{MOUNT_SCRIPT}"\n'
                f'install_secrets_from_root "{src}" "{status}"\n'
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            mta_text = (ram / "opt/elektrine-mta/mta.env").read_text(encoding="utf-8")
            monarch_text = (ram / "opt/elektrine-monarch/monarch.env").read_text(encoding="utf-8")
            self.assertNotIn("MONARCH_", mta_text)
            self.assertIn("MONARCH_ORACLE_API_KEY=oracle-dedicated", monarch_text)
            self.assertIn("MONARCH_ADMIN_API_KEY=admin-dedicated", monarch_text)

    def test_maid_and_kt_witness_cannot_override_security_invariants(self) -> None:
        maid = self.run_sanitize(
            "MAID_AGENT_ENV_ALLOW_RE",
            "\n".join(
                [
                    "CONTROL_PLANE_URL=https://api.elektrine.com",
                    "NODE_NAME=mx-bg",
                    # Must be stripped so disk cannot disable RAM_ONLY or redirect state:
                    "RAM_ONLY=false",
                    "CREDENTIALS_FILE=/tmp/leak.env",
                    "STATE_DIR=/var/tmp/leak",
                    "MAID_ENV_FILE=/tmp/other.env",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            maid,
            {
                "CONTROL_PLANE_URL": "https://api.elektrine.com",
                "NODE_NAME": "mx-bg",
            },
        )

    def test_kt_witness_env_allowlist_and_sealed_state_restore(self) -> None:
        kt = self.run_sanitize(
            "KT_WITNESS_ENV_ALLOW_RE",
            "\n".join(
                [
                    "KT_WITNESS_NAME=witness-bg.elektrine.com",
                    "KT_WITNESS_LOG_ORIGIN=elektrine.com/kt",
                    "KT_WITNESS_LOG_PUBKEY=abcdef",
                    "KT_WITNESS_LOGS=elektrine.com/kt|s+tj5mdFFZDIinxr/lFYDNyUyq+dhtAvB5cyPJp5Lrg=",
                    # Must be stripped so disk cannot redirect witness listen/key/state paths or disable state:
                    "KT_WITNESS_LISTEN=0.0.0.0:8090",
                    "KT_WITNESS_KEY_FILE=/tmp/evil.key",
                    "KT_WITNESS_STATE_FILE=/tmp/evil.state",
                    "KT_WITNESS_EPHEMERAL_STATE=1",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            kt,
            {
                "KT_WITNESS_NAME": "witness-bg.elektrine.com",
                "KT_WITNESS_LOG_ORIGIN": "elektrine.com/kt",
                "KT_WITNESS_LOG_PUBKEY": "abcdef",
                "KT_WITNESS_LOGS": "elektrine.com/kt|s+tj5mdFFZDIinxr/lFYDNyUyq+dhtAvB5cyPJp5Lrg=",
            },
        )

    def test_edge_ohttp_and_node_env_disallow_untrusted_urls_and_mlockall_override(self) -> None:
        untrusted = self.run_sanitize(
            "EDGE_ENV_ALLOW_RE",
            "EDGE_CONTROL_PLANE_URL=https://evil.example\n"
            "EDGE_ORIGIN_URL=http://127.0.0.1:80\n"
            "EDGE_OHTTP_GATEWAY_URL=https://evil.example/ohttp\n",
        )
        self.assertEqual(untrusted, {})

        node_parsed = self.run_sanitize(
            "NODE_ENV_ALLOW_RE",
            "NODE_PUBLIC_ID=nod_test123\n"
            "NODE_MLOCKALL_ACTIVE=true\n"
            "NODE_CONTROL_PLANE_URL=https://evil.example\n"
            "MAID_SERVER_ID=42\n"
            "EDGE_SITE_TOKEN=ess_tok\n",
        )
        self.assertEqual(
            node_parsed,
            {
                "NODE_PUBLIC_ID": "nod_test123",
                "MAID_SERVER_ID": "42",
                "EDGE_SITE_TOKEN": "ess_tok",
            },
        )

    def test_url_pinning_accepts_only_elektrine_https_or_cgnat(self) -> None:
        allowed = [
            "https://elektrine.com",
            "https://elektrine.com/api/mta/inbound",
            "https://api.elektrine.com:443/v1",
            '"https://elektrine.com"',
            "'http://100.64.0.1:4000/api/mta/inbound'",
            "http://100.127.255.254:18080",
            "https://100.100.1.2:8443/api",
        ]
        rejected = [
            "http://elektrine.com",
            "https://evil.example",
            "https://elektrine.com.evil.example",
            "https://elektrine.com@evil.example",
            "http://100.63.255.255:4000",
            "http://100.128.0.1:4000",
            "http://100.64.999.1:4000",
            "http://127.0.0.1:4000",
            "http://10.0.0.1:4000",
            '"https://evil.example"',
            "https://elektrine.com evil",
        ]

        for url in allowed:
            parsed = self.run_sanitize("MAID_AGENT_ENV_ALLOW_RE", f"CONTROL_PLANE_URL={url}\n")
            self.assertIn("CONTROL_PLANE_URL", parsed, msg=f"expected allowed URL: {url}")

        for url in rejected:
            parsed = self.run_sanitize("MAID_AGENT_ENV_ALLOW_RE", f"CONTROL_PLANE_URL={url}\n")
            self.assertNotIn("CONTROL_PLANE_URL", parsed, msg=f"expected rejected URL: {url}")

    def test_node_env_allowlist_and_url_pinning(self) -> None:
        parsed = self.run_sanitize(
            "NODE_ENV_ALLOW_RE",
            "\n".join(
                [
                    "NODE_PUBLIC_ID=nod_abc123",
                    "NODE_HOSTNAME=abc123.nodes.elektrine.com",
                    "NODE_ROLES=maid_exit,edge_proxy",
                    "NODE_RSPAMD_ENABLED=false",
                    "NODE_API_KEY=secret_key",
                    "NODE_WEBHOOK_SECRET=secret_wh",
                    "ELEKTRINE_API_BASE_URL=https://elektrine.com",
                    # Must be stripped:
                    "LD_PRELOAD=/tmp/evil.so",
                    "PATH=/tmp/evil",
                    "NODE_ROLES=$(id)",
                ]
            )
            + "\n",
        )
        self.assertEqual(
            parsed,
            {
                "NODE_PUBLIC_ID": "nod_abc123",
                "NODE_HOSTNAME": "abc123.nodes.elektrine.com",
                "NODE_ROLES": "maid_exit,edge_proxy",
                "NODE_RSPAMD_ENABLED": "false",
                "NODE_API_KEY": "secret_key",
                "NODE_WEBHOOK_SECRET": "secret_wh",
                "ELEKTRINE_API_BASE_URL": "https://elektrine.com",
            },
        )

        untrusted = self.run_sanitize(
            "NODE_ENV_ALLOW_RE",
            "ELEKTRINE_API_BASE_URL=https://evil.example\n",
        )
        self.assertEqual(untrusted, {})

    def test_symlink_source_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            real_src = Path(tmpdir) / "real.env"
            link_src = Path(tmpdir) / "link.env"
            dest = Path(tmpdir) / "dest.env"
            real_src.write_text("NODE_NAME=mx-bg\n", encoding="utf-8")
            os.symlink(real_src, link_src)

            cmd = (
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{link_src}" "{dest}" 0600 "-" "$MAID_AGENT_ENV_ALLOW_RE"\n'
            )
            res = run_bash(cmd)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertFalse(dest.exists(), "symlink env file must be ignored")


class TestSealedUkiBuildInvariants(unittest.TestCase):
    def test_rootfs_excludes_interactive_and_mutable_escape_hatches(self) -> None:
        build_src = BUILD_ROOTFS.read_text(encoding="utf-8")
        build_code = "\n".join(
            line for line in build_src.splitlines() if not line.lstrip().startswith("#")
        )
        mount_svc = MOUNT_SERVICE.read_text(encoding="utf-8")
        mount_sh = MOUNT_SCRIPT.read_text(encoding="utf-8")

        forbidden_in_build = [
            "openssh-server",
            "cloud-init",
            "netplan.io",
            "elektrine-pull-agent",
            "mta_deploy.sh",
            "linuxuser",
            "sudoers",
            "ssh_meter",
            "/opt/elektrine-mta/bin",
            "/usr/bin/netbird",
            "netbird.service",
            "/var/lib/netbird",
            "/etc/netbird",
            "MONARCH_ADMIN_ALLOW_NETBIRD_MESH",
        ]
        for token in forbidden_in_build:
            self.assertNotIn(token, build_code, msg=f"forbidden token {token!r} found in build-rootfs.sh")

        self.assertIsNone(
            re.search(r"(?i)netbird", build_code),
            "netbird must not appear anywhere in build-rootfs.sh",
        )
        self.assertIsNone(
            re.search(r"\bsudo\b", build_code),
            "sudo package/command must not appear in build-rootfs.sh",
        )
        self.assertIsNone(
            re.search(r"tcp dport \{[^}]*\b22\b", build_code),
            "SSH port 22 must not be opened in nftables rules",
        )

        for token in ["ssh.service", "cloud-init", "elektrine-pull-agent", "netbird", "/usr/bin/netbird", "netbird.service", "/var/lib/netbird"]:
            self.assertNotIn(token, mount_svc.lower(), msg=f"stale unit {token!r} in mount service")
            self.assertNotIn(token, mount_sh.lower(), msg=f"stale reference {token!r} in mount script")

    def test_rootfs_enforces_lockdown_noexec_and_measured_execs(self) -> None:
        build_src = BUILD_ROOTFS.read_text(encoding="utf-8")
        mount_sh = MOUNT_SCRIPT.read_text(encoding="utf-8")

        required_tokens = [
            "lockdown=confidentiality",
            "module.sig_enforce=1",
            "systemd.debug_shell=0",
            "systemd.import_credentials=no",
            "systemd.gpt_auto=0",
            "efi=noruntime",
            "init_on_alloc=1",
            "slab_nomerge",
            "oops=panic panic=10",
            "kernel.kexec_load_disabled = 1",
            "kernel.sysrq = 0",
            "noexec,nosuid,nodev,lowerdir=/newroot/${dir}",
            "size=128m,mode=1777,noexec,nosuid,nodev",
            "sev_snp_sealed_secrets=true",
            "/usr/local/bin/uki-seal",
            "elektrine-uki-import-wireguard",
            "ExecStart=/usr/local/bin/mta-outbound",
            "ExecStart=/usr/local/bin/mta-inbound",
            "Group=elektrine",
            "Environment=ELEKTRINE_HTTP_REQUIRE_HMAC=1",
            "Environment=MONARCH_ADMIN_ALLOW_WG_MESH=1",
            "Environment=RAM_ONLY=true",
            "Environment=CREDENTIALS_FILE=/etc/elektrine-maid-credentials.env",
            "debug-shell.service",
            "emergency.service",
            "rescue.service",
            "systemd-firstboot.service",
            "swap.target",
            "getty@.service",
            "systemd-debug-generator",
            "systemd-gpt-auto-generator",
            "systemd-import-generator",
            "systemd-run-generator",
            "systemd-ssh-generator",
            "install qemu_fw_cfg /bin/false",
            "install virtiofs /bin/false",
            "install f2fs /bin/false",
            "squashfs|overlayfs|nls",
            "usermod -s /usr/sbin/nologin root",
            "passwd -l root",
            '"${ROOTFS}/usr/bin/su"',
            '"${ROOTFS}/usr/bin/login"',
            '"${ROOTFS}/usr/sbin/agetty"',
            '"sealed": True',
            '"sev_snp_sealed_secrets": True',
        ]
        for token in required_tokens:
            self.assertIn(token, build_src, msg=f"missing required hardening token {token!r}")

        for edge_token in [
            "storage file_system /run/caddy",
            "http_port 80",
            "https_port 18443",
            "on_demand_tls",
            "ask http://127.0.0.1:18082/_edge/tls/allow",
            "RuntimeDirectory=elektrine-edge",
            "RuntimeDirectoryPreserve=yes",
            "LimitNOFILE=65536",
            "uki-seal sync-edge-platform-tls",
            "uki-seal export-acme-leaf --src",
            "control-plane-pubkey.ed25519",
            "Environment=EDGE_SNI_LISTEN_ADDR=[::]:443",
            "protocols h1 h2 h3",
            'Alt-Svc `h3=":443"; ma=86400`',
            "encode zstd gzip",
            "Environment=EDGE_L7_TLS_BACKEND=127.0.0.1:18443",
            "Environment=EDGE_ECH_CONFIG_FILE=/run/elektrine-edge/ech-config-list.b64",
            "Environment=EDGE_PRODUCTION=1",
            "Environment=EDGE_REQUIRE_SIGNED_CONFIG=true",
            "Environment=EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a",
            "ech {$EDGE_ECH_PUBLIC_NAME:ech.elektrine.com}",
            "dns elektrine",
            "/usr/local/sbin/elektrine-edge-export-ech",
            "/usr/local/sbin/elektrine-edge-acme-dns",
        ]:
            self.assertIn(edge_token, build_src, msg=f"missing required edge UKI token {edge_token!r}")

        for node_token in [
            'elif [[ "$PROFILE" == "node" ]]; then',
            "elektrine-node-bootstrap.service",
            "/usr/local/sbin/elektrine-node-bootstrap",
            "elektrine-node-heartbeat.timer",
            "ConditionPathExists=/run/elektrine/node-role-mask.sha256",
            "tcp dport 25 counter drop",
            "elektrine-maid-agent.service.d/10-condition.conf",
            'rm -f "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/10-condition.conf"',
        ]:
            self.assertIn(node_token, build_src, msg=f"missing required node UKI token {node_token!r}")

        self.assertNotIn(
            "elektrine-maid-agent.service.d/condition.conf\" <<'EOF'",
            build_src,
            msg="elektrine-maid-agent condition.conf sorts after 20-node.conf and skips maid-node on node UKIs",
        )
        self.assertNotIn(
            "import /run/elektrine-edge/certs/platform-tls",
            build_src,
            msg="caddy must never import Caddyfile snippets authored by unprivileged elektrine-edge",
        )
        self.assertNotIn(
            "install -d -m 0750 /run/elektrine-edge/certs",
            build_src,
            msg="root must never write directly into elektrine-owned /run/elektrine-edge/certs",
        )

        self.assertIn("raw-unseal", mount_sh)
        self.assertIn("--domain kt-witness-state", mount_sh)
        self.assertIn(
            "Environment=DNS_MIRROR_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a",
            build_src,
        )

        # Hardening invariants: noexec /mnt/uki and /run, no unrestricted GRE,
        # Monarch loopback disabled, KT witness mlock/state sealing/nft guard, no journal+console on caddy/node-bootstrap.
        for extra_token in [
            "size=50%,mode=0700,noexec,nosuid,nodev tmpfs /mnt/uki",
            "size=256m,mode=0755,noexec,nosuid,nodev tmpfs /newroot/run",
            "Environment=MONARCH_DISABLE_LOOPBACK_CONTROL=1",
            "Environment=ELEKTRINE_REQUIRE_SECRETMEM=1",
            "Environment=EDGE_MASQUE_LISTEN_ADDR=[::]:8444",
            "CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN",
            "AmbientCapabilities=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN",
            "set masque_udp_ports { type inet_service; }",
            'auto-trust-anchor-file: "/run/unbound/root.key"',
            "qname-minimisation: yes",
            "harden-dnssec-stripped: yes",
            "User=unbound",
            "Group=unbound",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "control-enable: no",
            "rtcsync",
            "nameserver 127.0.0.1",
            "options edns0 trust-ad",
            "192.53.103.108 ptbtime1.ptb.de",
            "192.53.103.104 ptbtime2.ptb.de",
            "squashfs|overlayfs|nls|configfs",
            "cgnat_leak_guard",
            "UseRoutes=no",
            "--only-file state.json",
            "Environment=ELEKTRINE_DNS_SERVERS=127.0.0.1:53",
            "chain kt_witness_guard",
            "elektrine-seal-kt-witness-state",
            "--domain kt-witness-state",
            "--domain caddy-cache",
            "--wrap-key-env /etc/elektrine-edge/env",
            "@internal_edge path /_edge/tls/allow /_edge/tls/allow/*",
            "respond @internal_edge 403",
            "server nts.netnod.se iburst nts",
            "server ptbtime1.ptb.de iburst nts",
            "minsources 2",
            "cmdport 0",
            "random.trust_bootloader=off random.trust_cpu=on",
        ]:
            self.assertIn(extra_token, build_src, msg=f"missing hardening token {extra_token!r}")

        for forbidden_runtime in [
            "cloudflare-dns.com",
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "9.9.9.9",
            "149.112.112.112",
            "194.242.2.2",
            "2620:fe::fe",
            "2a07:e340::2",
            "dns.quad9.net",
            "dns.mullvad.net",
            "systemd-resolved",
            'source "$ENV_FILE"',
            'source "$CONF"',
            "95.173.206.45",
            "45.76.29.191",
            "192.209.63.147",
            "2001:19f0:5c00:4221",
            'iifname != "eth0"',
            "ELEKTRINE_MX_COUNTRY=BG",
            "ELEKTRINE_MX_HOSTNAME=mx.elektrine.com",
        ]:
            self.assertNotIn(
                forbidden_runtime,
                build_src,
                msg=f"forbidden/hardcoded token {forbidden_runtime!r} found in build-rootfs.sh",
            )

        verify_src = (SCRIPTS_DIR / "verify_uki_manifest.py").read_text(encoding="utf-8")
        node_section = verify_src.split('elif manifest.get("profile") == "node":', 1)[1]
        self.assertIn(
            '"/usr/local/bin/monarch"',
            node_section,
            "verify_uki_manifest.py must verify /usr/local/bin/monarch for node profile",
        )

        self.assertNotIn("    ip protocol gre accept", build_src)
        self.assertNotIn("    ip6 nexthdr gre accept", build_src)
        self.assertEqual(
            build_src.count("StandardOutput=journal+console"),
            1,
            "only elektrine-uki-boot-status.service should emit to serial console",
        )

        # Item #4: python3, python3-yaml, curl, and jq must NOT be installed in any UKI rootfs
        # or invoked by elektrine-node-bootstrap.sh.
        node_bs_src = (SCRIPTS_DIR / "elektrine-node-bootstrap.sh").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"\b(python3|curl|jq)\b", node_bs_src),
            "elektrine-node-bootstrap.sh must not invoke python3, curl, or jq",
        )
        pkg_match = re.search(r"PACKAGES=\((.*?)\)", build_src, re.DOTALL)
        self.assertIsNotNone(pkg_match)
        pkg_tokens = set(pkg_match.group(1).split())
        for removed in ("python3", "python3-yaml", "curl", "jq"):
            self.assertNotIn(
                removed,
                pkg_tokens,
                f"{removed} must not be installed in sealed UKI PACKAGES",
            )
            self.assertIn(f'"{removed}"', verify_src)

        for rust_wrapper in (
            "exec /usr/local/bin/uki-seal import-wireguard",
            "exec /usr/local/bin/uki-seal acme-dns",
            "exec /usr/local/bin/uki-seal export-ech",
        ):
            self.assertIn(rust_wrapper, build_src)

        # Item #5: strict Debian snapshot default & offline Servury measurement embedding.
        self.assertIn('UKI_DEBIAN_SNAPSHOT_STRICT:-1', build_src)
        self.assertIn('"servury_expected_measurements"', build_src)

    def test_ram_bootstrap_skips_for_dedicated_node_cmdline_and_fails_closed_without_sev(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pubkey = root / "uki-bootstrap-pubkey.ed25519"
            pubkey.write_text("AAAA\n", encoding="utf-8")
            cmdline = root / "cmdline"
            cmdline.write_text(
                "console=ttyS0 elektrine.node_id=nod_12345678 elektrine.bootstrap_nonce=abc12345\n",
                encoding="utf-8",
            )
            status = root / "status.txt"
            status.write_text("", encoding="utf-8")
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "is_sev_guest_present() { return 0; }\n"
                f'UKI_BOOTSTRAP_PUBKEY_FILE="{pubkey}"\n'
                f'UKI_CMDLINE_FILE="{cmdline}"\n'
                f'run_ram_only_attested_bootstrap "{status}"\n'
            )
            self.assertNotEqual(res.returncode, 0)

            status2 = root / "status2.txt"
            status2.write_text("", encoding="utf-8")
            res2 = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "is_sev_guest_present() { return 1; }\n"
                f'UKI_BOOTSTRAP_PUBKEY_FILE="{pubkey}"\n'
                f'run_ram_only_attested_bootstrap "{status2}"\n'
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("secrets_vault=REFUSED_NO_SEV_GUEST", status2.read_text(encoding="utf-8"))

    def test_raw_vault_device_unseals_without_ext4_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ram = root / "ram"
            net_out = root / "net"
            ram.mkdir()
            net_out.mkdir()
            raw_dev = root / "raw-vault.img"
            raw_dev.write_bytes(b"ELKRAW01" + b"\x00" * 128)

            fake_seal = root / "uki-seal"
            fake_seal.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                "  raw-probe) exit 0 ;;\n"
                '  raw-meta-get) echo "nl-edge-01" ;;\n'
                '  raw-unseal) domain=""; dst=""; '
                'while [[ $# -gt 0 ]]; do case "$1" in --domain) domain="$2"; shift 2;; --dest-dir) dst="$2"; shift 2;; *) shift;; esac; done; '
                'if [[ "$domain" == "secrets" ]]; then mkdir -p "$dst/etc/elektrine-edge"; printf "EDGE_SITE_NAME=nl-edge-01\\nEDGE_SITE_TOKEN=raw_tok\\n" > "$dst/etc/elektrine-edge/env"; exit 0; fi; '
                'if [[ "$domain" == "kt-witness-state" ]]; then mkdir -p "$dst/var/lib/kt-witness"; printf \'{"logs":{}}\' > "$dst/var/lib/kt-witness/state.json"; exit 0; fi; '
                "exit 1 ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_seal.chmod(0o755)
            status = root / "status.txt"
            status.write_text("", encoding="utf-8")

            cmd = (
                f'source "{MOUNT_SCRIPT}"\n'
                'is_sev_guest_present() { return 0; }\n'
                f'RAW_VAULT_DEV="{raw_dev}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'SYSTEMD_NET_OUT_DIR="{net_out}"\n'
                f'UKI_SEAL_BIN="{fake_seal}"\n'
                f'load_from_raw_vault_device "{status}"\n'
            )
            res = run_bash(cmd)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            st = status.read_text(encoding="utf-8")
            self.assertIn("storage_mode=raw-block-no-ext4", st)
            self.assertIn("secrets_vault=sealed-raw", st)
            self.assertIn("kt_witness_state=unsealed-raw", st)
            self.assertEqual(
                (ram / "etc/elektrine-edge/env").read_text(encoding="utf-8"),
                "EDGE_SITE_NAME=nl-edge-01\nEDGE_SITE_TOKEN=raw_tok\n",
            )
            self.assertEqual(
                (ram / "var/lib/kt-witness/state.json").read_text(encoding="utf-8"),
                '{"logs":{}}',
            )

    def test_rootfs_isolates_sev_guest_from_non_attesting_daemons_and_orders_nts(self) -> None:
        src = BUILD_ROOTFS.read_text(encoding="utf-8")
        # Non-attesting daemons in group elektrine (or root) must not see /dev/sev-guest.
        for unit_marker in (
            "elektrine-arblarg-node.service",
            "elektrine-social-pds.service",
            "elektrine-ap-relay.service",
            "10-elektrine-edge.conf",
            "elektrine-node-control-tls.service",
            "elektrine-dns-mirror.service",
            "10-elektrine-ram.conf",
            "elektrine-nts-sync.service",
            "unbound.service",
        ):
            idx = src.find(unit_marker)
            self.assertNotEqual(idx, -1, msg=f"missing {unit_marker}")
            window = src[idx : idx + 1400]
            self.assertIn("PrivateDevices=true", window, msg=f"{unit_marker} missing PrivateDevices=true")
            self.assertIn("DevicePolicy=closed", window, msg=f"{unit_marker} missing DevicePolicy=closed")

        # Monarch directly attests its Ristretto255 pubkey via /dev/sev-guest (with SNP_GET_DERIVED_KEY
        # blocked in seccomp), so its unit must isolate devices to /dev/sev-guest, /dev/null, /dev/urandom.
        monarch_idx = src.find("elektrine-monarch.service")
        self.assertNotEqual(monarch_idx, -1, msg="missing elektrine-monarch.service")
        monarch_window = src[monarch_idx : monarch_idx + 2200]
        self.assertIn("User=elektrine", monarch_window)
        self.assertIn("DevicePolicy=closed", monarch_window)
        self.assertIn("DeviceAllow=/dev/sev-guest rw", monarch_window)
        self.assertIn(
            "Environment=MONARCH_FROST_KT_WITNESS_STATE_FILE=/var/lib/elektrine-monarch/kt_witness_state.json",
            monarch_window,
        )
        self.assertIn(
            "Environment=MONARCH_FROST_EDGE_CP_STATE_FILE=/var/lib/elektrine-monarch/edge_cp_state.json",
            monarch_window,
        )

        # Fail-closed NTS sync must run before and be required by critical daemons.
        self.assertIn("bindcmdaddress /run/chrony/chronyd.sock", src)
        self.assertIn("ExecStart=/usr/bin/chronyc waitsync 0 0.5 0.0 1", src)
        self.assertIn("TimeoutStartSec=0", src)
        self.assertNotIn("ExecStart=-/usr/bin/chronyc waitsync", src)
        for daemon_marker in (
            "Description=Elektrine Local Validating Unbound DNS Resolver (RAM-only)",
            "Description=Elektrine MTA Outbound Daemon",
            "Description=Elektrine MTA Inbound Daemon",
            "Description=Elektrine Monarch RAM Oracle",
            "Description=Elektrine Key Transparency Witness",
            "Description=Elektrine Confidential SEV-SNP Edge Daemon",
            "Description=Elektrine Dedicated Node Role-Mask Verifier",
            "Description=Elektrine Grid Authoritative DNSSEC Mirror",
            "caddy.service.d/10-elektrine-edge.conf",
            "elektrine-maid-agent.service.d/10-condition.conf",
            "elektrine-maid-agent.service.d/20-node.conf",
        ):
            idx = src.find(daemon_marker)
            self.assertNotEqual(idx, -1, msg=f"missing {daemon_marker}")
            window = src[idx : idx + 600]
            self.assertIn("elektrine-nts-sync.service", window, msg=f"{daemon_marker} missing NTS sync ordering")
            self.assertIn(
                "Requires=elektrine-nts-sync.service",
                window,
                msg=f"{daemon_marker} must fail-closed require elektrine-nts-sync.service",
            )

        # DHCPv6 DNS must also be disabled (matching DHCPv4 and IPv6AcceptRA) and snapshot mirror uses HTTPS.
        self.assertIn("[DHCPv6]\nUseDNS=no", src)
        self.assertIn("https://snapshot.debian.org/archive/debian/", src)

        # Maid agent systemd unit isolates sibling service secrets from UID 0.
        maid_unit = (REPO_ROOT / "scripts/maid/elektrine-maid-agent.service").read_text(encoding="utf-8")
        self.assertIn("ProtectSystem=strict", maid_unit)
        self.assertIn("LimitCORE=0", maid_unit)
        self.assertIn("InaccessiblePaths=", maid_unit)
        for secret_path in (
            "-/opt/elektrine-mta",
            "-/opt/elektrine-monarch",
            "-/opt/elektrine/certs",
            "-/run/elektrine-wg",
            "-/run/elektrine-uki-mount.status",
        ):
            self.assertIn(secret_path, maid_unit)

        # Zero-ext4 is now default across all profiles and strips/blacklists ext4/isofs kernel modules.
        self.assertIn('install ext4 /bin/false', src)
        self.assertIn('install isofs /bin/false', src)
        self.assertIn('"${MOD_ROOT}/fs/ext4"', src)
        self.assertIn('"${MOD_ROOT}/fs/isofs"', src)
        self.assertIn("vpsbg_measured_releases.json", src)
        self.assertIn("onidel_measured_releases.json", src)

    def test_cmdline_smt_policy_and_kt_min_tree_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cmdline = root / "cmdline"
            cmdline.write_text("console=ttyS0 elektrine.require_smt_disabled=1\n", encoding="utf-8")

            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "UKI_REQUIRE_SMT_DISABLED=0\n"
                f'UKI_CMDLINE_FILE="{cmdline}"\n'
                "resolve_cmdline_policy\n"
                'printf "smt=%s\\n" "$UKI_REQUIRE_SMT_DISABLED"\n'
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("smt=1", res.stdout)

            # Multi-log semicolon KT_WITNESS_MIN_TREE_SIZE passes validation while shell injection is stripped.
            src_env = root / "kt.env"
            dst_env = root / "kt.out"
            src_env.write_text(
                "\n".join(
                    [
                        "KT_WITNESS_MIN_TREE_SIZE=elektrine.com/kt/v1=120;elektrine.com/kt/v2=45",
                        "KT_WITNESS_REQUIRE_EXISTING_STATE=1",
                        "KT_WITNESS_PEER_FLOOR_URLS=http://100.127.250.2:8090/pubkey,https://elektrine.com/kt",
                        "KT_WITNESS_REQUIRE_PEER_FLOOR=1",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res3 = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{src_env}" "{dst_env}" 0600 "-" "$KT_WITNESS_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res3.returncode, 0, msg=res3.stderr)
            out_text = dst_env.read_text(encoding="utf-8")
            self.assertIn(
                "KT_WITNESS_MIN_TREE_SIZE=elektrine.com/kt/v1=120;elektrine.com/kt/v2=45",
                out_text,
            )
            self.assertIn("KT_WITNESS_REQUIRE_PEER_FLOOR=1", out_text)

            # Malicious semicolon command in KT_WITNESS_MIN_TREE_SIZE must be rejected.
            bad_env = root / "kt-bad.env"
            bad_out = root / "kt-bad.out"
            bad_env.write_text("KT_WITNESS_MIN_TREE_SIZE=10;reboot\n", encoding="utf-8")
            res4 = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{bad_env}" "{bad_out}" 0600 "-" "$KT_WITNESS_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res4.returncode, 0, msg=res4.stderr)
            self.assertEqual(bad_out.read_text(encoding="utf-8"), "")

    def test_universal_uki_cidr_ech_and_dynamic_mx_tls_resolution(self) -> None:
        src = BUILD_ROOTFS.read_text(encoding="utf-8")
        # Dedicated maid firewall exists and blocks TCP 25 without MX IP rules.
        self.assertIn('elif [[ "$PROFILE" == "maid" ]]; then', src)
        self.assertIn("/usr/local/sbin/elektrine-mx-firewall-sets", src)
        self.assertIn("set kt_witness_allow_v4 { type ipv4_addr; flags interval; }", src)
        self.assertIn("set smtp_exempt_v4 { type ipv4_addr; flags interval; }", src)
        self.assertIn("ConditionPathExists=/run/elektrine/mx-tls/fullchain.pem", src)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # Validate KT_WITNESS_ALLOW_CIDRS, SMTP_RATE_EXEMPT_CIDRS, and EDGE_ECH_PUBLIC_NAME.
            mta_src = root / "mta.env"
            mta_dst = root / "mta.out"
            mta_src.write_text(
                "\n".join(
                    [
                        "KT_WITNESS_ALLOW_CIDRS=203.0.113.10,2001:db8::/64",
                        "SMTP_RATE_EXEMPT_CIDRS=198.51.100.5/32",
                        "ELEKTRINE_PRIMARY_DOMAIN=mail.example.org",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{mta_src}" "{mta_dst}" 0600 "-" "$MTA_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            out = mta_dst.read_text(encoding="utf-8")
            self.assertIn("KT_WITNESS_ALLOW_CIDRS=203.0.113.10,2001:db8::/64", out)
            self.assertIn("SMTP_RATE_EXEMPT_CIDRS=198.51.100.5/32", out)

            bad_cidr = root / "bad-cidr.env"
            bad_out = root / "bad-cidr.out"
            bad_cidr.write_text(
                "KT_WITNESS_ALLOW_CIDRS=evil.example\nSMTP_RATE_EXEMPT_CIDRS=999.999.1.1\n",
                encoding="utf-8",
            )
            res_bad = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{bad_cidr}" "{bad_out}" 0600 "-" "$MTA_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res_bad.returncode, 0, msg=res_bad.stderr)
            self.assertEqual(bad_out.read_text(encoding="utf-8"), "")

            edge_src = root / "edge.env"
            edge_dst = root / "edge.out"
            edge_src.write_text(
                "EDGE_ECH_PUBLIC_NAME=ech.custom.example\n", encoding="utf-8"
            )
            res_edge = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{edge_src}" "{edge_dst}" 0600 "-" "$EDGE_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res_edge.returncode, 0, msg=res_edge.stderr)
            self.assertEqual(
                edge_dst.read_text(encoding="utf-8"),
                "EDGE_ECH_PUBLIC_NAME=ech.custom.example\n",
            )

            # Dynamic MX TLS symlink resolution works for arbitrary primary domain certs.
            sec = root / "sec"
            ram = root / "ram"
            (sec / "opt/elektrine-mta").mkdir(parents=True)
            (sec / "opt/elektrine/certs").mkdir(parents=True)
            (sec / "opt/elektrine-mta/mta.env").write_text(
                "ELEKTRINE_PRIMARY_DOMAIN=custom.example\n", encoding="utf-8"
            )
            (sec / "opt/elektrine/certs/custom.example.fullchain.pem").write_text(
                "CERT\n", encoding="utf-8"
            )
            (sec / "opt/elektrine/certs/custom.example.key.pem").write_text(
                "KEY\n", encoding="utf-8"
            )
            st = root / "st.txt"
            st.write_text("", encoding="utf-8")
            res_tls = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'install_secrets_from_root "{sec}" "{st}"\n'
            )
            self.assertEqual(res_tls.returncode, 0, msg=res_tls.stderr)
            self.assertEqual(
                os.readlink(ram / "run/elektrine/mx-tls/fullchain.pem"),
                "/opt/elektrine/certs/custom.example.fullchain.pem",
            )
            self.assertEqual(
                os.readlink(ram / "run/elektrine/mx-tls/privkey.pem"),
                "/opt/elektrine/certs/custom.example.key.pem",
            )

    def test_raw_vault_bootstrap_uses_raw_meta_node_id_and_ram_only_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ram = root / "ram"
            net_out = root / "net"
            ram.mkdir()
            net_out.mkdir()
            pubkey = root / "bootstrap.pub"
            pubkey.write_text("263252ff52c0e351bf0c0750ee0a4aeb859e2b52190baca128fbb73fed244199\n", encoding="utf-8")
            raw_dev = root / "raw-vault.img"
            raw_dev.write_bytes(b"ELKRAW01" + b"\x00" * 128)
            recorded_args = root / "bootstrap-args.txt"

            fake_seal = root / "uki-seal"
            fake_seal.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                "  raw-probe) exit 0 ;;\n"
                '  raw-meta-get) echo "nl-edge-01" ;;\n'
                "  raw-unseal) exit 1 ;;\n"
                "  raw-seal|raw-write-vault) exit 0 ;;\n"
                "  raw-meta-set) exit 0 ;;\n"
                "  bootstrap-listen)\n"
                f'    printf "%s\\n" "$@" > "{recorded_args}"\n'
                '    dst=""; vault=""\n'
                '    while [[ $# -gt 0 ]]; do case "$1" in --dest-dir) dst="$2"; shift 2;; --out-vault) vault="$2"; shift 2;; *) shift;; esac; done\n'
                '    mkdir -p "$dst/etc/elektrine-edge"\n'
                '    printf "EDGE_SITE_NAME=nl-edge-01\\nEDGE_SITE_TOKEN=tok_raw_boot\\n" > "$dst/etc/elektrine-edge/env"\n'
                '    printf "sealed-raw" > "$vault"\n'
                "    exit 0 ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_seal.chmod(0o755)
            status = root / "status.txt"
            status.write_text("", encoding="utf-8")

            # Raw vault unseal failure -> attested bootstrap must bind node_id from raw-meta-get (UKI_BOOTSTRAP_NODE_ID).
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "is_sev_guest_present() { return 0; }\n"
                "UKI_BOOTSTRAP_SKIP_NET=1\n"
                f'RAW_VAULT_DEV="{raw_dev}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'SYSTEMD_NET_OUT_DIR="{net_out}"\n'
                f'UKI_SEAL_BIN="{fake_seal}"\n'
                f'UKI_BOOTSTRAP_PUBKEY_FILE="{pubkey}"\n'
                f'load_from_raw_vault_device "{status}"\n'
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("--node-id\nnl-edge-01\n", recorded_args.read_text(encoding="utf-8"))
            self.assertIn("secrets_vault=attested-ram-bootstrapped-and-sealed-raw", status.read_text(encoding="utf-8"))

            # Zero-disk pure-RAM fallback when forbid_ext4=1 and no raw vault device exists.
            ram2 = root / "ram2"
            ram2.mkdir()
            status2 = root / "status2.txt"
            status2.write_text("", encoding="utf-8")
            cmdline = root / "cmdline"
            cmdline.write_text("console=ttyS0 elektrine.node_id=ca-edge-01\n", encoding="utf-8")
            res2 = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "is_sev_guest_present() { return 0; }\n"
                "UKI_BOOTSTRAP_SKIP_NET=1\n"
                f'ELEKTRINE_RAM_ROOT="{ram2}"\n'
                f'UKI_SEAL_BIN="{fake_seal}"\n'
                f'UKI_BOOTSTRAP_PUBKEY_FILE="{pubkey}"\n'
                f'UKI_CMDLINE_FILE="{cmdline}"\n'
                f'run_ram_only_attested_bootstrap "{status2}"\n'
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            self.assertIn("--node-id\nca-edge-01\n", recorded_args.read_text(encoding="utf-8"))
            self.assertIn("secrets_vault=attested-ram-bootstrapped-ephemeral (zero-disk)", status2.read_text(encoding="utf-8"))
            self.assertEqual(
                (ram2 / "etc/elektrine-edge/env").read_text(encoding="utf-8"),
                "EDGE_SITE_NAME=nl-edge-01\nEDGE_SITE_TOKEN=tok_raw_boot\n",
            )

    def test_raw_only_sealers_and_kt_witness_guard(self) -> None:
        rootfs_src = (REPO_ROOT / "deploy/uki/build-rootfs.sh").read_text(encoding="utf-8")
        self.assertNotIn("mount -t ext4", rootfs_src)
        self.assertIn("meta l4proto != tcp return", rootfs_src)

    def test_network_daemons_block_shell_interpreters_and_track_node_apps_seq(self) -> None:
        rootfs_src = BUILD_ROOTFS.read_text(encoding="utf-8")
        mount_src = MOUNT_SCRIPT.read_text(encoding="utf-8")
        maid_unit = (REPO_ROOT / "scripts/maid/elektrine-maid-agent.service").read_text(encoding="utf-8")
        build_sh_src = (REPO_ROOT / "deploy/uki/build.sh").read_text(encoding="utf-8")

        shell_block = (
            "-/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash "
            "-/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk"
        )
        # All shell-free network daemons (including elektrine-edge, both kt-witness units,
        # and maid-node) must isolate shell interpreters via InaccessiblePaths and avoid
        # root ExecStartPre=+/bin/sh hooks.
        self.assertGreaterEqual(
            rootfs_src.count(shell_block),
            15,
            "expected shell interpreter InaccessiblePaths on all network daemons including elektrine-edge and kt-witness",
        )
        self.assertNotIn("ExecStartPre=+/bin/sh", rootfs_src)
        self.assertIn(shell_block, maid_unit)
        self.assertIn("-/run/elektrine/caddy-acme.env", maid_unit)

        # Caddy drop-in must use least-privilege caddy-acme.env and block sibling secrets.
        caddy_idx = rootfs_src.find("caddy.service.d/10-elektrine-edge.conf")
        self.assertNotEqual(caddy_idx, -1)
        caddy_window = rootfs_src[caddy_idx : caddy_idx + 1600]
        self.assertIn("EnvironmentFile=-/run/elektrine/caddy-acme.env", caddy_window)
        self.assertNotIn("EnvironmentFile=-/etc/elektrine-edge/env", caddy_window)
        self.assertNotIn("EnvironmentFile=-/run/elektrine/role-env/edge.env", caddy_window)
        for blocked in (
            "-/run/elektrine/tls",
            "-/etc/elektrine/legacy-dkim",
            "-/etc/elektrine-edge/env",
            "-/run/elektrine/role-env",
        ):
            self.assertIn(blocked, caddy_window)

        # Node apps units must not mask their own /var/lib/elektrine-node-apps ReadWritePaths.
        for unit_name in (
            "elektrine-arblarg-node.service",
            "elektrine-social-pds.service",
            "elektrine-mail-bridge.service",
        ):
            m = re.search(
                rf'cat > "\$\{{ROOTFS\}}/etc/systemd/system/{re.escape(unit_name)}" <<\'EOF\'\n(.*?)\nEOF',
                rootfs_src,
                re.S,
            )
            self.assertIsNotNone(m, msg=f"missing unit {unit_name}")
            unit_body = m.group(1)
            self.assertIn(shell_block, unit_body, msg=f"{unit_name} missing shell InaccessiblePaths")
            self.assertNotIn(" -/var/lib/elektrine-node-apps ", unit_body)

        # Anti-rollback sequence file is written on both seal and unseal, and dedicated
        # cmdline-bootstrap nodes still probe ELKRAW01 raw vaults (never max_attempts=0).
        self.assertIn("--seq-file /run/elektrine/node-apps-state.seq", rootfs_src)
        self.assertIn("--seq-file", mount_src)
        self.assertIn("--min-seq", mount_src)
        self.assertNotIn("max_attempts=0", mount_src)
        self.assertIn("MISSING_RAW_VAULT_REJECTED", mount_src)

        # build.sh must pin UKI_DEBIAN_SNAPSHOT by default and never leak private monorepo HEAD into source_commits.
        self.assertIn('UKI_DEBIAN_SNAPSHOT="${UKI_DEBIAN_SNAPSHOT:-20261201T000000Z}"', build_sh_src)
        self.assertNotIn('UKI_MTA_COMMIT="${UKI_MTA_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD', build_sh_src)
        self.assertNotIn('UKI_MAID_COMMIT="${UKI_MAID_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD', build_sh_src)
        self.assertNotIn('UKI_SUITE_COMMIT="${UKI_SUITE_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD', build_sh_src)

    def test_monarch_listen_caddy_acme_env_and_cmdline_min_seq_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            secrets = root / "secrets"
            ram = root / "ram"
            status = root / "status"
            (secrets / "opt/elektrine-monarch").mkdir(parents=True)
            (secrets / "etc/elektrine-edge").mkdir(parents=True)
            (secrets / "opt/elektrine-monarch/monarch.env").write_text(
                "MONARCH_LISTEN=0.0.0.0:18081\n"
                "MONARCH_ORACLE_API_KEY=ok_secret\n",
                encoding="utf-8",
            )
            (secrets / "etc/elektrine-edge/env").write_text(
                "EDGE_CONTROL_PLANE_URL=https://elektrine.com\n"
                "EDGE_SITE_TOKEN=tok_acme\n"
                "EDGE_ECH_PUBLIC_NAME=ech.elektrine.com\n"
                "EDGE_SITE_HMAC_SECRET=super_hmac_secret\n"
                "EDGE_MASQUE_AUTH_TOKEN=super_masque_secret\n",
                encoding="utf-8",
            )
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'install_secrets_from_root "{secrets}" "{status}"\n'
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            monarch_out = (ram / "opt/elektrine-monarch/monarch.env").read_text(encoding="utf-8")
            self.assertNotIn("0.0.0.0", monarch_out)
            self.assertIn("MONARCH_ORACLE_API_KEY=ok_secret", monarch_out)

            caddy_acme = (ram / "run/elektrine/caddy-acme.env").read_text(encoding="utf-8")
            self.assertIn("EDGE_CONTROL_PLANE_URL=https://elektrine.com", caddy_acme)
            self.assertIn("EDGE_SITE_TOKEN=tok_acme", caddy_acme)
            self.assertIn("EDGE_ECH_PUBLIC_NAME=ech.elektrine.com", caddy_acme)
            self.assertNotIn("EDGE_SITE_HMAC_SECRET", caddy_acme)
            self.assertNotIn("EDGE_MASQUE_AUTH_TOKEN", caddy_acme)

            # Measured cmdline anti-rollback floor parsing & fail-closed rejection on rollback.
            cmdline = root / "cmdline"
            cmdline.write_text(
                "console=ttyS0 elektrine.node_apps_min_seq=9 elektrine.kt_witness_min_seq=4\n",
                encoding="utf-8",
            )
            fake_seal = root / "fake-uki-seal"
            fake_seal.write_text(
                "#!/usr/bin/env bash\n"
                "echo \"$*\" >> \"" + str(root / "seal.calls") + "\"\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fake_seal.chmod(0o755)
            status2 = root / "status2"
            res2 = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'UKI_CMDLINE_FILE="{cmdline}"\n'
                f'UKI_SEAL_BIN="{fake_seal}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{status2}"\n'
            )
            self.assertNotEqual(res2.returncode, 0, msg="expected rollback rejection when --min-seq fails")
            st2 = status2.read_text(encoding="utf-8")
            self.assertIn("kt_witness_state=ROLLBACK_REJECTED", st2)
            self.assertIn("node_apps_state=ROLLBACK_REJECTED", st2)
            calls = (root / "seal.calls").read_text(encoding="utf-8")
            self.assertIn("--domain kt-witness-state", calls)
            self.assertIn("--min-seq 4", calls)
            self.assertIn("--domain node-apps-state", calls)
            self.assertIn("--min-seq 9", calls)

    def test_hardened_cidr_floor_secrets_rollback_and_node_unit_invariants(self) -> None:
        # Broad /1 CIDR bypasses (0.0.0.0/1,128.0.0.0/1 and ::/1,8000::/1) must be rejected.
        for bad_cidr in (
            "0.0.0.0/1,128.0.0.0/1",
            "0.0.0.0/7",
            "::/1,8000::/1",
            "2000::/15",
        ):
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'is_valid_cidr_list "{bad_cidr}"\n'
            )
            self.assertNotEqual(res.returncode, 0, msg=f"expected broad CIDR to be rejected: {bad_cidr}")

        for good_cidr in ("100.64.0.0/10", "94.156.77.162/32", "2001:db8::/32"):
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'is_valid_cidr_list "{good_cidr}"\n'
            )
            self.assertEqual(res.returncode, 0, msg=f"expected valid CIDR to pass: {good_cidr}")

        # secrets_min_seq failure must fail closed with ROLLBACK_REJECTED (never fall through to :8449).
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ram = root / "ram"
            ram.mkdir()
            pubkey = root / "bootstrap.pub"
            pubkey.write_text("263252ff52c0e351bf0c0750ee0a4aeb859e2b52190baca128fbb73fed244199\n", encoding="utf-8")
            cmdline = root / "cmdline"
            cmdline.write_text("console=ttyS0 elektrine.secrets_min_seq=5\n", encoding="utf-8")
            calls = root / "calls.log"
            fake_seal = root / "uki-seal"
            fake_seal.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{calls}"\n'
                'if [[ "$1" == "raw-meta-get" ]]; then exit 0; fi\n'
                "exit 1\n",
                encoding="utf-8",
            )
            fake_seal.chmod(0o755)
            status = root / "status"
            status.write_text("", encoding="utf-8")
            res = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                "is_sev_guest_present() { return 0; }\n"
                "UKI_BOOTSTRAP_SKIP_NET=1\n"
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'ELEKTRINE_RAM_ROOT="{ram}"\n'
                f'UKI_CMDLINE_FILE="{cmdline}"\n'
                f'UKI_SEAL_BIN="{fake_seal}"\n'
                f'UKI_BOOTSTRAP_PUBKEY_FILE="{pubkey}"\n'
                f'load_from_raw_vault_device "{status}"\n'
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("secrets_vault=ROLLBACK_REJECTED", status.read_text(encoding="utf-8"))
            self.assertNotIn("bootstrap-listen", calls.read_text(encoding="utf-8"))

        # Node profile must pin ELEKTRINE_KT_VERIFY_PUBKEY_HEX (without forcing
        # ELEKTRINE_REQUIRE_EDGE_SEAL=1, which would 451-reject forwarding and
        # non-private-storage mailboxes), keep MONARCH_DISABLE_LOOPBACK_CONTROL=1,
        # harden Caddy with ProtectSystem=strict and -/run/caddy-control, and stage
        # all sealed state via openat(O_NOFOLLOW) uki-seal stage-tree.
        build_src = BUILD_ROOTFS.read_text(encoding="utf-8")
        self.assertNotIn("MONARCH_DISABLE_LOOPBACK_CONTROL=0", build_src)
        self.assertNotIn("chown 0:10001", build_src)
        self.assertNotIn('install -d -m 0700 -o 10001 -g 10001 "$(dirname "$dst")"', build_src)
        self.assertNotIn("Environment=ELEKTRINE_REQUIRE_EDGE_SEAL=1", build_src)
        self.assertIn("-/run/caddy-control", build_src)
        self.assertGreaterEqual(
            build_src.count("Environment=ELEKTRINE_KT_VERIFY_PUBKEY_HEX=be6ad5ffe17bea43d3d164ae927073a911de7106cdd1a978f8569fa8a7dcfbbe"),
            2,
            "both mx and node mta-inbound units must pin ELEKTRINE_KT_VERIFY_PUBKEY_HEX",
        )
        self.assertGreaterEqual(
            build_src.count("/usr/local/bin/uki-seal stage-tree"),
            3,
            "caddy-cache, kt-witness-state, and node-apps-state sealers must all use uki-seal stage-tree",
        )
        # Maid UKI profile must pre-enable IP forwarding and point CREDENTIALS_FILE at /etc/elektrine-maid-credentials.env.
        self.assertIn('if [[ "$PROFILE" == "mx" || "$PROFILE" == "maid" || "$PROFILE" == "node" ]]; then', build_src)
        self.assertNotIn("CREDENTIALS_FILE=/run/elektrine-maid/credentials.env", build_src)
        # Node profile tmpfiles must create /run/elektrine/mta-state and shutdown sealer must wait for mail-bridge.
        node_tmpfiles_idx = build_src.find("etc/tmpfiles.d/elektrine-node.conf")
        self.assertNotEqual(node_tmpfiles_idx, -1)
        self.assertIn("d /run/elektrine/mta-state 0750 10001 10001 -", build_src[node_tmpfiles_idx : node_tmpfiles_idx + 500])
        self.assertIn("elektrine-mail-bridge.service", build_src[build_src.find("elektrine-seal-node-apps-shutdown.service") : build_src.find("elektrine-seal-node-apps-shutdown.service") + 400])

        # Cross-profile firewall & systemd hardening parity invariants:
        # - MX forward_guard drops forwarded SMTP (TCP 25) from WireGuard VPN clients.
        # - Edge, Maid, and Node all enforce forward policy drop and CGNAT 100.64.0.0/10 leak guard.
        # - All long-running daemon units enforce both RestrictNamespaces=true and RestrictSUIDSGID=true.
        self.assertIn('iifname "wg*" tcp dport 25 counter drop', build_src)
        self.assertIn('iifname "wgt*" tcp dport 25 counter drop', build_src)
        self.assertGreaterEqual(
            build_src.count('oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop'),
            4,
            "mx, maid, edge, and node pre-bootstrap firewalls must all include CGNAT leak guard",
        )
        self.assertGreaterEqual(
            build_src.count("type filter hook forward priority -10; policy drop;"),
            2,
            "maid and edge profiles must both enforce forward_guard policy drop",
        )
        self.assertGreaterEqual(
            build_src.count("Environment=ELEKTRINE_FILTER_MODE=builtin"),
            4,
            "mx and node mta-inbound/mta-outbound units must all default ELEKTRINE_FILTER_MODE=builtin",
        )
        self.assertIn("--wrap-key-env /opt/elektrine-mta/mta.env", build_src)
        self.assertIn("--wrap-key-env /etc/elektrine-kt-witness.env", build_src)
        for unit_header in (
            "elektrine-mta-outbound.service",
            "elektrine-mta-inbound.service",
            "elektrine-monarch.service",
            "elektrine-kt-witness.service",
            "elektrine-edge.service",
            "caddy.service.d/10-elektrine-edge.conf",
            "elektrine-node-control-tls.service",
            "elektrine-dns-mirror.service",
            "elektrine-arblarg-node.service",
            "elektrine-social-pds.service",
            "elektrine-ap-relay.service",
            "elektrine-mail-bridge.service",
        ):
            for m in re.finditer(
                r'cat > "\$\{ROOTFS\}/etc/systemd/system/' + re.escape(unit_header) + r"\" <<'EOF'\n(.*?)\nEOF",
                build_src,
                re.DOTALL,
            ):
                body = m.group(1)
                self.assertIn("RestrictNamespaces=true", body, msg=f"{unit_header} missing RestrictNamespaces=true")
                self.assertIn("RestrictSUIDSGID=true", body, msg=f"{unit_header} missing RestrictSUIDSGID=true")

        # Allowlist regression checks: MAID_NODE_MODE, MAID_SEND_PEER_DNS_HEADER, blocked domains, NODE_THEME_B64, NODE_APPS_STATE_WRAP_KEY.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            maid_src = root / "maid.env"
            maid_dst = root / "maid.out"
            maid_src.write_text("MAID_NODE_MODE=entry\nMAID_SEND_PEER_DNS_HEADER=1\n", encoding="utf-8")
            res_m = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{maid_src}" "{maid_dst}" 0600 "-" "$MAID_AGENT_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res_m.returncode, 0, msg=res_m.stderr)
            self.assertEqual(
                maid_dst.read_text(encoding="utf-8"),
                "MAID_NODE_MODE=entry\nMAID_SEND_PEER_DNS_HEADER=1\n",
            )

            node_src = root / "node.env"
            node_dst = root / "node.out"
            node_src.write_text(
                "NODE_APPS_STATE_WRAP_KEY=wrap_secret_0123456789abcdef\n"
                "NODE_THEME_B64=eyJ0aXRsZSI6IlImRCJ9\n"
                "NODE_IPV6=2602:f41c:0:775::1\n"
                "NODE_IPV6_PREFIX=2602:f41c:0:775::/64\n"
                "ARBLARG_BLOCKED_DOMAINS=bad.example\n"
                "SOCIAL_PDS_BLOCKED_DOMAINS=spam.example\n"
                "MAID_SEND_PEER_DNS_HEADER=1\n",
                encoding="utf-8",
            )
            res_n = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{node_src}" "{node_dst}" 0600 "-" "$NODE_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res_n.returncode, 0, msg=res_n.stderr)
            out_n = node_dst.read_text(encoding="utf-8")
            self.assertIn("NODE_APPS_STATE_WRAP_KEY=wrap_secret_0123456789abcdef", out_n)
            self.assertIn("NODE_THEME_B64=eyJ0aXRsZSI6IlImRCJ9", out_n)
            self.assertIn("NODE_IPV6=2602:f41c:0:775::1", out_n)
            self.assertIn("NODE_IPV6_PREFIX=2602:f41c:0:775::/64", out_n)
            self.assertIn("ARBLARG_BLOCKED_DOMAINS=bad.example", out_n)
            self.assertIn("SOCIAL_PDS_BLOCKED_DOMAINS=spam.example", out_n)
            self.assertIn("MAID_SEND_PEER_DNS_HEADER=1", out_n)

            # elektrine.require_min_seq=1 sets UKI_SECRETS_MIN_SEQ=1 when unset.
            minseq_cmdline = root / "minseq.cmdline"
            minseq_cmdline.write_text("console=ttyS0 elektrine.require_min_seq=1\n", encoding="utf-8")
            res_ms = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'UKI_CMDLINE_FILE="{minseq_cmdline}"\n'
                "resolve_cmdline_policy\n"
                'printf "min_seq=%s\\n" "${UKI_SECRETS_MIN_SEQ:-}"\n'
            )
            self.assertEqual(res_ms.returncode, 0, msg=res_ms.stderr)
            self.assertIn("min_seq=1", res_ms.stdout)

        # SMT-disabled hardening is supported via UKI_REQUIRE_SMT_DISABLED=1 (opt-in
        # for bare-metal non-SMT hosts; defaults to 0 for cloud SEV-SNP hosts with host SMT).
        self.assertIn('UKI_REQUIRE_SMT_DISABLED="${UKI_REQUIRE_SMT_DISABLED:-0}"', build_src)
        self.assertIn('UKI_CMDLINE="${UKI_CMDLINE} nosmt"', build_src)

        # Dedicated node IPv6 RA + ECH Caddyfile.edge invariants.
        self.assertIn("net.ipv6.conf.all.accept_ra = 2", build_src)
        self.assertIn("net.ipv6.conf.default.accept_ra = 2", build_src)
        self.assertIn("Caddyfile.edge", build_src)
        self.assertIn("20-node-caddyfile.conf", build_src)

        # Node profile edge drop-in must strip CAP_BPF and CAP_NET_ADMIN where XDP is unused.
        node_edge_match = re.search(
            r'elektrine-edge\.service\.d/20-node\.conf" <<\'EOF\'\n(.*?)\nEOF',
            build_src,
            re.S,
        )
        self.assertIsNotNone(node_edge_match, msg="missing elektrine-edge.service.d/20-node.conf")
        node_edge_directives = "\n".join(
            line for line in node_edge_match.group(1).splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn("CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE", node_edge_directives)
        self.assertIn("AmbientCapabilities=CAP_IPC_LOCK CAP_NET_BIND_SERVICE", node_edge_directives)
        self.assertNotIn("CAP_BPF", node_edge_directives)
        self.assertNotIn("CAP_NET_ADMIN", node_edge_directives)

        # verify_uki_manifest.py must enforce hardened kernel cmdline flags.
        verify_src = (SCRIPTS_DIR / "verify_uki_manifest.py").read_text(encoding="utf-8")
        for flag in ("rdinit=/init", "init_on_alloc=1", "slab_nomerge", "oops=panic"):
            self.assertIn(f'"{flag}"', verify_src, msg=f"verify_uki_manifest.py missing required flag {flag!r}")

    def test_monarch_state_min_seq_rollback_and_hardening_invariants(self) -> None:
        # HIGH-16: monarch-state anti-rollback floor, fail-closed rejection, and
        # first-boot vs restored MONARCH_FROST_REQUIRE_EXISTING_STATE=1 marker.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            # 1. First-boot provisioning (no min-seq, no existing marker) does not fail
            #    and does not emit /run/elektrine/monarch-anti-rollback.env.
            ram_first = root / "ram-first"
            ram_first.mkdir()
            cmdline_empty = root / "cmdline-empty"
            cmdline_empty.write_text("console=ttyS0\n", encoding="utf-8")
            fake_seal_fail = root / "fake-seal-fail"
            fake_seal_fail.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            fake_seal_fail.chmod(0o755)
            st_first = root / "st-first"
            res_first = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram_first}"\n'
                f'UKI_CMDLINE_FILE="{cmdline_empty}"\n'
                f'UKI_SEAL_BIN="{fake_seal_fail}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{st_first}"\n'
            )
            self.assertEqual(res_first.returncode, 0, msg=res_first.stderr)
            self.assertIn("monarch_state=missing-or-unreadable-raw", st_first.read_text(encoding="utf-8"))
            self.assertFalse((ram_first / "run/elektrine/monarch-anti-rollback.env").exists())

            # 2. Boot with elektrine.monarch_state_min_seq=7 passes --min-seq 7 and
            #    fails closed with monarch_state=ROLLBACK_REJECTED on unseal failure.
            ram_rb = root / "ram-rb"
            ram_rb.mkdir()
            cmdline_min = root / "cmdline-min"
            cmdline_min.write_text("console=ttyS0 elektrine.monarch_state_min_seq=7\n", encoding="utf-8")
            calls_log = root / "monarch-seal.calls"
            fake_seal_log = root / "fake-seal-log"
            fake_seal_log.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{calls_log}"\n'
                "exit 1\n",
                encoding="utf-8",
            )
            fake_seal_log.chmod(0o755)
            st_rb = root / "st-rb"
            res_rb = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram_rb}"\n'
                f'UKI_CMDLINE_FILE="{cmdline_min}"\n'
                f'UKI_SEAL_BIN="{fake_seal_log}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{st_rb}"\n'
            )
            self.assertNotEqual(res_rb.returncode, 0, msg="expected non-zero rc on monarch-state rollback")
            self.assertIn("monarch_state=ROLLBACK_REJECTED", st_rb.read_text(encoding="utf-8"))
            logged = calls_log.read_text(encoding="utf-8")
            self.assertIn("--domain monarch-state", logged)
            self.assertIn("--min-seq 7", logged)
            self.assertFalse((ram_rb / "run/elektrine/monarch-anti-rollback.env").exists())

            # 3. Successful unseal restores state and emits MONARCH_FROST_REQUIRE_EXISTING_STATE=1
            #    into /run/elektrine/monarch-anti-rollback.env.
            ram_ok = root / "ram-ok"
            ram_ok.mkdir()
            fake_seal_ok = root / "fake-seal-ok"
            fake_seal_ok.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'cmd="$1"; shift\n'
                'domain=""; dst=""; seqf=""\n'
                'while [[ $# -gt 0 ]]; do\n'
                '  case "$1" in\n'
                '    --domain) domain="$2"; shift 2 ;;\n'
                '    --dest-dir) dst="$2"; shift 2 ;;\n'
                '    --seq-file) seqf="$2"; shift 2 ;;\n'
                '    *) shift ;;\n'
                '  esac\n'
                'done\n'
                'if [[ "$cmd" == "raw-unseal" && "$domain" == "monarch-state" ]]; then\n'
                '  mkdir -p "$dst/var/lib/elektrine-monarch"\n'
                '  printf \'{"version":2,"state_seq":7}\' > "$dst/var/lib/elektrine-monarch/kt_state.json"\n'
                '  if [[ -n "$seqf" ]]; then mkdir -p "$(dirname "$seqf")"; printf "7\\n" > "$seqf"; fi\n'
                '  exit 0\n'
                'fi\n'
                'exit 1\n',
                encoding="utf-8",
            )
            fake_seal_ok.chmod(0o755)
            st_ok = root / "st-ok"
            res_ok = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram_ok}"\n'
                f'UKI_CMDLINE_FILE="{cmdline_min}"\n'
                f'UKI_SEAL_BIN="{fake_seal_ok}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{st_ok}"\n'
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
            st_ok_txt = st_ok.read_text(encoding="utf-8")
            self.assertIn("monarch_state=unsealed-raw", st_ok_txt)
            self.assertIn("monarch_state_seq=7", st_ok_txt)
            self.assertEqual(
                (ram_ok / "var/lib/elektrine-monarch/kt_state.json").read_text(encoding="utf-8"),
                '{"version":2,"state_seq":7}',
            )
            marker = ram_ok / "run/elektrine/monarch-anti-rollback.env"
            self.assertTrue(marker.exists())
            self.assertEqual(marker.read_text(encoding="utf-8"), "MONARCH_FROST_REQUIRE_EXISTING_STATE=1\n")

            # 4. Empty directory unseal under --min-seq must fail closed (anti-wipe).
            ram_empty_dir = root / "ram-empty-dir"
            ram_empty_dir.mkdir()
            fake_seal_empty = root / "fake-seal-empty"
            fake_seal_empty.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'cmd="$1"; shift\n'
                'domain=""; dst=""\n'
                'while [[ $# -gt 0 ]]; do\n'
                '  case "$1" in\n'
                '    --domain) domain="$2"; shift 2 ;;\n'
                '    --dest-dir) dst="$2"; shift 2 ;;\n'
                '    *) shift ;;\n'
                '  esac\n'
                'done\n'
                'if [[ "$cmd" == "raw-unseal" && "$domain" == "monarch-state" ]]; then\n'
                '  mkdir -p "$dst/var/lib/elektrine-monarch"\n'
                '  exit 0\n'
                'fi\n'
                'exit 1\n',
                encoding="utf-8",
            )
            fake_seal_empty.chmod(0o755)
            st_empty_dir = root / "st-empty-dir"
            res_empty_dir = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram_empty_dir}"\n'
                f'UKI_CMDLINE_FILE="{cmdline_min}"\n'
                f'UKI_SEAL_BIN="{fake_seal_empty}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{st_empty_dir}"\n'
            )
            self.assertNotEqual(res_empty_dir.returncode, 0, msg="empty monarch-state dir must fail closed")
            self.assertIn("monarch_state=ROLLBACK_REJECTED", st_empty_dir.read_text(encoding="utf-8"))

            # 5. MONARCH_FROST_REQUIRE_EXISTING_STATE=1 in monarch.env passes sanitization
            #    and fails closed when monarch-state slot is wiped even without cmdline min-seq.
            ram_env_req = root / "ram-env-req"
            (ram_env_req / "opt/elektrine-monarch").mkdir(parents=True)
            monarch_src = root / "monarch-req.env"
            monarch_src.write_text("MONARCH_FROST_REQUIRE_EXISTING_STATE=1\n", encoding="utf-8")
            monarch_dst = ram_env_req / "opt/elektrine-monarch/monarch.env"
            res_san = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'sanitize_env_file "{monarch_src}" "{monarch_dst}" 0600 "-" "$MONARCH_ENV_ALLOW_RE"\n'
            )
            self.assertEqual(res_san.returncode, 0, msg=res_san.stderr)
            self.assertEqual(monarch_dst.read_text(encoding="utf-8"), "MONARCH_FROST_REQUIRE_EXISTING_STATE=1\n")

            st_env_req = root / "st-env-req"
            res_env_req = run_bash(
                f'source "{MOUNT_SCRIPT}"\n'
                f'ELEKTRINE_RAM_ROOT="{ram_env_req}"\n'
                f'UKI_CMDLINE_FILE="{cmdline_empty}"\n'
                f'UKI_SEAL_BIN="{fake_seal_fail}"\n'
                'RAW_VAULT_DEV="/dev/nvme0n1"\n'
                f'restore_raw_state_slots "{st_env_req}"\n'
            )
            self.assertNotEqual(res_env_req.returncode, 0)
            self.assertIn("monarch_state=ROLLBACK_REJECTED", st_env_req.read_text(encoding="utf-8"))

        # Static invariants for HIGH-16, MED-17, MED-18.
        build_src = BUILD_ROOTFS.read_text(encoding="utf-8")
        mount_src = MOUNT_SCRIPT.read_text(encoding="utf-8")
        maid_unit = (REPO_ROOT / "scripts/maid/elektrine-maid-agent.service").read_text(encoding="utf-8")

        self.assertIn("monarch_state=MISSING_RAW_VAULT_REJECTED", mount_src)
        self.assertGreaterEqual(
            build_src.count("EnvironmentFile=-/run/elektrine/monarch-anti-rollback.env"),
            3,
            "all elektrine-monarch units and drop-ins must load /run/elektrine/monarch-anti-rollback.env",
        )

        # MED-17: every elektrine-mta-inbound.service must isolate /run/elektrine/tls.
        inbound_matches = list(
            re.finditer(
                r'cat > "\$\{ROOTFS\}/etc/systemd/system/elektrine-mta-inbound\.service" <<\'EOF\'\n(.*?)\nEOF',
                build_src,
                re.DOTALL,
            )
        )
        self.assertGreaterEqual(len(inbound_matches), 2)
        for m in inbound_matches:
            self.assertIn(
                "-/run/elektrine/tls",
                m.group(1),
                "elektrine-mta-inbound.service must exclude /run/elektrine/tls via InaccessiblePaths",
            )

        # MED-18: zero openssl dgst -hmac argv secret exposure; maid unit sets ProtectProc=invisible.
        self.assertIsNone(
            re.search(r"openssl\s+dgst[^\n]*-hmac", build_src),
            "build-rootfs.sh must not pass HMAC secrets via openssl dgst -hmac argv",
        )
        self.assertIn('UKI_HMAC_KEY="$node_api_key" /usr/local/bin/uki-seal hmac-sha256', build_src)
        self.assertIn("ProtectProc=invisible", maid_unit)


if __name__ == "__main__":
    unittest.main()
