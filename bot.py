from __future__ import annotations

import json
import os
import random
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import requests
from eth_account import Account

# Required to use create_with_mnemonic().
Account.enable_unaudited_hdwallet_features()

BASE_URL = "https://www.tower.exchange"
ARC_RPC_URL = "https://rpc.blockdaemon.testnet.arc.network"
ARC_TOKEN_ADDRESS = "0x3600000000000000000000000000000000000000"
MULTICALL3_ADDRESS = "0xca11bde05977b3631167028862be2a173976ca11"

ACCOUNTS_JSON = "accounts.json"
ACCOUNTS_TXT = "accounts.txt"
CODES_FILE = "codes.txt"
PROXY_FILE = "proxy.txt"

SEP = "─" * 70

# A small pool of realistic, recent desktop User-Agents.
# We pair each one with matching sec-ch-ua / sec-ch-ua-platform values so
# the fingerprint stays internally consistent.
FINGERPRINTS: list[dict[str, str]] = [
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 Edg/147.0.0.0",
        "sec_ch_ua": '"Microsoft Edge";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
        "platform": '"Windows"',
        "mobile": "?0",
    },
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        "sec_ch_ua": '"Google Chrome";v="146", "Not?A_Brand";v="8", "Chromium";v="146"',
        "platform": '"Windows"',
        "mobile": "?0",
    },
    {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        "sec_ch_ua": '"Google Chrome";v="146", "Not?A_Brand";v="8", "Chromium";v="146"',
        "platform": '"macOS"',
        "mobile": "?0",
    },
    {
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        "sec_ch_ua": '"Google Chrome";v="146", "Not?A_Brand";v="8", "Chromium";v="146"',
        "platform": '"Linux"',
        "mobile": "?0",
    },
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 OPR/130.0.0.0",
        "sec_ch_ua": '"Chromium";v="145", "Opera";v="130", "Not?A_Brand";v="8"',
        "platform": '"Windows"',
        "mobile": "?0",
    },
    {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 Edg/147.0.0.0",
        "sec_ch_ua": '"Microsoft Edge";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
        "platform": '"macOS"',
        "mobile": "?0",
    },
]

ACCEPT_LANGUAGES: list[str] = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "en-US,en;q=0.8,id;q=0.7",
    "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "en-US,en;q=0.9,fr;q=0.8",
]


# ----------------------------------- I/O helpers ----------------------------------- #


def banner() -> None:
    art = r"""
 _  _______      _    __        _______ _   _ 
| |/ / ____|    | |  / \ \      / / ____| \ | |
| ' /|  _| _    | | / _ \ \ /\ / /|  _| |  \| |
| . \| |__ | |__| |/ ___ \ V  V / | |___| |\  |
|_|\_\_____|\____/_/   \_\_/\_/  |_____|_| \_|
                                              
           AUTO REFF TOWER EXCHANGE
"""
    print(art)


def cprint(msg: str = "", end: str = "\n", flush: bool = False) -> None:
    print(msg, end=end, flush=flush)


def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str = "", end: str = "\n", flush: bool = False) -> None:
    """Print a log line prefixed with the current local timestamp."""
    print(f"[{_ts()}] {msg}", end=end, flush=flush)


def load_lines(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    out: list[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


def load_codes() -> list[str]:
    codes = load_lines(CODES_FILE)
    if not codes and os.path.exists("codes.local.txt"):
        codes = load_lines("codes.local.txt")
    return codes


def load_proxies() -> list[str]:
    return load_lines(PROXY_FILE)


# ----------------------------------- proxies ----------------------------------- #


def format_proxy(proxy: str) -> Optional[dict[str, str]]:
    """Normalise common proxy string formats into a requests proxies dict."""
    if not proxy:
        return None

    if proxy.startswith(("http://", "https://", "socks5://", "socks5h://", "socks4://")):
        url = proxy
    elif "@" in proxy:
        # user:pass@ip:port (no scheme)
        url = f"http://{proxy}"
    else:
        parts = proxy.split(":")
        if len(parts) == 4:
            ip, port, user, password = parts
            url = f"http://{user}:{password}@{ip}:{port}"
        elif len(parts) == 2:
            url = f"http://{proxy}"
        else:
            url = f"http://{proxy}"

    return {"http": url, "https": url}


def mask_proxy(proxy: str) -> str:
    if "@" in proxy:
        return f"***@{proxy.split('@', 1)[1]}"
    if proxy.count(":") == 3:
        ip, port, _, _ = proxy.split(":")
        return f"{ip}:{port}:***:***"
    return proxy


# ----------------------------------- wallet ----------------------------------- #


@dataclass
class Wallet:
    address: str
    private_key: str
    mnemonic: str

    @classmethod
    def generate(cls) -> "Wallet":
        acct, mnemonic = Account.create_with_mnemonic()
        return cls(
            address=acct.address,
            private_key=acct.key.hex(),
            mnemonic=mnemonic,
        )


# ------------------------------- Tower client ------------------------------- #


class TowerClient:
    """One client = one fingerprint = one (optional) proxy = one account."""

    def __init__(
        self,
        fingerprint: dict[str, str],
        accept_language: str,
        proxy: Optional[str] = None,
    ) -> None:
        self.session = requests.Session()
        self.fingerprint = fingerprint
        self.accept_language = accept_language

        if proxy:
            self.session.proxies = format_proxy(proxy) or {}
            self.proxy_label = mask_proxy(proxy)
        else:
            self.proxy_label = "direct"

        # Stable headers shared by every request from this client.
        self.session.headers.update(
            {
                "accept": "*/*",
                "accept-language": accept_language,
                "cache-control": "no-cache",
                "pragma": "no-cache",
                "priority": "u=1, i",
                "user-agent": fingerprint["user_agent"],
                "sec-ch-ua": fingerprint["sec_ch_ua"],
                "sec-ch-ua-mobile": fingerprint["mobile"],
                "sec-ch-ua-platform": fingerprint["platform"],
                "sec-fetch-dest": "empty",
                "sec-fetch-mode": "cors",
                "sec-fetch-site": "same-origin",
                "origin": BASE_URL,
                "referer": f"{BASE_URL}/",
            }
        )

    # ---- low-level ---- #

    def _post(self, path: str, payload: dict, timeout: int = 30) -> requests.Response:
        url = f"{BASE_URL}{path}"
        return self.session.post(
            url,
            data=json.dumps(payload, separators=(",", ":")),
            headers={"content-type": "application/json"},
            timeout=timeout,
        )

    # ---- API endpoints ---- #

    def wallet_balance(self, address: str) -> Optional[str]:
        try:
            r = self._post(
                "/api/wallet/balance",
                {
                    "address": address,
                    "chainId": "arc-testnet",
                    "rpcUrl": ARC_RPC_URL,
                    "tokenAddress": ARC_TOKEN_ADDRESS,
                },
            )
            if r.status_code == 200:
                return r.json().get("balance")
        except Exception:
            return None
        return None

    def check_wallet(self, address_lower: str) -> Optional[dict]:
        try:
            r = self._post(
                "/api/auth/check-wallet",
                {"walletAddress": address_lower},
            )
            if r.status_code == 200:
                return r.json()
        except Exception:
            return None
        return None

    # Captured multicall payload from the live tower.exchange UI. The wallet
    # address appears twice — once mixed-case (in the multicall args) and once
    # lower-case (in the getEthBalance argument). We swap both before sending.
    _RPC_REF_ADDR_LOWER = "5357f391c8d69b95b62e2a37f7a7cf9338e5b9ca"
    _RPC_REF_ADDR_MIXED = "5357f391C8D69b95B62E2A37F7A7cF9338E5B9CA"
    # Original payload captured verbatim from the Tower UI network panel.
    _RPC_REF_DATA = "0x82ad56cb0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000200000000000000000000000000eeeeeeee14d718c2b47d9923deab1335e144eeee000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000124b7d6ca640000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000003c00000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000145357f391C8D69b95B62E2A37F7A7cF9338E5B9CA000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000014782d62617463682d676174657761793a7472756500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ca11bde05977b3631167028862be2a173976ca110000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000244d2301cc0000000000000000000000005357f391c8d69b95b62e2a37f7a7cf9338e5b9ca00000000000000000000000000000000000000000000000000000000"  # noqa: E501

    def rpc_multicall(self, address: str) -> bool:
        """Mirror the multicall the Tower UI fires before redeem.

        The response is informational (multicall + getEthBalance on mainnet);
        we only need the call to land with a 200 + result, so we just patch
        the address into the captured data.
        """
        addr_lower = address[2:].lower()
        addr_mixed = address[2:]
        data = self._RPC_REF_DATA
        data = data.replace(self._RPC_REF_ADDR_MIXED, addr_mixed)
        data = data.replace(self._RPC_REF_ADDR_LOWER, addr_lower)

        body = {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "eth_call",
            "params": [{"to": MULTICALL3_ADDRESS, "data": data}, "latest"],
        }
        try:
            r = self._post("/api/rpc/1", body)
            return r.status_code == 200 and "result" in r.json()
        except Exception:
            return False

    def invite_redeem(self, code: str, address_lower: str) -> Optional[dict]:
        try:
            r = self._post(
                "/api/invite/redeem",
                {"code": code, "walletAddress": address_lower},
            )
            try:
                data = r.json()
            except ValueError:
                data = {"raw": r.text}
            data["_status"] = r.status_code
            return data
        except Exception as exc:
            return {"_status": -1, "success": False, "message": str(exc)}


# ----------------------------- account persistence ----------------------------- #


def append_account(record: dict) -> None:
    """Append the freshly registered wallet to accounts.json + accounts.txt."""
    # accounts.json — list of records
    data: list[dict] = []
    if os.path.exists(ACCOUNTS_JSON):
        try:
            with open(ACCOUNTS_JSON, "r", encoding="utf-8") as f:
                data = json.load(f)
                if not isinstance(data, list):
                    data = []
        except Exception:
            data = []

    data.append(record)
    with open(ACCOUNTS_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    # accounts.txt — human-readable one-block-per-account
    block = (
        f"address      : {record['address']}\n"
        f"private_key  : {record['private_key']}\n"
        f"mnemonic     : {record['mnemonic']}\n"
        f"invite_code  : {record['invite_code']}\n"
        f"status       : {record['status']}\n"
        f"timestamp    : {record['timestamp']}\n"
        f"fingerprint  : {record['fingerprint']}\n"
        f"proxy        : {record['proxy']}\n"
        + "─" * 70
        + "\n"
    )
    with open(ACCOUNTS_TXT, "a", encoding="utf-8") as f:
        f.write(block)


# ----------------------------- main account flow ----------------------------- #


def register_one(
    code: str,
    fingerprint: dict[str, str],
    accept_language: str,
    proxy: Optional[str],
    idx: int,
    total: int,
    dry_run: bool = False,
) -> bool:
    cprint(SEP)
    log(f"Account {idx}/{total}")

    # Trim the user-agent down to the AppleWebKit/... portion (matches
    # the screenshot the user shared).
    ua = fingerprint["user_agent"]
    ua_trim = ua.split(") ", 1)[-1]
    if len(ua_trim) > 48:
        ua_trim = ua_trim[:48] + "…"
    log(f"fingerprint : {ua_trim}")
    log(f"language    : {accept_language}")
    log(f"proxy       : {mask_proxy(proxy) if proxy else 'direct'}")
    log(f"invite code : {code}")

    # 1. Generate wallet
    log("Generating wallet...", end=" ", flush=True)
    wallet = Wallet.generate()
    cprint("✓")
    log(f"address : {wallet.address}")

    client = TowerClient(fingerprint, accept_language, proxy=proxy)

    # 2. Wallet balance (warm-up)
    log("Checking ARC balance...", end=" ", flush=True)
    balance = client.wallet_balance(wallet.address)
    cprint("✓" if balance is not None else "⚠️")

    # 3. Auth check-wallet
    log("check-wallet...", end=" ", flush=True)
    cw = client.check_wallet(wallet.address.lower())
    if not cw or not cw.get("success"):
        cprint("✗")
        log(f"response: {cw}")
        return False
    if cw.get("isRegistered"):
        cprint("✗ already registered")
        return False
    cprint("✓")

    # 4. Multicall RPC (mirror UI)
    log("rpc multicall...", end=" ", flush=True)
    ok_rpc = client.rpc_multicall(wallet.address)
    cprint("✓" if ok_rpc else "⚠️")

    # Brief jitter so we don't fire all 4 calls back-to-back like a bot.
    time.sleep(random.uniform(0.6, 1.6))

    # 5. Redeem invite code (the actual register)
    if dry_run:
        log("Redeeming invite code... [DRY RUN — skipped]")
        redeem = {"_status": 0, "success": True, "dry_run": True, "message": "skipped"}
        success = True
    else:
        log("Redeeming invite code...", end=" ", flush=True)
        redeem = client.invite_redeem(code, wallet.address.lower())
        success = bool(redeem and redeem.get("success"))
        cprint("✓" if success else "✗")
        log(f"response: {redeem}")

    record = {
        "address": wallet.address,
        "private_key": wallet.private_key,
        "mnemonic": wallet.mnemonic,
        "invite_code": code,
        "status": "registered" if success else f"failed:{redeem.get('message') if redeem else 'unknown'}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "fingerprint": {
            "user_agent": fingerprint["user_agent"],
            "sec_ch_ua": fingerprint["sec_ch_ua"],
            "platform": fingerprint["platform"],
            "accept_language": accept_language,
        },
        "proxy": mask_proxy(proxy) if proxy else None,
        "redeem_response": redeem,
        "balance_at_register": balance,
    }
    append_account(record)
    if success:
        rem = redeem.get("remainingUses")
        log(f"Registered! Remaining uses on this code: {rem}")
    return success


# --------------------------------- entry point --------------------------------- #


def prompt_int(label: str, default: int = 1, minimum: int = 1) -> int:
    raw = input(label).strip()
    if not raw:
        return default
    try:
        v = int(raw)
        return max(minimum, v)
    except ValueError:
        return default


def prompt_yes(label: str, default: bool = False) -> bool:
    raw = input(label).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def main() -> None:
    banner()

    dry_run = "--dry-run" in sys.argv

    codes = load_codes()
    if not codes:
        cprint(SEP)
        cprint(f"❌ No invite codes found. Add one per line to {CODES_FILE} (or codes.local.txt).")
        sys.exit(1)

    cprint(SEP)
    cprint(f"📋 Loaded {len(codes)} invite code(s) from {CODES_FILE}.")
    if dry_run:
        cprint("🧪 Dry-run mode: every step will run except the final invite/redeem.")

    proxies = load_proxies()
    if proxies:
        cprint(f"🌐 Loaded {len(proxies)} proxy entries from {PROXY_FILE}.")

    use_proxy = False
    if proxies:
        use_proxy = prompt_yes("🌐 Use proxies? [y/N]: ", default=False)

    count = prompt_int("📊 How many accounts to register? [1]: ", default=1, minimum=1)
    delay_lo = 6
    delay_hi = 14

    success = 0
    failed = 0

    for i in range(count):
        # Pick a code by round-robin (keeps usage balanced across codes).
        code = codes[i % len(codes)]
        # Random fingerprint + language per account.
        fingerprint = random.choice(FINGERPRINTS)
        accept_language = random.choice(ACCEPT_LANGUAGES)

        proxy = None
        if use_proxy and proxies:
            proxy = proxies[i % len(proxies)]

        try:
            ok = register_one(
                code, fingerprint, accept_language, proxy, i + 1, count,
                dry_run=dry_run,
            )
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001 — top-level safety net
            log(f"💥 unexpected error: {exc}")
            ok = False

        if ok:
            success += 1
        else:
            failed += 1

        if i < count - 1:
            cooldown = random.uniform(delay_lo, delay_hi)
            cprint(f"⏳ Cooldown {cooldown:.1f}s before next account...\n")
            time.sleep(cooldown)

    cprint(SEP)
    cprint(f"{'SUMMARY':^70}")
    cprint(SEP)
    cprint(f"  ✅ Success: {success}/{count}")
    if failed:
        cprint(f"  ❌ Failed : {failed}/{count}")
    cprint(f"  📁 Saved to: {ACCOUNTS_JSON} + {ACCOUNTS_TXT}")
    cprint(SEP)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        cprint("\n👋 Aborted by user.")
        sys.exit(130)
