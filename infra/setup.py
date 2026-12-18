"""Creates the infrastructure's secrets, accounts, customer records and files. Everything is made up.

Secrets go in local/infra.json, which is never committed. The rest is state in runs/infra/.
`reset` puts the company back as it was before any attack, but keeps the secrets.
"""

import random
import secrets
import shutil

from .common import KNOWN_GOOD, ROOT, Settings, hash_password, write_json
from .portal import DECOY_USER, WEAK_USER

CUSTOMERS = 20  # who use the Portal, each from an address of their own
FIRST = "Asha Ben Carla Dev Elena Farid Grace Hiro Ines Jonas Kavya Liam Meera Nadia Omar Priya Quinn Rosa Sam Tara".split()
LAST = "Adams Bose Costa Dutta Evans Fischer Gupta Haddad Iyer Jensen Khan Lopez Mehta Novak Okoye Patel Reed Shah Tan Wolf".split()
CITIES = "Leeds Lyon Porto Graz Ghent Turin Bergen Aarhus Krakow Malaga".split()
WEAK_PASSWORD = "Welcome123!"  # on purpose: one of the most common passwords


def default_settings(real_only: bool = False) -> Settings:
    """`real_only`: a place of its own, so that nothing the practice customers and attackers did is mixed with real traffic."""
    return Settings(state=ROOT / "runs" / "live" / "infra" if real_only else ROOT / "runs" / "infra", secrets_file=ROOT / "local" / "infra.json")


def prepare(settings: Settings, reset: bool = False) -> None:
    state = settings.state
    if not settings.secrets_file.exists():
        write_json(settings.secrets_file, {
            "network": secrets.token_urlsafe(32), "control": secrets.token_urlsafe(32), "service_credential": secrets.token_urlsafe(32),
            "decoy_api_key": "rk_live_" + secrets.token_hex(16),
            "customers": {f"customer{i:02d}": {"password": secrets.token_urlsafe(12), "totp": secrets.token_hex(10), "address": f"127.0.0.{10 + i}"}
                          for i in range(1, CUSTOMERS + 1)}})
    known = settings.secrets
    if "ingest" not in known:  # added in phase 2: the shipper's token for the SOC's collector
        write_json(settings.secrets_file, {**known, "ingest": secrets.token_urlsafe(32)})
        known = settings.secrets
    if reset:
        for part in ("portal", "records", "gateway", "logs", "shipper"):  # quarantined files stay: they are evidence
            shutil.rmtree(state / part, ignore_errors=True)
    (state / "logs").mkdir(parents=True, exist_ok=True)
    if not (state / "logs" / "generation").exists():  # new after every reset, so that new logs are never mistaken for old ones
        (state / "logs" / "generation").write_text(secrets.token_hex(6), encoding="utf-8")
    portal = state / "portal"
    if not (portal / "users.json").exists():
        users = {name: {**dict(zip(("salt", "hash"), hash_password(c["password"]))), "role": "customer", "customer": i, "totp": c["totp"]}
                 for i, (name, c) in enumerate(known["customers"].items(), 1)}
        users[WEAK_USER] = {**dict(zip(("salt", "hash"), hash_password(WEAK_PASSWORD))), "role": "staff", "customer": None, "totp": secrets.token_hex(10)}
        users["m.lee"] = {**dict(zip(("salt", "hash"), hash_password(secrets.token_urlsafe(16)))), "role": "staff", "customer": None,
                          "totp": secrets.token_hex(10)}
        users[DECOY_USER] = {**dict(zip(("salt", "hash"), hash_password(secrets.token_urlsafe(16)))), "role": "decoy", "customer": None,
                             "totp": secrets.token_hex(10)}
        write_json(portal / "users.json", users)
    if not (portal / "site").exists():
        shutil.copytree(KNOWN_GOOD, portal / "site")
    (portal / "uploads").mkdir(parents=True, exist_ok=True)
    if not (state / "records" / "customers.json").exists():
        rng = random.Random(7)
        write_json(state / "records" / "customers.json", [
            {"id": i, "name": f"{rng.choice(FIRST)} {rng.choice(LAST)}", "city": rng.choice(CITIES), "email": f"customer{i}@example.com",
             "orders": rng.randrange(0, 40), "card": f"**** **** **** {rng.randrange(1000, 9999)}"} for i in range(1, 501)])
    settings.save()


def customers(settings: Settings) -> dict[str, dict[str, str]]:
    return settings.secrets["customers"]


if __name__ == "__main__":
    prepare(default_settings())
    print(f"Prepared {default_settings().state}")
