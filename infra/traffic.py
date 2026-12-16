"""Normal customers: real requests through the gateway, each customer from an address of their own.

They give the SOC ordinary behavior to learn, and real users it must not block. They sign in with
their own passwords and, when the second step is on, with codes from their own sign-in app. Now and
then one mistypes a password, as people do.
"""

import http.client
import random
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import urlencode

from .common import HOST, Settings, settings_from_command_line, totp

WORKERS = 3
AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


class Customer:
    def __init__(self, settings: Settings, name: str, secrets: dict[str, str]):
        self.port, self.name, self.secrets, self.cookies = settings.ports["gateway"], name, secrets, {}

    def ask(self, method: str, path: str, form: dict[str, str] | None = None) -> tuple[int, str]:
        link = http.client.HTTPConnection(HOST, self.port, timeout=10, source_address=(self.secrets["address"], 0))
        headers = {"User-Agent": AGENT, "Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())}
        body = urlencode(form) if form is not None else None
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            link.request(method, path, body, headers)
            reply = link.getresponse()
            reply.read()
            for line in reply.headers.get_all("Set-Cookie") or []:
                for key, morsel in SimpleCookie(line).items():
                    if morsel.value:
                        self.cookies[key] = morsel.value
                    else:
                        self.cookies.pop(key, None)
            return reply.status, reply.getheader("Location", "")
        finally:
            link.close()

    def visit(self, rng: random.Random, pause: float) -> None:
        for path in ("/", "/static/style.css", "/static/app.js", "/login"):
            self.ask("GET", path)
            time.sleep(pause * rng.random())
        if rng.random() < 0.05:  # a typo
            self.ask("POST", "/login", {"username": self.name, "password": self.secrets["password"][:-1]})
            time.sleep(pause)
        status, where = self.ask("POST", "/login", {"username": self.name, "password": self.secrets["password"]})
        if where == "/second-step":
            time.sleep(pause * 2)
            self.ask("GET", "/second-step")
            self.ask("POST", "/second-step", {"code": totp(self.secrets["totp"])})
        for path in ("/account", *(["/help"] if rng.random() < 0.3 else []), "/logout"):
            time.sleep(pause * rng.random())
            self.ask("GET", path)


class Traffic:
    def __init__(self, settings: Settings, pause: float = 1.0, seed: int | None = None):
        known = settings.secrets["customers"]
        self.customers = [Customer(settings, name, s) for name, s in known.items()]
        self.pause, self.rng, self.stopped = pause, random.Random(seed), threading.Event()

    def start(self) -> None:
        for _ in range(WORKERS):
            threading.Thread(target=self._work, daemon=True).start()

    def stop(self) -> None:
        self.stopped.set()

    def _work(self) -> None:
        while not self.stopped.is_set():
            try:
                self.rng.choice(self.customers).visit(self.rng, self.pause)
            except OSError:
                pass  # the gateway refused, is busy or is restarting; a customer just tries again later
            self.stopped.wait(self.pause * (1 + 3 * self.rng.random()))


if __name__ == "__main__":
    traffic = Traffic(settings_from_command_line())
    traffic.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        traffic.stop()
