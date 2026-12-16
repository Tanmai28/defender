"""Normal customers: real requests through the gateway, each customer from an address of their own.

They give the SOC ordinary behavior to learn, and real users it must not block. They are people, not a loop:

- Each has a browser of their own, and keeps to hours of their own (four overlapping shifts cover the day, by this
  computer's clock). Now and then one turns up outside those hours.
- They sign in with their own passwords and, when the second step is asked for, with codes from their own sign-in
  app. Now and then one mistypes a password. Rarely one has forgotten it and tries many times before getting it right.
- After signing in some look at Help, and some send a document: an invoice, a delivery note, a photo.
- A few also have a second device, a phone on another address, and use it once in a while. The first time is a
  sign-in from a place the SOC has never seen for that account.

Everything they send is an ordinary request. What the SOC makes of it is the SOC's own work.
"""

import http.client
import random
import struct
import threading
import time
import zlib
from http.cookies import SimpleCookie
from urllib.parse import urlencode

from .common import HOST, Settings, settings_from_command_line, totp

WORKERS = 3
ODD_HOURS = 0.003     # share of visits that come from a customer outside their usual hours
SECOND_DEVICE = 0.03  # share of the visits of a customer who has a second device that come from it
FORGETS = 0.004       # share of visits in which a customer has forgotten the password
SETTLED = 15 * 60     # seconds a customer has been coming before they can forget the password: the SOC knows them by then
SENDS = 0.2           # share of visits in which a customer sends a document
SHIFTS = ((6, 15), (9, 18), (13, 22), (21, 6))  # hours of the day, from and up to; together they cover all 24

AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
BROWSERS = (
    AGENT,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)
PHONES = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
)


def picture() -> bytes:
    """A tiny real PNG picture: one grey pixel."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    start = bytes((0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))  # every PNG file begins with these
    return (start + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes((0, 128))))
            + chunk(b"IEND", b""))


PNG = picture()
# What customers send. Made up, like the customers.
DOCUMENTS = ("invoice", ".pdf"), ("delivery-note", ".pdf"), ("order-form", ".txt"), ("damage-photo", ".png")


def second_address(address: str) -> str | None:
    """The address of a customer's second device: the same, with 100 added to its last number."""
    head, _, last = address.rpartition(".")
    return f"{head}.{int(last) + 100}" if last.isdecimal() and int(last) + 100 <= 254 else None


def document(name: str, rng: random.Random) -> tuple[str, bytes]:
    """A file name and content. Each customer has four file names, so the Portal's upload folder stays small."""
    kind, suffix = rng.choice(DOCUMENTS)
    order = rng.randrange(10_000, 99_999)
    if suffix == ".png":
        data = PNG
    elif suffix == ".pdf":
        data = f"%PDF-1.4\n% Northwind {kind} for order {order}, sent by {name}\n%%EOF\n".encode()
    else:
        data = f"Northwind {kind}\nOrder {order}\nCustomer {name}\n".encode()
    return f"{kind}-{name}{suffix}", data


class Customer:
    def __init__(self, settings: Settings, name: str, secrets: dict[str, str]):
        self.port, self.name, self.secrets = settings.ports["gateway"], name, secrets
        number = int("".join(c for c in name if c.isdecimal()) or 0)
        self.home, self.browser, self.shift = secrets["address"], BROWSERS[number % len(BROWSERS)], SHIFTS[number % len(SHIFTS)]
        # Every third customer also has a phone, on another address and with a browser of its own.
        self.device = second_address(self.home) if number % 3 == 0 else None
        self.phone = PHONES[number % len(PHONES)]
        self.jars: dict[bool, dict[str, str]] = {False: {}, True: {}}  # the cookies of each device
        self.away, self.visits, self.first = False, 0, 0.0
        self.busy = threading.Lock()  # one visit at a time: a customer is one person

    def at_usual_hours(self, hour: int) -> bool:
        start, end = self.shift
        return start <= hour < end if start < end else hour >= start or hour < end

    def ask(self, method: str, path: str, form: dict[str, str] | None = None, body: bytes | None = None, kind: str = "") -> tuple[int, str]:
        cookies = self.jars[self.away]
        link = http.client.HTTPConnection(HOST, self.port, timeout=10, source_address=(self.device if self.away else self.home, 0))
        headers = {"User-Agent": self.phone if self.away else self.browser, "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())}
        if form is not None:
            body, kind = urlencode(form).encode(), "application/x-www-form-urlencoded"
        if body is not None:
            headers["Content-Type"] = kind
        try:
            link.request(method, path, body, headers)
            reply = link.getresponse()
            reply.read()
            for line in reply.headers.get_all("Set-Cookie") or []:
                for key, morsel in SimpleCookie(line).items():
                    if morsel.value:
                        cookies[key] = morsel.value
                    else:
                        cookies.pop(key, None)
            return reply.status, reply.getheader("Location", "")
        finally:
            link.close()

    def sign_in(self, pause: float) -> bool:
        status, where = self.ask("POST", "/login", {"username": self.name, "password": self.secrets["password"]})
        if where == "/second-step":
            time.sleep(pause * 2)
            self.ask("GET", "/second-step")
            status, where = self.ask("POST", "/second-step", {"code": totp(self.secrets["totp"])})
        return where == "/account"

    def visit(self, rng: random.Random, pause: float, away: bool = False) -> None:
        """One visit: look at the start page, sign in, look at the account, perhaps read Help or send a document, sign out."""
        self.away = away and self.device is not None
        for path in ("/", "/static/style.css", "/static/app.js", "/login"):
            self.ask("GET", path)
            time.sleep(pause * rng.random())
        if rng.random() < 0.05:  # a typo
            self.ask("POST", "/login", {"username": self.name, "password": self.secrets["password"][:-1]})
            time.sleep(pause)
        if not self.sign_in(pause):
            return  # locked, blocked or the service is away: a customer gives up for now
        self.visits, self.first = self.visits + 1, self.first or time.time()
        time.sleep(pause * rng.random())
        self.ask("GET", "/account")
        what = rng.random()
        if what < SENDS:
            self.send_document(rng, pause)
        elif what < SENDS + 0.25:
            time.sleep(pause * rng.random())
            self.ask("GET", "/help")
        time.sleep(pause * rng.random())
        self.ask("GET", "/logout")

    def send_document(self, rng: random.Random, pause: float) -> int:
        self.ask("GET", "/upload")
        time.sleep(pause * (1 + rng.random()))  # choosing the file
        filename, data = document(self.name, rng)
        boundary = f"----northwind{rng.getrandbits(64):016x}"
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        status, _ = self.ask("POST", "/upload", body=body, kind=f"multipart/form-data; boundary={boundary}")
        time.sleep(pause * rng.random())
        self.ask("GET", "/account")
        return status

    def forgets_password(self, rng: random.Random, pause: float) -> None:
        """Tries what the password might have been, many times, from the usual place, and then remembers it."""
        self.away = False
        self.ask("GET", "/login")
        real = self.secrets["password"]
        for _ in range(rng.randint(8, 10)):
            guess = real[:-2] + "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(rng.randint(1, 3)))
            self.ask("POST", "/login", {"username": self.name, "password": guess if guess != real else real + "1"})
            time.sleep(pause * (0.3 + rng.random()))
        if self.sign_in(pause):
            self.ask("GET", "/account")
            self.ask("GET", "/logout")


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

    def choose(self, hour: int) -> Customer:
        """Mostly someone whose hours these are; now and then someone at an hour they never keep."""
        usual = [c for c in self.customers if c.at_usual_hours(hour)]
        others = [c for c in self.customers if not c.at_usual_hours(hour)]
        return self.rng.choice(others) if others and (not usual or self.rng.random() < ODD_HOURS) else self.rng.choice(usual)

    def once(self) -> None:
        customer, what = self.choose(time.localtime().tm_hour), self.rng.random()
        if not customer.busy.acquire(blocking=False):
            return
        try:
            if what < FORGETS and customer.visits >= 2 and time.time() - customer.first >= SETTLED:
                customer.forgets_password(self.rng, self.pause)
            elif customer.device and what < FORGETS + SECOND_DEVICE:
                customer.visit(self.rng, self.pause, away=True)
            else:
                customer.visit(self.rng, self.pause)
        finally:
            customer.busy.release()

    def _work(self) -> None:
        while not self.stopped.is_set():
            try:
                self.once()
            except OSError:
                pass  # the gateway refused, is busy or is restarting; a customer just tries again later
            # Each customer comes about as often at any hour; when few keep these hours, the Portal is quieter.
            few = len(self.customers) / max(1, sum(c.at_usual_hours(time.localtime().tm_hour) for c in self.customers))
            self.stopped.wait(self.pause * (1 + 3 * self.rng.random()) * min(few, 4))


if __name__ == "__main__":
    traffic = Traffic(settings_from_command_line())
    traffic.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        traffic.stop()
