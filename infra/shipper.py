"""The log shipper: sends every sensor's log to the SOC's collector, as a log forwarder does.

It reads each log from where it stopped, sends only complete lines, and moves on only after the SOC
confirms them. So nothing is lost while the SOC is down, and each event carries an id that lets the
SOC store it once, even if a confirmation is lost and the shipper sends it again.
"""

import http.client
import json
import time
from pathlib import Path
from typing import Any

from .common import HEARTBEAT, HOST, Log, Settings, read_json, settings_from_command_line, write_json

BATCH = 500          # events in one delivery
READ = 2_000_000     # bytes read from one log at a time
EVERY = 0.25         # seconds between rounds: an attack at machine speed leaves little time


class Delivery(Exception):
    """The collector did not confirm a delivery."""


class Shipper:
    def __init__(self, settings: Settings):
        self.logs, self.port = settings.state / "logs", settings.ports["collector"]
        self.offsets_file = settings.state / "shipper" / "offsets.json"
        self.offsets: dict[str, int] = read_json(self.offsets_file, {})
        self.token = settings.secrets["ingest"]
        self.log = Log(settings, "shipper")
        self.failing, self.last_beat, self.sent = False, 0.0, 0

    @property
    def generation(self) -> str:
        return (self.logs / "generation").read_text(encoding="utf-8").strip()

    def once(self) -> int:
        """Send what is new in every log. Returns how many events the collector confirmed."""
        generation, confirmed = self.generation, 0
        for file in sorted(self.logs.glob("*.jsonl")):
            key = f"{generation}/{file.name}"
            while True:
                start = self.offsets.get(key, 0)
                events, end = self._read(file, key, start)
                if end == start:
                    break
                if events:
                    self._deliver(events)
                    confirmed += len(events)
                self.offsets[key] = end
                write_json(self.offsets_file, self.offsets)
        return confirmed

    def _read(self, file: Path, key: str, start: int) -> tuple[list[dict[str, Any]], int]:
        """Up to BATCH complete lines from `start`, and where they end. A line still being written waits for the next round."""
        with file.open("rb") as source:
            source.seek(start)
            chunk = source.read(READ)
        events, position = [], start
        for line in chunk.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                break
            try:
                event = json.loads(line)
            except ValueError:
                event = None
            if isinstance(event, dict):
                events.append({**event, "uid": f"{key}/{position}"})
            position += len(line)
            if len(events) >= BATCH:
                break
        return events, position

    def _deliver(self, events: list[dict[str, Any]]) -> None:
        link = http.client.HTTPConnection(HOST, self.port, timeout=15)
        try:
            link.request("POST", "/collect", json.dumps({"events": events}),
                         {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
            reply = link.getresponse()
            reply.read()
        except OSError as e:
            raise Delivery(f"the collector could not be reached ({type(e).__name__})") from None
        finally:
            link.close()
        if reply.status != 200:
            raise Delivery(f"the collector answered {reply.status}")

    def round(self) -> None:
        """One round: send, and report a change between working and failing once, not every second."""
        try:
            self.sent += self.once()
            if self.failing:
                self.failing = False
                self.log("delivery_restored")
        except Delivery as e:
            if not self.failing:
                self.failing = True
                self.log("delivery_failed", reason=str(e))
        if time.time() - self.last_beat >= HEARTBEAT:
            self.last_beat = time.time()
            self.log("heartbeat", delivered=self.sent, delivering=not self.failing)


if __name__ == "__main__":
    shipper = Shipper(settings_from_command_line())
    try:
        while True:
            shipper.round()
            time.sleep(2 if shipper.failing else EVERY)  # while the SOC is down, try less often
    except KeyboardInterrupt:
        pass
