"""The host sensor: watches the Portal's files, as file integrity monitoring does on a real server.

Every second it compares the served files and the uploads with what it saw before, and the served
files with the approved copy. It reports what was added, changed or removed, with each file's hash.
It also reports that it is alive, so a sensor that stops can be noticed.
"""

import time

from .common import HEARTBEAT, KNOWN_GOOD, Log, Settings, compare, settings_from_command_line, snapshot

EVERY = 1.0  # seconds between checks


class HostSensor:
    def __init__(self, settings: Settings):
        self.log = Log(settings, "host_sensor")
        self.folders = {"site": settings.state / "portal" / "site", "uploads": settings.state / "portal" / "uploads"}
        self.good = snapshot(KNOWN_GOOD)
        self.seen = {name: snapshot(folder) for name, folder in self.folders.items()}
        self.last_beat = 0.0
        drift = compare(self.seen["site"], self.good)
        if any(drift.values()):
            self.log("integrity_differs_at_start", **drift)

    def check(self) -> None:
        for name, folder in self.folders.items():
            now = snapshot(folder)
            change = compare(now, self.seen[name])
            for kind, paths in (("file_created", change["added"]), ("file_changed", change["changed"]), ("file_deleted", change["missing"])):
                for path in paths:
                    # approved: the file is now exactly as in the approved copy. in_approved_copy: the approved copy has this file at all.
                    self.log(kind, area=name, file=path, sha256=now.get(path, ""), approved=name == "site" and self.good.get(path) == now.get(path),
                             in_approved_copy=name == "site" and path in self.good)
            self.seen[name] = now
        if time.time() - self.last_beat >= HEARTBEAT:
            self.last_beat = time.time()
            drift = compare(self.seen["site"], self.good)
            self.log("heartbeat", files_watched=sum(map(len, self.seen.values())), site_matches_approved_copy=not any(drift.values()))


if __name__ == "__main__":
    sensor = HostSensor(settings_from_command_line())
    try:
        while True:
            sensor.check()
            time.sleep(EVERY)
    except KeyboardInterrupt:
        pass
