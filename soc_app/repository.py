"""The team as it is now: the hand-written agents, plus every agent that the factory's agents created.

A created agent is kept in a file with why it was needed, who asked and when, so its origin can always be shown.
Files can be edited, so each created agent is checked against the policy gate again at every start.
"""

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_factory.factory import extend_team
from soc_factory.gate import check_specs
from soc_factory.models import AgentSpec, Charter, Specialist


class Repository:
    def __init__(self, charter: Charter, specs: list[AgentSpec], file: Path):
        self._original, self._file, self._lock = (charter, specs), file, threading.Lock()
        self.charter, self.specs = charter, specs
        self.created: list[dict[str, Any]] = []
        if file.exists():
            try:
                for entry in json.loads(file.read_text(encoding="utf-8")):
                    self._join(entry)
            except (ValueError, KeyError, TypeError):
                pass  # a damaged or outdated file must not stop the application

    def _join(self, entry: dict[str, Any]) -> None:
        spec = AgentSpec.model_validate(entry["spec"])
        plan = Specialist(name=spec.name, title=spec.title, mission=spec.mission, supports=entry["supports"])
        charter, team, issues = extend_team(self.charter, self.specs, plan)
        team = [spec if s.name == spec.name else s for s in team]
        if issues or (issues := check_specs(team, charter)):
            raise ValueError(" ".join(issues))
        self.charter, self.specs = charter, team
        self.created.append(entry)

    def _save(self) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._file.write_text(json.dumps(self.created, indent=2), encoding="utf-8")

    def add(self, spec: AgentSpec, supports: str, need: str, requested_by: str, gap: str = "", models: dict[str, str] | None = None) -> None:
        """`gap` is the id of the gap the Supervisor found, if that is why the agent exists. `models` says which AI model wrote and reviewed it."""
        with self._lock:
            self._join({"spec": spec.model_dump(), "supports": supports, "need": need, "requested_by": requested_by, "gap": gap,
                        "models": models or {}, "time": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            self._save()

    def for_gap(self, gap: str) -> AgentSpec | None:
        name = next((e["spec"]["name"] for e in self.created if gap and e.get("gap") == gap), None)
        return next((s for s in self.specs if s.name == name), None)

    def retire(self, name: str) -> bool:
        """Only created agents can leave. The original team stays complete."""
        with self._lock:
            keep = [e for e in self.created if e["spec"]["name"] != name]
            if len(keep) == len(self.created):
                return False
            self.charter, self.specs = self._original
            self.created = []
            for entry in keep:
                self._join(entry)
            self._save()
            return True
