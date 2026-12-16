"""Decoy ports: listeners where no real service runs. Nobody legitimate connects to them, so any
connection is a sign that someone is scanning. Each one answers with a short greeting, like the
service it imitates, then hangs up. Nothing sent to it is kept, only its size.
"""

import socket
import threading
import time

from .common import Log, Settings, beat, settings_from_command_line

GREETING = {"SSH": b"SSH-2.0-OpenSSH_8.9p1\r\n", "Telnet": b"login: ", "VNC": b"RFB 003.008\n", "Redis": b"-NOAUTH Authentication required.\r\n"}


class Decoys:
    def __init__(self, settings: Settings):
        self.log, self.sockets = Log(settings, "decoys"), []
        for port, service in settings.decoy_ports.items():
            listener = socket.socket()
            try:
                listener.bind((settings.public_host, port))
                listener.listen(16)
            except OSError:
                listener.close()
                self.log("decoy_port_unavailable", port=port, service=service)  # another program uses it; the others still work
                continue
            self.sockets.append((listener, port, service))
            self.log("decoy_port_ready", port=port, service=service)

    def start(self) -> None:
        self.open = True
        beat(self.log, lambda: self.open)
        for listener, port, service in self.sockets:
            threading.Thread(target=self._accept, args=(listener, port, service), daemon=True).start()

    def _accept(self, listener: socket.socket, port: int, service: str) -> None:
        while True:
            try:
                connection, (address, _) = listener.accept()
            except OSError:
                return
            threading.Thread(target=self._talk, args=(connection, address, port, service), daemon=True).start()

    def _talk(self, connection: socket.socket, address: str, port: int, service: str) -> None:
        received = 0
        try:
            connection.settimeout(2)
            connection.sendall(GREETING.get(service, b""))
            received = len(connection.recv(256))
        except OSError:
            pass
        finally:
            connection.close()
        self.log("decoy_port_touched", port=port, service=service, client_address=address, bytes_received=received)

    def close(self) -> None:
        self.open = False
        for listener, _, _ in self.sockets:
            listener.close()


if __name__ == "__main__":
    decoys = Decoys(settings_from_command_line())
    decoys.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        decoys.close()
