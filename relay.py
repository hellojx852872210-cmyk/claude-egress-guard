"""Per-App HTTPS CONNECT relay. No TLS decryption, no direct fallback."""
import os
import select
import socket
import socketserver
import subprocess
import threading
import time
from urllib.parse import urlsplit

from core import allowed_target

LSOF_LOCK = threading.Lock()


def loopback_client_pid(client_port, relay_port):
    """Return the PID holding the client side of 127.0.0.1:client_port -> 127.0.0.1:relay_port,
    or None if unverifiable. Fail-closed callers reject None."""
    try:
        with LSOF_LOCK:
            result = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-u', str(os.getuid()),
                                     f'-iTCP@127.0.0.1:{int(client_port)}', '-FpcnT'],
                                    capture_output=True, text=True, timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode not in (0, 1):
        return None
    pid = None
    expected = f'127.0.0.1:{int(client_port)}->127.0.0.1:{int(relay_port)}'
    for line in result.stdout.splitlines():
        if line.startswith('p') and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith('n') and line[1:] == expected and pid is not None:
            return pid
    return None


class Relay(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, event, upstream, port=0, peer_authorized=None):
        self.event = event
        self.upstream = upstream
        self.peer_authorized = peer_authorized
        self.stopping = threading.Event()
        # Egress pause: while the pinned exit cannot be verified, no tunnel may exist
        # (the App keeps running; the guard resumes once the exit is confirmed again).
        self.paused = threading.Event()
        # Code sessions keep many long-lived tunnels (57 + 7 App seen at once on
        # 2026-10-18 hit the old 64 cap and new requests were silently dropped).
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.connections = set()
        self.lock = threading.Lock()
        super().__init__(('127.0.0.1', port), Handler)

    @property
    def url(self):
        return f'http://127.0.0.1:{self.server_address[1]}'

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def drop_connections(self):
        with self.lock:
            connections = list(self.connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                connection.close()
            except OSError:
                pass

    def pause(self):
        self.paused.set()
        self.drop_connections()

    def resume(self):
        self.paused.clear()

    def stop(self):
        self.stopping.set()
        self.drop_connections()
        self.shutdown()
        self.server_close()


HTTP_METHODS = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}
# Plain http:// requests are re-sent in origin-form through a CONNECT tunnel to the
# validated target, so these never reach the origin and the upstream (mihomo) can
# not re-route by a client-chosen Host header.
HOP_HEADERS = {b'proxy-authorization', b'proxy-connection', b'connection', b'keep-alive', b'host'}
MAX_CONNECTIONS = 512  # each uses two sockets; the controller raises RLIMIT_NOFILE accordingly
HEADER_DEADLINE = 20  # seconds for the whole request head (slow clients cannot hold slots)


class Handler(socketserver.StreamRequestHandler):
    # Unbuffered: bytes a client sends right after its headers (request body, early
    # TLS data) must stay in the socket for the splice loop, not in a read buffer.
    rbufsize = 0

    def read_line(self, limit, deadline):
        """One header line, byte by byte, bounded by the whole-head deadline
        (a per-recv timeout alone lets a client drip bytes forever)."""
        line = bytearray()
        while len(line) < limit:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('request head deadline')
            self.connection.settimeout(left)
            byte = self.connection.recv(1)
            if not byte:
                break
            line += byte
            if byte == b'\n':
                break
        return bytes(line)

    def handle(self):
        relay = self.server
        if not relay.slots.acquire(blocking=False):
            relay.event('saturated', '')  # make a full relay visible instead of a silent reset
            try:
                self.connection.sendall(b'HTTP/1.1 503 Local relay busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
            return
        upstream = None
        if relay.paused.is_set():
            try:
                self.connection.sendall(b'HTTP/1.1 503 Egress paused by local app guard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
            relay.slots.release()
            return
        if relay.peer_authorized is not None:
            ok = False
            try:
                ok = bool(relay.peer_authorized(self.client_address[1]))
            except Exception:
                ok = False
            if not ok:
                relay.event('peer_rejected', str(self.client_address[1]))
                try:
                    self.connection.sendall(b'HTTP/1.1 403 Foreign process rejected by instance relay\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                except OSError:
                    pass
                relay.slots.release()
                return
        with relay.lock:
            relay.connections.add(self.connection)
        try:
            deadline = time.monotonic() + HEADER_DEADLINE
            # The whole request head (request line included) must arrive in time:
            # each read may only wait for what is left of the deadline.
            first = self.read_line(8193, deadline)
            if len(first) > 8192:
                return
            parts = first.decode('ascii', 'strict').strip().split()
            plain = (len(parts) == 3 and parts[0] in HTTP_METHODS and parts[1].lower().startswith('http://'))
            if len(parts) != 3 or parts[2] not in ('HTTP/1.1', 'HTTP/1.0') or not (parts[0] == 'CONNECT' or plain):
                self.wfile.write(b'HTTP/1.1 405 CONNECT or http:// proxy request required\r\nContent-Length: 0\r\n\r\n')
                return
            target = urlsplit(parts[1] if plain else '//' + parts[1])
            try:
                host, port = target.hostname or '', target.port or (80 if plain else None)
            except ValueError:
                host, port = '', None
            valid = not (target.username or target.password or
                         (not plain and (target.path or target.query or target.fragment)))
            if not valid or not allowed_target(host, port):
                relay.event('blocked', host if len(host) <= 253 else '<invalid>')
                self.wfile.write(b'HTTP/1.1 403 Blocked by local app guard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                return
            size, headers = len(first), []
            while size <= 16384:
                line = self.read_line(8193, deadline)
                size += len(line)
                if line in (b'\r\n', b'\n', b''):
                    break
                if not line.endswith(b'\n') or time.monotonic() > deadline:
                    return  # truncated/oversized header line or too slow: never forward a partial head
                headers.append(line)
            if size > 16384 or relay.stopping.is_set():
                return
            upstream = socket.create_connection(relay.upstream, timeout=5)
            with relay.lock:
                relay.connections.add(upstream)
            if plain:
                authority = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
                upstream.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode('ascii'))
                reply = b''
                while b'\r\n\r\n' not in reply and len(reply) < 16384:
                    chunk = upstream.recv(4096)
                    if not chunk:
                        break
                    reply += chunk
                status = reply.split(b'\r\n', 1)[0].split()
                if len(status) < 2 or status[1] != b'200':
                    self.wfile.write(b'HTTP/1.1 502 Upstream tunnel refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    return
                origin = (target.path or '/') + (('?' + target.query) if target.query else '')
                host_header = (f'[{host}]' if ':' in host else host) + ('' if port == 80 else f':{port}')
                kept = [line for line in headers if line.split(b':', 1)[0].strip().lower() not in HOP_HEADERS]
                upstream.sendall(f'{parts[0]} {origin} {parts[2]}\r\nHost: {host_header}\r\n'.encode('ascii')
                                 + b''.join(kept) + b'Connection: close\r\n\r\n')
                leftover = reply.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in reply else b''
                if leftover:
                    self.connection.sendall(leftover)
            else:
                # Do not forward arbitrary proxy authorization or other headers.
                authority = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
                # Ask in the client's HTTP version: the upstream answers in kind, and
                # macOS nc (ssh ProxyCommand) rejects a 1.1 reply to its 1.0 request.
                upstream.sendall(f'CONNECT {authority} {parts[2]}\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n'.encode('ascii'))
            relay.event('connected', host)
            self.connection.settimeout(None)
            upstream.settimeout(None)
            while not relay.stopping.is_set():
                ready, _, _ = select.select([self.connection, upstream], [], [], 1)
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is self.connection else self.connection).sendall(data)
        except (OSError, ValueError, UnicodeError):
            return
        finally:
            with relay.lock:
                relay.connections.discard(self.connection)
                if upstream:
                    relay.connections.discard(upstream)
            if upstream:
                upstream.close()
            relay.slots.release()
