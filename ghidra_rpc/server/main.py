"""Local transport server for ghidra-rpc.

Accepts newline-delimited JSON requests and dispatches to tool handlers.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Any

from ghidra_rpc.session import Session
from ghidra_rpc import transport
from ghidra_rpc.server import activity

logger = logging.getLogger("ghidra-rpc.server")

# Command registry: maps command name -> handler(ctx, args) -> result dict
_HANDLERS: dict[str, Any] = {}

# Global lock that serialises all command handler invocations.  Ghidra's
# transaction machinery is not safe for concurrent writes from different
# threads — overlapping startTransaction/endTransaction calls on the same
# program cause "No transaction is open" or "Transaction not found" errors.
# Serialising at the handler level is cheap (the daemon is I/O-bound) and
# eliminates the race entirely.
_HANDLER_LOCK = threading.Lock()

# Seconds a stopping daemon waits for the running command before closing the
# project anyway.  Below daemon.STOP_TIMEOUT, to leave time for saving.
_DRAIN_TIMEOUT = 90.0


def register_handler(cmd: str, handler):
    """Register a command handler function."""
    _HANDLERS[cmd] = handler


def _handle_connection(
    conn: socket.socket,
    ctx: Any,
    shutdown_event: threading.Event,
    session: Session,
    auth_token: str | None,
    in_flight: set[threading.Thread],
):
    """Handle a single client connection: read request, dispatch, send response.

    The thread is in *in_flight* from before it waits for the handler lock
    until its response is sent, so a stopping server can wait for it.
    """
    try:
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                return
            buf += chunk

        line = buf.decode("utf-8").strip()
        if not line:
            return

        try:
            request = json.loads(line)
        except json.JSONDecodeError as e:
            response = {
                "id": None,
                "ok": False,
                "error": "InvalidJSON",
                "message": f"Malformed JSON: {e}",
            }
            conn.sendall((json.dumps(response) + "\n").encode())
            return

        req_id = request.get("id", str(uuid.uuid4()))
        cmd = request.get("cmd", "")
        args = request.get("args", {})

        request_token = request.get("auth")
        if auth_token is not None and (
            not isinstance(request_token, str)
            or not secrets.compare_digest(request_token, auth_token)
        ):
            response = {
                "id": req_id,
                "ok": False,
                "error": "Unauthorized",
                "message": "Invalid daemon authentication token",
            }
            conn.sendall((json.dumps(response) + "\n").encode())
            return

        # Built-in commands
        if cmd == "ping":
            response = {
                "id": req_id,
                "ok": True,
                "result": {
                    "status":      "alive",
                    "project_gpr": str(session.project_gpr),
                    "mode":        session.mode,
                    "pid":         os.getpid(),
                    # The command holding the handler lock, if any (ping
                    # itself never takes it).
                    "busy":        activity.snapshot(),
                },
            }
        elif cmd == "stop":
            response = {"id": req_id, "ok": True,
                        "result": {"status": "stopping", "pid": os.getpid()}}
            conn.sendall((json.dumps(response) + "\n").encode())
            shutdown_event.set()
            return
        elif cmd in _HANDLERS:
            # Join in_flight before looking at the shutdown event (which
            # run_server sets before looking at in_flight), so no handler can
            # start once the server considers itself drained.
            in_flight.add(threading.current_thread())
            try:
                activity.wait_start()
                with _HANDLER_LOCK:
                    activity.begin(cmd, args)
                    try:
                        if shutdown_event.is_set():
                            raise activity.DaemonStopping(
                                f"The daemon is stopping; '{cmd}' was not run.")
                        result = _HANDLERS[cmd](ctx, args)
                    finally:
                        activity.end()
                response = {"id": req_id, "ok": True, "result": result}
            except Exception as e:
                error_type = type(e).__name__
                response = {
                    "id": req_id,
                    "ok": False,
                    "error": error_type,
                    "message": str(e),
                }
                logger.error(f"Error handling '{cmd}': {e}", exc_info=True)
        else:
            response = {
                "id": req_id,
                "ok": False,
                "error": "UnknownCommand",
                "message": f"Unknown command: {cmd}. Available: {sorted(list(_HANDLERS.keys()) + ['ping', 'stop'])}",
            }

        conn.sendall((json.dumps(response) + "\n").encode())

    except Exception as e:
        logger.error(f"Connection handler error: {e}", exc_info=True)
    finally:
        conn.close()
        in_flight.discard(threading.current_thread())


def run_server(session: Session, ctx: Any) -> None:
    """Run the RPC server on the platform's local transport.

    Blocks until a 'stop' command is received or the process is interrupted,
    and then until the running command has finished (at most
    ``_DRAIN_TIMEOUT`` seconds): the caller closes the programs next.
    """
    # Configure logging so tool handlers' messages are visible
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(asctime)s %(name)s %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    # Register tool handlers
    from ghidra_rpc.server.tools import register_all_tools
    register_all_tools()

    sock_path = session.socket_path

    server_sock, auth_token = transport.listen(sock_path)
    server_sock.settimeout(1.0)  # Allow periodic checking of shutdown event

    shutdown_event = threading.Event()
    activity.set_stop_event(shutdown_event)
    in_flight: set[threading.Thread] = set()

    def serve_while(condition) -> None:
        while condition():
            try:
                conn, _ = server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            # Handle each connection in a thread so the server stays responsive
            t = threading.Thread(
                target=_handle_connection,
                args=(conn, ctx, shutdown_event, session, auth_token, in_flight),
                daemon=True,
            )
            t.start()

    logger.info(f"ghidra-rpc server listening on {sock_path}")

    try:
        try:
            serve_while(lambda: not shutdown_event.is_set())
        except KeyboardInterrupt:  # a second Ctrl+C skips the wait below
            logger.info("Interrupted; shutting down.")
        shutdown_event.set()

        # Keep answering (ping, and refusals) until the running command ends.
        if in_flight:
            logger.info("Waiting for the running command to finish: %s", activity.snapshot())
            server_sock.settimeout(0.1)
            deadline = time.monotonic() + _DRAIN_TIMEOUT
            serve_while(lambda: in_flight and time.monotonic() < deadline)
            if in_flight:
                logger.warning("Command still running after %.0f s; shutting down anyway: %s",
                               _DRAIN_TIMEOUT, activity.snapshot())
    finally:
        server_sock.close()
        transport.remove_endpoint(sock_path)
        logger.info("Server shut down.")
