# core/fifo_worker.py
"""FIFO reader worker for processing firewall commands.

Sparta reports arrive as AF_UNIX datagrams. The receive thread only parses
and queues them; one writer thread stores them in the durable report spool
(core.report_spool) in arrival order, and the spool worker delivers them to
the panel. Nothing on this path waits for the panel.
"""
import os
import threading
import time
import socket
from queue import Queue, Full, Empty
from typing import Dict, List, Optional
from core import report_spool
import config


def parse_ttl_seconds(raw) -> int:
    """Parse Sparta TTL values like '600', '600s', '1h' into seconds."""
    if raw is None:
        return int(config.DEFAULT_BLOCK_DURATION)
    text = str(raw).strip().lower()
    if not text:
        return int(config.DEFAULT_BLOCK_DURATION)
    mult = 1
    if text.endswith("ms"):
        try:
            return max(1, int(text[:-2]) // 1000)
        except ValueError:
            return int(config.DEFAULT_BLOCK_DURATION)
    if text.endswith("s"):
        text = text[:-1]
    elif text.endswith("m"):
        text = text[:-1]
        mult = 60
    elif text.endswith("h"):
        text = text[:-1]
        mult = 3600
    try:
        return max(1, int(float(text) * mult))
    except (TypeError, ValueError):
        return int(config.DEFAULT_BLOCK_DURATION)


def parse_fifo_message(raw_data: str) -> List[Dict[str, str]]:
    """Parses raw FIFO data into command dictionaries."""
    commands = []
    current_command = {}
    
    for line in raw_data.split('\n'):
        line = line.strip()
        if not line:
            continue
            
        if ':' in line:
            key, value = line.split(':', 1)
            key = key.strip().lower()
            value = value.strip()
            
            if key == 'command':
                if current_command:
                    commands.append(current_command)
                current_command = {'command': value}
            else:
                current_command[key] = value
    
    if current_command:
        commands.append(current_command)
    
    return commands

_inbox = Queue(maxsize=50000)
_dgram_drop_count = 0
_critical_drop_count = 0
_CRITICAL_COMMANDS = {"report_license", "report_protection", "report_attack"}
_WRITE_BATCH = 500
_WRITE_RETRIES = 30
_CRITICAL_PUT_TIMEOUT = 5


def _log_field(value) -> str:
    """Cython's fast %s join segfaults on None. Always hand it a real str."""
    if value is None:
        return ""
    return str(value)


_OPTIONAL_ALERT_FIELDS = (
    "class",
    "state",
    "mode",
    "rate",
    "enter",
    "exit",
    "peak",
    "why",
    "source",
    "classes",
)


def _copy_optional_alert_fields(cmd: Dict[str, str], payload: Dict[str, str]) -> None:
    """Pass through adaptive/classic detail fields when present on the wire."""
    for key in _OPTIONAL_ALERT_FIELDS:
        val = cmd.get(key)
        if val is not None and str(val) != "":
            payload[key] = str(val)


def build_report(cmd: Dict[str, str]) -> Optional[Dict[str, str]]:
    """Sparta command -> /report_xdp payload (token is added by the spool at send time).

    `time` is the event time from Sparta; when Sparta sent none, the time the
    datagram was received.
    """
    command = cmd.get('command')
    event_time = cmd.get('time') or _log_field(cmd.get('_received_at'))
    if command == 'report_license':
        return {
            'req_id': str(cmd.get('req_id', '')),
            'time': event_time,
            'command': 'report_license',
            'data': str(cmd.get('data', 'unknown')),
        }
    if command in ('report_protection', 'report_attack'):
        payload = {
            'time': event_time,
            'command': command,
            'data': str(cmd.get('data', 'unknown')),
            'req_id': str(cmd.get('req_id', '')),
        }
        _copy_optional_alert_fields(cmd, payload)
        return payload
    if command == 'report_block_ip':
        payload = {
            'time': event_time,
            'command': 'report_block_ip',
            'ip': str(cmd.get('ip', 'unknown')),
            'ttl': str(parse_ttl_seconds(cmd.get('ttl'))),
            'attack_type': str(cmd.get('attack_type', 'unknown')),
            'req_id': str(cmd.get('req_id', '')),
        }
        _copy_optional_alert_fields(cmd, payload)
        # L4 blocks stay in Sparta only — no Redis temporaryblacklist bridge to Athens.
        return payload
    print(f"[API_PARSER] Unknown command: {command}")
    return None


def _store(payloads: List[Dict[str, str]]) -> None:
    """Write one batch to the spool, retrying while the disk is unavailable."""
    for attempt in range(1, _WRITE_RETRIES + 1):
        try:
            report_spool.get_spool().enqueue_many(report_spool.ENDPOINT_XDP, payloads)
            return
        except Exception as e:
            print(
                "[API_PARSER] spool write failed events="
                + str(len(payloads))
                + " attempt="
                + str(attempt)
                + " error="
                + str(e),
                flush=True,
            )
            time.sleep(1)
    for payload in payloads:
        print(f"[API_PARSER] ERROR report lost (spool unwritable): {payload}", flush=True)


def _spool_writer() -> None:
    """Single writer so the spool keeps Sparta's arrival order."""
    while True:
        cmds = [_inbox.get()]
        while len(cmds) < _WRITE_BATCH:
            try:
                cmds.append(_inbox.get_nowait())
            except Empty:
                break
        payloads = []
        bulk = 0
        for cmd in cmds:
            # report_block_ip arrives at thousands/s during an attack; a
            # flushed log line per command throttles this single writer.
            if isinstance(cmd, dict) and cmd.get("command") == "report_block_ip":
                bulk += 1
            else:
                print(f"[API_PARSER] Processing command: {cmd}")
            try:
                payload = build_report(cmd)
            except Exception as e:
                print(f"[API_PARSER] Error processing command {cmd}: {str(e)}")
                continue
            if payload is not None:
                payloads.append(payload)
        if bulk:
            print(f"[API_PARSER] Processing {bulk} report_block_ip command(s)")
        if payloads:
            _store(payloads)


def fifo_reader_thread():
    """AF_UNIX datagram listener for firewall commands."""
    global _dgram_drop_count, _critical_drop_count

    # A bind failure used to kill this thread silently, stopping all L4 reports.
    while True:
        try:
            if os.path.exists(config.UNIX_DGRAM_PATH):
                os.unlink(config.UNIX_DGRAM_PATH)
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            except OSError as e:
                print(f"[API_PARSER] Failed to set SO_RCVBUF: {e}")
            sock.bind(config.UNIX_DGRAM_PATH)
            # Only sparta (root) sends here; anyone else could forge block reports.
            os.chmod(config.UNIX_DGRAM_PATH, 0o600)
            break
        except OSError as e:
            print(f"[API_PARSER] AF_UNIX DGRAM bind failed: {e}; retrying in 5s", flush=True)
            time.sleep(5)
    print(f"[API_PARSER] AF_UNIX DGRAM listening at {config.UNIX_DGRAM_PATH}")

    threading.Thread(target=_spool_writer, daemon=True, name="report_spool_writer").start()

    while True:
        try:
            raw_bytes = sock.recv(65535)
            if not raw_bytes:
                continue
            received_at = str(int(time.time()))
            raw = raw_bytes.decode("utf-8", errors="replace").strip()
            if not raw:
                continue
            for cmd in parse_fifo_message(raw):
                cmd["_received_at"] = received_at
                critical = cmd.get("command") in _CRITICAL_COMMANDS
                try:
                    if critical:
                        _inbox.put(cmd, timeout=_CRITICAL_PUT_TIMEOUT)
                    else:
                        _inbox.put_nowait(cmd)
                except Full:
                    if critical:
                        _critical_drop_count += 1
                        print(
                            "[API_PARSER] ERROR command inbox full, dropping command="
                            + _log_field(cmd.get("command"))
                            + " data="
                            + _log_field(cmd.get("data"))
                            + " req_id="
                            + _log_field(cmd.get("req_id"))
                            + " dropped="
                            + str(_critical_drop_count),
                            flush=True,
                        )
                    else:
                        _dgram_drop_count += 1
                        if (_dgram_drop_count % 100) == 1:
                            print(f"[API_PARSER] Command queue full, dropping commands (dropped={_dgram_drop_count})")
        except Exception as e:
            print(f"[API_PARSER] AF_UNIX DGRAM error: {e}; retrying in 1s")
            time.sleep(1)

def start_fifo_listener():
    """Start the FIFO reader thread."""
    thread = threading.Thread(target=fifo_reader_thread, daemon=True)
    thread.start()
    return thread
