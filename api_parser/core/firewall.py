# core/firewall.py
"""L4 firewall service operations."""
import os
import re
import subprocess
from typing import Dict, Optional

def parse_cli_output(output: str) -> Dict[str, str]:
    """Parse CLI output where first line is status."""
    lines = output.strip().splitlines()
    if not lines:
        return {'status': 'error', 'message': 'Empty response from command'}

    first = lines[0].strip().split(':', 1)[0].lower()
    if first == 'ok':
        status = 'success'
    elif first == 'failed':
        status = 'error'
    else:
        return {'status': 'error', 'message': 'Unexpected response format'}

    message = '\n'.join(lines[1:]) if len(lines) > 1 else ''
    return {'status': status, 'message': message}

def execute_cli_command(command_args: list) -> Dict[str, str]:
    """Execute CLI command and return parsed result."""
    try:
        result = subprocess.run(
            command_args,
            capture_output=True,
            text=True,
            check=False,
            timeout=30
        )
        output = result.stdout.strip()
        if not output:
            if result.returncode == 0:
                return {'status': 'success', 'message': ''}
            error_msg = result.stderr.strip() or 'Command failed with no output'
            return {'status': 'error', 'message': error_msg}
        return parse_cli_output(output)
    except subprocess.TimeoutExpired:
        return {'status': 'error', 'message': 'Command timed out'}
    except Exception as e:
        return {'status': 'error', 'message': f'Unexpected error: {str(e)}'}

def execute_sparta_command(args: list, timeout: float = 30.0) -> Dict[str, str]:
    """Send one command line to the Sparta control socket.

    Same request/response as `sparta_cli <args...>` for socket-forwarded
    commands (one line out, read until the daemon closes), parsed like
    execute_cli_command, but without forking a sparta_cli process.
    """
    import socket
    try:
        import config
        sock_path = getattr(config, "SPARTA_CONTROL_SOCK", "/tmp/ebpf_fw.sock")
    except Exception:
        sock_path = "/tmp/ebpf_fw.sock"
    parts = [str(a) for a in args]
    if not parts or any(("\n" in a or "\r" in a) for a in parts):
        return {'status': 'error', 'message': 'Invalid command'}
    line = " ".join(parts) + "\n"
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as e:
        return {'status': 'error', 'message': f'Unexpected error: {e}'}
    chunks = []
    try:
        sock.settimeout(timeout)
        try:
            sock.connect(sock_path)
        except OSError:
            # sparta_cli prints "failed\nFirewall is not running" here.
            return {'status': 'error', 'message': 'Firewall is not running'}
        sock.sendall(line.encode("utf-8"))
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    except socket.timeout:
        return {'status': 'error', 'message': 'Command timed out'}
    except OSError as e:
        return {'status': 'error', 'message': f'Unexpected error: {e}'}
    finally:
        sock.close()
    output = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not output:
        return {'status': 'success', 'message': ''}
    return parse_cli_output(output)

ATTACH_MODES = ('native', 'generic', 'skb', 'drv', 'hw', 'offload', 'auto')


def valid_interface(name) -> bool:
    """Existing network interface only (the name reaches a root shell in sparta_cli)."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", name):
        return False
    return os.path.isdir(os.path.join("/sys/class/net", name))


def normalize_attach_mode(mode) -> Optional[str]:
    """Strip inline '# comment' from config values; None if not a known mode."""
    mode = str(mode or "native").split("#", 1)[0].strip().lower()
    return mode if mode in ATTACH_MODES else None


def firewall_control(action: str, interface: str, attach_mode: str = 'native') -> Dict[str, str]:
    """Control firewall (start/stop/restart/reload)."""
    actions = {
        'start': 'START_FW',
        'stop': 'STOP_FW',
        'restart': 'RESTART_FW',
        'reload': 'RELOAD_FW'
    }
    
    if action not in actions:
        return {
            'status': 'error',
            'message': f"Invalid action. Valid actions: {', '.join(actions.keys())}"
        }
    if not valid_interface(interface):
        return {'status': 'error', 'message': f"Unknown network interface: {interface!r}"}
    mode = normalize_attach_mode(attach_mode)
    if mode is None:
        return {
            'status': 'error',
            'message': f"Invalid attach_mode. Valid modes: {', '.join(ATTACH_MODES)}"
        }
    attach_mode = mode
    
    command_args = ['sparta_cli', actions[action], interface, attach_mode]
    return execute_cli_command(command_args)

def set_protection(
    protection_type: str,
    status: str,
    threshold: int,
    burst_pkt: int,
    burst_counter: int,
    fixed_threshold: int,
    fixed_duration: int,
    protection_duration: int,
    challenge_timeout: Optional[int] = None
) -> Dict[str, str]:
    """Set protection parameters for various attack types."""
    command_args = ['sparta_cli', protection_type, status, 
                   str(threshold), str(burst_pkt), str(burst_counter),
                   str(fixed_threshold), str(fixed_duration)]
    
    if challenge_timeout is not None:
        command_args.extend([str(challenge_timeout)])
    
    command_args.append(str(protection_duration))
    return execute_cli_command(command_args)

def set_socket_protection(
    status: str,
    fin_threshold: int,
    fixed_threshold: int,
    fixed_duration: int
) -> Dict[str, str]:
    """Set SOCKET defense. This is a fixed window, not a flood mode."""
    command_args = ['sparta_cli', 'TCP_SOCKET', status,
                    str(fin_threshold), str(fixed_threshold), str(fixed_duration)]
    return execute_cli_command(command_args)

def health_check() -> Dict[str, str]:
    """Perform firewall health check.

    `sparta_cli HEALTH_CHECK` only forwards the line to the control socket;
    ask the socket directly (same reply, "Firewall is not running" when down).
    """
    return execute_sparta_command(['HEALTH_CHECK'])

