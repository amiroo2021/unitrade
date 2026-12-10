"""One activation, one fixed PID1 descriptor, one reply. No application imports."""
import array
import os
from pathlib import Path
import select
import socket
import struct


def reply(conn):
    conn.settimeout(5)
    pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    pidfd = conn.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
    try:
        live = select.poll(); live.register(pidfd, select.POLLIN)
        if uid != 0 or live.poll(0) or Path(f'/proc/{pid}/cgroup').read_text().splitlines() != ['0::/system.slice/kam-trade-backend.service']:
            return
        nonce = conn.recv(32, socket.MSG_WAITALL)
        if len(nonce) != 32 or live.poll(0):
            return
        if conn.sendmsg([nonce], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [0]))]) == 32:
            conn.recv(1)  # Stay measurable until client finishes or times out.
    finally:
        os.close(pidfd)


def main():
    if (os.getuid(), os.getgid(), os.environ.get('LISTEN_PID'), os.environ.get('LISTEN_FDS')) != (65534, 65534, str(os.getpid()), '1'):
        raise ValueError('unverified activation')
    with socket.socket(fileno=3) as listener:
        listener.settimeout(5)
        conn, _ = listener.accept()
        with conn:
            try: reply(conn)
            except (ConnectionError, TimeoutError, FileNotFoundError): pass

if __name__ == '__main__': main()
