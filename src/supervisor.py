"""Inline Linux helper. Only this process writes protocol frames to SSH stdout."""
import base64
import json
import os
import select
import signal
import subprocess
import sys
import time


def emit(event, **fields):
    # Nonblocking, bounded writes: a stalled reader must not wedge group cleanup.
    data = (json.dumps(dict(event=event, **fields)) + '\n').encode('ascii')
    deadline = time.monotonic() + 1
    while data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [1], [], remaining)[1]:
            raise TimeoutError()
        try:
            data = data[os.write(1, data):]
        except BlockingIOError:
            pass


def request(stream):
    line = stream.readline(256 * 1024 + 1)
    if not line.endswith(b'\n') or len(line) > 256 * 1024:
        raise ValueError()
    args = json.loads(line.decode('utf-8'))
    command, cwd = args['command'], args.get('cwd')
    if (set(args) - {'command', 'cwd'} or not isinstance(command, str) or
            not command.strip() or '\0' in command or len(command.encode()) > 32768):
        raise ValueError()
    if cwd is not None and (not isinstance(cwd, str) or not cwd.startswith('/') or
                            any(c in cwd for c in '\0\r\n') or len(cwd.encode()) > 4096):
        raise ValueError()
    return command, cwd


def exited(pid):
    # Never poll()/wait() before the last real signal. Holding the unreaped
    # session leader pins its pid/pgid even if Bash has already exited.
    status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    return bool(status and status.si_pid)


def signal_group(pid, sig):
    exited(pid)  # Raises ChildProcessError rather than targeting a stale id.
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def finish(proc):
    pid = proc.pid
    try:
        signal_group(pid, signal.SIGTERM)
        deadline = time.monotonic() + 0.8
        while not exited(pid) and time.monotonic() < deadline:
            time.sleep(0.025)
    finally:
        signal_group(pid, signal.SIGKILL)
    code = proc.wait(timeout=1)
    # After reaping, only probe for absence. A surviving group (even a
    # lingering zombie, or a reused number) is not a confirmed clean exit.
    deadline = time.monotonic() + 0.8
    while True:
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return code
        if time.monotonic() >= deadline:
            raise TimeoutError()
        time.sleep(0.025)


def log_chunk(fd, send):
    chunk = os.read(fd, 8192)
    if not chunk:
        return False
    send('log', data=base64.b64encode(chunk).decode('ascii'))
    return True


def supervise(command, cwd, control, cancelled, send):
    # The initial JSON line is the only request. EOF (or any further input)
    # means stop. Do not start if the owner has already gone away.
    if (not hasattr(os, 'waitid') or not hasattr(os, 'WNOWAIT') or
            cancelled() or select.select([control], [], [], 0)[0]):
        send('failed')
        return
    try:
        proc = subprocess.Popen(
            ['/bin/bash', '--noprofile', '--norc', '-c', command], cwd=cwd,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            close_fds=True, start_new_session=True)
    except (OSError, ValueError):
        send('failed')
        return
    with proc.stdout:
        try:
            send('started')
            fd = proc.stdout.fileno()
            streaming, stopped = True, False
            while not exited(proc.pid):
                ready = select.select([control, fd] if streaming else [control], [], [], 0.1)[0]
                if control in ready or cancelled():
                    stopped = True
                    break
                if fd in ready:
                    streaming = log_chunk(fd, send)
        finally:
            code = finish(proc)
        # Preserve short-lived commands' final output. Never wait indefinitely
        # for a process that escaped the group and retained the output pipe.
        deadline = time.monotonic() + 0.8
        while streaming:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError()
            streaming = log_chunk(fd, send)
        send('exit', exitCode=code, stopped=stopped)


def main():
    closing = False

    def shutdown(*_):
        nonlocal closing
        closing = True

    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, shutdown)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    os.set_blocking(1, False)
    try:
        command, cwd = request(sys.stdin.buffer)
    except (ValueError, KeyError, TypeError, OSError):
        emit('failed')
        return
    try:
        supervise(command, cwd, 0, lambda: closing, emit)
    except Exception:
        emit('unknown')


if __name__ == '__main__':
    main()
