"""Run the exact inline helper in process. No VM, SSH, or Python child."""
import base64
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import unittest
from unittest.mock import patch, Mock


BASE = Path(__file__).resolve().parents[1]
HELPER = {'__name__': 'fixture'}
exec(compile((BASE / 'src/supervisor.py').read_bytes(), 'supervisor.py', 'exec'), HELPER)


class SupervisorTests(unittest.TestCase):
    def test_initial_request_is_one_bounded_json_line(self):
        def parse(data):
            return HELPER['request'](io.BytesIO((json.dumps(data) + '\n').encode()))

        args = {'command': 'echo "中"\necho two', 'cwd': "/a ' $()"}
        self.assertEqual(parse(args), (args['command'], args['cwd']))
        for bad in [dict(args, pid=1), dict(args, command=''), dict(args, command='\0'),
                    dict(args, command='中' * 11000), dict(args, cwd='relative')]:
            with self.assertRaises(ValueError):
                parse(bad)
        with self.assertRaises(ValueError):
            HELPER['request'](io.BytesIO(b'{"command":"echo test"}'))

    def test_not_started_on_eof_or_bad_directory(self):
        send = Mock()
        read, write = os.pipe()
        with os.fdopen(read, 'rb') as control, os.fdopen(write, 'wb') as owner, \
                patch.object(subprocess, 'Popen', side_effect=FileNotFoundError('sensitive path')) as spawn:
            HELPER['supervise']('test', '/example', control.fileno(), lambda: False, send)
            send.assert_called_once_with('failed')
            send.reset_mock()
            owner.close()
            HELPER['supervise']('test', None, control.fileno(), lambda: False, send)
            send.assert_called_once_with('failed')
            self.assertEqual(spawn.call_count, 1)

    def test_lost_child_ownership_never_signals_recycled_id(self):
        with patch.object(os, 'waitid', side_effect=ChildProcessError()), patch.object(os, 'killpg') as kill:
            with self.assertRaises(ChildProcessError):
                HELPER['finish'](Mock(pid=123))
            kill.assert_not_called()

    def test_group_not_gone_is_not_success_and_no_real_signal_after_reap(self):
        proc = Mock(pid=123)
        with patch.dict(HELPER, exited=lambda pid: True), patch.object(os, 'killpg') as kill, \
                patch.object(HELPER['time'], 'monotonic', side_effect=[0, 1, 2]):
            with self.assertRaises(TimeoutError):
                HELPER['finish'](proc)
            proc.wait.assert_called_once_with(timeout=1)
            self.assertEqual([call.args for call in kill.call_args_list],
                             [(123, signal.SIGTERM), (123, signal.SIGKILL), (123, 0)])

    def run_service(self, command, *, stop=False, broken=False):
        # HarmonyOS PC may have only /bin/sh. Verify production argv first,
        # then substitute that executable only for these isolated shell fixtures.
        if not os.access('/bin/sh', os.X_OK):
            self.skipTest('Requires a local /bin/sh')
        events, children = [], []
        popen = subprocess.Popen

        def spawn(argv, **kwargs):
            self.assertEqual(argv, ['/bin/bash', '--noprofile', '--norc', '-c', command])
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            self.assertTrue(kwargs['close_fds'] and kwargs['start_new_session'])
            child = popen(['/bin/sh', '-c', command], env={'PATH': '/bin:/usr/bin'}, **kwargs)
            children.append(child)
            return child

        def send(event, **fields):
            events.append(dict(event=event, **fields))
            if event == 'log' and stop:
                owner.close()
            if event == 'started' and broken:
                raise BrokenPipeError()

        read, write = os.pipe()
        try:
            with os.fdopen(read, 'rb') as control, os.fdopen(write, 'wb') as owner, \
                    patch.object(subprocess, 'Popen', spawn):
                HELPER['supervise'](command, str(BASE), control.fileno(), lambda: False, send)
        finally:
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].returncode)
            with self.assertRaises(ProcessLookupError):
                os.killpg(children[0].pid, 0)
        return events

    def test_stdout_cannot_forge_exit_and_stderr_is_merged(self):
        events = self.run_service("printf '%s' '{\"event\":\"exit\"}'; printf '中文' >&2; exit 255")
        self.assertEqual(events[0], {'event': 'started'})
        self.assertEqual(events[-1], {'event': 'exit', 'exitCode': 255, 'stopped': False})
        self.assertTrue(all(e['event'] == 'log' for e in events[1:-1]))
        data = b''.join(base64.b64decode(e['data']) for e in events[1:-1])
        self.assertEqual(data.decode(), '{"event":"exit"}中文')

    def test_control_eof_escalates_if_service_ignores_term(self):
        events = self.run_service("trap '' TERM; printf ready; exec /bin/sleep 5", stop=True)
        self.assertEqual(events[-1], {'event': 'exit', 'exitCode': -signal.SIGKILL, 'stopped': True})

    def test_control_eof_reaches_child_in_same_group(self):
        # The first log closes the control pipe. Only the child can announce
        # readiness, after resetting the parent's TERM trap inherited at fork.
        events = self.run_service(
            "trap 'wait; exit 0' TERM; (trap - TERM; printf ready; exec /bin/sleep 5) & wait",
            stop=True)
        self.assertEqual(b''.join(base64.b64decode(e['data']) for e in events[1:-1]), b'ready')
        self.assertEqual(events[-1], {'event': 'exit', 'exitCode': 0, 'stopped': True})

    def test_broken_protocol_output_still_reaps_group(self):
        with self.assertRaises(BrokenPipeError):
            self.run_service('exec /bin/sleep 5', broken=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
