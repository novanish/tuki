"""Interactive permission regressions using POSIX PTYs or Windows ConPTY."""
import ctypes
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import unittest

BINARY = sys.argv.pop(1)
PROMPT = b"[y/A/n/N] > "


# ConPTY redraws the screen and may represent a trailing prompt space
# by clearing the rest of the line or repositioning the cursor. Match only
# complete redraw sequences so a pipe read can split them at any byte.
CONPTY_REDRAW = re.compile(rb"\x1b\[(?:\?25[hl]|[0-9;]*[HKm]|[0-9;]+[CG])")
CONPTY_PERMISSION_PROMPT = re.compile(rb"\[y/A/n/N\][ \r\n]*>")


def conpty_text(data):
    # Keep other controls (especially ED 2) visible to the injection test.
    return CONPTY_REDRAW.sub(b"", data)


def conpty_marker(marker):
    # Blank cells at the end of a row need not be transmitted at all.
    return marker.rstrip(b" ") if marker in (b"> ", PROMPT) else marker


def marker_end(data, marker, windows=False):
    if windows and marker == PROMPT:
        # ConPTY can redraw the input cursor after blank screen rows. Require both
        # the choices and cursor, without removing whitespace from other output.
        match = CONPTY_PERMISSION_PROMPT.search(data)
        return match.end() if match else None

    if windows:
        marker = conpty_marker(marker)
    start = data.find(marker)
    return start + len(marker) if start >= 0 else None


class ConptyOutput(unittest.TestCase):
    def test_redrawn_prompts_and_result(self):
        output = b"\x1b[?25l>\x1b[K\r\n\x1b[K\x1b[2;3H\x1b[?25h"
        for split in range(len(output) + 1):
            pending = conpty_text(output[:split])
            self.assertEqual(conpty_text(pending + output[split:]), b">\r\n")
        self.assertEqual(conpty_text(b"[y/A/n/N] >\x1b[?25h"), conpty_marker(PROMPT))
        self.assertEqual(conpty_marker(b"> "), b">")
        self.assertEqual(conpty_marker(b"other "), b"other ")
        self.assertEqual(conpty_text(b"\r\n\x1b[?25l42\x1b[K\r\n"), b"\r\n42\r\n")
        self.assertEqual(conpty_text(b"evil\x1b[2J"), b"evil\x1b[2J")

    def test_permission_prompt_redrawn_across_rows_and_reads(self):
        for gap in [b" ", b"\r\n", b"\r\n" * 50 + b" "]:
            with self.subTest(gap=gap):
                prompt = b"[y/A/n/N]" + gap + b">"
                output = b"\x1b[?25l" + prompt + b"\x1b[?25h"
                for split in range(len(output) + 1):
                    pending = conpty_text(output[:split])
                    pending = conpty_text(pending + output[split:])
                    self.assertEqual(marker_end(pending, PROMPT, windows=True), len(prompt))

    def test_permission_prompt_requires_the_choices_and_cursor(self):
        for output in [
            b"[y/A/n/N]",
            b">",
            b"[y/n] >",
            b"[y/A/n/N] unrelated >",
            b"[y/A/n/N]\x1b[2J>",
        ]:
            with self.subTest(output=output):
                self.assertIsNone(marker_end(conpty_text(output), PROMPT, windows=True))

    def test_prompt_match_preserves_following_output_and_posix_spacing(self):
        prompt = b"[y/A/n/N]\r\n\r\n >"
        output = prompt + b"\r\nERR_ACCESS_DENIED\r\n> "
        end = marker_end(output, PROMPT, windows=True)
        self.assertEqual(output[end:], b"\r\nERR_ACCESS_DENIED\r\n> ")
        self.assertIsNone(marker_end(output, PROMPT))
        self.assertEqual(marker_end(PROMPT, PROMPT), len(PROMPT))
        self.assertIsNone(marker_end(b"value\r\n\r\n42", b"value42", windows=True))


class Terminal:
    def __init__(self, arguments, variables=None):
        self.closed = False
        self.output = queue.Queue()
        self.pending = b""
        environment = dict(os.environ, NO_COLOR="1", TUKI_PERMISSION_TEST="visible")
        environment.pop("FORCE_COLOR", None)
        environment.pop("TUKI_TRACE_PERMISSIONS", None)
        environment.update(variables or {})
        if os.name == "nt":
            self.platform = WindowsTerminal([BINARY, *arguments], environment)
        else:
            self.platform = UnixTerminal([BINARY, *arguments], environment)
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()

    def read_output(self):
        try:
            while True:
                data = self.platform.read()
                if not data:
                    break
                self.output.put(data)
        except OSError:
            pass
        finally:
            self.output.put(None)

    def until(self, marker):
        deadline = time.monotonic() + 15
        end = marker_end(self.pending, marker, windows=os.name == "nt")
        while end is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"Timed out waiting for {marker!r}: {self.pending[-4000:]!r}")
            try:
                data = self.output.get(timeout=remaining)
            except queue.Empty as error:
                raise AssertionError(f"Timed out waiting for {marker!r}: {self.pending[-4000:]!r}") from error
            if data is None:
                raise AssertionError(f"Terminal closed waiting for {marker!r}: {self.pending!r}")
            self.pending += data
            if os.name == "nt":
                self.pending = conpty_text(self.pending)
            end = marker_end(self.pending, marker, windows=os.name == "nt")
        result, self.pending = self.pending[:end], self.pending[end:]
        return result

    def write(self, data):
        self.platform.write(data)

    def close(self, graceful=False):
        if self.closed:
            return
        self.closed = True
        self.platform.close(graceful)
        self.reader.join(timeout=5)
        if self.reader.is_alive():
            raise AssertionError("Terminal reader did not stop")


if os.name != "nt":
    import pty
    import termios

    class UnixTerminal:
        def __init__(self, command, environment):
            master, slave = pty.openpty()
            self.master, self.slave = master, slave
            self.original_mode = termios.tcgetattr(slave)
            self.process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave,
                                            env=environment, close_fds=True)

        def read(self):
            return os.read(self.master, 65536)

        def write(self, data):
            os.write(self.master, data)

        def close(self, graceful):
            try:
                if not graceful:
                    self.process.kill()
                self.process.wait(timeout=5)
                if graceful:
                    actual = termios.tcgetattr(self.slave)
                    expected = self.original_mode.copy()
                    # BSD kernels set PENDIN when canonical input is restored. It
                    # describes queued-input processing, not a terminal mode choice.
                    pending = getattr(termios, "PENDIN", 0)
                    actual[3] &= ~pending
                    expected[3] &= ~pending
                    if actual != expected:
                        raise AssertionError(f"Terminal mode was not restored: {actual!r} != {self.original_mode!r}")
            finally:
                if self.process.poll() is None:
                    self.process.kill()
                    self.process.wait()
                os.close(self.slave)
                os.close(self.master)
else:
    from ctypes import wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    SIZE_T = ctypes.c_size_t
    HANDLE = w.HANDLE

    class COORD(ctypes.Structure):
        _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

    class STARTUPINFO(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR),
                    ("lpTitle", w.LPWSTR), ("dwX", w.DWORD), ("dwY", w.DWORD),
                    ("dwXSize", w.DWORD), ("dwYSize", w.DWORD), ("dwXCountChars", w.DWORD),
                    ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
                    ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
                    ("lpReserved2", ctypes.c_void_p), ("hStdInput", HANDLE),
                    ("hStdOutput", HANDLE), ("hStdError", HANDLE)]

    class STARTUPINFOEX(ctypes.Structure):
        _fields_ = [("StartupInfo", STARTUPINFO), ("lpAttributeList", ctypes.c_void_p)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                    ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]

    k32.CreatePipe.argtypes = [ctypes.POINTER(HANDLE), ctypes.POINTER(HANDLE), ctypes.c_void_p, w.DWORD]
    k32.CreatePseudoConsole.argtypes = [COORD, HANDLE, HANDLE, w.DWORD, ctypes.POINTER(HANDLE)]
    k32.CreatePseudoConsole.restype = ctypes.c_long
    k32.ClosePseudoConsole.argtypes = [HANDLE]
    k32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, w.DWORD, w.DWORD,
                                                    ctypes.POINTER(SIZE_T)]
    k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, w.DWORD, SIZE_T,
                                            ctypes.c_void_p, SIZE_T, ctypes.c_void_p, ctypes.c_void_p]
    k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    k32.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                  w.BOOL, w.DWORD, ctypes.c_void_p, w.LPCWSTR,
                                  ctypes.POINTER(STARTUPINFOEX), ctypes.POINTER(PROCESS_INFORMATION)]
    k32.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    k32.WriteFile.argtypes = k32.ReadFile.argtypes
    k32.CloseHandle.argtypes = [HANDLE]
    k32.TerminateProcess.argtypes = [HANDLE, w.UINT]
    k32.WaitForSingleObject.argtypes = [HANDLE, w.DWORD]
    k32.WaitForSingleObject.restype = w.DWORD

    def checked(result):
        if not result:
            raise ctypes.WinError(ctypes.get_last_error())

    class WindowsTerminal:
        def __init__(self, command, environment):
            input_read, self.input = HANDLE(), HANDLE()
            self.output, output_write = HANDLE(), HANDLE()
            checked(k32.CreatePipe(ctypes.byref(input_read), ctypes.byref(self.input), None, 0))
            checked(k32.CreatePipe(ctypes.byref(self.output), ctypes.byref(output_write), None, 0))
            self.console = HANDLE()
            result = k32.CreatePseudoConsole(COORD(160, 50), input_read, output_write, 0,
                                             ctypes.byref(self.console))
            if result != 0:
                raise OSError(f"CreatePseudoConsole failed: {result:#x}")
            k32.CloseHandle(input_read)
            k32.CloseHandle(output_write)
            size = SIZE_T()
            k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            attributes = ctypes.create_string_buffer(size.value)
            checked(k32.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)))
            try:
                checked(k32.UpdateProcThreadAttribute(
                    attributes, 0, 0x00020016, ctypes.c_void_p(self.console.value),
                    ctypes.sizeof(HANDLE), None, None))
                startup = STARTUPINFOEX()
                startup.StartupInfo.cb = ctypes.sizeof(startup)
                # Without STARTF_USESTDHANDLES the child inherits the runner console,
                # so ConPTY never receives the REPL prompt or permission dialog.
                startup.StartupInfo.dwFlags |= 0x00000100
                startup.StartupInfo.hStdInput = None
                startup.StartupInfo.hStdOutput = None
                startup.StartupInfo.hStdError = None
                startup.lpAttributeList = ctypes.cast(attributes, ctypes.c_void_p)
                process = PROCESS_INFORMATION()
                command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
                block = ctypes.create_unicode_buffer("\0".join(f"{key}={value}" for key, value in
                                                       sorted(environment.items())) + "\0\0")
                checked(k32.CreateProcessW(None, command_line, None, None, False,
                                          0x00080000 | 0x00000400, block, None,
                                          ctypes.byref(startup), ctypes.byref(process)))
                self.process = process.hProcess
                k32.CloseHandle(process.hThread)
            finally:
                k32.DeleteProcThreadAttributeList(attributes)

        def read(self):
            data = ctypes.create_string_buffer(65536)
            count = w.DWORD()
            if not k32.ReadFile(self.output, data, len(data), ctypes.byref(count), None):
                if ctypes.get_last_error() == 109:
                    return b""
                raise ctypes.WinError(ctypes.get_last_error())
            chunk = data.raw[:count.value]
            # ConPTY waits for a cursor-position reply before some sessions continue.
            if b"\x1b[6n" in chunk:
                self.write(b"\x1b[1;1R")
            return chunk

        def write(self, data):
            count = w.DWORD()
            checked(k32.WriteFile(self.input, data, len(data), ctypes.byref(count), None))
            if count.value != len(data):
                raise AssertionError("Incomplete terminal input write")

        def close(self, graceful):
            if not graceful:
                k32.TerminateProcess(self.process, 1)
            result = k32.WaitForSingleObject(self.process, 5000)
            if result != 0:
                k32.TerminateProcess(self.process, 1)
                raise AssertionError("CLI did not shut down")
            k32.CloseHandle(self.process)
            k32.CloseHandle(self.input)
            k32.ClosePseudoConsole(self.console)
            k32.CloseHandle(self.output)


class Permissions(unittest.TestCase):
    def session(self):
        terminal = Terminal(["--permissions"])
        self.addCleanup(terminal.close)
        terminal.until(b"> ")
        return terminal

    def test_repl_decisions_interrupt_eof_and_repeated_prompts(self):
        for decision in [b"y", b"n", b"A", b"N", b"\x03", b"\x04"]:
            with self.subTest(decision=decision):
                terminal = self.session()
                terminal.write(b"process.env.TUKI_PERMISSION_TEST\r")
                prompt = terminal.until(PROMPT)
                self.assertIn(b"process.env", prompt)
                self.assertIn(b"TUKI_TRACE_PERMISSIONS=1", prompt)
                self.assertNotIn(b"at recursive", prompt)
                terminal.write(decision)
                if decision in [b"y", b"A"]:
                    terminal.until(b"visible")
                else:
                    terminal.until(b"ERR_ACCESS_DENIED")
                terminal.until(b"> ")
                if decision in [b"A", b"N"]:
                    terminal.write(b"try { process.env.TUKI_PERMISSION_NEXT } catch {} ; console.log('DONE')\r")
                    self.assertNotIn(PROMPT.rstrip(), terminal.until(b"\r\nDONE\r\n"))
                    terminal.until(b"> ")
                else:
                    terminal.write(b"process.env.TUKI_PERMISSION_NEXT\r")
                    terminal.until(PROMPT)
                    terminal.write(b"n")
                    terminal.until(b"> ")
                terminal.write(b"40 + 2\r")
                terminal.until(b"\r\n42\r\n")
                terminal.until(b"> ")
                terminal.write(b".exit\r")
                # Close now so terminal restoration is checked before other subtests.
                terminal.close(graceful=True)

    def test_permission_traces_are_filtered_and_independent_of_error_limits(self):
        terminal = Terminal(["--permissions", "--stack-trace-limit=0",
                             "--permission-stack-trace-limit=1"],
                            {"TUKI_TRACE_PERMISSIONS": "1"})
        self.addCleanup(terminal.close)
        terminal.until(b"> ")
        terminal.write(b"function requestFromUser() { return process.env.TUKI_PERMISSION_TEST } ; requestFromUser()\r")
        prompt = terminal.until(PROMPT)
        self.assertIn(b"at requestFromUser (", prompt)
        self.assertNotIn(b"TUKI_TRACE_PERMISSIONS=1 to see", prompt)
        self.assertNotIn(b"readline", prompt)
        self.assertNotIn(b"ext:node/process/core", prompt)
        terminal.write(b"y")
        terminal.until(b"visible")
        terminal.until(b"> ")
        terminal.write(b".exit\r")
        terminal.close(graceful=True)

    def test_untrusted_permission_resources_cannot_inject_terminal_output(self):
        terminal = self.session()
        terminal.write(b"process.env['evil\\x1b[2J\\n\\u202evariable']\r")
        prompt = terminal.until(PROMPT)
        self.assertNotIn(b"\x1b[2J", prompt)
        self.assertNotIn("\u202e".encode(), prompt)
        self.assertIn(b"\\u202e", prompt)
        terminal.write(b"n")
        terminal.until(b"ERR_ACCESS_DENIED")
        terminal.until(b"> ")
        terminal.write(b".exit\r")
        terminal.close(graceful=True)

    def test_worker_termination_interrupts_an_open_permission_prompt(self):
        terminal = Terminal(["--permissions", "--allow-worker", "--allow-net-listen=127.0.0.1"])
        self.addCleanup(terminal.close)
        terminal.until(b"> ")
        terminal.write(b"var worker = new (require('node:worker_threads').Worker)(`const {parentPort}=require('node:worker_threads'); parentPort.on('message',()=>process.env.TUKI_WORKER_PROMPT)`, {eval:true,env:{}}); worker.on('error',()=>{}); console.log('WORKER_CREATED')\r")
        terminal.until(b"\r\nWORKER_CREATED\r\n")
        terminal.until(b"> ")
        terminal.write(b"var requested = false; var controlServer = require('node:net').createServer(async socket => { socket.end(); if (!requested) { requested = true; worker.postMessage('prompt'); return; } await worker.terminate(); controlServer.close(); console.log('WORKER_STOPPED'); }); controlServer.listen(0,'127.0.0.1',()=>console.log('CONTROL_'+'PORT='+controlServer.address().port))\r")
        terminal.until(b"CONTROL_PORT=")
        port = int(terminal.until(b"\r\n").strip())
        # Trigger the worker over the socket too. Echoing a REPL command
        # concurrently with the dialog can overwrite it in ConPTY's screen.
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            pass
        terminal.until(PROMPT)
        # The control socket is independent of terminal input ownership. No timer
        # decides when to interrupt: the test has already observed the open prompt.
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            pass
        terminal.until(b"WORKER_STOPPED\r\n")
        terminal.write(b"40 + 2\r")
        terminal.until(b"\r\n42\r\n")
        terminal.until(b"> ")
        terminal.write(b".exit\r")
        terminal.close(graceful=True)


if __name__ == "__main__":
    unittest.main()
