"""Runs a program up to one of its system calls, and there kills it, lets the call fail, or does something before the call.
For Linux on x86-64."""

import ctypes
import os
import signal

TRACE_ME, GET_REGISTERS, SET_REGISTERS, GO_TO_CALL, SET_OPTIONS = 0, 12, 13, 24, 0x4200
KILL_WITH_TRACER = 0x100000
STOPS_OF_CALLS = 1
RESULT, NUMBER = 10, 15  # `rax` and `orig_rax` in `struct user_regs_struct`
CALLS = {1: "write", 3: "close", 74: "fsync", 82: "rename", 87: "unlink", 91: "fchmod", 257: "openat", 0: "read",
         73: "flock", 264: "renameat", 316: "renameat2", 263: "unlinkat"}

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


def ptrace(request, process, address=None, data=None):
    if libc.ptrace(request, process, address, data) < 0:
        raise OSError(ctypes.get_errno(), "ptrace")


def start(arguments, typed, folder):
    """The process, stopped before its first instruction. Its input is a pipe, and its outputs go to files."""
    reads, writes = os.pipe()
    os.write(writes, typed)
    os.close(writes)
    process = os.fork()
    if process == 0:
        os.dup2(reads, 0)
        for number, name in [(1, "output"), (2, "error")]:
            os.dup2(os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), number)
        libc.ptrace(TRACE_ME, 0, None, None)
        os.execv(arguments[0], arguments)
    os.close(reads)
    os.waitpid(process, 0)
    ptrace(SET_OPTIONS, process, None, KILL_WITH_TRACER | STOPS_OF_CALLS)
    return process


def run_with(arguments, typed, folder, call, meanwhile):
    """Runs the program to its end, and does `meanwhile` before its first system call of this name. Gives the status."""
    process = start([str(argument) for argument in arguments], typed, folder)
    registers = (ctypes.c_ulonglong * 27)()
    enters, is_done = True, False
    ptrace(GO_TO_CALL, process)
    while True:
        _, status = os.waitpid(process, 0)
        if os.WIFEXITED(status):
            return os.WEXITSTATUS(status) if is_done else None
        reason = os.WSTOPSIG(status)
        if reason != signal.SIGTRAP | 0x80:
            ptrace(GO_TO_CALL, process, None, reason)
            continue
        if enters and not is_done:
            ptrace(GET_REGISTERS, process, None, registers)
            if CALLS.get(registers[NUMBER]) == call:
                meanwhile()
                is_done = True
        enters = not enters
        ptrace(GO_TO_CALL, process)


def run_to(arguments, typed, folder, place, error=None):
    """Counts the system calls from 0. Before the call at `place` the program is killed. With an error, the call isn't made
    and gives that error instead. Returns the name of the call and the status, which is `None` if the program was killed.
    The name is `None` if it ended before that call."""
    process = start([str(argument) for argument in arguments], typed, folder)
    registers = (ctypes.c_ulonglong * 27)()
    count, enters, name = 0, True, None
    ptrace(GO_TO_CALL, process)
    while True:
        _, status = os.waitpid(process, 0)
        if os.WIFEXITED(status):
            return name, os.WEXITSTATUS(status)
        if os.WIFSIGNALED(status):
            return name, None
        reason = os.WSTOPSIG(status)
        if reason != signal.SIGTRAP | 0x80:
            ptrace(GO_TO_CALL, process, None, reason)
            continue
        if enters and count == place:
            ptrace(GET_REGISTERS, process, None, registers)
            name = CALLS.get(registers[NUMBER], str(registers[NUMBER]))
            if error is None:
                os.kill(process, signal.SIGKILL)
                os.waitpid(process, 0)
                return name, None
            registers[NUMBER] = 2**64 - 1
            ptrace(SET_REGISTERS, process, None, registers)
        if not enters:
            if count == place:
                ptrace(GET_REGISTERS, process, None, registers)
                registers[RESULT] = 2**64 - error
                ptrace(SET_REGISTERS, process, None, registers)
            count += 1
        enters = not enters
        ptrace(GO_TO_CALL, process)
