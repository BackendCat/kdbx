"""Stops a program before each of its system calls, to kill it there, let the call fail, or do something before the call.
For Linux on x86-64."""

import ctypes
import os
import resource
import signal

TRACE_ME, GET_REGISTERS, SET_REGISTERS, GO_TO_CALL, SET_OPTIONS = 0, 12, 13, 24, 0x4200
KILL_WITH_TRACER = 0x100000
STOPS_OF_CALLS = 1
RESULT, NUMBER, FIRST, FIFTH = 10, 15, 14, 9  # `rax`, `orig_rax`, `rdi` and `r8` in `struct user_regs_struct`
CALLS = {1: "write", 3: "close", 74: "fsync", 82: "rename", 87: "unlink", 91: "fchmod", 257: "openat", 0: "read",
         35: "nanosleep", 217: "getdents64", 231: "exit_group", 73: "flock", 264: "renameat", 316: "renameat2", 263: "unlinkat", 93: "fchown",
         157: "prctl", 190: "fsetxattr", 193: "fgetxattr", 199: "fremovexattr"}

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


def ptrace(request, process, address=None, data=None):
    if libc.ptrace(request, process, address, data) < 0:
        raise OSError(ctypes.get_errno(), "ptrace")


def start(arguments, typed, folder, space=None):
    """The process, stopped before its first instruction. Its input is a pipe, and its outputs go to files."""
    reads, writes = os.pipe()
    os.write(writes, typed)
    os.close(writes)
    process = os.fork()
    if process == 0:
        os.dup2(reads, 0)
        for number, name in [(1, "output"), (2, "error")]:
            os.dup2(os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), number)
        if space is not None:
            resource.setrlimit(resource.RLIMIT_AS, (space, space))
        libc.ptrace(TRACE_ME, 0, None, None)
        os.execv(arguments[0], arguments)
    os.close(reads)
    os.waitpid(process, 0)
    ptrace(SET_OPTIONS, process, None, KILL_WITH_TRACER | STOPS_OF_CALLS)
    return process


KILL = -1


def trace(arguments, typed, folder, visit, space=None):
    """Runs the program, and asks `visit` before each of its system calls: with how many came before, the name of the call and
    what it is about, which is the flags of `renameat2`, and for others their first argument, often a file's number. After
    `None` the call is made, after an error it isn't and gives that error, and after `KILL` the program is gone. Gives the
    status, or `None` for a program that was killed."""
    process = start([str(argument) for argument in arguments], typed, folder, space)
    registers = (ctypes.c_ulonglong * 27)()
    count, enters, error = 0, True, None
    ptrace(GO_TO_CALL, process)
    while True:
        _, status = os.waitpid(process, 0)
        if os.WIFEXITED(status):
            return os.WEXITSTATUS(status)
        if os.WIFSIGNALED(status):
            return None
        reason = os.WSTOPSIG(status)
        if reason != signal.SIGTRAP | 0x80:
            ptrace(GO_TO_CALL, process, None, reason)
            continue
        ptrace(GET_REGISTERS, process, None, registers)
        if enters:
            call = CALLS.get(registers[NUMBER], str(registers[NUMBER]))
            error = visit(count, call, registers[FIFTH if call == "renameat2" else FIRST])
            count += 1
            if error == KILL:
                os.kill(process, signal.SIGKILL)
                os.waitpid(process, 0)
                return None
            if error:
                registers[NUMBER] = 2**64 - 1
                ptrace(SET_REGISTERS, process, None, registers)
        elif error:
            registers[RESULT] = 2**64 - error
            ptrace(SET_REGISTERS, process, None, registers)
        enters = not enters
        ptrace(GO_TO_CALL, process)
