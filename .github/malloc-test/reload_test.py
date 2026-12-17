"""Throwaway test: reload HMA indices from APScheduler jobs the way the matcher does.

make <dir> <n_md5> <n_pdq>   build both indices and pickle them
run <dir> <cycles>           reload both every cycle, trim with HMA's own
                             trim_process_memory, print memory after each cycle
"""

import ctypes
import os
import platform
import random
import re
import statistics
import sys
import tempfile
import threading
import time

from apscheduler.schedulers.background import BackgroundScheduler
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal

from OpenMediaMatch.utils.memory_utils import trim_process_memory

SIGNAL_TYPES = {"md5": VideoMD5Signal, "pdq": PdqSignal}
MALLCTL = getattr(ctypes.CDLL(None), "mallctl", None)


def status_mb(field: str) -> int:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith(field + ":"):
                return int(line.split()[1]) // 1024
    return -1


def jemalloc_stats() -> str:
    if MALLCTL is None:
        return ""
    epoch = ctypes.c_uint64(1)
    MALLCTL(b"epoch", None, None, ctypes.byref(epoch), ctypes.c_size_t(8))
    out = []
    for name in ("allocated", "active", "resident"):
        val, size = ctypes.c_size_t(0), ctypes.c_size_t(8)
        MALLCTL(f"stats.{name}".encode(), ctypes.byref(val), ctypes.byref(size), None, 0)
        out.append(f"{name}={val.value >> 20}")
    return " je[" + " ".join(out) + "]"


def pymalloc_stats() -> str:
    with tempfile.TemporaryFile() as tmp:
        saved = os.dup(2)
        os.dup2(tmp.fileno(), 2)
        try:
            sys._debugmallocstats()
        finally:
            os.dup2(saved, 2)
            os.close(saved)
        tmp.seek(0)
        text = tmp.read().decode()
    arenas = re.search(r"# arenas allocated current\s*=\s*([\d,]+)", text)
    if not arenas or arenas.group(1) == "0":
        return " py[off]"
    arena_bytes = re.search(r"[\d,]+ arenas \* \d+ bytes/arena\s*=\s*([\d,]+)", text)
    return " py[arenas=%dMB]" % (int(arena_bytes.group(1).replace(",", "")) >> 20)


def glibc_stats() -> str:
    if MALLCTL is not None:
        return ""
    libc = ctypes.CDLL("libc.so.6")

    class Mallinfo2(ctypes.Structure):
        _fields_ = [(n, ctypes.c_size_t) for n in (
            "arena", "ordblks", "smblks", "hblks", "hblkhd",
            "usmblks", "fsmblks", "uordblks", "fordblks", "keepcost")]

    libc.mallinfo2.restype = Mallinfo2
    info = libc.mallinfo2()
    return " glibc[in_use=%d free=%d mmapped=%d]" % (
        info.uordblks >> 20, info.fordblks >> 20, info.hblkhd >> 20)


def describe() -> None:
    with open("/proc/self/maps") as f:
        mapped = "jemalloc" in f.read()
    print(
        "machine=%s pagesize=%d LD_PRELOAD=%s PYTHONMALLOC=%s jemalloc_mapped=%s mallctl=%s"
        % (platform.machine(), os.sysconf("SC_PAGESIZE"), os.environ.get("LD_PRELOAD"),
           os.environ.get("PYTHONMALLOC"), mapped, MALLCTL is not None),
        flush=True,
    )


def make(directory: str, n_md5: int, n_pdq: int) -> None:
    rng = random.Random(1)
    for name, n in (("md5", n_md5), ("pdq", n_pdq)):
        bits = 128 if name == "md5" else 256
        entries = ((f"{rng.getrandbits(bits):0{bits // 4}x}", i) for i in range(n))
        start = time.time()
        index = SIGNAL_TYPES[name].get_index_cls().build(entries)
        with open(os.path.join(directory, name + ".pickle"), "wb") as f:
            index.serialize(f)
        print(name, n, "built+dumped in %.0fs" % (time.time() - start), flush=True)


def run(directory: str, cycles: int) -> None:
    held: dict[str, object] = {}
    stale = {name: threading.Event() for name in SIGNAL_TYPES}
    done = {name: threading.Event() for name in SIGNAL_TYPES}
    cpu: dict[str, list[float]] = {name: [] for name in SIGNAL_TYPES}

    def job(name: str) -> None:
        if not stale[name].is_set():
            return
        start = time.thread_time()
        with open(os.path.join(directory, name + ".pickle"), "rb") as f:
            new_index = SIGNAL_TYPES[name].get_index_cls().deserialize(f)
        held[name] = new_index
        del new_index
        trim_process_memory()
        cpu[name].append(time.thread_time() - start)
        stale[name].clear()
        done[name].set()

    describe()
    scheduler = BackgroundScheduler()
    for name in SIGNAL_TYPES:
        scheduler.add_job(job, "interval", seconds=5, args=[name], id=name)
    scheduler.start()
    for cycle in range(cycles + 1):
        for name in SIGNAL_TYPES:
            done[name].clear()
            stale[name].set()
        for name in SIGNAL_TYPES:
            done[name].wait()
        time.sleep(10)
        print(
            "cycle=%2d anon=%d%s%s%s"
            % (cycle, status_mb("RssAnon"), jemalloc_stats(), glibc_stats(), pymalloc_stats()),
            flush=True,
        )
    scheduler.shutdown(wait=False)
    # cycle 0 is the initial load, with nothing to replace
    print(
        "peak_rss=%d reload_cpu_s md5=%.1f pdq=%.1f"
        % (status_mb("VmHWM"), statistics.median(cpu["md5"][1:]), statistics.median(cpu["pdq"][1:])),
        flush=True,
    )


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        run(sys.argv[2], int(sys.argv[3]))
