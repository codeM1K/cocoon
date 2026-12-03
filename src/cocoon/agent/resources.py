"""Host protection (HOST-1, HOST-2).

* POSIX: ``RLIMIT_AS`` memory limit and ``nice(10)``.
* Windows: the process is placed in a Job Object with ``JOB_OBJECT_LIMIT_PROCESS_MEMORY`` and
  below-normal priority.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

import psutil


@dataclass
class LimitReport:
    memory_limit_mb: int
    memory_limit_applied: bool
    priority_lowered: bool
    mechanism: str


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _JobObjectExtendedLimitInformation = 9
    _JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100

    class _IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class _BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _job_handle: int | None = None

    def _windows_memory_limit(limit_bytes: int) -> bool:
        global _job_handle
        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return False
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = limit_bytes
        ok = k32.SetInformationJobObject(
            wintypes.HANDLE(job), _JobObjectExtendedLimitInformation, ctypes.byref(info),
            ctypes.sizeof(info))
        if not ok:
            return False
        ok = k32.AssignProcessToJobObject(wintypes.HANDLE(job),
                                          wintypes.HANDLE(k32.GetCurrentProcess()))
        if ok:
            _job_handle = job  # keep the job alive for the life of the process
        return bool(ok)

    def windows_job_memory_limit() -> int | None:
        """Read back the limit of the job this process is in (verification of HOST-1)."""
        if _job_handle is None:
            return None
        k32 = ctypes.windll.kernel32
        info = _ExtendedLimit()
        ok = k32.QueryInformationJobObject(
            wintypes.HANDLE(_job_handle), _JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info), None)
        return int(info.ProcessMemoryLimit) if ok else None


def apply_limits(memory_limit_mb: int) -> LimitReport:
    """HOST-1. Call once at process start, before loading models."""
    limit = memory_limit_mb * 1024 * 1024
    proc = psutil.Process()
    lowered = False
    try:
        if sys.platform == "win32":
            proc.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
        else:
            proc.nice(max(proc.nice(), 10))
        lowered = True
    except (psutil.Error, OSError):
        lowered = False
    if sys.platform == "win32":
        applied = _windows_memory_limit(limit)
        return LimitReport(memory_limit_mb, applied, lowered, "job_object")
    import resource

    try:
        _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        new_hard = hard if hard != resource.RLIM_INFINITY and hard < limit else limit
        resource.setrlimit(resource.RLIMIT_AS, (min(limit, new_hard), new_hard))
        applied = True
    except (ValueError, OSError):
        applied = False
    return LimitReport(memory_limit_mb, applied, lowered, "rlimit_as")


def host_busy(threshold_percent: int, sample_s: float = 0.5) -> bool:
    """HOST-2: True if host-wide CPU utilisation is above the threshold."""
    return float(psutil.cpu_percent(interval=sample_s)) > threshold_percent


__all__ = ["LimitReport", "apply_limits", "host_busy", "os"]
