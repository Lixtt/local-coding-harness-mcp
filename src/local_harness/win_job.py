"""Windows Job Object & verified PID lifecycle helpers (pure stdlib ctypes; no-op safe off Windows)."""

from __future__ import annotations

import ctypes
import os
from typing import Any

PROCESS_TERMINATE = 0x0001
PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
WAIT_TIMEOUT = 0x00000102

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

WIN_ACCESS_ASSIGN = PROCESS_SET_QUOTA | PROCESS_TERMINATE
WIN_ACCESS_QUERY = PROCESS_QUERY_LIMITED_INFORMATION
WIN_ACCESS_TERMINATE = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


_KERNEL32_CACHE: Any = None


def _kernel32():
    global _KERNEL32_CACHE
    if os.name != "nt":
        return None
    if _KERNEL32_CACHE is not None:
        return _KERNEL32_CACHE
    k = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k.CreateJobObjectW.restype = ctypes.c_void_p
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    k.OpenProcess.restype = ctypes.c_void_p
    k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k.CloseHandle.restype = ctypes.c_int
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    k.SetInformationJobObject.restype = ctypes.c_int
    k.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    k.QueryInformationJobObject.restype = ctypes.c_int
    k.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    k.AssignProcessToJobObject.restype = ctypes.c_int
    k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.TerminateJobObject.restype = ctypes.c_int
    k.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k.TerminateProcess.restype = ctypes.c_int
    k.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k.GetProcessTimes.restype = ctypes.c_int
    k.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(_FILETIME)] * 4
    k.GetExitCodeProcess.restype = ctypes.c_int
    k.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    k.WaitForSingleObject.restype = ctypes.c_uint32
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _KERNEL32_CACHE = k
    return k


def is_supported() -> bool:
    return os.name == "nt"


def create_job(kill_on_close: bool = False) -> int | None:
    k = _kernel32()
    if k is None:
        return None
    h = k.CreateJobObjectW(None, None)
    if not h:
        return None
    handle = int(h)
    if kill_on_close:
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k.SetInformationJobObject(
            ctypes.c_void_p(handle),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            k.CloseHandle(ctypes.c_void_p(handle))
            return None
    return handle


def close_job(job_handle: int) -> None:
    if not job_handle:
        return
    k = _kernel32()
    if k is not None:
        k.CloseHandle(ctypes.c_void_p(int(job_handle)))


def assign_pid(job_handle: int, pid: int) -> bool:
    k = _kernel32()
    if k is None or not job_handle or pid <= 0:
        return False
    ph = k.OpenProcess(WIN_ACCESS_ASSIGN, 0, int(pid))
    if not ph:
        return False
    try:
        return bool(k.AssignProcessToJobObject(ctypes.c_void_p(job_handle), ctypes.c_void_p(int(ph))))
    finally:
        k.CloseHandle(ctypes.c_void_p(int(ph)))


def job_pids(job_handle: int) -> list[int]:
    k = _kernel32()
    if k is None or not job_handle:
        return []

    def _query(cap: int) -> list[int] | None:
        arr_t = ctypes.c_size_t * cap

        class _PidListBuf(ctypes.Structure):
            _fields_ = [
                ("NumberOfAssignedProcesses", ctypes.c_uint32),
                ("NumberOfProcessIdsInList", ctypes.c_uint32),
                ("ProcessIdList", arr_t),
            ]

        buf = _PidListBuf()
        ok = k.QueryInformationJobObject(
            ctypes.c_void_p(job_handle),
            JOB_OBJECT_BASIC_PROCESS_ID_LIST,
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            None,
        )
        if not ok:
            assigned = int(buf.NumberOfAssignedProcesses)
            if assigned > cap and assigned <= 100_000:
                return _query(min(assigned + 16, 100_000))
            return None
        n = min(int(buf.NumberOfProcessIdsInList), cap)
        return [int(buf.ProcessIdList[i]) for i in range(n) if int(buf.ProcessIdList[i]) > 0]

    return _query(128) or []


def terminate_job(job_handle: int, exit_code: int = 1) -> bool:
    k = _kernel32()
    if k is None or not job_handle:
        return False
    return bool(k.TerminateJobObject(ctypes.c_void_p(job_handle), ctypes.c_uint32(exit_code)))


def pid_creation_time_100ns(pid: int) -> int | None:
    k = _kernel32()
    if k is None or pid <= 0:
        return None
    ph = k.OpenProcess(WIN_ACCESS_QUERY, 0, int(pid))
    if not ph:
        return None
    try:
        ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
        if not k.GetProcessTimes(ctypes.c_void_p(int(ph)), ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            return None
        return (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
    finally:
        k.CloseHandle(ctypes.c_void_p(int(ph)))


def pid_alive_verified(pid: int, expected_create_ft: int | None = None) -> bool:
    k = _kernel32()
    if k is None or pid <= 0:
        return False
    ph = k.OpenProcess(WIN_ACCESS_QUERY | SYNCHRONIZE, 0, int(pid))
    if not ph:
        return False
    try:
        if expected_create_ft:
            ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not k.GetProcessTimes(ctypes.c_void_p(int(ph)), ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                return False
            cur_ft = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
            if cur_ft != int(expected_create_ft):
                return False
        if hasattr(k, "WaitForSingleObject"):
            return int(k.WaitForSingleObject(ctypes.c_void_p(int(ph)), 0)) == WAIT_TIMEOUT
        code = ctypes.c_uint32(0)
        if k.GetExitCodeProcess(ctypes.c_void_p(int(ph)), ctypes.byref(code)):
            return int(code.value) == STILL_ACTIVE
        return False
    finally:
        k.CloseHandle(ctypes.c_void_p(int(ph)))


def terminate_pid_verified(pid: int, expected_create_ft: int | None = None) -> bool:
    k = _kernel32()
    if k is None or pid <= 0:
        return False
    ph = k.OpenProcess(WIN_ACCESS_TERMINATE, 0, int(pid))
    if not ph:
        return False
    try:
        if expected_create_ft:
            ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not k.GetProcessTimes(ctypes.c_void_p(int(ph)), ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                return False
            cur_ft = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
            if cur_ft != int(expected_create_ft):
                return False
        return bool(k.TerminateProcess(ctypes.c_void_p(int(ph)), ctypes.c_uint32(1)))
    finally:
        k.CloseHandle(ctypes.c_void_p(int(ph)))
