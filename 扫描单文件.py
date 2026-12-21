#!/usr/bin/env python3
"""
扫描指定盘符/目录下的 .exe 文件并筛选可用于 shellcode 注入的宿主。

筛选顺序（中间统计按此顺序逐级计数）：
1. 32 位 PE
2. DllCharacteristics 包含 DYNAMIC_BASE（固定基址文件排除）
3. 有数字签名目录（Security DataDirectory 非空）
4. MT 编译（未导入 MD 的 CRT DLL）
5. 数字签名有效（常驻 PowerShell 工作组调用 Get-AuthenticodeSignature）
6. 签名公司未在排除列表中

并发结构：
    目录枚举(生产者，有界文件队列)
        -> PE 解析线程池(检查 1~4)
        -> 有界签名队列
        -> 常驻 PowerShell 签名工作组(每进程同时处理一个任务)
        -> 有界结果队列
        -> 主线程汇总统计、刷新进度、按原枚举序号输出 matched_files

所有队列都有容量上限；统计只由主线程更新；最终 matched_files 按枚举顺序输出，
以便与 单文件去重.py 的“先出现者保留”规则兼容。
"""

import argparse
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional

import pefile


# ============================================================================
# 配置
# ============================================================================

EXCLUDED_COMPANIES = [
    "Microsoft Corporation",
    "Microsoft Windows",
    "Adobe Systems",
    "Google LLC",
    "Apple Inc.",
    # 添加更多要排除的公司名称
]

# MD 运行时库的特征 - 动态链接的 CRT 库（需要排除）
MD_RUNTIME_DLLS = [
    "msvcr",     # MSVC Runtime DLL (msvcr90.dll, msvcr100.dll, etc.)
    "msvcp",     # MSVC++ Runtime DLL
    "vcruntime", # Visual C++ Runtime
    "ucrtbase",  # Universal CRT
]

EXCLUDED_DIR_NAMES = {
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
}

DEFAULT_WORKERS = 8
DEFAULT_SIGN_WORKERS = 4
DEFAULT_FILE_QUEUE_SIZE = 256
DEFAULT_SIGN_QUEUE_SIZE = 128
DEFAULT_RESULT_QUEUE_SIZE = 256
DEFAULT_SIGN_TIMEOUT = 10.0
MAX_SIGN_RETRIES = 1

SIGNATURE_WORKER_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "scan_signature_worker.ps1"
)

_EOF = object()
_CLOSED = object()


# ============================================================================
# 数据结构
# ============================================================================

@dataclass
class WorkItem:
    seq: int
    path: str


@dataclass
class SignatureTask:
    seq: int
    path: str
    size: int
    image_base: int
    dll_characteristics: int


@dataclass
class ScanResult:
    seq: int
    path: str
    status: str  # match / reject / error
    reason: str = ""
    record: Optional[dict] = None
    passed_32bit: bool = False
    passed_dynamic_base: bool = False
    has_signature: bool = False
    passed_mt: bool = False
    signature_valid: bool = False
    error: Optional[str] = None


@dataclass
class SignatureOutcomeMessage:
    task: SignatureTask
    status: Optional[str] = None
    subject: Optional[str] = None
    error_kind: Optional[str] = None
    error: Optional[str] = None


class SignatureProcessError(Exception):
    def __init__(self, kind: str, message: str = ""):
        super().__init__(message or kind)
        self.kind = kind


def _put_with_stop(q: queue.Queue, item, stop_event: threading.Event) -> bool:
    """带容量上限的入队，同时响应停止信号。"""
    while not stop_event.is_set():
        try:
            q.put(item, timeout=0.1)
            return True
        except queue.Full:
            continue
    return False


def _extract_company(subject: Optional[str]) -> Optional[str]:
    """从签名者 Subject 中提取 CN，保持与原脚本一致的解析规则。"""
    if not subject:
        return None
    for part in subject.split(","):
        part = part.strip()
        if part.startswith("CN="):
            return part[3:].strip('"')
    return None


def _format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return "%d:%02d:%02d" % (hours, minutes, secs)
    return "%02d:%02d" % (minutes, secs)


# ============================================================================
# 常驻 PowerShell 签名验证进程
# ============================================================================

class PersistentSignatureWorker:
    """
    一个长驻 PowerShell 进程，通过 stdin/stdout 的 JSON 行协议一次处理一个签名任务。

    - 优先使用 pwsh.exe，其次 powershell.exe（由调用方选择传入）。
    - stderr 由独立线程持续读取，避免管道写满导致子进程阻塞。
    - 超时/崩溃后进程被终止；下一次 verify() 会自动启动新进程。
    """

    def __init__(self, ps_exe: str, script_path: str, timeout: float):
        self.ps_exe = ps_exe
        self.script_path = script_path
        self.timeout = timeout
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._out_queue: Optional[queue.Queue] = None
        self._stderr_tail = deque(maxlen=30)
        self._next_id = 0
        self._closed = False

    def _stop_process_locked(self, notify: bool = True):
        proc = self._proc
        out_q = self._out_queue
        self._proc = None
        self._out_queue = None

        if out_q is not None and notify:
            try:
                out_q.put(_CLOSED)
            except Exception:
                pass

        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _read_stdout(self, stream, out_q: queue.Queue):
        try:
            for raw in iter(stream.readline, b""):
                try:
                    line = raw.decode("utf-8", "replace").strip()
                except Exception:
                    continue
                if line:
                    out_q.put(line)
        finally:
            try:
                out_q.put(_EOF)
            except Exception:
                pass
            try:
                stream.close()
            except Exception:
                pass

    def _read_stderr(self, stream):
        try:
            for raw in iter(stream.readline, b""):
                try:
                    line = raw.decode("utf-8", "replace").rstrip()
                except Exception:
                    continue
                if line:
                    self._stderr_tail.append(line)
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _start_locked(self):
        if self._closed:
            raise SignatureProcessError("closed", "signature worker closed")

        if self._proc is not None:
            if self._proc.poll() is None:
                return self._proc, self._out_queue
            self._stop_process_locked(notify=False)

        try:
            proc = subprocess.Popen(
                [
                    self.ps_exe,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    self.script_path,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as exc:
            raise SignatureProcessError("worker", "failed to start PowerShell: %s" % exc)

        out_q: queue.Queue = queue.Queue()
        self._proc = proc
        self._out_queue = out_q
        self._stderr_tail.clear()

        threading.Thread(
            target=self._read_stdout, args=(proc.stdout, out_q),
            name="ps-stdout", daemon=True
        ).start()
        threading.Thread(
            target=self._read_stderr, args=(proc.stderr,),
            name="ps-stderr", daemon=True
        ).start()
        return proc, out_q

    def verify(self, path: str):
        """
        发送一个签名验证请求并等待结果。
        返回 (status, subject)；通信类异常抛出 SignatureProcessError。
        """
        with self._lock:
            proc, out_q = self._start_locked()
            req_id = str(self._next_id)
            self._next_id += 1
            payload = (
                json.dumps({"id": req_id, "path": path}, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except Exception as exc:
                self._stop_process_locked(notify=False)
                raise SignatureProcessError("comm", "request write failed: %s" % exc)

        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                with self._lock:
                    self._stop_process_locked(notify=False)
                raise SignatureProcessError(
                    "timeout", "signature verification timed out after %.1fs" % self.timeout
                )
            try:
                item = out_q.get(timeout=remaining)
            except queue.Empty:
                with self._lock:
                    self._stop_process_locked(notify=False)
                raise SignatureProcessError(
                    "timeout", "signature verification timed out after %.1fs" % self.timeout
                )

            if item is _CLOSED:
                raise SignatureProcessError("closed", "signature worker closed")
            if item is _EOF:
                with self._lock:
                    tail = " | ".join(list(self._stderr_tail)[-3:])
                    self._stop_process_locked(notify=False)
                raise SignatureProcessError(
                    "crash",
                    "signature worker exited%s" % (": " + tail if tail else "")
                )

            try:
                resp = json.loads(item)
            except Exception:
                # 忽略 PowerShell 可能输出的非 JSON 噪声行，继续等待本次响应。
                continue

            resp_id = resp.get("id")
            if resp_id is not None and str(resp_id) != req_id:
                continue

            if not resp.get("ok"):
                raise SignatureProcessError(
                    "worker", str(resp.get("error") or "signature worker error")
                )
            return resp.get("status"), resp.get("subject")

    def restart(self):
        with self._lock:
            self._stop_process_locked(notify=False)

    def close(self):
        with self._lock:
            self._closed = True
            self._stop_process_locked(notify=True)


class SignatureWorkerPool:
    """签名验证线程池：每个线程拥有一个常驻 PowerShell 进程，一次处理一个任务。"""

    def __init__(
        self,
        worker_count: int,
        ps_exe: str,
        script_path: str,
        sign_queue: queue.Queue,
        result_queue: queue.Queue,
        stop_event: threading.Event,
        timeout: float,
    ):
        self.sign_queue = sign_queue
        self.result_queue = result_queue
        self.stop_event = stop_event
        self.timeout = timeout
        self.workers = [
            PersistentSignatureWorker(ps_exe, script_path, timeout)
            for _ in range(worker_count)
        ]
        self.threads = [
            threading.Thread(
                target=self._loop, args=(worker,), name="sign-%d" % idx, daemon=True
            )
            for idx, worker in enumerate(self.workers)
        ]

    def start(self):
        for thread in self.threads:
            thread.start()

    def _verify_with_retry(self, worker: PersistentSignatureWorker, task: SignatureTask):
        attempt = 0
        last_kind = "worker"
        last_error = "unknown signature worker error"

        while attempt <= MAX_SIGN_RETRIES:
            if self.stop_event.is_set():
                return None
            try:
                status, subject = worker.verify(task.path)
                return SignatureOutcomeMessage(
                    task=task, status=status, subject=subject
                )
            except SignatureProcessError as exc:
                last_kind = exc.kind
                last_error = str(exc)
                if self.stop_event.is_set():
                    return None
                if exc.kind == "closed":
                    break
                attempt += 1

        return SignatureOutcomeMessage(
            task=task, error_kind=last_kind, error=last_error
        )

    def _loop(self, worker: PersistentSignatureWorker):
        try:
            while not self.stop_event.is_set():
                try:
                    task = self.sign_queue.get(timeout=0.1)
                except queue.Empty:
                    continue

                outcome = self._verify_with_retry(worker, task)
                if outcome is None or self.stop_event.is_set():
                    continue
                if not _put_with_stop(self.result_queue, outcome, self.stop_event):
                    break
        finally:
            worker.close()

    def stop(self):
        for worker in self.workers:
            worker.close()

    def join(self, timeout: float = 2.0):
        for thread in self.threads:
            if thread.is_alive():
                thread.join(timeout=timeout)


# ============================================================================
# 扫描器
# ============================================================================

class PEScanner:
    def __init__(
        self,
        drive_letter: str,
        workers: int = DEFAULT_WORKERS,
        sign_workers: int = DEFAULT_SIGN_WORKERS,
        verbose: bool = False,
        file_queue_size: int = DEFAULT_FILE_QUEUE_SIZE,
        sign_queue_size: int = DEFAULT_SIGN_QUEUE_SIZE,
        result_queue_size: int = DEFAULT_RESULT_QUEUE_SIZE,
        sign_timeout: float = DEFAULT_SIGN_TIMEOUT,
    ):
        self.drive_letter = drive_letter.rstrip("\\")
        self.workers = workers
        self.sign_workers = sign_workers
        self.verbose = verbose
        self.file_queue_size = file_queue_size
        self.sign_queue_size = sign_queue_size
        self.result_queue_size = result_queue_size
        self.sign_timeout = sign_timeout

        self.matched_files: List[Dict] = []
        self.scan_stats: Dict[str, int] = {}
        self._reset_run_state()

        self._max_files: Optional[int] = None
        self._file_queue: Optional[queue.Queue] = None
        self._sign_queue: Optional[queue.Queue] = None
        self._result_queue: Optional[queue.Queue] = None
        self._signature_pool: Optional[SignatureWorkerPool] = None
        self._producer_thread: Optional[threading.Thread] = None
        self._pe_threads: List[threading.Thread] = []
        self._start_time = 0.0
        self._last_progress = 0.0
        self._progress_width = 0
        self._progress_active = False

    # ---------------------------- 基础检查 ----------------------------

    def _reset_run_state(self):
        self.matched_files = []
        self.scan_stats = {
            "total_exe": 0,
            "is_32bit": 0,
            "has_mt_runtime": 0,
            "has_signature": 0,
            "signature_valid": 0,
            "has_dynamic_base": 0,
            "passed_all": 0,
            "errors": 0,
            # 新增诊断计数：区分签名无效 / 超时 / 进程崩溃 / 通信异常 / worker 报错
            "signature_invalid": 0,
            "signature_timeout": 0,
            "signature_crash": 0,
            "signature_comm_errors": 0,
            "signature_worker_errors": 0,
        }
        self._stop_event = threading.Event()
        self._enumeration_done = threading.Event()
        self._state_lock = threading.Lock()
        self._discovered_count = 0
        self._completed_count = 0
        self._matched_by_seq: Dict[int, Dict] = {}

    def is_32bit_pe(self, pe: pefile.PE) -> bool:
        try:
            return pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE[
                "IMAGE_FILE_MACHINE_I386"
            ]
        except Exception:
            return False

    def is_mt_compiled(self, pe: pefile.PE) -> bool:
        """导入表里不含 MD 的 CRT DLL 即判为 MT；与原脚本规则一致。"""
        try:
            if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                return True
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore").lower()
                for md_runtime in MD_RUNTIME_DLLS:
                    if md_runtime.lower() in dll_name:
                        return False
            return True
        except Exception:
            return False

    def has_digital_signature(self, pe: pefile.PE) -> bool:
        """Security DataDirectory 非空即认为带签名目录。"""
        try:
            security_dir_idx = pefile.DIRECTORY_ENTRY[
                "IMAGE_DIRECTORY_ENTRY_SECURITY"
            ]
            if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > security_dir_idx:
                security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[security_dir_idx]
                return security_dir.VirtualAddress != 0 and security_dir.Size != 0
        except Exception:
            pass
        return False

    def check_dynamic_base(self, pe: pefile.PE) -> bool:
        """True: 包含 DYNAMIC_BASE（动态基址）；False: 固定基址。"""
        try:
            return bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
        except Exception:
            return False

    def is_company_excluded(self, company_name: Optional[str]) -> bool:
        if not company_name:
            return False
        company_lower = company_name.lower()
        for excluded in EXCLUDED_COMPANIES:
            if excluded.lower() in company_lower:
                return True
        return False

    # ---------------------------- 生产者 ----------------------------

    def _producer_loop(self, start_path: str):
        seq = 0
        try:
            for root, dirs, files in os.walk(start_path):
                if self._stop_event.is_set():
                    return
                dirs[:] = [
                    d for d in dirs if d.lower() not in EXCLUDED_DIR_NAMES
                ]
                for name in files:
                    if self._stop_event.is_set():
                        return
                    if not name.lower().endswith(".exe"):
                        continue
                    if self._max_files is not None and seq >= self._max_files:
                        return

                    item = WorkItem(seq=seq, path=os.path.join(root, name))
                    seq += 1
                    with self._state_lock:
                        self._discovered_count = seq
                    if not _put_with_stop(self._file_queue, item, self._stop_event):
                        return
        except Exception as exc:
            print("\n[!] Directory enumeration error: %s" % exc, file=sys.stderr)
        finally:
            self._enumeration_done.set()

    # ---------------------------- PE 阶段 ----------------------------

    def _inspect_file(self, item: WorkItem):
        """
        在单个 pefile 打开中完成 32位 / DYNAMIC_BASE / 签名目录 / MT 检查。
        通过全部检查时返回 ("signature", SignatureTask)，否则返回 ScanResult。
        """
        pe = None
        passed_32bit = False
        passed_dynamic = False
        has_signature = False
        passed_mt = False

        try:
            pe = pefile.PE(item.path, fast_load=True)

            if not self.is_32bit_pe(pe):
                return ScanResult(item.seq, item.path, "reject", "not_32bit")

            passed_32bit = True
            if not self.check_dynamic_base(pe):
                return ScanResult(
                    item.seq, item.path, "reject", "no_dynamic_base",
                    passed_32bit=True,
                )

            passed_dynamic = True
            if not self.has_digital_signature(pe):
                return ScanResult(
                    item.seq, item.path, "reject", "no_signature",
                    passed_32bit=True, passed_dynamic_base=True,
                )

            has_signature = True
            # 只有通过头部廉价过滤的文件才解析导入表。
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
                ]
            )
            if not self.is_mt_compiled(pe):
                return ScanResult(
                    item.seq, item.path, "reject", "not_mt",
                    passed_32bit=True,
                    passed_dynamic_base=True,
                    has_signature=True,
                )

            passed_mt = True
            image_base = int(pe.OPTIONAL_HEADER.ImageBase)
            dll_characteristics = int(pe.OPTIONAL_HEADER.DllCharacteristics)
            size = os.path.getsize(item.path)

            task = SignatureTask(
                seq=item.seq,
                path=item.path,
                size=size,
                image_base=image_base,
                dll_characteristics=dll_characteristics,
            )
            return ("signature", task)

        except pefile.PEFormatError as exc:
            return ScanResult(
                item.seq, item.path, "error", "pe_error",
                passed_32bit=passed_32bit,
                passed_dynamic_base=passed_dynamic,
                has_signature=has_signature,
                passed_mt=passed_mt,
                error="invalid PE format: %s" % exc,
            )
        except PermissionError as exc:
            return ScanResult(
                item.seq, item.path, "error", "permission_denied",
                passed_32bit=passed_32bit,
                passed_dynamic_base=passed_dynamic,
                has_signature=has_signature,
                passed_mt=passed_mt,
                error="permission denied: %s" % exc,
            )
        except Exception as exc:
            return ScanResult(
                item.seq, item.path, "error", "file_error",
                passed_32bit=passed_32bit,
                passed_dynamic_base=passed_dynamic,
                has_signature=has_signature,
                passed_mt=passed_mt,
                error=str(exc),
            )
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass

    def _pe_worker_loop(self):
        while not self._stop_event.is_set():
            try:
                item = self._file_queue.get(timeout=0.1)
            except queue.Empty:
                continue

            try:
                outcome = self._inspect_file(item)
            except Exception as exc:
                outcome = ScanResult(
                    item.seq, item.path, "error", "pe_error", error=str(exc)
                )

            if isinstance(outcome, tuple):
                # ("signature", SignatureTask)
                if not _put_with_stop(self._sign_queue, outcome[1], self._stop_event):
                    break
            else:
                if not _put_with_stop(self._result_queue, outcome, self._stop_event):
                    break

    # ---------------------------- 结果汇总（仅主线程） ----------------------------

    def _finalize_signature(self, msg: SignatureOutcomeMessage) -> ScanResult:
        task = msg.task
        base_flags = dict(
            passed_32bit=True,
            passed_dynamic_base=True,
            has_signature=True,
            passed_mt=True,
        )

        if msg.error_kind is not None:
            reason_map = {
                "timeout": "signature_timeout",
                "crash": "signature_crash",
                "comm": "signature_comm_error",
                "worker": "signature_worker_error",
                "closed": "signature_comm_error",
            }
            reason = reason_map.get(msg.error_kind, "signature_worker_error")
            return ScanResult(
                task.seq, task.path, "error", reason,
                error="%s: %s" % (msg.error_kind, msg.error or ""),
                **base_flags,
            )

        status = msg.status or ""
        if status != "Valid":
            return ScanResult(
                task.seq, task.path, "reject", "signature_invalid",
                error="Signature status: %s" % (status or "unknown"),
                **base_flags,
            )

        company = _extract_company(msg.subject)
        if self.is_company_excluded(company):
            return ScanResult(
                task.seq, task.path, "reject", "company_excluded",
                signature_valid=True,
                **base_flags,
            )

        record = {
            "path": task.path,
            "size": task.size,
            "company": company,
            "image_base": hex(task.image_base),
            "aslr": bool(task.dll_characteristics & 0x0040),
            "cfg": bool(task.dll_characteristics & 0x4000),
        }
        return ScanResult(
            task.seq, task.path, "match", record=record,
            signature_valid=True,
            **base_flags,
        )

    def _apply_result(self, result: ScanResult):
        stats = self.scan_stats
        stats["total_exe"] += 1

        if result.passed_32bit:
            stats["is_32bit"] += 1
        if result.passed_dynamic_base:
            stats["has_dynamic_base"] += 1
        if result.has_signature:
            stats["has_signature"] += 1
        if result.passed_mt:
            stats["has_mt_runtime"] += 1
        if result.signature_valid:
            stats["signature_valid"] += 1

        if result.status == "match":
            stats["passed_all"] += 1
            self._matched_by_seq[result.seq] = result.record
        elif result.status == "error":
            stats["errors"] += 1
            if result.reason == "signature_timeout":
                stats["signature_timeout"] += 1
            elif result.reason == "signature_crash":
                stats["signature_crash"] += 1
            elif result.reason == "signature_comm_error":
                stats["signature_comm_errors"] += 1
            elif result.reason == "signature_worker_error":
                stats["signature_worker_errors"] += 1
        elif result.reason == "signature_invalid":
            stats["signature_invalid"] += 1

        if self.verbose:
            if result.status == "match":
                self._write_verbose("[MATCH] %s" % result.path)
            elif result.status == "error":
                self._write_verbose(
                    "[ERROR] %s (%s): %s" % (result.path, result.reason, result.error)
                )
            else:
                self._write_verbose("[SKIP] %s (%s)" % (result.path, result.reason))

    def _handle_result_message(self, message):
        if isinstance(message, SignatureOutcomeMessage):
            result = self._finalize_signature(message)
        else:
            result = message
        self._apply_result(result)
        with self._state_lock:
            self._completed_count += 1

    def _is_done(self) -> bool:
        with self._state_lock:
            return (
                self._enumeration_done.is_set()
                and self._completed_count >= self._discovered_count
            )

    def _consume_results(self):
        while True:
            if self._is_done() and self._result_queue.empty():
                break
            try:
                message = self._result_queue.get(timeout=0.1)
            except queue.Empty:
                self._maybe_update_progress()
                continue
            self._handle_result_message(message)
            self._maybe_update_progress()

    def _consume_pending_results(self):
        """主线程在中断后把已经进入结果队列的完成结果结算掉。"""
        while True:
            try:
                message = self._result_queue.get_nowait()
            except queue.Empty:
                break
            self._handle_result_message(message)

    # ---------------------------- 进度显示 ----------------------------

    def _format_progress(self) -> str:
        with self._state_lock:
            discovered = self._discovered_count
            completed = self._completed_count

        elapsed = max(1e-9, time.monotonic() - self._start_time)
        rate = completed / elapsed
        queued = self._file_queue.qsize() if self._file_queue else 0
        sig_queued = self._sign_queue.qsize() if self._sign_queue else 0
        inflight = max(0, discovered - completed)
        stats = self.scan_stats

        if self._enumeration_done.is_set():
            total = discovered
            percent = (100.0 * completed / total) if total else 100.0
            remaining = max(0, total - completed)
            eta = _format_duration(remaining / rate) if rate > 0 else "--:--"
            return (
                "[扫描] %d/%d (%.1f%%) 匹配=%d 错误=%d 速率=%.1f/s "
                "ETA=%s 文件队列=%d 签名队列=%d 在途=%d"
                % (
                    completed, total, percent, stats["passed_all"], stats["errors"],
                    rate, eta, queued, sig_queued, inflight,
                )
            )
        return (
            "[枚举中] 发现=%d 完成=%d 匹配=%d 错误=%d 速率=%.1f/s "
            "文件队列=%d 签名队列=%d 在途=%d"
            % (
                discovered, completed, stats["passed_all"], stats["errors"],
                rate, queued, sig_queued, inflight,
            )
        )

    def _maybe_update_progress(self, force: bool = False, final: bool = False):
        now = time.monotonic()
        is_tty = getattr(sys.stdout, "isatty", lambda: False)()
        interval = 0.25 if is_tty else 2.0
        if not force and (now - self._last_progress) < interval:
            return
        self._last_progress = now
        text = self._format_progress()

        if is_tty:
            width = max(len(text), self._progress_width)
            sys.stdout.write("\r" + text + " " * (width - len(text)))
            if final:
                sys.stdout.write("\n")
            sys.stdout.flush()
            self._progress_active = True
            self._progress_width = len(text)
            if final:
                self._progress_active = False
        else:
            print(text, flush=True)

    def _write_verbose(self, text: str):
        is_tty = getattr(sys.stdout, "isatty", lambda: False)()
        if is_tty and self._progress_active:
            sys.stdout.write("\r" + " " * self._progress_width + "\r")
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
            self._progress_width = 0
        else:
            print(text, flush=True)

    # ---------------------------- 主扫描入口 ----------------------------

    def scan_directory(self, start_path: str, max_files: Optional[int] = None):
        self._max_files = max_files if (max_files is not None and max_files > 0) else None
        print(f"\n[+] Starting scan from: {start_path}")
        print(f"[+] Excluded companies: {', '.join(EXCLUDED_COMPANIES)}")
        print(
            f"[+] Workers: scan={self.workers}, sign={self.sign_workers}, "
            f"queues={self.file_queue_size}/{self.sign_queue_size}/{self.result_queue_size}"
        )

        ps_exe = shutil.which("pwsh") or shutil.which("powershell")
        if not ps_exe:
            raise RuntimeError("pwsh/powershell not found; cannot verify signatures")
        if not os.path.exists(SIGNATURE_WORKER_SCRIPT):
            raise RuntimeError(
                "signature worker script not found: %s" % SIGNATURE_WORKER_SCRIPT
            )

        self._reset_run_state()
        self._file_queue = queue.Queue(maxsize=self.file_queue_size)
        self._sign_queue = queue.Queue(maxsize=self.sign_queue_size)
        self._result_queue = queue.Queue(maxsize=self.result_queue_size)
        self._start_time = time.monotonic()
        self._last_progress = 0.0
        self._progress_width = 0
        self._progress_active = False

        self._signature_pool = SignatureWorkerPool(
            worker_count=self.sign_workers,
            ps_exe=ps_exe,
            script_path=SIGNATURE_WORKER_SCRIPT,
            sign_queue=self._sign_queue,
            result_queue=self._result_queue,
            stop_event=self._stop_event,
            timeout=self.sign_timeout,
        )
        self._producer_thread = threading.Thread(
            target=self._producer_loop, args=(start_path,), name="pe-walk", daemon=True
        )
        self._pe_threads = [
            threading.Thread(target=self._pe_worker_loop, name="pe-%d" % i, daemon=True)
            for i in range(self.workers)
        ]

        try:
            self._producer_thread.start()
            for thread in self._pe_threads:
                thread.start()
            self._signature_pool.start()
            self._consume_results()
        except KeyboardInterrupt:
            print("\n[!] Scan interrupted by user")
            self._stop_event.set()
            self._signature_pool.stop()
            self._consume_pending_results()
        finally:
            self._stop_event.set()
            self._signature_pool.stop()
            self._signature_pool.join(timeout=3.0)
            for thread in self._pe_threads:
                if thread.is_alive():
                    thread.join(timeout=2.0)
            if self._producer_thread is not None and self._producer_thread.is_alive():
                self._producer_thread.join(timeout=2.0)
            # 收尾阶段再结算一次已经完成的结果（中断时尤其有用）。
            self._consume_pending_results()
            self.matched_files = [
                self._matched_by_seq[key] for key in sorted(self._matched_by_seq)
            ]
            self._maybe_update_progress(force=True, final=True)

    # ---------------------------- 结果输出 ----------------------------

    def print_results(self):
        print("\n")
        print("=" * 80)
        print("[+] SCAN COMPLETE")
        print("=" * 80)
        print("\nStatistics:")
        print(f"  Total .exe files scanned:     {self.scan_stats['total_exe']}")
        print(f"  32-bit PE files:              {self.scan_stats['is_32bit']}")
        print(f"  Files with DYNAMIC_BASE:      {self.scan_stats['has_dynamic_base']}")
        print(f"  Files with signature dir:     {self.scan_stats['has_signature']}")
        print(f"  MT compiled files:            {self.scan_stats['has_mt_runtime']}")
        print(f"  Files with valid signature:   {self.scan_stats['signature_valid']}")
        print(f"  Files passed all checks:      {self.scan_stats['passed_all']}")
        print(f"  Errors encountered:           {self.scan_stats['errors']}")
        print(f"    signature invalid:          {self.scan_stats['signature_invalid']}")
        print(f"    signature timeout:          {self.scan_stats['signature_timeout']}")
        print(f"    signature worker crash:     {self.scan_stats['signature_crash']}")
        print(f"    signature comm errors:      {self.scan_stats['signature_comm_errors']}")
        print(f"    signature worker errors:    {self.scan_stats['signature_worker_errors']}")

        if self.matched_files:
            print(f"\n[+] Found {len(self.matched_files)} matching files:")
            print("-" * 80)
            for i, file_info in enumerate(self.matched_files, 1):
                size_mb = file_info["size"] / (1024 * 1024)
                print(f"{i}. {file_info['path']}")
                print(
                    f"   Size: {size_mb:.2f} MB, Company: {file_info['company']}, "
                    f"ImageBase: {file_info.get('image_base', '?')}, "
                    f"ASLR: {file_info.get('aslr', '?')}, CFG: {file_info.get('cfg', '?')}"
                )
        else:
            print("\n[!] No files matched all criteria.")

    def save_results(self, output_file: str = "scan_results.json"):
        results = {
            "statistics": self.scan_stats,
            "matched_files": self.matched_files,
        }
        try:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            print(f"\n[+] Results saved to: {output_file}")
        except Exception as exc:
            print(f"\n[!] Error saving results: {exc}")


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if number <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return number


def main():
    parser = argparse.ArgumentParser(
        description="并发扫描 .exe，按 PE/MT/签名/DYNAMIC_BASE/公司规则筛选宿主"
    )
    parser.add_argument("path", nargs="?", help="要扫描的盘符或目录（不填则交互输入）")
    parser.add_argument("max_files", nargs="?", type=int, help="最多扫描的 .exe 数量")
    parser.add_argument("--workers", type=_positive_int, default=DEFAULT_WORKERS,
                        help="PE 解析工作线程数（默认 %(default)s）")
    parser.add_argument("--sign-workers", dest="sign_workers", type=_positive_int,
                        default=DEFAULT_SIGN_WORKERS,
                        help="签名验证 PowerShell 工作组数（默认 %(default)s）")
    parser.add_argument("--file-queue-size", dest="file_queue_size", type=_positive_int,
                        default=DEFAULT_FILE_QUEUE_SIZE,
                        help="文件路径队列容量（默认 %(default)s）")
    parser.add_argument("--sign-queue-size", dest="sign_queue_size", type=_positive_int,
                        default=DEFAULT_SIGN_QUEUE_SIZE,
                        help="待签名队列容量（默认 %(default)s）")
    parser.add_argument("--result-queue-size", dest="result_queue_size", type=_positive_int,
                        default=DEFAULT_RESULT_QUEUE_SIZE,
                        help="结果队列容量（默认 %(default)s）")
    parser.add_argument("--sign-timeout", dest="sign_timeout", type=float,
                        default=DEFAULT_SIGN_TIMEOUT,
                        help="单次签名验证超时秒数（默认 %(default)s）")
    parser.add_argument("--verbose", action="store_true", help="逐文件输出结果")
    args = parser.parse_args()

    print("=" * 80)
    print("PE File Scanner")
    print(
        "Filters: 32-bit, DYNAMIC_BASE, signature dir, MT, valid signature, "
        "company not excluded"
    )
    print("=" * 80)

    scan_path = args.path
    if not scan_path:
        scan_path = input(
            "\nEnter drive letter or directory to scan (e.g., C:, D:\\test): "
        ).strip()
    if not scan_path:
        print("[!] No path specified. Exiting.")
        return

    if not os.path.isdir(scan_path) and not scan_path.endswith(":"):
        scan_path += ":"

    if not os.path.exists(scan_path + "\\"):
        print(f"[!] Path {scan_path} does not exist or is not accessible.")
        return

    drive = scan_path
    scanner = PEScanner(
        drive,
        workers=args.workers,
        sign_workers=args.sign_workers,
        verbose=args.verbose,
        file_queue_size=args.file_queue_size,
        sign_queue_size=args.sign_queue_size,
        result_queue_size=args.result_queue_size,
        sign_timeout=args.sign_timeout,
    )
    try:
        scanner.scan_directory(drive + "\\", max_files=args.max_files)
    except Exception as exc:
        print(f"[!] Scan error: {exc}", file=sys.stderr)
        return
    scanner.print_results()
    scanner.save_results(f"scan_results_{drive[0]}.json")


if __name__ == "__main__":
    main()
