import sys
import os

# 尝试自动修复 Windows 下 Python 虚拟环境中 Tcl/Tk 路径丢失的问题
if os.name == 'nt':
    try:
        import tkinter
    except ImportError:
        pass
    else:
        base_prefix = sys.base_prefix
        possible_tcl_paths = [
            os.path.join(base_prefix, 'tcl', 'tcl8.6'),
            os.path.join(base_prefix, 'Python313', 'tcl', 'tcl8.6'),
            os.path.join(os.path.dirname(sys.executable), 'tcl', 'tcl8.6'),
            r"C:\Users\Administrator\AppData\Local\Programs\Python\Python313\tcl\tcl8.6",
        ]
        for path in possible_tcl_paths:
            if os.path.exists(path):
                os.environ['TCL_LIBRARY'] = path
                os.environ['TK_LIBRARY'] = path.replace('tcl8.6', 'tk8.6')
                break

import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except Exception:
    DND_FILES = None
    TkinterDnD = None

import io
import json
import queue
import re
import subprocess
import threading
import time
import urllib.request
import contextlib


SCRIPT_1 = '生成json.py'
SCRIPT_2 = '三次分段_自动导入.py'
STATUS_URL = 'http://127.0.0.1:8000/status'
PDF_ICON_DIR = r"C:\Users\Administrator\Downloads\pdfico"


class Cancelled(Exception):
    pass


class AutomationApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Python 流程自动化工具")
        self.root.geometry("760x560")

        # 当前工作目录 (默认为脚本所在目录)
        self.work_dir = os.path.dirname(os.path.abspath(__file__))
        os.chdir(self.work_dir)
        if self.work_dir not in sys.path:
            sys.path.insert(0, self.work_dir)

        self.log_queue = queue.Queue()
        self.cancel_event = threading.Event()
        self.current_process = None
        self.current_process_lock = threading.Lock()
        self.worker_thread = None

        self.create_widgets()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.poll_queue)

    def create_widgets(self):
        top_frame = tk.Frame(self.root, pady=10)
        top_frame.pack(fill=tk.X, padx=10)

        self.btn_select = tk.Button(
            top_frame, text="选择文件 (支持多选)", command=self.select_files,
            width=20, height=2
        )
        self.btn_select.pack(side=tk.LEFT, padx=5)

        self.btn_stop = tk.Button(
            top_frame, text="停止", command=self.stop_processing,
            width=10, height=2, state='disabled'
        )
        self.btn_stop.pack(side=tk.RIGHT, padx=5)

        self.btn_start = tk.Button(
            top_frame, text="开始处理", command=self.start_processing_thread,
            bg="green", fg="white", width=15, height=2
        )
        self.btn_start.pack(side=tk.RIGHT, padx=5)

        list_frame = tk.LabelFrame(self.root, text="待处理文件列表", pady=5, padx=5)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.file_listbox = tk.Listbox(list_frame, selectmode=tk.MULTIPLE, height=8)
        self.file_listbox.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        scrollbar = tk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.file_listbox.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.file_listbox.config(yscrollcommand=scrollbar.set)

        try:
            if DND_FILES:
                self.file_listbox.drop_target_register(DND_FILES)
                self.file_listbox.dnd_bind('<<Drop>>', self.drop_files)
        except Exception as e:
            print(f"DnD registration failed: {e}")

        log_frame = tk.LabelFrame(self.root, text="执行日志", pady=5, padx=5)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.log_text = scrolledtext.ScrolledText(log_frame, height=10, state='disabled')
        self.log_text.pack(fill=tk.BOTH, expand=True)

    def drop_files(self, event):
        files = self.parse_drop_files(event.data)
        for f in files:
            if f and f not in self.file_listbox.get(0, tk.END):
                self.file_listbox.insert(tk.END, f)
        self.log_async(f"已拖入 {len(files)} 个文件。")

    def parse_drop_files(self, data):
        """解析拖放的路径数据 (处理包含空格的路径)"""
        if not data:
            return []
        try:
            return [str(p) for p in self.root.tk.splitlist(data)]
        except Exception:
            paths = []
            if '{' in data:
                parts = re.split(r'\} \{|\} | \{', data)
                for p in parts:
                    p = p.strip('{} ')
                    if p:
                        paths.append(p)
            else:
                paths = data.split()
            return paths

    def log_async(self, message):
        self.log_queue.put(("log", str(message)))

    def append_log(self, message):
        self.log_text.config(state='normal')
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        self.log_text.config(state='disabled')

    def poll_queue(self):
        try:
            while True:
                kind, payload = self.log_queue.get_nowait()
                if kind == "log":
                    self.append_log(payload)
                elif kind == "finished":
                    self.handle_finished(*payload)
        except queue.Empty:
            pass
        except Exception as exc:
            try:
                self.append_log(f"[!] 界面日志处理异常: {exc}")
            except Exception:
                pass
        self.root.after(100, self.poll_queue)

    def select_files(self):
        filetypes = (("可执行文件", "*.exe"), ("所有文件", "*.*"))
        files = filedialog.askopenfilenames(
            title="选择要处理的文件", initialdir=self.work_dir, filetypes=filetypes
        )
        if files:
            self.file_listbox.delete(0, tk.END)
            for file in files:
                self.file_listbox.insert(tk.END, file)
            self.log_async(f"已加载 {len(files)} 个文件。")

    def start_processing_thread(self):
        files = list(self.file_listbox.get(0, tk.END))
        if not files:
            messagebox.showwarning("提示", "没有选择文件。")
            return

        self.btn_start.config(state='disabled')
        self.btn_select.config(state='disabled')
        self.btn_stop.config(state='normal', text="停止")
        self.cancel_event.clear()

        self.worker_thread = threading.Thread(
            target=self.process_files, args=(files,), daemon=True
        )
        self.worker_thread.start()

    def stop_processing(self):
        if self.worker_thread is None or not self.worker_thread.is_alive():
            return
        self.btn_stop.config(state='disabled', text="正在停止...")
        self.cancel_event.set()
        self.log_async("[*] 收到停止请求，正在终止当前子进程...")
        with self.current_process_lock:
            proc = self.current_process
        if proc is not None and proc.poll() is None:
            self.kill_process_tree(proc)

    def kill_process_tree(self, proc):
        if proc is None or proc.poll() is not None:
            return
        try:
            if os.name == 'nt':
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                    timeout=5,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def update_config(self, file_path):
        try:
            file_path = os.path.abspath(file_path)
            base_path = os.path.dirname(file_path) + "\\"
            process_name = os.path.basename(file_path)
            config_data = {
                "进程名": process_name,
                "BasePath": base_path,
            }
            with open(os.path.join(self.work_dir, "config.json"), 'w', encoding='utf-8') as f:
                json.dump(config_data, f, indent=4, ensure_ascii=False)
            self.log_async(f"[*] 已更新 config.json: 进程名={process_name}, BasePath={base_path}")
            return True
        except Exception as e:
            self.log_async(f"[!] 更新配置失败: {e}")
            return False

    def preflight_server(self):
        try:
            with urllib.request.urlopen(STATUS_URL, timeout=2) as response:
                data = json.loads(response.read().decode('utf-8'))
        except Exception as e:
            raise RuntimeError(
                f"本地测试服务未启动或不可用 ({STATUS_URL}): {e}"
            ) from e
        if not data.get("server_running"):
            raise RuntimeError(f"本地测试服务状态异常: {data}")
        if int(data.get("connected_clients", 0)) > 0:
            raise RuntimeError(
                "本地测试服务已存在客户端连接；请先清理/重启测试服务再开始批量测试。"
            )
        self.log_async(f"[*] 本地测试服务正常: {data}")

    def preflight_files(self):
        required = [SCRIPT_1, SCRIPT_2, "生成图标.py", "batch_config.json", "config.json"]
        for name in required:
            path = os.path.join(self.work_dir, name)
            if not os.path.isfile(path):
                raise RuntimeError(f"缺少必要文件: {path}")

        final_dir = os.path.join(os.path.dirname(self.work_dir), "上海冲锋_最终服务器")
        for name in ("ShellCodeOEP.bin", "ShellCodeOEP.json", "InitEnv.bin", "InitEnv.json", "FindHash.bin", "FindHash.json"):
            path = os.path.join(final_dir, name)
            if not os.path.isfile(path):
                raise RuntimeError(f"最终服务器 shellcode 缺失: {path}")

        with open(os.path.join(self.work_dir, "batch_config.json"), "r", encoding="utf-8") as f:
            batch_config = json.load(f)
        if not isinstance(batch_config, list) or not batch_config or not batch_config[0].get("output_name"):
            raise RuntimeError("batch_config.json 缺少有效的第一项 output_name")

        if not os.path.isdir(PDF_ICON_DIR) or not any(
            name.lower().endswith('.ico') for name in os.listdir(PDF_ICON_DIR)
        ):
            raise RuntimeError(f"图标目录不存在或没有 .ico 文件: {PDF_ICON_DIR}")

    def run_script(self, script_name, args=None):
        cmd = [sys.executable, script_name] + list(args or [])
        self.log_async(f"[*] 正在运行: {script_name} ...")

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                cwd=self.work_dir,
                env=env,
                encoding='utf-8',
                errors='replace',
                bufsize=1,
                creationflags=creationflags,
            )
        except Exception as e:
            self.log_async(f"[!] 启动子进程失败: {e}")
            return -1, []

        with self.current_process_lock:
            self.current_process = proc

        collected = []

        def reader():
            try:
                for line in proc.stdout:
                    text = line.rstrip("\r\n")
                    collected.append(text)
                    self.log_async(f"[{script_name}] {text}")
            except Exception as e:
                self.log_async(f"[!] 读取 {script_name} 输出失败: {e}")
            finally:
                try:
                    proc.stdout.close()
                except Exception:
                    pass

        reader_thread = threading.Thread(target=reader, daemon=True)
        reader_thread.start()

        while proc.poll() is None:
            if self.cancel_event.is_set():
                self.kill_process_tree(proc)
                break
            time.sleep(0.05)

        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.kill_process_tree(proc)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass

        reader_thread.join(timeout=1)
        with self.current_process_lock:
            if self.current_process is proc:
                self.current_process = None

        self.log_async(f"[*] {script_name} 结束，返回码: {proc.returncode}")
        return proc.returncode, collected

    def format_script_failure(self, script_name, returncode, lines, max_lines=80):
        """把子脚本输出尾部附加到异常信息，确保日志区能看到失败原因。"""
        tail = "\n".join(lines[-max_lines:]).strip() if lines else ""
        if not tail:
            tail = "(子脚本没有输出)"
        return (
            f"{script_name} 执行失败，返回码: {returncode}\n"
            f"----- 子脚本输出尾部 -----\n{tail}"
        )

    def replace_icon(self, final_path):
        if self.cancel_event.is_set():
            raise Cancelled()
        try:
            import 生成图标
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                生成图标.replace_icons_only([final_path], strict=True)
            for line in buffer.getvalue().splitlines():
                self.log_async(f"[icon] {line}")
        except SystemExit as e:
            raise RuntimeError(f"图标替换失败，退出码: {e.code}") from e
        except Exception as e:
            raise RuntimeError(f"图标替换失败: {e}") from e

        if not os.path.isfile(final_path):
            raise RuntimeError(f"图标替换后目标文件不存在: {final_path}")
        self.log_async(f"[+] 图标替换完成: {final_path}")

    def process_files(self, files):
        outputs = []
        failure = None
        canceled = False

        try:
            self.preflight_files()
            self.preflight_server()
            total = len(files)
            for i, file_path in enumerate(files):
                if self.cancel_event.is_set():
                    raise Cancelled()
                file_path = os.path.abspath(file_path.replace('/', '\\'))
                self.log_async(
                    f"\n{'=' * 20} 开始处理 ({i + 1}/{total}): {os.path.basename(file_path)} {'=' * 20}"
                )

                if not self.update_config(file_path):
                    raise RuntimeError("配置更新失败")

                if self.cancel_event.is_set():
                    raise Cancelled()
                code, lines1 = self.run_script(SCRIPT_1)
                if self.cancel_event.is_set():
                    raise Cancelled()
                if code != 0:
                    raise RuntimeError(
                        self.format_script_failure(SCRIPT_1, code, lines1)
                    )

                if self.cancel_event.is_set():
                    raise Cancelled()
                code, lines = self.run_script(SCRIPT_2)
                if self.cancel_event.is_set():
                    raise Cancelled()
                if code != 0:
                    raise RuntimeError(
                        self.format_script_failure(SCRIPT_2, code, lines)
                    )

                final_path = None
                for line in lines:
                    stripped = line.strip()
                    if stripped.startswith("[FINAL_OUTPUT]"):
                        final_path = stripped[len("[FINAL_OUTPUT]"):].strip()
                if not final_path:
                    tail = "\n".join(lines[-40:]).strip() if lines else ""
                    if not tail:
                        tail = "(子脚本没有输出)"
                    raise RuntimeError(
                        "Step 2 返回成功，但没有输出 [FINAL_OUTPUT] 路径\n"
                        "----- 子脚本输出尾部 -----\n" + tail
                    )
                if not os.path.isfile(final_path):
                    raise RuntimeError(f"最终产物不存在: {final_path}")
                self.log_async(f"[*] 最终产物: {final_path}")

                if self.cancel_event.is_set():
                    raise Cancelled()
                self.replace_icon(final_path)

                outputs.append(final_path)
                self.log_async(f"[+] 文件处理完成: {os.path.basename(file_path)} -> {final_path}")

            self.log_async(f"\n{'=' * 20} 所有任务完成 {'=' * 20}")

        except Cancelled:
            canceled = True
            failure = "用户已取消任务"
            self.log_async("[!] 任务已取消，批次停止。")
        except Exception as e:
            import traceback

            failure = f"{type(e).__name__}: {e}"
            self.log_async(f"[!] 批次失败并停止: {failure}")
            self.log_async(traceback.format_exc().rstrip())
        finally:
            self.log_queue.put(("finished", (failure is None, canceled, outputs, failure)))

    def handle_finished(self, success, canceled, outputs, failure):
        self.btn_start.config(state='normal')
        self.btn_select.config(state='normal')
        self.btn_stop.config(state='disabled', text="停止")
        self.worker_thread = None
        # 批次结束后清空待处理文件列表（成功、取消、失败都视为本次处理已结束）
        self.file_listbox.delete(0, tk.END)

        if success:
            details = "\n".join(outputs)
            self.log_async(f"[+] 全部处理完成，共 {len(outputs)} 个。")
            messagebox.showinfo("完成", f"全部处理完成！\n{details}")
        elif canceled:
            self.log_async("[*] 已停止。")
            messagebox.showinfo("已取消", "任务已取消，批次已停止。")
        else:
            self.log_async(f"[!] 处理失败: {failure}")
            messagebox.showerror("失败", f"处理失败，批次已停止：\n{failure}")

    def on_close(self):
        self.cancel_event.set()
        with self.current_process_lock:
            proc = self.current_process
        if proc is not None and proc.poll() is None:
            self.kill_process_tree(proc)
        self.root.destroy()


if __name__ == "__main__":
    root = TkinterDnD.Tk() if TkinterDnD is not None else tk.Tk()
    app = AutomationApp(root)
    root.mainloop()
