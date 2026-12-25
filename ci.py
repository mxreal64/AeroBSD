#!/usr/bin/env python3
"""AeroBSD purpose-built CI engine (zero external dependencies)."""

import argparse
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
LOG_DIR = BUILD / "ci_logs"
REPORT_PATH = BUILD / "ci_report.json"

PANIC_MARKERS = ("KERNEL PANIC", "KPANIC", "Triple fault", "DOUBLE FAULT")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd, timeout=120, env=None) -> tuple[int, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        start_new_session=True,
        env=merged_env,
    )
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(proc.pid), 9)
        out, _ = proc.communicate()
        return -9, out + f"\n[ci] TIMEOUT after {timeout}s\n"


def run_interactive_qemu(commands: list[str], timeout=30) -> tuple[int, str]:
    proc = subprocess.Popen(
        ["./run_kvm.sh", "--smp", "2", "--interactive"],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    os.set_blocking(proc.stdout.fileno(), False)

    buf = bytearray()
    cmd_idx = 0
    prompt_marker = b"aerobsd:/"
    last_prompt_search = 0
    seen_banner_at = None
    nudged_prompt = False
    deadline = time.monotonic() + timeout

    try:
        while time.monotonic() < deadline:
            events = sel.select(timeout=0.2)
            for key, _ in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), 4096)
                except BlockingIOError:
                    chunk = b""
                if not chunk:
                    break
                buf.extend(chunk)
                if seen_banner_at is None and b"Type '" in buf and b"shutdown" in buf:
                    seen_banner_at = time.monotonic()

                # Send next shell command once prompt appears
                if cmd_idx < len(commands):
                    pos = buf.find(prompt_marker, last_prompt_search)
                    if pos != -1 and buf.find(b"#", pos) != -1:
                        last_prompt_search = len(buf)
                        line = (commands[cmd_idx] + "\n").encode("utf-8")
                        proc.stdin.write(line)
                        proc.stdin.flush()
                        cmd_idx += 1

            # If initial prompt got interleaved with daemon startup logs, send newline after settle
            if cmd_idx == 0 and seen_banner_at and not nudged_prompt and (time.monotonic() - seen_banner_at) > 0.8:
                nudged_prompt = True
                last_prompt_search = len(buf)
                proc.stdin.write(b"\n")
                proc.stdin.flush()

            if proc.poll() is not None:
                # Drain trailing output
                while True:
                    try:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    except BlockingIOError:
                        break
                break
        else:
            os.killpg(os.getpgid(proc.pid), 9)
            proc.wait()
            return -9, buf.decode("utf-8", "replace") + f"\n[ci] INTERACTIVE TIMEOUT ({timeout}s)\n"
    finally:
        sel.close()

    return proc.returncode, buf.decode("utf-8", "replace")


def check_boot_log(log: str, rc: int) -> list[str]:
    errs = []
    # QEMU isa-debug-exit exits with code 1 (val=0) on clean ACPI S5 / autoshutdown;
    # exit code 0 indicates VM reset / triple fault (-no-reboot).
    if rc != 1:
        errs.append(f"unexpected QEMU exit code {rc} (expected 1 from isa-debug-exit)")
    for m in PANIC_MARKERS:
        if m in log:
            errs.append(f"panic marker found: {m}")
    required = [
        "[acpi] ERST record write/readback/clear self-test: write=OK read=OK clear=OK",
        "[tpm] PCR-bound seal/unseal/tamper-reject self-test: seal=OK unseal=OK tamper=REJECTED",
        "[ld.so] dynamic linker ready",
        "aero_dyn_magic()=0x000000000000a320 OK",
        "[dyn_test] M4 capability isolation (OP_DISPLAY_MAP/INPUT_OPEN -> -EPERM): OK",
        "[init] M4 thread + FSBase TLS test: OK",
        "exit=42 OK",
        "[sh] Tier S RPC checks: storaged=OK driverd=OK spawnd=OK consoled=OK netd=OK fatd=OK inputd=OK",
        "[sh] OP_BLK_FLUSH (NVMe flush): OK",
        "[ring] SHUTDOWN: XFS clean log recorded; system halting",
    ]
    for r in required:
        if r not in log:
            errs.append(f"missing log marker: {r}")
    return errs


def stage_build() -> tuple[bool, str, str]:
    logs = []
    if not (BUILD / "CMakeCache.txt").exists():
        rc, out = run_cmd(["cmake", "-B", "build"], timeout=60)
        logs.append(out)
        if rc != 0:
            return False, f"cmake configure failed ({rc})", "".join(logs)

    rc, out = run_cmd(["cmake", "--build", "build", "--parallel"], timeout=180)
    logs.append(out)
    if rc != 0:
        return False, f"cmake build failed ({rc})", "".join(logs)

    rc, out = run_cmd(["./tools/make_initrd.sh"], timeout=30)
    logs.append(out)
    if rc != 0:
        return False, f"make_initrd.sh failed ({rc})", "".join(logs)

    outputs = [
        BUILD / "boot/aeroboot.efi",
        BUILD / "kernel/kernel.elf",
        BUILD / "initrd/initrd.img",
        BUILD / "lib/libc.a",
        BUILD / "userland/ld.so",
        BUILD / "userland/dyn_test",
    ]
    missing = [str(p.relative_to(ROOT)) for p in outputs if not p.exists()]
    if missing:
        return False, f"missing outputs: {', '.join(missing)}", "".join(logs)
    return True, "kernel, boot, userspace, ld.so, libc.a, initrd built", "".join(logs)


def stage_repro() -> tuple[bool, str, str]:
    targets = [
        BUILD / "boot/aeroboot.efi",
        BUILD / "kernel/kernel.elf",
        BUILD / "lib/libc.a",
        BUILD / "userland/ld.so",
        BUILD / "userland/dyn_test",
    ]
    if not all(p.exists() for p in targets):
        return False, "run build stage first", ""

    before = {str(p.relative_to(ROOT)): sha256_file(p) for p in targets}
    rc, out = run_cmd(["cmake", "--build", "build", "--clean-first", "--parallel"], timeout=180)
    if rc != 0:
        return False, f"clean rebuild failed ({rc})", out

    rc_i, out_i = run_cmd(["./tools/make_initrd.sh"], timeout=30)
    out += out_i
    if rc_i != 0:
        return False, f"make_initrd.sh failed ({rc_i})", out

    after = {str(p.relative_to(ROOT)): sha256_file(p) for p in targets}
    diffs = [k for k in before if before[k] != after[k]]
    detail = "\n".join(f"{k}: {before[k][:12]} -> {after[k][:12]}" for k in before)
    out += "\n[repro hashes]\n" + detail + "\n"
    if diffs:
        return False, f"non-deterministic outputs: {', '.join(diffs)}", out
    return True, f"bit-identical clean rebuild across {len(targets)} artifacts", out


def stage_fuzz() -> tuple[bool, str, str]:
    rc, out = run_cmd(["make", "-C", "tests/fuzz", "test"], timeout=90)
    if rc != 0:
        return False, f"fuzz suite failed ({rc})", out
    return True, "ring_entry_fuzz, manifest_fuzz, elf_fuzz (ASan+UBSan) passed", out


def stage_security() -> tuple[bool, str, str]:
    logs = []
    rc1, out1 = run_cmd(["./tests/test_boot_security.sh"], timeout=30)
    logs.append("=== test_boot_security.sh ===\n" + out1)
    if rc1 != 0:
        return False, f"test_boot_security.sh failed ({rc1})", "\n".join(logs)

    rc2, out2 = run_cmd(["./run_kvm.sh", "--smp", "1", "--no-mitigations"], timeout=25)
    logs.append("=== kvm --no-mitigations canary ===\n" + out2)
    checks = [
        "aero.mitigations=off",
        "[mitigations] WARNING: disabled via aero.mitigations=off",
        "[mitigations] Status: ALL DISABLED",
        "[taint] mask=",
    ]
    missing = [c for c in checks if c not in out2]
    if rc2 != 1 or missing:
        return False, f"mitigation canary failed (rc={rc2}, missing={missing})", "\n".join(logs)
    return True, "Ed25519 sig+manifest rejection & mitigations=off taint canary OK", "\n".join(logs)


def stage_boot_matrix(smp_list=(1, 2, 4)) -> tuple[bool, str, str]:
    logs = []
    for smp in smp_list:
        rc, out = run_cmd(["./run_kvm.sh", "--smp", str(smp), "--test"], timeout=25)
        logs.append(f"=== KVM --smp {smp} --test (rc={rc}) ===\n" + out)
        errs = check_boot_log(out, rc)
        if errs:
            return False, f"smp={smp}: {'; '.join(errs)}", "\n".join(logs)
    return True, f"KVM boot matrix passed for SMP={','.join(map(str, smp_list))}", "\n".join(logs)


def stage_interactive_xfs() -> tuple[bool, str, str]:
    cmds = [
        "help",
        "net",
        "fat",
        "mkdir /ci_dir",
        "touch /ci_dir/ci_file",
        "write /ci_dir/ci_file aero-ci-ok",
        "cat /ci_dir/ci_file",
        "sync",
        "rm /ci_dir/ci_file",
        "rmdir /ci_dir",
        "sync",
        "shutdown",
    ]
    rc, out = run_interactive_qemu(cmds, timeout=30)
    logs = [f"=== interactive KVM session (rc={rc}) ===\n" + out]

    errs = []
    if rc != 1:
        errs.append(f"unexpected interactive exit {rc} (expected 1 from isa-debug-exit)")
    if "aero-ci-ok" not in out:
        errs.append("missing written XFS file payload 'aero-ci-ok'")
    for m in PANIC_MARKERS:
        if m in out:
            errs.append(f"panic marker found: {m}")

    xfs_repair = shutil.which("xfs_repair") or "/usr/sbin/xfs_repair"
    rc_xfs, out_xfs = run_cmd([xfs_repair, "-n", str(ROOT / "xfs.img")], timeout=30)
    logs.append(f"=== xfs_repair -n xfs.img (rc={rc_xfs}) ===\n" + out_xfs)
    if rc_xfs != 0:
        errs.append(f"xfs_repair -n exited with {rc_xfs}")

    if errs:
        return False, "; ".join(errs), "\n".join(logs)
    return True, "interactive net/fat/XFS ops + xfs_repair -n clean", "\n".join(logs)


def stage_gui_smoke() -> tuple[bool, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        qmp_sock = Path(tmp) / "qmp.sock"
        ppm_path = Path(tmp) / "desktop.ppm"
        proc = subprocess.Popen(
            [str(ROOT / "run_kvm.sh"), "--smp", "2", "--desktop", "--qmp", str(qmp_sock)],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        os.set_blocking(proc.stdout.fileno(), False)
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        buf = bytearray()
        deadline = time.monotonic() + 30.0
        ready = False
        qmp_info = ""
        try:
            while time.monotonic() < deadline:
                for key, _ in sel.select(timeout=0.1):
                    chunk = os.read(key.fd, 4096)
                    if chunk:
                        buf.extend(chunk)
                if b"[displayd] composited desktop running" in buf and qmp_sock.exists():
                    ready = True
                    break
                if proc.poll() is not None:
                    break

            if ready:
                time.sleep(0.5)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(5.0)
                    s.connect(str(qmp_sock))
                    s.recv(4096)
                    def qmp(cmd_obj):
                        s.sendall((json.dumps(cmd_obj) + "\n").encode())
                        return s.recv(4096).decode("utf-8", "replace")
                    qmp({"execute": "qmp_capabilities"})
                    # Click Terminal window (108..708, 48..468) and type ls + Enter
                    qmp({"execute": "input-send-event", "arguments": {"events": [
                        {"type": "rel", "data": {"axis": "x", "value": -140}},
                        {"type": "rel", "data": {"axis": "y", "value": -100}},
                    ]}})
                    qmp({"execute": "input-send-event", "arguments": {"events": [
                        {"type": "btn", "data": {"button": "left", "down": True}},
                        {"type": "btn", "data": {"button": "left", "down": False}},
                    ]}})
                    for qk in ("l", "s", "ret"):
                        qmp({"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": qk}]}})
                    time.sleep(0.25)
                    # Move to Dock Calc icon at (734, 760) in PS/2-safe deltas & click
                    for dx, dy in ((234, 150), (0, 150), (0, 160)):
                        qmp({"execute": "input-send-event", "arguments": {"events": [
                            {"type": "rel", "data": {"axis": "x", "value": dx}},
                            {"type": "rel", "data": {"axis": "y", "value": dy}},
                        ]}})
                        time.sleep(0.05)
                    qmp({"execute": "input-send-event", "arguments": {"events": [
                        {"type": "btn", "data": {"button": "left", "down": True}},
                        {"type": "btn", "data": {"button": "left", "down": False}},
                    ]}})
                    # Also click Dock Monitor icon at (686, 760)
                    qmp({"execute": "input-send-event", "arguments": {"events": [
                        {"type": "rel", "data": {"axis": "x", "value": -48}},
                        {"type": "rel", "data": {"axis": "y", "value": 0}},
                    ]}})
                    time.sleep(0.05)
                    qmp({"execute": "input-send-event", "arguments": {"events": [
                        {"type": "btn", "data": {"button": "left", "down": True}},
                        {"type": "btn", "data": {"button": "left", "down": False}},
                    ]}})
                    time.sleep(0.8)
                    # Drain any serial output produced after input
                    for _ in range(5):
                        for key, _ in sel.select(timeout=0.05):
                            chunk = os.read(key.fd, 4096)
                            if chunk:
                                buf.extend(chunk)
                    sd_resp = qmp({"execute": "screendump", "arguments": {"filename": str(ppm_path)}})
                    qmp_info = f"QMP screendump: {sd_resp.strip()}"
                    qmp({"execute": "quit"})
        finally:
            sel.close()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), 9)
                proc.wait()

        out = buf.decode("utf-8", "replace") + "\n" + qmp_info + "\n"
        errs = []
        if not ready:
            errs.append("displayd desktop ready marker not seen")
        for m in PANIC_MARKERS + ("user #GP", "user_exception"):
            if m in out:
                errs.append(f"panic marker found: {m}")
        dims = ""
        distinct = 0
        if not ppm_path.exists():
            errs.append("screendump PPM missing")
        else:
            raw = ppm_path.read_bytes()
            nl1 = raw.find(b"\n")
            nl2 = raw.find(b"\n", nl1 + 1)
            nl3 = raw.find(b"\n", nl2 + 1)
            if nl1 < 0 or nl2 < 0 or nl3 < 0 or raw[:nl1] != b"P6":
                errs.append("invalid PPM header")
            else:
                dims = raw[nl1 + 1:nl2].decode("ascii", "replace")
                w_px, h_px = map(int, dims.split())
                pix = raw[nl3 + 1:]
                # Write PNG preview in build/ci_logs/desktop_preview.png for visual verification
                def png_chunk(tag: bytes, data: bytes) -> bytes:
                    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
                rows_raw = bytearray()
                row_bytes = w_px * 3
                for y in range(h_px):
                    rows_raw.append(0)
                    rows_raw.extend(pix[y * row_bytes:(y + 1) * row_bytes])
                png_data = (
                    b"\x89PNG\r\n\x1a\n"
                    + png_chunk(b"IHDR", struct.pack(">IIBBBBB", w_px, h_px, 8, 2, 0, 0, 0))
                    + png_chunk(b"IDAT", zlib.compress(bytes(rows_raw), level=3))
                    + png_chunk(b"IEND", b"")
                )
                (LOG_DIR / "desktop_preview.png").write_bytes(png_data)
                # Sample pixels across framebuffer to confirm non-blank composited UI
                cols = set()
                step = max(3, (len(pix) // 3 // 2000) * 3)
                for off in range(0, len(pix) - 2, step):
                    cols.add((pix[off], pix[off + 1], pix[off + 2]))
                distinct = len(cols)
                if distinct < 8:
                    errs.append(f"framebuffer appears blank/uniform (only {distinct} sampled colors)")
        for app_bin in ("bin/aero_term", "bin/aero_files", "bin/aero_calc", "bin/aero_mon"):
            if app_bin not in out:
                errs.append(f"GUI app not spawned: {app_bin}")
        if "[displayd] scanout mapped" not in out:
            errs.append("missing displayd scanout mapped marker")
        if "[displayd] input/seat0 connected" not in out:
            errs.append("displayd did not connect to input/seat0")
        if "[displayd] ui/compositor worker ready" not in out:
            errs.append("displayd multi-threaded ui/compositor worker not ready")

        if errs:
            return False, "; ".join(errs), out
        return True, f"KVM desktop {dims} composited ({distinct} sampled colors) + QMP input ok", out


def stage_libc_link() -> tuple[bool, str, str]:
    cc = shutil.which("x86_64-elf-gcc") or "/usr/bin/x86_64-elf-gcc"
    src = (
        "#include <fcntl.h>\n"
        "#include <poll.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "    int p[2] = {-1, -1};\n"
        "    if (pipe(p) == 0) { struct pollfd f = {p[0], POLLIN, 0}; poll(&f, 1, 0); close(p[0]); close(p[1]); }\n"
        "    usleep(10);\n"
        "    return (int)getpid();\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        c_path = Path(tmp) / "libc_smoke.c"
        o_path = Path(tmp) / "libc_smoke.elf"
        c_path.write_text(src)
        cmd = [
            cc, "-ffreestanding", "-nostdlib", "-static", "-O2",
            "-I", str(ROOT / "libc/include"),
            "-I", str(ROOT / "abi"),
            str(c_path),
            str(BUILD / "libc/crt0.o"),
            str(BUILD / "lib/libc.a"),
            "-z", "max-page-size=0x1000",
            "-o", str(o_path),
        ]
        rc, out = run_cmd(cmd, timeout=20)
        if rc != 0 or not o_path.exists():
            return False, f"libc static link failed ({rc})", out
        return True, "freestanding POSIX smoke binary linked cleanly against libc.a", out


def git_info() -> tuple[str, bool]:
    rc1, rev = run_cmd(["git", "rev-parse", "--short", "HEAD"], timeout=15)
    rc2, st = run_cmd(["git", "--no-optional-locks", "status", "--porcelain", "-uno"], timeout=15)
    return (rev.strip() if rc1 == 0 else "unknown"), (rc2 == 0 and bool(st.strip()))


def run_pipeline(selected: list[str], quick: bool) -> dict:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    all_stages = {
        "build": stage_build,
        "repro": stage_repro,
        "fuzz": stage_fuzz,
        "security": stage_security,
        "boot-matrix": lambda: stage_boot_matrix((2,) if quick else (1, 2, 4)),
        "interactive-xfs": stage_interactive_xfs,
        "gui-smoke": stage_gui_smoke,
        "libc-link": stage_libc_link,
    }
    if not selected:
        selected = ["build", "fuzz", "security", "boot-matrix", "libc-link"] if quick else list(all_stages.keys())

    rev, dirty = git_info()
    t0 = time.monotonic()
    results = []
    overall_ok = True

    print(f"AeroBSD CI | rev={rev}{'*' if dirty else ''} | stages={','.join(selected)}")
    print("-" * 78)

    for name in selected:
        if name not in all_stages:
            results.append({"name": name, "status": "fail", "duration_s": 0.0, "summary": "unknown stage"})
            overall_ok = False
            continue
        st = time.monotonic()
        ok, summary, log = all_stages[name]()
        dt = round(time.monotonic() - st, 2)
        (LOG_DIR / f"{name}.log").write_text(log)
        status = "PASS" if ok else "FAIL"
        if not ok:
            overall_ok = False
        print(f"[{status}] {name:<16} {dt:>6.2f}s  {summary}")
        results.append({
            "name": name,
            "status": status.lower(),
            "duration_s": dt,
            "summary": summary,
            "log_file": str((LOG_DIR / f"{name}.log").relative_to(ROOT)),
        })
        if name == "build" and not ok:
            break

    total_dt = round(time.monotonic() - t0, 2)
    print("-" * 78)
    print(f"RESULT: {'PASS' if overall_ok else 'FAIL'} ({total_dt:.2f}s) -> {REPORT_PATH.relative_to(ROOT)}")

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "git_rev": rev,
        "git_dirty": dirty,
        "duration_s": total_dt,
        "passed": overall_ok,
        "steps": results,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n")
    return report


def serve_ui(port: int):
    run_lock = threading.Lock()
    state = {"running": False}

    def render_html() -> str:
        report = json.loads(REPORT_PATH.read_text()) if REPORT_PATH.exists() else {"passed": None, "steps": []}
        badge = "RUNNING" if state["running"] else ("PASS" if report.get("passed") else ("FAIL" if report.get("passed") is False else "NO RUN"))
        rows = []
        for s in report.get("steps", []):
            name = html.escape(s["name"])
            rows.append(
                f"<tr><td><a href='/logs/{name}'>{name}</a></td>"
                f"<td class='{s['status']}'>{s['status'].upper()}</td>"
                f"<td>{s['duration_s']}s</td><td>{html.escape(s['summary'])}</td></tr>"
            )
        return (
            "<!doctype html><html><head><meta charset='utf-8'><title>AeroBSD CI</title>"
            "<style>body{font-family:monospace;background:#111;color:#e6e6e6;max-width:960px;margin:2rem auto;padding:0 1rem}"
            "table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #333;padding:8px;text-align:left}"
            ".pass{color:#4ade80;font-weight:bold}.fail{color:#f87171;font-weight:bold}"
            "a{color:#60a5fa}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;cursor:pointer;margin-right:8px}</style>"
            "</head><body>"
            f"<h2>AeroBSD CI &mdash; Status: {badge}</h2>"
            f"<p>Commit: <code>{html.escape(str(report.get('git_rev', '?')))}</code> | "
            f"Time: {html.escape(str(report.get('timestamp', 'never')))} | Duration: {report.get('duration_s', 0)}s</p>"
            "<form method='post' action='/run' style='margin-bottom:1rem'>"
            "<button name='mode' value='quick'>Run Quick</button>"
            "<button name='mode' value='full'>Run Full</button></form>"
            "<table><tr><th>Stage</th><th>Status</th><th>Time</th><th>Summary</th></tr>"
            + "".join(rows) + "</table></body></html>"
        )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/report.json" and REPORT_PATH.exists():
                body = REPORT_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/logs/"):
                name = Path(self.path[6:]).name
                log_p = LOG_DIR / f"{name}.log"
                body = log_p.read_bytes() if log_p.exists() else b"Log not found.\n"
                self.send_response(200 if log_p.exists() else 404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(render_html().encode("utf-8"))

        def do_POST(self):
            if self.path == "/run" and not state["running"]:
                length = int(self.headers.get("Content-Length", 0))
                data = self.rfile.read(length).decode("utf-8", "replace")
                quick = "mode=quick" in data

                def worker():
                    with run_lock:
                        state["running"] = True
                        try:
                            run_pipeline([], quick=quick)
                        finally:
                            state["running"] = False

                threading.Thread(target=worker, daemon=True).start()
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"AeroBSD CI dashboard listening at http://127.0.0.1:{port}/")
    srv.serve_forever()


def main():
    p = argparse.ArgumentParser(description="AeroBSD CI engine")
    p.add_argument("--quick", action="store_true", help="Skip repro rebuild and SMP 1/4 + interactive-xfs")
    p.add_argument("--stage", default="", help="Comma-separated stages: build,repro,fuzz,security,boot-matrix,interactive-xfs,libc-link")
    p.add_argument("--json", action="store_true", help="Print build/ci_report.json to stdout after run")
    p.add_argument("--serve", type=int, default=0, help="Serve minimal HTTP status dashboard on PORT")
    args = p.parse_args()

    if args.serve:
        serve_ui(args.serve)
        return 0

    selected = [s.strip() for s in args.stage.split(",") if s.strip()]
    report = run_pipeline(selected, quick=args.quick)
    if args.json:
        print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
