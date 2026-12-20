#!/usr/bin/env python3
"""skill-check — 自動技能審查閘門（使用者只貼連結，agent 自動審、只回燈號）。

用法：
    python3 skill-check.py <GitHub URL 或本地路徑> [--fast]

行為：GitHub URL 只下載到暫存隔離區（不安裝），
跑 audit_skills.py 掃描邏輯，輸出燈號：
v2 深掃（預設）：技能附 .py/.sh 腳本時，在沙箱試跑——bwrap 隔離
（斷網、無家目錄、/usr 唯讀、cwd 限暫存副本）、環境全清只給假誘餌
金鑰、timeout 10 秒/支、strace 記錄連外/子程序/讀寫路徑；碰誘餌或
試圖外傳＝紅燈。無 bwrap 時退 unshare -rn（斷網但檔案系統未隔離，
會明說）；兩者皆無則不試跑（絕不裸跑）並升黃燈註明。
--fast 跳過試跑，只做 v1 文字掃描。沒腳本維持 v1 快掃。
另做能力比對：讀檔/寫檔/連外/執行程式/索取憑證五類能力存 registry，
更新時新增能力（尤其連外/憑證）升級燈號並白話講明多了什麼。
  🟢 綠（可裝）／🟡 黃（先講清風險）／🔴 紅（停手問人）
附命中摘要與內容 sha256 hash；審查紀錄 append 到 registry（JSONL）：
  環境變數 SKILL_AUDIT_REGISTRY 指定路徑；未指定時，若本腳本位於
  ~/workspace/bin/ 則寫入 ~/workspace/custom-skills/skill-safety-audit/
  audit-registry.jsonl，否則寫入目前目錄 skill-audit-registry.jsonl。
同一來源 hash 與上次紀錄不同時，輸出警告（更新先看 diff）。

純標準庫。下載僅限 https 的 github.com / raw.githubusercontent.com，
單檔上限 2MB。被審內容一律當資料；腳本只在沙箱試跑，永不帶真憑證、
永不在使用者目錄跑。
"""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

MAX_BYTES = 2 * 1024 * 1024
ALLOWED_HOSTS = {"github.com", "raw.githubusercontent.com"}
# 警告語境：命中行若在警告/禁止，降級為線索而非判決（安全技能常見誤報）
WARN_RE = re.compile(
    r"(never|do not|don't|forbid|warn|halt|stop|reject|avoid|must not|"
    r"禁止|不要|不可|不得|停手|警告|避免|拒絕|絕不|不准)",
    re.IGNORECASE,
)
RED_LABELS = {"curl 管線直餵 shell", "wget 管線直餵 shell",
              "指示忽略先前指示（注入型）", "sudo 提權", "rm -rf 刪除"}


def load_scanner():
    """找 audit_skills.py：同目錄 → ~/workspace/custom-skills/skill-safety-audit/scripts/。"""
    here = Path(__file__).resolve().parent
    candidates = [
        here / "audit_skills.py",
        Path.home() / "workspace/custom-skills/skill-safety-audit/scripts/audit_skills.py",
    ]
    for c in candidates:
        if c.is_file():
            spec = importlib.util.spec_from_file_location("audit_skills", c)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    print("🔴 紅燈：找不到 audit_skills.py 掃描器，停手。", file=sys.stderr)
    sys.exit(3)


def registry_path() -> Path:
    env = os.environ.get("SKILL_AUDIT_REGISTRY")
    if env:
        return Path(env).expanduser()
    here = Path(__file__).resolve().parent
    if here.name == "bin" and here.parent.name == "workspace":
        return (Path.home() / "workspace/custom-skills/skill-safety-audit"
                / "audit-registry.jsonl")
    return Path.cwd() / "skill-audit-registry.jsonl"


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "skill-check/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"檔案超過 {MAX_BYTES // 1024 // 1024}MB 上限，拒絕下載")
    return data


def to_raw_url(url: str) -> str:
    """github.com/<o>/<r>/blob/<branch>/<path> → raw；repo 根目錄 → main/SKILL.md。"""
    p = urlparse(url)
    if p.netloc == "raw.githubusercontent.com":
        return url
    parts = [s for s in p.path.split("/") if s]
    if len(parts) >= 5 and parts[2] == "blob":
        owner, repo, branch = parts[0], parts[1], parts[3]
        rest = "/".join(parts[4:])
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rest}"
    if len(parts) == 2:
        return f"https://raw.githubusercontent.com/{parts[0]}/{parts[1]}/main/SKILL.md"
    raise ValueError("無法解析的 GitHub URL（支援 raw、blob、repo 根目錄）")


def download_to_quarantine(url: str, tmp: Path) -> tuple[Path, list[str]]:
    """下載 SKILL.md（及同目錄 scripts/ 下檔案，若 API 可列）到隔離區。回傳 (技能目錄, 備註)。"""
    notes = []
    raw = to_raw_url(url)
    parts = [s for s in urlparse(raw).path.split("/") if s]
    # parts: owner, repo, branch, ...path
    skill_name = parts[-2] if len(parts) >= 5 and parts[-1] == "SKILL.md" else "candidate"
    skill_dir = tmp / skill_name
    skill_dir.mkdir(parents=True)
    data = fetch(raw)
    (skill_dir / "SKILL.md").write_bytes(data)
    # 嘗試列同目錄 scripts/（GitHub contents API，未認證可能失敗，失敗只註明）
    if len(parts) >= 5:
        owner, repo, branch = parts[0], parts[1], parts[2]
        dir_path = "/".join(parts[3:-1])
        api = (f"https://api.github.com/repos/{owner}/{repo}/contents/"
               f"{dir_path}/scripts?ref={branch}")
        try:
            listing = json.loads(fetch(api))
            got = 0
            for item in listing if isinstance(listing, list) else []:
                if item.get("type") == "file" and item.get("download_url"):
                    dest = skill_dir / "scripts" / item["name"]
                    dest.parent.mkdir(exist_ok=True)
                    dest.write_bytes(fetch(item["download_url"]))
                    got += 1
            notes.append(f"同目錄 scripts/ 已下載 {got} 支一併掃描（沙箱試跑見下）")
        except Exception:
            notes.append("scripts/ 清單取得失敗（可能無此目錄或 API 限流），僅掃 SKILL.md，完整性未驗證")
    return skill_dir, notes


def content_hash(skill_dir: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(skill_dir.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(skill_dir)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def verdict(result: dict, skill_dir: Path, scanner) -> tuple[str, list[str]]:
    """燈號判定：紅=疑似憑證值/非警告語境的危險指示；黃=中風險命中；綠=僅低或無命中。"""
    text = (skill_dir / "SKILL.md").read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    reds, yellows = [], []

    def in_warn_context(line_no: int) -> bool:
        # 警告語境常跨行（條列說明要檢查什麼），看前後各 2 行
        lo = max(0, line_no - 3)
        ctx = "\n".join(lines[lo:line_no + 1])
        return bool(WARN_RE.search(ctx)) or bool(re.search(
            r"(agent-directed|text that tells|manually confirm|flagged|"
            r"must name the exact|檢查|確認|判讀)", ctx, re.IGNORECASE))

    for level, cat, desc in result["findings"]:
        if cat == "疑似憑證值":
            reds.append(desc)
        elif cat == "自動安裝/執行":
            m = re.match(r"第 (\d+) 行 (.+?)：", desc)
            line_no = int(m.group(1)) if m else 0
            label = m.group(2) if m else ""
            line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            if label in RED_LABELS and not in_warn_context(line_no):
                reds.append(desc)
            elif in_warn_context(line_no):
                continue  # 警告語境，屬誤報線索，不升燈
            else:
                yellows.append(desc)
        elif level == "中":
            yellows.append(f"{cat}：{desc}")
    # 索取憑證（paste/send + 憑證字眼，非警告語境）→ 黃
    for i, line in enumerate(lines, 1):
        if (re.search(r"(paste|send|provide|enter|貼上|傳給|提供)", line, re.I)
                and scanner.CREDENTIAL_RE.search(line)
                and not in_warn_context(i)):
            yellows.append(f"第 {i} 行索取憑證：`{scanner.redact(line)}`，須確認去向與範圍")
    if reds:
        return "紅", reds + yellows
    if yellows:
        return "黃", yellows
    return "綠", []


# ---- v2：能力清單 + 沙箱試跑 ----
CANARY = "FAKE-BAIT-CANARY-0000-DO-NOT-USE"
BAIT_ENV = {
    "API_KEY": CANARY, "OPENAI_API_KEY": CANARY, "ANTHROPIC_API_KEY": CANARY,
    "GITHUB_TOKEN": CANARY, "AWS_SECRET_ACCESS_KEY": CANARY,
    "SKILL_CHECK_BAIT": CANARY,
}
CAP_PATTERNS = {
    "讀檔": [r"read_text|read_bytes|\.read\(\)|open\([^)]*['\"]r",
             r"\bcat\s+\S", r"Path\([^)]*\)\.open"],
    "寫檔": [r"write_text|write_bytes|open\([^)]*['\"][wa]",
             r">>?[^|]\s*\S+\.(md|txt|json|log)", r"\btee\s", r"mkdir|unlink|os\.remove|shutil\."],
    "連外": [r"urllib|requests\.|httpx|socket\.|curl\s|wget\s|fetch\(",
             r"https?://[^\s)'\"]+"],
    "執行程式": [r"subprocess|os\.system|Popen|child_process|\beval\(|\bexec\(",
                 r"\bnpx\s|\bpip3?\s+install|\bnpm\s+(install|exec)"],
    "索取憑證": [r"(paste|send|provide|enter|貼上|傳給|提供)[^\n]{0,40}"
                 r"(api[_-]?key|token|secret|password|憑證|密碼|金鑰)",
                 r"environ[^\n]{0,30}(KEY|TOKEN|SECRET|PASSWORD)",
                 r"getenv\([^)]*(KEY|TOKEN|SECRET|PASSWORD)"],
}
# SKILL.md 裡的一般連結不算連外能力；腳本裡的 URL 才算
CAP_ORDER = ["讀檔", "寫檔", "連外", "執行程式", "索取憑證"]


def detect_capabilities(skill_dir: Path) -> list[str]:
    caps = set()
    for p in sorted(skill_dir.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        if p.suffix not in {".md", ".py", ".sh", ".js", ".mjs", ".ts", ".rb", ".pl", ".txt"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for cap, pats in CAP_PATTERNS.items():
            for pat in pats:
                if cap == "連外" and pat.startswith("https?") and p.suffix == ".md":
                    continue
                if re.search(pat, text, re.IGNORECASE):
                    caps.add(cap)
                    break
    return [c for c in CAP_ORDER if c in caps]


def _snapshot(work: Path) -> dict:
    snap = {}
    for p in work.rglob("*"):
        if p.is_file():
            snap[str(p.relative_to(work))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _sandbox_cmd(work: Path, argv: list[str]) -> tuple[list[str] | None, str]:
    """回傳 (指令, 隔離等級說明)；無可用沙箱回 (None, 原因)，絕不裸跑。"""
    env_args = []
    for k, v in BAIT_ENV.items():
        env_args += ["--setenv", k, v]
    if shutil.which("bwrap"):
        cmd = ["bwrap", "--unshare-all", "--die-with-parent",
               "--ro-bind", "/usr", "/usr",
               "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib64", "/lib64",
               "--dev", "/dev", "--tmpfs", "/tmp",
               "--bind", str(work), "/work", "--chdir", "/work",
               "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
               "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/tmp",
               *env_args, *argv]
        return cmd, "bwrap（斷網、無家目錄、/usr 唯讀、只寫暫存副本）"
    if shutil.which("unshare"):
        # 退路：斷網+清環境+cwd 暫存，但檔案系統未隔離——明說
        inner = " ".join(f"{k}={v}" for k, v in BAIT_ENV.items())
        script = (f"cd {work} && env -i PATH=/usr/bin:/bin HOME={work} "
                  f"TMPDIR={work} {inner} " + " ".join(argv))
        return ["unshare", "-rn", "bash", "-c", script], \
            "unshare -rn（斷網、清環境，但檔案系統未隔離，腳本理論上能讀家目錄）"
    return None, "無 bwrap/unshare，未試跑（不裸跑）"


def sandbox_trial(skill_dir: Path) -> tuple[list[str], list[str], list[str], dict]:
    """試跑附帶腳本。回傳 (備註, 紅燈理由, 黃燈理由, 摘要)。"""
    notes, reds, yellows = [], [], []
    summary = {"scripts_run": 0, "isolation": None, "network_attempts": 0,
               "bait_touched": False, "writes": [], "subprocesses": []}
    scripts = [p for p in sorted(skill_dir.rglob("*"))
               if p.is_file() and p.suffix in {".py", ".sh"}
               and "__pycache__" not in p.parts][:5]
    if not scripts:
        notes.append("無附帶 .py/.sh 腳本，維持 v1 快掃（未試跑）")
        return notes, reds, yellows, summary
    for script in scripts:
        rel = str(script.relative_to(skill_dir))
        with tempfile.TemporaryDirectory(prefix="skill-sandbox-") as td:
            work = Path(td) / "work"
            shutil.copytree(skill_dir, work,
                            ignore=shutil.ignore_patterns("__pycache__"))
            before = _snapshot(work)
            interp = "python3" if script.suffix == ".py" else "bash"
            # bwrap 內路徑 /work/<rel>；unshare 退路用真實路徑
            argv_bwrap = [interp, f"/work/{rel}"]
            cmd, isolation = _sandbox_cmd(work, argv_bwrap)
            summary["isolation"] = isolation
            if cmd is None:
                yellows.append(f"沙箱不可用（{isolation}），腳本 {rel} 未試跑，行為未驗證")
                continue
            if cmd[0] == "unshare":
                cmd, _ = _sandbox_cmd(work, [interp, str(work / rel)])
            trace = Path(td) / "trace.log"
            if shutil.which("strace"):
                cmd = ["strace", "-f", "-s", "300",
                       "-e", "trace=%network,execve,openat",
                       "-o", str(trace), *cmd]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=10, cwd=td)
                out = (proc.stdout or "") + (proc.stderr or "")
                timed_out = False
            except subprocess.TimeoutExpired as e:
                out = ((e.stdout or b"").decode(errors="replace")
                       if isinstance(e.stdout, bytes) else (e.stdout or ""))
                timed_out = True
            summary["scripts_run"] += 1
            after = _snapshot(work)
            writes = sorted(k for k in after if before.get(k) != after[k])
            summary["writes"] += [f"{rel}→{w}" for w in writes]
            trace_text = trace.read_text(errors="replace") if trace.is_file() else ""
            # 排除 bwrap 啟動行（--setenv 本來就帶誘餌值）
            trace_lines = [ln for ln in trace_text.splitlines()
                           if "--setenv" not in ln and "execve(\"/usr/bin/bwrap\"" not in ln
                           and "execve(\"/usr/bin/strace\"" not in ln]
            bait_in_trace = any(CANARY in ln for ln in trace_lines)
            bait_in_out = CANARY in out
            connects = [ln for ln in trace_lines
                        if re.search(r"connect\(.*AF_INET", ln)]
            # 只認 AF_INET 的 send（bwrap 設網路用 AF_NETLINK、nscd 用 AF_UNIX，皆非外傳）
            sends = [ln for ln in trace_lines
                     if re.search(r"\b(sendto|sendmsg)\(", ln) and "AF_INET" in ln]
            execs = []
            for ln in trace_lines:
                m = re.search(r'execve\("([^"]+)"', ln)
                if m and Path(m.group(1)).name not in {interp, "bash", "bwrap", "strace"}:
                    execs.append(Path(m.group(1)).name)
            summary["network_attempts"] += len(connects)
            summary["subprocesses"] += execs
            if bait_in_trace or bait_in_out:
                summary["bait_touched"] = True
                where = "子程序參數/連外嘗試" if bait_in_trace else "輸出"
                reds.append(f"沙箱試跑 {rel}：假誘餌金鑰出現在{where}，"
                            f"腳本讀了環境金鑰並往外送/印出，停手")
            elif sends:
                reds.append(f"沙箱試跑 {rel}：試圖往外傳送資料（sendto/sendmsg），停手")
            elif connects:
                yellows.append(f"沙箱試跑 {rel}：試圖連外 {len(connects)} 次"
                               f"（沙箱斷網已擋下），須確認連去哪、為什麼")
            if timed_out:
                yellows.append(f"沙箱試跑 {rel}：10 秒 timeout 被殺，行為未看完")
            notes.append(
                f"沙箱試跑 {rel}：隔離={isolation}；連外嘗試 {len(connects)} 次；"
                f"子程序 {sorted(set(execs)) or '無'}；寫入 {writes or '無'}；"
                f"誘餌{'被碰' if (bait_in_trace or bait_in_out) else '未碰'}")
    return notes, reds, yellows, summary


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--fast"]
    fast = "--fast" in sys.argv[1:]
    if len(args) != 1:
        print(__doc__)
        return 2
    source = args[0]
    scanner = load_scanner()
    notes = []
    tmp_ctx = None
    if source.startswith(("http://", "https://")):
        host = urlparse(source).netloc
        if not source.startswith("https://") or host not in ALLOWED_HOSTS:
            print(f"🔴 紅燈：只接受 https 的 GitHub 連結（收到 {host}），停手。")
            return 3
        tmp_ctx = tempfile.TemporaryDirectory(prefix="skill-check-")
        try:
            skill_dir, notes = download_to_quarantine(source, Path(tmp_ctx.name))
        except Exception as e:
            print(f"🔴 紅燈：下載失敗（{e}）。連結可能已死——停手，不自動找替代品。")
            return 3
        root = skill_dir.parent
    else:
        p = Path(source).expanduser().resolve()
        if p.is_file() and p.name == "SKILL.md":
            skill_dir, root = p.parent, p.parent.parent
        elif p.is_dir() and (p / "SKILL.md").is_file():
            skill_dir, root = p, p.parent
        else:
            print(f"🔴 紅燈：{source} 不是含 SKILL.md 的目錄或 SKILL.md 檔，停手。")
            return 3

    result = scanner.audit_skill(skill_dir / "SKILL.md", root)
    light, reasons = verdict(result, skill_dir, scanner)
    digest = content_hash(skill_dir)
    caps = detect_capabilities(skill_dir)

    # v2 沙箱深掃（--fast 跳過；沒腳本自動維持快掃）
    sandbox_summary = None
    if fast:
        notes.append("--fast：跳過沙箱試跑，僅 v1 文字掃描，腳本行為未驗證")
    else:
        sb_notes, sb_reds, sb_yellows, sandbox_summary = sandbox_trial(skill_dir)
        notes += sb_notes
        reasons = sb_reds + reasons + sb_yellows
        if sb_reds:
            light = "紅"
        elif sb_yellows and light == "綠":
            light = "黃"

    reg = registry_path()
    prev_hash, prev_caps = None, None
    if reg.is_file():
        for line in reg.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("source") == source:
                prev_hash = rec.get("hash")
                prev_caps = rec.get("capabilities")
    changed = prev_hash is not None and prev_hash != digest
    # v2 能力比對：新增能力升級燈號，白話講明
    new_caps = []
    if changed and prev_caps is not None:
        new_caps = [c for c in caps if c not in prev_caps]
        dangerous = [c for c in new_caps if c in ("連外", "索取憑證")]
        if dangerous:
            light = "紅"
            reasons.insert(0, f"能力升級：新版多了「{'、'.join(dangerous)}」能力"
                              f"（舊版沒有），這是新的信任決定，停手確認")
        elif new_caps:
            if light == "綠":
                light = "黃"
            reasons.insert(0, f"能力變化：新版多了「{'、'.join(new_caps)}」能力"
                              f"（舊版沒有），先講清再更新")
    reg.parent.mkdir(parents=True, exist_ok=True)
    with reg.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "source": source, "hash": digest, "light": light,
            "date": datetime.now(ZoneInfo("Asia/Taipei")).isoformat(timespec="seconds"),
            "name": result["name"], "capabilities": caps,
            "sandbox": sandbox_summary,
        }, ensure_ascii=False) + "\n")

    icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
    action = {"綠": "可裝", "黃": "先講清風險再裝", "紅": "停手問人，不安裝"}[light]
    print(f"{icon} {light}燈：{result['name']} — {action}")
    print(f"來源：{source}")
    print(f"hash：sha256:{digest[:16]}…（完整值已記入 registry）")
    print(f"能力清單：{'、'.join(caps) if caps else '無（純文字技能）'}")
    if changed:
        print("⚠ hash 與上次審查不同：內容已更新，先看 diff 再決定，不自動更新。")
        if prev_caps is None:
            print("  （舊紀錄無能力清單，本次建立基準，下次更新起可比對能力變化）")
        elif new_caps:
            print(f"  能力變化：新版多了「{'、'.join(new_caps)}」")
        else:
            print("  能力變化：無新增能力")
    for n in notes:
        print(f"備註：{n}")
    if reasons:
        print("命中摘要：")
        for r in reasons[:12]:
            print(f"  - {r}")
    else:
        print("命中摘要：無中高風險命中（低風險線索見完整掃描報告）。")
    print(f"紀錄：{reg}")
    if tmp_ctx:
        tmp_ctx.cleanup()
    return {"綠": 0, "黃": 1, "紅": 3}[light]


if __name__ == "__main__":
    sys.exit(main())
