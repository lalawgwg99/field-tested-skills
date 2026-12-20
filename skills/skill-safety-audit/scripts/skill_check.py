#!/usr/bin/env python3
"""skill-check — 自動技能審查閘門（使用者只貼連結，agent 自動審、只回燈號）。

用法：
    python3 skill-check.py <GitHub URL 或本地路徑>

行為：GitHub URL 只下載到暫存隔離區（不安裝、不執行被審程式），
跑 audit_skills.py 掃描邏輯，輸出燈號：
  🟢 綠（可裝）／🟡 黃（先講清風險）／🔴 紅（停手問人）
附命中摘要與內容 sha256 hash；審查紀錄 append 到 registry（JSONL）：
  環境變數 SKILL_AUDIT_REGISTRY 指定路徑；未指定時，若本腳本位於
  ~/workspace/bin/ 則寫入 ~/workspace/custom-skills/skill-safety-audit/
  audit-registry.jsonl，否則寫入目前目錄 skill-audit-registry.jsonl。
同一來源 hash 與上次紀錄不同時，輸出警告（更新先看 diff）。

純標準庫。下載僅限 https 的 github.com / raw.githubusercontent.com，
單檔上限 2MB。被審內容一律當資料，永不執行。
"""

import hashlib
import importlib.util
import json
import os
import re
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
            notes.append(f"同目錄 scripts/ 已下載 {got} 支一併掃描（未執行）")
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


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    source = sys.argv[1]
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

    reg = registry_path()
    prev_hash = None
    if reg.is_file():
        for line in reg.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("source") == source:
                prev_hash = rec.get("hash")
    changed = prev_hash is not None and prev_hash != digest
    reg.parent.mkdir(parents=True, exist_ok=True)
    with reg.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "source": source, "hash": digest, "light": light,
            "date": datetime.now(ZoneInfo("Asia/Taipei")).isoformat(timespec="seconds"),
            "name": result["name"],
        }, ensure_ascii=False) + "\n")

    icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
    action = {"綠": "可裝", "黃": "先講清風險再裝", "紅": "停手問人，不安裝"}[light]
    print(f"{icon} {light}燈：{result['name']} — {action}")
    print(f"來源：{source}")
    print(f"hash：sha256:{digest[:16]}…（完整值已記入 registry）")
    if changed:
        print("⚠ hash 與上次審查不同：內容已更新，先看 diff 再決定，不自動更新。")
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
