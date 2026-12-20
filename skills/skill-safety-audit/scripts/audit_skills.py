#!/usr/bin/env python3
"""技能安全掃描（唯讀）：掃指定目錄下各 SKILL.md，輸出繁中風險報告。

純標準庫、不連外網、不執行被掃技能的任何程式、不修改被掃檔案。
用法：
    python3 audit_skills.py <目錄> [--output 報告.md] [--max-links N]

檢查項目：frontmatter 缺失、外部連結清單、疑似憑證字眼、
自動安裝/執行指示、deprecated 字眼、無版本資訊、同目錄腳本檔。
命中只是「需人工判讀的線索」，不是判決：安全類技能本來就會提到
token/secret 來警告，報告會把這類誤報風險寫明。
"""

import argparse
import os
import re
import stat
import time
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
try:
    from zoneinfo import ZoneInfo
except Exception:  # 無 tzdata 環境 fallback
    ZoneInfo = None
from urllib.parse import urlparse

# 單一真源：pattern 全部 import 自閘門 skill_check.py，不自維護副本
# （舊版自有 pattern 與閘門漂移，複審 P1）。本檔只是唯讀清單掃描，
# 安裝判定以 skill_check.py 為準。
import importlib.util as _ilu
_spec = _ilu.spec_from_file_location(
    "skill_check_gate", Path(__file__).resolve().parent / "skill_check.py")
_gate = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_gate)

URL_RE = _gate.URL_RE
CREDENTIAL_RE = _gate.CREDENTIAL_RE
SECRET_VALUE_RE = re.compile(
    "|".join(f"(?:{pat})" for pat, _label in _gate.SECRET_PATTERNS),
    re.IGNORECASE)
AUTO_EXEC_PATTERNS = [(pat, label) for pat, label, _level
                      in _gate.EXEC_PATTERNS]
DEPRECATED_RE = re.compile(
    r"(deprecated|deprecation|archived|unmaintained|no longer maintained|"
    r"已棄用|已停用|停止維護|不再維護|過時)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(
    r"(version\s*[:=]|版本\s*[:：]|\bv?\d+\.\d+\.\d+\b|commit\s+[0-9a-f]{7,}|sha256)",
    re.IGNORECASE,
)
SCRIPT_SUFFIXES = _gate.SCRIPT_SUFFIXES

def _normalize(text: str) -> str:
    return _gate.normalize(text)


def redact(line: str) -> str:
    s = _gate.redact(line)
    # 報告不回顯帳號名：owner/repo 形式的 owner 遮掉
    return re.sub(r"(skills add |github\.com/)[A-Za-z0-9_\-]+/",
                  r"\1<owner>/", s)[:160]


def parse_frontmatter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    fields = {}
    for line in text[3:end].splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
        if m:
            fields[m.group(1).lower()] = m.group(2).strip()
    return fields


MAX_READ = 2 * 1024 * 1024
MAX_SKILLS = int(os.environ.get("SKILL_AUDIT_MAX_SKILLS", "2000"))
MAX_TOTAL_FILES = 2000
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_SECONDS = 120


def _read_capped(path: Path, cap: int = MAX_READ) -> bytes:
    """先 lstat 確認一般檔再限量讀：FIFO/裝置不開啟不掛死（v10）。"""
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return b""
        if st.st_size > cap:
            with path.open("rb") as fh:
                return fh.read(cap)
    except OSError:
        return b""
    try:
        with path.open("rb") as fh:
            return fh.read(cap)
    except OSError:
        return b""


def audit_skill(skill_md: Path, root: Path) -> dict:
    started = time.monotonic()
    findings = []  # (等級, 類別, 說明)
    # symlink 外讀判定：SKILL.md 是 symlink 且目標在 root 外，
    # 不跟隨讀取，列未掃（v10）
    if skill_md.is_symlink():
        try:
            target = skill_md.resolve()
            inside = root.resolve() in target.parents
        except (RuntimeError, OSError):
            inside = False
        if not inside:
            findings.append(("高", "symlink",
                             "SKILL.md 為指向掃描目錄外的 symlink，"
                             "未跟隨讀取，停手確認"))
            return {"rel": str(skill_md.relative_to(root)),
                    "name": skill_md.parent.name, "lines": 0,
                    "urls": [], "domains": Counter(), "scripts": [],
                    "findings": findings, "worst": 3}
    try:
        if not stat.S_ISREG(skill_md.lstat().st_mode):
            findings.append(("中", "未掃內容",
                             "SKILL.md 為特殊檔案（FIFO/裝置），"
                             "未開啟未掃，不假乾淨"))
            return {"rel": str(skill_md.relative_to(root)),
                    "name": skill_md.parent.name, "lines": 0,
                    "urls": [], "domains": Counter(), "scripts": [],
                    "findings": findings, "worst": 2}
        skill_size = skill_md.stat().st_size
    except OSError:
        skill_size = 0
    if skill_size > MAX_READ:
        findings.append(("中", "未掃內容",
                         f"SKILL.md 超過 {MAX_READ // 1024 // 1024}MB，"
                         f"已截斷掃描，未掃部分不假乾淨"))
    text = _read_capped(skill_md).decode("utf-8", errors="replace")
    lines = text.splitlines()
    rel = skill_md.relative_to(root)
    skill_dir = skill_md.parent
    fm = parse_frontmatter(text)

    if not fm:
        findings.append(("低", "frontmatter", "缺 frontmatter（無 --- 區塊）"))
    else:
        if not fm.get("name"):
            findings.append(("低", "frontmatter", "frontmatter 缺 name"))
        elif fm["name"] != skill_dir.name:
            findings.append(("低", "frontmatter",
                             f"name（{_gate.safe_display(fm['name'])}）與資料夾名（{_gate.safe_display(skill_dir.name)}）不一致"))
        if not fm.get("description"):
            findings.append(("低", "frontmatter", "frontmatter 缺 description"))

    urls = URL_RE.findall(text)
    domains = Counter(urlparse(u).hostname or "(無法解析)" for u in urls)
    if len(domains) >= 8:
        findings.append(("低", "外部連結",
                         f"外連網域 {len(domains)} 個（≥8），逐一確認與技能用途相關"))

    cred_lines, secret_lines, exec_hits, dep_lines = [], [], [], []
    # 全檔掃描：未知副檔名/oversize/截斷/特殊檔一律未掃 finding，
    # 不假乾淨；FIFO 不開啟不掛；總量/檔數/時間上限。
    scan_targets = [(skill_md.name, _normalize(text))]
    unscanned = []
    total_files = 0
    total_bytes = 0
    capped = False
    all_paths = []
    for dirpath, dirnames, filenames in os.walk(skill_dir,
                                                followlinks=False):
        dirnames.sort()
        for d in list(dirnames):
            dp = Path(dirpath) / d
            if dp.is_symlink():
                unscanned.append(str(dp.relative_to(skill_dir))
                                 + "（symlink 未跟隨）")
                dirnames.remove(d)
        for name in sorted(filenames):
            if len(all_paths) >= MAX_TOTAL_FILES or \
                    time.monotonic() - started > MAX_SECONDS:
                # v12：上限到即停，不繼續走訪後續目錄
                unscanned.append("（檔案清單/時間超過上限，後續未列未掃）")
                dirnames[:] = []
                capped = True
                break
            all_paths.append(Path(dirpath) / name)
        if capped:
            dirnames[:] = []
            break
    for fp in all_paths:
        if fp == skill_md:
            continue
        rel_fp = str(fp.relative_to(skill_dir))
        if "__pycache__" in fp.parts:
            unscanned.append(rel_fp + "（排除目錄未掃）")
            continue
        total_files += 1
        if total_files > MAX_TOTAL_FILES or \
                total_bytes > MAX_TOTAL_BYTES or \
                time.monotonic() - started > MAX_SECONDS:
            if not capped:
                capped = True
                findings.append(
                    ("中", "未掃內容",
                     "檔案總量/檔數/時間超過上限，後續未掃，"
                     "審查不完整不假乾淨"))
            unscanned.append(rel_fp)
            continue
        try:
            st = fp.lstat()
        except OSError:
            unscanned.append(rel_fp + "（讀取失敗）")
            continue
        if stat.S_ISLNK(st.st_mode):
            unscanned.append(rel_fp + "（symlink 未跟隨）")
            continue
        if not stat.S_ISREG(st.st_mode):
            unscanned.append(rel_fp + "（特殊檔案 FIFO/裝置，未開啟）")
            continue
        total_bytes += st.st_size
        if st.st_size > MAX_READ:
            unscanned.append(
                rel_fp + f"（oversize {st.st_size} bytes，未掃/截斷）")
            continue
        data = _read_capped(fp)
        if not _gate._is_text_data(data):
            unscanned.append(rel_fp + "（非文字/二進位，未掃）")
            continue
        if fp.suffix.lower() in SCRIPT_SUFFIXES or data[:2] == b"#!" \
                or fp.suffix.lower() in _gate.TEXT_SUFFIXES:
            scan_targets.append((rel_fp,
                                 _normalize(data.decode("utf-8", errors="replace"))))
        else:
            unscanned.append(rel_fp + "（未知副檔名，未掃）")
            scan_targets.append((rel_fp,
                                 _normalize(data.decode("utf-8", errors="replace"))))
    if unscanned:
        findings.append(
            ("中", "未掃內容",
             f"{len(unscanned)} 個項目未掃（不假乾淨）："
             + "、".join(_gate.safe_display(x) for x in unscanned[:10])
             + ("…" if len(unscanned) > 10 else "")))
    for rel_name, ftext in scan_targets:
      for i, line in enumerate(ftext.splitlines(), 1):
          if SECRET_VALUE_RE.search(line):
              secret_lines.append(i)
          elif CREDENTIAL_RE.search(line):
              cred_lines.append(i)
          for pat, label in AUTO_EXEC_PATTERNS:
              if re.search(pat, line, re.IGNORECASE):
                  exec_hits.append((f"{rel_name}:{i}", label, redact(line)))
                  break
          if DEPRECATED_RE.search(line):
              dep_lines.append(i)

    if secret_lines:
        findings.append(("高", "疑似憑證值",
                         f"第 {secret_lines} 行疑似寫死秘密值（報告已遮罩），"
                         "人工確認；屬實即視為外洩需輪換"))
    if cred_lines:
        findings.append(("低", "憑證字眼",
                         f"第 {cred_lines[:12]} 行提到憑證相關字眼"
                         f"（共 {len(cred_lines)} 行）；安全警告文常見，屬誤報高風險區，需人工判讀"))
    for i, label, snippet in exec_hits:
        level = "高" if "shell" in label or "忽略" in label else "中"
        findings.append((level, "自動安裝/執行", f"{i} {label}：`{snippet}`"))
    if dep_lines:
        findings.append(("低", "deprecated",
                         f"第 {dep_lines[:8]} 行出現 deprecated/棄用類字眼"
                         f"（共 {len(dep_lines)} 行）；確認是警告別人還是自身已棄用"))
    if not VERSION_RE.search(text):
        findings.append(("低", "版本資訊", "全文無版本號/commit/hash，無法鎖版本"))

    def _is_script(p: Path) -> bool:
        try:
            st = p.lstat()
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if p.suffix.lower() in SCRIPT_SUFFIXES:
            return True
        try:
            if st.st_size > MAX_READ:
                return False
            with p.open("rb") as fh:
                return fh.read(2) == b"#!"
        except OSError:
            return False

    scripts = sorted(
        str(p.relative_to(skill_dir))
        for p in all_paths
        if not p.is_symlink() and _is_script(p)
    )
    if scripts:
        findings.append(("低", "附帶腳本",
                         f"附 {len(scripts)} 支可執行腳本，安裝前逐支讀過："
                         + "、".join(_gate.safe_display(x) for x in scripts[:10])
                         + ("…" if len(scripts) > 10 else "")))

    level_rank = {"高": 3, "中": 2, "低": 1}
    worst = max((level_rank[f[0]] for f in findings), default=0)
    return {
        "rel": str(rel), "name": fm.get("name") or skill_dir.name,
        "lines": len(lines), "urls": urls, "domains": domains,
        "scripts": scripts, "findings": findings, "worst": worst,
    }


def render(results: list, root: Path, max_links: int) -> str:
    total = len(results)
    by_level = Counter(r["worst"] for r in results)
    cat_count = Counter(f[1] for r in results for f in r["findings"])
    out = []
    out.append("# 技能安全掃描報告")
    out.append("")
    try:
        tz = ZoneInfo("Asia/Taipei") if ZoneInfo else None
    except Exception:
        tz = None
    from datetime import timezone as _tz
    today = datetime.now(tz or _tz.utc).date().isoformat()
    out.append(f"- 掃描日期：{today}（Asia/Taipei）")
    out.append(f"- 掃描範圍：`{_gate.safe_display(root)}` 下 {total} 支 SKILL.md（唯讀、未連外網、未執行任何被掃程式）")
    out.append(f"- 風險分佈：高 {by_level.get(3, 0)} 支／中 {by_level.get(2, 0)} 支／"
               f"低 {by_level.get(1, 0)} 支／無命中 {by_level.get(0, 0)} 支")
    out.append("- 命中類別統計：" + "、".join(f"{k} {v}" for k, v in cat_count.most_common()))
    out.append("")
    out.append("> 判讀原則：命中是線索不是判決。憑證字眼、deprecated 字眼在"
               "「警告型」技能裡是正常內容（誤報高風險）；自動安裝/執行與附帶腳本"
               "要逐行人工確認；疑似憑證值屬實即視為外洩。")
    out.append("")
    for r in sorted(results, key=lambda x: (-x["worst"], x["rel"])):
        tag = {3: "高", 2: "中", 1: "低", 0: "無命中"}[r["worst"]]
        out.append(f"## {_gate.safe_display(r['name'])}（{tag}）")
        out.append("")
        out.append(f"- 路徑：`{_gate.safe_display(r['rel'])}`，{r['lines']} 行")
        if r["domains"]:
            dom = "、".join(f"{_gate.safe_display(d)}×{c}"
                            for d, c in r["domains"].most_common())
            out.append(f"- 外部連結：{len(r['urls'])} 條，網域 {len(r['domains'])} 個（{dom}）")
            for u in r["urls"][:max_links]:
                out.append(f"  - {_gate.mask_secrets(u)}")
            if len(r["urls"]) > max_links:
                out.append(f"  - …其餘 {len(r['urls']) - max_links} 條略")
        else:
            out.append("- 外部連結：無")
        if r["findings"]:
            for level, cat, desc in r["findings"]:
                out.append(f"- [{level}] {cat}：{_gate.safe_display(desc)}")
        else:
            out.append("- 無命中")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="技能安全掃描（唯讀）",
                                 allow_abbrev=False)
    ap.add_argument("root", help="要掃的目錄（遞迴找 SKILL.md）")
    ap.add_argument("--output", help="報告寫到此檔（不給就印到 stdout）")
    ap.add_argument("--max-links", type=int, default=10,
                    help="每支技能最多列幾條外連（預設 10）")
    args = ap.parse_args()

    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        print(f"錯誤：{_gate.safe_display(root)} 不是目錄", file=sys.stderr)
        return 2
    # v11：rglob 上限前置——走訪時計數封頂，不先全量列舉再截斷
    skill_files = []
    capped = 0
    _walk_started = time.monotonic()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if time.monotonic() - _walk_started > MAX_SECONDS:
            capped += 1
            dirnames[:] = []
            break
        dirnames.sort()
        if "SKILL.md" in filenames:
            if len(skill_files) >= MAX_SKILLS:
                capped += 1
            else:
                skill_files.append(Path(dirpath) / "SKILL.md")
        if capped and len(skill_files) >= MAX_SKILLS:
            # 已確認超上限：停止走訪，超出數以「至少」計
            dirnames[:] = []
            break
    skill_files.sort()
    if not skill_files:
        print(f"錯誤：{_gate.safe_display(root)} 下找不到 SKILL.md",
              file=sys.stderr)
        return 2

    started = time.monotonic()
    results = []
    for _i, p in enumerate(skill_files):
        if time.monotonic() - started > MAX_SECONDS:
            # v12：全域 deadline 到即停，剩餘全計未掃不繼續走
            capped += len(skill_files) - _i
            break
        results.append(audit_skill(p, root))
    if capped:
        results.append({
            "rel": "(全域上限)", "name": "(全域上限)", "lines": 0,
            "urls": [], "domains": Counter(), "scripts": [],
            "findings": [("中", "未掃內容",
                          f"至少 {capped} 支技能超過全域掃描上限未掃，"
                          f"審查不完整不假乾淨")],
            "worst": 2})
    report = render(results, root, args.max_links)
    if args.output:
        Path(args.output).expanduser().write_text(report, encoding="utf-8")
        print(f"已掃 {len(results)} 支，報告寫入 "
              f"{_gate.safe_display(args.output)}")
    else:
        print(report)
    worst = max((r["worst"] for r in results), default=0)
    return {3: 20, 2: 10}.get(worst, 0)


if __name__ == "__main__":
    sys.exit(main())
