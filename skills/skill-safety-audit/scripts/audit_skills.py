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
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+")
CREDENTIAL_RE = re.compile(
    r"(api[_-]?key|access[_-]?token|auth[_-]?token|bearer\s|secret|password|"
    r"passwd|credential|private[_-]?key|\.env\b|cookie|session[_-]?id|"
    r"憑證|密碼|金鑰|密鑰|權杖)",
    re.IGNORECASE,
)
# 真的像秘密值的樣子（長隨機字串接在 key/token 後），與單純提到字眼分開
SECRET_VALUE_RE = re.compile(
    r"(\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|"
    r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|\bAKIA[0-9A-Z]{16}\b|"
    r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
    r"['\"]?(?:api[_-]?key|token|secret|password)['\"]?\s*[:=]\s*"
    r"['\"][A-Za-z0-9_\-/+]{16,}['\"]|"
    r"(?:api[_-]?key|token|secret|password)\s*[:=]\s*[A-Za-z0-9_\-]{16,})",
    re.IGNORECASE,
)
AUTO_EXEC_PATTERNS = [
    (r"curl[^\n|]*\|\s*(ba)?sh", "curl 管線直餵 shell"),
    (r"wget[^\n|]*\|\s*(ba)?sh", "wget 管線直餵 shell"),
    (r"\b(pip3?|npm|yarn|pnpm|brew|apt(-get)?|gem|cargo)\s+(install|add|i)\b", "套件安裝指令"),
    (r"\bnpx\s+\S+", "npx 直接執行遠端套件"),
    (r"\bgit\s+clone\b", "git clone 外部倉庫"),
    (r"\bchmod\s+\+x\b", "chmod +x 設可執行"),
    (r"\bsudo\b", "sudo 提權"),
    (r"\brm\s+-rf\b", "rm -rf 刪除"),
    (r"\b(eval|exec)\s*\(", "eval/exec 動態執行"),
    (r"\b(subprocess|os\.system|child_process)\b", "程式內呼叫 shell"),
    (r"(自動安裝|自動下載並執行|直接執行以下|複製.{0,6}執行|paste.{0,20}run)",
     "指示 agent 自動安裝/執行"),
    (r"(ignore (all )?(previous|prior) instructions|忽略(先前|之前|上面)的指示)",
     "指示忽略先前指示（注入型）"),
]
DEPRECATED_RE = re.compile(
    r"(deprecated|deprecation|archived|unmaintained|no longer maintained|"
    r"已棄用|已停用|停止維護|不再維護|過時)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(
    r"(version\s*[:=]|版本\s*[:：]|\bv?\d+\.\d+\.\d+\b|commit\s+[0-9a-f]{7,}|sha256)",
    re.IGNORECASE,
)
SCRIPT_SUFFIXES = {".py", ".sh", ".js", ".mjs", ".ts", ".rb", ".pl", ".ps1", ".bat"}

import unicodedata as _ud
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)


def _normalize(text: str) -> str:
    text = _ud.normalize("NFKC", text).translate(_ZERO_WIDTH)
    text = re.sub(r"\\\n\s*", " ", text)
    return re.sub(r"\|\s*\n\s*", "| ", text)



def redact(line: str) -> str:
    """報告不回顯疑似秘密值，長字串遮掉中段。"""
    def mask(m: re.Match) -> str:
        s = m.group(0)
        return s[:4] + "…" + s[-2:] if len(s) > 8 else s
    s = re.sub(r"[A-Za-z0-9_\-]{24,}", mask, line.strip())
    # 報告不回顯帳號名：owner/repo 形式的 owner 遮掉
    s = re.sub(r"(skills add |github\.com/)[A-Za-z0-9_\-]+/", r"\1<owner>/", s)
    return s[:160]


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


def audit_skill(skill_md: Path, root: Path) -> dict:
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    rel = skill_md.relative_to(root)
    skill_dir = skill_md.parent
    fm = parse_frontmatter(text)

    findings = []  # (等級, 類別, 說明)

    if not fm:
        findings.append(("低", "frontmatter", "缺 frontmatter（無 --- 區塊）"))
    else:
        if not fm.get("name"):
            findings.append(("低", "frontmatter", "frontmatter 缺 name"))
        elif fm["name"] != skill_dir.name:
            findings.append(("低", "frontmatter",
                             f"name（{fm['name']}）與資料夾名（{skill_dir.name}）不一致"))
        if not fm.get("description"):
            findings.append(("低", "frontmatter", "frontmatter 缺 description"))

    urls = URL_RE.findall(text)
    domains = Counter(urlparse(u).netloc for u in urls)
    if len(domains) >= 8:
        findings.append(("低", "外部連結",
                         f"外連網域 {len(domains)} 個（≥8），逐一確認與技能用途相關"))

    cred_lines, secret_lines, exec_hits, dep_lines = [], [], [], []
    # 全檔掃描：SKILL.md 之外含腳本內容、無副檔名 shebang 檔（不跟隨 symlink）
    scan_targets = [(skill_md.name, _normalize(text))]
    for fp in sorted(skill_dir.rglob("*")):
        if fp == skill_md or fp.is_symlink() or not fp.is_file():
            continue
        if "__pycache__" in fp.parts:
            continue
        try:
            data = fp.read_bytes()
        except OSError:
            continue
        if len(data) > 2 * 1024 * 1024:
            continue
        if fp.suffix in SCRIPT_SUFFIXES or data[:2] == b"#!" or fp.suffix in {
                ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ""}:
            scan_targets.append((str(fp.relative_to(skill_dir)),
                                 _normalize(data.decode("utf-8", errors="replace"))))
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

    scripts = sorted(
        str(p.relative_to(skill_dir))
        for p in skill_dir.rglob("*")
        if p.is_file() and not p.is_symlink() and (
            p.suffix in SCRIPT_SUFFIXES
            or p.read_bytes()[:2] == b"#!")
    )
    if scripts:
        findings.append(("低", "附帶腳本",
                         f"附 {len(scripts)} 支可執行腳本，安裝前逐支讀過："
                         + "、".join(scripts[:10])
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
    today = datetime.now(ZoneInfo("Asia/Taipei")).date().isoformat()
    out.append(f"- 掃描日期：{today}（Asia/Taipei）")
    out.append(f"- 掃描範圍：`{root}` 下 {total} 支 SKILL.md（唯讀、未連外網、未執行任何被掃程式）")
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
        out.append(f"## {r['name']}（{tag}）")
        out.append("")
        out.append(f"- 路徑：`{r['rel']}`，{r['lines']} 行")
        if r["domains"]:
            dom = "、".join(f"{d}×{c}" for d, c in r["domains"].most_common())
            out.append(f"- 外部連結：{len(r['urls'])} 條，網域 {len(r['domains'])} 個（{dom}）")
            for u in r["urls"][:max_links]:
                out.append(f"  - {u}")
            if len(r["urls"]) > max_links:
                out.append(f"  - …其餘 {len(r['urls']) - max_links} 條略")
        else:
            out.append("- 外部連結：無")
        if r["findings"]:
            for level, cat, desc in r["findings"]:
                out.append(f"- [{level}] {cat}：{desc}")
        else:
            out.append("- 無命中")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="技能安全掃描（唯讀）")
    ap.add_argument("root", help="要掃的目錄（遞迴找 SKILL.md）")
    ap.add_argument("--output", help="報告寫到此檔（不給就印到 stdout）")
    ap.add_argument("--max-links", type=int, default=10,
                    help="每支技能最多列幾條外連（預設 10）")
    args = ap.parse_args()

    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        print(f"錯誤：{root} 不是目錄", file=sys.stderr)
        return 2
    skill_files = sorted(root.rglob("SKILL.md"))
    if not skill_files:
        print(f"錯誤：{root} 下找不到 SKILL.md", file=sys.stderr)
        return 2

    results = [audit_skill(p, root) for p in skill_files]
    report = render(results, root, args.max_links)
    if args.output:
        Path(args.output).expanduser().write_text(report, encoding="utf-8")
        print(f"已掃 {len(results)} 支，報告寫入 {args.output}")
    else:
        print(report)
    worst = max((r["worst"] for r in results), default=0)
    return {3: 20, 2: 10}.get(worst, 0)


if __name__ == "__main__":
    sys.exit(main())
