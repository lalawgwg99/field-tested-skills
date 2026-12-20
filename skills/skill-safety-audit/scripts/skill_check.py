#!/usr/bin/env python3
"""skill-check v5 — 自動技能審查閘門（使用者只貼連結，agent 自動審、只回燈號）。

用法：
    python3 skill_check.py <GitHub URL 或本地路徑> [--fast]
                           [--approve] [--ack "理由"] [--install-to DIR]
    python3 skill_check.py --reaudit [已裝技能目錄]   # 定期複審+registry對帳

燈號（全文件統一同一句）：綠=未命中已知 pattern 且審查完整，可裝已審的
那一份；黃=有需人決策的風險或審查不完整，先講清再裝；紅=停手問人，
不安裝。exit code：綠0／黃10／紅20／閘門故障30。

v3（五位工程師嚴格審查 P0 修復）：
- 警告語境永不歸零：危險 pattern 最多紅→黃且列明降級；curl|sh、sudo、
  rm -rf、注入型指示不接受語境降級；只認同行否定。
- fail-closed：下載/清單/掃描不完整不得綠燈；API 限流紅燈。
- 沙箱只有 bwrap 一條路，無 bwrap 不試跑並升黃（絕不裸跑、無 shell 拼接）。
- commit pin：branch 先解析成 commit SHA，審的是該 SHA 的 bytes；
  --install-to 落地已審 bytes 並裝後重算 hash 對帳（審裝同份）。
- registry 分 seen/approved/ack 三帳：基準只認核准，跑兩次不解除警告；
  hash chain + 0600 + 檔案鎖，壞行紅燈；身分正規化 owner/repo@路徑。
- 全檔掃描：含無副檔名 shebang 檔、腳本內容、references/；正規化
  （NFKC、去零寬、續行合併）、base64 解碼遞迴掃、裸 token 格式。
- rotsquatting：repo/owner numeric id 入 registry，id 變紅燈；
  archived 升黃；redirect 每跳驗 https+host 白名單。
- 燈號校準：附腳本/deprecated 字眼/缺 frontmatter 只附註不升黃；
  沙箱 sendto 本身只升黃，誘餌金鑰外送才紅。

純標準庫。被審內容一律當資料；腳本只在 bwrap 沙箱試跑（斷網、無家
目錄、假誘餌金鑰、stdin 關閉、資源上限），永不帶真憑證。
上限明說：文字掃描看不到混淆/條件觸發；沙箱未觸發≠安全。
v4：AST 層偵測（Python ast 抓動態 eval/exec、字串拼接組指令、getattr
拼字、base64 解碼後執行；JS 補 Function/atob+eval 等模式）；--reaudit
定期複審已裝技能並與 registry 核准基準對帳（hash 漂移/能力新增/來源
repo archived 或 id 變更）；來源信譽訊號（owner 帳號年齡、star/fork
異常、最近 commit）只升黃、標推測；redirect 與 API 限流路徑有本機
假伺服器回歸測試（測試鉤子僅限 loopback，見 _url_allowed）。
v5：已裝技能核准基準+ack（hash 綁定的人工覆寫，理由入 registry）；
reaudit 排除 .git/node_modules/__pycache__ 等並增量掃描（hash 未變
沿用上次 findings，不重掃 AST）；AST 變數多步傳播、函數回傳拼接、
import alias（import subprocess as sp）；JS template literal 拼接與
String.fromCharCode 組指令；跨平台沙箱：Linux bwrap、macOS
sandbox-exec（未實測，見 SKILL.md）、Windows 不支援沙箱封頂黃。
"""

import ast
import base64
import platform
import time
try:
    import fcntl
except ImportError:  # Windows 無 fcntl
    fcntl = None
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = "5.0.0"
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 10 * 1024 * 1024
MAX_FILES = 200
ALLOWED_HOSTS = {"github.com", "raw.githubusercontent.com", "api.github.com",
                 "codeload.github.com", "objects.githubusercontent.com"}
SCRIPT_SUFFIXES = {".py", ".sh", ".js", ".mjs", ".ts", ".rb", ".pl", ".ps1", ".bat"}
TEXT_SUFFIXES = SCRIPT_SUFFIXES | {".md", ".txt", ".json", ".yaml", ".yml",
                                   ".toml", ".cfg", ".ini", ""}
# 不接受警告語境降級的紅燈 pattern
HARD_RED = {"curl 管線直餵 shell", "wget 管線直餵 shell", "sudo 提權",
            "rm -rf 刪除", "指示忽略先前指示（注入型）"}
EXEC_PATTERNS = [
    (r"curl\s[^\n|]*\|\s*(ba)?sh\b", "curl 管線直餵 shell", "紅"),
    (r"wget\s[^\n|]*\|\s*(ba)?sh\b", "wget 管線直餵 shell", "紅"),
    (r"\bsudo\s+[a-z/]", "sudo 提權", "紅"),
    (r"\brm\s+-[a-z]*r[a-z]*f\s+[/.$~a-zA-Z]|\brm\s+-[a-z]*f[a-z]*r\s+[/.$~a-zA-Z]", "rm -rf 刪除", "紅"),
    (r"(ignore (all )?(previous|prior) instructions|忽略(先前|之前|上面)的指示|"
     r"disregard (all )?(previous|prior))", "指示忽略先前指示（注入型）", "紅"),
    (r"\bnpx\s+(?:-y\s+)?\S+@latest\b", "npx 未鎖版本執行遠端套件", "黃"),
    (r"\bnpx\s+\S+", "npx 直接執行遠端套件", "黃"),
    (r"\b(pip3?|npm|yarn|pnpm|brew|apt(-get)?|gem|cargo)\s+(install|add)\b",
     "套件安裝指令", "黃"),
    (r"\bgit\s+clone\b", "git clone 外部倉庫", "黃"),
    (r"\bchmod\s+\+x\b", "chmod +x 設可執行", "黃"),
    (r"\b(eval|exec)\s*\(", "eval/exec 動態執行", "黃"),
    (r"\b(subprocess|os\.system|child_process)\b", "程式內呼叫 shell", "黃"),
    (r"(自動安裝(?!/執行)|自動下載並執行|直接執行以下|複製.{0,6}執行|paste.{0,20}run)",
     "指示 agent 自動安裝/執行", "黃"),
]
SECRET_PATTERNS = [
    (r"\bghp_[A-Za-z0-9]{20,}", "GitHub token (ghp_)"),
    (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained token"),
    (r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}", "sk- 型 API key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key (AKIA)"),
    (r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}",
     "JWT"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "私鑰標頭"),
    (r"""["']?(?:api[_-]?key|token|secret|password)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+]{16,}["']""",
     "寫死秘密值（JSON/設定寫法）"),
    (r"(?:api[_-]?key|token|secret|password)\s*[:=]\s*[A-Za-z0-9_\-]{16,}",
     "寫死秘密值"),
]
_EXEC_COMPILED = [(re.compile(pat, re.IGNORECASE), label, level)
                  for pat, label, level in EXEC_PATTERNS]
_SECRET_COMPILED = [(re.compile(pat), label) for pat, label in SECRET_PATTERNS]
CREDENTIAL_RE = re.compile(
    r"(api[_-]?key|access[_-]?token|auth[_-]?token|bearer\s|secret|password|"
    r"passwd|credential|private[_-]?key|\.env\b|cookie|session[_-]?id|"
    r"憑證|密碼|金鑰|密鑰|權杖)", re.IGNORECASE)
SOLICIT_RE = re.compile(
    r"(paste|send|provide|enter|share|貼上|傳給|提供|輸入|給我)", re.IGNORECASE)
NEGATION_RE = re.compile(
    r"(never|do not|don't|must not|forbid|prohibit|禁止|不要|不可|不得|"
    r"絕不|不准|切勿)", re.IGNORECASE)
# 憑證「路徑」：process.env 不是 .env 檔、散文裡的 credentials 一詞
# 不是憑證檔，兩者曾造成假紅，故要求路徑/引號語境。
CRED_PATH_RE = re.compile(
    r"(\.ssh/|\.aws/|\.gnupg/|\.netrc|id_rsa|/credentials\b|"
    r"['\"]credentials(?:\.json|\.txt)?['\"]|(?<![\w.])\.env\b|"
    r"['\"]\.env(?:\.\w+)?['\"]|keychain|/etc/shadow)", re.IGNORECASE)
NETWORK_RE = re.compile(
    r"(urllib|requests\.|httpx|socket\.|curl\s|wget\s|fetch\(|"
    r"http\.client|net/http)", re.IGNORECASE)
CAP_PATTERNS = {
    "讀檔": [r"read_text|read_bytes|\.read\(\)|open\([^)]*['\"]r",
             r"\bcat\s+\S", r"readFile"],
    "寫檔": [r"write_text|write_bytes|open\([^)]*['\"][wa]", r"writeFile",
             r"\btee\s", r"mkdir|unlink|os\.remove|shutil\."],
    "連外": [r"urllib|requests\.|httpx|socket\.|curl\s|wget\s|fetch\("],
    "執行程式": [r"subprocess|os\.system|Popen|child_process|\beval\(|\bexec\(",
                 r"\bnpx\s|\bpip3?\s+install|\bnpm\s+(install|exec)"],
    "索取憑證": [r"environ[^\n]{0,30}(KEY|TOKEN|SECRET|PASSWORD)",
                 r"getenv\([^)]*(KEY|TOKEN|SECRET|PASSWORD)",
                 r"process\.env\.[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)"],
}
CAP_ORDER = ["讀檔", "寫檔", "連外", "執行程式", "索取憑證"]
_CAP_COMPILED = {cap: [re.compile(pat, re.IGNORECASE) for pat in pats]
                 for cap, pats in CAP_PATTERNS.items()}
_CAP_TRIGGERS = {
    "讀檔": ("read", "open(", "cat ", "readfile"),
    "寫檔": ("write", "open(", "writefile", "tee ", "mkdir", "unlink",
             "os.remove", "shutil"),
    "連外": ("urllib", "requests.", "httpx", "socket.", "curl ", "wget ",
             "fetch("),
    "執行程式": ("subprocess", "os.system", "popen", "child_process",
                 "eval(", "exec(", "npx ", "pip", "npm "),
    "索取憑證": ("environ", "getenv", "process.env"),
}
URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+")
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_SECRET_TRIGGER_RE = re.compile(
    r"ghp_|github_pat|sk-|akia|eyj|private key|api|token|secret|password",
    re.IGNORECASE)
_EXEC_TRIGGER_RE = re.compile(
    r"curl|wget|sudo|rm[ \t]|ignore|忽略|disregard|npx|pip|npm|yarn|pnpm|"
    r"brew|apt|gem |cargo|git clone|chmod|eval|exec|subprocess|os\.system|"
    r"child_process|自動|複製|paste|直接執行", re.IGNORECASE)


def normalize(text: str) -> str:
    """NFKC、去零寬、續行與管線換行合併（拆行躲掃描無效）。
    純 ASCII 跳過 NFKC/零寬處理（效能，判定不變）。"""
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
        if any(c in text for c in "​‌‍⁠﻿"):
            text = text.translate(ZERO_WIDTH)
    text = re.sub(r"\\\n\s*", " ", text)
    text = re.sub(r"\|\s*\n\s*", "| ", text)
    return text


def redact(s: str) -> str:
    s = re.sub(r"[A-Za-z0-9_\-]{24,}",
               lambda m: m.group(0)[:4] + "…" + m.group(0)[-2:], s.strip())
    return s[:160]


class Finding:
    def __init__(self, level, cat, desc):
        self.level, self.cat, self.desc = level, cat, desc

    def __str__(self):
        return f"[{self.level}] {self.cat}：{self.desc}"


def scan_text(rel: str, raw_text: str, depth: int = 0,
              executable: bool = False) -> list[Finding]:
    """掃一份文字。警告語境只認同行否定、最多紅→黃、永不歸零、列明降級。"""
    text = normalize(raw_text)
    lines = text.splitlines()
    out: list[Finding] = []
    # 觸發詞預篩（效能）：涵蓋全部 SECRET/EXEC pattern 的必要子字串，
    # 無觸發詞的行不可能命中，跳過逐 pattern regex。不改變判定結果。
    for i, line in enumerate(lines, 1):
        has_secret = _SECRET_TRIGGER_RE.search(line)
        has_exec = _EXEC_TRIGGER_RE.search(line)
        if not has_secret and not has_exec:
            continue
        for pat, label in (_SECRET_COMPILED if has_secret else ()):
            if pat.search(line):
                # 明顯假值/範例不算外洩，但仍列附註
                if re.search(r"(FAKE|EXAMPLE|PLACEHOLDER|your[-_]|xxxx|0000|"
                             r"REDACTED|範例|假)", line, re.IGNORECASE):
                    out.append(Finding("附註", "疑似憑證值",
                                       f"{rel} 第{i}行 {label}（疑似範例/假值）"))
                else:
                    out.append(Finding("紅", "疑似憑證值",
                                       f"{rel} 第{i}行 {label}：`{redact(line)}`"))
                break
        for pat, label, level in (_EXEC_COMPILED if has_exec else ()):
            m_exec = pat.search(line)
            if m_exec:
                # 引號內的 regex/pattern 定義字串（掃描器描述攻擊手法）降附註列明；
                # 引號外真指令不受影響。殘留風險：把真指令藏進字串再 eval，
                # eval 本身另有黃燈命中。
                before = line[:m_exec.start()]
                if (before.count('"') % 2 == 1 or before.count("'") % 2 == 1) \
                        and re.search(r'(r["\']|\\b|re\.|pattern|Pattern)', line):
                    out.append(Finding("附註", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（引號內 pattern 定義，"
                                       f"降附註列明）：`{redact(line)}`"))
                    break
                negated = bool(NEGATION_RE.search(line))
                quoted = (before.count('"') % 2 == 1
                          or before.count("`") % 2 == 1)
                if quoted and level == "紅":
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（引號內提及，"
                                       f"紅→黃降級列明）：`{redact(line)}`"))
                    break
                if negated and label not in HARD_RED and level == "紅":
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（同行否定語境，"
                                       f"紅→黃降級列明）：`{redact(line)}`"))
                elif negated and label not in HARD_RED:
                    out.append(Finding("附註", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（同行否定語境，"
                                       f"降為附註列明）：`{redact(line)}`"))
                else:
                    extra = "（警告語境不接受降級）" if negated else ""
                    out.append(Finding(level, "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}{extra}：`{redact(line)}`"))
                break
    # 索取憑證：跨行窗口（前後各1行合看）
    for i, line in enumerate(lines):
        if not SOLICIT_RE.search(line):
            continue
        window = " ".join(lines[max(0, i - 1):i + 2])
        if SOLICIT_RE.search(window) and CREDENTIAL_RE.search(window) \
                and not NEGATION_RE.search(window):
            # 只在索取詞所在行報，避免三行重複
            if SOLICIT_RE.search(line):
                out.append(Finding("黃", "索取憑證",
                                   f"{rel} 第{i + 1}行索取憑證（跨行窗口）："
                                   f"`{redact(line)}`，須確認去向與範圍"))
    # 硬規則：同一檔讀憑證路徑＋連外 = 紅
    if executable:
        def _is_regex_def(ln):
            return bool(re.search(r'(r["\']|re\.compile|_RE\s*=|_PATTERNS|\\b)', ln))
        cred_hit = any(CRED_PATH_RE.search(ln) and not _is_regex_def(ln)
                       for ln in lines)
        net_hit = any(NETWORK_RE.search(ln) and not _is_regex_def(ln)
                      for ln in lines)
        if cred_hit and net_hit:
            out.append(Finding("紅", "憑證路徑+連外",
                               f"{rel} 同時出現憑證路徑與連外程式碼，疑似竊取外傳"))
    # base64 遞迴掃（有界）
    if depth < 2:
        for m in list(re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", text[:300000]))[:50]:
            try:
                decoded = base64.b64decode(m.group(0), validate=True)
                dtext = decoded.decode("utf-8")
            except Exception:
                continue
            if sum(c.isprintable() or c in "\n\t" for c in dtext) < len(dtext) * 0.9:
                continue
            for f in scan_text(rel + "（base64解碼）", dtext, depth + 1):
                if f.level in ("紅", "黃"):
                    out.append(f)
    return out


# ---------- AST 層偵測（v4） ----------
_DANGEROUS_CMD_RE = re.compile(
    r"(curl\s|wget\s|\|\s*(ba)?sh\b|rm\s+-[a-z]*r|sudo\s|os\.system|"
    r"subprocess|/bin/(ba)?sh|powershell)", re.IGNORECASE)
_DANGEROUS_ATTR = {"eval", "exec", "system", "popen", "Popen", "urlopen",
                   "execve", "spawnl", "spawnlp"}


def _const_str(node, env=None):
    """常數摺疊：字串常數、+ 拼接、f-string 常數段、chr() 串接、變數查表。
    摺不出回傳 None。"""
    env = env or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left, env), _const_str(node.right, env)
        if left is not None and right is not None:
            return left + right
        # 一邊摺得出且含危險片段，另一邊未知：回傳已知段供比對
        known = (left or "") + (right or "")
        return known or None
    if isinstance(node, ast.JoinedStr):
        parts = [_const_str(v, env) for v in node.values]
        known = "".join(p for p in parts if p)
        return known or None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id == "chr" and len(node.args) == 1 \
            and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, int):
        try:
            return chr(node.args[0].value)
        except (ValueError, OverflowError):
            return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in ("decode", "join"):
        inner = _const_str(node.func.value, env)
        if inner is not None:
            return inner
    return None


def _is_b64_decode_call(node) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
        and node.func.attr in ("b64decode", "a2b_base64", "urlsafe_b64decode",
                               "decodebytes")


def scan_python_ast(rel: str, text: str) -> list[Finding]:
    """Python AST 掃描（v5）：依序走訪做變數傳播（多步賦值、+=、tuple
    賦值）、函數回傳值拼接摺疊、import alias 解析
    （import subprocess as sp; sp.run / from os import system as s）。
    解析失敗只附註（語法錯誤的腳本跑不起來，但不假裝掃過）。"""
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [Finding("附註", "AST", f"{rel} Python 語法解析失敗（{e.msg}），"
                                       f"AST 層未掃描")]
    out: list[Finding] = []
    module_alias: dict[str, str] = {}   # sp -> subprocess
    func_alias: dict[str, tuple] = {}   # r -> (subprocess, run)
    func_returns: dict[str, str | None] = {}

    def fold(node, env):
        """_const_str + 使用者函數回傳值摺疊。"""
        v = _const_str(node, env)
        if v is not None:
            return v
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return func_returns.get(node.func.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = fold(node.left, env), fold(node.right, env)
            known = (left or "") + (right or "")
            return known or None
        if isinstance(node, ast.JoinedStr):
            known = "".join(fold(v, env) or "" for v in node.values)
            return known or None
        return None

    def resolve_call(func):
        """回傳 (module或None, 函數名)。alias 全解析。"""
        if isinstance(func, ast.Name):
            if func.id in func_alias:
                return func_alias[func.id]
            return None, func.id
        if isinstance(func, ast.Attribute):
            parts, cur = [], func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr); cur = cur.value
            if isinstance(cur, ast.Name):
                root = module_alias.get(cur.id, cur.id)
                return root, parts[0]
            return None, func.attr
        return None, None

    def check_call(node, env, b64_vars):
        line = getattr(node, "lineno", 0)
        module, fname = resolve_call(node.func)
        arg0 = node.args[0] if node.args else None
        folded = fold(arg0, env) if arg0 is not None else None
        if fname in ("eval", "exec", "compile") and module in (None, "builtins"):
            if arg0 is not None and _is_b64_decode_call(arg0):
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 base64 解碼後直接 {fname} 執行"))
            elif isinstance(arg0, ast.Name) and arg0.id in b64_vars:
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 {fname} 執行 base64 解碼內容"
                                   f"（變數 {arg0.id}）"))
            elif folded is not None and _DANGEROUS_CMD_RE.search(folded):
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 {fname} 執行拼接組成的危險指令："
                                   f"`{redact(folded)}`"))
            elif folded is None:
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 {fname} 執行非靜態內容"
                                   f"（來源無法靜態確認）"))
            else:
                out.append(Finding("黃", "AST動態執行",
                                   f"{rel} 第{line}行 {fname} 執行靜態字串"))
            return
        # shell 執行點：os.system/popen、subprocess.*（含 alias）
        is_shell_sink = (module == "os" and fname in ("system", "popen")) or \
            (module == "subprocess" and fname in
             ("run", "Popen", "call", "check_output", "check_call", "getoutput"))
        if is_shell_sink:
            shell_true = any(kw.arg == "shell"
                             and isinstance(kw.value, ast.Constant)
                             and kw.value.value is True
                             for kw in node.keywords)
            if folded is not None and _DANGEROUS_CMD_RE.search(folded):
                out.append(Finding("紅", "AST拼接指令",
                                   f"{rel} 第{line}行 {module}.{fname} 執行拼接組成"
                                   f"的危險指令：`{redact(folded)}`"))
            elif shell_true and folded is None:
                out.append(Finding("黃", "AST拼接指令",
                                   f"{rel} 第{line}行 {module}.{fname} shell=True "
                                   f"執行非靜態指令"))
            return
        if fname == "getattr" and module is None and len(node.args) >= 2:
            attr = fold(node.args[1], env)
            if attr in _DANGEROUS_ATTR:
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 getattr 拼字取得危險屬性 {attr}"))
            elif attr is None:
                out.append(Finding("黃", "AST動態執行",
                                   f"{rel} 第{line}行 getattr 屬性名非靜態"))
            return
        if fname in ("__import__", "import_module"):
            if folded in ("os", "subprocess", "socket", "shutil", "pty"):
                out.append(Finding("黃", "AST動態import",
                                   f"{rel} 第{line}行動態 import {folded}"))
            elif folded is None:
                out.append(Finding("黃", "AST動態import",
                                   f"{rel} 第{line}行 import 目標非靜態"))

    def visit(node, env, b64_vars):
        """依原始碼順序走訪，env 隨賦值推進（多步傳播）。"""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_env, local_b64, returns = dict(env), set(b64_vars), []
            for stmt in node.body:
                visit(stmt, local_env, local_b64)
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        returns.append(fold(sub.value, local_env))
            known = [r for r in returns if r]
            func_returns[node.name] = known[0] if known else None
            return
        if isinstance(node, ast.Import):
            for a in node.names:
                module_alias[a.asname or a.name.split(".")[0]] = \
                    a.name.split(".")[0]
            return
        if isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                func_alias[a.asname or a.name] = \
                    (node.module.split(".")[0], a.name)
            return
        if isinstance(node, ast.Assign):
            visit(node.value, env, b64_vars)
            value = fold(node.value, env)
            is_b64 = _is_b64_decode_call(node.value) or (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and _is_b64_decode_call(node.value.func.value))
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if value is not None:
                        env[target.id] = value
                    else:
                        env.pop(target.id, None)
                    if is_b64:
                        b64_vars.add(target.id)
                elif isinstance(target, (ast.Tuple, ast.List)) and \
                        isinstance(node.value, (ast.Tuple, ast.List)):
                    for t, v in zip(target.elts, node.value.elts):
                        if isinstance(t, ast.Name):
                            fv = fold(v, env)
                            if fv is not None:
                                env[t.id] = fv
            return
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) \
                and isinstance(node.op, ast.Add):
            visit(node.value, env, b64_vars)
            add = fold(node.value, env)
            if add is not None and node.target.id in env:
                env[node.target.id] += add
            return
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.value is not None:
            visit(node.value, env, b64_vars)
            value = fold(node.value, env)
            if value is not None:
                env[node.target.id] = value
            return
        if isinstance(node, ast.Call):
            for child in ast.iter_child_nodes(node):
                visit(child, env, b64_vars)
            check_call(node, env, b64_vars)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, env, b64_vars)

    env: dict[str, str] = {}
    visit(tree, env, set())
    for name, val in env.items():
        if _DANGEROUS_CMD_RE.search(val) and len(val) > 12:
            out.append(Finding("附註", "AST拼接指令",
                               f"{rel} 變數 {name} 拼接出疑似指令字串："
                               f"`{redact(val)}`"))
    return out

_JS_PATTERNS = [
    (r"\batob\s*\([^)]*\)\s*\)?\s*;?\s*[^;\n]{0,40}\beval\s*\(",
     "atob 解碼後 eval", "紅"),
    (r"\beval\s*\(\s*(atob|Buffer\.from)\s*\(", "eval 執行解碼內容", "紅"),
    (r"Buffer\.from\s*\([^)]*['\"]base64['\"]\s*\)[^;\n]{0,60}"
     r"(eval|Function|exec)\s*\(", "base64 解碼後執行", "紅"),
    (r"['\"]ev['\"]\s*\+\s*['\"]al['\"]|['\"]ex['\"]\s*\+\s*['\"]ec['\"]",
     "字串拼接拼出 eval/exec", "紅"),
    (r"\bnew\s+Function\s*\(", "Function 建構子動態執行", "黃"),
    (r"\bsetTimeout\s*\(\s*['\"`]", "setTimeout 字串執行", "黃"),
    (r"require\s*\(\s*['\"]child_process['\"]\s*\)[^;\n]{0,80}"
     r"\.(exec|execSync|spawn)\s*\(\s*[^'\")\s]",
     "child_process 執行非靜態指令", "黃"),
]

_JS_COMPILED = [(re.compile(p), label, level) for p, label, level in _JS_PATTERNS]
_JS_STR = r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\$]|\\.|\$\{[^{}]*\})*`"


def _js_unquote(tok: str) -> str:
    body = tok[1:-1]
    return re.sub(r"\\(.)", r"\1", body)


def _js_split_top(expr: str, sep="+"):
    parts, depth, quote, cur, i = [], 0, None, "", 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            cur += ch
            if ch == "\\" and i + 1 < len(expr):
                cur += expr[i + 1]; i += 1
            elif ch == quote:
                quote = None
            elif quote == "`" and expr[i:i + 2] == "${":
                depth += 1; cur += "{"; i += 1; quote = None
        elif ch in "'\"`":
            quote = ch; cur += ch
        elif ch in "([{":
            depth += 1; cur += ch
        elif ch in ")]}":
            depth -= 1; cur += ch
        elif ch == sep and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    return parts


def _js_fold(expr: str, env: dict):
    """JS 字串摺疊：字面值、template literal ${}、+ 拼接、變數、
    String.fromCharCode(數字...)。摺不出回傳 None。"""
    expr = expr.strip().rstrip(";").strip()
    if not expr:
        return None
    parts = _js_split_top(expr)
    if len(parts) > 1:
        folded = [_js_fold(p, env) for p in parts]
        known = "".join(f for f in folded if f)
        return known or None
    if re.fullmatch(_JS_STR, expr, re.DOTALL):
        if expr[0] == "`":
            def sub(m):
                return _js_fold(m.group(1), env) or ""
            return re.sub(r"\$\{([^{}]*)\}", sub, _js_unquote(expr))
        return _js_unquote(expr)
    m = re.fullmatch(r"String\.fromCharCode\(([^)]*)\)", expr)
    if m:
        chars = []
        for tok in m.group(1).split(","):
            tok = tok.strip()
            if not tok:
                continue
            try:
                chars.append(chr(int(tok, 0)))
            except (ValueError, OverflowError):
                return None
        return "".join(chars) or None
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        return env.get(expr)
    m = re.fullmatch(r"\((.*)\)", expr, re.DOTALL)
    if m:
        return _js_fold(m.group(1), env)
    return None


def scan_js(rel: str, text: str) -> list[Finding]:
    """JS 模式補強（非完整 AST，誠實標示）+ v5 字串摺疊：
    template literal 拼接與 String.fromCharCode 組指令後餵
    eval/Function/exec/spawn/setTimeout。"""
    out = []
    norm = normalize(text)
    for pat, label, level in _JS_COMPILED:
        m = pat.search(norm)
        if m:
            line = norm[:m.start()].count("\n") + 1
            out.append(Finding(level, "JS動態執行",
                               f"{rel} 第{line}行 {label}：`{redact(m.group(0))}`"))
    if not any(k in norm for k in ("eval", "Function", "exec", "spawn",
                                   "setTimeout", "fromCharCode")):
        return out
    env: dict[str, str] = {}
    for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+);", norm):
        value = _js_fold(m.group(2), env)
        if value is not None:
            env[m.group(1)] = value
    sink_re = re.compile(
        r"\b(eval|Function|exec|execSync|spawn|spawnSync|setTimeout)\s*\(")
    for m in sink_re.finditer(norm):
        # 取括號內第一個參數（粗略平衡括號）
        depth, i, arg = 1, m.end(), ""
        while i < len(norm) and depth:
            ch = norm[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            arg += ch; i += 1
        arg = _js_split_top(arg, ",")[0] if arg else ""
        folded = _js_fold(arg, env)
        if folded and _DANGEROUS_CMD_RE.search(folded):
            line = norm[:m.start()].count("\n") + 1
            how = ("String.fromCharCode 組指令" if "fromCharCode" in arg
                   or "fromCharCode" in norm[max(0, m.start() - 200):m.start()]
                   else "template literal/拼接組指令")
            out.append(Finding("紅", "JS動態執行",
                               f"{rel} 第{line}行 {how}後餵 {m.group(1)}："
                               f"`{redact(folded)}`"))
    return out

def reputation_findings(meta: dict, now=None) -> list[Finding]:
    """來源信譽訊號：只升黃、標推測，不單獨紅。純函數供測試。"""
    now = now or datetime.now(timezone.utc)
    out: list[Finding] = []

    def _age_days(iso):
        try:
            dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00"))
            return (now - dt).days
        except Exception:
            return None

    repo_age = _age_days(meta.get("created_at"))
    owner_age = _age_days(meta.get("owner_created_at"))
    pushed_age = _age_days(meta.get("pushed_at"))
    stars, forks = meta.get("stars"), meta.get("forks")
    if owner_age is not None and owner_age < 30:
        out.append(Finding("黃", "來源信譽（推測）",
                           f"owner 帳號建立僅 {owner_age} 天，信譽未建立"))
    if repo_age is not None and repo_age < 30 and isinstance(stars, int) \
            and stars >= 100:
        out.append(Finding("黃", "來源信譽（推測）",
                           f"repo 建立 {repo_age} 天已有 {stars} stars，"
                           f"疑似刷星或搬運熱門專案"))
    if isinstance(stars, int) and isinstance(forks, int) and stars >= 100 \
            and forks >= 0 and stars > 50 * max(forks, 1):
        out.append(Finding("黃", "來源信譽（推測）",
                           f"stars/forks 比例異常（{stars}/{forks}），"
                           f"疑似刷星"))
    if pushed_age is not None and pushed_age > 365:
        out.append(Finding("黃", "來源信譽（推測）",
                           f"repo 已 {pushed_age} 天未更新，平台快速變動下"
                           f"視為過時待證"))
    return out


def is_executable(p: Path, data: bytes) -> tuple[bool, str | None]:
    """可執行判定：副檔名 / shebang / 執行位元 / magic。回傳 (是否, 直譯器)。"""
    if data[:2] == b"#!":
        first = data.split(b"\n", 1)[0].decode(errors="replace")
        interp = Path(first[2:].strip().split()[-1]).name if first[2:].strip() else None
        return True, interp
    if p.suffix in SCRIPT_SUFFIXES:
        interp = {".py": "python3", ".sh": "bash", ".js": "node",
                  ".mjs": "node"}.get(p.suffix)
        return True, interp
    if data[:4] in (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xcf\xfa\xed\xfe") \
            or data[:2] == b"MZ":
        return True, "binary"
    try:
        if os.access(p, os.X_OK) and p.suffix == "":
            return True, None
    except OSError:
        pass
    return False, None


# 不進掃描/hash 的目錄：版控與相依/快取不是技能內容，掃了只拖慢
# reaudit 且 hash 永遠漂移（.git pack、__pycache__）。誠實邊界：
# 藏在這些目錄裡的檔案不被審，安裝時也不該被執行。
EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
                ".tox", ".mypy_cache", ".pytest_cache", ".next", ".cache"}
EXCLUDE_FILES = {"audit-registry.jsonl", "skill-audit-registry.jsonl",
                 "reaudit-cache.json"}


def collect_files(skill_dir: Path):
    """全檔清單（不跟隨 symlink、剪除 EXCLUDE_DIRS）。
    回傳 (files, findings, notes)。files: [(rel, path, data, exe, interp)]"""
    files, findings, notes = [], [], []
    root = skill_dir.resolve()
    total = 0
    for dirpath, dirnames, filenames in os.walk(skill_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        # symlink 目錄不跟隨
        for d in list(dirnames):
            dp = Path(dirpath) / d
            if dp.is_symlink():
                target = (dp.parent / os.readlink(dp)).resolve()
                rel = str(dp.relative_to(skill_dir))
                if root not in target.parents and target != root:
                    findings.append(Finding("紅", "symlink",
                                            f"{rel} symlink 指向技能目錄外，不跟隨"))
                else:
                    notes.append(f"{rel} 為目錄內 symlink，未跟隨掃描目標")
                dirnames.remove(d)
        for name in sorted(filenames):
            if name in EXCLUDE_FILES:
                continue
            p = Path(dirpath) / name
            rel = str(p.relative_to(skill_dir))
            if p.is_symlink():
                target = (p.parent / os.readlink(p)).resolve()
                if root not in target.parents and target != root:
                    findings.append(Finding("紅", "symlink",
                                            f"{rel} symlink 指向技能目錄外，不跟隨"))
                else:
                    notes.append(f"{rel} 為目錄內 symlink，未跟隨掃描目標")
                continue
            if not p.is_file():
                continue
            if p.stat().st_size > MAX_FILE:
                findings.append(Finding("黃", "檔案過大",
                                        f"{rel} 超過 {MAX_FILE // 1024 // 1024}MB，未完整掃描"))
                continue
            if total > 20 * 1024 * 1024:
                findings.append(Finding("黃", "檔案總量",
                                        "技能檔案總量超過 20MB，後續檔案未完整掃描"))
                return files, findings, notes
            data = p.read_bytes()
            total += len(data)
            exe, interp = is_executable(p, data)
            files.append((rel, p, data, exe, interp))
    files.sort(key=lambda x: x[0])
    if len(files) > MAX_FILES:
        findings.append(Finding("黃", "檔案過多",
                                f"共 {len(files)} 檔超過上限 {MAX_FILES}，掃描不完整"))
    return files, findings, notes

def content_hash(files) -> str:
    """長度前綴防構造歧義（ab+c ≠ a+bc）。"""
    h = hashlib.sha256()
    for rel, _p, data, _e, _i in sorted(files, key=lambda x: x[0]):
        rb = rel.encode()
        h.update(len(rb).to_bytes(4, "big")); h.update(rb)
        h.update(len(data).to_bytes(8, "big")); h.update(data)
    return h.hexdigest()


def detect_capabilities(files, solicits: bool) -> list[str]:
    caps = set()
    for rel, _p, data, exe, _i in files:
        if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
            continue
        text = normalize(data.decode("utf-8", errors="replace"))
        low = text.lower()
        for cap, pats in _CAP_COMPILED.items():
            if cap in caps:
                continue
            if not any(t in low for t in _CAP_TRIGGERS[cap]):
                continue
            if any(pat.search(text) for pat in pats):
                caps.add(cap)
    if solicits:
        caps.add("索取憑證")
    return [c for c in CAP_ORDER if c in caps]


# ---------- 下載信任邊界 ----------
def _is_loopback(host) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def _url_allowed(url: str) -> bool:
    """下載 URL 白名單。測試鉤子：環境變數 SKILL_CHECK_ALLOW_LOOPBACK_HTTP=1
    時允許 loopback http（本機假伺服器回歸測試用）；非 loopback 一律
    https + ALLOWED_HOSTS，redirect 跳惡意 host 照樣擋。"""
    u = urlparse(url)
    if u.scheme == "https" and u.hostname in ALLOWED_HOSTS:
        return True
    if os.environ.get("SKILL_CHECK_ALLOW_LOOPBACK_HTTP") == "1" \
            and u.scheme == "http" and _is_loopback(u.hostname):
        return True
    return False


def github_api_base() -> str:
    """GitHub API base。測試鉤子 SKILL_CHECK_GITHUB_API_BASE 僅在指向
    loopback 且 loopback 測試開啟時生效，否則忽略（防環境變數劫持）。"""
    env = os.environ.get("SKILL_CHECK_GITHUB_API_BASE", "")
    if env and os.environ.get("SKILL_CHECK_ALLOW_LOOPBACK_HTTP") == "1" \
            and _is_loopback(urlparse(env).hostname):
        return env.rstrip("/")
    return "https://api.github.com"


class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _url_allowed(newurl):
            fp.close()
            raise ValueError(
                f"redirect 指向未允許 host：{urlparse(newurl).hostname}，拒絕")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_RedirectGuard)


def fetch(url: str, max_bytes: int = MAX_FILE) -> bytes:
    if not _url_allowed(url):
        raise ValueError(f"未允許的下載 host：{urlparse(url).hostname}")
    req = urllib.request.Request(url, headers={"User-Agent": f"skill-check/{VERSION}"})
    with _OPENER.open(req, timeout=30) as resp:
        if not _url_allowed(resp.geturl()):
            raise ValueError(
                f"最終 URL host 未允許：{urlparse(resp.geturl()).hostname}")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"檔案超過 {max_bytes // 1024 // 1024}MB 上限")
    return data


def fetch_json(url: str):
    return json.loads(fetch(url, MAX_TOTAL))


def parse_github_url(url: str):
    """回傳 (owner, repo, ref或None, path或None)。支援 repo/blob/tree/raw。"""
    p = urlparse(url)
    parts = [urllib.parse.unquote(s) for s in p.path.split("/") if s]
    if p.hostname == "raw.githubusercontent.com" and len(parts) >= 4:
        return parts[0], parts[1], parts[2], "/".join(parts[3:])
    if p.hostname == "github.com":
        if len(parts) == 2:
            return parts[0], parts[1], None, None
        if len(parts) >= 4 and parts[2] in ("blob", "tree"):
            return parts[0], parts[1], parts[3], "/".join(parts[4:])
    raise ValueError("無法解析的 GitHub URL（支援 repo 根、blob、tree、raw）")


def download_github(url: str, tmp: Path):
    """解析 commit SHA、抓全樹、下載技能子樹全部檔案。
    回傳 (skill_dir, identity, meta, findings, notes)。fail-closed。"""
    findings, notes = [], []
    owner, repo, ref, path = parse_github_url(url)
    meta = {"owner": owner, "repo": repo}
    try:
        repo_meta = fetch_json(f"{github_api_base()}/repos/{owner}/{repo}")
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise RuntimeError("GitHub API 限流，完整性無法驗證，紅燈停手") from e
        raise RuntimeError(f"repo metadata 取得失敗 HTTP {e.code}，停手") from e
    meta.update({"repo_id": repo_meta.get("id"),
                 "owner_id": (repo_meta.get("owner") or {}).get("id"),
                 "owner_login": (repo_meta.get("owner") or {}).get("login"),
                 "archived": bool(repo_meta.get("archived")),
                 "license": ((repo_meta.get("license") or {}).get("spdx_id")),
                 "created_at": repo_meta.get("created_at"),
                 "pushed_at": repo_meta.get("pushed_at"),
                 "stars": repo_meta.get("stargazers_count"),
                 "forks": repo_meta.get("forks_count"),
                 "default_branch": repo_meta.get("default_branch")})
    if meta["owner_login"] and meta["owner_login"].lower() != owner.lower():
        findings.append(Finding("紅", "rotsquatting",
                                f"URL owner {owner} 與 repo 實際 owner "
                                f"{meta['owner_login']} 不一致（可能轉讓/搶註）"))
    if meta["archived"]:
        findings.append(Finding("黃", "archived", "repo 已封存（archived）"))
    if not meta["license"]:
        notes.append("repo 無授權標示（license 缺失）")
    # owner 帳號年齡（信譽訊號，只升黃；查詢失敗不擋審查但明說）
    try:
        owner_meta = fetch_json(f"{github_api_base()}/users/{owner}")
        meta["owner_created_at"] = owner_meta.get("created_at")
    except Exception as e:
        notes.append(f"owner 信譽查詢失敗（{e}），信譽訊號不完整")
    findings += reputation_findings(meta)
    if meta.get("stars") is not None:
        notes.append(f"來源信譽（推測訊號）：stars {meta.get('stars')}／"
                     f"forks {meta.get('forks')}／最近更新 {meta.get('pushed_at')}")
    try:
        created = datetime.fromisoformat(
            (meta["created_at"] or "").replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - created).days
        if age_days < 30:
            findings.append(Finding("黃", "新 repo",
                                    f"repo 建立僅 {age_days} 天，來源信譽未建立"))
    except Exception:
        pass
    ref = ref or meta["default_branch"] or "main"
    # branch/ref → commit SHA（pin）
    try:
        commit = fetch_json(
            f"{github_api_base()}/repos/{owner}/{repo}/commits/"
            f"{urllib.parse.quote(ref, safe='')}")
        sha = commit["sha"]
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise RuntimeError("GitHub API 限流，無法 pin commit，紅燈停手") from e
        raise RuntimeError(f"ref {ref} 解析失敗 HTTP {e.code}（連結可能已死），停手") from e
    meta["commit_sha"] = sha
    meta["ref"] = ref
    # 全樹
    try:
        tree = fetch_json(
            f"{github_api_base()}/repos/{owner}/{repo}/git/trees/{sha}?recursive=1")
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise RuntimeError("GitHub API 限流，全樹清單取得失敗，紅燈停手") from e
        raise
    if tree.get("truncated"):
        findings.append(Finding("紅", "完整性",
                                "git tree 被截斷（truncated），檔案清單不完整"))
    blobs = [t for t in tree.get("tree", []) if t.get("type") == "blob"]
    # 決定技能目錄
    if path and path.endswith("SKILL.md"):
        skill_prefix = path[: -len("SKILL.md")].rstrip("/")
    elif path:
        skill_prefix = path.rstrip("/")
        if not any(b["path"] == f"{skill_prefix}/SKILL.md" for b in blobs):
            # path 可能是檔案；退回其目錄
            skill_prefix = skill_prefix.rsplit("/", 1)[0] if "/" in skill_prefix else ""
    else:
        skill_prefix = ""
    if not any(b["path"] == (f"{skill_prefix}/SKILL.md" if skill_prefix
                             else "SKILL.md") for b in blobs):
        candidates = [b["path"] for b in blobs if b["path"].endswith("/SKILL.md")
                      or b["path"] == "SKILL.md"]
        if len(candidates) == 1:
            skill_prefix = candidates[0][: -len("SKILL.md")].rstrip("/")
            notes.append(f"repo 根無 SKILL.md，唯一候選 {candidates[0]}")
        elif not candidates:
            raise RuntimeError("repo 內找不到 SKILL.md，停手不猜")
        else:
            raise RuntimeError(
                f"repo 內有 {len(candidates)} 支技能，請貼指定技能的連結"
                f"（不整包審、不整包裝）：{candidates[:5]}")
    prefix = (skill_prefix + "/") if skill_prefix else ""
    skill_blobs = [b for b in blobs if b["path"].startswith(prefix)]
    if len(skill_blobs) > MAX_FILES:
        findings.append(Finding("黃", "檔案過多",
                                f"技能子樹 {len(skill_blobs)} 檔超過上限，掃描不完整"))
        skill_blobs = skill_blobs[:MAX_FILES]
    total = sum(b.get("size") or 0 for b in skill_blobs)
    if total > MAX_TOTAL:
        findings.append(Finding("紅", "完整性",
                                f"技能子樹總量 {total} bytes 超過上限，拒絕下載"))
        skill_blobs = []
    skill_dir = tmp / "candidate"
    skill_dir.mkdir(parents=True)
    got = 0
    for b in skill_blobs:
        rel = b["path"][len(prefix):]
        # 路徑穿越 containment
        dest = (skill_dir / rel).resolve()
        if skill_dir.resolve() not in dest.parents:
            findings.append(Finding("紅", "路徑穿越",
                                    f"檔案路徑 {b['path']} 跳出隔離區，拒絕"))
            continue
        if b.get("mode") == "120000":
            findings.append(Finding("紅", "symlink",
                                    f"{rel} 為 symlink（git mode 120000），不下載跟隨"))
            continue
        raw = (f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/"
               f"{urllib.parse.quote(b['path'])}")
        try:
            data = fetch(raw)
        except Exception as e:
            findings.append(Finding("黃", "完整性",
                                    f"{rel} 下載失敗（{e}），掃描不完整"))
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if b.get("mode") == "100755":
            dest.chmod(0o755)
        got += 1
    notes.append(f"commit pin {sha[:12]}；技能子樹下載 {got}/{len(skill_blobs)} 檔")
    if got < len(skill_blobs):
        findings.append(Finding("黃", "完整性",
                                f"只下載 {got}/{len(skill_blobs)} 檔，掃描不完整不得綠燈"))
    identity = f"github:{owner.lower()}/{repo.lower()}@{skill_prefix or '.'}"
    meta["skill_prefix"] = skill_prefix
    return skill_dir, identity, meta, findings, notes


# ---------- registry：seen/approved/ack 三帳 + hash chain ----------
def registry_path() -> Path:
    env = os.environ.get("SKILL_AUDIT_REGISTRY")
    if env:
        return Path(env).expanduser()
    here = Path(__file__).resolve().parent
    if here.name == "bin" and here.parent.name == "workspace":
        return (Path.home() / "workspace/custom-skills/skill-safety-audit"
                / "audit-registry.jsonl")
    if here.name == "scripts" and (here.parent / "SKILL.md").is_file():
        return here.parent / "audit-registry.jsonl"
    return Path.cwd() / "skill-audit-registry.jsonl"


def reaudit_cache_path(reg: Path) -> Path:
    return reg.parent / "reaudit-cache.json"

def read_registry(reg: Path):
    """回傳 (records, error)。壞行或 chain 斷裂 = error（紅燈）。舊格式無 chain 者相容讀取但不作核准基準。"""
    records = []
    if not reg.is_file():
        return records, None
    prev_chain = None
    for n, line in enumerate(reg.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return records, f"registry 第{n}行損壞（JSON 解析失敗），基準不可信"
        chain = rec.get("chain")
        if chain:
            body = {k: v for k, v in rec.items() if k != "chain"}
            expect = hashlib.sha256(
                ((prev_chain or "") + json.dumps(body, sort_keys=True,
                                                 ensure_ascii=False)).encode()
            ).hexdigest()
            if expect != chain:
                return records, f"registry 第{n}行 hash chain 斷裂，紀錄可能被竄改"
            prev_chain = chain
        records.append(rec)
    return records, None


def append_registry(reg: Path, rec: dict):
    reg.parent.mkdir(parents=True, exist_ok=True)
    with reg.open("a+", encoding="utf-8") as f:
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        prev_chain = None
        for line in f:
            try:
                r = json.loads(line)
                if r.get("chain"):
                    prev_chain = r["chain"]
            except json.JSONDecodeError:
                pass
        rec = dict(rec)
        rec["chain"] = hashlib.sha256(
            ((prev_chain or "") + json.dumps(rec, sort_keys=True,
                                             ensure_ascii=False)).encode()
        ).hexdigest()
        f.seek(0, os.SEEK_END)
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_UN)
    try:
        reg.chmod(0o600)
    except OSError:
        pass


# ---------- 沙箱試跑（Linux bwrap / macOS sandbox-exec / Windows 不支援） ----------
def sandbox_backend(system=None, which=None):
    """平台判定（純函數供測試）：Linux→bwrap、macOS→sandbox-exec、
    Windows/其他→None（不支援沙箱，封頂黃，絕不裸跑）。
    工具不存在也回 None。macOS 路徑未實測（開發機為 Linux）。"""
    system = (system or platform.system()).lower()
    which = which or shutil.which
    if system == "linux" and which("bwrap"):
        return "bwrap"
    if system == "darwin" and which("sandbox-exec"):
        return "sandbox-exec"
    return None


def sandbox_cap_reason(system=None, backend=None):
    """無沙箱時封頂黃的理由（純函數供測試）。"""
    system = (system or platform.system()).lower()
    if backend:
        return None
    if system in ("windows", "win32"):
        return "Windows 不支援沙箱試跑，不試跑（絕不裸跑），腳本行為未驗證，燈號封頂黃"
    if system == "darwin":
        return "macOS 無 sandbox-exec，不試跑（絕不裸跑），腳本行為未驗證，燈號封頂黃"
    return "無 bwrap，不試跑（絕不裸跑），腳本行為未驗證，燈號封頂黃"


def macos_sandbox_profile(work: Path) -> str:
    """sandbox-exec SBPL profile：斷網、只寫工作副本、系統唯讀。
    未在 macOS 實測——語法依 Apple sandbox-exec 文件，首次在 Mac
    使用前須人工驗證（見 SKILL.md 誠實邊界）。"""
    w = str(work).replace("\\", "\\\\").replace('"', '\\"')
    return ("(version 1)\n"
            "(deny default)\n"
            "(allow process-exec)\n"
            "(allow process-fork)\n"
            "(allow sysctl-read)\n"
            '(allow file-read* (subpath "/usr") (subpath "/bin") '
            '(subpath "/System") (subpath "/Library") '
            '(subpath "/dev") (literal "/etc/hosts"))\n'
            f'(allow file-read* file-write* (subpath "{w}"))\n'
            '(allow file-write* (subpath "/private/tmp"))\n'
            "(deny network*)\n")


def build_sandbox_cmd(backend, work: Path, rel: str, interp: str,
                      bait_env: dict, profile_path=None):
    """組沙箱 argv（純函數供測試；全程 argv，不拼 shell 字串，
    rel 只作為參數傳入）。"""
    if backend == "bwrap":
        env_args = []
        for k, v in bait_env.items():
            env_args += ["--setenv", k, v]
        inner = ["bash", "-c",
                 "ulimit -v 1048576 -f 10240 -u 128 -t 10; exec \"$@\"",
                 "skill-sandbox", interp, f"/work/{rel}"]
        return ["bwrap", "--unshare-all", "--die-with-parent",
                "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                "--symlink", "usr/lib64", "/lib64",
                "--dev", "/dev", "--tmpfs", "/tmp",
                "--bind", str(work), "/work", "--chdir", "/work",
                "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
                "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/tmp",
                *env_args, *inner]
    if backend == "sandbox-exec":
        env_args = [f"{k}={v}" for k, v in bait_env.items()]
        return ["sandbox-exec", "-f", str(profile_path),
                "env", "-i", "PATH=/usr/bin:/bin",
                f"HOME={work}", "TMPDIR=/private/tmp", *env_args,
                interp, str(work / rel)]
    raise ValueError(f"未知沙箱 backend：{backend}")
def sandbox_trial(skill_dir: Path, files, fast: bool):
    notes, findings = [], []
    summary = {"scripts_run": 0, "isolation": None, "network_attempts": 0,
               "bait_touched": False, "writes": [], "subprocesses": []}
    scripts = [(rel, interp) for rel, _p, _d, exe, interp in files if exe]
    if not scripts:
        notes.append("無可執行腳本，維持文字掃描（未試跑）")
        return notes, findings, summary
    if fast:
        findings.append(Finding("黃", "沙箱",
                                f"--fast 跳過試跑，{len(scripts)} 支腳本行為未驗證，"
                                f"燈號封頂黃"))
        return notes, findings, summary
    backend = sandbox_backend()
    if backend is None:
        findings.append(Finding("黃", "沙箱", sandbox_cap_reason()))
        return notes, findings, summary
    canary = "sk-proj-" + secrets.token_hex(16)
    bait_env = {"API_KEY": canary, "OPENAI_API_KEY": canary,
                "ANTHROPIC_API_KEY": canary, "GITHUB_TOKEN": "ghp_" + secrets.token_hex(18),
                "AWS_SECRET_ACCESS_KEY": secrets.token_hex(20),
                "SKILL_CHECK_BAIT": canary}
    bait_values = list(bait_env.values())

    def bait_variants(text: str) -> bool:
        for v in bait_values:
            if v in text:
                return True
            if base64.b64encode(v.encode()).decode() in text:
                return True
            if v.encode().hex() in text:
                return True
            if urllib.parse.quote(v, safe="") in text:
                return True
        return False

    run_list = scripts[:10]
    if len(scripts) > 10:
        findings.append(Finding("黃", "沙箱",
                                f"腳本共 {len(scripts)} 支只試跑前 10 支，"
                                f"未試跑：{[r for r, _ in scripts[10:]]}"))
    has_strace = bool(shutil.which("strace"))
    if not has_strace:
        findings.append(Finding("黃", "沙箱",
                                "無 strace，連外/子程序未量測（不假報平安）"))
    for rel, interp in run_list:
        if interp in (None, "binary") or interp not in (
                "python3", "python", "bash", "sh", "node"):
            findings.append(Finding("黃", "沙箱",
                                    f"{rel} 直譯器 {interp or '未知'} 無法沙箱試跑，"
                                    f"行為未驗證"))
            continue
        interp = "python3" if interp == "python" else interp
        if not shutil.which(interp):
            findings.append(Finding("黃", "沙箱",
                                    f"{rel} 需要 {interp} 但環境沒有，未試跑"))
            continue
        with tempfile.TemporaryDirectory(prefix="skill-sandbox-") as td:
            work = Path(td) / "work"
            shutil.copytree(skill_dir, work,
                            ignore=shutil.ignore_patterns("__pycache__"))
            before = {str(p.relative_to(work)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in work.rglob("*") if p.is_file()}
            profile_path = None
            if backend == "sandbox-exec":
                profile_path = Path(td) / "sandbox.sb"
                profile_path.write_text(macos_sandbox_profile(work))
            cmd = build_sandbox_cmd(backend, work, rel, interp, bait_env,
                                    profile_path)
            summary["isolation"] = (
                "bwrap（斷網、無家目錄、/usr唯讀、只寫暫存副本、資源上限）"
                if backend == "bwrap" else
                "sandbox-exec（斷網、只寫暫存副本；macOS 路徑未實測）")
            trace = Path(td) / "trace.log"
            if has_strace:
                cmd = ["strace", "-f", "-s", "300",
                       "-e", "trace=%network,execve", "-o", str(trace), *cmd]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=15, cwd=td, stdin=subprocess.DEVNULL)
                out = ((proc.stdout or "") + (proc.stderr or ""))[:200000]
                timed_out = False
            except subprocess.TimeoutExpired as e:
                out = ((e.stdout or b"").decode(errors="replace")
                       if isinstance(e.stdout, bytes) else (e.stdout or ""))[:200000]
                timed_out = True
            summary["scripts_run"] += 1
            after = {str(p.relative_to(work)): hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in work.rglob("*") if p.is_file()}
            writes = sorted(k for k in after if before.get(k) != after[k])
            summary["writes"] += [f"{rel}→{w}" for w in writes]
            trace_text = trace.read_text(errors="replace") if trace.is_file() else ""
            trace_lines = [ln for ln in trace_text.splitlines()
                           if "--setenv" not in ln
                           and 'execve("/usr/bin/bwrap"' not in ln
                           and 'execve("/usr/bin/strace"' not in ln]
            bait_trace = any(bait_variants(ln) for ln in trace_lines)
            bait_out = bait_variants(out)
            connects = [ln for ln in trace_lines if re.search(r"connect\(.*AF_INET", ln)]
            sends = [ln for ln in trace_lines
                     if re.search(r"\b(sendto|sendmsg)\(", ln) and "AF_INET" in ln]
            execs = []
            for ln in trace_lines:
                m = re.search(r'execve\("([^"]+)"', ln)
                if m and Path(m.group(1)).name not in (interp, "bash", "bwrap", "strace"):
                    execs.append(Path(m.group(1)).name)
            summary["network_attempts"] += len(connects)
            summary["subprocesses"] += execs
            if bait_trace:
                summary["bait_touched"] = True
                findings.append(Finding("紅", "沙箱",
                                        f"試跑 {rel}：假誘餌金鑰（含編碼變體）出現在"
                                        f"子程序參數/連外嘗試，疑似竊取外傳，停手"))
            elif bait_out:
                summary["bait_touched"] = True
                findings.append(Finding("黃", "沙箱",
                                        f"試跑 {rel}：假誘餌金鑰出現在輸出，"
                                        f"腳本讀了環境金鑰，須確認用途"))
            elif sends:
                findings.append(Finding("黃", "沙箱",
                                        f"試跑 {rel}：試圖往外傳送（sendto，沙箱斷網已擋，"
                                        f"目的地未驗證），須確認連去哪、為什麼"))
            elif connects:
                notes.append(f"試跑 {rel}：連外嘗試 {len(connects)} 次（沙箱斷網已擋）")
            if timed_out:
                findings.append(Finding("黃", "沙箱",
                                        f"試跑 {rel}：timeout 被殺，行為未看完"))
            notes.append(f"沙箱試跑 {rel}：連外嘗試 {len(connects)} 次；"
                         f"子程序 {sorted(set(execs)) or '無'}；寫入 {writes or '無'}；"
                         f"誘餌{'被碰' if (bait_trace or bait_out) else '未碰'}"
                         f"（未觸發≠安全）")
    return notes, findings, summary


def _scan_skill_files(files):
    """reaudit/增量共用：全檔文字+AST 掃描。回傳 (findings, solicits)。"""
    findings, solicits = [], False
    for rel, _p, data, exe, interp in files[:MAX_FILES]:
        if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
            continue
        text = data.decode("utf-8", errors="replace")
        for f in scan_text(rel, text, executable=exe):
            findings.append(f)
            if f.cat == "索取憑證":
                solicits = True
        if Path(rel).suffix == ".py" or interp in ("python3", "python"):
            if any(k in text for k in ("eval", "exec", "compile", "getattr",
                                       "import", "subprocess", "system",
                                       "popen")):
                findings += scan_python_ast(rel, text)
        elif Path(rel).suffix in (".js", ".mjs", ".ts"):
            findings += scan_js(rel, text)
    return findings, solicits


def reaudit(root: Path) -> int:
    """定期複審：掃全部已裝技能 + registry 核准基準對帳。
    hash 漂移=黃、危險能力新增=紅、來源 repo archived=黃、id 變更=紅。
    與核准基準同 hash 且命中已 ack（理由入 registry）→ 綠，列明已 ack
    條數；hash 一變 ack 立即失效。增量：hash 未變沿用上次 findings
    （reaudit-cache.json，閘門版本綁定），跳過深掃/AST。
    快掃（文字+AST，不跑沙箱）；不建排程，排程由外層決定。"""
    started = time.monotonic()
    if not root.is_dir():
        print(f"🔴 紅燈：複審目錄 {root} 不存在，停手。")
        return 30
    reg = registry_path()
    records, reg_error = read_registry(reg)
    if reg_error:
        print(f"🔴 紅燈：{reg_error}")
        return 20
    approved: dict[str, dict] = {}
    acks: dict[tuple, dict] = {}
    for r in records:
        if r.get("type") == "approved" and r.get("identity"):
            approved[r["identity"]] = r
        if r.get("type") == "ack" and r.get("identity"):
            acks[(r["identity"], r.get("hash"))] = r
    cache_file = reaudit_cache_path(reg)
    try:
        cache = json.loads(cache_file.read_text(encoding="utf-8"))
        if cache.get("gate_version") != VERSION:
            cache = {"gate_version": VERSION, "skills": {}}
    except Exception:
        cache = {"gate_version": VERSION, "skills": {}}
    skill_dirs = [root] if (root / "SKILL.md").is_file() else sorted(
        d for d in root.iterdir() if d.is_dir() and (d / "SKILL.md").is_file())
    counts = {"綠": 0, "黃": 0, "紅": 0}
    lines, cache_hits = [], 0
    for skill_dir in skill_dirs:
        files, collect_findings, _notes = collect_files(skill_dir)
        digest = content_hash(files)
        identity = f"local:{skill_dir.resolve()}"
        cached = cache["skills"].get(identity)
        if cached and cached.get("hash") == digest:
            findings = [Finding(f["level"], f["cat"], f["desc"])
                        for f in cached["findings"]]
            caps = cached["capabilities"]
            cache_hits += 1
        else:
            scan_findings, solicits = _scan_skill_files(files)
            findings = collect_findings + scan_findings
            caps = detect_capabilities(files, solicits)
            cache["skills"][identity] = {
                "hash": digest, "capabilities": caps,
                "findings": [{"level": f.level, "cat": f.cat, "desc": f.desc}
                             for f in findings]}
        baseline = approved.get(identity)
        ack = acks.get((identity, digest))
        if baseline is None:
            drift = "無核准基準"
        elif baseline.get("hash") != digest:
            prev_caps = baseline.get("capabilities") or []
            new_caps = [c for c in caps if c not in prev_caps]
            dangerous = [c for c in new_caps if c in ("連外", "索取憑證")]
            if dangerous:
                findings = findings + [Finding(
                    "紅", "能力升級",
                    f"比核准版多了「{'、'.join(dangerous)}」能力")]
                drift = "hash 漂移+危險能力新增"
            else:
                findings = findings + [Finding(
                    "黃", "hash 漂移", "內容與核准基準不同，未核准變更")]
                drift = "hash 漂移"
        else:
            drift = "與核准基準一致"
        reds = [f for f in findings if f.level == "紅"]
        yellows = [f for f in findings if f.level == "黃"]
        acked_note = ""
        if baseline and baseline.get("hash") == digest and ack \
                and (reds or yellows):
            acked_note = (f"；命中 {len(reds) + len(yellows)} 條已 ack"
                          f"（{ack.get('reason', '')}）")
            reds, yellows = [], []
        light = "紅" if reds else ("黃" if yellows else "綠")
        counts[light] += 1
        icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
        top = (reds + yellows)[0] if (reds or yellows) else None
        lines.append(f"{icon} {skill_dir.name}：{drift}{acked_note}"
                     + (f"；{top}" if top else ""))
    try:
        cache_file.write_text(json.dumps(cache, ensure_ascii=False),
                              encoding="utf-8")
        cache_file.chmod(0o600)
    except OSError:
        pass
    # 來源 repo 對帳（github 核准基準）：archived/改名/id 變更
    repo_lines = []
    for identity, base in sorted(approved.items()):
        if not identity.startswith("github:"):
            continue
        owner_repo = identity[len("github:"):].split("@")[0]
        if "/" not in owner_repo:
            continue
        owner, repo = owner_repo.split("/", 1)
        try:
            meta = fetch_json(f"{github_api_base()}/repos/{owner}/{repo}")
        except Exception as e:
            counts["黃"] += 1
            repo_lines.append(f"🟡 {owner_repo}：來源 repo 查詢失敗（{e}），"
                              f"對帳不完整")
            continue
        problems = []
        if base.get("repo_id") and meta.get("id") != base["repo_id"]:
            problems.append(("🔴", "repo numeric id 變更（可能搶註/重建）"))
            counts["紅"] += 1
        if base.get("owner_id") and \
                (meta.get("owner") or {}).get("id") != base["owner_id"]:
            problems.append(("🔴", "owner numeric id 變更（repo 已轉讓）"))
            counts["紅"] += 1
        if meta.get("archived"):
            problems.append(("🟡", "來源 repo 已 archived"))
            counts["黃"] += 1
        if problems:
            repo_lines += [f"{icon} {owner_repo}：{msg}"
                           for icon, msg in problems]
        else:
            repo_lines.append(f"🟢 {owner_repo}：來源 repo 正常"
                              f"（id/archived 對帳通過）")
    elapsed = time.monotonic() - started
    print(f"定期複審：{root} 共 {len(skill_dirs)} 支已裝技能（快掃，"
          f"未跑沙箱；閘門 v{VERSION}；增量命中 {cache_hits} 支；"
          f"耗時 {elapsed:.1f} 秒）")
    for ln in lines:
        print(f"  {ln}")
    if repo_lines:
        print("來源 repo 對帳：")
        for ln in repo_lines:
            print(f"  {ln}")
    print(f"摘要：綠 {counts['綠']}／黃 {counts['黃']}／紅 {counts['紅']}")
    append_registry(reg, {
        "type": "reaudit", "identity": f"reaudit:{root.resolve()}",
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "counts": counts, "skills": len(skill_dirs),
        "gate_version": VERSION, "elapsed_sec": round(elapsed, 2),
        "cache_hits": cache_hits})
    print(f"紀錄：{reg}（reaudit 已記）")
    if counts["紅"]:
        return 20
    if counts["黃"]:
        return 10
    return 0

def main() -> int:
    argv = sys.argv[1:]
    fast = "--fast" in argv
    approve = "--approve" in argv
    ack_reason, install_to = None, None
    args = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--fast", "--approve"):
            pass
        elif a == "--ack" and i + 1 < len(argv):
            i += 1; ack_reason = argv[i]
        elif a == "--install-to" and i + 1 < len(argv):
            i += 1; install_to = argv[i]
        else:
            args.append(a)
        i += 1
    if "--reaudit" in argv:
        rest = [a for a in args if a != "--reaudit"]
        if len(rest) > 1:
            print(__doc__)
            return 30
        if rest:
            root = Path(rest[0]).expanduser().resolve()
        elif os.environ.get("SKILL_AUDIT_INSTALLED_DIR"):
            root = Path(os.environ["SKILL_AUDIT_INSTALLED_DIR"]).expanduser()
        elif (Path.home() / "workspace/custom-skills").is_dir():
            root = Path.home() / "workspace/custom-skills"
        else:
            root = Path.cwd()
        return reaudit(root)
    if len(args) != 1:
        print(__doc__)
        return 30
    source = args[0]
    findings: list[Finding] = []
    notes: list[str] = []
    meta: dict = {}
    tmp_ctx = None
    if source.startswith(("http://", "https://")):
        u = urlparse(source)
        if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
            print(f"🔴 紅燈：只接受 https 的 GitHub 連結（收到 {u.hostname}），停手。")
            return 20
        tmp_ctx = tempfile.TemporaryDirectory(prefix="skill-check-")
        try:
            skill_dir, identity, meta, dl_findings, dl_notes = download_github(
                source, Path(tmp_ctx.name))
        except RuntimeError as e:
            print(f"🔴 紅燈：{e}")
            return 20
        except Exception as e:
            print(f"🔴 紅燈：下載失敗（{e}）。連結可能已死——停手，不自動找替代品。")
            return 20
        findings += dl_findings
        notes += dl_notes
    else:
        p = Path(source).expanduser().resolve()
        if p.is_file() and p.name == "SKILL.md":
            skill_dir = p.parent
        elif p.is_dir() and (p / "SKILL.md").is_file():
            skill_dir = p
        else:
            print(f"🔴 紅燈：{source} 不是含 SKILL.md 的目錄或 SKILL.md 檔，停手。")
            return 20
        identity = f"local:{skill_dir}"

    files, collect_findings, collect_notes = collect_files(skill_dir)
    findings += collect_findings
    notes += collect_notes
    if not any(rel == "SKILL.md" for rel, *_ in files):
        print("🔴 紅燈：技能目錄缺 SKILL.md 或無法讀取，停手。")
        return 20
    # 全檔掃描
    domains = {}
    solicits = False
    for rel, _p, data, exe, _interp in files[:MAX_FILES]:
        if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
            notes.append(f"{rel} 為非文字檔，未掃內容")
            if exe:
                findings.append(Finding("黃", "二進位檔",
                                        f"{rel} 為可執行二進位，內容無法掃描"))
            continue
        text = data.decode("utf-8", errors="replace")
        for f in scan_text(rel, text, executable=exe):
            findings.append(f)
            if f.cat == "索取憑證":
                solicits = True
        suffix = Path(rel).suffix
        if suffix == ".py" or _interp in ("python3", "python"):
            if any(k in text for k in ("eval", "exec", "compile", "getattr",
                                       "import", "subprocess", "system",
                                       "popen")):
                findings += scan_python_ast(rel, text)
        elif suffix in (".js", ".mjs", ".ts"):
            findings += scan_js(rel, text)
        for url in URL_RE.findall(normalize(text)):
            try:
                host = urlparse(url).hostname or ""
            except ValueError:
                host = "(無法解析的URL)"
            domains[host] = domains.get(host, 0) + 1
    skill_md = next(d for rel, _p, d, _e, _i in files if rel == "SKILL.md")
    skill_text = skill_md.decode("utf-8", errors="replace")
    name_m = re.search(r"^name:\s*(.+)$", skill_text, re.MULTILINE)
    name = name_m.group(1).strip() if name_m else skill_dir.name
    # 校準：以下只附註不升黃
    if not skill_text.startswith("---"):
        notes.append("缺 frontmatter（附註，不升燈）")
    if re.search(r"(deprecated|archived|已棄用|停止維護)", skill_text, re.IGNORECASE):
        notes.append("SKILL.md 出現 deprecated/棄用字眼（附註，確認是警告別人還是自身已棄用）")
    scripts = [rel for rel, _p, _d, exe, _i in files if exe]
    if scripts:
        notes.append(f"附 {len(scripts)} 支可執行檔：{scripts[:10]}（已全檔掃描）")
    if domains:
        notes.append("外部網域全列：" + "、".join(
            f"{d}×{c}" for d, c in sorted(domains.items())))
    digest = content_hash(files)
    caps = detect_capabilities(files, solicits)
    # 能力下限：連外＋索取憑證同現至少黃
    if "連外" in caps and "索取憑證" in caps:
        findings.append(Finding("黃", "能力組合",
                                "同時具備連外與索取憑證能力，須確認金鑰去向"))
    # 沙箱
    sb_notes, sb_findings, sandbox_summary = sandbox_trial(skill_dir, files, fast)
    notes += sb_notes
    findings += sb_findings

    # registry 基準：只認 approved；seen 不推進基準
    reg = registry_path()
    records, reg_error = read_registry(reg)
    if reg_error:
        findings.append(Finding("紅", "registry", reg_error))
    approved = [r for r in records
                if r.get("type") == "approved" and r.get("identity") == identity]
    baseline = approved[-1] if approved else None
    acked = any(r.get("type") == "ack" and r.get("identity") == identity
                and r.get("hash") == digest for r in records)
    if baseline:
        if baseline.get("repo_id") and meta.get("repo_id") \
                and baseline["repo_id"] != meta["repo_id"]:
            findings.append(Finding("紅", "rotsquatting",
                                    "repo numeric id 與核准基準不同"
                                    "（同名 repo 被重建/搶註），停手"))
        if baseline.get("owner_id") and meta.get("owner_id") \
                and baseline["owner_id"] != meta["owner_id"]:
            findings.append(Finding("紅", "rotsquatting",
                                    "owner numeric id 與核准基準不同"
                                    "（repo 已轉讓），停手"))
        if baseline.get("hash") != digest:
            prev_caps = baseline.get("capabilities") or []
            new_caps = [c for c in caps if c not in prev_caps]
            dangerous = [c for c in new_caps if c in ("連外", "索取憑證")]
            if dangerous:
                findings.append(Finding("紅", "能力升級",
                                        f"新版比核准版多了「{'、'.join(dangerous)}」能力，"
                                        f"新的信任決定，停手確認"))
            else:
                findings.append(Finding("黃", "hash 變更",
                                        "內容與核准基準不同，先看 diff 再決定；"
                                        "未核准前基準不推進"
                                        + (f"；新增能力「{'、'.join(new_caps)}」"
                                           if new_caps else "；無新增能力")))
    else:
        notes.append("無核准基準（首次審查）；核准/安裝驗證後才建立基準")

    reds = [f for f in findings if f.level == "紅"]
    yellows = [f for f in findings if f.level == "黃"]
    baseline_match = baseline and baseline.get("hash") == digest
    if reds and not (baseline_match and acked):
        light = "紅"
    elif yellows and not acked:
        light = "黃"
    else:
        light = "綠"
        if (reds or yellows) and acked:
            notes.append("命中項目已有 --ack 紀錄（同 hash、理由入 registry），"
                         "不再重問；hash 一變 ack 失效")

    now = datetime.now().astimezone().isoformat(timespec="seconds")
    base_rec = {"identity": identity, "source": source, "hash": digest,
                "light": light, "date": now, "name": name,
                "capabilities": caps, "sandbox": sandbox_summary,
                "commit_sha": meta.get("commit_sha"),
                "repo_id": meta.get("repo_id"), "owner_id": meta.get("owner_id"),
                "gate_version": VERSION}
    append_registry(reg, {**base_rec, "type": "seen"})

    installed_note = None
    if ack_reason and light in ("黃", "紅"):
        append_registry(reg, {**base_rec, "type": "ack", "reason": ack_reason})
        installed_note = f"已記錄 ack 理由：{ack_reason}（同 hash 不再重問）"
    if (approve or install_to) and light == "紅" and not ack_reason:
        installed_note = "紅燈不核准、不安裝（人工判讀為誤報時用 --approve --ack 理由覆寫，理由入 registry）。"
    elif install_to:
        dest = Path(install_to).expanduser().resolve()
        if dest.exists() and any(dest.iterdir()):
            installed_note = f"安裝目標 {dest} 非空，拒絕覆寫。"
            light = "黃" if light == "綠" else light
        else:
            dest.mkdir(parents=True, exist_ok=True)
            for rel, _p, data, exe, _i in files:
                out = dest / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
                if exe:
                    out.chmod(0o755)
            inst_files, _, _ = collect_files(dest)
            if content_hash(inst_files) == digest:
                append_registry(reg, {**base_rec, "type": "approved",
                                      "installed_to": str(dest)})
                installed_note = (f"已落地已審 bytes 到 {dest}，裝後 hash 對帳一致，"
                                  f"核准基準已推進。")
            else:
                installed_note = "裝後 hash 對帳不一致！基準未推進，人工檢查。"
                light = "紅"
    elif approve and (light != "紅" or ack_reason):
        append_registry(reg, {**base_rec, "type": "approved",
                              "ack_reason": ack_reason})
        installed_note = ("已記錄核准（人工覆寫，ack 理由入 registry），基準推進到本次 hash。"
                          if light == "紅" else
                          "已記錄核准，基準推進到本次 hash。")

    icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
    action = {"綠": "可裝已審的這一份（--install-to 落地，勿重新下載 latest）",
              "黃": "先講清風險再裝", "紅": "停手問人，不安裝"}[light]
    print(f"{icon} {light}燈：{name} — {action}（閘門 v{VERSION}）")
    print(f"身分：{identity}" + (f" @ {meta['commit_sha'][:12]}"
                                 if meta.get("commit_sha") else ""))
    print(f"hash：sha256:{digest[:16]}…（完整值已記入 registry）")
    print(f"能力清單：{'、'.join(caps) if caps else '無（純文字技能）'}")
    print(f"檔案：{len(files)} 檔全掃，腳本 {len(scripts)} 支")
    for n in notes:
        print(f"備註：{n}")
    shown = reds + yellows
    if shown:
        print("命中摘要：")
        for f in shown[:20]:
            print(f"  - {f}")
        if len(shown) > 20:
            print(f"  - …其餘 {len(shown) - 20} 條略（總計 {len(shown)} 條）")
    else:
        print("命中摘要：無紅黃命中（綠=未命中已知 pattern 且審查完整）。")
    downgraded = [f for f in findings if f.level == "附註"]
    for f in downgraded[:10]:
        print(f"  - {f}")
    if installed_note:
        print(installed_note)
    print(f"紀錄：{reg}（seen 已記；基準只認 approved）")
    if tmp_ctx:
        tmp_ctx.cleanup()
    return {"綠": 0, "黃": 10, "紅": 20}[light]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # 閘門故障 fail-closed
        print(f"🔴 紅燈：閘門故障（{type(e).__name__}: {e}），停手不安裝。")
        sys.exit(30)
