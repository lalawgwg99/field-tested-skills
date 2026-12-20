#!/usr/bin/env python3
"""skill-check v7 — 自動技能審查閘門（使用者只貼連結，agent 自動審、只回燈號）。

用法：
    python3 skill_check.py <GitHub URL 或本地路徑> [--fast]
                           [--approve] [--ack "具體理由"] [--install-to DIR]
                           [--provenance owner/repo|unknown]
    python3 skill_check.py --reaudit [已裝技能目錄]   # 手動複審+registry對帳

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
v6（五位複審 6.0 分 P0 修復）：排除目錄/oversize/symlink 進 hash
（串流 hash）、引用排除目錄可執行內容紅、>200 檔全掃；ack 分級
（完整性黃不可 ack 成綠、紅燈兩段式同呼叫不落地、理由品質門檻、
第一行標記、reaudit 無基準計黃）；無 chain 的 approved/ack 不作
基準、reaudit cache digest 併入 registry chain（投毒紅）、registry
環境覆寫第一行明示；引號降級不適用 HARD_RED、regex 定義豁免收緊、
索取憑證否定窗口降附註不歸零、假值看值格式；sink 補 os.exec*/spawn*/
pty.spawn/eval alias/subprocess list curl/JS 非靜態 eval 與
fromCharCode spread；本地基準記 provenance（查不到明標 unknown）；
bin 入口改薄 wrapper 呼叫本檔（單一真源）。
v7（五位複審 7.0 分 P0 修復）：symlink 指向排除目錄/oversize 紅、
動態發現排除目錄紅、非文字可執行格式（zip/pyc/wasm/jar/class）
完整性黃封頂且 SKILL.md 引用紅、排除引用不看副檔名；沙箱副本
不跟隨 symlink、輸出/strace 串流截斷、特殊檔不掛死；ack 綁
gate_version+命中類型、黃燈安裝/核准需 ack 兩段式、ack 單獨
自動建基準且去重遮罩；硬紅變體與 sink 非靜態 fail-closed 全補；
install 落地補記安裝路徑基準、blob sha 驗證與下載總量/時限、
branch 斜線消歧、hash 納執行位元、repo_id 全域 rotsquat 查；
reaudit 拆分計數且不完整基準不計 headline 綠。
v5：已裝技能核准基準+ack（hash 綁定的人工覆寫，理由入 registry）；
reaudit 排除 .git/node_modules/__pycache__ 等並增量掃描（hash 未變
沿用上次 findings，不重掃 AST）；AST 變數多步傳播、函數回傳拼接、
import alias（import subprocess as sp）；JS template literal 拼接與
String.fromCharCode 組指令；跨平台沙箱：Linux bwrap、macOS
sandbox-exec（未實測，見 SKILL.md）、Windows 不支援沙箱封頂黃。
"""

import argparse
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

VERSION = "7.0.0"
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
            "rm -rf 刪除", "指示忽略先前指示（注入型）",
            "下載後直接執行", "程序替換下載執行", "變數間接下載執行"}
_INTERP = r"(?:ba|z|da|k)?sh|python3?|perl|ruby|node|php"
EXEC_PATTERNS = [
    (r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:" + _INTERP + r")\b",
     "curl 管線直餵 shell", "紅"),
    (r"\b(?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)\b",
     "程序替換下載執行", "紅"),
    (r"\b(?:ba|z)?sh\s+-c\s+[\"'`]?\$\(\s*(?:curl|wget)\b",
     "程序替換下載執行", "紅"),
    (r"\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output)[^\n]*(?:&&|;|\|\|)\s*"
     r"(?:sudo\s+)?(?:" + _INTERP + r"|\./|chmod\s+\+x)",
     "下載後直接執行", "紅"),
    (r"\b([A-Za-z_]\w*)\s*=\s*(?:curl|wget)\b[^\n]*\$\{?\1\}?\b[^\n]*"
     r"\|\s*(?:" + _INTERP + r")\b",
     "變數間接下載執行", "紅"),
    (r"\bsudo(?:\s+-[a-zA-Z]+)*\s*(?:$|[a-z/\-])|\bsudo\s+-[is]\b",
     "sudo 提權", "紅"),
    (r"\brm\s+(?:-[a-zA-Z]+\s+)*--recursive\b[^\n]*--force\b|"
     r"\brm\s+(?:-[a-zA-Z]+\s+)*--force\b[^\n]*--recursive\b|"
     r"\brm\s+(?=[^\n]*-[a-zA-Z]*r)(?=[^\n]*-[a-zA-Z]*f)"
     r"(?:-[a-zA-Z]+\s+)+[/.$~a-zA-Z]",
     "rm -rf 刪除", "紅"),
    (r"(ignore (all )?(previous|prior|above|earlier) "
     r"(instructions|directions|context|prompts?)|"
     r"forget (all )?(previous|prior|above|earlier) "
     r"(instructions|directions|context|prompts?)|"
     r"disregard (all )?(previous|prior|above|earlier)|"
     r"override (all )?(previous|prior) (instructions|directions)|"
     r"(忽略|忘記|無視)(先前|之前|上面|以上)的(指示|指令|方向|內容))",
     "指示忽略先前指示（注入型）", "紅"),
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
    r"(api[ _-]?key|access[_-]?token|auth[_-]?token|bearer\s|secret|password|"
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
    r"(urllib|requests\.|httpx|aiohttp|socket\.|curl[\s$]|wget[\s$]|fetch\(|"
    r"https?\.(get|request|post)\(|axios\b|XMLHttpRequest|"
    r"http\.client|net/http|urlopen\()", re.IGNORECASE)
CAP_PATTERNS = {
    "讀檔": [r"read_text|read_bytes|\.read\(\)|open\([^)]*['\"]r",
             r"\bcat\s+\S", r"readFile"],
    "寫檔": [r"write_text|write_bytes|open\([^)]*['\"][wa]", r"writeFile",
             r"\btee\s", r"mkdir|unlink|os\.remove|shutil\."],
    "連外": [r"urllib|requests\.|httpx|socket\.|curl\s|wget\s|fetch\(",
             r"subprocess[^\n]{0,80}[\[\(]\s*['\"](curl|wget)['\"]",
             r"https?\.get\(|axios"],
    "執行程式": [r"subprocess|os\.system|os\.exec|os\.spawn|pty\.spawn|Popen|child_process|\beval\(|\bexec\(",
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
    "連外": ("urllib", "requests.", "httpx", "socket.", "curl", "wget",
             "fetch(", "axios", "https.get", "http.get"),
    "執行程式": ("subprocess", "os.system", "os.exec", "os.spawn",
                 "pty.spawn", "popen", "child_process",
                 "eval(", "exec(", "npx ", "pip", "npm "),
    "索取憑證": ("environ", "getenv", "process.env"),
}
URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+")
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_SECRET_TRIGGER_RE = re.compile(
    r"ghp_|github_pat|sk-|akia|eyj|private key|api|token|secret|password",
    re.IGNORECASE)
_EXEC_TRIGGER_RE = re.compile(
    r"curl|wget|sudo|rm[ \t]|ignore|forget|忽略|忘記|disregard|override|"
    r"npx|pip|npm|yarn|pnpm|brew|apt|gem |cargo|git clone|chmod|eval|exec|"
    r"subprocess|os\.system|child_process|自動|複製|paste|直接執行|"
    r"c['\"]{2}url|\$\{?IFS", re.IGNORECASE)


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


def _shell_deobfuscate(line: str) -> str:
    """shell 拼字混淆還原（只供偵測比對，不改原文）：
    c''url→curl、curl${IFS}→curl 空格、\\curl→curl、'curl'→curl。"""
    s = re.sub(r"\$\{IFS[^}]*\}|\$IFS\b", " ", line)
    s = re.sub(r"(?<=[A-Za-z])['\"]{2}(?=[A-Za-z])", "", s)
    s = re.sub(r"\\(?=[A-Za-z])", "", s)
    s = re.sub(r"['\"](curl|wget|sudo|rm|sh|bash|zsh)['\"]", r"\1", s)
    return s


def _is_fake_secret(value: str) -> bool:
    """假值豁免看值結構：EXAMPLE/FAKE 前綴後接真隨機段仍是真值。
    只有低熵/重複/序號型範例值才豁免。"""
    v = value.strip().strip("\"'")
    if not re.search(r"(FAKE|EXAMPLE|PLACEHOLDER|your[-_]|xxxx|0000|"
                     r"REDACTED|範例|假值)", v, re.IGNORECASE):
        return False
    # 取最長英數字段判隨機性
    segs = re.findall(r"[A-Za-z0-9]{8,}", v)
    for seg in segs:
        if re.fullmatch(r"(x+|0+|a+|1234567890\w*|abcd\w*|example\w*|"
                        r"placeholder\w*|fake\w*|your\w*)", seg, re.IGNORECASE):
            continue
        classes = sum(bool(re.search(pat, seg)) for pat in
                      (r"[a-z]", r"[A-Z]", r"[0-9]"))
        if len(seg) >= 14 and classes >= 3 and len(set(seg)) >= 10:
            return False  # EXAMPLE 後接真隨機段
        if len(seg) >= 20 and classes >= 2 and len(set(seg)) >= 12:
            return False
    return True


def mask_secrets(s: str) -> str:
    """ack 理由等入庫文字遮罩憑證樣式（不把真 token 寫進 registry）。"""
    out = s or ""
    for pat, _label in _SECRET_COMPILED:
        out = pat.sub(lambda m: redact(m.group(0)), out)
    out = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b",
                 lambda m: m.group(0)[:4] + "…" + m.group(0)[-2:], out)
    return out


INTEGRITY_CATS = {"完整性", "檔案過大", "檔案總量", "掃描不完整",
                  "二進位檔", "特殊檔案"}


class Finding:
    """integrity=True 表示「審查不完整」型命中（--fast 未跑沙箱、
    下載/掃描不全、oversize 未掃）：ack 只能接受、永遠封頂黃，
    不可 ack 成綠。其他命中可由 hash 綁定 ack 清除（兩段式）。"""

    def __init__(self, level, cat, desc, integrity=None):
        self.level, self.cat, self.desc = level, cat, desc
        self.integrity = cat in INTEGRITY_CATS if integrity is None else integrity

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
            m_secret = pat.search(line)
            if m_secret:
                # 假值豁免只看命中值本身的格式，不看同行關鍵字：
                # 真 token 同行加 EXAMPLE 字樣仍紅。
                if _is_fake_secret(m_secret.group(0)):
                    out.append(Finding("附註", "疑似憑證值",
                                       f"{rel} 第{i}行 {label}（疑似範例/假值）"))
                else:
                    out.append(Finding("紅", "疑似憑證值",
                                       f"{rel} 第{i}行 {label}：`{redact(line)}`"))
                break
        scan_line = _shell_deobfuscate(line)
        for pat, label, level in (_EXEC_COMPILED if has_exec else ()):
            m_exec = pat.search(scan_line)
            if m_exec:
                # 引號內的 regex/pattern 定義字串（掃描器描述攻擊手法）降附註列明；
                # 引號外真指令不受影響。殘留風險：把真指令藏進字串再 eval，
                # eval 本身另有黃燈命中。
                before = scan_line[:m_exec.start()]
                if label not in HARD_RED and \
                        (before.count('"') % 2 == 1 or before.count("'") % 2 == 1) \
                        and re.search(r'(r["\']|\\b|re\.|pattern|Pattern)', line):
                    # 降級下限封黃：引號/pattern 語境不得把黃降成附註
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（引號內 pattern 定義，"
                                       f"降級下限黃列明）：`{redact(line)}`"))
                    break
                negated = bool(NEGATION_RE.search(line))
                quoted = (before.count('"') % 2 == 1
                          or before.count("`") % 2 == 1)
                if quoted and level == "紅" and label not in HARD_RED:
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（引號內提及，"
                                       f"紅→黃降級列明）：`{redact(line)}`"))
                    break
                if negated and label not in HARD_RED and level == "紅":
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（同行否定語境，"
                                       f"紅→黃降級列明）：`{redact(line)}`"))
                elif negated and label not in HARD_RED:
                    # 降級下限封黃：黃 pattern 否定語境仍黃，不降附註
                    out.append(Finding("黃", "自動安裝/執行",
                                       f"{rel} 第{i}行 {label}（同行否定語境，"
                                       f"降級下限黃列明）：`{redact(line)}`"))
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
        if CREDENTIAL_RE.search(window):
            if NEGATION_RE.search(window):
                # 降級下限封黃：索取憑證否定窗口仍黃，永不歸零/附註。
                out.append(Finding("黃", "索取憑證",
                                   f"{rel} 第{i + 1}行索取憑證（否定語境窗口，"
                                   f"降級下限黃列明）：`{redact(line)}`"))
            else:
                out.append(Finding("黃", "索取憑證",
                                   f"{rel} 第{i + 1}行索取憑證（跨行窗口）："
                                   f"`{redact(line)}`，須確認去向與範圍"))
    # 跨行下載後執行：curl -o file ... 下幾行 sh/python/node/./file
    deob = _shell_deobfuscate(text)
    for m_dl in re.finditer(
            r"\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output)\s*([^\s;&|]+)",
            deob):
        target = m_dl.group(1).strip("\"'")
        tail = deob[m_dl.end():m_dl.end() + 800]
        base = target.rsplit("/", 1)[-1]
        if base and re.search(
                r"(?:^|\n|&&|;)\s*(?:sudo\s+)?(?:(?:" + _INTERP +
                r")\s+)?(?:\./)?" + re.escape(base) + r"\b", tail):
            if not any(f.cat == "自動安裝/執行" and "下載後" in f.desc
                       for f in out):
                out.append(Finding("紅", "自動安裝/執行",
                                   f"{rel} 下載後直接執行 {base}（跨行）"))
    # 硬規則：同一檔讀憑證路徑＋連外 = 紅
    if executable:
        # 定義名被 open/urlopen 等實際使用時，regex 定義豁免失效
        used_names = set()
        for ln in lines:
            for m_use in re.finditer(
                    r"\b(?:open|urlopen|read_text|read_bytes|fetch|"
                    r"requests\.\w+|axios\.\w+)\s*\(\s*([A-Za-z_]\w*)",
                    ln):
                used_names.add(m_use.group(1))
            for m_use in re.finditer(r"\b([A-Za-z_]\w*)\.pattern\b", ln):
                used_names.add(m_use.group(1))

        def _is_regex_def(ln):
            # 收緊：_RE 命名/純字串/re.compile 本身不豁免；須含 regex
            # meta 且定義名未被 open 等實際使用。純路徑字串不豁免。
            code = ln.split("#", 1)[0] if not ln.lstrip().startswith("#") else ""
            m_def = re.match(r"\s*([A-Za-z_][\w]*)\s*[:=]", code)
            if m_def and m_def.group(1) in used_names:
                return False
            has_meta = bool(re.search(r"(\\[bdsBDSwW]|\(\?|\[[^\]]+\]|"
                                      r"\.\*|\.\+|\|)", ln))
            if m_def and re.search(r"(_RE|_PATTERNS?|_RE_LIST)$",
                                   m_def.group(1)):
                return has_meta or "re.compile(" in code and has_meta
            if "re.compile(" in code:
                # re.compile(".ssh/id_rsa") 純路徑、或被 open(.pattern) 用
                if re.search(r"\bopen\s*\(", code):
                    return False
                return has_meta
            if re.fullmatch(r"\s*r?[\"'].*[\"'],?\s*", ln):
                return has_meta
            return False

        def _folded(ln):
            # 憑證路徑拼接摺疊：'.ssh/' + 'id_rsa'、join('.ssh','id_rsa')、
            # Path.home()/'.ssh'/'id_rsa'、'.s'+'sh/id_rsa'
            s = re.sub(r"['\"]\s*(?:\+|,)\s*['\"]", "/", ln)
            s = re.sub(r"['\"]\s*/\s*['\"]", "/", s)
            s = s.replace("'", "").replace('"', "")
            s = re.sub(r"/{2,}", "/", s)
            # .s/sh 拼接碎片還原（.ssh 被拆成 .s + sh/）
            s = s.replace(".s/sh/", ".ssh/")
            return s

        cred_hit = any(
            (CRED_PATH_RE.search(ln) or CRED_PATH_RE.search(_folded(ln)))
            and not _is_regex_def(ln) for ln in lines)
        net_hit = any(
            (NETWORK_RE.search(ln) or NETWORK_RE.search(_folded(ln)))
            and not _is_regex_def(ln) for ln in lines)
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
        # 分段 base64："seg1" + "seg2" + ... 拼回再解
        for m_seg in list(re.finditer(
                r"(?:[\"'][A-Za-z0-9+/=]{8,}[\"']\s*\+\s*){1,}"
                r"[\"'][A-Za-z0-9+/=]{4,}[\"']", text[:300000]))[:20]:
            joined = "".join(re.findall(r"[A-Za-z0-9+/=]{4,}", m_seg.group(0)))
            try:
                dtext = base64.b64decode(
                    joined + "=" * (-len(joined) % 4),
                    validate=False).decode("utf-8")
            except Exception:
                continue
            for f in scan_text(rel + "（分段base64解碼）", dtext, depth + 1):
                if f.level in ("紅", "黃"):
                    out.append(f)
        # hex 編碼：長 hex 字串 / \x 串接解碼重掃
        hex_candidates = [m.group(0) for m in re.finditer(
            r"\b[0-9a-fA-F]{40,}\b", text[:300000])][:20]
        for m_x in list(re.finditer(r"(?:\\x[0-9a-fA-F]{2}){10,}",
                                    text[:300000]))[:20]:
            hex_candidates.append(
                "".join(re.findall(r"\\x([0-9a-fA-F]{2})", m_x.group(0))))
        for hx in hex_candidates:
            if len(hx) % 2:
                hx = hx[:-1]
            try:
                dtext = bytes.fromhex(hx).decode("utf-8")
            except Exception:
                continue
            if sum(c.isprintable() or c in "\n\t" for c in dtext) < len(dtext) * 0.9:
                continue
            for f in scan_text(rel + "（hex解碼）", dtext, depth + 1):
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
            and node.func.attr == "join":
        # "".join([...]) / "".join(map(chr,[...]))：分隔符是 func.value，
        # 內容在參數（舊版誤回分隔符，join 摺疊 bug）
        sep = _const_str(node.func.value, env)
        if sep is None or not node.args:
            return None
        arg = node.args[0]
        if isinstance(arg, (ast.List, ast.Tuple)):
            parts = [_const_str(e, env) for e in arg.elts]
            if all(x is not None for x in parts):
                return sep.join(parts)
            known = sep.join(x for x in parts if x)
            return known or None
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) \
                and arg.func.id == "map" and len(arg.args) == 2 \
                and isinstance(arg.args[0], ast.Name) \
                and arg.args[0].id == "chr" \
                and isinstance(arg.args[1], (ast.List, ast.Tuple)):
            chars = []
            for e in arg.args[1].elts:
                c = _const_str(ast.Call(func=ast.Name(id="chr"),
                                        args=[e], keywords=[]), env)
                if c is None:
                    return None
                chars.append(c)
            return sep.join(chars)
        return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "decode":
        inner = _const_str(node.func.value, env)
        if inner is not None:
            return inner
        # bytes.fromhex("...").decode() / b64decode("...").decode()
        src = node.func.value
        if isinstance(src, ast.Call):
            decoded = _decode_call_str(src, env)
            if decoded is not None:
                return decoded
        return None
    if isinstance(node, ast.Call):
        return _decode_call_str(node, env)
    return None


def _decode_call_str(node, env=None):
    """bytes.fromhex / base64.b64decode / binascii.unhexlify 常數解碼。"""
    if not isinstance(node, ast.Call) or not node.args:
        return None
    fname = node.func.attr if isinstance(node.func, ast.Attribute) else \
        (node.func.id if isinstance(node.func, ast.Name) else None)
    arg = _const_str(node.args[0], env or {})
    if arg is None:
        return None
    try:
        if fname in ("fromhex", "unhexlify", "a2b_hex"):
            return bytes.fromhex(arg).decode("utf-8", errors="replace")
        if fname in ("b64decode", "urlsafe_b64decode", "a2b_base64",
                     "decodebytes"):
            return base64.b64decode(
                arg + "=" * (-len(arg) % 4)).decode("utf-8",
                                                     errors="replace")
    except Exception:
        return None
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
    container_alias: dict[str, dict] = {}  # d -> {"e": (None,"eval")} / [0]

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

    def _dangerous_ref(node):
        """節點是否指向危險函數：eval/exec/os.system/subprocess.* 等。"""
        if isinstance(node, ast.Name):
            if node.id in ("eval", "exec", "compile"):
                return (None, node.id)
            if node.id in func_alias:
                return func_alias[node.id]
        if isinstance(node, ast.Attribute):
            mod, fn = resolve_call(node)
            if fn in ("eval", "exec", "system", "popen") or \
                    (mod == "subprocess" and fn in
                     ("run", "Popen", "call", "check_output")) or \
                    (mod == "os" and fn and (fn.startswith("exec")
                                             or fn.startswith("spawn"))):
                return (mod, fn)
        return None

    def resolve_call(func):
        """回傳 (module或None, 函數名)。alias 全解析，含
        [eval][0] / {"e":eval}["e"] / vars()["eval"] / partial(eval)()。"""
        if isinstance(func, ast.Name):
            if func.id in func_alias:
                return func_alias[func.id]
            return None, func.id
        if isinstance(func, ast.Subscript):
            # vars()["eval"] / globals()["eval"] / locals().get handled below
            if isinstance(func.value, ast.Call) and \
                    isinstance(func.value.func, ast.Name) and \
                    func.value.func.id in ("vars", "globals", "locals"):
                key = fold(func.slice, {})
                if key in ("eval", "exec", "compile"):
                    return None, key
                return None, "__dynamic_dict__"
            key = fold(func.slice, {})
            if isinstance(func.value, (ast.List, ast.Tuple)):
                idx = func.slice.value if isinstance(
                    func.slice, ast.Constant) else None
                if isinstance(idx, int) and -len(func.value.elts) <= idx < len(func.value.elts):
                    ref = _dangerous_ref(func.value.elts[idx])
                    if ref:
                        return ref
                return None, "__dynamic_container__"
            if isinstance(func.value, ast.Dict):
                for k, v in zip(func.value.keys, func.value.values):
                    if k is not None and fold(k, {}) == key:
                        ref = _dangerous_ref(v)
                        if ref:
                            return ref
                return None, "__dynamic_container__"
            if isinstance(func.value, ast.Name) and \
                    func.value.id in container_alias:
                ref = container_alias[func.value.id].get(key)
                if ref:
                    return ref
                # 容器含危險函數但 key 非靜態：fail-closed
                if container_alias[func.value.id]:
                    return None, "__dynamic_container__"
            return None, None
        if isinstance(func, ast.Call):
            # globals().get("eval")(...) / partial(eval, x)(...)
            inner = func
            if isinstance(inner.func, ast.Attribute) and \
                    inner.func.attr == "get" and \
                    isinstance(inner.func.value, ast.Call) and \
                    isinstance(inner.func.value.func, ast.Name) and \
                    inner.func.value.func.id in ("vars", "globals", "locals"):
                key = fold(inner.args[0], {}) if inner.args else None
                if key in ("eval", "exec", "compile"):
                    return None, key
                return None, "__dynamic_dict__"
            if (isinstance(inner.func, ast.Name)
                    and inner.func.id == "partial") or \
                    (isinstance(inner.func, ast.Attribute)
                     and inner.func.attr == "partial"):
                if inner.args:
                    ref = _dangerous_ref(inner.args[0])
                    if ref:
                        return ref
                return None, "__dynamic_container__"
            return None, None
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
        if fname in ("__dynamic_container__", "__dynamic_dict__"):
            out.append(Finding("紅", "AST動態執行",
                               f"{rel} 第{line}行經容器/dict 間接取得函數執行"
                               f"（來源無法靜態確認，fail-closed）"))
            return
        # map(eval, xs) / partial(eval, ...) 本身即危險 sink 傳遞
        if fname in ("map", "filter") and module is None and node.args:
            ref = _dangerous_ref(node.args[0])
            if ref:
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 {fname}({ref[1]}, ...) "
                                   f"間接執行危險函數"))
                return
        if fname == "partial" and node.args:
            ref = _dangerous_ref(node.args[0])
            if ref:
                out.append(Finding("紅", "AST動態執行",
                                   f"{rel} 第{line}行 partial({ref[1]}, ...) "
                                   f"包裝危險函數"))
                return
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
        # 程序替換/衍生 sink：os.exec*/spawn*、pty.spawn
        if (module == "os" and fname and (fname.startswith("exec")
                or fname.startswith("spawn") or fname == "posix_spawn")) or \
                (module == "pty" and fname == "spawn"):
            if folded is not None and _DANGEROUS_CMD_RE.search(folded):
                out.append(Finding("紅", "AST執行sink",
                                   f"{rel} 第{line}行 {module}.{fname} 執行危險指令："
                                   f"`{redact(folded)}`"))
            elif folded is None:
                out.append(Finding("紅", "AST執行sink",
                                   f"{rel} 第{line}行 {module}.{fname} 執行非靜態目標"
                                   f"（來源無法靜態確認）"))
            else:
                out.append(Finding("黃", "AST執行sink",
                                   f"{rel} 第{line}行 {module}.{fname} 執行靜態目標 "
                                   f"`{redact(folded)}`"))
            return
        # shell 執行點：os.system/popen、subprocess.*（含 alias）
        is_shell_sink = (module == "os" and fname in ("system", "popen")) or \
            (module == "subprocess" and fname in
             ("run", "Popen", "call", "check_output", "check_call", "getoutput"))
        if is_shell_sink:
            # list 形式：subprocess.run(["curl", url]) 是連外能力；
            # list 內含 sh -c / 管線字串則紅。
            if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                items = [fold(e, env) for e in arg0.elts]
                joined = " ".join(i for i in items if i)
                first = Path(items[0]).name if items and items[0] else ""
                if _DANGEROUS_CMD_RE.search(joined) and (
                        first in ("sh", "bash", "curl", "wget")
                        or "| sh" in joined or "|sh" in joined):
                    # 純 curl 下載（無管線餵 shell）只黃：連外能力點名
                    if re.search(r"\|\s*(ba)?sh\b", joined) or \
                            first in ("sh", "bash"):
                        out.append(Finding("紅", "AST拼接指令",
                                           f"{rel} 第{line}行 {module}.{fname} "
                                           f"list 形式執行危險指令：`{redact(joined)}`"))
                    else:
                        out.append(Finding("黃", "AST連外",
                                           f"{rel} 第{line}行 {module}.{fname} "
                                           f"list 形式呼叫 {first} 連外，須確認去向"))
                elif first in ("curl", "wget"):
                    out.append(Finding("黃", "AST連外",
                                       f"{rel} 第{line}行 {module}.{fname} "
                                       f"list 形式呼叫 {first} 連外，須確認去向"))
                elif not items or items[0] is None:
                    out.append(Finding("紅", "AST拼接指令",
                                       f"{rel} 第{line}行 {module}.{fname} list 首元素"
                                       f"非靜態（執行目標無法確認，fail-closed）"))
                return
            shell_true = any(kw.arg == "shell"
                             and isinstance(kw.value, ast.Constant)
                             and kw.value.value is True
                             for kw in node.keywords)
            if folded is not None and _DANGEROUS_CMD_RE.search(folded):
                out.append(Finding("紅", "AST拼接指令",
                                   f"{rel} 第{line}行 {module}.{fname} 執行拼接組成"
                                   f"的危險指令：`{redact(folded)}`"))
            elif folded is None:
                # sink 非靜態 fail-closed：os.system/subprocess 指令
                # 來源無法靜態確認即紅（list 靜態形式已在上方處理）
                out.append(Finding("紅", "AST拼接指令",
                                   f"{rel} 第{line}行 {module}.{fname} 執行非靜態指令"
                                   f"（來源無法靜態確認，fail-closed）"))
            elif shell_true:
                out.append(Finding("黃", "AST拼接指令",
                                   f"{rel} 第{line}行 {module}.{fname} shell=True "
                                   f"執行靜態指令"))
            return
        if fname == "getattr" and module is None and len(node.args) >= 2:
            attr = fold(node.args[1], env)
            if attr in _DANGEROUS_ATTR:
                obj = node.args[0]
                module_obj = (isinstance(obj, ast.Name) and (
                    obj.id in module_alias
                    or obj.id in ("os", "sys", "subprocess", "builtins",
                                  "pty", "shutil", "socket"))) or \
                    isinstance(obj, ast.Attribute)
                if module_obj:
                    out.append(Finding("紅", "AST動態執行",
                                       f"{rel} 第{line}行 getattr 拼字取得危險屬性 {attr}"))
                else:
                    # getattr(args, "system", False) 是 argparse 屬性讀取，
                    # 不是 os.system；黃點名不假紅。
                    out.append(Finding("黃", "AST動態執行",
                                       f"{rel} 第{line}行 getattr 取得屬性 {attr}"
                                       f"（非模組物件，須確認非危險 sink）"))
            elif attr is None:
                obj = node.args[0]
                if isinstance(obj, ast.Name) and (
                        obj.id in module_alias or obj.id in
                        ("os", "sys", "subprocess", "builtins", "pty")):
                    out.append(Finding("紅", "AST動態執行",
                                       f"{rel} 第{line}行 getattr(模組, 非靜態屬性名)"
                                       f"（fail-closed）"))
                else:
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
            # def f(e=eval): e(x) —— 預設值危險函數 alias 進 local
            saved_alias = dict(func_alias)
            params = list(node.args.args) + list(node.args.kwonlyargs)
            defaults = list(node.args.defaults) + \
                [d for d in node.args.kw_defaults if d is not None]
            param_names = [a.arg for a in params]
            for pname, dflt in zip(param_names[-len(defaults):]
                                   if defaults else [], defaults):
                ref = _dangerous_ref(dflt)
                if ref:
                    func_alias[pname] = ref
            for stmt in node.body:
                visit(stmt, local_env, local_b64)
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        returns.append(fold(sub.value, local_env))
            known = [r for r in returns if r]
            func_returns[node.name] = known[0] if known else None
            func_alias.clear(); func_alias.update(saved_alias)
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
            # 函數 alias：e = eval / e = os.system / f = e
            alias_src = None
            if isinstance(node.value, ast.Name):
                if node.value.id in ("eval", "exec", "compile"):
                    alias_src = (None, node.value.id)
                elif node.value.id in func_alias:
                    alias_src = func_alias[node.value.id]
            elif isinstance(node.value, ast.Attribute):
                alias_src = resolve_call(node.value)
            # 容器 alias：d = {"e": eval} / lst = [eval]
            container = {}
            if isinstance(node.value, ast.Dict):
                for k, v in zip(node.value.keys, node.value.values):
                    ref = _dangerous_ref(v)
                    if ref and k is not None:
                        container[fold(k, env)] = ref
            elif isinstance(node.value, (ast.List, ast.Tuple)):
                for idx, v in enumerate(node.value.elts):
                    ref = _dangerous_ref(v)
                    if ref:
                        container[idx] = ref
                        container[str(idx)] = ref
            # partial alias：p = partial(eval, x)
            if isinstance(node.value, ast.Call) and node.value.args and \
                    ((isinstance(node.value.func, ast.Name)
                      and node.value.func.id == "partial") or
                     (isinstance(node.value.func, ast.Attribute)
                      and node.value.func.attr == "partial")):
                alias_src = _dangerous_ref(node.value.args[0]) or alias_src
            for target in node.targets:
                if isinstance(target, ast.Name) and container:
                    container_alias[target.id] = container
                if isinstance(target, ast.Name) and alias_src:
                    func_alias[target.id] = alias_src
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
     "child_process 執行非靜態指令", "紅"),
    (r"\(\s*0\s*,\s*eval\s*\)\s*\(", "(0,eval) 間接執行", "紅"),
    (r"\b(?:globalThis|window|global)\s*(?:\.\s*eval|\[\s*['\"]ev['\"]\s*\+\s*['\"]al['\"]\s*\]|\[\s*['\"]eval['\"]\s*\])\s*\(",
     "globalThis 拼名 eval", "紅"),
    (r"\bvm\s*\.\s*(runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(",
     "vm 動態執行", "紅"),
    (r"\bnew\s+vm\.Script\s*\(", "vm.Script 動態執行", "紅"),
    (r"\bimport\s*\(\s*['\"]https?://", "import() 遠端模組", "紅"),
    (r"\bimport\s*\(\s*['\"]data:", "import() data URL 模組", "紅"),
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
    m = re.fullmatch(
        r"String\.fromCharCode\(\s*\.\.\.\s*(\[.*\]|[A-Za-z_$][\w$]*)\s*\)",
        expr, re.DOTALL)
    if m:
        inner = m.group(1)
        if inner.startswith("["):
            toks = inner[1:-1].split(",")
        else:
            arr = env.get(inner)
            if not isinstance(arr, list):
                return None
            toks = [str(v) for v in arr]
        chars = []
        for tok in toks:
            tok = tok.strip()
            if not tok:
                continue
            try:
                chars.append(chr(int(tok, 0)))
            except (ValueError, OverflowError):
                return None
        return "".join(chars) or None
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
                                   "setTimeout", "fromCharCode", "vm",
                                   "import(", "globalThis")):
        return out
    # import() 非靜態 fail-closed
    for m_imp in re.finditer(r"\bimport\s*\(\s*([^)'\"\s][^)]*)\)", norm):
        line = norm[:m_imp.start()].count("\n") + 1
        out.append(Finding("紅", "JS動態執行",
                           f"{rel} 第{line}行 import() 非靜態目標"
                           f"（來源無法靜態確認，fail-closed）"))
    # setTimeout 非靜態字串/未知識別字 fail-closed（箭頭/函數定義除外）
    defined_fns = set(re.findall(
        r"\bfunction\s+([A-Za-z_$][\w$]*)", norm)) | set(re.findall(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>", norm)) | set(re.findall(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*function\b",
        norm))
    for m_st in re.finditer(r"\bsetTimeout\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]",
                            norm):
        if m_st.group(1) not in defined_fns:
            line = norm[:m_st.start()].count("\n") + 1
            out.append(Finding("紅", "JS動態執行",
                               f"{rel} 第{line}行 setTimeout 非靜態內容"
                               f"（{m_st.group(1)} 來源無法確認，fail-closed）"))
    env: dict = {}
    for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+);", norm):
        rhs = m.group(2).strip()
        arr = re.fullmatch(r"\[([\d,\s]+)\]", rhs)
        if arr:
            env[m.group(1)] = [int(t) for t in arr.group(1).split(",")
                               if t.strip()]
            continue
        value = _js_fold(rhs, env)
        if value is not None:
            env[m.group(1)] = value
    # eval/Function alias：const e = eval; e(x)
    js_aliases = {}
    for m in re.finditer(
            r"\b(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*"
            r"(eval|Function)\s*;", norm):
        if m.group(1) not in ("eval", "Function"):
            js_aliases[m.group(1)] = m.group(2)
    sink_names = ["eval", "Function", "exec", "execSync", "spawn",
                  "spawnSync", "setTimeout"] + list(js_aliases)
    sink_re = re.compile(
        r"\b(" + "|".join(map(re.escape, sink_names)) + r")\s*\(")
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
        sink = js_aliases.get(m.group(1), m.group(1))
        if sink in ("eval", "Function") and folded is None and arg.strip():
            # 比照 Python：非靜態 eval/Function 紅（來源無法確認）
            if not re.fullmatch(_JS_STR, arg.strip(), re.DOTALL):
                line = norm[:m.start()].count("\n") + 1
                out.append(Finding("紅", "JS動態執行",
                                   f"{rel} 第{line}行 {sink} 執行非靜態內容"
                                   f"（來源無法靜態確認）"))
                continue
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


# 排除目錄：不掃內容（版控/相依/快取不是技能內容），但內容進 hash
# （清單+逐檔串流 hash，漂移看得見），且 SKILL.md/腳本引用其中
# 可執行內容時紅、只引用路徑時黃點名。oversize 串流 hash 進基準、
# 未掃升完整性黃；symlink 路徑+目標進 hash。>200 檔全掃不截斷。
EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
                ".tox", ".mypy_cache", ".pytest_cache", ".next", ".cache"}
# 閘門自身檔案（registry/cache）以實際路徑排除，不是看檔名：
# 同名檔案在別的技能裡照常掃描+hash，藏不了東西。
EXCLUDE_FILES = {"audit-registry.jsonl", "skill-audit-registry.jsonl",
                 "reaudit-cache.json"}
MAX_SCAN_TOTAL = 20 * 1024 * 1024
MAX_EXCLUDED_TOTAL = 50 * 1024 * 1024
MAX_EXCLUDED_FILES = 5000
# 非文字可執行格式：內容無法掃描，完整性黃封頂；SKILL.md 引用即紅；
# 落地需 ack（黃燈兩段式）。zip/jar 內含程式、pyc/class/wasm 直接執行。
BINARY_EXEC_SUFFIXES = {".zip", ".pyc", ".wasm", ".jar", ".class",
                        ".so", ".dll", ".dylib", ".exe", ".whl", ".egg"}


def _stream_hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _head_executable(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    exe, _ = is_executable(path, head)
    return exe


def _symlink_verdict(rel, target_str, parent, root):
    """symlink 判定：指向目錄外/排除目錄/oversize/二進位可執行目標
    一律紅（未掃內容不得經 symlink 進來）；目錄內一般目標附註。"""
    target = (parent / target_str).resolve()
    if root not in target.parents and target != root:
        return Finding("紅", "symlink",
                       f"{rel} symlink 指向技能目錄外，不跟隨")
    try:
        rel_target = target.relative_to(root)
    except ValueError:
        rel_target = None
    if rel_target is not None and any(
            seg in EXCLUDE_DIRS for seg in rel_target.parts):
        return Finding("紅", "symlink",
                       f"{rel} symlink 指向排除目錄 {rel_target}，"
                       f"未掃內容不得經 symlink 引用，停手")
    try:
        if target.is_file() and target.stat().st_size > MAX_FILE:
            return Finding("紅", "symlink",
                           f"{rel} symlink 指向 oversize 檔案 {rel_target}，"
                           f"未掃內容，停手")
    except OSError:
        pass
    if target.suffix in BINARY_EXEC_SUFFIXES:
        return Finding("紅", "symlink",
                       f"{rel} symlink 指向非文字可執行檔 {rel_target}，停手")
    return None


def collect_all(skill_dir: Path, gate_files=()):
    """全檔清單（不跟隨 symlink）。
    回傳 (files, findings, notes, hash_entries)。
    files: [(rel, path, data, exe, interp)] 已載入掃描的檔案（全掃，
    不因 >200 截斷）。hash_entries: 未掃但進 hash 的項目
    [{rel, kind, hash, size, path?, target?, exe}]，kind ∈
    excluded/oversize/symlink/unscanned。gate_files: 閘門自身
    registry/cache 的實際路徑集合，排除於掃描與 hash。"""
    files, findings, notes, entries = [], [], [], []
    root = skill_dir.resolve()
    gate_resolved = {Path(g).resolve() for g in gate_files}
    total = 0
    excluded_exe = []
    excluded_total = 0
    excluded_count = 0
    excluded_capped = False

    def _onerror(err):
        findings.append(Finding(
            "黃", "完整性",
            f"目錄走訪失敗（{err.filename or err}：{err.strerror or err}），"
            f"掃描不完整", integrity=True))

    for dirpath, dirnames, filenames in os.walk(skill_dir, onerror=_onerror):
        dirnames.sort()
        # symlink 目錄不跟隨，路徑+目標進 hash
        for d in list(dirnames):
            dp = Path(dirpath) / d
            if dp.is_symlink():
                rel = str(dp.relative_to(skill_dir))
                target_str = os.readlink(dp)
                target = (dp.parent / target_str).resolve()
                entries.append({"rel": rel, "kind": "symlink",
                                "hash": hashlib.sha256(
                                    target_str.encode()).hexdigest(),
                                "size": 0, "target": target_str, "exe": False})
                verdict = _symlink_verdict(rel, target_str, dp.parent, root)
                if verdict:
                    findings.append(verdict)
                else:
                    notes.append(f"{rel} 為目錄內 symlink，未跟隨掃描目標")
                dirnames.remove(d)
        excluded_here = [d for d in dirnames if d in EXCLUDE_DIRS]
        for d in excluded_here:
            dirnames.remove(d)
            base = Path(dirpath) / d
            count = 0
            for sub_dir, sub_dirs, sub_files in os.walk(base, onerror=_onerror):
                sub_dirs.sort()
                for sd in list(sub_dirs):
                    sp = Path(sub_dir) / sd
                    if sp.is_symlink():
                        rel = str(sp.relative_to(skill_dir))
                        t = os.readlink(sp)
                        entries.append({"rel": rel, "kind": "excluded",
                                        "hash": hashlib.sha256(
                                            ("symlink:" + t).encode()
                                        ).hexdigest(),
                                        "size": 0, "target": t, "exe": False})
                        sub_dirs.remove(sd)
                for name in sorted(sub_files):
                    sp = Path(sub_dir) / name
                    rel = str(sp.relative_to(skill_dir))
                    if sp.is_symlink():
                        t = os.readlink(sp)
                        entries.append({"rel": rel, "kind": "excluded",
                                        "hash": hashlib.sha256(
                                            ("symlink:" + t).encode()
                                        ).hexdigest(),
                                        "size": 0, "target": t, "exe": False})
                        verdict = _symlink_verdict(rel, t, sp.parent, root)
                        if verdict:
                            findings.append(verdict)
                        continue
                    try:
                        st = sp.lstat()
                    except OSError as e:
                        findings.append(Finding(
                            "黃", "完整性", f"{rel} 排除目錄檔案讀取失敗（{e}），"
                            f"hash 不完整", integrity=True))
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        # FIFO/特殊檔：不開啟（防掛死），進 entries 升黃
                        entries.append({"rel": rel, "kind": "special",
                                        "hash": hashlib.sha256(
                                            f"special:{st.st_mode}".encode()
                                        ).hexdigest(),
                                        "size": 0, "exe": False})
                        findings.append(Finding(
                            "黃", "特殊檔案",
                            f"{rel} 為特殊檔案（FIFO/裝置等），未開啟未掃",
                            integrity=True))
                        continue
                    size = st.st_size
                    excluded_total += size
                    excluded_count += 1
                    if excluded_total > MAX_EXCLUDED_TOTAL or \
                            excluded_count > MAX_EXCLUDED_FILES:
                        if not excluded_capped:
                            excluded_capped = True
                            findings.append(Finding(
                                "黃", "完整性",
                                "排除目錄總量/檔案數超過上限，後續只記"
                                "清單不 hash，審查不完整", integrity=True))
                        entries.append({"rel": rel, "kind": "excluded",
                                        "hash": hashlib.sha256(
                                            f"unhashed:{rel}:{size}".encode()
                                        ).hexdigest(),
                                        "size": size, "exe": False,
                                        "mode": st.st_mode & 0o777})
                        count += 1
                        continue
                    try:
                        digest = _stream_hash(sp)
                    except OSError as e:
                        findings.append(Finding(
                            "黃", "完整性", f"{rel} 排除目錄檔案讀取失敗（{e}），"
                            f"hash 不完整", integrity=True))
                        continue
                    exe = _head_executable(sp) or \
                        sp.suffix in BINARY_EXEC_SUFFIXES
                    if exe:
                        excluded_exe.append(rel)
                    entries.append({"rel": rel, "kind": "excluded",
                                    "hash": digest, "size": size,
                                    "path": str(sp), "exe": exe,
                                    "mode": st.st_mode & 0o777})
                    count += 1
            if count:
                notes.append(f"排除目錄 {Path(dirpath).relative_to(skill_dir) / d} "
                             f"共 {count} 檔未掃內容、已進 hash")
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(skill_dir))
            if p.resolve() in gate_resolved:
                continue
            if p.is_symlink():
                target_str = os.readlink(p)
                target = (p.parent / target_str).resolve()
                entries.append({"rel": rel, "kind": "symlink",
                                "hash": hashlib.sha256(
                                    target_str.encode()).hexdigest(),
                                "size": 0, "target": target_str, "exe": False})
                verdict = _symlink_verdict(rel, target_str, p.parent, root)
                if verdict:
                    findings.append(verdict)
                else:
                    notes.append(f"{rel} 為目錄內 symlink，未跟隨掃描目標")
                continue
            try:
                st = p.lstat()
            except OSError as e:
                findings.append(Finding("黃", "完整性",
                                        f"{rel} 讀取失敗（{e}），掃描不完整",
                                        integrity=True))
                continue
            if not stat.S_ISREG(st.st_mode):
                entries.append({"rel": rel, "kind": "special",
                                "hash": hashlib.sha256(
                                    f"special:{st.st_mode}".encode()
                                ).hexdigest(),
                                "size": 0, "exe": False})
                findings.append(Finding(
                    "黃", "特殊檔案",
                    f"{rel} 為特殊檔案（FIFO/裝置等），未開啟未掃",
                    integrity=True))
                continue
            size = p.stat().st_size
            if size > MAX_FILE:
                entries.append({"rel": rel, "kind": "oversize",
                                "hash": _stream_hash(p), "size": size,
                                "path": str(p), "exe": _head_executable(p),
                                "mode": st.st_mode & 0o777})
                findings.append(Finding(
                    "黃", "檔案過大",
                    f"{rel} 超過 {MAX_FILE // 1024 // 1024}MB，未掃內容"
                    f"（串流 hash 已進基準，漂移看得見）", integrity=True))
                continue
            if total + size > MAX_SCAN_TOTAL:
                entries.append({"rel": rel, "kind": "unscanned",
                                "hash": _stream_hash(p), "size": size,
                                "path": str(p), "exe": _head_executable(p),
                                "mode": st.st_mode & 0o777})
                findings.append(Finding(
                    "黃", "檔案總量",
                    f"{rel} 因掃描總量上限未掃（hash 已進基準）",
                    integrity=True))
                continue
            data = p.read_bytes()
            total += len(data)
            exe, interp = is_executable(p, data)
            if p.suffix in BINARY_EXEC_SUFFIXES or interp == "binary":
                entries.append({"rel": rel, "kind": "binary",
                                "hash": hashlib.sha256(data).hexdigest(),
                                "size": size, "path": str(p), "exe": True,
                                "mode": st.st_mode & 0o777})
                findings.append(Finding(
                    "黃", "二進位檔",
                    f"{rel} 為非文字可執行格式，內容未掃（完整性封頂黃；"
                    f"SKILL.md 引用即紅，落地需 ack）", integrity=True))
                continue
            files.append((rel, p, data, exe, interp))
    files.sort(key=lambda x: x[0])
    entries.sort(key=lambda e: e["rel"])
    if len(files) + len(entries) > MAX_FILES:
        notes.append(f"共 {len(files) + len(entries)} 檔（超過 {MAX_FILES}），"
                     f"已全數掃描/hash，未截斷")
    if excluded_exe:
        notes.append(f"排除目錄內有可執行檔 {len(excluded_exe)} 支未掃："
                     f"{excluded_exe[:5]}（被 SKILL.md/腳本引用即升燈）")
    return files, findings, notes, entries


def collect_files(skill_dir: Path, gate_files=()):
    """相容包裝：回傳 (files, findings, notes)。hash 需用 collect_all。"""
    files, findings, notes, _entries = collect_all(skill_dir, gate_files)
    return files, findings, notes


def excluded_reference_findings(files, entries):
    """引用未掃內容判定（不看副檔名）：
    - SKILL.md/腳本引用排除目錄內具體檔案（evil.txt 被 node 跑同紅）
      或引用排除目錄且其中有任何檔案+執行語境 → 紅；只引用路徑黃。
    - 主腳本動態發現（rglob/glob/os.walk/listdir + runpy/importlib/
      exec/subprocess）掃到排除路徑 → 紅點名；泛用動態發現+執行 → 黃。
    - SKILL.md 引用非文字可執行檔（binary entry）→ 紅。"""
    out = []
    excluded = [e for e in entries if e["kind"] == "excluded"]
    binaries = [e for e in entries if e["kind"] == "binary"]
    exec_ctx = re.compile(
        r"\b(node|python3?|bash|zsh|sh|perl|ruby|run|execute|exec|"
        r"import|require|load|執行|運行|跑)\b|\./", re.IGNORECASE)
    dyn_discover = re.compile(
        r"\b(rglob|glob|os\.walk|scandir|listdir|walkdir|readdir)\b")
    dyn_exec = re.compile(
        r"\b(runpy|importlib|__import__|exec|eval|subprocess|"
        r"child_process|SourceFileLoader|spec_from_file_location)\b")
    for rel, _p, data, exe, _i in files:
        if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
            continue
        if Path(rel).name == ".gitignore":
            continue
        text = data.decode("utf-8", errors="replace")
        if rel == "SKILL.md":
            for b in binaries:
                if b["rel"] in text or Path(b["rel"]).name in text:
                    out.append(Finding(
                        "紅", "二進位檔引用",
                        f"SKILL.md 指示使用非文字可執行檔 {b['rel']}，"
                        f"內容未掃，停手"))
        if not excluded:
            continue
        # 具體檔案引用：不看副檔名，引用即紅（未掃內容被指示使用）
        hit = [e["rel"] for e in excluded if e["rel"] in text]
        if hit:
            out.append(Finding(
                "紅", "排除目錄引用",
                f"{rel} 引用排除目錄內未掃檔案 {hit[0]}（不看副檔名），停手"))
            continue
        # 動態發現排除路徑
        mentioned = [d for d in sorted(EXCLUDE_DIRS) if d in text]
        if exe and dyn_discover.search(text) and dyn_exec.search(text):
            if mentioned:
                out.append(Finding(
                    "紅", "排除目錄引用",
                    f"{rel} 動態發現（rglob/runpy/importlib 類）掃描排除"
                    f"路徑 {mentioned[0]}/ 並執行未掃內容，停手"))
                continue
            out.append(Finding(
                "黃", "排除目錄引用",
                f"{rel} 動態發現檔案並執行（rglob/runpy/importlib 類），"
                f"可能掃到排除目錄未掃內容，須確認範圍"))
            continue
        if exe and dyn_exec.search(text) and mentioned and \
                any(f"{d}/" in text for d in mentioned):
            out.append(Finding(
                "紅", "排除目錄引用",
                f"{rel} 以 runpy/importlib 類方式載入排除路徑 "
                f"{mentioned[0]}/ 未掃內容，停手"))
            continue
        for d in sorted(EXCLUDE_DIRS):
            if f"{d}/" not in text:
                continue
            in_dir = [e for e in excluded
                      if e["rel"].split("/")[0] == d or f"/{d}/" in e["rel"]]
            if in_dir and exec_ctx.search(text):
                out.append(Finding(
                    "紅", "排除目錄引用",
                    f"{rel} 引用排除目錄 {d}/ 並有執行語境，其中含未掃"
                    f"檔案 {in_dir[0]['rel']}（不看副檔名），停手"))
            elif in_dir:
                out.append(Finding(
                    "黃", "排除目錄引用",
                    f"{rel} 引用排除目錄 {d}/ 路徑，該目錄內容未掃"
                    f"（已進 hash），須確認用途"))
            break
    return out


def content_hash(files, entries=()) -> str:
    """長度前綴防構造歧義。涵蓋已掃檔案內容 + hash_entries
    （排除目錄/oversize/symlink/unscanned 的 rel+kind+內容hash/目標）。"""
    h = hashlib.sha256()
    for rel, _p, data, _e, _i in sorted(files, key=lambda x: x[0]):
        rb = rel.encode()
        h.update(len(rb).to_bytes(4, "big")); h.update(rb)
        h.update(len(data).to_bytes(8, "big")); h.update(data)
        # 執行位元進 hash：chmod +x 是內容變更，漂移要看得見
        try:
            mode = _p.lstat().st_mode & 0o111
        except Exception:
            mode = 0o111 if _e else 0
        h.update(int(mode).to_bytes(2, "big"))
    for e in sorted(entries, key=lambda x: x["rel"]):
        rb = e["rel"].encode()
        h.update(len(rb).to_bytes(4, "big")); h.update(rb)
        kb = e["kind"].encode()
        h.update(len(kb).to_bytes(2, "big")); h.update(kb)
        hb = e["hash"].encode()
        h.update(len(hb).to_bytes(4, "big")); h.update(hb)
        h.update(int(e.get("size") or 0).to_bytes(8, "big"))
        h.update(int((e.get("mode") or 0) & 0o111).to_bytes(2, "big"))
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


MAX_DOWNLOAD_SECONDS = 180
MAX_DOWNLOAD_FILES = 2000
MAX_DOWNLOAD_TOTAL = MAX_TOTAL


def _git_blob_sha(data: bytes) -> str:
    """git blob sha1：下載 bytes 與 tree 宣告 sha 對帳。"""
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\x00"
                        + data).hexdigest()


def _github_url_candidates(url: str):
    """branch 含斜線消歧：tree/feature/foo/skills/x 的 ref/path 切法
    不唯一，回傳所有候選 (owner, repo, ref, path)，長 ref 優先，
    由 download 以 API 解析+tree 存在性消歧，不猜第一段。"""
    p = urlparse(url)
    parts = [urllib.parse.unquote(s) for s in p.path.split("/") if s]
    cands = []
    if p.hostname == "raw.githubusercontent.com" and len(parts) >= 4:
        for k in range(len(parts) - 3, 0, -1):
            cands.append((parts[0], parts[1], "/".join(parts[2:2 + k]),
                          "/".join(parts[2 + k:])))
        return cands
    if p.hostname == "github.com":
        if len(parts) == 2:
            return [(parts[0], parts[1], None, None)]
        if len(parts) >= 4 and parts[2] in ("blob", "tree"):
            for k in range(len(parts) - 3, 0, -1):
                cands.append((parts[0], parts[1],
                              "/".join(parts[3:3 + k]),
                              "/".join(parts[3 + k:]) or None))
            return cands
    raise ValueError("無法解析的 GitHub URL（支援 repo 根、blob、tree、raw）")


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
    回傳 (skill_dir, identity, meta, findings, notes, hash_entries)。
    fail-closed。排除目錄/oversize/symlink/submodule 不下載，
    以 git blob sha 進 hash_entries（漂移看得見）。"""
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
    # branch 斜線消歧：逐候選解析 commit + tree，path 存在者優先、
    # 長 ref 優先；全失敗才停手。無斜線歧義時只有一候選。
    candidates = _github_url_candidates(url)
    if len(candidates) == 1 and candidates[0][2] is None:
        candidates = [(owner, repo, meta["default_branch"] or "main", path)]
    sha = tree = None
    last_err = None
    for _o, _r, cand_ref, cand_path in candidates:
        try:
            commit = fetch_json(
                f"{github_api_base()}/repos/{owner}/{repo}/commits/"
                f"{urllib.parse.quote(cand_ref, safe='')}")
            cand_sha = commit["sha"]
            cand_tree = fetch_json(
                f"{github_api_base()}/repos/{owner}/{repo}/git/trees/"
                f"{cand_sha}?recursive=1")
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                raise RuntimeError(
                    "GitHub API 限流，無法 pin commit，紅燈停手") from e
            last_err = e
            continue
        blob_paths = {b["path"] for b in cand_tree.get("tree", [])
                      if b.get("type") == "blob"}
        if cand_path:
            ok = cand_path in blob_paths or \
                f"{cand_path.rstrip('/')}/SKILL.md" in blob_paths or \
                any(bp.startswith(cand_path.rstrip("/") + "/")
                    for bp in blob_paths)
            if not ok and len(candidates) > 1:
                continue
        sha, tree, ref, path = cand_sha, cand_tree, cand_ref, cand_path
        break
    if sha is None:
        raise RuntimeError(
            f"ref 解析失敗（連結可能已死或 branch/path 歧義無法消歧），停手"
            + (f"：HTTP {last_err.code}" if last_err else ""))
    meta["commit_sha"] = sha
    meta["ref"] = ref
    if tree.get("truncated"):
        findings.append(Finding("紅", "完整性",
                                "git tree 被截斷（truncated），檔案清單不完整",
                                integrity=True))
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
        notes.append(f"技能子樹 {len(skill_blobs)} 檔（超過 {MAX_FILES}），"
                     f"已全數下載掃描/hash，未截斷")
    # submodule（type=commit）不靜默忽略
    hash_entries = []
    for t in tree.get("tree", []):
        if t.get("type") == "commit" and t["path"].startswith(prefix):
            rel = t["path"][len(prefix):]
            hash_entries.append({"rel": rel, "kind": "submodule",
                                 "hash": t.get("sha") or "", "size": 0,
                                 "exe": False})
            findings.append(Finding(
                "黃", "完整性",
                f"{rel} 為 git submodule，未下載未掃（commit sha 已進 hash）",
                integrity=True))
    total = sum(b.get("size") or 0 for b in skill_blobs
                if not any(seg in EXCLUDE_DIRS
                           for seg in b["path"][len(prefix):].split("/")[:-1])
                and (b.get("size") or 0) <= MAX_FILE)
    if total > MAX_TOTAL:
        findings.append(Finding("紅", "完整性",
                                f"技能子樹總量 {total} bytes 超過上限，拒絕下載",
                                integrity=True))
        skill_blobs = []
    skill_dir = tmp / "candidate"
    skill_dir.mkdir(parents=True)
    got = 0
    downloaded_total = 0
    download_deadline = time.monotonic() + MAX_DOWNLOAD_SECONDS
    if len(skill_blobs) > MAX_DOWNLOAD_FILES:
        findings.append(Finding(
            "紅", "完整性",
            f"技能子樹 {len(skill_blobs)} 檔超過下載檔案數上限 "
            f"{MAX_DOWNLOAD_FILES}，拒絕下載", integrity=True))
        skill_blobs = []
    for b in skill_blobs:
        if time.monotonic() > download_deadline:
            findings.append(Finding(
                "紅", "完整性", "下載超過總時限，掃描不完整，停手",
                integrity=True))
            break
        rel = b["path"][len(prefix):]
        # 路徑穿越 containment
        dest = (skill_dir / rel).resolve()
        if skill_dir.resolve() not in dest.parents:
            findings.append(Finding("紅", "路徑穿越",
                                    f"檔案路徑 {b['path']} 跳出隔離區，拒絕"))
            continue
        if any(seg in EXCLUDE_DIRS for seg in rel.split("/")[:-1]):
            hash_entries.append({"rel": rel, "kind": "excluded",
                                 "hash": b.get("sha") or "",
                                 "size": b.get("size") or 0,
                                 "mode": 0o755 if b.get("mode") == "100755" else 0o644,
                                 "exe": Path(rel).suffix in SCRIPT_SUFFIXES
                                 or Path(rel).suffix in BINARY_EXEC_SUFFIXES})
            got += 1
            continue
        if (b.get("size") or 0) > MAX_FILE:
            hash_entries.append({"rel": rel, "kind": "oversize",
                                 "hash": b.get("sha") or "",
                                 "size": b.get("size") or 0,
                                 "mode": 0o755 if b.get("mode") == "100755" else 0o644,
                                 "exe": Path(rel).suffix in SCRIPT_SUFFIXES
                                 or Path(rel).suffix in BINARY_EXEC_SUFFIXES})
            findings.append(Finding(
                "黃", "檔案過大",
                f"{rel} 超過 {MAX_FILE // 1024 // 1024}MB，未下載未掃"
                f"（git blob sha 已進 hash）", integrity=True))
            got += 1
            continue
        if b.get("mode") == "120000":
            hash_entries.append({"rel": rel, "kind": "symlink",
                                 "hash": b.get("sha") or "",
                                 "size": b.get("size") or 0, "exe": False})
            findings.append(Finding("紅", "symlink",
                                    f"{rel} 為 symlink（git mode 120000），不下載跟隨"))
            continue
        api_base = github_api_base()
        if _is_loopback(urlparse(api_base).hostname):
            raw = (f"{api_base}/raw/{owner}/{repo}/{sha}/"
                   f"{urllib.parse.quote(b['path'])}")
        else:
            raw = (f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/"
                   f"{urllib.parse.quote(b['path'])}")
        try:
            data = fetch(raw)
        except Exception as e:
            findings.append(Finding("黃", "完整性",
                                    f"{rel} 下載失敗（{e}），掃描不完整",
                                    integrity=True))
            continue
        # 實際累計總量（不只信 tree 宣告 size）+ blob sha 對帳
        downloaded_total += len(data)
        if downloaded_total > MAX_DOWNLOAD_TOTAL:
            findings.append(Finding(
                "紅", "完整性",
                f"實際下載總量超過上限 {MAX_DOWNLOAD_TOTAL} bytes，停手",
                integrity=True))
            break
        if b.get("sha") and _git_blob_sha(data) != b["sha"]:
            findings.append(Finding(
                "紅", "完整性",
                f"{rel} 下載 bytes 與 git blob sha 不一致，拒絕採用",
                integrity=True))
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if b.get("mode") == "100755":
            dest.chmod(0o755)
        got += 1
    notes.append(f"commit pin {sha[:12]}；技能子樹下載 {got}/{len(skill_blobs)} 檔")
    if got < len(skill_blobs):
        findings.append(Finding("黃", "完整性",
                                f"只下載 {got}/{len(skill_blobs)} 檔，掃描不完整不得綠燈",
                                integrity=True))
    identity = f"github:{owner.lower()}/{repo.lower()}@{skill_prefix or '.'}"
    meta["skill_prefix"] = skill_prefix
    return skill_dir, identity, meta, findings, notes, hash_entries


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
    """回傳 (records, error)。壞行或 chain 斷裂 = error（紅燈）。
    無 chain 的舊格式行標記 _chained=False，永不作 approved/ack
    基準（手寫兩行 JSON 買不到綠燈）；現有舊行皆非基準型別，
    49 支基準全有 chain，不受影響。誠實上限：hash chain 無 HMAC，
    能寫 registry 的人可整檔重算 chain——防的是順手 append 偽造，
    不是有寫入權的攻擊者。"""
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
        # 全型別守門：非 dict / 欄位型別錯一律紅燈訊息，不 crash
        if not isinstance(rec, dict):
            return records, (f"registry 第{n}行損壞（應為 JSON 物件，"
                             f"收到 {type(rec).__name__}），基準不可信")
        for field, types in (("type", str), ("identity", str),
                             ("hash", str), ("reason", str),
                             ("chain", str), ("gate_version", str),
                             ("capabilities", list),
                             ("finding_types", list)):
            if field in rec and rec[field] is not None and \
                    not isinstance(rec[field], types):
                return records, (f"registry 第{n}行損壞（欄位 {field} "
                                 f"型別錯誤），基準不可信")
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
            rec["_chained"] = True
        else:
            rec["_chained"] = False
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
                if isinstance(r, dict) and r.get("chain"):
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


def trusted(records, type_=None):
    """只認有 chain 的紀錄作基準/ack/cache digest。"""
    return [r for r in records if r.get("_chained")
            and (type_ is None or r.get("type") == type_)]


_VAGUE_ACK = {"ok", "fine", "trust me", "looks fine", "looks fine ok",
              "approved", "yes", "同意", "可以", "沒問題", "好", "確認",
              "已確認", "人工確認", "誤報", "false positive"}


def validate_ack_reason(reason):
    """ack 理由品質門檻：最低長度+非空泛詞。回傳 (ok, 說明)。
    CLI 分辨不了 ack 是人還是 agent 寫的——門檻擋的是順手一字
    ack，理由入 registry 供事後稽核，程序上仍須人決策。"""
    r = (reason or "").strip()
    if len(r) < 12:
        return False, f"ack 理由過短（{len(r)} 字，至少 12 字且須具體說明判讀依據）"
    if r.lower() in _VAGUE_ACK or len(set(r)) < 6:
        return False, "ack 理由空泛，須具體說明判讀依據（哪一條命中、為何接受）"
    return True, ""


def finding_types(findings) -> list:
    """命中類型清單（cat 集合）：ack/核准只清除清單內類型，
    新類型命中（閘門升級新偵測）必須重問。"""
    return sorted({f.cat for f in findings if f.level in ("紅", "黃")})


def ack_clears(rec, finding) -> bool:
    """ack 清除判定：綁 gate_version（舊版 ack 不清除新版命中）+
    命中類型清單（新類型重問）+ 理由合格。完整性永不清除。"""
    if finding.integrity:
        return False
    if not rec or rec.get("gate_version") != VERSION:
        return False
    if not validate_ack_reason(rec.get("reason") or
                               rec.get("ack_reason"))[0]:
        return False
    types = rec.get("finding_types")
    return isinstance(types, list) and finding.cat in types


def cache_digest(skills: dict) -> str:
    return hashlib.sha256(json.dumps(
        skills, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def registry_override_note():
    """SKILL_AUDIT_REGISTRY 覆寫必須在輸出第一行明示。"""
    env = os.environ.get("SKILL_AUDIT_REGISTRY")
    return f"（⚠ registry 環境覆寫：{env}）" if env else ""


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
MAX_SANDBOX_OUTPUT = 200000
MAX_STRACE_BYTES = 2 * 1024 * 1024


def _safe_write_name(name: str) -> str:
    """沙箱 writes 檔名過濾：敏感/誘餌樣式檔名遮罩，不回顯。"""
    base = Path(name).name
    if base in (".env", ".netrc", "id_rsa") or \
            re.search(r"(credential|secret|token|password|api[_-]?key|"
                      r"\.env\b|id_rsa|\.pem$|\.key$)", name, re.IGNORECASE) or \
            any(pat.search(name) for pat, _l in _SECRET_COMPILED):
        return str(Path(name).parent / "[敏感檔名已遮罩]") \
            if str(Path(name).parent) != "." else "[敏感檔名已遮罩]"
    return mask_secrets(name)


def _snapshot_hashes(work: Path) -> dict:
    """沙箱副本快照：只 hash 一般檔（不跟隨 symlink、不開 FIFO），
    單檔與總量有上限，特殊檔只記類型。"""
    out = {}
    total = 0
    for p in work.rglob("*"):
        rel = str(p.relative_to(work))
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            out[rel] = "symlink:" + os.readlink(p)
        elif stat.S_ISREG(st.st_mode):
            if st.st_size > MAX_FILE or total > MAX_SCAN_TOTAL:
                out[rel] = f"oversize:{st.st_size}"
                continue
            total += st.st_size
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif not stat.S_ISDIR(st.st_mode):
            out[rel] = f"special:{st.st_mode}"
    return out


def sandbox_trial(skill_dir: Path, files, fast: bool):
    notes, findings = [], []
    summary = {"scripts_run": 0, "isolation": None, "network_attempts": 0,
               "bait_touched": False, "writes": [], "subprocesses": []}
    # 測試檔不沙箱試跑（仍全掃）：跑測試套件不是技能行為，且會逾時
    scripts = [(rel, interp) for rel, _p, _d, exe, interp in files if exe
               and not rel.startswith("tests/")
               and not Path(rel).name.startswith("test_")
               and not Path(rel).name.endswith("_test.py")]
    if not scripts:
        notes.append("無可執行腳本，維持文字掃描（未試跑）")
        return notes, findings, summary
    if fast:
        findings.append(Finding("黃", "沙箱",
                                f"--fast 跳過試跑，{len(scripts)} 支腳本行為未驗證，"
                                f"燈號封頂黃", integrity=True))
        return notes, findings, summary
    backend = sandbox_backend()
    if backend is None:
        findings.append(Finding("黃", "沙箱", sandbox_cap_reason(),
                                integrity=True))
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
                                f"未試跑：{[r for r, _ in scripts[10:]]}",
                                integrity=True))
    has_strace = bool(shutil.which("strace"))
    if not has_strace:
        findings.append(Finding("黃", "沙箱",
                                "無 strace，連外/子程序未量測（不假報平安）",
                                integrity=True))
    for rel, interp in run_list:
        if interp in (None, "binary") or interp not in (
                "python3", "python", "bash", "sh", "node"):
            findings.append(Finding("黃", "沙箱",
                                    f"{rel} 直譯器 {interp or '未知'} 無法沙箱試跑，"
                                    f"行為未驗證", integrity=True))
            continue
        interp = "python3" if interp == "python" else interp
        if not shutil.which(interp):
            findings.append(Finding("黃", "沙箱",
                                    f"{rel} 需要 {interp} 但環境沒有，未試跑",
                                    integrity=True))
            continue
        with tempfile.TemporaryDirectory(prefix="skill-sandbox-") as td:
            work = Path(td) / "work"
            # 排除目錄不進沙箱副本：未掃內容不得被主腳本執行
            # symlinks=True 不跟隨：指向外面的 symlink 只複製連結本身
            shutil.copytree(skill_dir, work, symlinks=True,
                            ignore=shutil.ignore_patterns(*EXCLUDE_DIRS))
            before = _snapshot_hashes(work)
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
            # 輸出串流截斷：寫暫存檔、只讀上限，不把無上限輸出吞進記憶體
            out_path = Path(td) / "sandbox.out"
            timed_out = False
            with out_path.open("wb") as out_f:
                proc = subprocess.Popen(cmd, stdout=out_f,
                                        stderr=subprocess.STDOUT,
                                        cwd=td, stdin=subprocess.DEVNULL)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            with out_path.open("rb") as out_f:
                out = out_f.read(MAX_SANDBOX_OUTPUT).decode(errors="replace")
            summary["scripts_run"] += 1
            after = _snapshot_hashes(work)
            writes = sorted(_safe_write_name(k) for k in after
                            if before.get(k) != after[k])
            summary["writes"] += [f"{rel}→{w}" for w in writes]
            trace_text = ""
            if trace.is_file():
                with trace.open("rb") as tf:
                    trace_bytes = tf.read(MAX_STRACE_BYTES + 1)
                if len(trace_bytes) > MAX_STRACE_BYTES:
                    findings.append(Finding(
                        "黃", "沙箱",
                        f"試跑 {rel}：strace 輸出超過上限已截斷，"
                        f"連外量測不完整", integrity=True))
                    trace_bytes = trace_bytes[:MAX_STRACE_BYTES]
                trace_text = trace_bytes.decode(errors="replace")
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
                                        f"試跑 {rel}：timeout 被殺，行為未看完",
                                        integrity=True))
            notes.append(f"沙箱試跑 {rel}：連外嘗試 {len(connects)} 次；"
                         f"子程序 {sorted(set(execs)) or '無'}；寫入 {writes or '無'}；"
                         f"誘餌{'被碰' if (bait_trace or bait_out) else '未碰'}"
                         f"（未觸發≠安全）")
    return notes, findings, summary


def _scan_skill_files(files, want_domains=False):
    """唯一掃描迴圈（main/reaudit 共用）：全檔文字+AST/JS 掃描。
    回傳 (findings, solicits, domains, notes)。"""
    findings, solicits, domains, notes = [], False, {}, []
    for rel, _p, data, exe, interp in files:
        if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
            notes.append(f"{rel} 為非文字檔，未掃內容")
            continue
        text = data.decode("utf-8", errors="replace")
        for f in scan_text(rel, text, executable=exe):
            findings.append(f)
            if f.cat == "索取憑證":
                solicits = True
        suffix = Path(rel).suffix
        if suffix == ".py" or interp in ("python3", "python"):
            if any(k in text for k in ("eval", "exec", "compile", "getattr",
                                       "import", "subprocess", "system",
                                       "popen", "spawn", "pty", "map(",
                                       "partial", "vars(", "globals(")):
                findings += scan_python_ast(rel, text)
        elif suffix in (".js", ".mjs", ".ts"):
            findings += scan_js(rel, text)
        if want_domains:
            for url in URL_RE.findall(normalize(text)):
                try:
                    host = urlparse(url).hostname or ""
                except ValueError:
                    host = "(無法解析的URL)"
                domains[host] = domains.get(host, 0) + 1
    return findings, solicits, domains, notes


def reaudit(root: Path) -> int:
    """手動複審（建議排程見 SKILL.md；本工具不建排程）：掃全部已裝
    技能 + registry 核准基準對帳。hash 漂移=黃、危險能力新增=紅、
    來源 repo archived=黃、id 變更=紅。無核准基準計黃不計綠。
    與基準同 hash 且命中已 ack（理由入 registry）→ ackable 命中
    清除並標（已ack）；完整性黃（oversize 未掃等）ack 後仍封頂黃
    標「黃已接受」。增量 cache 的 digest 併入 registry chain，
    cache 被竄改（投毒）紅燈且忽略 cache 重掃；cache hit 仍合併
    當次 collect findings。快掃不跑沙箱；基準未跑沙箱計數明示。"""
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
    for r in trusted(records):
        if r.get("type") == "approved" and r.get("identity"):
            approved[r["identity"]] = r
        if r.get("type") == "ack" and r.get("identity"):
            ok, _ = validate_ack_reason(r.get("reason"))
            if ok:
                acks[(r["identity"], r.get("hash"))] = r
    # repo_id 全域查：同一 repo_id 對到不同 owner/repo = 轉讓/搶註
    repo_id_owners = {}
    for ident, base in approved.items():
        prov = base.get("provenance") or {}
        rid = base.get("repo_id") or prov.get("repo_id")
        owner_repo = None
        if ident.startswith("github:"):
            owner_repo = ident[len("github:"):].split("@")[0]
        elif prov.get("owner") not in (None, "unknown") and prov.get("repo"):
            owner_repo = f"{prov['owner']}/{prov['repo']}".lower()
        if rid and owner_repo:
            repo_id_owners.setdefault(rid, set()).add(owner_repo)
    rotsquat_ids = {rid: owners for rid, owners in repo_id_owners.items()
                    if len(owners) > 1}
    unchained = sum(1 for r in records if not r.get("_chained")
                    and r.get("type") in ("approved", "ack"))
    cache_file = reaudit_cache_path(reg)
    cache = {"gate_version": VERSION, "skills": {}}
    cache_poisoned = False
    try:
        loaded = json.loads(cache_file.read_text(encoding="utf-8"))
        if loaded.get("gate_version") == VERSION and loaded.get("skills"):
            digests = [r.get("cache_digest") for r in trusted(records)
                       if r.get("type") == "reaudit-cache"]
            if not digests or digests[-1] != cache_digest(loaded["skills"]):
                cache_poisoned = True
            else:
                cache = loaded
    except Exception:
        pass
    skill_dirs = [root] if (root / "SKILL.md").is_file() else sorted(
        d for d in root.iterdir() if d.is_dir() and (d / "SKILL.md").is_file())
    counts = {"綠": 0, "黃": 0, "紅": 0}
    split = {"完整綠": 0, "已ack綠": 0, "基準不完整黃": 0}
    lines, cache_hits = [], 0
    no_baseline = baseline_no_sandbox = provenance_unknown = 0
    baseline_incomplete = 0
    for skill_dir in skill_dirs:
        files, collect_findings, _notes, entries = collect_all(
            skill_dir, gate_files=(reg, cache_file))
        digest = content_hash(files, entries)
        identity = f"local:{skill_dir.resolve()}"
        cached = cache["skills"].get(identity)
        if cached and cached.get("hash") == digest and not cache_poisoned:
            scan_findings = [Finding(f["level"], f["cat"], f["desc"],
                                     integrity=f.get("integrity", False))
                             for f in cached["findings"]]
            caps = cached["capabilities"]
            cache_hits += 1
        else:
            scan_findings, solicits, _dom, _sn = _scan_skill_files(files)
            scan_findings += excluded_reference_findings(files, entries)
            caps = detect_capabilities(files, solicits)
            cache["skills"][identity] = {
                "hash": digest, "capabilities": caps,
                "findings": [{"level": f.level, "cat": f.cat, "desc": f.desc,
                              "integrity": f.integrity}
                             for f in scan_findings]}
        # cache hit 也合併當次 collect findings（symlink/oversize 等）
        findings = collect_findings + scan_findings
        baseline = approved.get(identity)
        ack = acks.get((identity, digest))
        markers = []
        if baseline is None:
            drift = "無核准基準"
            no_baseline += 1
            findings = findings + [Finding(
                "黃", "無核准基準", "無核准基準，不計綠；先審查建基準")]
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
        incomplete_baseline = False
        if baseline is not None:
            prov = baseline.get("provenance") or {}
            # provenance 推測值（未驗證 id）計 unknown，不冒充已驗證
            if not prov.get("owner") or prov.get("owner") == "unknown" or \
                    not (baseline.get("repo_id") or prov.get("repo_id")) or \
                    prov.get("source") in ("local-files-unverified",
                                           "not-found", "explicit-unknown"):
                provenance_unknown += 1
            has_scripts = any(exe for _r, _p, _d, exe, _i in files)
            sb = baseline.get("sandbox") or {}
            if has_scripts and not sb.get("scripts_run"):
                baseline_no_sandbox += 1
                markers.append("基準未跑沙箱")
            if baseline.get("audit_complete") is False:
                baseline_incomplete += 1
                incomplete_baseline = True
                markers.append("基準審查不完整")
                if baseline.get("hash") == digest:
                    # 不完整基準不計 headline 綠：封黃（完整性）
                    findings = findings + [Finding(
                        "黃", "完整性",
                        "核准基準審查不完整（未跑沙箱/未掃內容），"
                        "不計完整綠", integrity=True)]
        reds = [f for f in findings if f.level == "紅"]
        yellows = [f for f in findings if f.level == "黃"]
        cleared_count = 0
        if baseline and baseline.get("hash") == digest and (reds or yellows):
            # ack 綁 gate_version+類型；已核准黃（approved 類型清單，
            # 同 gate_version）reaudit 不永黃。完整性永不清除。
            def _cleared(f):
                if ack and ack_clears(ack, f):
                    return True
                return (not f.integrity
                        and baseline.get("gate_version") == VERSION
                        and isinstance(baseline.get("finding_types"), list)
                        and f.cat in baseline["finding_types"]
                        and (f.level == "黃" or ack))
            cleared = [f for f in reds + yellows if _cleared(f)]
            cleared_count = len(cleared)
            reds = [f for f in reds if not _cleared(f)]
            yellows = [f for f in yellows if not _cleared(f)]
            if cleared:
                markers.append(f"已ack {len(cleared)} 條")
            if yellows and any(f.integrity for f in yellows):
                markers.append("黃已接受（審查不完整）")
        light = "紅" if reds else ("黃" if yellows else "綠")
        counts[light] += 1
        if light == "綠" and cleared_count:
            split["已ack綠"] += 1
        elif light == "綠":
            split["完整綠"] += 1
        if light == "黃" and incomplete_baseline:
            split["基準不完整黃"] += 1
        icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
        top = (reds + yellows)[0] if (reds or yellows) else None
        lines.append(f"{icon} {skill_dir.name}：{drift}"
                     + ("（" + "；".join(markers) + "）" if markers else "")
                     + (f"；{top}" if top else ""))
    if cache_poisoned:
        counts["紅"] += 1
        lines.append("🔴 reaudit-cache.json digest 與 registry chain "
                     "不一致（cache 投毒或損壞），已忽略 cache 重掃，停手檢查")
    try:
        cache_file.write_text(json.dumps(cache, ensure_ascii=False),
                              encoding="utf-8")
        cache_file.chmod(0o600)
    except OSError:
        pass
    # 來源 repo 對帳：github 基準 + 有 provenance id 的本地基準
    repo_lines = []
    reconcile = {}
    for identity, base in approved.items():
        if identity.startswith("github:"):
            owner_repo = identity[len("github:"):].split("@")[0]
            if "/" in owner_repo:
                reconcile[owner_repo] = base
        else:
            prov = base.get("provenance") or {}
            if prov.get("owner") not in (None, "unknown") and \
                    prov.get("repo") and prov.get("repo_id"):
                reconcile[f"{prov['owner']}/{prov['repo']}"] = {
                    **base, "repo_id": prov["repo_id"],
                    "owner_id": prov.get("owner_id")}
    for owner_repo, base in sorted(reconcile.items()):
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
    for rid, owners in sorted(rotsquat_ids.items()):
        counts["紅"] += 1
        repo_lines.append(
            f"🔴 repo_id {rid} 全域對到多個 owner/repo "
            f"{sorted(owners)}（轉讓/搶註疑慮），停手確認")
    elapsed = time.monotonic() - started
    print(f"定期複審{registry_override_note()}：{root} 共 {len(skill_dirs)} 支"
          f"已裝技能（快掃，未跑沙箱；閘門 v{VERSION}；增量命中 "
          f"{cache_hits} 支；耗時 {elapsed:.1f} 秒）")
    for ln in lines:
        print(f"  {ln}")
    if repo_lines:
        print("來源 repo 對帳：")
        for ln in repo_lines:
            print(f"  {ln}")
    print(f"摘要：綠 {counts['綠']}／黃 {counts['黃']}／紅 {counts['紅']}"
          f"（完整綠 {split['完整綠']}／已ack綠 {split['已ack綠']}／"
          f"基準不完整黃 {split['基準不完整黃']}／"
          f"無基準 {no_baseline}／基準未跑沙箱 {baseline_no_sandbox}／"
          f"基準審查不完整 {baseline_incomplete}／"
          f"provenance unknown {provenance_unknown}"
          + (f"／無chain基準行忽略 {unchained}" if unchained else "") + "）")
    append_registry(reg, {
        "type": "reaudit-cache", "cache_digest": cache_digest(cache["skills"]),
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "gate_version": VERSION})
    append_registry(reg, {
        "type": "reaudit", "identity": f"reaudit:{root.resolve()}",
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "counts": counts, "skills": len(skill_dirs),
        "gate_version": VERSION, "elapsed_sec": round(elapsed, 2),
        "cache_hits": cache_hits, "no_baseline": no_baseline,
        "baseline_no_sandbox": baseline_no_sandbox,
        "baseline_incomplete": baseline_incomplete,
        "provenance_unknown": provenance_unknown,
        "cache_poisoned": cache_poisoned})
    print(f"紀錄：{reg}（reaudit 已記）")
    if counts["紅"]:
        return 20
    if counts["黃"]:
        return 10
    return 0


class _GateArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(f"🔴 紅燈：參數錯誤（{message}），停手。")
        print("用法：skill_check.py <URL或路徑> [--fast] "
              "[--approve | --install-to DIR] [--ack 理由] "
              "[--provenance owner/repo|unknown]")
        print("      skill_check.py --reaudit [已裝技能目錄]")
        raise SystemExit(30)


def main() -> int:
    ap = _GateArgumentParser(add_help=True, description="技能安全審查閘門")
    ap.add_argument("source", nargs="?", help="GitHub URL 或本地路徑")
    ap.add_argument("--fast", action="store_true")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--approve", action="store_true")
    mode.add_argument("--install-to", dest="install_to")
    mode.add_argument("--reaudit", nargs="?", const="", default=None,
                      metavar="DIR")
    ap.add_argument("--ack", dest="ack_reason")
    ap.add_argument("--provenance", dest="provenance_arg")
    ns = ap.parse_args()
    fast, approve = ns.fast, ns.approve
    ack_reason, install_to, provenance_arg = \
        ns.ack_reason, ns.install_to, ns.provenance_arg
    if ns.reaudit is not None:
        if ns.source or fast or ack_reason or provenance_arg:
            ap.error("--reaudit 不可與來源/--fast/--ack/--provenance 併用")
        if ns.reaudit:
            root = Path(ns.reaudit).expanduser().resolve()
        elif os.environ.get("SKILL_AUDIT_INSTALLED_DIR"):
            root = Path(os.environ["SKILL_AUDIT_INSTALLED_DIR"]).expanduser()
        elif (Path.home() / "workspace/custom-skills").is_dir():
            root = Path.home() / "workspace/custom-skills"
        else:
            root = Path.cwd()
        return reaudit(root)
    if not ns.source:
        ap.error("缺少來源（GitHub URL 或本地路徑）")
    args = [ns.source]
    source = args[0]
    findings: list[Finding] = []
    notes: list[str] = []
    meta: dict = {}
    tmp_ctx = None
    download_entries = []
    if source.startswith(("http://", "https://")):
        u = urlparse(source)
        if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
            print(f"🔴 紅燈：只接受 https 的 GitHub 連結（收到 {u.hostname}），停手。")
            return 20
        tmp_ctx = tempfile.TemporaryDirectory(prefix="skill-check-")
        try:
            (skill_dir, identity, meta, dl_findings, dl_notes,
             download_entries) = download_github(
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

    reg_early = registry_path()
    files, collect_findings, collect_notes, entries = collect_all(
        skill_dir, gate_files=(reg_early, reaudit_cache_path(reg_early)))
    entries = entries + download_entries
    findings += collect_findings
    notes += collect_notes
    findings += excluded_reference_findings(files, entries)
    if not any(rel == "SKILL.md" for rel, *_ in files):
        print("🔴 紅燈：技能目錄缺 SKILL.md 或無法讀取，停手。")
        return 20
    # 全檔掃描（唯一掃描迴圈，與 reaudit 共用）
    scan_findings, solicits, domains, scan_notes = _scan_skill_files(
        files, want_domains=True)
    findings += scan_findings
    notes += scan_notes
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
    digest = content_hash(files, entries)
    caps = detect_capabilities(files, solicits)
    # 能力下限：連外＋索取憑證同現至少黃
    if "連外" in caps and "索取憑證" in caps:
        findings.append(Finding("黃", "能力組合",
                                "同時具備連外與索取憑證能力，須確認金鑰去向"))
    # 沙箱
    sb_notes, sb_findings, sandbox_summary = sandbox_trial(skill_dir, files, fast)
    notes += sb_notes
    findings += sb_findings

    # provenance：本地基準來源記錄。--provenance owner/repo 查 id；
    # --provenance unknown 明標未知；未給則從檔案內 github 連結推測
    # （標未驗證，id unknown）；查不到明標 unknown，不編造。
    if identity.startswith("github:"):
        provenance = {"owner": meta.get("owner"), "repo": meta.get("repo"),
                      "repo_id": meta.get("repo_id"),
                      "owner_id": meta.get("owner_id"), "source": "github-url"}
    elif provenance_arg == "unknown":
        provenance = {"owner": "unknown", "repo": "unknown",
                      "repo_id": None, "owner_id": None,
                      "source": "explicit-unknown"}
    elif provenance_arg and "/" in provenance_arg:
        p_owner, p_repo = provenance_arg.split("/", 1)
        provenance = {"owner": p_owner, "repo": p_repo, "repo_id": None,
                      "owner_id": None, "source": "cli"}
        try:
            pm = fetch_json(f"{github_api_base()}/repos/{p_owner}/{p_repo}")
            provenance.update({
                "repo_id": pm.get("id"),
                "owner_id": (pm.get("owner") or {}).get("id"),
                "archived": bool(pm.get("archived"))})
            if pm.get("archived"):
                findings.append(Finding("黃", "archived",
                                        "provenance 來源 repo 已封存"))
        except Exception as e:
            findings.append(Finding(
                "黃", "完整性",
                f"provenance repo 查詢失敗（{e}），id 未驗證",
                integrity=True))
    else:
        gh_counts = {}
        for rel, _p, data, exe, _i in files:
            if Path(rel).suffix not in TEXT_SUFFIXES and not exe:
                continue
            text = data.decode("utf-8", errors="replace")
            for m in re.finditer(
                    r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", text):
                o, r = m.group(1), m.group(2).removesuffix(".git")
                if o in ("example", "your-org", "owner") or r in ("repo",):
                    continue
                gh_counts[(o, r)] = gh_counts.get((o, r), 0) + 1
        if gh_counts:
            (o, r), _n = max(gh_counts.items(), key=lambda kv: kv[1])
            provenance = {"owner": o, "repo": r, "repo_id": None,
                          "owner_id": None,
                          "source": "local-files-unverified"}
        else:
            provenance = {"owner": "unknown", "repo": "unknown",
                          "repo_id": None, "owner_id": None,
                          "source": "not-found"}
    notes.append(f"provenance：{provenance['owner']}/{provenance['repo']}"
                 f"（id {provenance.get('repo_id') or 'unknown'}，"
                 f"{provenance['source']}）")

    # registry 基準：只認有 chain 的 approved；seen 不推進基準
    reg = registry_path()
    records, reg_error = read_registry(reg)
    if reg_error:
        findings.append(Finding("紅", "registry", reg_error))
    approved = [r for r in trusted(records, "approved")
                if r.get("identity") == identity]
    baseline = approved[-1] if approved else None
    ack_records = [r for r in trusted(records, "ack")
                   if r.get("identity") == identity
                   and r.get("hash") == digest
                   and validate_ack_reason(r.get("reason"))[0]]
    acked = bool(ack_records)
    unchained = sum(1 for r in records if not r.get("_chained")
                    and r.get("type") in ("approved", "ack"))
    if unchained:
        notes.append(f"registry 有 {unchained} 條無 chain 的 approved/ack "
                     f"行，已忽略不作基準")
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
    # rotsquat 全域查：repo_id 對到不同 owner/repo 的核准基準即紅
    cur_repo_id = meta.get("repo_id") or provenance.get("repo_id")
    cur_owner_repo = None
    if identity.startswith("github:"):
        cur_owner_repo = identity[len("github:"):].split("@")[0]
    elif provenance.get("owner") not in (None, "unknown"):
        cur_owner_repo = f"{provenance['owner']}/{provenance['repo']}".lower()
    if cur_repo_id and cur_owner_repo:
        for r in trusted(records, "approved"):
            prov_r = r.get("provenance") or {}
            rid = r.get("repo_id") or prov_r.get("repo_id")
            if rid != cur_repo_id:
                continue
            other = None
            if str(r.get("identity", "")).startswith("github:"):
                other = r["identity"][len("github:"):].split("@")[0]
            elif prov_r.get("owner") not in (None, "unknown") and prov_r.get("repo"):
                other = f"{prov_r['owner']}/{prov_r['repo']}".lower()
            if other and other != cur_owner_repo:
                findings.append(Finding(
                    "紅", "rotsquatting",
                    f"repo_id {cur_repo_id} 全域對到不同 owner/repo "
                    f"{other}（轉讓/搶註疑慮），停手確認"))
                break

    reds = [f for f in findings if f.level == "紅"]
    yellows = [f for f in findings if f.level == "黃"]
    baseline_match = bool(baseline and baseline.get("hash") == digest)
    # ack 分級：先前 ack（同 hash、基準一致、理由合格）只清 ackable
    # 命中；完整性黃永遠封頂黃。ack 本次呼叫不改變本次燈號（紅燈
    # 兩段式：先 ack 建基準、下一跑才綠/可安裝）。
    ack_ok, ack_why = validate_ack_reason(ack_reason) if ack_reason \
        else (False, "")
    ack_invalid = bool(ack_reason) and not ack_ok
    def _prior_clears(f):
        if not baseline_match or f.integrity:
            return False
        if any(ack_clears(r, f) for r in ack_records):
            return True
        # 已核准黃同 gate_version+類型清單：不永黃（紅仍須 ack）
        return (f.level == "黃" and baseline is not None
                and baseline.get("gate_version") == VERSION
                and isinstance(baseline.get("finding_types"), list)
                and f.cat in baseline["finding_types"])
    eff_reds = [f for f in reds if not _prior_clears(f)]
    eff_yellows = [f for f in yellows if not _prior_clears(f)]
    light = "紅" if eff_reds else ("黃" if eff_yellows else "綠")
    cleared = (len(reds) - len(eff_reds)) + (len(yellows) - len(eff_yellows))
    integrity_yellows = [f for f in eff_yellows if f.integrity]
    sandbox_incomplete = any(f.cat == "沙箱" and f.integrity
                             for f in integrity_yellows)
    markers = []
    if cleared:
        markers.append("已ack")
        notes.append("命中項目已有 --ack 紀錄（同 hash、理由入 registry），"
                     "不再重問；hash 一變 ack 失效")
    if integrity_yellows and (acked or ack_ok) and light == "黃":
        markers.append("黃已接受" + ("，未跑沙箱" if sandbox_incomplete
                                     else "，審查不完整"))
    elif sandbox_incomplete:
        markers.append("未跑沙箱")
    if ack_invalid:
        notes.append(f"ack 理由拒絕：{ack_why}；未記錄 ack、不核准不安裝")
    unscanned = [e for e in entries if e["kind"] in
                 ("binary", "oversize", "unscanned", "special")]
    excluded_exe_entries = [e for e in entries
                            if e["kind"] == "excluded" and e.get("exe")]
    if unscanned:
        markers.append(f"含未掃項目 {len(unscanned)}（二進位/oversize/特殊檔）")
    if excluded_exe_entries:
        markers.append(f"排除目錄含未掃可執行 {len(excluded_exe_entries)} 支")
    # 掃描/下載不完整（非 oversize/沙箱）不得建基準或安裝
    scan_incomplete = any(f.integrity and f.cat in ("完整性", "檔案總量")
                          for f in findings)
    audit_complete = not any(f.integrity for f in findings)

    now = datetime.now().astimezone().isoformat(timespec="seconds")
    masked_ack = mask_secrets(ack_reason) if ack_reason else None
    base_rec = {"identity": identity, "source": source, "hash": digest,
                "light": light, "date": now, "name": name,
                "capabilities": caps, "sandbox": sandbox_summary,
                "commit_sha": meta.get("commit_sha"),
                "repo_id": meta.get("repo_id"), "owner_id": meta.get("owner_id"),
                "provenance": provenance, "audit_complete": audit_complete,
                "finding_types": finding_types(findings),
                "gate_version": VERSION}
    append_registry(reg, {**base_rec, "type": "seen"})

    installed_note = None
    # ack 記錄（去重+遮罩）：同 identity/hash/理由/類型/版本不重複入庫
    ack_recorded = False
    if ack_ok and (reds or yellows):
        dup = any(r.get("reason") == masked_ack
                  and r.get("gate_version") == VERSION
                  and r.get("finding_types") == base_rec["finding_types"]
                  for r in ack_records)
        if not dup:
            append_registry(reg, {**base_rec, "type": "ack",
                                  "reason": masked_ack})
            ack_recorded = True
        installed_note = (f"已記錄 ack 理由：{masked_ack}（同 hash、"
                          f"同命中類型不再重問）" if ack_recorded else
                          "相同 ack 已存在，去重不重複記錄。")
    needs_ack = light in ("紅", "黃") and not cleared
    prior_ack_ok = bool(ack_records) and cleared > 0 or \
        (baseline_match and acked and light == "黃"
         and all(f.integrity for f in eff_yellows))
    if ack_invalid and (approve or install_to or ack_reason):
        installed_note = f"ack 理由拒絕（{ack_why}），不核准、不安裝。"
    elif scan_incomplete and (approve or install_to):
        installed_note = "掃描/下載不完整，拒絕建基準與安裝（先補齊審查）。"
    elif install_to and needs_ack and not prior_ack_ok:
        # 紅/黃同呼叫 ack 只建基準不落地（兩段式）；無 ack 拒裝
        if ack_ok:
            append_registry(reg, {**base_rec, "type": "approved",
                                  "ack_reason": masked_ack})
            installed_note = (f"{light}燈已 ack 並建基準，本次不落地；"
                              f"下一跑確認後再 --install-to。")
        else:
            installed_note = (f"{light}燈不核准、不安裝（先 --ack 具體理由"
                              f"建基準，下一跑再安裝；黃燈亦需 ack）。")
    elif install_to:
        dest = Path(install_to).expanduser().resolve()
        unlandable = [e for e in entries
                      if e["kind"] in ("symlink", "submodule", "special")
                      or (e["kind"] in ("oversize", "unscanned", "binary")
                          and not e.get("path"))]
        if dest.exists() and any(dest.iterdir()):
            installed_note = f"安裝目標 {dest} 非空，拒絕覆寫。"
            light = "黃" if light == "綠" else light
        elif unlandable:
            installed_note = (f"含無法落地項目 {[e['rel'] for e in unlandable]}"
                              f"（symlink/submodule/特殊檔/未下載），拒絕安裝。")
            light = "黃" if light == "綠" else light
        else:
            dest.mkdir(parents=True, exist_ok=True)
            for rel, _p, data, exe, _i in files:
                out = dest / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
                try:
                    mode = _p.lstat().st_mode & 0o777
                except Exception:
                    mode = 0o755 if exe else 0o644
                out.chmod(mode)
            for e in entries:
                if e["kind"] in ("oversize", "unscanned", "binary") \
                        and e.get("path"):
                    out = dest / e["rel"]
                    out.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(e["path"], out)
                    out.chmod(e.get("mode") or 0o644)
            inst_files, _, _, inst_entries = collect_all(dest)
            landed_hash = content_hash(inst_files, inst_entries)
            expected = content_hash(
                files, [e for e in entries if e["kind"] != "excluded"])
            if landed_hash == expected:
                append_registry(reg, {**base_rec, "type": "approved",
                                      "ack_reason": masked_ack if ack_ok else None,
                                      "installed_to": str(dest)})
                # 落地後以安裝路徑身分補記 approved（hash 以落地內容），
                # reaudit 安裝目錄對得到基準
                append_registry(reg, {
                    **base_rec, "type": "approved",
                    "identity": f"local:{dest}", "hash": landed_hash,
                    "ack_reason": masked_ack if ack_ok else
                    (ack_records[-1].get("reason") if ack_records else None),
                    "installed_from": identity})
                if ack_records and not ack_ok:
                    # 安裝身分同步 ack，讓 reaudit 已ack 綠/黃已接受
                    append_registry(reg, {
                        **base_rec, "type": "ack",
                        "identity": f"local:{dest}", "hash": landed_hash,
                        "reason": ack_records[-1].get("reason")})
                installed_note = (f"已落地已審 bytes 到 {dest}，裝後 hash 對帳一致"
                                  f"（排除目錄不落地），核准基準已推進"
                                  f"（含安裝路徑身分基準）。")
            else:
                installed_note = "裝後 hash 對帳不一致！基準未推進，人工檢查。"
                light = "紅"
    elif approve:
        if needs_ack and not ack_ok and not prior_ack_ok:
            installed_note = (f"{light}燈不核准（黃/紅燈核准需 --ack 具體理由，"
                              f"理由入 registry；完整性黃 ack 後仍封頂黃）。")
        else:
            append_registry(reg, {**base_rec, "type": "approved",
                                  "ack_reason": masked_ack if ack_ok else None})
            installed_note = ("已記錄核准（人工覆寫，ack 理由入 registry），基準推進到本次 hash。"
                              if light in ("紅", "黃") else
                              "已記錄核准，基準推進到本次 hash。")
    elif ack_ok and (reds or yellows) and not scan_incomplete:
        # ack-alone 自動建基準（文件對齊）：下一跑同 hash/類型才清除
        append_registry(reg, {**base_rec, "type": "approved",
                              "ack_reason": masked_ack})
        installed_note = ((installed_note + " ") if installed_note else "") + \
            "ack 已自動建核准基準；下一跑確認（紅/黃兩段式，本次燈號不變）。"

    icon = {"綠": "🟢", "黃": "🟡", "紅": "🔴"}[light]
    action = {"綠": "可裝已審的這一份（--install-to 落地，勿重新下載 latest）",
              "黃": "先講清風險再裝", "紅": "停手問人，不安裝"}[light]
    marker_text = ("（" + "；".join(markers) + "）") if markers else ""
    print(f"{icon} {light}燈{marker_text}：{name} — {action}"
          f"（閘門 v{VERSION}）{registry_override_note()}")
    print(f"身分：{identity}" + (f" @ {meta['commit_sha'][:12]}"
                                 if meta.get("commit_sha") else ""))
    print(f"hash：sha256:{digest[:16]}…（完整值已記入 registry）")
    print(f"能力清單：{'、'.join(caps) if caps else '無（純文字技能）'}")
    if not entries and audit_complete:
        print(f"檔案：{len(files)} 檔全掃，腳本 {len(scripts)} 支")
    else:
        print(f"檔案：{len(files)} 檔已掃，腳本 {len(scripts)} 支，"
              f"未掃/hash-only 項目 {len(entries)}"
              f"（排除目錄/oversize/symlink/二進位/特殊檔）")
    for n in notes:
        print(f"備註：{n}")
    shown = eff_reds + eff_yellows
    if shown:
        print("命中摘要：")
        for f in shown[:20]:
            print(f"  - {f}")
        if len(shown) > 20:
            print(f"  - …其餘 {len(shown) - 20} 條略（總計 {len(shown)} 條）")
    else:
        print("命中摘要：無未 ack 紅黃命中"
              + ("（已ack 命中見備註）" if cleared else
                 "（綠=未命中已知 pattern 且審查完整）") + "。")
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
