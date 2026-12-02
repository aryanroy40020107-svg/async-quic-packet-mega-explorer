#!/usr/bin/env python3
import difflib
import html
import json
import os
import pathlib
import re
import sys
from collections import defaultdict

VERSION_META = [
    # --- 1. SCAPY (5 Milestones: 2.1 -> 2.2 -> 2.4 -> 2.5 -> Latest) ---
    {
        "tag": "scapy-2.1",
        "era": "Scapy Step 1 (2010 Birth): Metaclass Packet/Field & Raw BPF Sockets",
        "notes": "Original metaclass-driven binary Packet/Field definitions and raw PF_PACKET/BPF socket capture.",
        "repo_label": "secdev/scapy",
        "start_files": ["scapy/packet.py", "scapy/fields.py", "scapy/layers/inet.py", "scapy/supersocket.py"]
    },
    {
        "tag": "scapy-2.2",
        "era": "Scapy Step 2 (2013): SuperSocket Layering, PCAP & L2/L3/L4 Dissectors",
        "notes": "Expanded Ethernet/IP/TCP/UDP protocol stacking, PCAP stream readers, and routing table integration.",
        "repo_label": "secdev/scapy",
        "start_files": ["scapy/packet.py", "scapy/fields.py", "scapy/layers/l2.py", "scapy/layers/inet.py"]
    },
    {
        "tag": "scapy-2.4",
        "era": "Scapy Step 3 (2018 Breakthrough): Python 3 Port, Automaton & TLS Dissector",
        "notes": "Unified Python 2/3 binary dissector, stateful Automaton engine, and full TLS/SSL handshake dissection.",
        "repo_label": "secdev/scapy",
        "start_files": ["scapy/packet.py", "scapy/fields.py", "scapy/layers/inet.py", "scapy/automaton.py", "scapy/arch/linux.py"]
    },
    {
        "tag": "scapy-2.5",
        "era": "Scapy Step 4 (2023): Npcap / AF_PACKET Ring Buffers & HTTP/2 Layers",
        "notes": "High-speed Windows Npcap and Linux AF_PACKET sockets with HTTP/2, SMB2, and Kerberos protocol layers.",
        "repo_label": "secdev/scapy",
        "start_files": ["scapy/packet.py", "scapy/fields.py", "scapy/layers/inet.py", "scapy/layers/inet6.py", "scapy/arch/linux.py"]
    },
    {
        "tag": "scapy-latest",
        "era": "Scapy Step 5 (Modern): Zero-Copy Dissectors, IPv6, QUIC & 802.11",
        "notes": "Modernized zero-copy packet assembly/dissection, Linux AF_PACKET / BPF filters, and QUIC/802.11 layers.",
        "repo_label": "secdev/scapy",
        "start_files": ["scapy/packet.py", "scapy/fields.py", "scapy/layers/inet.py", "scapy/layers/inet6.py", "scapy/arch/linux.py"]
    },
    # --- 2. AIOHTTP (5 Milestones: 0.18 -> 1.0 -> 2.0 -> 3.0 -> Latest) ---
    {
        "tag": "aiohttp-0.18",
        "era": "aiohttp Step 1 (2015 Birth): PEP 3156 yield-from Coroutine HTTP",
        "notes": "Early asyncio HTTP client/server using @asyncio.coroutine and pure-Python incremental HTTP/1.1 parser.",
        "repo_label": "aio-libs/aiohttp",
        "start_files": ["aiohttp/client.py", "aiohttp/connector.py", "aiohttp/protocol.py", "aiohttp/web.py"]
    },
    {
        "tag": "aiohttp-1.0",
        "era": "aiohttp Step 2 (2016): 1.0 Stable StreamReader & Web Router",
        "notes": "Stabilized TCPConnector session pooling, streaming StreamReader, and web.Application URL dispatcher.",
        "repo_label": "aio-libs/aiohttp",
        "start_files": ["aiohttp/client.py", "aiohttp/connector.py", "aiohttp/web.py", "aiohttp/streams.py"]
    },
    {
        "tag": "aiohttp-2.0",
        "era": "aiohttp Step 3 (2017): ClientSession Pool & Middleware Redesign",
        "notes": "Overhauled ClientSession lifecycle, cookie jars, connection pool limits, and async web middlewares.",
        "repo_label": "aio-libs/aiohttp",
        "start_files": ["aiohttp/client.py", "aiohttp/connector.py", "aiohttp/web_app.py", "aiohttp/streams.py"]
    },
    {
        "tag": "aiohttp-3.0",
        "era": "aiohttp Step 4 (2018 Breakthrough): Native async/await & C HTTP Parser",
        "notes": "Rewritten for native async/await with Cython/C HTTP parser acceleration and FlowControlDataQueue.",
        "repo_label": "aio-libs/aiohttp",
        "start_files": ["aiohttp/client.py", "aiohttp/connector.py", "aiohttp/http_parser.py", "aiohttp/web_app.py", "aiohttp/streams.py"]
    },
    {
        "tag": "aiohttp-latest",
        "era": "aiohttp Step 5 (Modern): C llhttp State Machine & Zero-Copy Streams",
        "notes": "High-throughput async HTTP client/server backed by Node.js's C llhttp state machine and zero-copy readers.",
        "repo_label": "aio-libs/aiohttp",
        "start_files": ["aiohttp/client.py", "aiohttp/connector.py", "aiohttp/http_parser.py", "aiohttp/web_app.py", "aiohttp/streams.py"]
    },
    # --- 3. WEBSOCKETS (4 Milestones: 3.0 -> 8.0 -> 10.0 -> Latest) ---
    {
        "tag": "websockets-3.0",
        "era": "websockets Step 1 (2016 Birth): Asyncio RFC 6455 Binary Framing",
        "notes": "Clean coroutine-based WebSocket client/server framing, XOR masking, and ping/pong keepalive protocol.",
        "repo_label": "python-websockets/websockets",
        "start_files": ["websockets/protocol.py", "websockets/framing.py", "websockets/handshake.py"]
    },
    {
        "tag": "websockets-8.0",
        "era": "websockets Step 2 (2019): Async Iteration & Flow-Control Backpressure",
        "notes": "Added async-for message streaming, bounded write buffers, and RFC 7692 permessage-deflate compression.",
        "repo_label": "python-websockets/websockets",
        "start_files": ["src/websockets/protocol.py", "src/websockets/framing.py", "src/websockets/handshake.py"]
    },
    {
        "tag": "websockets-10.0",
        "era": "websockets Step 3 (2021 Breakthrough): Sans-I/O Core & C XOR Masking",
        "notes": "Decoupled pure Sans-I/O RFC 6455 state machine (ClientProtocol/ServerProtocol) from socket I/O with C masking.",
        "repo_label": "python-websockets/websockets",
        "start_files": ["src/websockets/protocol.py", "src/websockets/frames.py", "src/websockets/client.py", "src/websockets/server.py"]
    },
    {
        "tag": "websockets-latest",
        "era": "websockets Step 4 (Modern): Unified Sans-I/O, Asyncio & Threading Cores",
        "notes": "Modern Sans-I/O RFC 6455 protocol engine powering both asyncio and synchronous multi-threaded WebSockets.",
        "repo_label": "python-websockets/websockets",
        "start_files": ["src/websockets/protocol.py", "src/websockets/frames.py", "src/websockets/asyncio/connection.py"]
    },
    # --- 4. AIOQUIC (4 Milestones: 0.8.0 -> 0.9.0 -> 0.9.20 -> Latest) ---
    {
        "tag": "aioquic-0.8.0",
        "era": "aioquic Step 1 (2020 Birth): IETF QUIC Drafts & 0-RTT TLS 1.3",
        "notes": "Sans-I/O QUIC state machine implementing 0-RTT/1-RTT TLS 1.3 handshake, packet number spaces, and stream mux.",
        "repo_label": "aiortc/aioquic",
        "start_files": ["src/aioquic/quic/connection.py", "src/aioquic/quic/packet.py", "src/aioquic/quic/recovery.py", "src/aioquic/tls.py"]
    },
    {
        "tag": "aioquic-0.9.0",
        "era": "aioquic Step 2 (2020): QUIC v1 Wire Format & QPACK Dynamic Tables",
        "notes": "Adopted QUIC v1 invariants, AEAD header protection, and HTTP/3 QPACK encoder/decoder dynamic tables.",
        "repo_label": "aiortc/aioquic",
        "start_files": ["src/aioquic/quic/connection.py", "src/aioquic/quic/packet.py", "src/aioquic/tls.py", "src/aioquic/h3/connection.py"]
    },
    {
        "tag": "aioquic-0.9.20",
        "era": "aioquic Step 3 (2022 Breakthrough): RFC 9000 QUIC & RFC 9114 HTTP/3",
        "notes": "Stabilized RFC 9000 QUIC wire format, connection ID migration, and RFC 9114 HTTP/3 framing.",
        "repo_label": "aiortc/aioquic",
        "start_files": ["src/aioquic/quic/connection.py", "src/aioquic/quic/recovery.py", "src/aioquic/tls.py", "src/aioquic/h3/connection.py"]
    },
    {
        "tag": "aioquic-latest",
        "era": "aioquic Step 4 (Modern): Production RFC 9000 QUIC & Loss Recovery",
        "notes": "Modern RFC 9000 QUIC transport, ACK loss recovery, congestion window control, and HTTP/3 QPACK framing.",
        "repo_label": "aiortc/aioquic",
        "start_files": ["src/aioquic/quic/connection.py", "src/aioquic/quic/packet.py", "src/aioquic/quic/recovery.py", "src/aioquic/tls.py", "src/aioquic/h3/connection.py"]
    },
]

MACHINE_HOTSPOTS = [
    ("aioquic-latest", "src/aioquic/quic/connection.py", "RFC 9000 QUIC encrypted UDP state machine, stream mux & 0-RTT key derivation"),
    ("aioquic-latest", "src/aioquic/quic/recovery.py", "QUIC ACK-based loss detection, RTT estimator & congestion window controller"),
    ("aioquic-latest", "src/aioquic/tls.py", "TLS 1.3 handshake state machine & AEAD packet header protection"),
    ("scapy-latest", "scapy/arch/linux.py", "Linux raw AF_PACKET / PF_PACKET socket & BPF kernel filter attachment"),
    ("aiohttp-latest", "aiohttp/http_parser.py", "Cython/C llhttp incremental HTTP/1.1 header & chunked body parser"),
    ("websockets-latest", "src/websockets/frames.py", "RFC 6455 binary WebSocket frame serializer & XOR masking kernel"),
]

VERSIONS = [v["tag"] for v in VERSION_META]
VALID_EXTS = (".py", ".pyx", ".c", ".h")
SKIP_DIRS = {".git", "test", "tests", "doc", "docs", "examples", "vendor"}

IGNORE_WORDS = {
    "if", "else", "elif", "for", "while", "try", "except", "finally", "with",
    "break", "continue", "return", "yield", "raise", "assert", "del", "global",
    "nonlocal", "lambda", "def", "cdef", "cpdef", "class", "import", "cimport",
    "from", "as", "pass", "None", "True", "False", "self", "cls", "and", "or",
    "not", "in", "is", "int", "str", "bytes", "list", "dict", "set", "tuple",
    "bool", "float", "object"
}

CORE_PRIMITIVES = {
    "QuicConnection", "QuicStream", "QuicPacketRecovery", "Context", "H3Connection",
    "Packet", "Field", "SuperSocket", "Ether", "IP", "TCP", "UDP",
    "ClientSession", "TCPConnector", "BaseConnector", "StreamReader", "Application",
    "Protocol", "Frame", "ClientProtocol", "ServerProtocol"
}

PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?(?:def|cdef|cpdef|class)\s+([a-zA-Z_]\w*)")
ARCH_IFDEF_RE = re.compile(r"^\s*(?:if|elif)\b.*(?:LINUX|BSD|WINDOWS|AF_PACKET|SO_ATTACH_FILTER|sys\.platform)")
IMPORT_RE = re.compile(r"^(\s*(?:from|import)\s+)((?:scapy|aiohttp|websockets|aioquic)(?:\.[a-zA-Z0-9_]+)+)")


def scan_dir(base_dir: pathlib.Path):
    files = {}
    if not base_dir.exists():
        return files
    for root, dirs, filenames in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in filenames:
            if fname.endswith(VALID_EXTS) and not fname.startswith("test_"):
                full_path = pathlib.Path(root) / fname
                rel_path = full_path.relative_to(base_dir).as_posix()
                files[rel_path] = full_path.read_text(encoding="utf-8", errors="replace")
    return files


def index_version(files: dict):
    defs = defaultdict(list)
    tooltips = {}
    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            m = PY_DEF_RE.match(line)
            if m and m.group(1) not in IGNORE_WORDS:
                sym = m.group(1)
                defs[sym].append([path, idx])
                tooltips.setdefault(sym, line.strip()[:120])

    known = set(defs.keys())
    def_locs = {tuple(loc) for locs in defs.values() for loc in locs}
    refs = defaultdict(list)

    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            code_part = line.split("#")[0]
            for m in re.finditer(r"\b([a-zA-Z_]\w*)\b", code_part):
                w = m.group(1)
                if w in known and len(refs[w]) < 250 and (path, idx) not in def_locs:
                    refs[w].append([path, idx])

    xref = {sym: {"defs": defs[sym][:35], "refs": refs[sym]} for sym in known}
    return xref, tooltips


def resolve_import(mod_dotted: str, all_paths: set):
    rel = mod_dotted.replace(".", "/")
    for cand in (f"src/{rel}.py", f"src/{rel}/__init__.py", f"{rel}.py", f"{rel}/__init__.py"):
        if cand in all_paths:
            return cand
    return None


def compute_added_lines(prev_text: str | None, cur_text: str) -> set:
    if not prev_text:
        return set()
    added = set()
    matcher = difflib.SequenceMatcher(None, prev_text.splitlines(), cur_text.splitlines(), autojunk=False)
    for tag, _, _, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
    return added


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{tag} — {path}</title>
<style>
  body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0d1117; color: #c9d1d9; display: flex; flex-direction: column; height: 100vh; }}
  header {{ background: #161b22; padding: 10px 16px; border-bottom: 1px solid #30363d; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
  select, button, input {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 4px 10px; cursor: pointer; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 6px; padding: 6px 16px; background: #161b22; border-bottom: 1px solid #30363d; }}
  .pill {{ background: #1f6feb22; color: #58a6ff; padding: 2px 8px; border-radius: 12px; font-size: 12px; text-decoration: none; }}
  .workspace {{ display: flex; flex: 1; overflow: hidden; }}
  .code-pane {{ flex: 1; overflow: auto; padding: 12px 0; }}
  .line {{ display: flex; padding: 0 16px; line-height: 1.45; font-size: 13px; white-space: pre; }}
  .line:target {{ background: #bb800933; }}
  .line.added {{ border-left: 3px solid #3fb950; background: #2ea04315; }}
  .line.arch-hw {{ border-left: 3px solid #d29922; background: #d2992218; }}
  .lno {{ width: 52px; color: #6e7681; text-decoration: none; user-select: none; flex-shrink: 0; }}
  .sym {{ color: #79c0ff; cursor: pointer; }}
  .sym:hover {{ text-decoration: underline; }}
  .ipc {{ color: #ff7b72; font-weight: bold; cursor: pointer; }}
  .inc {{ color: #a5d6ff; text-decoration: underline; }}
  #xref-modal {{ display: none; position: fixed; bottom: 16px; right: 24px; width: 460px; max-height: 55vh; overflow: auto; background: #161b22; border: 1px solid #58a6ff; border-radius: 8px; padding: 12px; z-index: 50; box-shadow: 0 8px 24px #000000aa; }}
  #notes-drawer {{ width: 360px; background: #161b22; border-left: 1px solid #30363d; padding: 12px; display: none; flex-direction: column; gap: 8px; overflow-y: auto; }}
  textarea {{ flex: 1; min-height: 140px; background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 8px; font-family: sans-serif; }}
  .drop-zone {{ border: 1px dashed #58a6ff; border-radius: 6px; padding: 10px; text-align: center; font-size: 12px; color: #8b949e; }}
</style>
</head>
<body>
<header>
  <a href="{root_rel}index.html" style="color:#58a6ff;text-decoration:none;font-weight:bold;">Async HTTP/3 QUIC, WebSockets &amp; Packet Dissector Mega-Explorer</a>
  <select onchange="switchVersion(this.value)">{version_options}</select>
  <span>{path}</span>
  <button onclick="toggleNotes()">Notes &amp; Multi-PDF Vault</button>
</header>
<div class="pills">{pills_html}</div>
<div class="workspace">
  <div class="code-pane">{code_html}</div>
  <aside id="notes-drawer">
    <strong>Dual-Key Encrypted Notes &amp; Multi-PDF Vault</strong>
    <small style="color:#8b949e;">Default / Master Recovery Key: <code>GATE_CS_MASTER_2026</code></small>
    <input type="password" id="note-pass" value="GATE_CS_MASTER_2026" placeholder="Password (or Master Recovery Key)">
    <select id="note-scope">
      <option value="file:{path}">File: {path}</option>
      <option value="mod:{module_dir}">Module: {module_dir}/</option>
    </select>
    <textarea id="note-text" placeholder="Write Scapy AF_PACKET, aiohttp llhttp, websockets Sans-I/O, or aioquic QUIC/TLS 1.3 notes here..."></textarea>
    <div class="drop-zone">
      Add / Append PDFs or Diagrams:
      <input type="file" id="note-file" accept=".pdf,image/*" multiple style="margin-top:6px;width:100%;">
    </div>
    <div style="display:flex;gap:6px;">
      <button onclick="saveVault(false)" style="border-color:#3fb950;color:#3fb950;">Save / Append PDFs</button>
      <button onclick="loadVault()">Load / Decrypt</button>
    </div>
    <div id="attachments-list"></div>
  </aside>
</div>
<div id="xref-modal"></div>
<script src="{root_rel}{tag}/xref_index.js"></script>
<script>
const ROOT_REL = "{root_rel}";
const CUR_TAG = "{tag}";
const CUR_PATH = "{path}";
const MASTER_KEY = "GATE_CS_MASTER_2026";
let currentVaultState = {{ text: "", attachments: [] }};

function switchVersion(newTag) {{
  window.location.href = ROOT_REL + newTag + "/" + CUR_PATH + ".html";
}}

function showXref(sym) {{
  const data = window.XREF_INDEX && window.XREF_INDEX[sym];
  if (!data) return;
  const box = document.getElementById("xref-modal");
  let html = `<div style="display:flex;justify-content:space-between;"><strong>${{sym}}</strong><button onclick="this.parentElement.parentElement.style.display='none'">✕</button></div>`;
  html += `<div style="color:#3fb950;margin-top:6px;">Definitions (${{data.defs.length}})</div>`;
  data.defs.forEach(([f, l]) => {{
    html += `<div><a style="color:#58a6ff" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  html += `<div style="color:#d29922;margin-top:6px;">References (${{data.refs.length}})</div>`;
  data.refs.forEach(([f, l]) => {{
    html += `<div><a style="color:#c9d1d9" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  box.innerHTML = html;
  box.style.display = "block";
}}

function toggleNotes() {{
  const d = document.getElementById("notes-drawer");
  d.style.display = d.style.display === "none" ? "flex" : "none";
}}

function openDB() {{
  return new Promise((res, rej) => {{
    const req = indexedDB.open("AsyncQuicPacketVault", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("notes");
    req.onsuccess = () => res(req.result);
    req.onerror = () => rej(req.error);
  }});
}}

async function deriveKey(password, salt) {{
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {{ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }},
    baseKey,
    {{ name: "AES-GCM", length: 256 }},
    false,
    ["encrypt", "decrypt"]
  );
}}

async function encryptWithPass(password, plainBytes) {{
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const cipher = await crypto.subtle.encrypt({{ name: "AES-GCM", iv }}, key, plainBytes);
  return {{ salt: Array.from(salt), iv: Array.from(iv), cipher: Array.from(new Uint8Array(cipher)) }};
}}

async function decryptWithPass(password, slot) {{
  const key = await deriveKey(password, new Uint8Array(slot.salt));
  return crypto.subtle.decrypt({{ name: "AES-GCM", iv: new Uint8Array(slot.iv) }}, key, new Uint8Array(slot.cipher));
}}

function renderAttachments() {{
  const list = document.getElementById("attachments-list");
  list.innerHTML = "";
  currentVaultState.attachments.forEach((att, idx) => {{
    const blob = new Blob([new Uint8Array(att.bytes)], {{ type: att.type || "application/pdf" }});
    const url = URL.createObjectURL(blob);
    list.innerHTML += `<div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;background:#0d1117;padding:4px 8px;border-radius:4px;border:1px solid #30363d;">` +
      `<a style="color:#58a6ff;font-size:12px;overflow:hidden;text-overflow:ellipsis;" href="${{url}}" download="${{att.name}}" target="_blank">${{att.name}}</a>` +
      `<button style="padding:1px 6px;color:#ff7b72;font-size:11px;" onclick="removeAttachment(${{idx}})">✕</button></div>`;
  }});
}}

async function removeAttachment(idx) {{
  currentVaultState.attachments.splice(idx, 1);
  renderAttachments();
  await saveVault(true);
}}

async function saveVault(skipFileInput = false) {{
  const pass = document.getElementById("note-pass").value.trim() || MASTER_KEY;
  const scope = document.getElementById("note-scope").value;
  currentVaultState.text = document.getElementById("note-text").value;

  if (!skipFileInput) {{
    const fileInput = document.getElementById("note-file");
    for (const f of fileInput.files) {{
      const buf = await f.arrayBuffer();
      currentVaultState.attachments.push({{ name: f.name, type: f.type, bytes: Array.from(new Uint8Array(buf)) }});
    }}
    fileInput.value = "";
  }}

  const plainBytes = new TextEncoder().encode(JSON.stringify(currentVaultState));
  const userSlot = await encryptWithPass(pass, plainBytes);
  const masterSlot = await encryptWithPass(MASTER_KEY, plainBytes);
  const db = await openDB();
  const tx = db.transaction("notes", "readwrite");
  tx.objectStore("notes").put({{ userSlot, masterSlot }}, scope);
  renderAttachments();
  alert("Encrypted & saved locally (recoverable via your password OR Master Key)!");
}}

async function loadVault() {{
  const pass = document.getElementById("note-pass").value.trim() || MASTER_KEY;
  const scope = document.getElementById("note-scope").value;
  const db = await openDB();
  const tx = db.transaction("notes", "readonly");
  const req = tx.objectStore("notes").get(scope);
  req.onsuccess = async () => {{
    if (!req.result) {{
      currentVaultState = {{ text: "", attachments: [] }};
      renderAttachments();
      return alert("No saved notes or PDFs for this scope yet.");
    }}
    try {{
      let plain;
      if (req.result.userSlot) {{
        try {{
          plain = await decryptWithPass(pass, req.result.userSlot);
        }} catch (_) {{
          plain = await decryptWithPass(pass, req.result.masterSlot);
        }}
      }} else {{
        plain = await decryptWithPass(pass, req.result);
      }}
      currentVaultState = JSON.parse(new TextDecoder().decode(plain));
      document.getElementById("note-text").value = currentVaultState.text || "";
      renderAttachments();
    }} catch (e) {{
      alert("Wrong password. Tip: enter Master Recovery Key GATE_CS_MASTER_2026.");
    }}
  }};
}}
</script>
</body>
</html>
"""


def main():
    repos_root = pathlib.Path(sys.argv[1])
    out_dir = pathlib.Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    version_files = {}
    for v in VERSION_META:
        tag = v["tag"]
        print(f"Scanning {tag}...")
        version_files[tag] = scan_dir(repos_root / tag)

    prev_files = {}
    prev_family = None
    for v in VERSION_META:
        tag = v["tag"]
        family = tag.split("-")[0]
        files = version_files[tag]
        if not files:
            continue
        print(f"Indexing & rendering {tag}...")
        all_paths = set(files.keys())
        xref, tooltips = index_version(files)
        known = set(xref.keys())

        tag_dir = out_dir / tag
        tag_dir.mkdir(parents=True, exist_ok=True)
        (tag_dir / "xref_index.js").write_text("window.XREF_INDEX = " + json.dumps(xref) + ";", encoding="utf-8")

        for path, text in files.items():
            prev_text = prev_files.get(path) if family == prev_family else None
            added_lines = compute_added_lines(prev_text if prev_text != text else None, text)

            depth = len(pathlib.PurePosixPath(path).parts)
            root_rel = "../" * depth
            pills = []
            code_rows = []

            for idx, raw_line in enumerate(text.splitlines(), 1):
                m = PY_DEF_RE.match(raw_line)
                if m and m.group(1) not in IGNORE_WORDS and len(pills) < 12:
                    pills.append(f'<a class="pill" href="#L{idx}">{html.escape(m.group(1))}</a>')

                esc = html.escape(raw_line)
                imp_m = IMPORT_RE.match(raw_line)
                if imp_m:
                    target = resolve_import(imp_m.group(2), all_paths)
                    if target:
                        rel_href = os.path.relpath(f"{tag}/{target}.html", f"{tag}/{pathlib.PurePosixPath(path).parent}").replace("\\", "/")
                        rendered_line = esc.replace(imp_m.group(2), f'<a class="inc" href="{rel_href}">{imp_m.group(2)}</a>', 1)
                    else:
                        rendered_line = esc
                else:
                    def repl(m):
                        w = m.group(1)
                        if w in CORE_PRIMITIVES:
                            return f'<span class="ipc" onclick="showXref(\'{w}\')">{w}</span>'
                        if w in known:
                            tip = html.escape(tooltips.get(w, ""), quote=True)
                            return f'<span class="sym" title="{tip}" onclick="showXref(\'{w}\')">{w}</span>'
                        return w
                    rendered_line = re.sub(r"\b([a-zA-Z_]\w*)\b", repl, esc)

                if ARCH_IFDEF_RE.match(raw_line):
                    cls = "line arch-hw"
                elif idx in added_lines:
                    cls = "line added"
                else:
                    cls = "line"
                code_rows.append(f'<div class="{cls}" id="L{idx}"><a class="lno" href="#L{idx}">{idx}</a><span>{rendered_line}</span></div>')

            ver_opts = "".join(f'<option value="{ver}" {"selected" if ver == tag else ""}>{ver}</option>' for ver in VERSIONS if version_files.get(ver))
            mod_dir = str(pathlib.PurePosixPath(path).parent)
            out_file = tag_dir / f"{path}.html"
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(
                HTML_TEMPLATE.format(
                    tag=tag, path=path, root_rel=root_rel, version_options=ver_opts,
                    pills_html="".join(pills), code_html="\n".join(code_rows), module_dir=mod_dir
                ),
                encoding="utf-8"
            )
        prev_files = files
        prev_family = family

        quick_links = "".join(
            f'<li><a href="{sf}.html" style="color:#58a6ff;">{sf}</a></li>'
            for sf in v["start_files"] if sf in all_paths
        )
        file_list = "".join(f'<li><a href="{p}.html" style="color:#c9d1d9;">{p}</a></li>' for p in sorted(files))
        (out_dir / tag / "index.html").write_text(
            f'<body style="background:#0d1117;color:#c9d1d9;font-family:monospace;padding:20px;">'
            f'<p><a href="../index.html" style="color:#58a6ff;">&larr; All 18 Async, QUIC/HTTP3 &amp; Packet Milestones</a></p>'
            f'<h2>{tag} — {v["era"]}</h2>'
            f'<p style="color:#8b949e;">{v["notes"]}</p>'
            f'<h3 style="color:#3fb950;">Start Here</h3><ul>{quick_links}</ul>'
            f'<h3>All Indexed Files ({len(files)})</h3><ul>{file_list}</ul></body>',
            encoding="utf-8"
        )

    rows = []
    for v in VERSION_META:
        tag = v["tag"]
        count = len(version_files[tag])
        if not count:
            continue
        start_html = "<br>".join(
            f'<a href="{tag}/{sf}.html" style="color:#79c0ff;font-size:12px;">{pathlib.PurePosixPath(sf).name}</a>'
            for sf in v["start_files"] if sf in version_files[tag]
        )
        rows.append(
            f'<tr style="border-bottom:1px solid #30363d;">'
            f'<td style="padding:12px;"><a href="{tag}/index.html" style="color:#58a6ff;font-weight:bold;">{tag}</a></td>'
            f'<td style="padding:12px;color:#3fb950;">{v["era"]}</td>'
            f'<td style="padding:12px;">{v["repo_label"]}</td>'
            f'<td style="padding:12px;">{count} files</td>'
            f'<td style="padding:12px;">{start_html}</td>'
            f'<td style="padding:12px;color:#8b949e;font-family:sans-serif;">{v["notes"]}</td>'
            f'</tr>'
        )

    hw_rows = "".join(
        f'<tr style="border-bottom:1px solid #30363d;">'
        f'<td style="padding:10px;"><a href="{htag}/{hp}.html" style="color:#ff7b72;">{htag}/{hp}</a></td>'
        f'<td style="padding:10px;color:#d29922;">{desc}</td>'
        f'</tr>'
        for htag, hp, desc in MACHINE_HOTSPOTS if hp in version_files.get(htag, {})
    )

    front_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Async HTTP/3 QUIC, WebSockets &amp; Packet Dissector Mega-Explorer (18 Milestones)</title>
<style>
  body {{ background: #0d1117; color: #c9d1d9; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; padding: 32px; max-width: 1260px; margin: auto; }}
  h1, h2 {{ color: #f0f6fc; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
  th {{ text-align: left; padding: 12px; background: #21262d; color: #f0f6fc; border-bottom: 1px solid #30363d; }}
</style>
</head>
<body>
  <h1>Async HTTP/3 QUIC, WebSockets &amp; Packet Dissector Mega-Explorer (18 Milestones)</h1>
  <p style="color:#8b949e;font-family:sans-serif;line-height:1.6;">
    Traces 4 complete networking stacks across 18 incremental milestones: <strong>Scapy</strong> (raw kernel BPF/AF_PACKET packet dissector), <strong>aiohttp</strong> (C <code>llhttp</code> async HTTP), <strong>websockets</strong> (RFC 6455 Sans-I/O protocol), and <strong>aioquic</strong> (RFC 9000 QUIC &amp; HTTP/3 QPACK).
  </p>
  <table>
    <thead>
      <tr>
        <th>Milestone</th>
        <th>Architectural Era</th>
        <th>Repository</th>
        <th>Indexed Files</th>
        <th>Start Here</th>
        <th>Key Breakthroughs</th>
      </tr>
    </thead>
    <tbody>{"".join(rows)}</tbody>
  </table>

  <h2 style="margin-top:32px;color:#ff7b72;">QUIC TLS 1.3, AF_PACKET Kernel Sockets &amp; C llhttp Hotspots</h2>
  <table>
    <thead>
      <tr><th>Network / Kernel Boundary File</th><th>Architectural Role</th></tr>
    </thead>
    <tbody>{hw_rows}</tbody>
  </table>
</body>
</html>"""
    (out_dir / "index.html").write_text(front_html, encoding="utf-8")


if __name__ == "__main__":
    main()
