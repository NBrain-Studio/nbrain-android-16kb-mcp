"""Zero-dependency Google Play Mandatory 16KB Page-Size ELF64 MCP Server."""
from __future__ import annotations
import base64, json, struct, sys

PAGE_16KB = 16384

def audit_elf64_bytes(raw: bytes) -> dict:
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        return {"valid_elf": False, "compliant": False, "error": "Not an ELF binary"}
    if raw[4] != 2:
        return {"valid_elf": True, "class": "ELF32", "compliant": True, "segments": []}
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    segs = []
    ok_all = True
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(raw):
            break
        p_type, _, p_off, p_vaddr, _, _, _, p_align = struct.unpack_from("<IIQQQQQQ", raw, off)
        if p_type != 1:
            continue
        ok = (p_align >= PAGE_16KB) and ((p_vaddr % PAGE_16KB) == (p_off % PAGE_16KB))
        if not ok:
            ok_all = False
        segs.append({"p_align": p_align, "p_vaddr": hex(p_vaddr), "p_offset": hex(p_off), "compliant": ok})
    return {"valid_elf": True, "class": "ELF64", "compliant": ok_all, "segments": segs}

def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if method == "initialize":
            res = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "nbrain-android-16kb-mcp", "version": "1.0.0"}, "capabilities": {"tools": {}}}
        elif method == "tools/list":
            res = {"tools": [{"name": "audit_elf64_base64", "description": "Audit base64 ELF64 binary header for Google Play 16KB page-size compliance", "inputSchema": {"type": "object", "properties": {"elf_base64": {"type": "string"}}, "required": ["elf_base64"]}}]}
        elif method == "tools/call":
            b64 = (params.get("arguments") or {}).get("elf_base64", "")
            out = audit_elf64_bytes(base64.b64decode(b64))
            res = {"content": [{"type": "text", "text": json.dumps(out)}]}
        else:
            res = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    serve_stdio()
