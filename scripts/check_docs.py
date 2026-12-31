#!/usr/bin/env python3
"""check_docs.py — Fast documentation & metadata consistency checks for caissa-sdk.

Fails (exit 1) on stale claims, version drift, missing files, non-English text, malformed vectors.
No third-party dependencies; run in CI and locally: python3 scripts/check_docs.py
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
errors = []
warnings = []


def err(msg):
    errors.append(msg)


def warn(msg):
    warnings.append(msg)


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


# 1. Required files
required = [
    "README.md", "DATA_ROOM.md", "API.md", "SECURITY.md", "PRICING.md", "DESIGN_RATIONALE.md",
    "MODE_PROOFS.md", "CRYPTANALYSIS_CHALLENGE.md", "LICENSE", "AGENTS.md",
    "package.json", "Cargo.toml", "pyproject.toml",
    "test_vectors.json", "verify_test_vectors.mjs", "gen_test_vectors.mjs", "scripts/check_docs.py",
    "audit/README.md", "audit/SCOPE.md", "audit/ARTIFACT_MANIFEST.md", "audit/VENDORS_AND_OUTREACH.md",
    "audit/GRANT_DRAFT.md", "audit/REMEDIATION_CRITERIA.md",
    "audit/spec/CAISSA_ePrint_v2.2.pdf", "audit/spec/CAISSA_ePrint_v2.2.html",
]
for rel in required:
    if not os.path.exists(os.path.join(ROOT, rel)):
        err(f"missing required file: {rel}")

# 1b. Canonical v2.2 spec PDF SHA-256 verification
spec_pdf = os.path.join(ROOT, "audit/spec/CAISSA_ePrint_v2.2.pdf")
expected_spec_sha = "71d7b0318d61e58c74bc4effe3fe0b48f26c00620a41b3f69474c55a0958e126"
if os.path.exists(spec_pdf):
    actual_spec_sha = hashlib.sha256(open(spec_pdf, "rb").read()).hexdigest()
    if actual_spec_sha != expected_spec_sha:
        err(f"audit/spec/CAISSA_ePrint_v2.2.pdf SHA-256 mismatch: {actual_spec_sha} != {expected_spec_sha}")

# 2. Version single source of truth
versions = {}
try:
    versions["package.json"] = json.loads(read("package.json"))["version"]
except Exception as e:
    err(f"package.json invalid: {e}")
m = re.search(r'^version\s*=\s*"([^"]+)"', read("Cargo.toml"), re.M)
if m:
    versions["Cargo.toml"] = m.group(1)
else:
    err("Cargo.toml has no version")
m = re.search(r'^version\s*=\s*"([^"]+)"', read("pyproject.toml"), re.M)
if m:
    versions["pyproject.toml"] = m.group(1)
else:
    err("pyproject.toml has no version")

if len(set(versions.values())) != 1:
    err(f"version mismatch across manifests: {versions}")
else:
    ver = next(iter(versions.values()))
    for doc in ("README.md", "DATA_ROOM.md", "SECURITY.md"):
        if ver not in read(doc):
            err(f"{doc} does not mention current version {ver}")
    if not re.search(rf"`?v{re.escape(ver)}`?", read("SECURITY.md")):
        err(f"SECURITY.md supported-versions table missing v{ver}")

# 3. Stale claims that must never come back
stale_patterns = [
    (r"19,047\s*B?", "old 19,047 B WASM size"),
    (r"\b19\s*KB\b", "old 19 KB WASM size"),
    (r"6,360\s*B?", "old gzip size"),
    (r"\b6\.36\s*KB", "old gzip size"),
    (r"0\.395\s*ms", "old init latency"),
    (r"\bv2\.1\.2\b", "stale SDK version v2.1.2"),
]
text_files = []
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
    for fn in filenames:
        if fn.lower().endswith((".md", ".html", ".json", ".mjs", ".js", ".py", ".c", ".h", ".rs", ".toml", ".yml", ".yaml", ".txt")):
            text_files.append(os.path.join(dirpath, fn))

for path in text_files:
    rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
    if rel in ("scripts/check_docs.py", "test_vectors.json", "audit/spec/CAISSA_ePrint_v2.2.html"):
        continue
    try:
        content = open(path, encoding="utf-8").read()
    except Exception:
        continue
    for pat, label in stale_patterns:
        if re.search(pat, content):
            err(f"{rel}: {label} found")
    # Arabic/Hebrew characters are not allowed in English-only repo files
    if re.search(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF\u0590-\u05FF]", content):
        err(f"{rel}: non-English (Arabic/Hebrew) characters found")

# 4. test_vectors.json structure
if os.path.exists(os.path.join(ROOT, "test_vectors.json")):
    try:
        tv = json.loads(read("test_vectors.json"))
        c = tv.get("ciphers", {})
        if not c.get("caissa2048", {}).get("hash_32"):
            err("test_vectors.json: missing caissa2048.hash_32")
        if len(c.get("caissa4096", {}).get("hash", [])) < 3:
            err("test_vectors.json: too few caissa4096.hash vectors")
        if len(c.get("caissa4096", {}).get("siv", [])) < 2:
            err("test_vectors.json: too few caissa4096.siv vectors")
        if len(c.get("caissa4096", {}).get("argon2id", [])) < 1:
            err("test_vectors.json: missing argon2id vectors")
        # Known frozen CAISSA-2048 KATs
        h = c.get("caissa2048", {}).get("hash_32", {})
        if h.get("empty", "").lower() != "bf7509bcbce314691c6c896b7c32abd68e39deaa92ca93e341f44990d9abf8a7":
            err("test_vectors.json: CAISSA-2048 empty KAT changed")
        if h.get("abc", "").lower() != "95648501157bda4cbfd4aeb7781d59c3f353b484d3a971aabe9fe7c628c769aa":
            err("test_vectors.json: CAISSA-2048 abc KAT changed")
    except Exception as e:
        err(f"test_vectors.json invalid: {e}")

# 5. Licensing & pricing sanity
lic = read("LICENSE")
if "GNU AFFERO GENERAL PUBLIC LICENSE" not in lic.upper():
    err("LICENSE does not look like GNU AGPLv3")
for doc in ("package.json", "Cargo.toml", "pyproject.toml"):
    if "AGPL-3.0" not in read(doc):
        err(f"{doc}: license is not AGPL-3.0")
pricing = read("PRICING.md")
for amount in ("$99", "$499", "$2,500", "$2,900"):
    if amount not in pricing:
        warn(f"PRICING.md: expected tier amount {amount} not found")
if "$</" in pricing or re.search(r"\$\s*\)", pricing):
    err("PRICING.md: broken/empty dollar amount")

# 6. Public vectors documented
if "verify_test_vectors.mjs" not in read("README.md"):
    err("README.md: does not mention verify_test_vectors.mjs")
if "test_vectors.json" not in read("API.md"):
    err("API.md: does not mention test_vectors.json")
if "72 hours" not in read("SECURITY.md").lower() and "72-hour" not in read("SECURITY.md").lower():
    warn("SECURITY.md: response SLA not found")

for w in warnings:
    print(f"[WARN] {w}")
for e in errors:
    print(f"[FAIL] {e}")
print(f"\n{'[OK]' if not errors else '[ERROR]'} doc consistency: {len(errors)} errors, {len(warnings)} warnings")
sys.exit(1 if errors else 0)
