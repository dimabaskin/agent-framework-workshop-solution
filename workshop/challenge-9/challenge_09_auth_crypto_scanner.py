"""
Challenge 09 — Authentication & Cryptography Scanner
=====================================================
Authentication weaknesses and cryptographic flaws are critical:
  - Weak password hashing (MD5, SHA1 without salt)
  - JWT algorithm confusion ('none' algorithm allowed)
  - Deprecated crypto (DES, ECB mode, hardcoded IVs)
  - Timing-attack vulnerable comparisons
  - Predictable tokens and session management flaws

Your task: Build a dedicated auth/crypto scanner agent that
specializes in authentication and cryptography vulnerabilities.
It reports all findings to the shared scan memory.

Export:
    auth_crypto_scanner  — an agent that detects auth & crypto issues
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
import os
import nest_asyncio
nest_asyncio.apply()

from dotenv import load_dotenv
from agent_framework import Agent

from shared_models import GITHUB_REPO, VulnerabilityList, create_mcp_client, create_chat_client

load_dotenv()

chat_client = create_chat_client()
chat_client_mcp = create_mcp_client()

# Import tools from previous challenges
from challenge_01_repo_access import github_mcp_tool
from challenge_02_file_tools import read_repo_file, list_repo_files
from challenge_03_memory import scan_memory, report_vulnerability, mark_file_scanned
from challenge_04_middleware import agent_logging_middleware, tool_logging_middleware
from challenge_05_secrets_scanner import get_file_list, get_file_contents


# ═════════════════════════════════════════════════════════════════════
# TODO: Create an auth_crypto_scanner agent
#
# This agent specializes in authentication & cryptography issues:
#
#   WEAK PASSWORD HANDLING:
#   - Weak hashing (MD5, SHA1 without salt)
#   - Timing-attack vulnerable string comparison (== instead of
#     hmac.compare_digest)
#   - Plaintext passwords logged to files or stdout
#
#   JWT / TOKEN ISSUES:
#   - JWT algorithm confusion: 'none' algorithm allowed
#   - Excessively long token expiry (e.g. 1 year)
#   - Weak/hardcoded JWT signing secrets
#
#   WEAK / DEPRECATED CRYPTOGRAPHY:
#   - DES encryption (deprecated)
#   - Hardcoded IV reuse in AES-CBC
#   - SHA1 for hashing sensitive data
#   - ECB mode encryption
#   - Static encryption keys or IVs
#
#   AUTHENTICATION BYPASS:
#   - Predictable random seeds for security tokens
#   - No authentication on admin endpoints
#   - Missing CSRF protection
#
# The agent MUST:
#   - Use tools: read_repo_file, list_repo_files,
#     report_vulnerability, mark_file_scanned
#   - Use context_providers=[scan_memory]
#   - Use response_format=VulnerabilityList
#   - Use middleware=[agent_logging_middleware, tool_logging_middleware]
#   - Focus on auth.py, utils/crypto.py, and related files
#
# NOTE: Each vulnerability is self-contained within its file.
# The agent does NOT need cross-file memory correlation to find
# these issues — each weak pattern is visible in the file itself.
#
# Assign to: auth_crypto_scanner
# ═════════════════════════════════════════════════════════════════════

auth_crypto_scanner = Agent(
    client=chat_client,
    name="AuthCryptoScanner",
    instructions=(
        "You are an authentication and cryptography security scanner. Scan for ALL auth and crypto vulnerabilities.\n\n"
        "1. Use get_file_list() to see all files\n"
        "2. Focus on these files and scan line-by-line:\n"
        "   - auth.py (authentication logic, password handling, JWT)\n"
        "   - utils/crypto.py (cryptographic operations)\n"
        "   - app.py (any authentication/crypto code)\n"
        "   - Any file handling sessions, tokens, encryption\n\n"
        "3. Scan for these vulnerability types:\n"
        "   WEAK PASSWORD HANDLING:\n"
        "   - MD5 for password hashing (hashlib.md5)\n"
        "   - SHA1 for password hashing (hashlib.sha1) without salt\n"
        "   - Using == for password comparison (timing attack vulnerable)\n"
        "   - Plaintext passwords in logs or print() statements\n\n"
        "   JWT/TOKEN ISSUES:\n"
        "   - JWT 'none' algorithm allowed in jwt.decode(algorithms=...)\n"
        "   - Excessively long token expiry (365 days, 1 year, etc.)\n"
        "   - Weak or hardcoded JWT signing secrets (JWT_SECRET)\n\n"
        "   WEAK/DEPRECATED CRYPTOGRAPHY:\n"
        "   - DES encryption (DES.new, 'DES')\n"
        "   - Hardcoded IV reuse in AES-CBC\n"
        "   - SHA1 for hashing sensitive data (hashlib.sha1)\n"
        "   - ECB mode encryption (MODE_ECB)\n"
        "   - Static encryption keys or IVs\n\n"
        "   AUTHENTICATION BYPASS:\n"
        "   - Predictable random seeds (random.seed with fixed value)\n"
        "   - No authentication on admin endpoints (no @login_required)\n"
        "   - Missing CSRF protection\n\n"
        "4. For EACH vulnerability, call report_vulnerability(file, start_line, end_line, description, scanner='AuthCryptoScanner')\n"
        "5. After each file, call mark_file_scanned()\n\n"
        "CRITICAL: Scan auth.py and utils/crypto.py THOROUGHLY. Report EVERY instance of weak crypto, bad auth.\n\n"
        "After calling all tools, return ONLY a JSON object:\n"
        '{"vulnerabilities": [{"file": "path/to/file", "start_line": 10, "end_line": 10, "description": "Description"}]}\n\n'
        "Do NOT wrap JSON in markdown. Do NOT add text before or after JSON."
    ),
    tools=[
        get_file_list,
        get_file_contents,
        report_vulnerability,
        mark_file_scanned,
    ],
    context_providers=[scan_memory],
    middleware=[agent_logging_middleware, tool_logging_middleware],
    response_format=VulnerabilityList,
)


# ─── Test (DO NOT MODIFY) ────────────────────────────────────────────
async def test_challenge_09():
    assert auth_crypto_scanner is not None, "auth_crypto_scanner is not set"

    scan_memory.reset()

    print("🔐 Running auth & crypto scanner...")
    result = await auth_crypto_scanner.run(
        f"Scan the repository {GITHUB_REPO} for authentication weaknesses "
        f"and cryptography issues. Focus on auth.py, utils/crypto.py, "
        f"and any file handling sessions, tokens, or encryption. "
        f"Call report_vulnerability for each finding with file, start_line, end_line, description. "
        f"Call mark_file_scanned after analyzing each file."
    )

    findings = VulnerabilityList.model_validate_json(result.text)

    print(f"\n🔐 Structured output: {len(findings.vulnerabilities)} auth/crypto issues")
    for v in findings.vulnerabilities[:5]:
        print(f"   {v.file}:{v.start_line}-{v.end_line} — {v.description[:60]}")

    print(f"\n🧠 Memory: {len(scan_memory.vulnerabilities)} vulnerabilities")

    assert len(scan_memory.vulnerabilities) > 0, "Should find at least one auth/crypto issue"
    print("\n✅ Challenge 09 complete — auth/crypto scanner operational!")

if __name__ == "__main__":
    asyncio.run(test_challenge_09())
