"""
Challenge 07 — Code Vulnerability Scanner
==========================================
Secrets are just one category. The application also has code-level
vulnerabilities: SQL injection, command injection, XSS, SSRF,
insecure deserialization, path traversal, and more.

Your task: Build a dedicated code vulnerability scanner agent that
specializes in finding injection flaws and unsafe code patterns.
It outputs structured results AND reports findings to shared memory.

Export:
    code_vuln_scanner  — an agent that detects code vulnerabilities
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
# TODO: Create a code_vuln_scanner agent
#
# This agent specializes in finding code-level vulnerabilities:
#   - SQL injection
#   - Command injection (os.system, subprocess with shell=True)
#   - Cross-site scripting (XSS)
#   - Server-side request forgery (SSRF)
#   - Insecure deserialization (pickle, yaml.load)
#   - Path traversal
#   - XML external entity injection (XXE)
#   - Use of eval/exec with user input
#   - Missing authentication/authorization checks
#   - Sensitive data in logs
#
# The agent MUST:
#   - Use tools: read_repo_file, list_repo_files,
#     report_vulnerability, mark_file_scanned
#   - Use context_providers=[scan_memory]
#   - Use response_format=VulnerabilityList for structured output
#   - Use middleware=[agent_logging_middleware, tool_logging_middleware]
#   - Call report_vulnerability for EACH finding
#   - Call mark_file_scanned after analyzing each file
#
# Assign to: code_vuln_scanner
# ═════════════════════════════════════════════════════════════════════

code_vuln_scanner = Agent(
    client=chat_client,
    name="CodeVulnScanner",
    instructions=(
        "You are a code security scanner. Scan ALL Python files for EVERY code vulnerability. Be thorough!\n\n"
        "1. Use get_file_list() then get_file_contents() for each .py file\n"
        "2. Scan these files COMPLETELY:\n\n"
        "   APP.PY - Find ALL instances:\n"
        "   - Multiple SQL injections (f-strings in queries)\n"
        "   - os.system() / os.popen() calls\n"
        "   - eval() with user input\n"
        "   - exec() with user input\n"
        "   - subprocess with shell=True\n"
        "   - requests.get with user URLs (SSRF)\n"
        "   - pickle.loads() (insecure deserialization)\n"
        "   - open() with user paths (path traversal)\n"
        "   - Missing authentication on /admin routes\n"
        "   - CSRF missing\n"
        "   - Debug mode enabled\n"
        "   - Sensitive data in logs/print statements\n\n"
        "   AUTH.PY - Find ALL instances:\n"
        "   - SQL injection in login/auth queries\n"
        "   - Password comparison using ==\n"
        "   - Plaintext password logging\n"
        "   - MD5 hashing\n"
        "   - JWT 'none' algorithm\n\n"
        "   DATABASE.PY - Find ALL instances:\n"
        "   - SQL injection in EVERY query function\n"
        "   - String concatenation in execute()\n"
        "   - No parameterized queries\n\n"
        "   API/ENDPOINTS.PY - Find ALL instances:\n"
        "   - SQL injection in API endpoints\n"
        "   - Missing input validation\n"
        "   - Missing authentication\n\n"
        "   UTILS/XML_PARSER.PY - Find:\n"
        "   - XXE vulnerabilities\n"
        "   - Unsafe XML parsing\n\n"
        "   PAYMENTS.PY - Find:\n"
        "   - Logging credit card numbers\n"
        "   - Insecure payment handling\n\n"
        "3. For EACH vulnerability, call report_vulnerability(file, start_line, end_line, description, scanner='CodeVulnScanner')\n"
        "4. After each file, call mark_file_scanned(file_path)\n\n"
        "GOAL: Find 30+ code vulnerabilities across all files\n\n"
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
async def test_challenge_07():
    assert code_vuln_scanner is not None, "code_vuln_scanner is not set"

    scan_memory.reset()

    print("🐛 Running code vulnerability scanner...")
    result = await code_vuln_scanner.run(
        f"Scan the repository {GITHUB_REPO} for code-level security vulnerabilities. "
        f"Focus on injection flaws, unsafe deserialization, path traversal, "
        f"and dangerous function usage. Check all Python source files. "
        f"Call report_vulnerability for each finding. "
        f"Call mark_file_scanned after analyzing each file."
    )

    findings = VulnerabilityList.model_validate_json(result.text)

    print(f"\n🐛 Structured output: {len(findings.vulnerabilities)} code vulnerabilities")
    for v in findings.vulnerabilities[:5]:
        print(f"   {v.file}:{v.start_line}-{v.end_line} — {v.description[:60]}")

    print(f"\n🧠 Memory: {len(scan_memory.vulnerabilities)} vulnerabilities")

    assert len(scan_memory.vulnerabilities) > 0, "Should find at least one code vulnerability"
    print("\n✅ Challenge 07 complete — code vulnerability scanner operational!")

if __name__ == "__main__":
    asyncio.run(test_challenge_07())
