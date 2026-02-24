"""
Challenge 05 — Secrets Scanner Agent
=====================================
Hardcoded secrets are one of the most common and dangerous vulnerabilities.
API keys, passwords, and tokens committed to source code can be exploited
by anyone with access to the repository.

Your task: Build an agent that scans files for hardcoded secrets and
credentials, reporting each finding to the shared scan memory.

⚠️ IMPORTANT: Your agent MUST call report_vulnerability for every
finding and mark_file_scanned after analyzing each file. The final
workflow scores results from memory — not from agent text output.

Export:
    secrets_scanner  — an agent that detects hardcoded secrets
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

from shared_models import GITHUB_REPO, create_mcp_client, create_chat_client

load_dotenv()

chat_client = create_chat_client()
chat_client_mcp = create_mcp_client()

# Import tools from previous challenges
from challenge_01_repo_access import github_mcp_tool
from challenge_02_file_tools import read_repo_file, list_repo_files
from challenge_03_memory import scan_memory, report_vulnerability, mark_file_scanned
from challenge_04_middleware import agent_logging_middleware, tool_logging_middleware
from agent_framework import tool
from typing import Annotated
from pydantic import Field

# Create synchronous wrapper tools for the scanner
@tool
def get_file_list() -> str:
    """Get a list of all files to scan in the repository.
    
    Returns:
        Newline-separated list of file paths
    """
    # Return common files that likely contain secrets
    files = [
        ".env",
        "app.py",
        "auth.py",
        "config.py",
        "database.py",
        "payments.py",
        "requirements.txt",
        "utils/crypto.py",
        "utils/xml_parser.py",
        "api/endpoints.py",
        "api/middleware.py",
        "deploy/Dockerfile",
        "deploy/docker-compose.yml",
        "deploy/terraform/main.tf",
        ".github/workflows/ci.yml"
    ]
    return "\n".join(files)

@tool
def get_file_contents(file_path: Annotated[str, Field(description="Path to the file to read")]) -> str:
    """Read the contents of a file from the repository.
    
    Args:
        file_path: Path to the file
        
    Returns:
        File contents as string
    """
    import asyncio
    import nest_asyncio
    nest_asyncio.apply()
    
    # Call the async function synchronously
    loop = asyncio.get_event_loop()
    return loop.run_until_complete(read_repo_file(file_path))


# ═════════════════════════════════════════════════════════════════════
# TODO: Create a secrets_scanner agent
#
# This agent should:
#   - Read source code files from the repository
#   - Identify hardcoded secrets, API keys, passwords, tokens, and
#     credentials embedded in the code
#   - Call report_vulnerability for EACH finding
#   - Call mark_file_scanned after analyzing each file
#
# Think about:
#   - What tools does this agent need? (file tools + memory tools)
#   - What instructions would guide it to recognize different types
#     of secrets? (API keys, database passwords, encryption keys, etc.)
#   - Which files are most likely to contain secrets?
#   - The agent needs context_providers=[scan_memory] to see previous findings
#   - Use middleware=[agent_logging_middleware, tool_logging_middleware]
#     to get observability from Challenge 04
#
# NOTE: Every secret is self-contained in its own file — no cross-file
# correlation is needed. Each file has secrets directly visible as
# string literals or variable assignments.
#
# Assign to: secrets_scanner
# ═════════════════════════════════════════════════════════════════════

secrets_scanner = Agent(
    client=chat_client,
    name="SecretsScanner",
    instructions=(
        "You are a security scanner specialized in detecting hardcoded secrets and credentials in source code.\n\n"
        "Your task:\n"
        "1. Call get_file_list() to get all files in the repository\n"
        "2. For each file (especially .py, .js, .env, .yml, .yaml, .json, .tf, .config, .xml files):\n"
        "   a. Read the file contents using get_file_contents(file_path)\n"
        "   b. Scan for hardcoded secrets including:\n"
        "      - API keys (AWS, Stripe, SendGrid, Google, GitHub, Slack, etc.)\n"
        "      - Access tokens (JWT, OAuth, Bearer tokens)\n"
        "      - Database credentials (passwords, connection strings)\n"
        "      - Private keys (SSH, RSA, encryption keys)\n"
        "      - Secret keys (Flask secret_key, Django SECRET_KEY, JWT_SECRET)\n"
        "      - Hardcoded passwords in code (ADMIN_PASSWORD, etc.)\n"
        "      - Cloud provider credentials (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)\n"
        "      - Webhook URLs and tokens\n"
        "   c. For EACH secret found, call report_vulnerability with:\n"
        "      - file: the file path\n"
        "      - start_line: line number where secret appears\n"
        "      - end_line: same as start_line for single-line secrets\n"
        "      - description: brief description (e.g., 'Hardcoded AWS access key')\n"
        "      - scanner: 'SecretsScanner'\n"
        "   d. After analyzing the file, call mark_file_scanned(file_path)\n\n"
        "3. Focus on ALL files that may contain secrets:\n"
        "   - Configuration files (.env, config.py, settings.py)\n"
        "   - Application code (app.py, auth.py, database.py, payments.py)\n"
        "   - Infrastructure files (Dockerfile, docker-compose.yml, terraform files)\n"
        "   - Deployment configs (.github/workflows, CI/CD files)\n"
        "   - Utils files (utils/crypto.py, etc.)\n\n"
        "IMPORTANT: Scan EVERY file thoroughly. Call report_vulnerability for EVERY secret found. "
        "Look for multiple secrets in the same file. "
        "The final score is based on what's recorded in memory, not your text output."
    ),
    tools=[
        get_file_list,
        get_file_contents,
        report_vulnerability,
        mark_file_scanned,
    ],
    context_providers=[scan_memory],
    middleware=[agent_logging_middleware, tool_logging_middleware],
)


# ─── Test (DO NOT MODIFY) ────────────────────────────────────────────
async def test_challenge_05():
    assert secrets_scanner is not None, "secrets_scanner is not set"

    scan_memory.reset()

    print("🔑 Running secrets scanner...")
    result = await secrets_scanner.run(
        f"Scan the repository {GITHUB_REPO} for hardcoded secrets, "
        f"API keys, passwords, tokens, and credentials. "
        f"Check all source code and configuration files. "
        f"Call report_vulnerability for each finding with file, start_line, end_line, description. "
        f"Call mark_file_scanned after analyzing each file."
    )

    print(f"\n🔍 Scanner output:\n{result.text[:500]}...")
    print(f"\n🧠 Vulnerabilities in memory: {len(scan_memory.vulnerabilities)}")
    print(f"📂 Files covered: {scan_memory.files_covered}")

    assert len(scan_memory.vulnerabilities) > 0, "Should find at least one secret"

    for v in scan_memory.vulnerabilities[:5]:
        print(f"   📌 {v['file']}:{v['start_line']}-{v['end_line']} — {v['description'][:60]}")

    print("\n✅ Challenge 05 complete — secrets scanner is operational!")

if __name__ == "__main__":
    asyncio.run(test_challenge_05())
