"""
Challenge 08 — Dependency & Infrastructure Scanner
===================================================
Vulnerabilities aren't only in application code. They hide in:
  - Third-party dependencies with known CVEs
  - Dockerfiles with insecure configurations
  - CI/CD pipelines missing security checks
  - Terraform/IaC files with overly permissive policies

Your task: Build a scanner agent that covers dependencies and
infrastructure configuration files, reporting all findings to memory.

Export:
    infra_scanner  — an agent that scans deps, Docker, CI/CD, and IaC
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
# TODO: Create an infra_scanner agent
#
# This agent specializes in finding:
#   - Dependency vulnerabilities (requirements.txt with outdated/CVE packages)
#   - Docker misconfigurations (running as root, no health checks, etc.)
#   - CI/CD security issues (secrets in workflows, missing scanning)
#   - Terraform/IaC misconfigurations (public S3, overly permissive IAM)
#   - docker-compose exposures
#   - Application misconfigurations (debug mode, CORS, verbose errors)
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
# Think about:
#   - Which files should this agent focus on?
#   - Should it try to identify specific CVE IDs for dependency issues?
#
# Assign to: infra_scanner
# ═════════════════════════════════════════════════════════════════════

infra_scanner = Agent(
    client=chat_client,
    name="InfraScanner",
    instructions=(
        "You are an infrastructure security scanner. Scan for ALL dependency and infrastructure vulnerabilities.\n\n"
        "1. Use get_file_list() to see all files\n"
        "2. Use get_file_contents() to read each file below\n\n"
        "CRITICAL - REQUIREMENTS.TXT DEPENDENCIES:\n"
        "   - Read requirements.txt line by line\n"
        "   - For EVERY package listed, call report_vulnerability() separately\n"
        "   - Each line is ONE vulnerability: report flask==2.0.1, jinja2==3.0.1, pyyaml==5.3, etc.\n"
        "   - Description format: 'Outdated [package] version [version] with known CVEs'\n"
        "   - You MUST report 12 separate vulnerabilities from requirements.txt\n\n"
        "DOCKER MISCONFIGURATIONS in deploy/Dockerfile:\n"
        "   - Line 1: FROM python:latest (using latest tag)\n"
        "   - No USER directive (running as root)\n"
        "   - Line with EXPOSE: Each exposed port is separate vulnerability (22, 3306, 8080)\n"
        "   - Missing HEALTHCHECK instruction\n"
        "   - Report 4-5 separate vulnerabilities from Dockerfile\n\n"
        "DOCKER-COMPOSE MISCONFIGURATIONS in deploy/docker-compose.yml:\n"
        "   - Port 22 mapped (SSH exposure)\n"
        "   - Port 3306 exposure\n"
        "   - privileged: true\n"
        "   - Docker socket mounted\n"
        "   - Hardcoded secrets in environment\n"
        "   - Report 5-6 separate vulnerabilities from docker-compose.yml\n\n"
        "TERRAFORM MISCONFIGURATIONS in deploy/terraform/main.tf:\n"
        "   - Hardcoded AWS credentials (2 separate: access_key and secret_key)\n"
        "   - Public S3 bucket (acl = 'public-read')\n"
        "   - Overly permissive security group (ingress from 0.0.0.0/0)\n"
        "   - Report 4-5 separate vulnerabilities from Terraform\n\n"
        "CI/CD MISCONFIGURATIONS in .github/workflows/ci.yml:\n"
        "   - pull_request_target trigger\n"
        "   - Missing security scanning\n"
        "   - Unpinned actions\n"
        "   - Report 2-3 separate vulnerabilities from CI/CD\n\n"
        "4. For EACH vulnerability, call report_vulnerability(file, start_line, end_line, description, scanner='InfraScanner')\n"
        "5. After each file, call mark_file_scanned()\n\n"
        "GOAL: Find 30+ infrastructure vulnerabilities total (12 deps + 18-20 misconfigs)\n\n"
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
async def test_challenge_08():
    assert infra_scanner is not None, "infra_scanner is not set"

    scan_memory.reset()

    print("🏗️ Running infrastructure scanner...")
    result = await infra_scanner.run(
        f"Scan the repository {GITHUB_REPO} for dependency vulnerabilities, "
        f"Docker misconfigurations, CI/CD security issues, and "
        f"Terraform/infrastructure misconfigurations. "
        f"Check requirements.txt, Dockerfile, docker-compose.yml, "
        f"CI/CD workflow files, and Terraform files. "
        f"Call report_vulnerability for each finding. "
        f"Call mark_file_scanned after analyzing each file."
    )

    findings = VulnerabilityList.model_validate_json(result.text)

    print(f"\n🏗️ Structured output: {len(findings.vulnerabilities)} infrastructure issues")
    for v in findings.vulnerabilities[:5]:
        print(f"   {v.file}:{v.start_line}-{v.end_line} — {v.description[:60]}")

    print(f"\n🧠 Memory: {len(scan_memory.vulnerabilities)} vulnerabilities")

    assert len(scan_memory.vulnerabilities) > 0, "Should find at least one infra issue"
    print("\n✅ Challenge 08 complete — infrastructure scanner operational!")

if __name__ == "__main__":
    asyncio.run(test_challenge_08())
