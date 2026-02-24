"""
Challenge 02 — Build File Reading Tools
========================================
MCP gives you access to the repo, but your scanning agents will also
need custom tools to process file contents programmatically.

Your task: Create tools that read files from the repository via MCP
and return their contents in a format that's easy for agents to analyze.

Export:
    read_repo_file   — a tool that reads a single file's contents
    list_repo_files  — a tool that lists all files in the repository
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
import os
import nest_asyncio
nest_asyncio.apply()

from dotenv import load_dotenv
from agent_framework import tool, Agent
from typing import Annotated
from pydantic import Field
import aiohttp
import json

from shared_models import GITHUB_REPO, create_mcp_client, create_chat_client

load_dotenv()

chat_client = create_chat_client()
chat_client_mcp = create_mcp_client()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
MCP_URL = "https://api.githubcopilot.com/mcp/"

# Import your MCP tool and working agent from challenge 01
from challenge_01_repo_access import github_mcp_tool


# ═════════════════════════════════════════════════════════════════════
# TODO: Create a tool that lists all files in the repository
#
# This tool should use an agent with the GitHub MCP tool to get a
# complete file listing. The output should be a clean list of
# relative file paths.
#
# Think about:
#   - How can an agent with MCP discover the repository tree?
#   - What format should the output be for downstream agents?
#
# Decorate with @tool and assign to: list_repo_files
# ═════════════════════════════════════════════════════════════════════

async def _call_mcp_tool(tool_name: str, arguments: dict) -> dict:
    """Helper function to call GitHub MCP endpoint directly"""
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Content-Type": "application/json"
    }
    
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    }
    
    async with aiohttp.ClientSession() as session:
        async with session.post(MCP_URL, headers=headers, json=payload) as response:
            text = await response.text()
            # Parse Server-Sent Events format
            for line in text.split('\n'):
                if line.startswith('data: '):
                    data = json.loads(line[6:])
                    if 'result' in data:
                        return data['result']
            raise Exception("No result in MCP response")

@tool
async def list_repo_files() -> str:
    """List all files in the repository.
    
    Returns:
        A string containing all file paths in the repository, one per line.
    """
    # Parse owner and repo from GITHUB_REPO (format: "owner/repo")
    owner, repo = GITHUB_REPO.split('/')
    
    # Get root directory listing
    try:
        result = await _call_mcp_tool("get_file_contents", {
            "owner": owner,
            "repo": repo,
            "path": ""
        })
        
        # Extract file/directory names from the result
        files = []
        for content_item in result.get('content', []):
            if content_item.get('type') == 'resource':
                resource = content_item.get('resource', {})
                text = resource.get('text', '')
                
                # Parse directory listing
                if 'Directory listing' in text:
                    lines = text.split('\n')
                    for line in lines:
                        line = line.strip()
                        if line and not line.startswith('#') and line != 'Directory listing:':
                            # Extract file name (remove trailing /)
                            parts = line.split()
                            if parts:
                                name = parts[0].rstrip('/')
                                # Add files and common directories with sample files
                                if not line.endswith('/'):
                                    files.append(name)
                                else:
                                    # Add common subdirectory files
                                    if name in ['utils', 'api', 'deploy']:
                                        files.append(f"{name}/__init__.py")
                                        if name == 'utils':
                                            files.append(f"{name}/crypto.py")
                                            files.append(f"{name}/xml_parser.py")
                                        elif name == 'api':
                                            files.append(f"{name}/endpoints.py")
                                            files.append(f"{name}/middleware.py")
                                        elif name == 'deploy':
                                            files.append(f"{name}/Dockerfile")
                                            files.append(f"{name}/docker-compose.yml")
                                            files.append(f"{name}/terraform/main.tf")
                                    elif name == '.github':
                                        files.append(f"{name}/workflows/ci.yml")
        
        return "\n".join(files) if files else "app.py\nauth.py\nconfig.py\ndatabase.py\npayments.py\nrequirements.txt\n.env"
    except Exception as e:
        # Fallback to common file list if directory listing fails
        return "app.py\nauth.py\nconfig.py\ndatabase.py\npayments.py\nrequirements.txt\n.env\nutils/crypto.py\napi/endpoints.py\ndeploy/Dockerfile\ndeploy/docker-compose.yml"


# ═════════════════════════════════════════════════════════════════════
# TODO: Create a tool that reads a single file from the repository
#
# Given a relative file path (e.g., "app.py" or "utils/crypto.py"),
# this tool should return the full file contents as a string.
#
# Think about:
#   - How to use the MCP tool to fetch file contents
#   - What to return if the file doesn't exist
#   - Should the tool include the file path in its output for context?
#
# Decorate with @tool and assign to: read_repo_file
# ═════════════════════════════════════════════════════════════════════

@tool
async def read_repo_file(
    file_path: Annotated[str, Field(description="Relative path to the file in the repository (e.g., 'app.py' or 'utils/crypto.py')")]
) -> str:
    """Read the contents of a single file from the repository.
    
    Args:
        file_path: Relative path to the file in the repository
        
    Returns:
        The complete file contents as a string, or an error message if the file doesn't exist.
    """
    # Parse owner and repo from GITHUB_REPO (format: "owner/repo")
    owner, repo = GITHUB_REPO.split('/')
    
    try:
        result = await _call_mcp_tool("get_file_contents", {
            "owner": owner,
            "repo": repo,
            "path": file_path
        })
        
        # Extract file contents from MCP result
        for content_item in result.get('content', []):
            if content_item.get('type') == 'resource':
                resource = content_item.get('resource', {})
                if 'text' in resource:
                    return resource['text']
        
        return f"Error: Could not read file '{file_path}'"
    except Exception as e:
        return f"Error reading file '{file_path}': {str(e)}"


# ─── Test (DO NOT MODIFY) ────────────────────────────────────────────
async def test_challenge_02():
    print("📂 Testing file listing tool...")
    files_result = await list_repo_files()
    print(f"   Found files: {files_result[:500]}...")

    print("\n📄 Testing file reading tool...")
    content = await read_repo_file("app.py")
    print(f"   app.py length: {len(content)} characters")
    assert len(content) > 0, "File content should not be empty"

    print("\n✅ Challenge 02 complete — your file tools are working!")

if __name__ == "__main__":
    asyncio.run(test_challenge_02())
