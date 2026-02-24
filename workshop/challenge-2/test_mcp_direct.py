"""Test GitHub Copilot MCP endpoint directly"""

import os
import requests
import json
from dotenv import load_dotenv

load_dotenv()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
MCP_URL = "https://api.githubcopilot.com/mcp/"

headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Content-Type": "application/json"
}

# Try to call get_file_contents via MCP endpoint
# MCP uses JSON-RPC 2.0 protocol
payload = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "name": "get_file_contents",
        "arguments": {
            "owner": "galshohat",
            "repo": "vulnerable-app",
            "path": "app.py"
        }
    }
}

print("Calling GitHub Copilot MCP endpoint...")
print(f"URL: {MCP_URL}")
print(f"Payload: {json.dumps(payload, indent=2)}")
print()

response = requests.post(MCP_URL, headers=headers, json=payload)

print(f"Status: {response.status_code}")
print(f"Response: {response.text[:500]}")
