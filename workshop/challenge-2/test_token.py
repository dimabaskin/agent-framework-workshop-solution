"""Test GitHub token permissions"""

import os
import requests
from dotenv import load_dotenv

load_dotenv()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")

# Test token with GitHub API directly
headers = {"Authorization": f"Bearer {GITHUB_TOKEN}"}

# Try to get file contents directly via GitHub REST API
response = requests.get(
    "https://api.github.com/repos/galshohat/vulnerable-app/contents/app.py",
    headers=headers
)

print(f"Status: {response.status_code}")
print(f"Response headers (X-OAuth-Scopes): {response.headers.get('X-OAuth-Scopes', 'N/A')}")

if response.status_code == 200:
    print("\n✅ Token CAN read file contents via GitHub API")
    data = response.json()
    print(f"File size: {data.get('size')} bytes")
    print(f"File encoding: {data.get('encoding')}")
else:
    print(f"\n❌ Token CANNOT read file contents")
    print(f"Error: {response.json()}")
