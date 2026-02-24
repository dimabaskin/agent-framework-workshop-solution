"""Debug what properties result has"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
from shared_models import GITHUB_REPO, VulnerabilityList, create_chat_client
from agent_framework import Agent
from challenge_05_secrets_scanner import get_file_list, get_file_contents

chat_client = create_chat_client()

async def test():
    test_agent = Agent(
        client=chat_client,
        name="TestAgent",
        instructions="Scan for 1-2 secrets and return findings.",
        tools=[get_file_list, get_file_contents],
        response_format=VulnerabilityList,
    )
    
    result = await test_agent.run("List files and find 1-2 secrets from .env")
    
    print("=== Result object properties ===")
    print(f"Type: {type(result)}")
    print(f"Dir: {[x for x in dir(result) if not x.startswith('_')]}")
    print(f"\n=== result.text (first 500 chars) ===")
    print(result.text[:500])
    
    if hasattr(result, 'data'):
        print(f"\n=== result.data ===")
        print(result.data)
    
    if hasattr(result, 'value'):
        print(f"\n=== result.value ===")
        print(result.value)
        print(f"Type: {type(result.value)}")

if __name__ == "__main__":
    asyncio.run(test())
