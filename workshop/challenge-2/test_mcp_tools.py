"""Test what MCP tools are available from GitHub Copilot endpoint"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
from challenge_01_repo_access import github_mcp_tool, chat_client_mcp
from agent_framework import Agent

async def test_available_tools():
    # Create a simple agent
    agent = Agent(
        client=chat_client_mcp,
        name="ToolTester",
        instructions="You help discover what tools are available.",
        tools=[github_mcp_tool]
    )
    
    # Ask what tools it has
    result = await agent.run(
        "What MCP tools do you have available? List each tool name and what it does."
    )
    print("Available MCP tools:")
    print(result.text)
    
    print("\n" + "="*70)
    print("Trying to use get_file_contents tool explicitly:")
    result2 = await agent.run(
        "Use the get_file_contents tool to read app.py from galshohat/vulnerable-app"
    )
    print(result2.text)

if __name__ == "__main__":
    asyncio.run(test_available_tools())
