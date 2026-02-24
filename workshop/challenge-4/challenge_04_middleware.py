"""
Challenge 04 — Observability Middleware
=======================================
In production, you need visibility into what your scanning agents
are doing: which files they're reading, which tools they're calling,
how long each scan takes, and what errors occur.

Your task: Build middleware that logs agent execution and tool calls,
providing an audit trail of the entire scanning process.

Export:
    agent_logging_middleware    — middleware that logs agent runs
    tool_logging_middleware     — middleware that logs tool invocations
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
import os
import time
import nest_asyncio
nest_asyncio.apply()

from dotenv import load_dotenv
from agent_framework import (
    AgentContext, FunctionInvocationContext,
    Agent, agent_middleware, function_middleware
)
from typing import Callable, Awaitable

from shared_models import GITHUB_REPO, create_mcp_client, create_chat_client

load_dotenv()

chat_client = create_chat_client()
chat_client_mcp = create_mcp_client()

# Import tools from previous challenges
from challenge_02_file_tools import read_repo_file, list_repo_files


# ═════════════════════════════════════════════════════════════════════
# TODO: Create agent_logging_middleware
#
# This middleware wraps the entire agent execution. It should:
#   - Log when an agent starts processing (with message count)
#   - Time how long the agent takes
#   - Log when the agent finishes (with duration)
#
# IMPORTANT: You MUST decorate with @agent_middleware so the
# framework recognizes this as agent-level middleware.
#
# Signature:
#   @agent_middleware
#   async def agent_logging_middleware(
#       context: AgentContext,
#       call_next: Callable[[], Awaitable[None]],
#   ) -> None:
#
# Think about:
#   - What information is available on AgentContext?
#     (e.g., context.messages for the conversation history)
#   - How do you pass control to the actual agent? (await call_next())
#   - Note: call_next() takes NO arguments
#   - Where do you measure start/end time?
#
# Assign to: agent_logging_middleware
# ═════════════════════════════════════════════════════════════════════

@agent_middleware
async def agent_logging_middleware(
    context: AgentContext,
    call_next: Callable[[], Awaitable[None]],
) -> None:
    """Middleware that logs agent execution with timing."""
    # Get agent name and message count
    agent_name = context.agent.name if hasattr(context, 'agent') and context.agent else "Agent"
    message_count = len(context.messages) if hasattr(context, 'messages') and context.messages else 0
    
    print(f"🤖 [{agent_name}] Starting execution with {message_count} message(s)")
    
    # Record start time
    start_time = time.time()
    
    try:
        # Call the next middleware or the agent itself
        await call_next()
    finally:
        # Record end time and calculate duration
        duration = time.time() - start_time
        print(f"✅ [{agent_name}] Finished in {duration:.2f} seconds")


# ═════════════════════════════════════════════════════════════════════
# TODO: Create tool_logging_middleware
#
# This middleware wraps individual tool/function calls. It should:
#   - Log which tool is being called and with what arguments
#   - Log the tool's result (truncated if long)
#
# IMPORTANT: You MUST decorate with @function_middleware so the
# framework recognizes this as function-level middleware.
#
# Signature:
#   @function_middleware
#   async def tool_logging_middleware(
#       context: FunctionInvocationContext,
#       next: Callable[[FunctionInvocationContext], Awaitable[None]],
#   ) -> None:
#
# Think about:
#   - What properties does FunctionInvocationContext have?
#     (e.g., context.function.name, context.arguments, context.result)
#   - How do you invoke the tool? (await next())
#   - Note: next() takes NO arguments (same as agent middleware)
#   - How do you get the result after calling next()?
#
# Assign to: tool_logging_middleware
# ═════════════════════════════════════════════════════════════════════

@function_middleware
async def tool_logging_middleware(
    context: FunctionInvocationContext,
    next: Callable[[FunctionInvocationContext], Awaitable[None]],
) -> None:
    """Middleware that logs tool/function invocations."""
    # Get function name and arguments
    function_name = context.function.name if hasattr(context, 'function') and context.function else "unknown"
    arguments = context.arguments if hasattr(context, 'arguments') else {}
    
    # Format arguments for logging (truncate if needed)
    args_str = str(arguments)[:100]
    if len(str(arguments)) > 100:
        args_str += "..."
    
    print(f"  🔧 Calling tool: {function_name}({args_str})")
    
    # Call the actual tool/function - NO arguments!
    await next()
    
    # Get and log the result (truncated if long)
    result = context.result if hasattr(context, 'result') else None
    result_str = str(result)[:150]
    if result and len(str(result)) > 150:
        result_str += "..."
    
    print(f"  ✓ Tool result: {result_str}")


# ─── Test (DO NOT MODIFY) ────────────────────────────────────────────
async def test_challenge_04():
    assert agent_logging_middleware is not None, "agent_logging_middleware is not set"
    assert tool_logging_middleware is not None, "tool_logging_middleware is not set"

    # Create a test agent with both middleware
    test_agent = chat_client.as_agent(
        name="MiddlewareTestAgent",
        instructions="You are a test agent. Use the provided tools to read files.",
        tools=[read_repo_file, list_repo_files],
        middleware=[agent_logging_middleware, tool_logging_middleware]
    )

    print("🔧 Testing middleware with a scan operation...\n")
    result = await test_agent.run(
        f"List the files in {GITHUB_REPO} and then read the contents of app.py"
    )
    print(f"\n📝 Agent response: {result.text[:200]}...")
    print("\n✅ Challenge 04 complete — observability middleware working!")

if __name__ == "__main__":
    asyncio.run(test_challenge_04())
