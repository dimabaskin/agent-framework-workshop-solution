"""Test list_repo_files directly"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

import asyncio
from challenge_02_file_tools import list_repo_files

async def test():
    try:
        result = await list_repo_files()
        print(f"Success! Files:\n{result}")
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test())
