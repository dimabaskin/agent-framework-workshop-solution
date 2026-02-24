"""Test get_file_list directly"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _paths  # noqa: F401

from challenge_05_secrets_scanner import get_file_list

try:
    result = get_file_list()
    print(f"Success! Files:\n{result}")
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
