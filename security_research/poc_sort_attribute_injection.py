#!/usr/bin/env python3
"""
Proof of Concept: Potential Attribute Injection via sort_column Parameter
=========================================================================

This POC investigates a potential vulnerability in the sort_column parameter
of the list_memories endpoint.

Location: /openmemory/api/app/routers/memories.py:157
Code: sort_field = getattr(Memory, sort_column, None)

Vulnerability Type: Attribute Injection / Information Disclosure
Severity: MEDIUM (depends on exploitability)

The code uses getattr() with user-controlled input (sort_column) to dynamically
access attributes of the Memory model. While it checks if the attribute exists,
this could potentially leak information about the model structure or cause
unexpected behavior.
"""

import requests
import json

class SortAttributeInjection:
    """Tests for attribute injection in sort_column parameter"""

    def __init__(self, api_url: str = "http://localhost:8765"):
        self.api_url = api_url
        self.base_url = f"{api_url}/api/v1"

    def test_sort_parameter(self, user_id: str, sort_column: str, sort_direction: str = "asc"):
        """
        Tests various sort_column values to identify potential injection points.

        Args:
            user_id: User ID
            sort_column: Column name to test
            sort_direction: Sort direction (asc/desc)

        Returns:
            API response
        """
        endpoint = f"{self.base_url}/memories/"
        params = {
            "user_id": user_id,
            "sort_column": sort_column,
            "sort_direction": sort_direction
        }

        try:
            response = requests.get(endpoint, params=params)
            return {
                "status_code": response.status_code,
                "response": response.json() if response.status_code == 200 else response.text,
                "success": response.status_code == 200
            }
        except Exception as e:
            return {
                "status_code": None,
                "response": str(e),
                "success": False
            }


def test_attribute_injection():
    """
    Tests various attribute names to see if we can access internal
    attributes or cause errors that leak information.
    """

    print("=" * 80)
    print("TESTING: Attribute Injection via sort_column Parameter")
    print("=" * 80)
    print()

    tester = SortAttributeInjection()
    user_id = "test_user"

    # Test cases
    test_cases = [
        # Valid attributes
        ("memory", "Should work - valid attribute"),
        ("created_at", "Should work - valid attribute"),
        ("categories", "Should work - valid attribute"),

        # Potentially dangerous attributes
        ("__class__", "Attempt to access class attribute"),
        ("__dict__", "Attempt to access object dictionary"),
        ("__module__", "Attempt to access module name"),
        ("__init__", "Attempt to access constructor"),
        ("metadata", "Internal metadata attribute"),
        ("query", "SQLAlchemy query attribute"),

        # SQL injection attempts
        ("id; DROP TABLE memories--", "SQL injection attempt"),
        ("id' OR '1'='1", "SQL injection attempt"),

        # Path traversal
        ("../../../etc/passwd", "Path traversal attempt"),
    ]

    print("Testing various sort_column values:")
    print("-" * 80)

    for test_value, description in test_cases:
        print(f"\nTest: {description}")
        print(f"Value: {test_value}")

        result = tester.test_sort_parameter(user_id, test_value)

        if result["success"]:
            print(f"✅ Status: {result['status_code']} - Request succeeded")
            print(f"   Response: {json.dumps(result['response'], indent=2)[:200]}...")
        else:
            print(f"❌ Status: {result['status_code']} - Request failed")
            print(f"   Error: {result['response'][:200]}...")

    print()
    print("-" * 80)
    print()
    print("ANALYSIS:")
    print("-" * 80)
    print("The code uses: sort_field = getattr(Memory, sort_column, None)")
    print()
    print("CURRENT MITIGATION:")
    print("- getattr() returns None if attribute doesn't exist")
    print("- This prevents AttributeError exceptions")
    print()
    print("POTENTIAL ISSUES:")
    print("1. No whitelist of allowed sort columns")
    print("2. Could access internal/private attributes")
    print("3. Could reveal model structure through timing attacks")
    print("4. No input validation on sort_column")
    print()
    print("RECOMMENDATION:")
    print("Use a whitelist of allowed sort columns instead of dynamic getattr()")
    print()
    print("Example fix:")
    print('ALLOWED_SORT_COLUMNS = {"memory": Memory.content, "created_at": Memory.created_at}')
    print('sort_field = ALLOWED_SORT_COLUMNS.get(sort_column)')
    print()


if __name__ == "__main__":
    test_attribute_injection()
