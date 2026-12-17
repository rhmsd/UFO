#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Test script for optional fields in BaseModel schemas.

This script verifies that created_at and updated_at fields are now optional
and that task_description has been removed from TaskStarSchema.
"""

from galaxy.agents.schema import (
    TaskStarSchema,
    TaskStarLineSchema,
    TaskConstellationSchema,
)


def test_optional_fields():
    """Test that created_at and updated_at fields are optional."""
    # Test TaskStarSchema with minimal required fields
    minimal_task_data = {
        "task_id": "minimal_task",
        "name": "Minimal Task",
        "description": "A task with minimal fields",
    }

    task_schema = TaskStarSchema(**minimal_task_data)
    assert task_schema.created_at is None
    assert task_schema.updated_at is None

    # Test TaskStarLineSchema with minimal required fields
    minimal_line_data = {
        "line_id": "minimal_line",
        "from_task_id": "task1",
        "to_task_id": "task2",
    }

    line_schema = TaskStarLineSchema(**minimal_line_data)
    assert line_schema.created_at is None
    assert line_schema.updated_at is None

    # Test TaskConstellationSchema with minimal required fields
    minimal_constellation_data = {
        "constellation_id": "minimal_constellation",
        "name": "Minimal Constellation",
    }

    constellation_schema = TaskConstellationSchema(**minimal_constellation_data)
    assert constellation_schema.created_at is None
    assert constellation_schema.updated_at is None


def test_task_description_removed():
    """Test that task_description field has been removed from TaskStarSchema."""
    # Check that task_description is not in the model fields
    task_schema_fields = set(TaskStarSchema.model_fields.keys())
    assert (
        "task_description" not in task_schema_fields
    ), "task_description field still exists in TaskStarSchema"

    # Creating a schema with task_description should ignore the unknown field
    task_data = {
        "task_id": "test_task",
        "name": "Test Task",
        "description": "Test description",
        "task_description": "This should be ignored",
    }

    task_schema = TaskStarSchema(**task_data)

    # Check that task_description is not accessible
    assert not hasattr(
        task_schema, "task_description"
    ), "task_description attribute still accessible"


def test_backwards_compatibility():
    """Test that the changes don't break backwards compatibility."""
    # Test with full data including timestamps
    full_task_data = {
        "task_id": "full_task",
        "name": "Full Task",
        "description": "A task with all fields",
        "created_at": "2025-09-29T06:44:00.951923+00:00",
        "updated_at": "2025-09-29T06:44:00.951923+00:00",
        "priority": "HIGH",
        "status": "PENDING",
    }

    task_schema = TaskStarSchema(**full_task_data)
    assert task_schema.created_at == "2025-09-29T06:44:00.951923+00:00"
    assert task_schema.updated_at == "2025-09-29T06:44:00.951923+00:00"

    # Test JSON serialization
    json_data = task_schema.model_dump_json()
    restored_schema = TaskStarSchema.model_validate_json(json_data)
    assert restored_schema == task_schema


def main():
    """Run all tests."""
    print("🚀 Testing BaseModel Schema Modifications\n")

    tests = [
        test_optional_fields,
        test_task_description_removed,
        test_backwards_compatibility,
    ]
    success = True

    for test in tests:
        try:
            test()
        except Exception as e:
            print(f"❌ {test.__name__} failed: {e}")
            success = False

    if success:
        print("\n🎉 All tests passed successfully!")
        print("\n📊 Test Summary:")
        print("   ✅ created_at and updated_at are now optional")
        print("   ✅ task_description field has been removed")
        print("   ✅ Backwards compatibility maintained")
    else:
        print("\n❌ Some tests failed!")

    return success


if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
