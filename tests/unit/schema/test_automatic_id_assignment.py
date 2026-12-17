#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Test script for automatic ID assignment in BaseModel schemas.

This script tests the automatic generation of constellation_id, task_id, and line_id,
as well as the uniqueness validation within constellation contexts.
"""

import pytest

from galaxy.agents.schema import (
    TaskStarSchema,
    TaskStarLineSchema,
    TaskConstellationSchema,
    IDManager,
)


def test_automatic_id_generation():
    """Test automatic ID generation for all schema types."""
    # Test TaskStarSchema automatic task_id generation
    task_data = {
        "name": "Auto Task",
        "description": "Task with auto-generated ID",
    }

    task_schema = TaskStarSchema(**task_data)
    assert task_schema.task_id is not None
    assert task_schema.task_id.startswith("task_")

    # Test TaskStarLineSchema automatic line_id generation
    line_data = {
        "from_task_id": "task1",
        "to_task_id": "task2",
    }

    line_schema = TaskStarLineSchema(**line_data)
    assert line_schema.line_id is not None
    assert line_schema.line_id.startswith("line_")

    # Test TaskConstellationSchema automatic constellation_id generation
    constellation_data = {
        "name": "Auto Constellation",
    }

    constellation_schema = TaskConstellationSchema(**constellation_data)
    assert constellation_schema.constellation_id is not None
    assert constellation_schema.constellation_id.startswith("constellation_")


def test_explicit_id_preservation():
    """Test that explicitly provided IDs are preserved."""
    # Test with explicit IDs
    task_schema = TaskStarSchema(
        task_id="explicit_task_001",
        name="Explicit Task",
        description="Task with explicit ID",
    )
    assert task_schema.task_id == "explicit_task_001"

    line_schema = TaskStarLineSchema(
        line_id="explicit_line_001",
        from_task_id="task1",
        to_task_id="task2",
    )
    assert line_schema.line_id == "explicit_line_001"

    constellation_schema = TaskConstellationSchema(
        constellation_id="explicit_constellation_001",
        name="Explicit Constellation",
    )
    assert constellation_schema.constellation_id == "explicit_constellation_001"


def test_uniqueness_validation():
    """Test uniqueness validation within constellation context."""
    # Create tasks with unique IDs
    task1 = TaskStarSchema(
        task_id="unique_task_001",
        name="Task 1",
        description="First task",
    )

    task2 = TaskStarSchema(
        task_id="unique_task_002",
        name="Task 2",
        description="Second task",
    )

    # Create dependency
    dependency = TaskStarLineSchema(
        line_id="unique_line_001",
        from_task_id="unique_task_001",
        to_task_id="unique_task_002",
    )

    # Create constellation with unique IDs
    constellation = TaskConstellationSchema(
        constellation_id="test_constellation",
        name="Test Constellation",
        tasks={
            "unique_task_001": task1,
            "unique_task_002": task2,
        },
        dependencies={
            "unique_line_001": dependency,
        },
    )
    assert set(constellation.tasks.keys()) == {"unique_task_001", "unique_task_002"}
    assert "unique_line_001" in constellation.dependencies

    # Test duplicate task ID detection
    duplicate_task = TaskStarSchema(
        task_id="unique_task_001",  # Duplicate ID
        name="Duplicate Task",
        description="Task with duplicate ID",
    )

    with pytest.raises(ValueError, match="Duplicate task_id"):
        TaskConstellationSchema(
            constellation_id="test_constellation_bad",
            name="Bad Constellation",
            tasks={
                "unique_task_001": task1,
                "duplicate_task": duplicate_task,
            },
        )


def test_id_manager_context():
    """Test that ID Manager maintains context properly."""
    id_manager = IDManager()

    # Generate task IDs for constellation A
    task_id_1a = id_manager.generate_task_id("constellation_a")
    task_id_2a = id_manager.generate_task_id("constellation_a")

    # Generate task IDs for constellation B
    task_id_1b = id_manager.generate_task_id("constellation_b")
    task_id_2b = id_manager.generate_task_id("constellation_b")

    # Verify uniqueness within each constellation
    assert task_id_1a != task_id_2a
    assert task_id_1b != task_id_2b

    # Test availability check
    assert not id_manager.is_task_id_available("constellation_a", task_id_1a)
    assert id_manager.is_task_id_available("constellation_a", "unused_task_id")


def test_sequential_id_generation():
    """Test that IDs are generated sequentially within constellation context."""
    id_manager = IDManager()
    constellation_id = "seq_test_constellation"

    # Generate multiple task IDs
    task_ids = [id_manager.generate_task_id(constellation_id) for _ in range(5)]

    # Verify they are sequential
    for i, task_id in enumerate(task_ids, 1):
        expected = f"task_{i:03d}"
        assert task_id == expected, f"Expected {expected}, got {task_id}"

    # Generate multiple line IDs
    line_ids = [id_manager.generate_line_id(constellation_id) for _ in range(3)]

    # Verify they are sequential
    for i, line_id in enumerate(line_ids, 1):
        expected = f"line_{i:03d}"
        assert line_id == expected, f"Expected {expected}, got {line_id}"


def test_empty_string_handling():
    """Test that empty strings are treated as None for ID generation."""
    # Test empty string for task_id
    task_schema = TaskStarSchema(
        task_id="",  # Empty string should trigger auto-generation
        name="Empty ID Task",
        description="Task with empty string ID",
    )

    assert task_schema.task_id != ""
    assert task_schema.task_id.startswith("task_")

    # Test empty string for line_id
    line_schema = TaskStarLineSchema(
        line_id="",  # Empty string should trigger auto-generation
        from_task_id="task1",
        to_task_id="task2",
    )

    assert line_schema.line_id != ""
    assert line_schema.line_id.startswith("line_")


def main():
    """Run all tests."""
    print("🚀 Testing Automatic ID Assignment and Validation\n")

    tests = [
        test_automatic_id_generation,
        test_explicit_id_preservation,
        test_uniqueness_validation,
        test_id_manager_context,
        test_sequential_id_generation,
        test_empty_string_handling,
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
        print("   ✅ Automatic ID generation")
        print("   ✅ Explicit ID preservation")
        print("   ✅ Uniqueness validation")
        print("   ✅ Context-aware ID management")
        print("   ✅ Sequential ID generation")
        print("   ✅ Empty string handling")
    else:
        print("\n❌ Some tests failed!")

    return success


if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)
