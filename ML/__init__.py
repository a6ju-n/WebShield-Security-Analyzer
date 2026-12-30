"""Offline ML utilities. Importing this package never trains or loads models."""


def load_tests(loader, tests, pattern):
    """Leave standalone historical experiment scripts out of unittest discovery."""
    return tests
