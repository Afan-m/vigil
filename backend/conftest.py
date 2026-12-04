import sys
from pathlib import Path

import pytest

# Ensure backend directory is in sys.path so 'from app.xxx import ...' resolves
# when pytest is launched from either the project root or the backend directory.
backend_dir = str(Path(__file__).resolve().parent)
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)


@pytest.fixture(autouse=True)
def reset_assessment_repository():
    """Ensure in-memory repositories are empty before and after each test."""
    from app.core.repository import (
        assessment_repository,
        exploitation_repository,
        finding_repository,
        plan_repository,
        reconnaissance_repository,
    )

    assessment_repository.clear()
    finding_repository.clear()
    plan_repository.clear()
    reconnaissance_repository.clear()
    exploitation_repository.clear()
    yield
    assessment_repository.clear()
    finding_repository.clear()
    plan_repository.clear()
    reconnaissance_repository.clear()
    exploitation_repository.clear()



