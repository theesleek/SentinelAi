"""Establish the initial migration baseline.

Application tables remain managed by the existing SQLite initialization until
the Phase 2B repository/schema migration is implemented.
"""

from typing import Sequence, Union


revision: str = "0001_database_foundation"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None
BASELINE_ONLY = True


def upgrade() -> None:
    """This baseline creates no application tables in Phase 2A.1."""
    pass


def downgrade() -> None:
    """There are no Phase 2A.1 application objects to remove."""
    pass
