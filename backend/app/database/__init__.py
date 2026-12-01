"""Database connection package."""

from app.database.repository import get_repository, set_repository

__all__ = ["get_repository", "set_repository"]
