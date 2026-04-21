"""User repository for managing user records."""

from sqlalchemy import select

from lib.db.models.user import User
from lib.db.repositories.base import BaseRepository


class UserRepository(BaseRepository):
    """Repository for User model operations."""

    async def get(self, user_id: str) -> dict | None:
        """Get user by ID.

        Args:
            user_id: User ID

        Returns:
            User dict or None if not found
        """
        stmt = select(User).where(User.id == user_id)
        result = await self.session.execute(stmt)
        user = result.scalar_one_or_none()
        if user is None:
            return None
        return {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "is_active": user.is_active,
            "created_at": user.created_at,
            "updated_at": user.updated_at,
        }

    async def create(
        self,
        id: str,
        username: str,
        role: str = "user",
        is_active: bool = True,
    ) -> dict:
        """Create a new user.

        Args:
            id: User ID
            username: Username
            role: User role (default: "user")
            is_active: Active status (default: True)

        Returns:
            Created user dict
        """
        user = User(
            id=id,
            username=username,
            role=role,
            is_active=is_active,
        )
        self.session.add(user)
        await self.session.flush()
        return {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "is_active": user.is_active,
            "created_at": user.created_at,
            "updated_at": user.updated_at,
        }
