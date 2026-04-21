"""Repository base class with query scoping support."""

from sqlalchemy import Select
from sqlalchemy.ext.asyncio import AsyncSession

from lib.db.base import Base


class BaseRepository:
    """Repository base class. Provides _scope_query override point."""

    def __init__(self, session: AsyncSession, user_id: str | None = None):
        self.session = session
        self.user_id = user_id

    def _scope_query(self, stmt: Select, model: type[Base]) -> Select:
        """Query scope limiter. Applies user_id filter if user_id is set."""
        if self.user_id is None:
            return stmt

        # 检查模型是否有 user_id 字段
        if hasattr(model, "user_id"):
            return stmt.where(model.user_id == self.user_id)

        return stmt
