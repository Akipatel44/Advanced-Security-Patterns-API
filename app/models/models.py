"""User ORM model."""

from sqlalchemy import Boolean, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base_model import BaseModel


class User(BaseModel):
    """Users table - stores user account information."""
    
    __tablename__ = "users"
    
    __table_args__ = (
        Index("ix_users_email", "email", unique=True),
        Index("ix_users_username", "username"),
    )
    
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(50), default="user", nullable=False)
    team_id: Mapped[int] = mapped_column(nullable=True, default=None)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    
    # Relationship
    posts: Mapped[list["Post"]] = relationship("Post", back_populates="user", cascade="all, delete-orphan")
    
    def __repr__(self) -> str:
        return f"<User(id={self.id}, email={self.email}, role={self.role})>"


class Post(BaseModel):
    """Posts table - stores blog posts with optional publishing."""
    
    __tablename__ = "posts"
    
    __table_args__ = (
        Index("ix_posts_user_id", "user_id"),
    )
    
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content: Mapped[str] = mapped_column(nullable=False)
    tags: Mapped[str] = mapped_column(String(500), nullable=True, default=None)  # comma-separated
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    is_published: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    
    # Relationship
    user: Mapped[User] = relationship("User", back_populates="posts")
    
    def __repr__(self) -> str:
        return f"<Post(id={self.id}, title={self.title}, user_id={self.user_id})>"
