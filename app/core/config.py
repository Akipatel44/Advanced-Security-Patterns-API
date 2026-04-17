"""
Config - Application Settings

Load from .env file. Supports both SQLite (development) and PostgreSQL (production).
"""
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote_plus

from dotenv import load_dotenv
from pydantic_settings import BaseSettings

# Load .env from project root
_env_path = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=_env_path)


class Settings(BaseSettings):
    """Application configuration settings"""
    
    # JWT Settings
    SECRET_KEY: str = "your-secret-key-change-in-production-min-32-chars"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    
    # API Settings
    API_TITLE: str = "Advanced Security Patterns"
    API_VERSION: str = "1.0.0"
    API_DESCRIPTION: str = "JWT Auth, RBAC/ACL, Secure APIs"
    
    # Database - SQLite (default) or PostgreSQL
    DB_TYPE: str = "sqlite"  # sqlite or postgresql
    DB_HOST: str = "localhost"
    DB_PORT: int = 5432
    DB_NAME: str = "security_demo"
    DB_USER: str = "postgres"
    DB_PASSWORD: str = "postgres"
    DATABASE_URL: str = "sqlite:///./security_demo.db"  # Fallback/override
    
    # CORS
    ALLOWED_ORIGINS: list = ["http://localhost:3000", "http://localhost:3001"]
    
    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_PERIOD_SECONDS: int = 60
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
    
    @property
    def database_url(self) -> str:
        """
        Build synchronous database URL.
        Used by Alembic for migrations.
        """
        if self.DATABASE_URL and self.DATABASE_URL != "sqlite:///./security_demo.db":
            return self.DATABASE_URL
        
        if self.DB_TYPE == "mysql":
            user = quote_plus(self.DB_USER)
            password = quote_plus(self.DB_PASSWORD)
            return (
                f"mysql+pymysql://{user}:{password}"
                f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
            )
        
        if self.DB_TYPE == "postgresql":
            user = quote_plus(self.DB_USER)
            password = quote_plus(self.DB_PASSWORD)
            return (
                f"postgresql+psycopg2://{user}:{password}"
                f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
            )
        
        # SQLite
        return self.DATABASE_URL or "sqlite:///./security_demo.db"
    
    @property
    def async_database_url(self) -> str:
        """
        Build asynchronous database URL.
        Used by FastAPI app.
        """
        if self.DATABASE_URL and "sqlite" not in self.DATABASE_URL:
            return self.DATABASE_URL.replace("psycopg2", "asyncpg").replace("pymysql", "aiomysql")
        
        if self.DB_TYPE == "mysql":
            user = quote_plus(self.DB_USER)
            password = quote_plus(self.DB_PASSWORD)
            return (
                f"mysql+aiomysql://{user}:{password}"
                f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
            )
        
        if self.DB_TYPE == "postgresql":
            user = quote_plus(self.DB_USER)
            password = quote_plus(self.DB_PASSWORD)
            return (
                f"postgresql+asyncpg://{user}:{password}"
                f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
            )
        
        # SQLite (asyncio)
        url = self.DATABASE_URL or "sqlite:///./security_demo.db"
        return f"sqlite+aiosqlite:///{url.replace('sqlite:///', '')}"


@lru_cache()
def get_settings():
    """Get cached settings instance."""
    return Settings()


settings = get_settings()
