"""
Security - JWT, Password Hashing, and Token Management
TOPIC 1: Advanced Authentication Flow
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from jose import JWTError, jwt
from passlib.context import CryptContext
from app.core.config import settings

# Password hashing context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class JWTHandler:
    """
    Handles JWT token creation and validation.
    
    TOPIC 1: JWT Authentication with Refresh Tokens
    - Access tokens: Short-lived (15 minutes)
    - Refresh tokens: Long-lived (7 days)
    - Session tracking with token metadata
    """
    
    @staticmethod
    def create_tokens(
        subject: str,
        user_id: int,
        role: str,
        permissions: list = None,
        expires_delta_minutes: Optional[int] = None
    ) -> Dict[str, str]:
        """
        Create both access and refresh tokens.
        
        Args:
            subject: Username or email
            user_id: User ID
            role: User role
            permissions: List of permissions
            expires_delta_minutes: Custom expiration time
        
        Returns:
            Dict with access_token and refresh_token
        """
        
        # Create Access Token (short-lived)
        access_token = JWTHandler.create_access_token(
            subject=subject,
            user_id=user_id,
            role=role,
            permissions=permissions or [],
            expires_delta_minutes=expires_delta_minutes
        )
        
        # Create Refresh Token (long-lived)
        refresh_token = JWTHandler.create_refresh_token(
            subject=subject,
            user_id=user_id
        )
        
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer"
        }
    
    @staticmethod
    def create_access_token(
        subject: str,
        user_id: int,
        role: str,
        permissions: list = None,
        expires_delta_minutes: Optional[int] = None
    ) -> str:
        """Create short-lived access token with user info"""
        if expires_delta_minutes is None:
            expires_delta_minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES
        
        expire = datetime.now(timezone.utc) + timedelta(minutes=expires_delta_minutes)
        
        to_encode = {
            "sub": subject,
            "user_id": user_id,
            "role": role,
            "permissions": permissions or [],
            "exp": expire,
            "type": "access",
            "iat": datetime.now(timezone.utc)
        }
        
        encoded_jwt = jwt.encode(
            to_encode,
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        return encoded_jwt
    
    @staticmethod
    def create_refresh_token(subject: str, user_id: int) -> str:
        """Create long-lived refresh token"""
        expire = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )
        
        to_encode = {
            "sub": subject,
            "user_id": user_id,
            "exp": expire,
            "type": "refresh",
            "iat": datetime.now(timezone.utc)
        }
        
        encoded_jwt = jwt.encode(
            to_encode,
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM
        )
        return encoded_jwt
    
    @staticmethod
    def verify_token(token: str, token_type: str = "access") -> Optional[Dict[str, Any]]:
        """
        Verify and decode JWT token.
        
        Args:
            token: JWT token string
            token_type: Either "access" or "refresh"
        
        Returns:
            Token payload if valid, None if invalid
        """
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM]
            )
            
            # Verify token type
            if payload.get("type") != token_type:
                return None
            
            return payload
        except JWTError:
            return None
    
    @staticmethod
    def refresh_access_token(refresh_token: str) -> Optional[str]:
        """
        Generate new access token from refresh token.
        
        This implements secure session handling by:
        1. Validating the refresh token
        2. Extracting user info
        3. Creating new access token
        """
        payload = JWTHandler.verify_token(refresh_token, token_type="refresh")
        
        if not payload:
            return None
        
        # Create new access token with same user info
        new_access_token = JWTHandler.create_access_token(
            subject=payload.get("sub"),
            user_id=payload.get("user_id"),
            role=payload.get("role", "user"),
            permissions=payload.get("permissions", [])
        )
        
        return new_access_token


class PasswordHandler:
    """Handles password hashing and verification"""
    
    @staticmethod
    def hash_password(password: str) -> str:
        """Hash password using bcrypt"""
        # bcrypt has a 72-byte password limit. Encode to UTF-8 and truncate if necessary.
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 72:
            pw_bytes = pw_bytes[:72]
        return pwd_context.hash(pw_bytes)
    
    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """Verify plain password against hashed password"""
        pw_bytes = plain_password.encode("utf-8")
        if len(pw_bytes) > 72:
            pw_bytes = pw_bytes[:72]
        return pwd_context.verify(pw_bytes, hashed_password)
