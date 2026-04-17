"""
Schemas - Pydantic models for request/response validation
TOPIC 3: Secure APIs - Input Validation
"""
from pydantic import BaseModel, EmailStr, Field, validator
from typing import Optional, List
from enum import Enum


class UserPayload(BaseModel):
    """User information extracted from JWT token"""
    user_id: int
    username: str
    role: str
    permissions: List[str] = []


class LoginRequest(BaseModel):
    """
    Login request validation
    
    Demonstrates input validation:
    - Email format validation
    - Password strength requirements
    """
    email: EmailStr = Field(..., description="User email address")
    password: str = Field(..., min_length=6, max_length=50, description="User password")
    
    @validator('password')
    def validate_password(cls, v):
        if not any(char.isupper() for char in v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not any(char.isdigit() for char in v):
            raise ValueError('Password must contain at least one digit')
        return v


class LoginResponse(BaseModel):
    """Login response with tokens"""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 900  # 15 minutes in seconds


class RefreshTokenRequest(BaseModel):
    """Refresh token request"""
    refresh_token: str = Field(..., description="Valid refresh token")


class UserCreate(BaseModel):
    """
    User creation with validation
    
    Validation checks:
    - Email format
    - Password strength
    - Username format
    """
    username: str = Field(..., min_length=3, max_length=50, description="Unique username")
    email: EmailStr = Field(..., description="Valid email address")
    password: str = Field(..., min_length=8, max_length=50, description="Strong password")
    full_name: Optional[str] = Field(None, max_length=100)
    
    @validator('username')
    def validate_username(cls, v):
        if not v.isalnum() and '_' not in v:
            raise ValueError('Username can only contain alphanumeric characters and underscores')
        return v


class UserResponse(BaseModel):
    """User response (no password included)"""
    user_id: int
    username: str
    email: str
    full_name: Optional[str]
    role: str
    permissions: List[str]
    
    class Config:
        from_attributes = True


class PostCreate(BaseModel):
    """
    Post creation with validation
    
    Demonstrates:
    - Field length validation
    - Custom validation
    """
    title: str = Field(..., min_length=5, max_length=200, description="Post title")
    content: str = Field(..., min_length=10, max_length=5000, description="Post content")
    tags: Optional[List[str]] = Field(default=[], max_items=5)
    
    @validator('tags')
    def validate_tags(cls, v):
        if len(v) > 5:
            raise ValueError('Maximum 5 tags allowed')
        return v


class PostResponse(BaseModel):
    """Post response"""
    post_id: int
    title: str
    content: str
    author_id: int
    tags: List[str]
    published: bool
    created_at: str
    
    class Config:
        from_attributes = True


class ErrorResponse(BaseModel):
    """Standard error response"""
    error: str = Field(..., description="Error message")
    status_code: int = Field(..., description="HTTP status code")
    timestamp: str = Field(..., description="Error timestamp")
    path: Optional[str] = None
    details: Optional[dict] = None
