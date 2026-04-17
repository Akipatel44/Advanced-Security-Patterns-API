"""
Router - TOPIC 1: Advanced Authentication Flow
JWT, Refresh Tokens, and Secure Session Handling
"""
from fastapi import APIRouter, HTTPException, status, Depends
from datetime import datetime
from app.core.security import JWTHandler, PasswordHandler
from app.core.dependencies import get_current_user
from app.core.access_control import RBACManager
from app.schemas.user import (
    LoginRequest, LoginResponse, RefreshTokenRequest, UserPayload
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

# Mock user database (in real app, use actual database)
MOCK_USERS = {
    "user@example.com": {
        "user_id": 1,
        "username": "john_doe",
        "email": "user@example.com",
        "password_hash": PasswordHandler.hash_password("Password123"),
        "role": "user"
    },
    "manager@example.com": {
        "user_id": 2,
        "username": "jane_manager",
        "email": "manager@example.com",
        "password_hash": PasswordHandler.hash_password("Password123"),
        "role": "manager"
    },
    "admin@example.com": {
        "user_id": 3,
        "username": "admin_user",
        "email": "admin@example.com",
        "password_hash": PasswordHandler.hash_password("Password123"),
        "role": "admin"
    }
}


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="User Login",
    description="""
    **TOPIC 1: Advanced Authentication Flow**
    
    Login endpoint that demonstrates:
    1. Email and password validation
    2. Password verification with bcrypt
    3. JWT token generation
    4. Refresh token creation
    5. Session initialization
    
    **Real-world example:**
    - User enters credentials
    - Backend validates against password hash
    - If valid, creates both access (15min) and refresh (7day) tokens
    - Client stores tokens and uses access token for API calls
    - When access token expires, client uses refresh token to get new one
    
    **Test Steps:**
    1. Call this endpoint with valid credentials
    2. Receive access_token and refresh_token
    3. Use access_token in Authorization header: "Bearer {access_token}"
    4. Token automatically expires after 15 minutes
    5. Use refresh_token to get new access_token without re-login
    """
)
async def login(request: LoginRequest) -> LoginResponse:
    """
    Authenticate user and return JWT tokens.
    
    This implements secure authentication with:
    - Credential validation
    - Secure password hashing (bcrypt)
    - Token generation
    - Session tracking
    """
    # Find user by email
    user_data = MOCK_USERS.get(request.email)
    
    if not user_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Verify password
    if not PasswordHandler.verify_password(
        request.password,
        user_data["password_hash"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Get user permissions based on role
    permissions = RBACManager.get_role_permissions(user_data["role"])
    
    # Create tokens
    tokens = JWTHandler.create_tokens(
        subject=user_data["username"],
        user_id=user_data["user_id"],
        role=user_data["role"],
        permissions=permissions
    )
    
    return LoginResponse(
        access_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
        token_type=tokens["token_type"]
    )


@router.post(
    "/refresh",
    response_model=LoginResponse,
    summary="Refresh Access Token",
    description="""
    **TOPIC 1: Secure Session Handling**
    
    Refresh endpoint that demonstrates:
    1. Refresh token validation
    2. Session continuity without re-login
    3. Automatic token rotation
    
    **Real-world flow:**
    - User's access token expired
    - Client sends refresh token
    - Backend validates refresh token
    - Backend creates new access token
    - User continues without re-entering password
    
    **Security benefits:**
    - User doesn't need to re-login
    - Old access tokens automatically expire
    - Refresh token has long expiration
    - Automatic session refresh
    
    **Test Steps:**
    1. Get tokens from /login
    2. Wait for access token to expire (or skip wait)
    3. Call this endpoint with refresh_token
    4. Receive new access_token
    5. Use new token for API calls
    """
)
async def refresh_token(request: RefreshTokenRequest) -> LoginResponse:
    """
    Generate new access token from refresh token.
    
    This implements secure session refresh by:
    - Validating the refresh token
    - Creating new access token
    - Maintaining user session
    """
    # Verify refresh token
    new_access_token = JWTHandler.refresh_access_token(request.refresh_token)
    
    if not new_access_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )
    
    return LoginResponse(
        access_token=new_access_token,
        refresh_token=request.refresh_token,  # Return same refresh token
        token_type="bearer"
    )


@router.get(
    "/me",
    response_model=dict,
    summary="Get Current User",
    description="""
    **TOPIC 1: Authentication Verification**
    
    Protected endpoint that returns current authenticated user info.
    
    **Test Steps:**
    1. Login and get access_token
    2. Include token: Authorization: Bearer {access_token}
    3. Receive current user details
    4. Try with invalid token - should get 401
    5. Try without token - should get 401
    """
)
async def get_current_user_info(user: UserPayload = Depends(get_current_user)) -> dict:
    """Get current user information from JWT token"""
    return {
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role,
        "permissions": user.permissions,
        "message": "This data is extracted from your JWT token"
    }


@router.post(
    "/logout",
    summary="User Logout",
    description="""
    **TOPIC 1: Session Termination**
    
    Logout endpoint (token invalidation strategy).
    
    In production, you would:
    1. Add token to blacklist
    2. Invalidate all user sessions
    3. Clear server-side session
    
    Note: JWT tokens can't be revoked on server until expiration.
    Solution: Maintain token blacklist in Redis.
    """
)
async def logout(user: UserPayload = Depends(get_current_user)):
    """
    Logout user (in production, add token to blacklist).
    """
    # In production, add token to Redis blacklist
    return {
        "message": f"Goodbye, {user.username}!",
        "status": "logged_out"
    }
