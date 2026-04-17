"""
Dependencies - FastAPI Dependency Injection
Used for authentication and authorization checks
"""
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials as HTTPAuthCredentials
from typing import Optional
from app.core.security import JWTHandler
from app.core.access_control import PermissionContext, RBACManager
from app.schemas.user import UserPayload

security = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthCredentials = Depends(security)
) -> UserPayload:
    """
    Extract and validate current user from JWT token.
    
    This is used in all protected endpoints to:
    1. Verify JWT signature
    2. Check token expiration
    3. Extract user information
    4. Return user context
    """
    token = credentials.credentials
    
    payload = JWTHandler.verify_token(token, token_type="access")
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    user = UserPayload(
        user_id=payload.get("user_id"),
        username=payload.get("sub"),
        role=payload.get("role", "user"),
        permissions=payload.get("permissions", [])
    )
    
    return user


async def get_current_user_optional(
    credentials: Optional[HTTPAuthCredentials] = Depends(security)
) -> Optional[UserPayload]:
    """Get current user if authenticated, otherwise None"""
    if not credentials:
        return None
    
    return await get_current_user(credentials)


def require_permission(permission: str):
    """
    Dependency to require specific permission.
    
    Usage:
        @app.get("/admin")
        async def admin_endpoint(user: UserPayload = Depends(require_permission("admin:access"))):
            return {"message": "Admin access granted"}
    """
    async def permission_checker(user: UserPayload = Depends(get_current_user)) -> UserPayload:
        if not RBACManager.has_permission(user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied. Required: {permission}"
            )
        return user
    
    return permission_checker


def require_role(role: str):
    """Dependency to require specific role"""
    async def role_checker(user: UserPayload = Depends(get_current_user)) -> UserPayload:
        if user.role != role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role: {role}"
            )
        return user
    
    return role_checker


def require_any_role(*roles: str):
    """Dependency to require any of the given roles"""
    async def role_checker(user: UserPayload = Depends(get_current_user)) -> UserPayload:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required one of: {', '.join(roles)}"
            )
        return user
    
    return role_checker


async def get_permission_context(
    user: UserPayload = Depends(get_current_user)
) -> PermissionContext:
    """Get full permission context for user"""
    return PermissionContext(
        user_id=user.user_id,
        username=user.username,
        role=user.role,
        permissions=user.permissions
    )
