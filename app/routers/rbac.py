"""
Router - TOPIC 2: Role-Based and Permission-Based Access Control
RBAC and ACL Implementation
"""
from fastapi import APIRouter, HTTPException, status, Depends
from typing import List
from app.core.dependencies import (
    get_current_user,
    require_permission,
    require_role,
    get_permission_context
)
from app.core.access_control import (
    RBACManager, ACLManager, Roles, Permissions, PermissionContext
)
from app.schemas.user import UserPayload

router = APIRouter(prefix="/api/v1/rbac", tags=["RBAC & ACL"])


@router.get(
    "/permissions",
    summary="Get Available Permissions",
    description="""
    **TOPIC 2: Fine-Grained Access Control**
    
    Returns all available permissions in the system.
    
    Demonstrates:
    - Permission enumeration
    - System-wide permission structure
    - Permission documentation
    
    **Test Steps:**
    1. No authentication needed
    2. View all permissions in system
    3. See permission structure
    """
)
async def get_all_permissions() -> dict:
    """Get all available permissions"""
    return {
        "permissions": [p.value for p in Permissions],
        "count": len(Permissions)
    }


@router.get(
    "/roles",
    summary="Get All Roles",
    description="""
    **TOPIC 2: Role Hierarchy**
    
    Returns all roles with their permissions.
    """
)
async def get_all_roles() -> dict:
    """Get all roles and their permissions"""
    roles_data = {}
    for role in Roles:
        roles_data[role.value] = RBACManager.get_role_permissions(role.value)
    
    return {"roles": roles_data}


@router.get(
    "/my-permissions",
    summary="Get My Permissions",
    description="""
    **TOPIC 2: User Permission View**
    
    Returns all permissions for the authenticated user.
    
    **Real-world use:**
    - Show available features in UI
    - Hide disabled buttons
    - Display permission-based UI
    
    **Test Steps:**
    1. Login as different users (user, manager, admin)
    2. Check different permissions for each role
    3. See how UI would change based on permissions
    """
)
async def get_my_permissions(user: UserPayload = Depends(get_current_user)) -> dict:
    """Get current user's permissions"""
    return {
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role,
        "permissions": user.permissions,
        "permission_count": len(user.permissions)
    }


@router.get(
    "/user-data",
    summary="Get User Data (RBAC Protected)",
    description="""
    **TOPIC 2: Role-Based Protection**
    
    Endpoint accessible only to users with USER_READ permission.
    
    Demonstrates:
    - Permission-based endpoint protection
    - Automatic authorization
    - Permission enforcement
    
    **Test Steps:**
    1. Login as admin - should succeed ✓
    2. Login as manager - should succeed ✓
    3. Login as user - should succeed ✓
    4. Login as guest - should fail (no USER_READ permission) ✗
    """
)
async def get_user_data(
    user: UserPayload = Depends(require_permission(Permissions.USER_READ.value))
) -> dict:
    """
    Get user data (requires USER_READ permission).
    Automatically protected by permission check.
    """
    return {
        "message": "You have USER_READ permission",
        "data": {
            "total_users": 42,
            "active_users": 38,
            "last_login": "2024-01-15T10:30:00Z"
        },
        "accessed_by": user.username
    }


@router.post(
    "/user-management/create",
    summary="Create User (Admin Only)",
    description="""
    **TOPIC 2: Role Restriction**
    
    Endpoint accessible only to ADMIN role.
    
    Demonstrates:
    - Strict role-based protection
    - Admin-only operations
    - Role enforcement
    
    **Test Steps:**
    1. Login as admin - should succeed ✓
    2. Login as manager - should fail (not admin role) ✗
    3. Try with fake token - should fail ✗
    """
)
async def create_user(
    data: dict,
    user: UserPayload = Depends(require_role(Roles.ADMIN.value))
) -> dict:
    """
    Create new user (admin only).
    Automatically protected by role check.
    """
    return {
        "message": "User created successfully",
        "created_by": user.username,
        "role": user.role
    }


@router.post(
    "/admin-panel",
    summary="Admin Panel Access",
    description="""
    **TOPIC 2: Admin-Only Access**
    
    Demonstrates admin-level access control.
    
    **Features:**
    - System settings
    - User management
    - Audit logs
    - Advanced configuration
    
    **Test Steps:**
    1. Login as admin - should succeed ✓
    2. Check admin-only features
    3. Try as manager - should fail ✗
    """
)
async def admin_panel(
    user: UserPayload = Depends(require_permission(Permissions.ADMIN_ACCESS.value))
) -> dict:
    """Access admin panel (requires ADMIN_ACCESS permission)"""
    return {
        "message": "Welcome to admin panel",
        "user": user.username,
        "features": [
            "User Management",
            "System Settings",
            "Audit Logs",
            "Performance Monitoring"
        ]
    }


@router.get(
    "/resource-access",
    summary="ACL Resource Access Demo",
    description="""
    **TOPIC 2: Fine-Grained ACL**
    
    Demonstrates Access Control List (ACL) for resource access.
    
    **Scenario:**
    - User wants to access a post
    - Check if:
      1. User is post owner (always allowed)
      2. User is in same team (manager level)
      3. Admin override
    
    **Real-world use:**
    - Blog posts (own vs team vs public)
    - Documents (owner, team, company)
    - Data (user, department, organization)
    
    **Test Steps:**
    1. Login as different users
    2. Test resource ownership ACL
    3. See how access is determined
    """
)
async def check_resource_access(
    resource_owner_id: int = 1,
    resource_team_id: int = 10,
    context: PermissionContext = Depends(get_permission_context)
) -> dict:
    """
    Check if current user can access a resource based on ACL.
    
    Demonstrates:
    - Ownership check
    - Team membership check
    - Admin override
    """
    
    # Check resource access
    has_access = ACLManager.can_access_resource(
        user_id=context.user_id,
        resource_owner_id=resource_owner_id,
        resource_team_id=resource_team_id,
        user_team_id=10,  # Mock user team ID
        required_permission=Permissions.RESOURCE_OWN.value
    )
    
    # Check modify access
    can_modify = ACLManager.can_modify_resource(
        user_id=context.user_id,
        resource_owner_id=resource_owner_id,
        user_role=context.role
    )
    
    return {
        "user_id": context.user_id,
        "user_role": context.role,
        "resource_owner_id": resource_owner_id,
        "can_access": has_access or context.role == Roles.ADMIN.value,
        "can_modify": can_modify,
        "access_reason": (
            "Owner" if context.user_id == resource_owner_id
            else "Admin Override" if context.role == Roles.ADMIN.value
            else "Team Member" if context.team_id == resource_team_id
            else "No Access"
        )
    }


@router.get(
    "/permission-matrix",
    summary="Permission Matrix by Role",
    description="""
    **TOPIC 2: Permission Hierarchy**
    
    Shows complete permission matrix for all roles.
    
    **Real-world application:**
    - Display permission table in documentation
    - Show access levels in admin UI
    - Plan role structure
    """
)
async def get_permission_matrix() -> dict:
    """Get complete permission matrix"""
    matrix = {}
    
    for role in Roles:
        permissions = RBACManager.get_role_permissions(role.value)
        matrix[role.value] = {
            "total_permissions": len(permissions),
            "permissions": permissions
        }
    
    return {
        "permission_matrix": matrix,
        "total_roles": len(Roles),
        "total_permissions": len(Permissions)
    }
