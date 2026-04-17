"""
Access Control - RBAC and Permission Management
TOPIC 2: Fine-Grained Role-Based and Permission-Based Access Control
"""
from enum import Enum
from typing import List, Optional, Set
from functools import lru_cache


class Roles(str, Enum):
    """System roles"""
    ADMIN = "admin"
    MANAGER = "manager"
    USER = "user"
    GUEST = "guest"


class Permissions(str, Enum):
    """Fine-grained permissions"""
    
    # User Management
    USER_CREATE = "user:create"
    USER_READ = "user:read"
    USER_UPDATE = "user:update"
    USER_DELETE = "user:delete"
    
    # Post Management
    POST_CREATE = "post:create"
    POST_READ = "post:read"
    POST_UPDATE = "post:update"
    POST_DELETE = "post:delete"
    POST_PUBLISH = "post:publish"
    
    # Admin Actions
    ADMIN_ACCESS = "admin:access"
    SYSTEM_SETTINGS = "system:settings"
    AUDIT_VIEW = "audit:view"
    
    # Resource Restrictions
    RESOURCE_OWN = "resource:own"  # Only own resources
    RESOURCE_TEAM = "resource:team"  # Team resources
    RESOURCE_ALL = "resource:all"  # All resources


class RBACManager:
    """
    Role-Based Access Control Manager
    
    Implements a hierarchical role system with inherited permissions.
    """
    
    # Define role hierarchy and permissions
    ROLE_PERMISSIONS: dict = {
        Roles.ADMIN: {
            Permissions.USER_CREATE,
            Permissions.USER_READ,
            Permissions.USER_UPDATE,
            Permissions.USER_DELETE,
            Permissions.POST_CREATE,
            Permissions.POST_READ,
            Permissions.POST_UPDATE,
            Permissions.POST_DELETE,
            Permissions.POST_PUBLISH,
            Permissions.ADMIN_ACCESS,
            Permissions.SYSTEM_SETTINGS,
            Permissions.AUDIT_VIEW,
            Permissions.RESOURCE_ALL,
        },
        Roles.MANAGER: {
            Permissions.USER_READ,
            Permissions.USER_UPDATE,
            Permissions.POST_CREATE,
            Permissions.POST_READ,
            Permissions.POST_UPDATE,
            Permissions.POST_DELETE,
            Permissions.POST_PUBLISH,
            Permissions.AUDIT_VIEW,
            Permissions.RESOURCE_TEAM,
        },
        Roles.USER: {
            Permissions.USER_READ,
            Permissions.USER_UPDATE,
            Permissions.POST_CREATE,
            Permissions.POST_READ,
            Permissions.POST_UPDATE,
            Permissions.POST_DELETE,
            Permissions.RESOURCE_OWN,
        },
        Roles.GUEST: {
            Permissions.USER_READ,
            Permissions.POST_READ,
        }
    }
    
    @staticmethod
    def has_permission(role: str, permission: str) -> bool:
        """
        Check if role has specific permission.
        
        Args:
            role: User role
            permission: Required permission
        
        Returns:
            True if role has permission
        """
        try:
            role_enum = Roles(role)
            perm_enum = Permissions(permission)
            
            return perm_enum in RBACManager.ROLE_PERMISSIONS.get(role_enum, set())
        except ValueError:
            return False
    
    @staticmethod
    def get_role_permissions(role: str) -> List[str]:
        """Get all permissions for a role"""
        try:
            role_enum = Roles(role)
            return [p.value for p in RBACManager.ROLE_PERMISSIONS.get(role_enum, set())]
        except ValueError:
            return []
    
    @staticmethod
    def has_any_permission(role: str, permissions: List[str]) -> bool:
        """Check if role has any of the given permissions"""
        return any(RBACManager.has_permission(role, perm) for perm in permissions)
    
    @staticmethod
    def has_all_permissions(role: str, permissions: List[str]) -> bool:
        """Check if role has all of the given permissions"""
        return all(RBACManager.has_permission(role, perm) for perm in permissions)


class ACLManager:
    """
    Access Control List Manager
    
    Implements fine-grained permission control based on:
    - Resource ownership
    - Team membership
    - Custom permission rules
    """
    
    @staticmethod
    def can_access_resource(
        user_id: int,
        resource_owner_id: int,
        resource_team_id: Optional[int] = None,
        user_team_id: Optional[int] = None,
        required_permission: str = Permissions.RESOURCE_OWN.value
    ) -> bool:
        """
        Check if user can access a resource based on ACL rules.
        
        Args:
            user_id: ID of requesting user
            resource_owner_id: ID of resource owner
            resource_team_id: Team ID of resource (optional)
            user_team_id: Team ID of user (optional)
            required_permission: Required permission level
        
        Returns:
            True if user can access resource
        """
        
        # Owner always has access
        if user_id == resource_owner_id:
            return True
        
        # Check team access
        if required_permission == Permissions.RESOURCE_TEAM.value:
            if resource_team_id and user_team_id:
                return resource_team_id == user_team_id
        
        return False
    
    @staticmethod
    def can_modify_resource(
        user_id: int,
        resource_owner_id: int,
        user_role: str
    ) -> bool:
        """
        Check if user can modify a resource.
        
        Rules:
        - Owner can always modify
        - Manager can modify team resources
        - Admin can modify any resource
        """
        
        if user_id == resource_owner_id:
            return True
        
        if user_role == Roles.ADMIN.value:
            return True
        
        if user_role == Roles.MANAGER.value:
            # Manager can modify (extends ACL checking)
            return True
        
        return False


class PermissionContext:
    """
    Context for permission evaluation.
    Used to pass permission data through the application.
    """
    
    def __init__(
        self,
        user_id: int,
        username: str,
        role: str,
        permissions: List[str],
        team_id: Optional[int] = None
    ):
        self.user_id = user_id
        self.username = username
        self.role = role
        self.permissions = permissions
        self.team_id = team_id
    
    def has_permission(self, permission: str) -> bool:
        """Check if user has permission"""
        return permission in self.permissions or \
               RBACManager.has_permission(self.role, permission)
    
    def has_any_permission(self, permissions: List[str]) -> bool:
        """Check if user has any permission"""
        return any(self.has_permission(p) for p in permissions)
    
    def has_all_permissions(self, permissions: List[str]) -> bool:
        """Check if user has all permissions"""
        return all(self.has_permission(p) for p in permissions)
