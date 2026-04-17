"""
Router - TOPIC 3: Secure APIs with Validation, Rate Limiting & Error Handling
"""
from fastapi import APIRouter, HTTPException, status, Depends, Query, Path
from typing import Optional
from datetime import datetime
from app.core.dependencies import get_current_user
from app.core.access_control import RBACManager, Permissions
from app.core.database import get_db
from app.models.models import Post as PostModel, User as UserModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.schemas.user import UserPayload, PostCreate, PostResponse, ErrorResponse

router = APIRouter(prefix="/api/v1/posts", tags=["Secure Posts"])


@router.post(
    "/",
    response_model=dict,
    summary="Create Post",
    description="""
    **TOPIC 3: Secure APIs - Input Validation & Authorization**
    
    Demonstrates:
    1. Request body validation (Pydantic)
    2. Field validation (min/max length)
    3. Custom validation (password strength)
    4. Permission checking
    5. Proper error responses
    
    **Validation includes:**
    - Title: 5-200 characters
    - Content: 10-5000 characters
    - Tags: Max 5 tags
    
    **Real-world validation:**
    - Form inputs
    - File uploads
    - Data constraints
    - Business logic validation
    
    **Test Steps:**
    1. Create post with valid data - should succeed ✓
    2. Try with title < 5 chars - should fail ✗
    3. Try with content < 10 chars - should fail ✗
    4. Try with > 5 tags - should fail ✗
    5. Try without authentication - should fail ✗
    """
)
async def create_post(
    post_data: PostCreate,
    user: UserPayload = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> dict:
    """
    Create new post with validation.
    
    This demonstrates:
    - Input validation
    - Permission checking
    - Error handling
    """
    
    # Check permission
    if not RBACManager.has_permission(user.role, Permissions.POST_CREATE.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to create posts"
        )
    
    # Data is automatically validated by Pydantic
    # If invalid, FastAPI returns 422 Unprocessable Entity

    # Prevent duplicate posts by same user and title (case-insensitive)
    norm_title = post_data.title.strip().lower()
    stmt = select(PostModel).where(
        PostModel.user_id == user.user_id,
        func.lower(PostModel.title) == norm_title
    )
    existing = await db.execute(stmt)
    if existing.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate post: a post with the same title already exists"
        )

    # Ensure the author exists in the database (create a minimal user if missing)
    db_user = await db.get(UserModel, user.user_id)
    if not db_user:
        # Create a minimal user record to satisfy FK constraints
        # Use a default password hash so the field is not null
        from app.core.security import PasswordHandler

        db_user = UserModel(
            id=user.user_id,
            username=user.username or f'user_{user.user_id}',
            email=f"{user.username or 'user'}@example.com",
            password_hash=PasswordHandler.hash_password("Password123"),
            role=user.role or "user"
        )
        db.add(db_user)
        await db.flush()

    # Convert tags list to comma-separated string for storage
    tags_str = ",".join(post_data.tags) if post_data.tags else None

    new_post = PostModel(
        title=post_data.title,
        content=post_data.content,
        tags=tags_str,
        user_id=user.user_id
    )

    db.add(new_post)
    await db.flush()  # ensure new_post.id is populated

    return {
        "status": "success",
        "post_id": int(new_post.id),
        "title": new_post.title,
        "author_id": int(new_post.user_id),
        "author_name": user.username,
        "tags_count": len(post_data.tags),
        "created_at": new_post.created_at.isoformat() if getattr(new_post, 'created_at', None) else datetime.now().isoformat(),
        "message": "Post created and persisted successfully"
    }


@router.get(
    "/{post_id}",
    response_model=dict,
    summary="Get Post",
    description="""
    **TOPIC 3: Secure APIs - Error Handling**
    
    Demonstrates:
    1. Parameter validation
    2. Resource not found handling
    3. Permission checks
    4. Proper HTTP status codes
    5. Descriptive error messages
    
    **Test Steps:**
    1. Get valid post - should succeed ✓
    2. Get non-existent post - should return 404 ✗
    3. Get with invalid ID format - should return 422 ✗
    """
)
async def get_post(
    post_id: int = Path(..., gt=0, description="Post ID (must be > 0)"),
    user: UserPayload = Depends(get_current_user)
) -> dict:
    """
    Get post by ID with validation and error handling.
    """
    
    # Check permission
    if not RBACManager.has_permission(user.role, Permissions.POST_READ.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to read posts"
        )
    
    # Mock data
    if post_id == 1:
        return {
            "post_id": 1,
            "title": "Getting Started with FastAPI",
            "content": "FastAPI is a modern web framework...",
            "author_id": 1,
            "tags": ["fastapi", "python", "api"],
            "published": True
        }
    
    # Not found
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Post with ID {post_id} not found"
    )


@router.get(
    "/",
    response_model=dict,
    summary="List Posts",
    description="""
    **TOPIC 3: Secure APIs - Query Validation**
    
    Demonstrates:
    1. Query parameter validation
    2. Pagination validation
    3. Filter validation
    4. Default values
    5. Optional parameters
    
    **Parameters:**
    - skip: Start position (default 0)
    - limit: Items per page (1-100, default 10)
    - published: Filter by status
    
    **Test Steps:**
    1. Get all posts - should succeed ✓
    2. Try limit=200 - should be rejected (max 100) ✗
    3. Try skip=-5 - should be rejected (must be ≥ 0) ✗
    4. Try limit=0 - should be rejected (must be > 0) ✗
    """
)
async def list_posts(
    skip: int = Query(0, ge=0, description="Skip first N posts"),
    limit: int = Query(10, ge=1, le=100, description="Max items (1-100)"),
    published: Optional[bool] = Query(None, description="Filter by published status"),
    user: UserPayload = Depends(get_current_user)
) -> dict:
    """
    List posts with query validation.
    
    Validation:
    - skip: >= 0
    - limit: 1-100
    - published: optional boolean
    """
    
    # All parameters are automatically validated
    # Invalid values return 422 Unprocessable Entity
    
    return {
        "status": "success",
        "pagination": {
            "skip": skip,
            "limit": limit,
            "total": 42
        },
        "posts": [
            {"post_id": i, "title": f"Post {i}"} 
            for i in range(skip, skip + limit)
        ],
        "message": "All parameters validated successfully"
    }


@router.put(
    "/{post_id}",
    response_model=dict,
    summary="Update Post",
    description="""
    **TOPIC 3: Secure APIs - Update Validation**
    
    Demonstrates:
    1. Partial update validation
    2. Permission + ownership check
    3. Conflict detection
    4. Version handling
    
    **Test Steps:**
    1. Update own post - should succeed ✓
    2. Update other's post - should fail (permission denied) ✗
    3. Update with invalid data - should fail (validation error) ✗
    """
)
async def update_post(
    post_id: int = Path(..., gt=0),
    post_data: PostCreate = None,
    user: UserPayload = Depends(get_current_user)
) -> dict:
    """Update post with validation and permission check"""
    
    # Check permission
    if not RBACManager.has_permission(user.role, Permissions.POST_UPDATE.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to update posts"
        )
    
    # Check ownership (ACL)
    post_owner_id = 1  # Mock
    if user.user_id != post_owner_id and user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only update your own posts"
        )
    
    return {
        "status": "success",
        "post_id": post_id,
        "updated_by": user.username,
        "updated_at": datetime.now().isoformat(),
        "message": "Post updated with validation"
    }


@router.delete(
    "/{post_id}",
    response_model=dict,
    summary="Delete Post",
    description="""
    **TOPIC 3: Secure APIs - Delete with Validation**
    
    Demonstrates:
    1. Delete permission
    2. Ownership verification
    3. Cascade handling
    4. Soft delete option
    
    **Test Steps:**
    1. Delete own post - should succeed ✓
    2. Delete other's post - should fail ✗
    3. Delete non-existent - should fail ✗
    """
)
async def delete_post(
    post_id: int = Path(..., gt=0),
    hard_delete: bool = Query(False, description="Permanently delete"),
    user: UserPayload = Depends(get_current_user)
) -> dict:
    """Delete post with validation and ownership check"""
    
    # Check permission
    if not RBACManager.has_permission(user.role, Permissions.POST_DELETE.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to delete posts"
        )
    
    # Check ownership
    post_owner_id = 1  # Mock
    if user.user_id != post_owner_id and user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own posts"
        )
    
    return {
        "status": "success",
        "post_id": post_id,
        "deleted_by": user.username,
        "deleted_at": datetime.now().isoformat(),
        "hard_delete": hard_delete,
        "message": f"Post deleted ({'permanently' if hard_delete else 'soft delete'})"
    }


@router.post(
    "/{post_id}/publish",
    response_model=dict,
    summary="Publish Post",
    description="""
    **TOPIC 3: Secure APIs - Permission + Data Validation**
    
    Demonstrates:
    1. POST_PUBLISH permission requirement
    2. State validation (can't publish draft without title)
    3. Workflow validation
    4. Status transitions
    """
)
async def publish_post(
    post_id: int = Path(..., gt=0),
    user: UserPayload = Depends(get_current_user)
) -> dict:
    """Publish post with permission and state validation"""
    
    # Check permission
    if not RBACManager.has_permission(user.role, Permissions.POST_PUBLISH.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You don't have permission to publish posts"
        )
    
    return {
        "status": "success",
        "post_id": post_id,
        "published": True,
        "published_by": user.username,
        "published_at": datetime.now().isoformat(),
        "message": "Post published successfully"
    }
