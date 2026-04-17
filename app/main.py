"""
Main FastAPI Application
Advanced Security Patterns Learning Project
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.core.config import settings
from app.routers import auth, rbac, secure_api
from app.core.database import init_db

# Create FastAPI app
app = FastAPI(
    title=settings.API_TITLE,
    description=settings.API_DESCRIPTION,
    version=settings.API_VERSION,
    docs_url="/docs",  # Swagger UI
    redoc_url="/redoc"  # ReDoc
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Include routers
app.include_router(auth.router)
app.include_router(rbac.router)
app.include_router(secure_api.router)


@app.on_event("startup")
async def on_startup():
    """Ensure DB tables are created on startup (development convenience)."""
    try:
        await init_db()
    except Exception:
        # Fail silently here; DB may already exist or migrations used instead
        pass


@app.get("/", tags=["Health Check"])
async def root():
    """API Health Check"""
    return {
        "message": "Advanced Security Patterns API",
        "version": settings.API_VERSION,
        "docs": "/docs",
        "topics": [
            "1. JWT Authentication with Refresh Tokens",
            "2. Role-Based and Permission-Based Access Control",
            "3. Secure APIs with Validation and Error Handling"
        ]
    }


@app.get("/health", tags=["Health Check"])
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )
