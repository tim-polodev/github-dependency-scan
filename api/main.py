import time
import logging
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from contextlib import asynccontextmanager

from api.config import settings
from api.logger import setup_logging
from api.database import db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Handle application startup and shutdown."""
    # Startup
    logger.info("Starting API server")
    try:
        db.connect()
        logger.info("Database connection initialized")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
    
    yield
    
    # Shutdown
    logger.info("Shutting down API server")
    db.disconnect()


def create_app() -> FastAPI:
    """Create and configure FastAPI application."""
    
    # Setup logging
    setup_logging()
    
    # Create app instance
    app = FastAPI(
        title="Dependency Check API",
        description="API for accessing vulnerability scan data from MongoDB",
        version="1.0.0",
        lifespan=lifespan,
    )
    
    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Add request logging middleware
    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        """Log all HTTP requests with timing."""
        start_time = time.time()
        
        try:
            response = await call_next(request)
            process_time = (time.time() - start_time) * 1000  # Convert to ms
            
            log_data = {
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": round(process_time, 2),
                "client_ip": request.client.host if request.client else "unknown",
            }
            
            if process_time > settings.SLOW_REQUEST_THRESHOLD_MS:
                logger.warning(f"Slow request: {log_data}")
            else:
                logger.info(f"Request: {log_data}")
            
            return response
        except Exception as e:
            process_time = (time.time() - start_time) * 1000
            logger.error(
                f"Request failed: method={request.method}, "
                f"path={request.url.path}, duration_ms={round(process_time, 2)}, error={str(e)}"
            )
            raise
    
    @app.options("/{full_path:path}", include_in_schema=False)
    async def options_handler(full_path: str):
        """Return 200 for non-preflight OPTIONS requests."""
        return Response(status_code=200)

    # Import and include routes
    from api.routes import health, scans, vulnerabilities, remediation, statistics, grafana, repos
    
    app.include_router(health.router)
    app.include_router(scans.router, prefix="/api/v1")
    app.include_router(vulnerabilities.router, prefix="/api/v1")
    app.include_router(remediation.router, prefix="/api/v1")
    app.include_router(statistics.router, prefix="/api/v1")
    app.include_router(repos.router, prefix="/api/v1", tags=["repos"])
    app.include_router(grafana.router, prefix="/api/v1/grafana", tags=["grafana"])
    
    return app


# Create app instance
app = create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host=settings.API_HOST,
        port=settings.API_PORT,
        log_config=None,  # Use our custom logging
    )
