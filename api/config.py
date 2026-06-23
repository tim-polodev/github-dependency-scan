import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv

# Load .env from project root (parent of api/)
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class Settings:
    """API configuration from environment variables."""
    
    # API Server
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    
    # MongoDB
    MONGODB_URI: str = os.getenv(
        "MONGODB_URI",
        "mongodb://localhost:27017/dependency_check"
    )
    
    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    
    # CORS
    CORS_ORIGINS: List[str] = (
        os.getenv("API_CORS_ORIGINS", "*").split(",")
        if os.getenv("API_CORS_ORIGINS")
        else ["*"]
    )
    
    # MongoDB Connection Pool
    MONGODB_POOL_SIZE: int = int(os.getenv("MONGODB_POOL_SIZE", "50"))
    MONGODB_MAX_POOL_SIZE: int = int(os.getenv("MONGODB_MAX_POOL_SIZE", "100"))
    
    # Request Timeout
    REQUEST_TIMEOUT_SECONDS: int = int(os.getenv("REQUEST_TIMEOUT_SECONDS", "10"))
    
    # Slow request threshold (ms)
    SLOW_REQUEST_THRESHOLD_MS: int = int(os.getenv("SLOW_REQUEST_THRESHOLD_MS", "5000"))


settings = Settings()
