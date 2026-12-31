import logging
import os
import re
from typing import Optional
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import ServerSelectionTimeoutError, ConnectionFailure, ConfigurationError
from api.config import settings

logger = logging.getLogger(__name__)

_URI_CREDS_RE = re.compile(r"(mongodb(?:\+srv)?://)([^:@/\s]+):([^@/\s]+)@")


def redact_mongo_uri(uri: str) -> str:
    """Mask username/password credentials in a MongoDB connection URI."""
    return _URI_CREDS_RE.sub(r"\1***:***@", uri or "")


def ensure_indexes(database) -> None:
    """Create idempotent read-performance indexes for dashboard queries."""
    try:
        database["scan_results"].create_index([("repo_name", ASCENDING), ("timestamp", DESCENDING)])
        database["scan_results"].create_index([("timestamp", DESCENDING)])
        database["execution_logs"].create_index([("start_time", DESCENDING)])
        database["ai_remediations"].create_index([("timestamp", DESCENDING)])
        database["ai_remediations"].create_index([("repo_name", ASCENDING), ("timestamp", DESCENDING)])
        database["repo_settings"].create_index([("repo_name", ASCENDING)], unique=True)
        database["manual_jobs"].create_index([("created_at", DESCENDING)])
        database["manual_jobs"].create_index([("repo_name", ASCENDING), ("created_at", DESCENDING)])
        database["scan_batches"].create_index([("batch_id", ASCENDING)], unique=True)
        database["scan_batches"].create_index([("created_at", DESCENDING)])
    except Exception as e:
        logger.warning(f"Failed to ensure MongoDB indexes: {e}")


def _resolve_database(client: MongoClient):
    if os.getenv("MONGODB_DB_NAME") or os.getenv("MONGO_DB"):
        return client[settings.MONGODB_DB_NAME]
    try:
        return client.get_default_database()
    except ConfigurationError:
        return client[settings.MONGODB_DB_NAME]


class MongoDB:
    """MongoDB connection manager with connection pooling."""
    
    client: Optional[MongoClient] = None
    
    @classmethod
    def connect(cls) -> MongoClient:
        """Initialize MongoDB connection pool."""
        try:
            logger.info(f"Connecting to MongoDB: {redact_mongo_uri(settings.MONGODB_URI)}")
            cls.client = MongoClient(
                settings.MONGODB_URI,
                minPoolSize=1,
                maxPoolSize=settings.MONGODB_MAX_POOL_SIZE,
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=10000,
                retryWrites=True,
            )
            # Verify connection
            cls.client.admin.command('ping')
            ensure_indexes(_resolve_database(cls.client))
            logger.info("MongoDB connection established successfully")
            return cls.client
        except (ServerSelectionTimeoutError, ConnectionFailure) as e:
            logger.error(f"Failed to connect to MongoDB: {e}")
            raise
    
    @classmethod
    def disconnect(cls):
        """Close MongoDB connection pool."""
        if cls.client:
            cls.client.close()
            logger.info("MongoDB connection closed")
    
    @classmethod
    def get_db(cls):
        """Get database from connection (uses URI default DB or MONGODB_DB_NAME)."""
        if cls.client is None:
            cls.connect()
        return _resolve_database(cls.client)
    
    @classmethod
    def get_collection(cls, collection_name: str):
        """Get a collection from the dependency_check database."""
        db = cls.get_db()
        return db[collection_name]
    
    @classmethod
    async def health_check(cls) -> dict:
        """Check MongoDB connectivity status."""
        try:
            if cls.client is None:
                cls.connect()
            cls.client.admin.command('ping')
            return {"status": "healthy", "mongodb": "connected"}
        except Exception as e:
            logger.error(f"MongoDB health check failed: {e}")
            return {"status": "degraded", "mongodb": "disconnected"}


# Global database instance
db = MongoDB()
