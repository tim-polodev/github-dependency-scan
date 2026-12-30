import logging
import re
from typing import Optional
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import ServerSelectionTimeoutError, ConnectionFailure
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
    except Exception as e:
        logger.warning(f"Failed to ensure MongoDB indexes: {e}")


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
            ensure_indexes(cls.client.get_default_database())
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
        """Get database from connection (uses URI default DB)."""
        if cls.client is None:
            cls.connect()
        return cls.client.get_default_database()
    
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
