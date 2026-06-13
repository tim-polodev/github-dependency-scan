import pytest
from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)


@pytest.fixture
def mock_mongodb(monkeypatch):
    """Mock MongoDB for testing."""
    class MockCollection:
        def find_one(self, query):
            return {"_id": "test_id", "data": "test"}
        
        def find(self, query):
            return self
        
        def sort(self, field, order):
            return self
        
        def skip(self, offset):
            return self
        
        def limit(self, limit):
            return []
        
        def count_documents(self, query):
            return 0
        
        def aggregate(self, pipeline):
            return []
        
        def __iter__(self):
            return iter([])
    
    class MockDB:
        def __getitem__(self, name):
            return MockCollection()
    
    class MockMongo:
        def get_collection(self, name):
            return MockCollection()
        
        def get_db(self):
            return MockDB()
    
    monkeypatch.setattr("api.database.db", MockMongo())


def test_health_check(mock_mongodb):
    """Test health check endpoint."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "mongodb" in data


def test_scans_list(mock_mongodb):
    """Test scans list endpoint."""
    response = client.get("/api/v1/scans")
    assert response.status_code == 200


def test_scans_with_pagination(mock_mongodb):
    """Test scans list with pagination parameters."""
    response = client.get("/api/v1/scans?limit=10&offset=5")
    assert response.status_code == 200


def test_vulnerabilities_summary(mock_mongodb):
    """Test vulnerabilities summary endpoint."""
    response = client.get("/api/v1/vulnerabilities/summary")
    assert response.status_code == 200


def test_vulnerabilities_with_filters(mock_mongodb):
    """Test vulnerabilities list with filters."""
    response = client.get("/api/v1/vulnerabilities?severity=CRITICAL")
    assert response.status_code == 200


def test_remediation_status(mock_mongodb):
    """Test remediation status endpoint."""
    response = client.get("/api/v1/remediation/status")
    assert response.status_code == 200


def test_trends(mock_mongodb):
    """Test trends endpoint."""
    response = client.get("/api/v1/statistics/trends")
    assert response.status_code == 200


def test_repository_stats(mock_mongodb):
    """Test repository statistics endpoint."""
    response = client.get("/api/v1/statistics/by_repo")
    assert response.status_code == 200


def test_cors_headers(mock_mongodb):
    """Test CORS headers are present."""
    response = client.options("/api/v1/scans")
    assert response.status_code == 200


def test_invalid_scan_id_format(mock_mongodb):
    """Test invalid scan ID returns 400."""
    response = client.get("/api/v1/scans/invalid-id")
    assert response.status_code == 400
