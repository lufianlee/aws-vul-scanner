import pytest
from fastapi.testclient import TestClient

from aws_vul_scanner.api.app import create_app
from aws_vul_scanner.api.dependencies import get_scan_store
from aws_vul_scanner.models import ScanResult


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def populated_store(sample_scan_result):
    store = get_scan_store()
    store.clear()
    store[sample_scan_result.scan_id] = sample_scan_result
    return store, sample_scan_result.scan_id


class TestHealthEndpoint:
    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


class TestResourcesEndpoint:
    def test_list_resources(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.get(f"/resources/{scan_id}")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 3

    def test_filter_by_service(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.get(f"/resources/{scan_id}?service=s3")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 1
        assert data[0]["service"] == "s3"

    def test_not_found(self, client):
        resp = client.get("/resources/nonexistent")
        assert resp.status_code == 404


class TestFindingsEndpoint:
    def test_list_findings(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.get(f"/findings/{scan_id}")
        assert resp.status_code == 200
        assert len(resp.json()) == 2

    def test_filter_by_severity(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.get(f"/findings/{scan_id}?severity=CRITICAL")
        data = resp.json()
        assert len(data) == 1
        assert data[0]["severity"] == "CRITICAL"

    def test_attack_chains(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.get(f"/findings/{scan_id}/attack-chains")
        assert resp.status_code == 200
        assert len(resp.json()) == 1


class TestExportsEndpoint:
    def test_export_csv(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.post(f"/exports/{scan_id}/csv")
        assert resp.status_code == 200
        assert "text/csv" in resp.headers["content-type"]
        assert "account_id" in resp.text

    def test_export_json(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.post(f"/exports/{scan_id}/json")
        assert resp.status_code == 200
        data = resp.json()
        assert "findings" in data

    def test_export_html(self, client, populated_store):
        store, scan_id = populated_store
        resp = client.post(f"/exports/{scan_id}/html")
        assert resp.status_code == 200
        assert "<!DOCTYPE html>" in resp.text

    def test_export_not_completed(self, client):
        store = get_scan_store()
        store.clear()
        result = ScanResult(status="running")
        store[result.scan_id] = result
        resp = client.post(f"/exports/{result.scan_id}/csv")
        assert resp.status_code == 400
