from conftest import login
from app import allowed_file, DocumentFactory, Document, app

def test_login_success(client):
    response = login(client)
    assert response.status_code == 200
    assert "Панель" in response.get_data(as_text=True) or b"dashboard" in response.data

def test_login_rejects_wrong_password(client):
    response = client.post("/login", data={"username": "admin_test", "password": "wrong"})
    assert response.status_code == 200
    assert "Неверный логин или пароль" in response.get_data(as_text=True)

def test_documents_api_requires_authentication(client):
    response = client.get("/api/documents")
    assert response.status_code in (302, 401)

def test_documents_api_returns_json_for_authenticated_user(client):
    login(client)
    response = client.get("/api/documents")
    assert response.status_code == 200
    assert response.is_json
    assert response.json["count"] == 0
    assert response.json["items"] == []

def test_file_extension_validation():
    assert allowed_file("report.pdf")
    assert allowed_file("table.CSV")
    assert not allowed_file("program.exe")
    assert not allowed_file("no_extension")

def test_document_factory_creates_draft():
    with app.app_context():
        doc = DocumentFactory.create(
            title="Тест", description="", category="Общие",
            confidentiality="internal", stored_name="stored.pdf",
            original_name="source.pdf", author_id=1
        )
        assert isinstance(doc, Document)
        assert doc.status == "draft"
