import pytest
from app import app, db, User

@pytest.fixture()
def client(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-secret",
        SQLALCHEMY_DATABASE_URI="sqlite:///" + str(tmp_path / "test.db"),
        WTF_CSRF_ENABLED=False,
    )
    with app.app_context():
        db.drop_all()
        db.create_all()
        admin = User(username="admin_test", full_name="Тестовый администратор", role="admin")
        admin.set_password("testpass123")
        ordinary = User(username="user_test", full_name="Тестовый пользователь", role="user")
        ordinary.set_password("testpass123")
        db.session.add_all([admin, ordinary])
        db.session.commit()
    with app.test_client() as test_client:
        yield test_client
    with app.app_context():
        db.session.remove()
        db.drop_all()

def login(client, username="admin_test"):
    return client.post("/login", data={"username": username, "password": "testpass123"},
                       follow_redirects=True)
