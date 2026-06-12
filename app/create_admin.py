from .database import SessionLocal, engine, Base
from . import models, auth

Base.metadata.create_all(bind=engine)
db = SessionLocal()

username = "admin"
password = "cambia_esto_ya"

if not db.query(models.User).filter(models.User.username == username).first():
    u = models.User(username=username, hashed_password=auth.get_password_hash(password), is_admin=True)
    db.add(u); db.commit()
    print("Admin creado:", username)
else:
    print("Admin ya existe")
db.close()