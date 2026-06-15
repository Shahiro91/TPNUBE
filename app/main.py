from pathlib import Path
from typing import List, Optional
import re

from fastapi import FastAPI, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from jinja2 import Environment, FileSystemLoader, select_autoescape

from .database import SessionLocal, engine, Base
from . import models, schemas, auth

Base.metadata.create_all(bind=engine)
app = FastAPI()

template_dir = Path(__file__).resolve().parent / "templates"
static_dir = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

jinja_env = Environment(
    loader=FileSystemLoader(str(template_dir)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_template(name: str, **context) -> HTMLResponse:
    html = jinja_env.get_template(name).render(**context)
    return HTMLResponse(content=html)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(request: Request, db: Session = Depends(get_db)):
    token = None
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1]
    elif request.cookies.get("access_token"):
        token = request.cookies.get("access_token")

    if not token:
        raise HTTPException(status_code=401, detail="Token no proporcionado")

    payload = auth.decode_token(token)
    username = payload.get("sub")
    if username is None:
        raise HTTPException(status_code=401, detail="Token inválido")

    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=401, detail="Usuario no encontrado")
    return user

def admin_required(current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Permisos insuficientes")
    return current_user


def get_current_user_optional(request: Request, db: Session = Depends(get_db)) -> Optional[models.User]:
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


email_pattern = re.compile(r"^[^@\s]+@[^@\s]+\.com$", re.IGNORECASE)
password_pattern = re.compile(r"^(?=.*[A-Z])(?=.*\d).+$")

def validate_registration(username: str, password: str) -> Optional[str]:
    if not email_pattern.match(username):
        return "El usuario debe ser un correo válido que contenga @ y .com"
    if not password_pattern.match(password):
        return "La contraseña debe tener al menos una mayúscula y un número"
    return None


def resolve_image_url(image: Optional[str]) -> Optional[str]:
    if not image:
        return None

    value = image.strip()
    if not value:
        return None

    if value.startswith("www."):
        return f"https://{value}"
    if value.startswith(("http://", "https://", "data:", "/", "//")):
        return value

    return f"/static/{value.lstrip('/')}"


def is_image_url(url: Optional[str]) -> bool:
    if not url:
        return False
    lower_url = url.lower().split('?', 1)[0].split('#', 1)[0]
    return lower_url.endswith((
        '.jpg', '.jpeg', '.png', '.gif', '.webp', '.svg', '.avif', '.bmp', '.tiff'
    ))

@app.get("/")
def home(request: Request):
    return render_template("index.html", error=None)

@app.get("/login")
def login_form(request: Request):
    return render_template("index.html", error=None)

@app.post("/login")
def login_web(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user or not auth.verify_password(password, user.hashed_password):
        return render_template("index.html", error="Usuario o contraseña incorrectos")

    token = auth.create_access_token({"sub": user.username})
    response = RedirectResponse(url="/products", status_code=302)
    response.set_cookie(key="access_token", value=token, httponly=True, secure=False)
    return response

@app.get("/register")
def register_form(request: Request):
    return render_template("register.html", error=None)

@app.post("/register")
def register_web(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    validation_error = validate_registration(username, password)
    if validation_error:
        return render_template("register.html", error=validation_error)

    if db.query(models.User).filter(models.User.username == username).first():
        return render_template("register.html", error="El usuario ya existe")

    user = models.User(
        username=username,
        hashed_password=auth.get_password_hash(password),
        is_admin=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = auth.create_access_token({"sub": user.username})
    response = RedirectResponse(url="/products", status_code=302)
    response.set_cookie(key="access_token", value=token, httponly=True, secure=False)
    return response

@app.get("/products")
def products_page(
    request: Request,
    db: Session = Depends(get_db),
    current_user: Optional[models.User] = Depends(get_current_user_optional),
):
    products = db.query(models.Product).all()
    for product in products:
        product.image_url = resolve_image_url(product.image)
        product.image_is_direct = is_image_url(product.image_url)
    return render_template(
        "products.html",
        products=products,
        current_user=current_user,
    )

@app.post("/products/add")
def add_product_web(
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    price: float = Form(...),
    stock: int = Form(0),
    image: str = Form(""),
    category: str = Form(""),
    db: Session = Depends(get_db),
    _: models.User = Depends(admin_required),
):
    p = models.Product(
        name=name,
        description=description,
        price=price,
        stock=stock,
        image=image,
        category=category,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return RedirectResponse(url="/products", status_code=302)

@app.post("/products/delete")
def delete_product_web(
    request: Request,
    product_id: int = Form(...),
    db: Session = Depends(get_db),
    _: models.User = Depends(admin_required),
):
    product = db.query(models.Product).filter(models.Product.id == product_id).first()
    if product:
        db.delete(product)
        db.commit()
    return RedirectResponse(url="/products", status_code=302)

@app.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("access_token")
    return response

@app.post("/auth/register", response_model=schemas.Token)
def register(user_in: schemas.UserCreate, db: Session = Depends(get_db)):
    validation_error = validate_registration(user_in.username, user_in.password)
    if validation_error:
        raise HTTPException(status_code=400, detail=validation_error)

    if db.query(models.User).filter(models.User.username == user_in.username).first():
        raise HTTPException(status_code=400, detail="Usuario ya existe")

    user = models.User(
        username=user_in.username,
        hashed_password=auth.get_password_hash(user_in.password),
        is_admin=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = auth.create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

@app.post("/auth/login", response_model=schemas.Token)
def login_api(
    form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Credenciales incorrectas")

    token = auth.create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/api/products", response_model=List[schemas.ProductOut])
def list_products(db: Session = Depends(get_db)):
    return db.query(models.Product).all()

@app.post("/products", response_model=schemas.ProductOut, status_code=201)
def create_product(
    product_in: schemas.ProductCreate,
    db: Session = Depends(get_db),
    _: models.User = Depends(admin_required),
):
    p = models.Product(**product_in.dict())
    db.add(p)
    db.commit()
    db.refresh(p)
    return p