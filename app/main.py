from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, Request, Depends, Form, HTTPException, status
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from jose import jwt
from sqlalchemy.orm import Session
from jinja2 import Environment, FileSystemLoader, select_autoescape
from ldap3 import Server, Connection, ALL, SIMPLE, SUBTREE

from .database import SessionLocal, engine, Base
from . import models, schemas

Base.metadata.create_all(bind=engine)

app = FastAPI()

template_dir = Path(__file__).resolve().parent / "templates"
static_dir = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

jinja_env = Environment(
    loader=FileSystemLoader(str(template_dir)),
    autoescape=select_autoescape(["html", "xml"]),
)

LDAP_SERVER = "ldap://192.168.56.101:389"
LDAP_DOMAIN = "IFTS\\"
LDAP_BASE_DN = "DC=IFTS,DC=local"
SECRET_KEY = "MiClaveTpNube2026!"
ALGORITHM = "HS256"

def render_template(name: str, **context) -> HTMLResponse:
    try:
        html = jinja_env.get_template(name).render(**context)
        return HTMLResponse(content=html)
    except Exception as e:
        # Si el HTML falla por variables raras, te escupe el error en texto limpio para saber qué falta
        return HTMLResponse(content=f"<h3>Error en la plantilla HTML ({name}):</h3><pre>{str(e)}</pre>", status_code=500)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def authenticate_with_windows_server(username, password):
    server = Server(LDAP_SERVER, get_info=ALL)
    try:
        conn = Connection(
            server, 
            user=f"{username}@IFTS.local", 
            password=password, 
            authentication=SIMPLE, 
            check_names=True, 
            raise_exceptions=True
        )
        conn.bind()
    except Exception:
        return None

    conn.search(
        search_base=LDAP_BASE_DN,
        search_filter=f"(sAMAccountName={username})",
        search_scope=SUBTREE,
        attributes=["distinguishedName"]
    )
    
    rol_usuario = "Empleado"
    if conn.entries:
        usuario_ad = conn.entries[0]
        user_dn = str(usuario_ad.entry_dn)
        if "OU=Gerencia" in user_dn:
            rol_usuario = "Gerente"
        elif "OU=Operador" in user_dn:
            rol_usuario = "Operador"
            
    conn.unbind()
    return {"username": username, "rol": rol_usuario}

def get_current_user_from_cookie(request: Request) -> Optional[dict]:
    token = request.cookies.get("session_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if isinstance(payload, dict) and "rol" in payload:
            return payload
        return None
    except Exception:
        return None

def gerencia_required(request: Request):
    user = get_current_user_from_cookie(request)
    if not user or user.get("rol") != "Gerente":
        raise HTTPException(status_code=403, detail="Permiso denegado.")
    return user

def operador_or_gerencia_required(request: Request):
    user = get_current_user_from_cookie(request)
    if not user:
        raise HTTPException(status_code=401, detail="Sesión expirada.")
    rol = user.get("rol")
    if rol in ["Gerente", "Operador"]:
        return user
    raise HTTPException(status_code=403, detail="Permiso denegado.")

def resolve_image_url(image: Optional[str]) -> Optional[str]:
    if not image: return ""
    value = image.strip()
    if value.startswith("www."): return f"https://{value}"
    if value.startswith(("http://", "https://", "data:", "/", "//")): return value
    return f"/static/{value.lstrip('/')}"
def is_image_url(url: Optional[str]) -> bool:
    if not url: return False
    return url.lower().split('?', 1)[0].split('#', 1)[0].endswith(('.jpg', '.jpeg', '.png', '.gif', '.webp'))

@app.get("/")
def home(request: Request):
    user = get_current_user_from_cookie(request)
    if user and isinstance(user, dict) and "rol" in user:
        return RedirectResponse(url="/products")
    response = render_template("index.html", error=None)
    response.delete_cookie("session_token")
    return response

@app.post("/login")
def web_login(username: str = Form(...), password: str = Form(...)):
    user_info = authenticate_with_windows_server(username, password)
    if not user_info:
        return render_template("index.html", error="Usuario o contraseña incorrectos.")
    
    token_data = {"sub": user_info["username"], "rol": user_info["rol"]}
    token = jwt.encode(token_data, SECRET_KEY, algorithm=ALGORITHM)
    
    response = RedirectResponse(url="/products", status_code=303)
    response.set_cookie(key="session_token", value=token, httponly=True)
    return response

@app.get("/logout")
def web_logout():
    response = RedirectResponse(url="/")
    response.delete_cookie("session_token")
    return response

@app.get("/products")
def products_page(request: Request, db: Session = Depends(get_db)):
    current_user = get_current_user_from_cookie(request)
    if not current_user:
        return RedirectResponse(url="/")
        
    products = db.query(models.Product).all()
    for product in products:
        product.image_url = resolve_image_url(product.image)
        product.image_is_direct = is_image_url(product.image_url)
    
    user_rol = current_user.get("rol", "Empleado")
    es_gerente = (user_rol == "Gerente")
    
    # Proveemos un diccionario que responda a CUALQUIER variable que use tu products.html
    compat_user = {
        "sub": current_user.get("sub"),
        "username": current_user.get("sub"),
        "rol": user_rol,
        "roles": ["Gerencia"] if es_gerente else [user_rol],
        "is_admin": es_gerente,
        "admin": es_gerente
    }
    
    return render_template(
        "products.html",
        products=products,
        current_user=compat_user,
        user=compat_user,
        es_gerencia=es_gerente,
        es_operador=(user_rol == "Operador"),
        es_vendedor=(user_rol == "Empleado"),
        is_admin=es_gerente,
        admin=es_gerente
    )

@app.post("/products/add")
def add_product_web(
    name: str = Form(...), description: str = Form(""), price: float = Form(...),
    stock: int = Form(0), image: str = Form(""), category: str = Form(""),
    db: Session = Depends(get_db), user: dict = Depends(gerencia_required)
):
    p = models.Product(name=name, description=description, price=price, stock=stock, image=image, category=category)
    db.add(p)
    db.commit()
    return RedirectResponse(url="/products", status_code=303)

@app.post("/products/delete")
def delete_product_web(product_id: int = Form(...), db: Session = Depends(get_db), user: dict = Depends(gerencia_required)):
    product = db.query(models.Product).filter(models.Product.id == product_id).first()
    if product:
        db.delete(product)
        db.commit()
    return RedirectResponse(url="/products", status_code=303)

@app.post("/products/update_stock")
def update_stock_web(product_id: int = Form(...), new_stock: int = Form(...), db: Session = Depends(get_db), user: dict = Depends(operador_or_gerencia_required)):
    product = db.query(models.Product).filter(models.Product.id == product_id).first()
    if product:
        product.stock = new_stock
        db.commit()
    return RedirectResponse(url="/products", status_code=303)

@app.get("/api/products")
def list_products(db: Session = Depends(get_db)):
    return db.query(models.Product).all()