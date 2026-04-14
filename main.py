import os
import secrets
import jwt
import time
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from dotenv import load_dotenv
from database import get_db_connection

load_dotenv()

MODE = os.getenv("MODE", "DEV")
SECRET_KEY = os.getenv("SECRET_KEY", "fallback")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBasic()
jwt_security = HTTPBearer() # Для извлечения токена из заголовка
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    docs_url=None if MODE == "PROD" else "/docs",
    openapi_url=None if MODE == "PROD" else "/openapi.json",
    redoc_url=None
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# --- МОДЕЛИ ---
class UserSchema(BaseModel):
    username: str
    password: str
    role: str = "user" # Добавили роль (admin, user, guest)

class TodoSchema(BaseModel):
    title: str
    description: str


# --- ЗАДАНИЕ 7.1: Логика проверки ролей ---
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(jwt_security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload # Возвращает словарь с sub (имя) и role (роль)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def require_role(allowed_roles: list):
    def role_checker(current_user: dict = Depends(get_current_user)):
        if current_user.get("role") not in allowed_roles:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return current_user
    return role_checker


# --- ЗАДАНИЕ 6.5: Регистрация ---
@app.post("/register", status_code=201)
@limiter.limit("1/minute")
def register(user: UserSchema, request: Request):
    conn = get_db_connection()
    existing = conn.execute("SELECT * FROM users WHERE username = ?", (user.username,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=409, detail="User already exists")
    
    hashed_pwd = pwd_context.hash(user.password)
    # Сохраняем пользователя вместе с его ролью
    conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                 (user.username, hashed_pwd, user.role))
    conn.commit()
    conn.close()
    return {"message": f"New user created with role: {user.role}"}

# --- ЗАДАНИЕ 6.4 - 6.5: Логин ---
@app.post("/login")
@limiter.limit("5/minute")
def login(user: UserSchema, request: Request):
    conn = get_db_connection()
    db_user = conn.execute("SELECT * FROM users WHERE username = ?", (user.username,)).fetchone()
    conn.close()
    
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    
    if not pwd_context.verify(user.password, db_user["password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    
    # Зашиваем роль в JWT-токен
    payload = {
        "sub": user.username, 
        "role": db_user["role"], 
        "exp": time.time() + 600
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}


# --- ТЕСТОВЫЕ МАРШРУТЫ ДЛЯ ЗАДАНИЯ 7.1 (RBAC) ---
@app.get("/admin_only")
def admin_data(user: dict = Depends(require_role(["admin"]))):
    return {"message": "Welcome to the admin panel!", "user": user}

@app.get("/protected_resource")
def protected_data(user: dict = Depends(require_role(["admin", "user"]))):
    return {"message": "You have access to this resource.", "user": user}


# --- ЗАДАНИЕ 8.2: CRUD для Todo ---
@app.post("/todos", status_code=201)
def create_todo(todo: TodoSchema):
    conn = get_db_connection()
    cursor = conn.execute("INSERT INTO todos (title, description) VALUES (?, ?)", (todo.title, todo.description))
    new_id = cursor.lastrowid
    conn.commit()
    item = conn.execute("SELECT * FROM todos WHERE id = ?", (new_id,)).fetchone()
    conn.close()
    return dict(item)

@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    conn = get_db_connection()
    item = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    if not item:
        raise HTTPException(status_code=404, detail="Todo not found")
    return dict(item)


# --- ЗАДАНИЕ 6.1: Защищенный маршрут (Basic Auth) ---
@app.get("/login_secret")
def login_secret(credentials: HTTPBasicCredentials = Depends(security)):
    if not secrets.compare_digest(credentials.username, "admin") or \
       not secrets.compare_digest(credentials.password, "secret"):
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Basic"})
    return {"message": "You got my secret, welcome"}