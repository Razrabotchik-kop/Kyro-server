from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime
import secrets
import hashlib
import random

app = FastAPI(title="Kyro API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Хранилища
users_db = {}
sessions_db = {}
verification_codes = {}

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

class RegisterRequest(BaseModel):
    email: str
    username: str
    name: str
    password: str

class VerifyRequest(BaseModel):
    email: str
    code: str

class LoginRequest(BaseModel):
    login: str
    password: str

@app.post("/register")
async def register(request: RegisterRequest):
    if request.email in users_db:
        raise HTTPException(status_code=400, detail="Пользователь уже существует")
    
    code = str(random.randint(100000, 999999))
    verification_codes[request.email] = {
        "code": code,
        "data": {
            "email": request.email,
            "username": request.username,
            "name": request.name,
            "password": request.password
        }
    }
    
    print(f"\n{'='*50}")
    print(f"🔥 КОД ДЛЯ {request.email}: {code}")
    print(f"{'='*50}\n")
    
    return {"success": True}

@app.post("/verify")
async def verify(request: VerifyRequest):
    if request.email not in verification_codes:
        raise HTTPException(status_code=400, detail="Код не найден")
    
    if verification_codes[request.email]["code"] != request.code:
        raise HTTPException(status_code=400, detail="Неверный код")
    
    data = verification_codes[request.email]["data"]
    users_db[data["email"]] = {
        "email": data["email"],
        "username": data["username"],
        "name": data["name"],
        "password_hash": hash_password(data["password"]),
        "is_premium": False,
        "is_admin": False
    }
    del verification_codes[request.email]
    
    return {"success": True}

@app.post("/login")
async def login(request: LoginRequest):
    user = None
    for u in users_db.values():
        if u["email"] == request.login or u["username"] == request.login:
            user = u
            break
    
    if not user or user["password_hash"] != hash_password(request.password):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    token = secrets.token_urlsafe(32)
    sessions_db[token] = user["email"]
    
    return {
        "success": True,
        "token": token,
        "email": user["email"],
        "username": user["username"],
        "name": user["name"],
        "is_premium": user["is_premium"],
        "is_admin": user["is_admin"]
    }

@app.post("/logout")
async def logout(token: str):
    if token in sessions_db:
        del sessions_db[token]
    return {"success": True}

@app.get("/get_profile")
async def get_profile(token: str):
    if token not in sessions_db:
        raise HTTPException(status_code=401, detail="Не авторизован")
    email = sessions_db[token]
    user = users_db[email]
    return {
        "email": user["email"],
        "username": user["username"],
        "name": user["name"],
        "is_premium": user["is_premium"],
        "is_admin": user["is_admin"]
    }

@app.get("/get_chats")
async def get_chats(token: str):
    if token not in sessions_db:
        raise HTTPException(status_code=401, detail="Не авторизован")
    
    current_email = sessions_db[token]
    chats = []
    for email, user in users_db.items():
        if email != current_email:
            chats.append({
                "email": email,
                "username": user["username"],
                "name": user["name"]
            })
    return chats

@app.get("/")
async def root():
    return {"name": "Kyro API", "status": "running"}

if __name__ == "__main__":
    import uvicorn
    print("\n🚀 Kyro Server запущен!")
    uvicorn.run(app, host="0.0.0.0", port=8000)
