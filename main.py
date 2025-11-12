from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
import sqlite3
import re
from typing import Optional
import uvicorn

# JWT Configuration
SECRET_KEY = "your-secret-key-change-in-production-12345"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

app = FastAPI(title="Registration & Login API", version="2.0.0")

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Security
security = HTTPBearer()

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database setup
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            number TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# Models
class UserRegister(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8)
    number: str = Field(..., pattern=r"^\+?[1-9]\d{9,14}$")
    
    class Config:
        json_schema_extra = {
            "example": {
                "name": "John Doe",
                "email": "john@example.com",
                "password": "SecurePass123",
                "number": "+919876543210"
            }
        }

class UserLogin(BaseModel):
    email: EmailStr
    password: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "email": "john@example.com",
                "password": "SecurePass123"
            }
        }

class Token(BaseModel):
    access_token: str
    token_type: str
    user: dict

class UserResponse(BaseModel):
    message: str
    user: dict

# Helper functions
def get_db():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def validate_password(password: str) -> bool:
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"\d", password):
        return False
    return True

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return email
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Routes
@app.get("/")
async def root():
    return {
        "message": "Registration & Login API is running",
        "version": "2.0.0",
        "endpoints": {
            "register": "/api/register (POST)",
            "login": "/api/login (POST)",
            "profile": "/api/profile (GET - requires token)",
            "users": "/api/users (GET)",
            "docs": "/docs"
        }
    }

@app.post("/api/register", response_model=UserResponse, status_code=201)
async def register_user(user: UserRegister):
    """Register a new user with encrypted password"""
    
    # Validate password strength
    if not validate_password(user.password):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters with uppercase, lowercase, and number"
        )
    
    conn = get_db()
    cursor = conn.cursor()
    
    try:
        # Check if email exists
        cursor.execute("SELECT id FROM users WHERE email = ?", (user.email,))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Email already registered")
        
        # Check if number exists
        cursor.execute("SELECT id FROM users WHERE number = ?", (user.number,))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Phone number already registered")
        
        # Hash password and insert user
        hashed_password = hash_password(user.password)
        cursor.execute(
            "INSERT INTO users (name, email, password, number) VALUES (?, ?, ?, ?)",
            (user.name, user.email, hashed_password, user.number)
        )
        conn.commit()
        
        user_id = cursor.lastrowid
        
        return {
            "message": "User registered successfully",
            "user": {
                "id": user_id,
                "name": user.name,
                "email": user.email,
                "number": user.number
            }
        }
    
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Registration failed: {str(e)}")
    finally:
        conn.close()

@app.post("/api/login", response_model=Token)
async def login_user(credentials: UserLogin):
    """Login user and return JWT token"""
    
    conn = get_db()
    cursor = conn.cursor()
    
    try:
        # Find user by email
        cursor.execute("SELECT * FROM users WHERE email = ?", (credentials.email,))
        user = cursor.fetchone()
        
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password")
        
        # Verify password
        if not verify_password(credentials.password, user['password']):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        
        # Create access token
        access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_access_token(
            data={"sub": user['email']},
            expires_delta=access_token_expires
        )
        
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user": {
                "id": user['id'],
                "name": user['name'],
                "email": user['email'],
                "number": user['number']
            }
        }
    
    finally:
        conn.close()

@app.get("/api/profile")
async def get_profile(email: str = Depends(verify_token)):
    """Get logged-in user profile (requires token)"""
    
    conn = get_db()
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT id, name, email, number, created_at FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        return {
            "user": {
                "id": user['id'],
                "name": user['name'],
                "email": user['email'],
                "number": user['number'],
                "created_at": user['created_at']
            }
        }
    
    finally:
        conn.close()

@app.get("/api/users")
async def get_users():
    """Get all registered users (without passwords)"""
    
    conn = get_db()
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT id, name, email, number, created_at FROM users")
        users = cursor.fetchall()
        
        return {
            "total": len(users),
            "users": [dict(user) for user in users]
        }
    
    finally:
        conn.close()

@app.get("/health")
async def health_check():
    return {"status": "healthy", "database": "SQLite connected"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)