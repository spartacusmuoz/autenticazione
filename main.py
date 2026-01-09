from fastapi import FastAPI, HTTPException, Depends, Form
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from passlib.context import CryptContext
from datetime import datetime, timedelta
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()

# CONFIG
SECRET_KEY = "super-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

fake_users_db = {}

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")
# ====================
# CORS
# ====================
origins = [
    "http://localhost:9000",  # la porta del tuo frontend Quasar
    "http://127.0.0.1:9000",  # opzionale, stessa cosa
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,       # domini consentiti
    allow_credentials=True,
    allow_methods=["*"],         # GET, POST, PUT, DELETE, etc
    allow_headers=["*"],         # headers consentiti
)
def hash_password(password: str):
    # tronca a 72 caratteri
    return pwd_context.hash(password[:72])


def verify_password(password, hashed):
    return pwd_context.verify(password, hashed)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Token non valido")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Token non valido")

@app.post("/register")
def register(
    username: str = Form(...),
    password: str = Form(...)
):
    if username in fake_users_db:
        raise HTTPException(status_code=400, detail="Utente già esistente")

    fake_users_db[username] = {
        "username": username,
        "password": hash_password(password)
    }
    return {"message": "Utente registrato"}

@app.post("/login")
def login(
    username: str = Form(...),
    password: str = Form(...)
):
    user = fake_users_db.get(username)
    if not user or not verify_password(password, user["password"]):
        raise HTTPException(status_code=401, detail="Credenziali errate")

    token = create_access_token({"sub": username})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/protected")
def protected(user: str = Depends(get_current_user)):
    return {"message": f"Ciao {user}, sei autenticato!"}
