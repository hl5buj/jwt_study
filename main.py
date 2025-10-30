from datetime import datetime, timedelta, timezone
from typing import Annotated
import os

import jwt
import bcrypt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from dotenv import load_dotenv

# .env 파일 로드
load_dotenv()

# 환경 변수
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 30))

app = FastAPI(title="JWT 인증 API", version="1.0.0")

# OAuth2 설정
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")

# 가짜 데이터베이스 (실제로는 PostgreSQL, MySQL 등 사용)
fake_users_db = {}


# Pydantic 모델
class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str


class User(BaseModel):
    username: str
    email: EmailStr


class Token(BaseModel):
    access_token: str
    token_type: str


# 비밀번호 해싱
def hash_password(password: str) -> str:
    """비밀번호를 bcrypt로 해싱"""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """비밀번호 검증"""
    return bcrypt.checkpw(
        plain_password.encode('utf-8'),
        hashed_password.encode('utf-8')
    )


# JWT 토큰 생성
def create_access_token(data: dict) -> str:
    """JWT Access Token 생성"""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


# 현재 사용자 가져오기
async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):
# token:str = Depends(oauth2_scheme)
    """JWT 토큰을 검증하고 현재 사용자 반환"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="인증 정보가 유효하지 않습니다",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="토큰이 만료되었습니다",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise credentials_exception

    # 사용자 정보 조회
    user = fake_users_db.get(username)
    if user is None:
        raise credentials_exception

    return User(username=user["username"], email=user["email"])


# API 엔드포인트
@app.post("/register", response_model=dict)
def register(user_data: UserCreate):
    """회원가입"""
    # 이미 존재하는 사용자 확인
    if user_data.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="이미 존재하는 사용자입니다"
        )

    # 비밀번호 해싱
    hashed_password = hash_password(user_data.password)

    # 사용자 저장
    fake_users_db[user_data.username] = {
        "username": user_data.username,
        "email": user_data.email,
        "hashed_password": hashed_password
    }

    return {
        "message": "회원가입이 완료되었습니다",
        "username": user_data.username
    }


@app.post("/login", response_model=Token)
def login(form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):
    """로그인 (JWT 토큰 발급)"""
    # 사용자 조회
    user = fake_users_db.get(form_data.username)
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="사용자 이름 또는 비밀번호가 틀렸습니다",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # JWT 토큰 생성
    access_token = create_access_token(data={"sub": user["username"]})

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


@app.get("/users/me", response_model=User)
async def read_users_me(current_user: Annotated[User, Depends(get_current_user)]):
    """현재 로그인한 사용자 정보 조회"""
    return current_user


@app.get("/")
def root():
    """루트 엔드포인트"""
    return {
        "message": "JWT 인증 API",
        "version": "1.0.0",
        "endpoints": {
            "register": "POST /register",
            "login": "POST /login",
            "me": "GET /users/me (requires auth)"
        }
    }