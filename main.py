from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, field_validator
from fastapi.testclient import TestClient
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
import re

# ==========================================
# 1. CẤU HÌNH & DATABASE GIẢ LẬP
# ==========================================
SECRET_KEY = "super-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI(title="Student Auth API")
security = HTTPBearer()

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

# Mock Database
# Khởi tạo sẵn một tài khoản bị khóa để phục vụ Test Case số 6
fake_users_db = {
    "locked_user@gmail.com": {
        "id": 99,
        "email": "locked_user@gmail.com",
        "full_name": "Locked User",
        "hashed_password": hash_password("Rikkei@123"),
        "role": "student",
        "is_active": False
    }
}
user_id_counter = 1

# ==========================================
# 2. SCHEMAS (VALIDATION DỮ LIỆU)
# ==========================================
class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: str

    @field_validator('password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError("Mật khẩu phải có ít nhất 8 ký tự")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ hoa")
        if not re.search(r"[a-z]", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ thường")
        if not re.search(r"\d", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ số")
        return v

class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    is_active: bool

# ==========================================
# 3. UTILS & MIDDLEWARE (JWT)
# ==========================================
def create_access_token(data: dict, expires_minutes: int = ACCESS_TOKEN_EXPIRE_MINUTES) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("user_id")
        
        if user_id is None:
            raise HTTPException(status_code=401, detail="Token không hợp lệ")
            
        # Truy vấn DB thay vì chỉ tin vào Payload
        user = next((u for u in fake_users_db.values() if u["id"] == user_id), None)
        
        if user is None:
            raise HTTPException(status_code=401, detail="Người dùng không tồn tại")
        if not user["is_active"]:
            raise HTTPException(status_code=401, detail="Tài khoản đã bị khóa")
            
        return user
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token đã hết hạn")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")

# ==========================================
# 4. API ENDPOINTS
# ==========================================
@app.post("/auth/register", response_model=dict)
def register(user_in: UserRegisterRequest):
    global user_id_counter
    
    if user_in.email in fake_users_db:
        raise HTTPException(status_code=400, detail="Email đã tồn tại")
    
    new_user = {
        "id": user_id_counter,
        "email": user_in.email,
        "full_name": user_in.full_name,
        "hashed_password": hash_password(user_in.password),
        "role": "student",
        "is_active": True
    }
    
    fake_users_db[user_in.email] = new_user
    user_id_counter += 1
    
    # Loại bỏ thông tin nhạy cảm trước khi trả về
    response_data = {k: v for k, v in new_user.items() if k != "hashed_password"}
    
    return {
        "message": "Đăng ký tài khoản thành công",
        "data": response_data
    }

@app.post("/auth/login")
def login(user_in: UserLoginRequest):
    user = fake_users_db.get(user_in.email)
    error_msg = "Email hoặc mật khẩu không chính xác"
    
    if not user or not verify_password(user_in.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail=error_msg)
        
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa")
        
    token_payload = {
        "sub": user["email"],
        "user_id": user["id"],
        "role": user["role"]
    }
    access_token = create_access_token(token_payload)
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

@app.get("/auth/me", response_model=UserResponse)
def get_me(current_user: dict = Depends(get_current_user)):
    return current_user


if __name__ == "__main__":
    client = TestClient(app)
    
    def log_test(name: str, res):
        print(f"\n[TEST] {name}")
        print(f"Status: {res.status_code}")
        print(f"Response: {res.json()}")

    print("="*50)
    print("BẮT ĐẦU CHẠY 10 KỊCH BẢN KIỂM THỬ YÊU CẦU")
    print("="*50)

    # 1. Đăng ký tài khoản mới thành công
    res = client.post("/auth/register", json={
        "email": "student01@gmail.com", "password": "Rikkei@123", "full_name": "Nguyễn Văn An"
    })
    log_test("1. Đăng ký tài khoản mới thành công", res)

    # 2. Đăng ký với email bị trùng
    res = client.post("/auth/register", json={
        "email": "student01@gmail.com", "password": "ValidPassword@1", "full_name": "Nguyễn Văn B"
    })
    log_test("2. Đăng ký với email bị trùng", res)

    # 3. Đăng ký với mật khẩu yếu
    res = client.post("/auth/register", json={
        "email": "student02@gmail.com", "password": "weak", "full_name": "Trần C"
    })
    log_test("3. Đăng ký với mật khẩu yếu", res)

    # 4. Đăng nhập đúng email và mật khẩu
    res_login = client.post("/auth/login", json={
        "email": "student01@gmail.com", "password": "Rikkei@123"
    })
    log_test("4. Đăng nhập đúng email và mật khẩu", res_login)
    valid_token = res_login.json().get("access_token")

    # 5. Đăng nhập sai mật khẩu
    res = client.post("/auth/login", json={
        "email": "student01@gmail.com", "password": "WrongPassword@123"
    })
    log_test("5. Đăng nhập sai mật khẩu", res)

    # 6. Đăng nhập bằng tài khoản đã bị khóa
    res = client.post("/auth/login", json={
        "email": "locked_user@gmail.com", "password": "Rikkei@123"
    })
    log_test("6. Đăng nhập bằng tài khoản đã bị khóa", res)

    # 7. Gọi /auth/me không có token
    res = client.get("/auth/me")
    log_test("7. Gọi /auth/me không có token", res)

    # 8. Gọi /auth/me với token sai chữ ký
    invalid_token = valid_token[:-5] + "12345"
    res = client.get("/auth/me", headers={"Authorization": f"Bearer {invalid_token}"})
    log_test("8. Gọi /auth/me với token sai chữ ký", res)

    # 9. Gọi /auth/me với token hết hạn
    expired_token = create_access_token(
        data={"sub": "student01@gmail.com", "user_id": 1, "role": "student"}, 
        expires_minutes=-10 # Lùi thời gian về quá khứ
    )
    res = client.get("/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    log_test("9. Gọi /auth/me với token hết hạn", res)

    # 10. Gọi /auth/me với token hợp lệ
    res = client.get("/auth/me", headers={"Authorization": f"Bearer {valid_token}"})
    log_test("10. Gọi /auth/me với token hợp lệ", res)
    
    print("\n" + "="*50)
    print("HOÀN THÀNH KIỂM THỬ!")