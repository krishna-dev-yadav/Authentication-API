from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from typing import Annotated
from fastapi.middleware.cors import CORSMiddleware

# Import the functions we just made
from security import verify_password, get_password_hash, create_access_token, decode_access_token

app = FastAPI(title="Login API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins (for development)
    allow_credentials=True,
    allow_methods=["*"],  # Allows all methods (GET, POST, etc.)
    allow_headers=["*"],  # Allows all headers
)

# --- In-Memory "Database" ---
# In a real app, this would be a real database (like your CRUD project)
fake_users_db = {} # Stores {"username": "hashed_password"}

# --- Pydantic Models ---
class User(BaseModel):
    username: str


class Token(BaseModel):
    access_token: str
    token_type: str

# --- Security Dependency ---
# This tells FastAPI where to look for the token (in the "Authorization" header)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):
    username = decode_access_token(token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # Here you would get the user from the database
    user = fake_users_db.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


# --- API Endpoints ---

@app.post("/register")
async def register_user(form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):
    """
    Register a new user.
    Takes 'username' and 'password' from a form.
    """
    if form_data.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )
    
    hashed_password = get_password_hash(form_data.password)
    fake_users_db[form_data.username] = {"username": form_data.username, "hashed_password": hashed_password}
    
    return {"message": "User registered successfully"}


@app.post("/login", response_model=Token)
async def login_for_access_token(form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):
    """
    Log in a user.
    Takes 'username' and 'password' from a form.
    Returns a JWT access token.
    """
    user = fake_users_db.get(form_data.username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
        
    if not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
    
    # Create the token
    access_token = create_access_token(
        data={"sub": user["username"]}
    )
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/users/me", response_model=User)
async def read_users_me(current_user: Annotated[User, Depends(get_current_user)]):
    """
    A protected endpoint.
    You must send a valid token to access this.
    """
    # Because of Depends(get_current_user), this code will only run
    # if the token is valid.
    return current_user


@app.get("/")
def root():
    return {"message": "Welcome to the Login API. Go to /docs to see the endpoints."}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)