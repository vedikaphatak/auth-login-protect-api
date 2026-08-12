import os
from typing import Optional
from fastapi import FastAPI, Depends
from fastapi.responses import JSONResponse
from fastapi.exceptions import HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from dotenv import load_dotenv
from supabase import create_client, Client

# Load variables from .env file
load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
PORT = int(os.getenv("PORT", 3000))

# Initialize the Supabase client (used across all stages)
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

app = FastAPI(title="Auth Login & Protect API")


@app.on_event("startup")
async def startup_event():
    # This is the Stage 0 checkpoint message
    print("Server running and connected to Supabase")


@app.get("/")
async def root():
    return {"message": "Auth API is running. Visit /docs to explore the routes."}


# ---------------------------------------------------------
# Stage 1 — Signup & Login
# ---------------------------------------------------------

# Pydantic model: this is what makes Swagger UI show a proper
# body input box with "email" and "password" fields.
class AuthRequest(BaseModel):
    email: Optional[str] = None
    password: Optional[str] = None


@app.post("/auth/signup")
async def signup(payload: AuthRequest):
    email = payload.email
    password = payload.password

    # Input validation
    if not email or not password:
        return JSONResponse(
            status_code=400,
            content={"error": "Email and password are required"},
        )

    try:
        result = supabase.auth.sign_up({"email": email, "password": password})
        return JSONResponse(
            status_code=201,
            content={"user": result.user.model_dump(mode="json")},
        )
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)})


@app.post("/auth/login")
async def login(payload: AuthRequest):
    email = payload.email
    password = payload.password

    # Input validation
    if not email or not password:
        return JSONResponse(
            status_code=400,
            content={"error": "Email and password are required"},
        )

    try:
        result = supabase.auth.sign_in_with_password(
            {"email": email, "password": password}
        )
        return JSONResponse(
            status_code=200,
            content={
                "access_token": result.session.access_token,
                "refresh_token": result.session.refresh_token,
            },
        )
    except Exception:
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid login credentials"},
        )


# ---------------------------------------------------------
# Stage 2 — Public Gate
# ---------------------------------------------------------

@app.get("/public/info")
async def public_info():
    return JSONResponse(
        status_code=200,
        content={"message": "Welcome stranger! This info is public."},
    )


# ---------------------------------------------------------
# Stage 4/5 — Reusable auth Middleware (FastAPI Dependency)
#
# HTTPBearer is what makes Swagger UI show the padlock icon
# next to protected routes and the "Authorize" button at the
# top of /docs. auto_error=False lets us return our own
# custom {"error": "..."} message instead of FastAPI's default.
# ---------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
):
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Access token required")

    token = credentials.credentials

    try:
        result = supabase.auth.get_user(token)
        user = result.user
        if not user:
            raise HTTPException(status_code=401, detail="Invalid or expired token")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    # Pass both the user object and the raw token forward —
    # logout needs the token itself, not just the user info.
    return {"user": user, "token": token}


# Custom handler so our 401s come back as {"error": "..."} to
# match the assignment's required response shape.
@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})


# ---------------------------------------------------------
# Stage 3 — Protected routes (now using the middleware)
# ---------------------------------------------------------

@app.get("/protected/profile")
async def protected_profile(current=Depends(get_current_user)):
    user = current["user"]
    return JSONResponse(
        status_code=200,
        content={
            "id": user.id,
            "email": user.email,
            "created_at": str(user.created_at),
        },
    )


@app.get("/protected/dashboard")
async def protected_dashboard(current=Depends(get_current_user)):
    user = current["user"]
    return JSONResponse(
        status_code=200,
        content={"message": f"Welcome to your dashboard, {user.email}!"},
    )


# ---------------------------------------------------------
# Stage 4 — Logout (protected route, uses the middleware)
# ---------------------------------------------------------

@app.post("/auth/logout")
async def logout(current=Depends(get_current_user)):
    token = current["token"]
    try:
        supabase.auth.sign_out(token)
    except Exception:
        # Even if Supabase sign_out has an issue, the client should
        # discard the token on their end, so we still return 204.
        pass
    return JSONResponse(status_code=204, content=None)