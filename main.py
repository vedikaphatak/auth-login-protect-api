import os
from typing import Optional
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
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
# Stage 2 — Public & Protected Gates
# ---------------------------------------------------------

@app.get("/public/info")
async def public_info():
    return JSONResponse(
        status_code=200,
        content={"message": "Welcome stranger! This info is public."},
    )


@app.get("/protected/profile")
async def protected_profile(authorization: Optional[str] = Header(None)):
    # authorization header should look like: "Bearer <token>"
    if not authorization or not authorization.startswith("Bearer "):
        return JSONResponse(
            status_code=401,
            content={"error": "Access token required"},
        )

    token = authorization.split(" ")[1] if len(authorization.split(" ")) > 1 else None
    if not token:
        return JSONResponse(
            status_code=401,
            content={"error": "Access token required"},
        )

    # Stage 3: actually verify the token with Supabase
    try:
        result = supabase.auth.get_user(token)
        user = result.user

        if not user:
            return JSONResponse(
                status_code=401,
                content={"error": "Invalid or expired token"},
            )

        return JSONResponse(
            status_code=200,
            content={
                "id": user.id,
                "email": user.email,
                "created_at": str(user.created_at),
            },
        )
    except Exception:
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid or expired token"},
        )


# ---------------------------------------------------------
# Stage 4 route (logout + middleware) will be added here
# in the next stage.
# ---------------------------------------------------------