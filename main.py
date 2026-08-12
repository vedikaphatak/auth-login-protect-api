import os

from dotenv import load_dotenv
from fastapi import FastAPI

from supabase import create_client, Client


# Load .env file
load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise ValueError("SUPABASE_URL and SUPABASE_KEY must be set in .env")


# Create Supabase client
supabase: Client = create_client(
    SUPABASE_URL,
    SUPABASE_KEY
)


# Create FastAPI app
app = FastAPI(
    title="Auth API",
    description="Secure authentication API using FastAPI and Supabase",
    version="1.0.0"
)


@app.get("/")
def root():
    return {
        "message": "Server running and connected to Supabase"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }