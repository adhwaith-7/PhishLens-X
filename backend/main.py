
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
from urllib.parse import urlparse

from backend.detection.investigation_engine import investigate_url


app = FastAPI(
    title="PhishLens X",
    description="Explainable Phishing Investigation & URL Forensics Platform",
    version="0.4.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class URLRequest(BaseModel):
    url: str
    include_external_intel: bool = False

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty")

        if len(value) > 2048:
            raise ValueError("URL exceeds maximum allowed length")

        parsed = urlparse(value)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported")

        if not parsed.hostname:
            raise ValueError("Invalid URL: hostname is missing")

        try:
            parsed.port
        except ValueError:
            raise ValueError("Invalid port number")

        return value


@app.get("/")
def root():
    return {
        "project": "PhishLens X",
        "status": "online",
        "version": "0.4.0"
    }


@app.post("/analyze")
def analyze(request: URLRequest):

    investigation_result = investigate_url(
        request.url,
        include_external_intel=request.include_external_intel
    )

    return investigation_result
