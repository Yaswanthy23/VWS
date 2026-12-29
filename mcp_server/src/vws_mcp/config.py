"""Configuration settings for the VWS MCP server."""

import json
from typing import List, Literal, Union
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class MCPSettings(BaseSettings):
    """Configuration loaded from environment variables or optional .env file."""

    VWS_API_BASE_URL: str = "http://127.0.0.1:8000"
    VWS_MCP_HOST: str = "127.0.0.1"
    VWS_MCP_PORT: int = 8001
    VWS_MCP_TRANSPORT: Literal["stdio", "streamable-http"] = "streamable-http"
    VWS_API_CONNECT_TIMEOUT_SECONDS: float = 5.0
    VWS_API_REQUEST_TIMEOUT_SECONDS: float = 15.0
    VWS_MCP_LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # Per-user Bearer token used ONLY for local stdio transport (never HTTP).
    VWS_MCP_TOKEN: str = ""
    VWS_OAUTH_RESOURCE_METADATA_URL: str = ""
    VWS_MCP_VERIFY_SESSION: bool = False
    VWS_MCP_ALLOWED_HOSTS: List[str] = ["127.0.0.1:*", "localhost:*", "[::1]:*", "testserver"]

    @field_validator("VWS_MCP_ALLOWED_HOSTS", mode="before")
    @classmethod
    def parse_allowed_hosts(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            trimmed = v.strip()
            if trimmed.startswith("[") and trimmed.endswith("]"):
                return [str(x).strip() for x in json.loads(trimmed) if str(x).strip()]
            return [x.strip() for x in trimmed.split(",") if x.strip()]
        return [str(x).strip() for x in v if str(x).strip()]

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @field_validator("VWS_API_BASE_URL")
    @classmethod
    def normalize_base_url(cls, v: str) -> str:
        clean = (v or "").strip().rstrip("/")
        if not clean.startswith(("http://", "https://")):
            raise ValueError("VWS_API_BASE_URL must start with http:// or https://")
        return clean


settings = MCPSettings()
