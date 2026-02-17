"""Application configuration settings."""

from functools import lru_cache
from typing import List, Optional

from pydantic_settings import BaseSettings
from pydantic import Field, validator


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # Application
    APP_NAME: str = "SBOM Vulnerability Intelligence Platform"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = Field(default=False, env="DEBUG")
    ENVIRONMENT: str = Field(default="production", env="ENVIRONMENT")
    
    # API
    API_V1_PREFIX: str = "/api/v1"
    GRAPHQL_PATH: str = "/graphql"
    
    # Security
    SECRET_KEY: str = Field(default="change-me-in-production", env="SECRET_KEY")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALGORITHM: str = "HS256"
    
    # Keycloak
    KEYCLOAK_URL: str = Field(default="http://localhost:8080", env="KEYCLOAK_URL")
    KEYCLOAK_REALM: str = Field(default="sbom-platform", env="KEYCLOAK_REALM")
    KEYCLOAK_CLIENT_ID: str = Field(default="sbom-api", env="KEYCLOAK_CLIENT_ID")
    KEYCLOAK_CLIENT_SECRET: Optional[str] = Field(default=None, env="KEYCLOAK_CLIENT_SECRET")
    
    # Database - PostgreSQL
    DATABASE_URL: str = Field(
        default="postgresql://sbom_user:sbom_pass@localhost:5432/sbom_db",
        env="DATABASE_URL"
    )
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10
    
    # Database - Neo4j
    NEO4J_URI: str = Field(default="bolt://localhost:7687", env="NEO4J_URI")
    NEO4J_USER: str = Field(default="neo4j", env="NEO4J_USER")
    NEO4J_PASSWORD: str = Field(default="password", env="NEO4J_PASSWORD")
    NEO4J_MAX_CONNECTION_POOL_SIZE: int = 50
    
    # Redis
    REDIS_URL: str = Field(default="redis://localhost:6379/0", env="REDIS_URL")
    REDIS_DB: int = 0
    
    # Celery
    CELERY_BROKER_URL: Optional[str] = None
    CELERY_RESULT_BACKEND: Optional[str] = None
    
    # External APIs
    NVD_API_KEY: Optional[str] = Field(default=None, env="NVD_API_KEY")
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    OSV_API_URL: str = Field(default="https://api.osv.dev/v1", env="OSV_API_URL")
    EPSS_API_URL: str = Field(default="https://api.first.org/data/v1/epss", env="EPSS_API_URL")
    KEV_URL: str = "https://api.cisa.gov/known-exploited-vulnerabilities/catalog"
    
    # File Upload
    MAX_UPLOAD_SIZE: int = 100 * 1024 * 1024  # 100MB
    UPLOAD_DIR: str = "uploads"
    ALLOWED_SBOM_FORMATS: List[str] = ["json", "xml", "spdx", "cyclonedx"]
    
    # Processing
    SBOM_PROCESSING_TIMEOUT: int = 300  # 5 minutes
    REACHABILITY_ANALYSIS_TIMEOUT: int = 600  # 10 minutes
    
    # Risk Scoring
    CVSS_CRITICAL_THRESHOLD: float = 9.0
    CVSS_HIGH_THRESHOLD: float = 7.0
    CVSS_MEDIUM_THRESHOLD: float = 4.0
    EPSS_CRITICAL_THRESHOLD: float = 0.5
    EPSS_HIGH_THRESHOLD: float = 0.1
    
    # Alerting
    ALERT_COOLDOWN_HOURS: int = 24
    MAX_ALERTS_PER_PROJECT: int = 100
    
    # Logging
    LOG_LEVEL: str = Field(default="INFO", env="LOG_LEVEL")
    LOG_FORMAT: str = "json"
    
    # Monitoring
    METRICS_ENABLED: bool = True
    TRACING_ENABLED: bool = True
    
    @validator("CELERY_BROKER_URL", pre=True, always=True)
    def set_celery_broker(cls, v, values):
        if v is None:
            return values.get("REDIS_URL", "redis://localhost:6379/0")
        return v
    
    @validator("CELERY_RESULT_BACKEND", pre=True, always=True)
    def set_celery_backend(cls, v, values):
        if v is None:
            return values.get("REDIS_URL", "redis://localhost:6379/0")
        return v
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


settings = get_settings()
