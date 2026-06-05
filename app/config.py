from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    """Application configuration"""
    app_name: str = "DFIRShim"
    debug: bool = False
    
    class Config:
        env_file = ".env"

settings = Settings()