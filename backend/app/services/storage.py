"""File storage service for SBOM files."""

import logging
import os
from pathlib import Path
from typing import Optional
from uuid import uuid4

from app.core.config import settings

logger = logging.getLogger(__name__)


class StorageService:
    """Service for storing and retrieving SBOM files."""
    
    def __init__(self):
        self.base_path = Path(settings.UPLOAD_DIR)
        self.base_path.mkdir(parents=True, exist_ok=True)
    
    async def store_file(
        self,
        content: bytes,
        filename: str,
        project_id: str,
        file_hash: str
    ) -> str:
        """Store a file and return its storage path."""
        # Create project directory
        project_dir = self.base_path / project_id
        project_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate unique filename
        file_ext = Path(filename).suffix
        storage_filename = f"{file_hash[:16]}{file_ext}"
        storage_path = project_dir / storage_filename
        
        # Write file
        with open(storage_path, "wb") as f:
            f.write(content)
        
        logger.debug(f"Stored file: {storage_path}")
        return str(storage_path.relative_to(self.base_path))
    
    async def retrieve_file(self, storage_path: str) -> Optional[bytes]:
        """Retrieve a file by its storage path."""
        full_path = self.base_path / storage_path
        
        if not full_path.exists():
            return None
        
        with open(full_path, "rb") as f:
            return f.read()
    
    async def delete_file(self, storage_path: str) -> bool:
        """Delete a file by its storage path."""
        full_path = self.base_path / storage_path
        
        if not full_path.exists():
            return False
        
        full_path.unlink()
        logger.debug(f"Deleted file: {full_path}")
        return True
    
    def get_file_size(self, storage_path: str) -> Optional[int]:
        """Get file size in bytes."""
        full_path = self.base_path / storage_path
        
        if not full_path.exists():
            return None
        
        return full_path.stat().st_size
