"""Neo4j graph database client."""

import logging
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Generator

from neo4j import GraphDatabase, Driver, Session, Transaction
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from app.core.config import settings

logger = logging.getLogger(__name__)


class Neo4jClient:
    """Neo4j database client with connection pooling."""
    
    _instance: Optional["Neo4jClient"] = None
    _driver: Optional[Driver] = None
    
    def __new__(cls) -> "Neo4jClient":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if self._driver is None:
            self._driver = GraphDatabase.driver(
                settings.NEO4J_URI,
                auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
                max_connection_pool_size=settings.NEO4J_MAX_CONNECTION_POOL_SIZE,
                connection_acquisition_timeout=30,
                connection_timeout=30,
            )
            logger.info(f"Neo4j client initialized: {settings.NEO4J_URI}")
    
    @property
    def driver(self) -> Driver:
        """Get the Neo4j driver instance."""
        if self._driver is None:
            raise RuntimeError("Neo4j driver not initialized")
        return self._driver
    
    def verify_connectivity(self) -> bool:
        """Verify database connectivity."""
        try:
            self.driver.verify_connectivity()
            return True
        except ServiceUnavailable as e:
            logger.error(f"Neo4j connectivity check failed: {e}")
            return False
    
    @contextmanager
    def session(self, database: Optional[str] = None) -> Generator[Session, None, None]:
        """Get a database session context manager."""
        session = self.driver.session(database=database)
        try:
            yield session
        finally:
            session.close()
    
    def run_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
        database: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Execute a read query and return results."""
        with self.session(database) as session:
            result = session.run(query, parameters or {})
            return [record.data() for record in result]
    
    def run_write_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
        database: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Execute a write query and return results."""
        with self.session(database) as session:
            result = session.execute_write(self._execute_query, query, parameters or {})
            return result
    
    @staticmethod
    def _execute_query(tx: Transaction, query: str, parameters: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Execute query within transaction."""
        result = tx.run(query, parameters)
        return [record.data() for record in result]
    
    def close(self) -> None:
        """Close the driver connection."""
        if self._driver:
            self._driver.close()
            self._driver = None
            Neo4jClient._instance = None
            logger.info("Neo4j driver closed")


# Global client instance
neo4j_client = Neo4jClient()


def get_neo4j_client() -> Neo4jClient:
    """Get the Neo4j client instance."""
    return neo4j_client
