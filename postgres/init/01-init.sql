-- SBOM Platform Database Initialization
-- Creates extensions and base schema

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- For text search
CREATE EXTENSION IF NOT EXISTS "btree_gin"; -- For GIN indexes

-- Create schema
CREATE SCHEMA IF NOT EXISTS sbom_platform;

-- Set search path
SET search_path TO sbom_platform, public;

-- Create function for updated_at trigger
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Grant permissions
GRANT ALL PRIVILEGES ON SCHEMA sbom_platform TO sbom_user;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA sbom_platform TO sbom_user;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA sbom_platform TO sbom_user;
