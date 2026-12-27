CREATE TYPE severity AS ENUM ('low', 'medium', 'high', 'critical');

CREATE TABLE positions (
    source TEXT PRIMARY KEY,
    started_at TIMESTAMPTZ NOT NULL,
    read_until TIMESTAMPTZ NOT NULL CHECK (read_until >= started_at),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE advisories (
    id TEXT PRIMARY KEY,
    cves TEXT[] NOT NULL CHECK (cardinality(cves) > 0),
    title TEXT,
    summary TEXT NOT NULL,
    products TEXT[] NOT NULL,
    severity severity,
    awaits_rating BOOLEAN NOT NULL,
    sources TEXT[] NOT NULL,
    urls TEXT[] NOT NULL,
    published_at TIMESTAMPTZ NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX advisories_published_at ON advisories (published_at);
