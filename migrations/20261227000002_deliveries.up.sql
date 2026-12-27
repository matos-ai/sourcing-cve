ALTER TABLE advisories
    ADD COLUMN sent_at TIMESTAMPTZ,
    ADD COLUMN refused_reason TEXT;

CREATE INDEX advisories_pending ON advisories (severity DESC NULLS LAST, published_at DESC)
    WHERE sent_at IS NULL AND refused_reason IS NULL;

CREATE INDEX advisories_sent_at ON advisories (sent_at) WHERE sent_at IS NOT NULL;
