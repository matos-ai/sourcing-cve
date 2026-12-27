DROP INDEX advisories_sent_at;
DROP INDEX advisories_pending;
ALTER TABLE advisories
    DROP COLUMN refused_reason,
    DROP COLUMN sent_at;
