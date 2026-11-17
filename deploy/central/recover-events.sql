-- Re-queue journaled events after restoring the database without the original JetStream volume.
-- Run with API and Worker stopped, before connecting the restored database to an empty broker.
BEGIN;
UPDATE event_receipts r SET "PublishedAt" = NULL
WHERE r."ProcessedAt" IS NULL AND r."PublishedAt" IS NOT NULL
  AND EXISTS (
      SELECT FROM events e WHERE e."OrganizationId" = r."OrganizationId"
        AND e."Id" = r."Id" AND e."Ts" = r."EventTs"
  );
COMMIT;
