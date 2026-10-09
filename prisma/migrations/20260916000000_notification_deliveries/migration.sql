-- Durable suppression of duplicate notifications (2026-09 final hardening pass).
--
-- Job-id deduplication in BullMQ only lasts while Redis retains the completed job, and
-- does nothing for two concurrent jobs carrying the same logical notification. Workers
-- now claim a unique dedupe key here before sending.

-- CreateEnum
CREATE TYPE "NotificationDeliveryStatus" AS ENUM ('SENDING', 'SENT');

-- CreateTable
CREATE TABLE "notification_deliveries" (
    "id" UUID NOT NULL,
    "organization_id" UUID NOT NULL,
    "dedupe_key" TEXT NOT NULL,
    "user_id" UUID NOT NULL,
    "incident_id" UUID NOT NULL,
    "reason" TEXT NOT NULL,
    "status" "NotificationDeliveryStatus" NOT NULL DEFAULT 'SENDING',
    "attempts" INTEGER NOT NULL DEFAULT 1,
    "claimed_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "sent_at" TIMESTAMP(3),

    CONSTRAINT "notification_deliveries_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "notification_deliveries_dedupe_key_key" ON "notification_deliveries"("dedupe_key");

-- CreateIndex
CREATE INDEX "notification_deliveries_organization_id_claimed_at_idx" ON "notification_deliveries"("organization_id", "claimed_at");

-- CreateIndex
CREATE INDEX "notification_deliveries_status_sent_at_idx" ON "notification_deliveries"("status", "sent_at");

-- AddForeignKey
ALTER TABLE "notification_deliveries" ADD CONSTRAINT "notification_deliveries_organization_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;


ALTER TABLE "notification_deliveries"
  ADD CONSTRAINT "notification_deliveries_attempts_positive" CHECK ("attempts" > 0),
  ADD CONSTRAINT "notification_deliveries_sent_matches_status"
    CHECK (("status" = 'SENT') = ("sent_at" IS NOT NULL));
