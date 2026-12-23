-- Create "tenant_merges" table
CREATE TABLE "tenant_merges" ("id" uuid NOT NULL, "source_tenant_id" uuid NOT NULL, "target_tenant_id" uuid NOT NULL, "status" character varying NOT NULL DEFAULT 'requested', "services" jsonb NULL, "outlet_map" jsonb NULL, "report" jsonb NULL, "steps" jsonb NULL, "requested_by" character varying NOT NULL, "last_error" character varying NULL, "created_at" timestamptz NOT NULL, "updated_at" timestamptz NOT NULL, "completed_at" timestamptz NULL, PRIMARY KEY ("id"));
-- Create index "tenantmerge_source_tenant_id" to table: "tenant_merges"
CREATE INDEX "tenantmerge_source_tenant_id" ON "tenant_merges" ("source_tenant_id");
-- Create index "tenantmerge_status" to table: "tenant_merges"
CREATE INDEX "tenantmerge_status" ON "tenant_merges" ("status");
-- Create index "tenantmerge_target_tenant_id" to table: "tenant_merges"
CREATE INDEX "tenantmerge_target_tenant_id" ON "tenant_merges" ("target_tenant_id");
