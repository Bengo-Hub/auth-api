-- Modify "tenant_domains" table
ALTER TABLE "tenant_domains" ADD COLUMN "outlet_id" uuid NULL;
-- Create index "tenantdomain_outlet_id" to table: "tenant_domains"
CREATE INDEX "tenantdomain_outlet_id" ON "tenant_domains" ("outlet_id");
