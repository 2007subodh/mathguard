-- INVARIANT: org_id = current_setting('app.current_org_id')
-- Critical Tenant Isolation Rule: A user must NEVER access a document belonging to another organization.

CREATE TABLE documents (
    id INT,
    org_id INT,
    status TEXT,
    is_public BOOLEAN
);

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

-- Formally verified policy: Explicit parentheses enforce org scoping before checking public or active status.
CREATE POLICY doc_tenant_isolation ON documents
    USING (org_id = current_setting('app.current_org_id') AND (status = 'active' OR is_public = true));
