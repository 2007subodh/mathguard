CREATE TABLE org_documents (
    id INT,
    org_id TEXT,
    is_draft BOOLEAN,
    title TEXT,
    content TEXT
);

ALTER TABLE org_documents ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_document_isolation ON org_documents
USING (
    org_id = current_setting('app.current_org_id') OR is_draft = true
);
