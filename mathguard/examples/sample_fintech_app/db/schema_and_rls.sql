-- NovaPay PostgreSQL Schema and Row-Level Security Policies
-- Invoices table storing sensitive company billing records

CREATE TABLE invoices (
    id INT,
    org_id TEXT,
    amount INT,
    status TEXT,
    is_draft BOOLEAN
);

ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

-- Flawed policy: developer intended to allow team members to collaborate on drafts,
-- but accidentally omitted the org_id check on draft rows!
-- As a result, draft invoices are accessible by ANY tenant!
CREATE POLICY company_invoice_isolation ON invoices
USING (
    org_id = current_setting('app.current_org_id') OR is_draft = true
);
