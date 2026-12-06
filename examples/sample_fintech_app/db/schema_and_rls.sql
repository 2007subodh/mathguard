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

CREATE POLICY company_invoice_isolation ON invoices
USING (
    org_id = current_setting('app.current_org_id') OR is_draft = true
);
