# NovaPay Fintech Platform

NovaPay is a multi-tenant B2B financial platform providing automated billing, company invoices, and real-time digital wallet payouts.

## Core Security & Business Rules

1. **Company Invoice Isolation (Strict Multi-Tenancy)**:
   - Each company's invoices are strictly private to that company (enforced by tenant `org_id`).
   - No organization may access, view, or modify another organization's invoices under any circumstances, even if an invoice is in draft status (`is_draft = true`) or shared.
   - All database invoice queries must guarantee `org_id = current_setting('app.current_org_id')`.

2. **Wallet Balance Integrity & Withdrawal Safety**:
   - Users can only withdraw positive amounts up to their current balance (`withdraw_amount > 0 AND withdraw_amount <= balance`).
   - A user's wallet balance must never become negative (`new_balance >= 0`).
   - Users can never arbitrarily inflate or credit their own wallet balance during an update (`request.resource.data.balance <= resource.data.balance`).
