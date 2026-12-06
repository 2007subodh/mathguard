"""NovaPay API Routes and Business Logic Handlers.

Defines API endpoints for multi-tenant invoice retrieval and user wallet operations.
"""

from typing import Any, Dict


def get_company_invoices(session: Dict[str, Any], db: Any) -> list:
    """Retrieves all invoices belonging strictly to the caller's organization.

    Business Requirement: An organization may NEVER view invoices belonging to another org.
    """
    current_org_id = session.get("org_id")
    if not current_org_id:
        raise PermissionError("Unauthenticated: Missing active organization session.")

    # Backend expectation: invoices must match caller's org_id
    query = "SELECT * FROM invoices WHERE org_id = :org_id"
    return db.execute(query, {"org_id": current_org_id}).fetchall()


def process_wallet_withdrawal(
    user_id: str,
    current_balance: int,
    withdraw_amount: int,
) -> Dict[str, Any]:
    """Processes a user withdrawal from their digital wallet.

    Business Requirement: Users can only withdraw positive amounts up to current balance.
    Balance must never decrease below zero, and users cannot credit their own balance.
    """
    if withdraw_amount <= 0:
        raise ValueError("Withdrawal amount must be strictly greater than zero.")

    if withdraw_amount > current_balance:
        raise ValueError("Insufficient wallet balance for requested withdrawal.")

    new_balance = current_balance - withdraw_amount
    assert new_balance >= 0, "Wallet balance must never drop below zero."
    assert new_balance < current_balance, "Withdrawals must strictly decrease the user balance."

    return {
        "user_id": user_id,
        "previous_balance": current_balance,
        "withdrawn": withdraw_amount,
        "new_balance": new_balance,
        "status": "APPROVED",
    }
