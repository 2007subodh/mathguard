-- INVARIANT: new_balance < balance
-- Financial Balance Invariant: Any successful withdrawal MUST strictly reduce the user's account balance.

CREATE TABLE transfers (
    balance INT,
    withdraw_amount INT,
    new_balance INT,
    -- Buggy check: Allows negative withdraw_amount (e.g., -100), effectively allowing users to mint money!
    CHECK (withdraw_amount != 0 AND new_balance = balance - withdraw_amount AND new_balance >= 0)
);
