-- INVARIANT: new_balance < balance AND new_balance >= 0
-- Financial Balance Invariant: Balance must strictly decrease, and the new balance must remain non-negative.

CREATE TABLE transfers (
    balance INT,
    withdraw_amount INT,
    new_balance INT,
    -- Formally verified check: Enforces positive withdrawal amount, sufficient balance, and exact balance subtraction.
    CHECK (withdraw_amount > 0 AND balance >= withdraw_amount AND new_balance = balance - withdraw_amount)
);
