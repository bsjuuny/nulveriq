-- Passkey accounts: no name, phone, birth date or address.
CREATE TABLE IF NOT EXISTS accounts (
    user_handle VARCHAR(100) PRIMARY KEY,
    nickname VARCHAR(40) NOT NULL,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
    credential_id VARCHAR(1400) PRIMARY KEY,
    user_handle VARCHAR(100) NOT NULL REFERENCES accounts(user_handle),
    public_key_cose VARCHAR(2000) NOT NULL,
    sign_count BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    order_ref VARCHAR(40) PRIMARY KEY,
    user_handle VARCHAR(100) NOT NULL REFERENCES accounts(user_handle),
    item VARCHAR(40) NOT NULL,
    status VARCHAR(20) NOT NULL,
    created_at TIMESTAMP NOT NULL
);
-- The "before" picture used for comparison: knowledge-based account recovery. Fictional data only.
CREATE TABLE IF NOT EXISTS legacy_users (
    phone VARCHAR(20) PRIMARY KEY,
    name VARCHAR(40) NOT NULL,
    birth_date VARCHAR(10) NOT NULL,
    address VARCHAR(200) NOT NULL
);
-- Recovery factors: shop-specific values signed by the providers. No phone number, no account number.
CREATE TABLE IF NOT EXISTS recovery_links (
    user_handle VARCHAR(100) PRIMARY KEY REFERENCES accounts(user_handle),
    telecom_subject VARCHAR(64) NOT NULL,
    bank_subject VARCHAR(64) NOT NULL,
    UNIQUE (telecom_subject, bank_subject)
);
-- A new passkey that is waiting. It is kept apart from credentials, so it cannot sign in.
CREATE TABLE IF NOT EXISTS pending_recoveries (
    user_handle VARCHAR(100) PRIMARY KEY REFERENCES accounts(user_handle),
    credential_id VARCHAR(1400) NOT NULL,
    public_key_cose VARCHAR(2000) NOT NULL,
    sign_count BIGINT NOT NULL,
    activates_at TIMESTAMP NOT NULL
);
-- Written only when the lab is enabled: a shop that secretly keeps what it was shown.
CREATE TABLE IF NOT EXISTS captured_presentations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    kind VARCHAR(10) NOT NULL,
    received VARCHAR(8000) NOT NULL
);
