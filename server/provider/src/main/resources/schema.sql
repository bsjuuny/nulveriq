-- Stand-in for a phone line or a bank account. Only a hash of the possession code is kept.
CREATE TABLE IF NOT EXISTS subscribers (
    id VARCHAR(40) PRIMARY KEY,
    code_hash VARCHAR(64) NOT NULL UNIQUE
);
