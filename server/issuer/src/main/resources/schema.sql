-- The issuer records which persona holds which status index, and nothing about where it is presented.
CREATE TABLE IF NOT EXISTS credentials (
    status_index INT PRIMARY KEY,
    persona_id VARCHAR(32) NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS revoked_personas (
    persona_id VARCHAR(32) PRIMARY KEY
);
-- Written only when the lab is enabled: an issuer that keeps everything, for the matching experiment.
CREATE TABLE IF NOT EXISTS zk_issuances (
    id INT AUTO_INCREMENT PRIMARY KEY,
    persona_id VARCHAR(32) NOT NULL,
    expires_at BIGINT NOT NULL,
    signature VARCHAR(200) NOT NULL
);
