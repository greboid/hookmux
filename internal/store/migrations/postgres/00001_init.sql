-- +goose Up
CREATE TABLE webhooks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    received_at BIGINT NOT NULL,
    method TEXT NOT NULL,
    uri TEXT NOT NULL,
    host TEXT NOT NULL,
    remote TEXT NOT NULL,
    headers TEXT NOT NULL,
    body BYTEA,
    status TEXT NOT NULL DEFAULT '',
    routes TEXT NOT NULL DEFAULT '[]',
    attempt INTEGER NOT NULL DEFAULT 1,
    running BOOLEAN NOT NULL DEFAULT TRUE,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX webhooks_status ON webhooks (status, id);
CREATE INDEX webhooks_received_at ON webhooks (received_at);
CREATE TABLE deliveries (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    webhook_id BIGINT NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    attempt INTEGER NOT NULL,
    route TEXT NOT NULL,
    kind TEXT NOT NULL,
    method TEXT NOT NULL,
    target TEXT NOT NULL,
    request_headers TEXT NOT NULL,
    request_body BYTEA,
    response_status INTEGER NOT NULL,
    response_headers TEXT NOT NULL,
    response_body BYTEA,
    response_truncated BOOLEAN NOT NULL,
    error TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    duration BIGINT NOT NULL
);
CREATE INDEX deliveries_webhook ON deliveries (webhook_id);

-- +goose Down
DROP TABLE deliveries;
DROP TABLE webhooks;
