CREATE TABLE IF NOT EXISTS shared_cards (
  id TEXT PRIMARY KEY,
  content_hash TEXT NOT NULL UNIQUE,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shared_cards_created_at
  ON shared_cards(created_at);
