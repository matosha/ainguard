-- An ask now stores the operator's natural-language question; the LLM
-- translates it into per-system shell commands on the instructions rows.
ALTER TABLE asks RENAME COLUMN command TO question;