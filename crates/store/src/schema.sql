CREATE TABLE buckets (
    name BLOB PRIMARY KEY
) STRICT, WITHOUT ROWID;

CREATE TABLE objects (
    bucket BLOB NOT NULL REFERENCES buckets(name),
    key BLOB NOT NULL,
    generation BLOB NOT NULL UNIQUE CHECK (length(generation) = 16),
    len INTEGER NOT NULL CHECK (len BETWEEN 0 AND 4294967296),
    etag BLOB NOT NULL CHECK (length(etag) = 16),
    content_type TEXT,
    PRIMARY KEY (bucket, key)
) STRICT, WITHOUT ROWID;
