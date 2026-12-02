CREATE TABLE IF NOT EXISTS users (
    username varchar(50) PRIMARY KEY,
    password varchar(100) NOT NULL,
    enabled boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS authorities (
    username varchar(50) REFERENCES users(username),
    authority varchar(50) NOT NULL,
    PRIMARY KEY (username, authority)
);
CREATE TABLE IF NOT EXISTS targets (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name varchar(120) NOT NULL,
    url varchar(2048) UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS checks (
    target_id bigint NOT NULL REFERENCES targets(id),
    measured_at timestamptz NOT NULL,
    up boolean NOT NULL,
    reason varchar(50) NOT NULL,
    PRIMARY KEY (target_id, measured_at)
);
