CREATE TABLE ssh_hosts (
    catalog TEXT NOT NULL,
    alias TEXT NOT NULL,
    hostname TEXT NOT NULL,
    login TEXT NOT NULL,
    port INTEGER NOT NULL,
    client TEXT NOT NULL,
    tunnel TEXT NOT NULL,
    PRIMARY KEY (catalog, alias)
);
