## Bug Fixes

- Realm creation refuses with 400 any realm ID outside `[a-zA-Z0-9_-]+` on every backend, and the SQLite CHECK constraint covers every character of the ID, so an ID like `a/b` can no longer address another realm's resources in URL paths (#151).
