# Check catalogue

Checks use stable IDs grouped as `repo.*`, `actions.*`, `package.*`, `docs.*`, `go.*`, `rust.*`, `node.*`, and `replayforge.*`. Run `repoready list-checks` for the machine-readable full catalogue. Every result has severity, evidence, path, explanation, remediation, and either `automatic` or `heuristic` detection.

Repository checks cover cleanliness, branch and release consistency, release documentation, ignores, large files, and secret-like filenames. Action checks validate syntax, references, permissions, triggers, artifacts, and local action paths. Asset checks validate checksums, names, versioning, and archive safety without extracting untrusted files.
