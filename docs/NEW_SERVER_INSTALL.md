# Install on a new server

Follow [the installation guide](../INSTALL.md) for KAM. Configure credentials locally; never copy a runtime directory or an environment file into source control.

## Optional WebChat

Use the upstream repository, checkout path and exact revision in `installer/webui_revision.json`. Clone the repository to that path, check out the pinned revision, and confirm the checkout is pristine (`git status --porcelain` must produce no output). Do not vendor or patch WebUI.

Set `WEBCHAT_PASSWORD` in the service environment before starting it. `installer/install_webchat.py` is the separate entry point for webchat.service. Inspect `--help` and run with `--dry-run` before applying any changes.
