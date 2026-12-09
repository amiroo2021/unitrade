# Effective runtime detection

Deploy to the trees the gateway and web services actually import. A successful shell import does not prove that a service uses the same code or interpreter.

- Check candidate import roots in the gateway’s bootstrap order: its install tree can shadow `PYTHONPATH`.
- Resolve the service interpreter from its invocation and unit, not only from `/proc/<pid>/exe`; the latter can point to the base interpreter behind a virtualenv symlink.
- Distinguish missing, inactive and running units. Report an ambiguous layout rather than guessing.
- Verify imports with the service interpreter and restart only the services that load changed code.

See `installer/environment.py` and [the deployment checker](check_trade_deploy.md).
