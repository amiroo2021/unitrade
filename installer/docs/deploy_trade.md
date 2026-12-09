# Trade plugin deployment

`installer/deploy_trade.sh` compares an allowlisted agent in a source checkout with its installed runtime copy. Use `--help` for options and `--check` to inspect hashes without copying files. Set the source and installation roots for the target environment. Deployment is a separate explicit action; review dirty-tree, restart and verification settings first.

See [effective runtime detection](deployment-reference.md) and [the consistency checker](check_trade_deploy.md).
