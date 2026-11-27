"""Initialize local identities and issue an operator-signed credential."""

import argparse

from security import STATE, initialize, issue, verify_audit


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("triage")
    oncall = commands.add_parser("oncall")
    oncall.add_argument("--incident", required=True)
    commands.add_parser("verify-audit")
    args = parser.parse_args()
    if args.command == "init":
        initialize(STATE)
    elif args.command == "verify-audit":
        head, count = verify_audit(STATE)
        print(f"Verified {count} signed records. Chain head {head}")
    else:
        print(issue(STATE, args.command, incident=getattr(args, "incident", None)))


if __name__ == "__main__":
    main()
