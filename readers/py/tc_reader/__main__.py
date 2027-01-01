"""Command line: python3 -m tc_reader vectors <dir>."""

import argparse
import sys

from .vectors import run_vectors


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tc_reader")
    sub = parser.add_subparsers(dest="command")
    vp = sub.add_parser("vectors", help="check taskchain test vectors")
    vp.add_argument("directory", help="vector directory")
    args = parser.parse_args(argv)
    if args.command == "vectors":
        return run_vectors(args.directory)
    parser.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
