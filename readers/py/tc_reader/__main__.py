"""Command line: vectors and check."""

import argparse
import sys

from .vectors import run_vectors
from .cli import run_check


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        raise SystemExit(5)


def main(argv=None):
    parser = _Parser(prog="tc_reader")
    sub = parser.add_subparsers(dest="command")
    vp = sub.add_parser("vectors", help="check taskchain test vectors")
    vp.add_argument("directory", help="vector directory")
    cp = sub.add_parser("check", help="check a bundle and print a report")
    cp.add_argument("bundle", help="bundle directory")
    cp.add_argument("-t", "--trust", dest="trust", default=None,
                    help="trust evidence directory")
    cp.add_argument("-c", "--report", dest="reports", action="append",
                    default=[], help="peer report JSON (repeatable)")
    cp.add_argument("--exchanged", action="store_true",
                    help="declare that records were exchanged")
    cp.add_argument("--item", dest="item", default=None,
                    help="restrict output to one item id")
    cp.add_argument("--relied", dest="relied", action="append", default=[],
                    help="record digest the reader relied on")
    cp.add_argument("--max-level", dest="max_level", type=int, default=3,
                    help="redaction level 1 to 3 (default 3)")
    cp.add_argument("--diagnose", action="store_true",
                    help="report diagnostic items on format errors")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 5
    if args.command == "vectors":
        return run_vectors(args.directory)
    if args.command == "check":
        if args.max_level < 1 or args.max_level > 3:
            sys.stderr.write("taskchain: --max-level must be 1 to 3\n")
            return 5
        raw, code = run_check(
            args.bundle, trust_dir=args.trust, report_paths=args.reports,
            exchanged=args.exchanged, relied=args.relied,
            max_level=args.max_level, item_filter=args.item,
            diagnose=args.diagnose)
        if raw is not None:
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
        return code
    parser.print_usage(sys.stderr)
    return 5


if __name__ == "__main__":
    sys.exit(main())
