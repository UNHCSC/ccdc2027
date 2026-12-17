#!/usr/bin/env python3
import argparse

import lib.config

DESC = """
Register the monitoring software as a system service.

(Ideally) generic across Linux, Windows, and FreeBSD.
"""


def parseArgs() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=DESC)

    parser.add_argument("-p", "--port", type=int, default=38984)

    return parser.parse_args()


def main(args: argparse.Namespace):
    pass


if __name__ == "__main__":
    args = parseArgs()
    main(args)
