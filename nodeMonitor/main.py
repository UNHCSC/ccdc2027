#!/usr/bin/env python3

import argparse
import types

import lib.config

DESC = """
Run the monitoring service as a foreground process.
"""


def parseArgs() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=DESC)

    return parser.parse_args()


def main(args: argparse.Namespace):
    pass


if __name__ == "__main__":
    args = parseArgs()
    main(args)
