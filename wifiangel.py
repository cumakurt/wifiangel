#!/usr/bin/env python3
"""
WiFiAngel - Wireless Network Security Analysis Tool
Copyright (C) 2026 Cuma Kurt

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""

import os
import sys
from pathlib import Path


def main():
    args = sys.argv[1:]
    # ./run.sh sets WIFIANGEL_INTERACTIVE after selecting the project interpreter.
    if (
        not args
        and os.environ.get("WIFIANGEL_INTERACTIVE") != "1"
        and (Path(sys.prefix) / ".wifiangel-offline").is_file()
    ):
        args = ["--home", "--lang", "tr"]
    if args:
        from app.offline import main as offline

        return offline(args)
    from app.main import main as interactive

    return interactive()


if __name__ == "__main__":
    raise SystemExit(main())
