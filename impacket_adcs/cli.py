# impacket_adcs/cli.py
#
# Entry point for the 'adcs-enum' console script installed by pip.
# Delegates entirely to examples/adcs_enum.py main().
#
# After 'pip install impacket-adcs', users run:
#   adcs-enum corp.local/user:Password@dc01

import sys
import os

# Ensure examples/ is importable when running as installed CLI
sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "examples")
)

def main():
    from adcs_enum import main as _main
    _main()

if __name__ == "__main__":
    main()
