#!/bin/sh
# A hand-installed copy in /usr/local comes first in PATH and hides this package.
if [ -e /usr/local/bin/sbx ]; then
    echo "sbx: /usr/local/bin/sbx hides the package's /usr/bin/sbx. Remove it with:"
    echo "  sudo rm /usr/local/bin/sbx /usr/local/bin/sbx-gui /usr/local/bin/sbx-selftest /usr/local/bin/sbx-report"
    echo "(its man page and completions are under /usr/local/share)"
fi
exit 0
