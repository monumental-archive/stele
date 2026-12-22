#!/bin/sh
# Stands in for git: runs the `script` beside the symlink it was started
# through. Tracked, so no test writes an executable (see fakeGit).
exec /bin/sh "${0%/*}/script" "$@"
