#!/bin/sh
# The tests must not depend on the Git configuration of whoever runs them, so they get a home
# directory without one. nextest runs this first (.config/nextest.toml).
set -e
home=$PWD/target/test-home
rm -rf "$home"
mkdir -p "$home"
printf '%s\n' "HOME=$home" XDG_CONFIG_HOME= GIT_CONFIG_NOSYSTEM=1 >> "$NEXTEST_ENV"
