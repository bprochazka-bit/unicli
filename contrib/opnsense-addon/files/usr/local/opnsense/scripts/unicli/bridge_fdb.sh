#!/bin/sh
# The learned MACs of every bridge, as "== bridgeN" headers followed by
# `ifconfig bridgeN addr` lines.  Read-only; takes no arguments.
for b in $(/sbin/ifconfig -g bridge); do
    echo "== $b"
    /sbin/ifconfig "$b" addr
done
