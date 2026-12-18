#!/usr/bin/env python3
"""Reproducible gzip of a web asset (mtime 0, max compression)."""
import gzip
import sys

src, dst = sys.argv[1], sys.argv[2]
with open(src, 'rb') as f:
    data = f.read()
with open(dst, 'wb') as f:
    f.write(gzip.compress(data, compresslevel=9, mtime=0))
