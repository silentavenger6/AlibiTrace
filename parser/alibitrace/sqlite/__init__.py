"""SQLite file-format engine: record decoding, b-tree pages, WAL frames and deleted-row recovery.

Implemented from the published file format (https://www.sqlite.org/fileformat2.html)
using only the standard library, so it runs wherever the parser runs and can
read pages that SQLite itself no longer exposes (stale WAL frames, freed pages,
free space inside pages).
"""
