"""tracefile: open a file, ship it along a visible route, and have the wire
report back what it saw.

    TRACE     file/stream path at the ingest endpoint, with a hash-chained
              receipt of every hop it passed through
    TRANSFER  open action -> UDP packets -> wire module -> signal to source
"""

__version__ = "0.2.0"
