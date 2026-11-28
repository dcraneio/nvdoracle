"""Compressed-file I/O through parallel CLI tools (2026-10-24; zstd added 2026-10-25). Imported as
harness.refs.gzpipe (repo root on PYTHONPATH).
Format by file name (a trailing ".tmp" is ignored): *.zst -> pzstd (multi-frame zstd: compressed and decompressed on all cores;
any zstd reader can read it), anything else -> gzip through pigz. Content is identical to Python's gzip / zstd; compressed bytes
differ, so outputs are compared decompressed. Falls back to Python's gzip (and the zstandard module) when the tools are missing.
Clean exit: the child is killed if the caller stops early; a child that exits non-zero after a full read raises.
  open_read(path) / open_write(path, level)  text streams (UTF-8)
  read_cmd(path) / write_cmd(path, level)    argv for a decompress-to-stdout / compress-from-stdin child
zstd level: ZSTD_LEVEL (default 6; benchmark 2026-10-25 on 14.49 GB of JSONL: 2.46 GB, 11.75 s to compress, 1.47 s to decompress
on 48 threads, against gzip's 3.53 GB and 45.05 s single-threaded decompress). gzip levels are the callers' (as before)."""
import gzip, io, os, shutil, subprocess
PIGZ, PZSTD = shutil.which("pigz"), shutil.which("pzstd")
N = str(os.cpu_count() or 4)
ZLEVEL = int(os.environ.get("ZSTD_LEVEL", "6"))


def is_zst(path):
    p = path[:-4] if path.endswith(".tmp") else path
    return p.endswith(".zst")


def read_cmd(path):
    if is_zst(path):
        return [PZSTD or "zstd", "-q", "-dc"] + (["-p", N] if PZSTD else []) + [path]
    return [PIGZ or "gzip", "-dc", path]


def write_cmd(path, level=6):
    if is_zst(path):
        return [PZSTD, "-q", "-p", N, f"-{ZLEVEL}", "-c"] if PZSTD else ["zstd", "-q", "-T0", f"-{ZLEVEL}", "-c"]
    return [PIGZ, f"-{level}", "-c", "-p", N] if PIGZ else ["gzip", f"-{level}", "-c"]


def _have_tools(path):
    return (PZSTD or shutil.which("zstd")) if is_zst(path) else PIGZ


class _Reader(io.TextIOWrapper):
    def __init__(self, path, encoding="utf-8", errors="strict"):
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        self._p = subprocess.Popen(read_cmd(path), stdout=subprocess.PIPE, bufsize=1 << 24)
        super().__init__(self._p.stdout, encoding=encoding, errors=errors)
    def close(self):
        rc = self._p.poll()
        if rc is None:  # finished but not yet reaped (full read), or blocked writing (caller stopped early)
            try:
                rc = self._p.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                rc = None
        try:
            super().close()
        finally:
            if self._p.poll() is None:
                self._p.kill()
            self._p.wait()
        if rc not in (None, 0):
            raise OSError(f"decompressor exited {rc}")


class _Writer(io.TextIOWrapper):
    def __init__(self, path, level=6, encoding="utf-8"):
        self._f = open(path, "wb"); self._p = subprocess.Popen(write_cmd(path, level), stdin=subprocess.PIPE, stdout=self._f)
        super().__init__(self._p.stdin, encoding=encoding)
    def close(self):
        ok = False
        try:
            super().close(); ok = self._p.wait() == 0
        finally:
            if self._p.poll() is None: self._p.kill(); self._p.wait()
            self._f.close()
        if not ok: raise OSError("compressor failed")


def open_read(path, encoding="utf-8", errors="strict"):
    if _have_tools(path):
        return _Reader(path, encoding, errors)
    if is_zst(path):
        import zstandard
        return io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(open(path, "rb"), read_across_frames=True), encoding=encoding, errors=errors)
    return gzip.open(path, "rt", encoding=encoding, errors=errors)


def open_write(path, level=6, encoding="utf-8"):
    if _have_tools(path):
        return _Writer(path, level, encoding)
    if is_zst(path):
        import zstandard
        return io.TextIOWrapper(zstandard.ZstdCompressor(level=ZLEVEL).stream_writer(open(path, "wb")), encoding=encoding)
    return gzip.open(path, "wt", encoding=encoding, compresslevel=level)
