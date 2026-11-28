"""Line store: a JSONL file kept as Parquet so workers can read their share directly (2026-10-25).
Imported as harness.refs.linestore (repo root on PYTHONPATH); also used by the teacher store chain.
A store is a directory of part files part-<first row:09d>.parquet, each with columns row (int64, the line's index in the whole
file) and line (large_string, the exact line without its newline), zstd-compressed, row groups of at most GROUP_BYTES of text.
Rebuilding the JSONL (export) gives back the original lines exactly, so stores are proven by comparing exported bytes.
Optional sidecar _drop.json: rows to leave out (a writer that decides duplicates after the fact).
  python3 harness/refs/linestore.py import SRC.jsonl[.gz|.zst] DIR      (decodes as UTF-8 with errors="replace"; stops on a raw \\r)
  python3 harness/refs/linestore.py export DIR OUT.jsonl[.gz|.zst]      (gz/zst through gzpipe.py)
  python3 harness/refs/linestore.py sha256 DIR                          (sha256 of the exported bytes, without writing them)"""
import hashlib, json, os, sys
import pyarrow as pa, pyarrow.parquet as pq
GROUP_BYTES = int(os.environ.get("LINESTORE_GROUP_BYTES", 16 << 20))
SCHEMA = pa.schema([("row", pa.int64()), ("line", pa.large_string())])


def write_part(d, first_row, lines, group_bytes=GROUP_BYTES):
    """lines (str, no newline) as one part starting at first_row; row groups cut at group_bytes; written to .tmp and renamed"""
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, f"part-{first_row:09d}.parquet")
    w = pq.ParquetWriter(p + ".tmp", SCHEMA, compression="zstd")
    try:
        buf, size, r = [], 0, first_row
        for l in lines:
            buf.append(l); size += len(l)
            if size >= group_bytes:
                w.write_table(pa.table({"row": pa.array(range(r, r + len(buf)), pa.int64()), "line": pa.array(buf, pa.large_string())}, schema=SCHEMA))
                r += len(buf); buf, size = [], 0
        if buf:
            w.write_table(pa.table({"row": pa.array(range(r, r + len(buf)), pa.int64()), "line": pa.array(buf, pa.large_string())}, schema=SCHEMA))
            r += len(buf)
    finally:
        w.close()
    os.replace(p + ".tmp", p)
    return r - first_row


class Writer:
    """sequential writer: lines (with or without their newline) in order; parts of about part_bytes of text, compressed on a
    small thread pool (pyarrow releases the GIL), so the writer's caller keeps producing while parts are encoded. Writes into
    D + ".tmp" and renames it to D on close() (an interrupted run leaves no store at D)."""

    def __init__(self, d, part_bytes=256 << 20, threads=8):
        from concurrent.futures import ThreadPoolExecutor
        self.d, self.tmp = d, d + ".tmp"
        if os.path.exists(d):
            raise FileExistsError(d)
        os.makedirs(self.tmp, exist_ok=True)
        self.part_bytes, self.ex, self.futs = part_bytes, ThreadPoolExecutor(threads), []
        self.buf, self.size, self.row = [], 0, 0

    def write(self, l):
        l = l[:-1] if l.endswith("\n") else l
        self.buf.append(l); self.size += len(l)
        if self.size >= self.part_bytes:
            self._flush()

    def _flush(self):
        if self.buf:
            self.futs.append(self.ex.submit(write_part, self.tmp, self.row, self.buf))
            self.row += len(self.buf); self.buf, self.size = [], 0

    def close(self, ok=True):
        try:
            if ok:
                self._flush()
            for f in self.futs:
                f.result()
        finally:
            self.ex.shutdown(wait=True)
        if ok:
            os.replace(self.tmp, self.d)
        else:
            import shutil; shutil.rmtree(self.tmp, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, et, ev, tb):
        self.close(ok=et is None)


def parts(d):
    return sorted(os.path.join(d, f) for f in os.listdir(d) if f.startswith("part-") and f.endswith(".parquet"))


def drops(d):
    p = os.path.join(d, "_drop.json")
    return set(json.load(open(p))) if os.path.exists(p) else set()


def groups(d):
    """[(part path, row group index, first row, n rows, text bytes)] in file order"""
    out = []
    for p in parts(d):
        md = pq.ParquetFile(p).metadata
        r0 = int(os.path.basename(p)[5:14])
        for g in range(md.num_row_groups):
            rg = md.row_group(g)
            out.append((p, g, r0, rg.num_rows, rg.total_byte_size)); r0 += rg.num_rows
    return out


def read_group(p, g):
    """(rows, lines) of one row group"""
    t = pq.ParquetFile(p).read_row_group(g)
    return t.column("row").to_pylist(), t.column("line").to_pylist()


def iter_lines(d):
    dr = drops(d)
    for p in parts(d):
        f = pq.ParquetFile(p)
        for g in range(f.metadata.num_row_groups):
            t = f.read_row_group(g)
            for r, l in zip(t.column("row").to_pylist(), t.column("line").to_pylist()):
                if r not in dr:
                    yield l


def count(d):
    return sum(pq.ParquetFile(p).metadata.num_rows for p in parts(d)) - len(drops(d))


if __name__ == "__main__":
    cmd = sys.argv[1]
    from harness.refs import gzpipe
    if cmd == "import":
        src, d = sys.argv[2:4]
        def lines():
            with gzpipe.open_read(src, errors="replace") if src.endswith((".gz", ".zst")) else open(src, encoding="utf-8", errors="replace", newline="") as f:
                for l in f:
                    if "\r" in l:
                        raise SystemExit("raw carriage return: universal-newline reading would split this line")
                    yield l[:-1] if l.endswith("\n") else l
        # parts of ~256 MB so a later pass can also split work by part
        it = lines(); r = 0
        while True:
            chunk, size = [], 0
            for l in it:
                chunk.append(l); size += len(l)
                if size >= 256 << 20:
                    break
            if not chunk:
                break
            r += write_part(d, r, chunk)
        print(json.dumps({"rows": r, "parts": len(parts(d))}))
    elif cmd == "export":
        d, out = sys.argv[2:4]
        with (gzpipe.open_write(out, level=6) if out.endswith((".gz", ".zst")) else open(out, "w", encoding="utf-8", newline="")) as f:
            for l in iter_lines(d):
                f.write(l + "\n")
    elif cmd == "sha256":
        h = hashlib.sha256(); n = 0
        for l in iter_lines(sys.argv[2]):
            h.update(l.encode("utf-8")); h.update(b"\n"); n += 1
        print(json.dumps({"rows": n, "sha256": h.hexdigest()}))
